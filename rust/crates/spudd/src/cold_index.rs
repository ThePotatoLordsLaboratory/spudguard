//! Which sealed part holds an event: one indexed lookup instead of a sweep of every part.
//!
//! Admission must know whether an alert is already stored in a sealed part. The inherited
//! way opens and re-verifies every part on every admission, which gets slower with every
//! part that is sealed. This index answers from one small table.
//!
//! The index is a cache built from the sealed parts. It is never evidence:
//! - a **hit** is confirmed against the part it names before it is believed, so a wrong
//!   entry cannot make a new alert look already stored;
//! - a **miss** is trusted; the worst a stale index can do there is admit a duplicate case;
//! - a part is verified in full once, when it is first indexed;
//! - a hit that the named part does not confirm discards the whole index, which is then
//!   rebuilt from the parts;
//! - deleting the file only costs a rebuild.
use spud_cases::segments::{SegmentReader, SharedCache, read_connection};
use spud_core::{CoreError, CoreResult, queue::hooks::SealedDigests};
use spud_proto::Rejected;
use spud_store::{
    Db, DbPath, OpenOptions, open_rw,
    rusqlite::{OptionalExtension, params},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Mutex, PoisonError},
};

/// The index file, kept beside the segment directory, not inside it.
pub const INDEX_FILE: &str = "archive-index.sqlite";
const MAX_INDEX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_LOOKUP_IDS: usize = 1000;
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS parts(n INTEGER PRIMARY KEY, sha256 TEXT NOT NULL UNIQUE, records INTEGER NOT NULL);
     CREATE TABLE IF NOT EXISTS sealed_ids(id BLOB PRIMARY KEY, part INTEGER NOT NULL) WITHOUT ROWID;";

/// Identity and modification time of the catalog the index was last built from, and the
/// number of parts the index then held. An emptied or replaced index no longer matches.
type Stamp = (u64, u64, u64, i64, i64, i64);

/// Answers sealed-part lookups from the index, building and repairing it as needed.
#[derive(Default)]
pub struct IndexedDigests {
    cache: SharedCache,
    synced: Mutex<Option<Stamp>>,
}

fn rejected(code: &'static str) -> CoreError {
    Rejected::new(code).into()
}
fn store<E>(_: E) -> CoreError {
    rejected("sealed_index_store")
}
fn cases(e: spud_cases::error::CasesError) -> CoreError {
    rejected(e.code())
}

/// The 32 bytes behind `evt-<64 lower-case hex>`.
fn id_bytes(id: &str) -> Option<[u8; 32]> {
    let hex = id.strip_prefix("evt-")?.as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(hex.chunks(2)) {
        let (high, low) = (nibble(*pair.first()?)?, nibble(*pair.get(1)?)?);
        *slot = (high << 4) | low;
    }
    Some(out)
}

fn open(directory: &Path) -> CoreResult<Db> {
    let parent = directory.parent().ok_or_else(|| rejected("sealed_index_path"))?;
    let mut opts = OpenOptions::rust_owned();
    opts.max_bytes = Some(MAX_INDEX_BYTES);
    let db = open_rw(&DbPath::new(parent.join(INDEX_FILE)).map_err(store)?, &opts).map_err(store)?;
    db.execute_batch(SCHEMA).map_err(store)?;
    Ok(db)
}

impl IndexedDigests {
    fn forget(&self, db: &mut Db) -> CoreResult<()> {
        let tx = db.immediate().map_err(store)?;
        tx.execute("DELETE FROM sealed_ids", []).map_err(store)?;
        tx.execute("DELETE FROM parts", []).map_err(store)?;
        tx.commit().map_err(store)?;
        *self.synced.lock().unwrap_or_else(PoisonError::into_inner) = None;
        Ok(())
    }

    /// Bring the index in line with the catalog. Costs one `stat` when nothing was sealed
    /// since the last call; otherwise reads the ids of each newly sealed part once.
    fn sync(&self, directory: &Path, db: &mut Db) -> CoreResult<()> {
        let meta = std::fs::metadata(directory.join("catalog.sqlite"))?;
        let indexed = |db: &Db| -> CoreResult<i64> {
            db.query_row("SELECT count(*) FROM parts", [], |r| r.get(0)).map_err(store)
        };
        let catalog = (meta.dev(), meta.ino(), meta.len(), meta.mtime(), meta.mtime_nsec());
        let stamp: Stamp = (catalog.0, catalog.1, catalog.2, catalog.3, catalog.4, indexed(db)?);
        let mut synced = self.synced.lock().unwrap_or_else(PoisonError::into_inner);
        if *synced == Some(stamp) {
            return Ok(());
        }
        let reader = SegmentReader::open(directory, Some(self.cache.clone()), None).map_err(cases)?;
        let sealed = reader.sealed(false).map_err(cases)?;
        let known: BTreeSet<String> = {
            let mut statement = db.prepare("SELECT sha256 FROM parts").map_err(store)?;
            let rows = statement.query_map([], |r| r.get::<_, String>(0)).map_err(store)?;
            rows.collect::<std::result::Result<_, _>>().map_err(store)?
        };
        let wanted: BTreeSet<&str> = sealed.iter().map(|row| row.sha256.as_str()).collect();
        for gone in known.iter().filter(|sha| !wanted.contains(sha.as_str())) {
            let tx = db.immediate().map_err(store)?;
            tx.execute("DELETE FROM sealed_ids WHERE part=(SELECT n FROM parts WHERE sha256=?1)", [gone]).map_err(store)?;
            tx.execute("DELETE FROM parts WHERE sha256=?1", [gone]).map_err(store)?;
            tx.commit().map_err(store)?;
        }
        for row in sealed.iter().filter(|row| !known.contains(&row.sha256)) {
            // The one full verification of this part on the admission path.
            reader.check(row).map_err(cases)?;
            let part = read_connection(&reader.part_path(&row.sha256).map_err(cases)?, None).map_err(cases)?;
            let tx = db.immediate().map_err(store)?;
            tx.execute("INSERT INTO parts(sha256,records) VALUES(?1,?2)", params![row.sha256, row.records]).map_err(store)?;
            let n = tx.last_insert_rowid();
            let mut count = 0i64;
            {
                let mut read = part.prepare("SELECT id FROM events").map_err(store)?;
                let mut ids = read.query([]).map_err(store)?;
                let mut insert = tx.prepare("INSERT INTO sealed_ids(id,part) VALUES(?1,?2)").map_err(store)?;
                while let Some(found) = ids.next().map_err(store)? {
                    let id: String = found.get(0).map_err(store)?;
                    let bytes = id_bytes(&id).ok_or_else(|| rejected("segment_event_identity"))?;
                    // The same event in two sealed parts is an integrity fault, not a cache miss.
                    insert.execute(params![&bytes[..], n]).map_err(|_| rejected("duplicate_segment_event"))?;
                    count += 1;
                }
            }
            if count != row.records {
                return Err(rejected("segment_catalog_integrity"));
            }
            tx.commit().map_err(store)?;
        }
        *synced = Some((catalog.0, catalog.1, catalog.2, catalog.3, catalog.4, indexed(db)?));
        Ok(())
    }

    /// `None` when the index named a part that does not hold the event.
    fn lookup(&self, directory: &Path, db: &Db, ids: &BTreeSet<&str>) -> CoreResult<Option<BTreeMap<String, String>>> {
        let mut by_part: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        {
            let mut statement = db
                .prepare("SELECT p.sha256 FROM sealed_ids s JOIN parts p ON p.n=s.part WHERE s.id=?1")
                .map_err(store)?;
            for id in ids {
                let bytes = id_bytes(id).ok_or_else(|| rejected("segment_lookup_budget"))?;
                let part: Option<String> = statement.query_row([&bytes[..]], |r| r.get(0)).optional().map_err(store)?;
                if let Some(sha) = part {
                    by_part.entry(sha).or_default().push(id);
                }
            }
        }
        let mut found = BTreeMap::new();
        for (sha, ids) in by_part {
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Ok(None);
            }
            let Ok(part) = read_connection(&directory.join(format!("{sha}.sqlite")), None) else { return Ok(None) };
            let mut statement = part.prepare("SELECT body_digest FROM events WHERE id=?1").map_err(store)?;
            for id in ids {
                match statement.query_row([id], |r| r.get::<_, String>(0)).optional().map_err(store)? {
                    Some(digest) => {
                        found.insert(id.to_owned(), digest);
                    }
                    None => return Ok(None),
                }
            }
        }
        Ok(Some(found))
    }
}

impl SealedDigests for IndexedDigests {
    fn find_digests(&self, directory: &Path, event_ids: &[&str]) -> CoreResult<BTreeMap<String, String>> {
        match std::fs::symlink_metadata(directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(e.into()),
            Ok(_) => (),
        }
        let ids: BTreeSet<&str> = event_ids.iter().copied().collect();
        if ids.len() > MAX_LOOKUP_IDS {
            return Err(rejected("segment_lookup_budget"));
        }
        let mut db = open(directory)?;
        self.sync(directory, &mut db)?;
        if let Some(found) = self.lookup(directory, &db, &ids)? {
            return Ok(found);
        }
        // An unconfirmed hit: stop trusting the index, rebuild it from the parts, ask once more.
        self.forget(&mut db)?;
        self.sync(directory, &mut db)?;
        self.lookup(directory, &db, &ids)?.ok_or_else(|| rejected("sealed_index_mismatch"))
    }
}
