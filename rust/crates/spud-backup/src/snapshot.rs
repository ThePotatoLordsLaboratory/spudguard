//! Incremental v2/v3 envelopes and independent-copy restore. Semantic validation
//! of sealed catalogs/objects crosses the crate boundary through a mandatory
//! verifier (spudd adapts spud-cases and spud-core). No permissive default exists.
use crate::{
    budget::Budget,
    bundle,
    error::{BackupError, Result, ensure},
    files::{self, FileFact},
    request::valid_hash,
    sqlite, wire,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
};
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasePart {
    pub size: u64,
    pub records: u64,
    pub content_digest: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerPart {
    pub size: u64,
    pub records: u64,
    pub first_seq: i64,
    pub last_seq: i64,
    pub previous: String,
    pub final_hash: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u8,
    pub created_at: spud_proto::Value,
    pub files: BTreeMap<String, FileFact>,
    pub parts: BTreeMap<String, CasePart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_parts: Option<BTreeMap<String, LedgerPart>>,
}
pub fn limit(name: &str) -> Option<u64> {
    if name == "archive-catalog.sqlite" { Some(4 * 1024 * 1024) } else { bundle::limit(name) }
}
pub fn location(root: &Path, name: &str) -> Result<PathBuf> {
    ensure(limit(name).is_some(), "snapshot_member")?;
    Ok(if name == "archive-catalog.sqlite" { root.join("archive-segments/catalog.sqlite") } else { root.join(name) })
}
impl Manifest {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let m: Self = spud_proto::from_slice(raw, &spud_proto::strict::Limits::with_max_bytes(65536))
            .map_err(|_| BackupError::rejected("snapshot_manifest_schema"))?;
        m.validate()?;
        Ok(m)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let b = spud_proto::canonical::to_vec_serialize(self)
            .map_err(|_| BackupError::rejected("snapshot_manifest_schema"))?;
        ensure(b.len() <= 65536, "snapshot_manifest_limit")?;
        Ok(b)
    }
    pub fn validate(&self) -> Result<()> {
        ensure(
            matches!(self.schema_version, 2 | 3) && (self.schema_version == 3) == self.ledger_parts.is_some(),
            "snapshot_manifest_schema",
        )?;
        ensure(
            self.created_at.as_number().and_then(|n| n.to_f64_lossy()).is_some_and(|n| n.is_finite() && n >= 0.0),
            "snapshot_manifest_time",
        )?;
        ensure(
            ["queue.sqlite", "archive.sqlite", "ledger.sqlite"].iter().all(|n| self.files.contains_key(*n)),
            "snapshot_manifest_files",
        )?;
        for (name, f) in &self.files {
            ensure(
                name != "manifest.json"
                    && limit(name).is_some_and(|cap| f.size > 0 && f.size <= cap)
                    && valid_hash(&f.sha256),
                "snapshot_manifest_file",
            )?;
        }
        ensure(
            self.parts.len() <= 128 && (self.parts.is_empty() || self.files.contains_key("archive-catalog.sqlite")),
            "snapshot_manifest_parts",
        )?;
        let mut size = 0_u64;
        for (sha, f) in &self.parts {
            ensure(
                valid_hash(sha)
                    && valid_hash(&f.content_digest)
                    && f.size > 0
                    && f.size <= 256 * 1024 * 1024
                    && f.records > 0
                    && f.records <= 100000,
                "snapshot_manifest_part",
            )?;
            size = size.saturating_add(f.size);
        }
        let mut count = self.parts.len();
        if let Some(parts) = &self.ledger_parts {
            ensure(parts.len() <= 128, "snapshot_ledger_parts")?;
            count += parts.len();
            let mut ledger_size = 0_u64;
            let mut ordered = parts.iter().collect::<Vec<_>>();
            ordered.sort_by_key(|(_, p)| p.first_seq);
            let mut seq = 0;
            let mut prev = "0".repeat(64);
            for (sha, p) in ordered {
                ensure(
                    valid_hash(sha)
                        && valid_hash(&p.previous)
                        && valid_hash(&p.final_hash)
                        && p.size > 0
                        && p.size <= 16 * 1024 * 1024
                        && p.records > 0
                        && p.records <= 8192
                        && p.first_seq > 0
                        && p.last_seq < i64::MAX
                        && p.last_seq >= p.first_seq
                        && (p.last_seq - p.first_seq + 1) as u64 == p.records,
                    "snapshot_ledger_part",
                )?;
                ensure(p.first_seq == seq + 1 && p.previous == prev, "snapshot_ledger_continuity")?;
                seq = p.last_seq;
                prev = p.final_hash.clone();
                ledger_size = ledger_size.saturating_add(p.size);
            }
            ensure(ledger_size <= 2 * 1024 * 1024 * 1024, "snapshot_ledger_parts_limit")?;
            size = size.saturating_add(ledger_size);
        }
        ensure(count <= 128 && size <= 16 * 1024 * 1024 * 1024, "snapshot_combined_parts_limit")
    }
}
/// Full semantic verification is mandatory, including schemas, digests, catalog
/// equality, ledger prefixes and head, exact active markers, and cross-store
/// uniqueness. Implementations must open databases only through spud-store.
pub trait SnapshotVerifier {
    /// Verify isolated mutable schemas and exact case/ledger catalog equality
    /// before any object fetch or envelope transmission.
    fn verify_envelope(&self, stage: &Path, manifest: &Manifest, budget: &Budget) -> Result<()>;
    fn verify(&self, stage: &Path, manifest: &Manifest, budget: &Budget) -> Result<()>;
    fn verify_object(
        &self,
        path: &Path,
        sha: &str,
        case: Option<&CasePart>,
        ledger: Option<&LedgerPart>,
        budget: &Budget,
    ) -> Result<()>;
}
/// Fetch a fixed content identity. A reader must enforce its own deadline too.
pub trait FetchObjects {
    fn fetch(&mut self, ledger: bool, sha: &str, budget: &Budget) -> Result<Box<dyn Read>>;
}
fn copy(source: &Path, dest: &Path, fact: &FileFact, budget: &Budget) -> Result<()> {
    let mut out = files::create_new_private(dest)?;
    let actual = files::copy_checked(source, Some(&mut out), fact.size, budget, files::SNAPSHOT_COPY)?;
    out.sync_all()?;
    ensure(actual == *fact, "snapshot_file_integrity")
}
fn make_dirs(stage: &Path, m: &Manifest) -> Result<()> {
    if m.files.contains_key("archive-catalog.sqlite") {
        files::make_private_dir(&stage.join("archive-segments"))?;
    }
    if m.ledger_parts.as_ref().is_some_and(|m| !m.is_empty()) {
        files::make_private_dir(&stage.join("ledger-segments"))?;
    }
    Ok(())
}
fn verify_files(stage: &Path, m: &Manifest, budget: &Budget) -> Result<()> {
    for (name, f) in &m.files {
        let p = location(stage, name)?;
        ensure(files::copy_checked(&p, None, f.size, budget, files::SNAPSHOT_COPY)? == *f, "snapshot_file_integrity")?;
    }
    Ok(())
}
fn publish(stage: &Path, final_path: &Path, budget: &Budget) -> Result<()> {
    for name in ["archive-segments", "ledger-segments"] {
        if files::lexists(&stage.join(name))? {
            files::fsync_directory(&stage.join(name))?;
        }
    }
    files::fsync_directory(stage)?;
    files::publish_before_deadline(stage, final_path, budget, "backup_deadline")?;
    files::fsync_directory(final_path.parent().ok_or(BackupError::rejected("snapshot_location"))?)
}
/// Receive only the mutable envelope; object fetches happen after complete
/// envelope verification, and a final snapshot is published only after semantic
/// validation. Objects are independently copied, avoiding SQLite hardlinks.
pub fn receive<R: Read>(
    source: R,
    parent: &Path,
    name: &str,
    expected_version: u8,
    fetch: &mut dyn FetchObjects,
    verifier: &dyn SnapshotVerifier,
    budget: &Budget,
) -> Result<PathBuf> {
    ensure(matches!(expected_version, 2 | 3), "snapshot_version")?;
    let final_path = bundle::destination(parent, name)?;
    let stage = files::mkdtemp(parent, ".backup-v2-")?;
    let result = (|| {
        let _cache_lock = cache_lock(parent)?;
        let mut tar = wire::read_stack(
            source,
            wire::StackLimits {
                input: bundle::INPUT_LIMIT,
                output: bundle::INPUT_LIMIT + 8 * 1024 * 1024,
                input_code: "snapshot_input_limit",
                output_code: "snapshot_output_limit",
            },
            Some(budget),
        )?;
        let mut actual = BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        while let Some(h) = tar.next_member()? {
            let n = h.name_str().ok_or(BackupError::rejected("snapshot_member"))?;
            ensure(
                seen.insert(n.to_owned())
                    && h.kind == wire::MemberKind::Regular
                    && limit(n).is_some_and(|cap| h.size <= cap),
                "snapshot_member",
            )?;
            if n == "archive-catalog.sqlite" && !files::lexists(&stage.join("archive-segments"))? {
                files::make_private_dir(&stage.join("archive-segments"))?;
            }
            let p = location(&stage, n)?;
            let mut out = files::create_new_private(&p)?;
            let mut size = 0;
            use sha2::Digest;
            let mut hash = sha2::Sha256::new();
            let mut buf = [0_u8; 65536];
            loop {
                budget.check("backup_deadline")?;
                let k = tar.read_data(&mut buf)?;
                if k == 0 {
                    break;
                }
                let chunk = buf.get(..k).ok_or(BackupError::rejected("snapshot_member"))?;
                size += k as u64;
                ensure(size <= h.size, "snapshot_member")?;
                out.write_all(chunk)?;
                hash.update(chunk);
            }
            out.sync_all()?;
            ensure(size == h.size, "snapshot_member")?;
            if n != "manifest.json" {
                actual.insert(n.to_owned(), FileFact { size, sha256: hex::encode(hash.finalize()) });
            }
        }
        tar.drain_trailer("snapshot_trailer")?;
        let raw = spud_store::fs::read_private_file_bounded(
            &stage.join("manifest.json"),
            65536,
            spud_store::fs::ModeRule::ExactlyOwnerRw,
        )?;
        let m = Manifest::parse(&raw)?;
        ensure(m.schema_version == expected_version, "snapshot_protocol_downgrade")?;
        ensure(actual == m.files, "snapshot_file_integrity")?;
        for n in m.files.keys() {
            schema_surface(&location(&stage, n)?, budget)?;
        }
        verifier.verify_envelope(&stage, &m, budget)?;
        combined_cache_usage(parent)?;
        if m.ledger_parts.as_ref().is_some_and(|p| !p.is_empty()) {
            files::make_private_dir(&stage.join("ledger-segments"))?;
        }
        for (sha, p) in &m.parts {
            receive_object(&stage, parent, false, sha, Some(p), None, fetch, verifier, budget)?;
        }
        if let Some(parts) = &m.ledger_parts {
            for (sha, p) in parts {
                receive_object(&stage, parent, true, sha, None, Some(p), fetch, verifier, budget)?;
            }
        }
        verify_files(&stage, &m, budget)?;
        verifier.verify(&stage, &m, budget)?;
        publish(&stage, &final_path, budget)?;
        Ok(final_path)
    })();
    if result.is_err() && files::lexists(&stage).unwrap_or(false) {
        let _ = files::remove_tree(&stage);
    }
    result
}
#[allow(clippy::too_many_arguments)]
fn receive_object(
    stage: &Path,
    parent: &Path,
    ledger: bool,
    sha: &str,
    case: Option<&CasePart>,
    audit: Option<&LedgerPart>,
    fetch: &mut dyn FetchObjects,
    verifier: &dyn SnapshotVerifier,
    budget: &Budget,
) -> Result<()> {
    let size =
        case.map(|p| p.size).or_else(|| audit.map(|p| p.size)).ok_or(BackupError::rejected("snapshot_object"))?;
    let folder = if ledger { "ledger-segments" } else { "archive-segments" };
    let cache = parent.join(if ledger { ".ledger-objects" } else { ".case-objects" });
    files::ensure_dir(&cache)?;
    let target = cache.join(format!("{sha}.sqlite"));
    let fact = FileFact { size, sha256: sha.into() };
    if !files::lexists(&target)? {
        // Metadata accounting only: exact object hash/semantics checked below.
        let mut total = 0_u64;
        let names = files::list_names(&cache, 128, "snapshot_cache_limit")?;
        for name in &names {
            let s = name.to_str().ok_or(BackupError::rejected("snapshot_cache_name"))?;
            ensure(s.strip_suffix(".sqlite").is_some_and(valid_hash), "snapshot_cache_name")?;
            total = total.saturating_add(files::private(&cache.join(name), false, "segment_permissions")?.len());
        }
        ensure(
            names.len() < 128
                && total.saturating_add(size) <= if ledger { 2 * 1024 * 1024 * 1024 } else { 16 * 1024 * 1024 * 1024 },
            "snapshot_cache_limit",
        )?;
        let (combined_count, combined_bytes) = combined_cache_usage(parent)?;
        ensure(
            combined_count < 128 && combined_bytes.saturating_add(size) <= 16 * 1024 * 1024 * 1024,
            "snapshot_cache_limit",
        )?;
        let mut input = fetch.fetch(ledger, sha, budget)?;
        let mut out = files::create_new_private(&stage.join(format!("object-{sha}")))?;
        let mut count = 0;
        use sha2::Digest;
        let mut hash = sha2::Sha256::new();
        let mut buf = [0_u8; 65536];
        loop {
            budget.check("backup_deadline")?;
            let n = wire::read_some(&mut input, &mut buf, budget)?;
            if n == 0 {
                break;
            }
            let chunk = buf.get(..n).ok_or(BackupError::rejected("snapshot_part_integrity"))?;
            count += n as u64;
            ensure(count <= size, "snapshot_part_size")?;
            hash.update(chunk);
            out.write_all(chunk)?;
        }
        out.sync_all()?;
        drop(out);
        let path = stage.join(format!("object-{sha}"));
        ensure(count == size && hex::encode(hash.finalize()) == sha, "snapshot_part_integrity")?;
        verifier.verify_object(&path, sha, case, audit, budget)?;
        // Cache races never replace an existing object. Independent copies preserve
        // spud-store's one-link invariant for database inodes.
        // The copy is made in our own stage: a kill must not leave anything but objects in the
        // cache, which refuses to be used until somebody removes what it does not know.
        let temp = stage.join(format!("cached-{sha}"));
        copy(&path, &temp, &fact, budget)?;
        match files::publish_before_deadline(&temp, &target, budget, "backup_deadline") {
            Ok(()) => {}
            Err(e) if e.code() == "snapshot_exists" => std::fs::remove_file(&temp)?,
            Err(e) => return Err(e),
        }
        std::fs::remove_file(path)?;
        files::fsync_directory(&cache)?;
    }
    ensure(files::copy_checked(&target, None, size, budget, files::SNAPSHOT_COPY)? == fact, "snapshot_part_integrity")?;
    verifier.verify_object(&target, sha, case, audit, budget)?;
    copy(&target, &stage.join(folder).join(format!("{sha}.sqlite")), &fact, budget)
}
/// Restore requires the same full semantic verifier as reception. All copies
/// have independent inodes; unknown members are refused before copying.
pub fn restore(
    snapshot: &Path,
    parent: &Path,
    name: &str,
    verifier: &dyn SnapshotVerifier,
    budget: &Budget,
) -> Result<PathBuf> {
    let final_path = bundle::destination(parent, name)?;
    files::private_root(snapshot, "snapshot_permissions")?;
    // Never stage or publish inside the snapshot being restored.
    files::ensure_outside(parent, snapshot, "restore_destination_inside_snapshot")?;
    let raw = spud_store::fs::read_private_file_bounded(
        &snapshot.join("manifest.json"),
        65536,
        spud_store::fs::ModeRule::ExactlyOwnerRw,
    )?;
    let m = Manifest::parse(&raw)?;
    let mut expected = m
        .files
        .keys()
        .filter(|n| n.as_str() != "archive-catalog.sqlite")
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    expected.insert("manifest.json".into());
    if m.files.contains_key("archive-catalog.sqlite") {
        expected.insert("archive-segments".into());
    }
    if m.ledger_parts.as_ref().is_some_and(|p| !p.is_empty()) {
        expected.insert("ledger-segments".into());
    }
    ensure(
        files::list_names(snapshot, 8, "snapshot_unreferenced_member")?
            == expected.iter().map(std::ffi::OsString::from).collect(),
        "snapshot_unreferenced_member",
    )?;
    let stage = files::mkdtemp(parent, ".restore-v2-")?;
    let result = (|| {
        make_dirs(&stage, &m)?;
        for (n, f) in &m.files {
            copy(&location(snapshot, n)?, &location(&stage, n)?, f, budget)?;
        }
        for (ledger, parts) in [
            (false, m.parts.iter().map(|(h, p)| (h.clone(), p.size)).collect::<Vec<_>>()),
            (true, m.ledger_parts.iter().flat_map(|p| p.iter()).map(|(h, p)| (h.clone(), p.size)).collect()),
        ] {
            let folder = if ledger { "ledger-segments" } else { "archive-segments" };
            if !ledger && !m.files.contains_key("archive-catalog.sqlite") {
                continue;
            }
            if ledger && parts.is_empty() {
                continue;
            }
            let mut expected = parts
                .iter()
                .map(|(h, _)| std::ffi::OsString::from(format!("{h}.sqlite")))
                .collect::<std::collections::BTreeSet<_>>();
            if !ledger {
                expected.insert("catalog.sqlite".into());
            }
            ensure(
                files::list_names(&snapshot.join(folder), 129, "snapshot_unreferenced_part")? == expected,
                "snapshot_unreferenced_part",
            )?;
            for (sha, size) in parts {
                copy(
                    &snapshot.join(folder).join(format!("{sha}.sqlite")),
                    &stage.join(folder).join(format!("{sha}.sqlite")),
                    &FileFact { size, sha256: sha },
                    budget,
                )?;
            }
        }
        spud_store::fs::write_private_file_atomic(&stage.join("manifest.json"), &m.encode()?)?;
        verify_files(&stage, &m, budget)?;
        verifier.verify(&stage, &m, budget)?;
        publish(&stage, &final_path, budget)?;
        Ok(final_path)
    })();
    if result.is_err() && files::lexists(&stage).unwrap_or(false) {
        let _ = files::remove_tree(&stage);
    }
    result
}
/// Capture mutable stores under coherent read locks, then derive the manifest
/// from the isolated catalogs. Object identities remain fixed by these copies.
pub fn capture(root: &Path, stage: &Path, operator: Option<&Path>, version: u8, budget: &Budget) -> Result<Manifest> {
    ensure(matches!(version, 2 | 3), "snapshot_version")?;
    files::empty_stage(stage)?;
    let segmented = files::lexists(&root.join("archive-segments"))?;
    let mut names = vec![
        ("queue.sqlite", "main", "events", root.join("queue.sqlite")),
        ("ledger.sqlite", "audit", "entries", root.join("ledger.sqlite")),
        ("archive.sqlite", "cold", "events", root.join("archive.sqlite")),
    ];
    if let Some(path) = operator {
        names.push(("operator.sqlite", "operator", "audit", path.to_path_buf()));
    }
    if segmented {
        files::make_private_dir(&stage.join("archive-segments"))?;
        names.push(("archive-catalog.sqlite", "catalog", "segments", root.join("archive-segments/catalog.sqlite")));
    }
    let mut db = sqlite::open_read(&root.join("queue.sqlite"), budget, "backup_deadline")?;
    for (_, alias, _, path) in names.iter().skip(1) {
        db.attach(&spud_store::DbPath::new(files::absolute(path)?)?, alias, &spud_store::OpenOptions::read_only())?;
    }
    for (_, alias, _, _) in &names {
        ensure(sqlite::journal_mode(&db, alias)? == "delete", "snapshot_requires_delete_journal")?;
    }
    db.execute_batch("BEGIN")?;
    let query = format!(
        "SELECT {}",
        names.iter().map(|(_, a, t, _)| format!("(SELECT count(*) FROM {a}.{t})")).collect::<Vec<_>>().join(",")
    );
    db.query_row(&query, [], |_| Ok(()))?;
    if version == 2 {
        ensure(!sqlite::has_ledger_prefixes(&db, "audit")?, "ledger_prefix_backup_not_supported")?;
    }
    for (n, a, _, _) in &names {
        sqlite::backup_alias(
            &db,
            a,
            &location(stage, n)?,
            limit(n).unwrap_or(0),
            "snapshot_file_limit",
            budget,
            "backup_deadline",
        )?;
    }
    db.execute_batch("ROLLBACK")?;
    db.close()?;
    ensure(files::lexists(&root.join("archive-segments"))? == segmented, "snapshot_archive_activation_race")?;
    let mut facts = BTreeMap::new();
    for (n, _, _, _) in &names {
        let p = location(stage, n)?;
        schema_surface(&p, budget)?;
        let copy = sqlite::open_copy_rw(&p, budget)?;
        copy.execute_batch("VACUUM")?;
        copy.close()?;
        facts.insert((*n).into(), files::copy_checked(&p, None, limit(n).unwrap_or(0), budget, files::SNAPSHOT_COPY)?);
    }
    let mut parts = BTreeMap::new();
    if segmented {
        let cat = sqlite::open_untrusted(&location(stage, "archive-catalog.sqlite")?, budget, "backup_deadline")?;
        let mut st =
            cat.prepare("SELECT sha256,bytes,records,content_digest FROM segments ORDER BY sha256 LIMIT 129")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let h: String = r.get(0)?;
            let part = CasePart { size: positive(r, 1)?, records: positive(r, 2)?, content_digest: r.get(3)? };
            ensure(parts.insert(h, part).is_none(), "snapshot_catalog_integrity")?;
        }
    }
    let audit = sqlite::open_untrusted(&stage.join("ledger.sqlite"), budget, "backup_deadline")?;
    let mut ledger = BTreeMap::new();
    // SQLite resolves these identifiers without regard to ASCII case. Do not
    // silently drop an otherwise present ledger catalog from the manifest.
    if sqlite::schema_rows(&audit, "main")?.iter().any(|(_, n, _)| n.eq_ignore_ascii_case("ledger_parts")) {
        let mut st = audit.prepare(
            "SELECT sha256,bytes,records,first_seq,last_seq,previous,final_hash FROM ledger_parts ORDER BY first_seq LIMIT 129",
        )?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let part = LedgerPart {
                size: positive(r, 1)?,
                records: positive(r, 2)?,
                first_seq: r.get(3)?,
                last_seq: r.get(4)?,
                previous: r.get(5)?,
                final_hash: r.get(6)?,
            };
            ensure(ledger.insert(r.get::<_, String>(0)?, part).is_none(), "snapshot_catalog_integrity")?;
        }
    }
    let m = Manifest {
        schema_version: version,
        created_at: spud_proto::Value::from_f64(budget.wall())
            .ok_or(BackupError::rejected("snapshot_manifest_time"))?,
        files: facts,
        parts,
        ledger_parts: if version == 3 { Some(ledger) } else { None },
    };
    m.validate()?;
    for (folder, objects) in [
        ("archive-segments", m.parts.iter().map(|(h, p)| (h, p.size)).collect::<Vec<_>>()),
        ("ledger-segments", m.ledger_parts.iter().flat_map(|m| m.iter()).map(|(h, p)| (h, p.size)).collect()),
    ] {
        for (sha, size) in objects {
            ensure(
                files::private(&root.join(folder).join(format!("{sha}.sqlite")), false, "segment_permissions")?.len()
                    == size,
                "snapshot_part_size",
            )?;
        }
    }
    Ok(m)
}
pub fn export<W: Write>(
    out: W,
    root: &Path,
    temporary: &Path,
    operator: Option<&Path>,
    version: u8,
    verifier: &dyn SnapshotVerifier,
    budget: &Budget,
) -> Result<Manifest> {
    let stage = files::TempDir::new(Some(temporary), ".export-v2-")?;
    let m = capture(root, stage.path(), operator, version, budget)?;
    verifier.verify_envelope(stage.path(), &m, budget)?;
    let mut gzip = wire::gzip_writer(out);
    {
        let mut tar = wire::TarWriter::new(&mut gzip);
        tar.append_bytes("manifest.json", &m.encode()?, budget)?;
        for (n, f) in &m.files {
            let p = location(stage.path(), n)?;
            append_snapshot_file(&mut tar, n, &p, f, budget)?;
        }
        tar.finish()?;
    }
    gzip.finish()?;
    Ok(m)
}

fn positive(row: &rusqlite::Row<'_>, index: usize) -> Result<u64> {
    let n = sqlite::integer(row, index)?.ok_or(BackupError::rejected("snapshot_catalog_integrity"))?;
    u64::try_from(n).map_err(|_| BackupError::rejected("snapshot_catalog_integrity"))
}
pub(crate) fn cache_lock(parent: &Path) -> Result<spud_store::fs::PrivateAppend> {
    let file = spud_store::fs::open_private_append(&parent.join(".snapshot-cache.lock"))?;
    file.try_lock().map_err(|_| BackupError::rejected("snapshot_cache_busy"))?;
    Ok(file)
}
pub(crate) fn combined_cache_usage(parent: &Path) -> Result<(usize, u64)> {
    let mut count = 0;
    let mut total = 0_u64;
    for folder in [".case-objects", ".ledger-objects"] {
        let path = parent.join(folder);
        if !files::lexists(&path)? {
            continue;
        }
        files::private(&path, true, "segment_permissions")?;
        let mut kind_total = 0_u64;
        for n in files::list_names(&path, 128, "snapshot_cache_limit")? {
            let name = n.to_str().ok_or(BackupError::rejected("snapshot_cache_name"))?;
            ensure(name.strip_suffix(".sqlite").is_some_and(valid_hash), "snapshot_cache_name")?;
            let size = files::private(&path.join(n), false, "segment_permissions")?.len();
            ensure(
                size > 0 && size <= if folder == ".ledger-objects" { 16 * 1024 * 1024 } else { 256 * 1024 * 1024 },
                "snapshot_cache_limit",
            )?;
            kind_total = kind_total.saturating_add(size);
            count += 1;
        }
        if folder == ".ledger-objects" {
            ensure(kind_total <= 2 * 1024 * 1024 * 1024, "snapshot_cache_limit")?;
        }
        total = total.saturating_add(kind_total);
    }
    ensure(count <= 128 && total <= 16 * 1024 * 1024 * 1024, "snapshot_cache_limit")?;
    Ok((count, total))
}

pub fn schema_surface(path: &Path, budget: &Budget) -> Result<()> {
    let db = sqlite::open_untrusted(path, budget, "backup_deadline")?;
    for (kind, name, sql) in sqlite::schema_rows(&db, "main")? {
        ensure(kind == "table" || kind == "index", "snapshot_schema_surface")?;
        match sql {
            None => ensure(kind == "index" && name.starts_with("sqlite_autoindex_"), "snapshot_schema_surface")?,
            Some(sql) => {
                let normalized = sqlite::normalize_sql(&sql).to_ascii_uppercase();
                ensure(
                    ["CREATE TABLE ", "CREATE INDEX ", "CREATE UNIQUE INDEX "]
                        .iter()
                        .any(|s| normalized.starts_with(s)),
                    "snapshot_schema_surface",
                )?;
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {#[test]fn manifest_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(),0..70000)){let _=Manifest::parse(&bytes);}}
}

pub(crate) fn append_snapshot_file<W: Write>(
    tar: &mut wire::TarWriter<W>,
    name: &str,
    path: &Path,
    fact: &FileFact,
    budget: &Budget,
) -> Result<()> {
    struct DigestReader {
        file: spud_store::fs::LeasedFile,
        hash: spud_proto::digest::Sha256Hasher,
    }
    impl Read for DigestReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.file.read(buf)?;
            self.hash.update(buf.get(..n).ok_or_else(|| std::io::Error::other("read_size"))?);
            Ok(n)
        }
    }
    let before = spud_store::fs::check_private_file(path, spud_store::fs::ModeRule::ExactlyOwnerRw)?;
    ensure(before.len() == fact.size, "snapshot_file_integrity")?;
    let mut reader = DigestReader {
        file: spud_store::fs::open_regular_reader(path)?,
        hash: spud_proto::digest::Sha256Hasher::new(),
    };
    ensure(files::signature(&reader.file.metadata()?) == files::signature(&before), "snapshot_file_integrity")?;
    // Preserve validation before emitting this member, then hash the bytes
    // actually emitted as well. Both passes share the same leased descriptor
    // and use a fixed buffer; even multi-GB objects never become a Vec.
    let mut size = 0u64;
    let mut block = [0u8; 65536];
    {
        let mut bounded = (&mut reader).take(fact.size.saturating_add(1));
        loop {
            budget.check("segment_query_deadline")?;
            let n = bounded.read(&mut block)?;
            if n == 0 {
                break;
            }
            size = size.saturating_add(n as u64);
        }
    }
    let checked = std::mem::replace(&mut reader.hash, spud_proto::digest::Sha256Hasher::new());
    ensure(size == fact.size && checked.finish().as_str() == fact.sha256, "snapshot_file_integrity")?;
    std::io::Seek::rewind(&mut reader.file)?;
    tar.append(name, fact.size, &mut reader, budget)?;
    ensure(files::signature(&reader.file.metadata()?) == files::signature(&before), "snapshot_file_integrity")?;
    ensure(reader.hash.finish().as_str() == fact.sha256, "snapshot_file_integrity")
}

#[cfg(test)]
mod streaming_lifetime_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    mod lifetime_probe {
        include!("../../spud-store/tests/support/consumer_lifetimes.rs");
    }

    #[test]
    fn snapshot_tar_stream_holds_reader_through_digest_and_output_errors() {
        for fail in [false, true] {
            let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let path = d.path().join("input.sqlite");
            lifetime_probe::initialize(&path);
            let bytes = std::fs::read(&path).unwrap();
            let fact =
                FileFact { size: bytes.len() as u64, sha256: spud_proto::digest::sha256_hex(&bytes).to_string() };
            let p = path.clone();
            let stream_fact = fact.clone();
            lifetime_probe::boundary(&path, move |ready, close| {
                struct Paused {
                    ready: std::sync::mpsc::Sender<()>,
                    close: std::sync::mpsc::Receiver<()>,
                    fail: bool,
                    paused: bool,
                }
                impl Write for Paused {
                    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                        if !self.paused {
                            self.paused = true;
                            self.ready.send(()).unwrap();
                            self.close.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
                        }
                        if self.fail { Err(std::io::Error::other("injected")) } else { Ok(bytes.len()) }
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }
                let out = Paused { ready, close, fail, paused: false };
                let mut tar = wire::TarWriter::new(out);
                let result = append_snapshot_file(&mut tar, "input.sqlite", &p, &stream_fact, &Budget::default());
                if fail {
                    assert_eq!(result.unwrap_err().code(), "io_error");
                } else {
                    result.unwrap();
                }
            });
            let mut tar = wire::TarWriter::new(Vec::new());
            let bad = FileFact { sha256: "0".repeat(64), ..fact };
            assert_eq!(
                append_snapshot_file(&mut tar, "input.sqlite", &path, &bad, &Budget::default()).unwrap_err().code(),
                "snapshot_file_integrity"
            );
        }
    }
}
