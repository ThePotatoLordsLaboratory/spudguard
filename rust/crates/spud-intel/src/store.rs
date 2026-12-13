//! Snapshot persistence with atomic generation selection.
//!
//! Layout under a private (`0700`, owner-only) root:
//!
//! ```text
//! <root>/<feed_id>/gen-0000000007.manifest   verified manifest bytes
//! <root>/<feed_id>/gen-0000000007.data       verified body bytes
//! <root>/<feed_id>/CURRENT                   "current=7\nprevious=6\n"
//! ```
//!
//! A new generation's files are written first (each atomically); `CURRENT` is then
//! replaced atomically. A crash anywhere before that rename leaves the old selection in
//! force; orphan files are ignored and pruned later. On restart every file is
//! re-verified through the same checks as a fresh offer (digest, admission, parse), so
//! a corrupted or tampered snapshot falls back to the previous generation.
//!
//! All file access goes through `spud_store::fs` (no-follow, owner-only, bounded). This
//! module never opens a network socket and never spawns anything.

use crate::engine::{IntelEngine, OfferOutcome, PrepareOutcome};
use crate::error::{IntelError, Result, codes};
use crate::limits::*;
use spud_store::StoreError;
use spud_store::fs::{
    ModeRule, ReaderDirectory, check_private_dir, check_private_meta, current_uid, ensure_private_dir, inode_of,
    perm_bits, write_private_file_atomic,
};
use std::ffi::OsStr;
use std::fs::Metadata;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// What `lstat` says about a file. The change time is in it because, unlike the modification
/// time, it cannot be set back after an edit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl From<&Metadata> for FileStamp {
    fn from(m: &Metadata) -> Self {
        FileStamp {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

/// Check custody on the directory that will actually be read. The initial lstat keeps the
/// existing error for a final symlink. The descriptor walk also refuses links in ancestors.
pub(crate) fn pin_private_dir(path: &Path) -> std::result::Result<ReaderDirectory, StoreError> {
    let before = check_private_dir(path)?;
    let dir = ReaderDirectory::open_without_links(path)?;
    let opened = dir.metadata()?;
    if inode_of(&before) != inode_of(&opened) || opened.uid() != current_uid() || perm_bits(&opened) & 0o077 != 0 {
        return Err(StoreError::PathChanged);
    }
    Ok(dir)
}

/// A private feed file, with its parent held from the metadata check to the bounded read.
/// SQLite descriptor exclusion stays with spud-store's leased reader.
pub(crate) struct FeedFile<'a> {
    dir: ReaderDirectory,
    name: &'a OsStr,
    pub(crate) stamp: FileStamp,
}

impl<'a> FeedFile<'a> {
    pub(crate) fn inspect(path: &'a Path, limit: u64) -> std::result::Result<Self, StoreError> {
        let dir = pin_private_dir(path.parent().ok_or(StoreError::InvalidPath)?)?;
        let name = path.file_name().ok_or(StoreError::InvalidPath)?;
        let meta = dir.member_lstat(name)?;
        check_private_meta(&meta, ModeRule::OwnerOnly)?;
        if meta.len() > limit {
            return Err(StoreError::TooLarge);
        }
        Ok(Self { dir, name, stamp: FileStamp::from(&meta) })
    }

    pub(crate) fn read(self) -> std::result::Result<Vec<u8>, StoreError> {
        let mut file = self.dir.member(Path::new(self.name))?;
        let verify = |meta: Metadata| {
            check_private_meta(&meta, ModeRule::OwnerOnly)?;
            if FileStamp::from(&meta) != self.stamp {
                return Err(StoreError::PathChanged);
            }
            Ok(())
        };
        verify(file.metadata()?)?;
        let mut bytes = Vec::new();
        file.by_ref().take(self.stamp.len.saturating_add(1)).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != self.stamp.len {
            return Err(StoreError::PathChanged);
        }
        verify(file.metadata()?)?;
        Ok(bytes)
    }
}

fn read_feed_file(path: &Path, limit: u64) -> std::result::Result<Vec<u8>, StoreError> {
    FeedFile::inspect(path, limit)?.read()
}

/// Per-feed restore result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// Feed identifier.
    pub feed_id: String,
    /// Generation now current, if any was restored.
    pub restored: Option<u64>,
    /// The selected generation failed verification and an older one was used.
    pub fell_back: bool,
    /// Codes of generations that failed to restore.
    pub errors: Vec<&'static str>,
}

/// On-disk snapshot store.
#[derive(Clone, Debug)]
pub struct SnapshotStore {
    root: PathBuf,
}

fn gen_name(number: u64, ext: &str) -> String {
    format!("gen-{number:010}.{ext}")
}

// Only the exact generation and temporary file names this store creates may be pruned.
fn generation_number(name: &str) -> Option<u64> {
    let (digits, ext) = name.strip_prefix("gen-")?.split_once('.')?;
    let n = digits.parse::<u64>().ok()?;
    (n != 0 && matches!(ext, "manifest" | "data") && name == gen_name(n, ext)).then_some(n)
}

fn abandoned_write(name: &str) -> bool {
    let Some((base, suffix)) = name.strip_prefix('.').and_then(|n| n.split_once(".tmp-")) else {
        return false;
    };
    let Some((pid, nonce)) = suffix.split_once('-') else { return false };
    (base == "CURRENT" || generation_number(base).is_some())
        && pid.parse::<u32>().is_ok_and(|n| n > 0 && pid == n.to_string())
        && nonce.parse::<u64>().is_ok_and(|n| nonce == n.to_string())
}

fn pointer_text(current: u64, previous: u64) -> String {
    format!("current={current}\nprevious={previous}\n")
}

fn parse_pointer(bytes: &[u8]) -> Result<(u64, u64)> {
    let bad = || IntelError::rejected(codes::STORE_POINTER);
    let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
    let mut lines = text.split('\n');
    let num = |line: Option<&str>, key: &str| -> Result<u64> {
        let v = line.and_then(|l| l.strip_prefix(key)).ok_or_else(bad)?;
        if v.is_empty() || v.len() > 20 || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        v.parse::<u64>().map_err(|_| bad())
    };
    let current = num(lines.next(), "current=")?;
    let previous = num(lines.next(), "previous=")?;
    if lines.next() != Some("") || lines.next().is_some() || previous >= current {
        return Err(bad());
    }
    Ok((current, previous))
}

impl SnapshotStore {
    /// Open (creating if needed) a store root. The root must be a private directory.
    pub fn open(root: &Path) -> Result<Self> {
        crate::bundle_writer::check_path_size(root)?;
        let absolute = if root.is_absolute() {
            root.to_owned()
        } else {
            std::env::current_dir().map_err(StoreError::from)?.join(root)
        };
        let root = crate::bundle_writer::plain_absolute(&absolute)?;
        // Never create a missing store under a linked ancestor.
        match ReaderDirectory::open_without_links(&root) {
            Ok(_) => {}
            Err(StoreError::Missing) => {
                ensure_private_dir(&root)?;
            }
            Err(e) => return Err(e.into()),
        }
        pin_private_dir(&root)?;
        Ok(SnapshotStore { root })
    }

    fn feed_dir(&self, feed_id: &str) -> PathBuf {
        self.root.join(feed_id)
    }

    /// Verify a candidate, write its files, atomically select it, then install it in memory.
    /// If any step fails the previous selection stays in force on disk and in memory.
    pub fn offer_and_persist(
        &self,
        engine: &mut IntelEngine,
        feed_id: &str,
        manifest_bytes: &[u8],
        data: &[u8],
        now: i64,
    ) -> Result<OfferOutcome> {
        let prepared = match engine.prepare(feed_id, manifest_bytes, data, now)? {
            PrepareOutcome::Unchanged => return Ok(OfferOutcome::Unchanged),
            PrepareOutcome::Ready(p) => p,
        };
        let number = prepared.number();
        let old_current = engine.current(feed_id).map_or(0, |g| g.number);
        let dir = self.feed_dir(feed_id);
        pin_private_dir(&self.root)?;
        ensure_private_dir(&dir)?;
        // A fresh engine must restore existing state before it may replace files.
        // Otherwise generation 1 could overwrite the last good body before selection.
        match read_feed_file(&dir.join("CURRENT"), 256) {
            Ok(bytes) => {
                let (current, previous) = parse_pointer(&bytes)?;
                // A stale writer may still hold the selected previous generation. Never let it
                // reuse the current filenames. An exhausted, damaged high pointer may be
                // skipped after fallback, but its number itself must still be left alone.
                if old_current == 0
                    || (old_current != current && old_current != previous)
                    || number == current
                    || number <= previous
                    || (number < current && current < u64::MAX - 1)
                {
                    return Err(IntelError::rejected(codes::STORE_POINTER));
                }
            }
            Err(spud_store::StoreError::Missing) => {}
            Err(e) => return Err(e.into()),
        }
        write_private_file_atomic(&dir.join(gen_name(number, "data")), data)?;
        write_private_file_atomic(&dir.join(gen_name(number, "manifest")), manifest_bytes)?;
        // The atomic selection: until this rename lands, the old generation is still current.
        write_private_file_atomic(&dir.join("CURRENT"), pointer_text(number, old_current).as_bytes())?;
        let records = prepared.records();
        engine.commit(*prepared, now);
        self.prune(&dir, number, old_current);
        Ok(OfferOutcome::Installed { generation: number, records })
    }

    /// Restore every configured feed from disk. Never fails as a whole: per-feed problems
    /// are reported and leave that feed `Missing` or on an older generation.
    pub fn restore_all(&self, engine: &mut IntelEngine, now: i64) -> Vec<RestoreReport> {
        engine.feed_ids().into_iter().map(|id| self.restore_feed(engine, &id, now)).collect()
    }

    fn restore_feed(&self, engine: &mut IntelEngine, feed_id: &str, now: i64) -> RestoreReport {
        let mut report = RestoreReport { feed_id: feed_id.to_owned(), restored: None, fell_back: false, errors: Vec::new() };
        let dir = self.feed_dir(feed_id);
        // The file checks say nothing about the directory: it must be as private as when saving.
        let pointer = pin_private_dir(&self.root).and_then(|_| read_feed_file(&dir.join("CURRENT"), 256));
        let pointer = match pointer {
            Ok(b) => b,
            Err(spud_store::StoreError::Missing) => return report,
            Err(e) => {
                report.errors.push(e.code());
                return report;
            }
        };
        let (current, previous) = match parse_pointer(&pointer) {
            Ok(p) => p,
            Err(e) => {
                report.errors.push(e.code());
                return report;
            }
        };
        // Also when `current` turns out unusable: its files may be beyond replacing, and its number
        // already stands for another snapshot.
        engine.reserve_generation(feed_id, current);
        // Oldest first, so the newest verified generation ends up current.
        let mut order = Vec::new();
        if previous != 0 {
            order.push(previous);
        }
        order.push(current);
        for number in order {
            match self.restore_generation(engine, feed_id, &dir, number, now) {
                Ok(()) => report.restored = Some(number),
                Err(code) => report.errors.push(code),
            }
        }
        report.fell_back = report.restored.is_some_and(|n| n != current);
        if report.fell_back {
            engine.mark_fallback(feed_id);
        }
        report
    }

    fn restore_generation(
        &self,
        engine: &mut IntelEngine,
        feed_id: &str,
        dir: &Path,
        number: u64,
        now: i64,
    ) -> std::result::Result<(), &'static str> {
        let manifest = read_feed_file(&dir.join(gen_name(number, "manifest")), MAX_MANIFEST_BYTES as u64)
            .map_err(|e| e.code())?;
        let max_bytes = engine.body_limit(feed_id).ok_or(codes::UNKNOWN_FEED)?;
        let data = read_feed_file(&dir.join(gen_name(number, "data")), max_bytes).map_err(|e| e.code())?;
        engine.restore(feed_id, number, &manifest, &data, now).map_err(|e| e.code())
    }

    /// Best-effort removal of generation files other than the two selected ones, and of temporary
    /// files a crashed write left behind (`.<name>.tmp-...`).
    fn prune(&self, dir: &Path, keep_a: u64, keep_b: u64) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if abandoned_write(name) || generation_number(name).is_some_and(|n| n != keep_a && n != keep_b) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}
