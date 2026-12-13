//! Reports as files: an owner-only `0600` JSON file for a retrospective report
//! ([`crate::retrospective`]) or a custody audit ([`crate::custody_audit`]), replaced whole, and
//! the bounded readers of both. `spud-console` shows these files.
//!
//! - **Where.** The path must be absolute and without `..`. Its directory must exist and be a real
//!   directory (not a symbolic link) that is this user's alone (no group or other permission).
//! - **What is replaced.** Nothing, or an owner-only regular file with one link. A symbolic link, a
//!   directory, or a file others can reach is refused, not replaced.
//! - **Not beside a store.** A writer takes the directories it must stay out of (`forbidden_dirs`:
//!   the stores' and the archive segments') and refuses to write in or below one. They are compared
//!   by what they are, not by how they are spelled. A directory that cannot be checked (missing,
//!   relative, or not a directory) refuses the write, so list only those that exist.
//! - **What is written.** Only what the reader here would take back: a report that contradicts
//!   itself, or is over the reader's bounds, writes nothing.
//! - **On any error** there is no new file and no temporary, and the one from before is still there.
//!
//! [`spud_store::fs`] does the file work, so the crate's lock rule holds. Nothing here decides
//! when: the caller owns the interval, the connections and the paths.

use crate::custody_audit::{self, CustodyReport};
use crate::error::Result;
use crate::retrospective::{self, RetrospectiveReport, RetrospectiveRequest};
use crate::sql::reject;
use rusqlite::Connection;
use spud_proto::strict::{self, Limits};
use spud_proto::{Value, canonical, digest};
use spud_store::StoreError;
use spud_store::fs::{self as sfs, ModeRule};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Largest retrospective snapshot, as `spud-console` reads it.
pub const MAX_RETROSPECTIVE_BYTES: usize = 2 * 1024 * 1024;

/// What `spud-console`'s `retrospective_view` parses: a snapshot over one of these would be a file
/// it refuses whole.
const RETROSPECTIVE_LIMITS: Limits = Limits {
    max_bytes: MAX_RETROSPECTIVE_BYTES,
    max_depth: 8,
    max_string_bytes: 8192,
    max_container_items: 1024,
    max_total_values: 65_536,
    allow_floats: true,
};

/// Check a snapshot's path and directory; the path to use, its directory resolved.
fn checked_path(path: &Path) -> Result<PathBuf> {
    let plain = path.is_absolute() && path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
    let (true, Some(parent), Some(name)) = (plain, path.parent(), path.file_name()) else {
        return Err(reject("snapshot_path"));
    };
    sfs::check_private_dir(parent)?;
    // From here on one spelling, so what is checked is what is used.
    Ok(fs::canonicalize(parent)?.join(name))
}

/// [`checked_path`], and not in or below one of `forbidden_dirs`.
fn checked_output(path: &Path, forbidden_dirs: &[&Path]) -> Result<PathBuf> {
    let path = checked_path(path)?;
    let mut forbidden = BTreeSet::new();
    for dir in forbidden_dirs {
        match fs::metadata(dir) {
            Ok(meta) if dir.is_absolute() && meta.is_dir() => forbidden.insert(sfs::inode_of(&meta)),
            _ => return Err(reject("snapshot_forbidden_directory_unchecked")),
        };
    }
    for dir in path.ancestors().skip(1) {
        if forbidden.contains(&sfs::inode_of(&fs::metadata(dir)?)) {
            return Err(reject("snapshot_in_forbidden_directory"));
        }
    }
    Ok(path)
}

/// Canonical, within the console's bounds, and the report its own digest says it is.
fn check_retrospective(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_RETROSPECTIVE_BYTES {
        return Err(StoreError::TooLarge.into());
    }
    let value = strict::parse(bytes, &RETROSPECTIVE_LIMITS)?;
    if canonical::to_vec(&value) != bytes {
        return Err(reject("retrospective_snapshot_not_canonical"));
    }
    let malformed = || reject("retrospective_snapshot_malformed");
    let Value::Object(map) = &value else { return Err(malformed()) };
    let text = |key: &str| map.get(key).and_then(Value::as_str);
    if text("schema") != Some(retrospective::SCHEMA)
        || text("statement") != Some(retrospective::STATEMENT)
        || text("execution") != Some("none")
        || text("report_digest") != Some(digest::digest_excluding(map, "report_digest").as_str())
    {
        return Err(malformed());
    }
    Ok(())
}

/// Replace (or create) the retrospective snapshot at `path`; its size in bytes. See the module
/// notes for what is refused.
///
/// The report must carry its own digest, as [`retrospective::link_from_store`] leaves it. A stored
/// text longer than the console reads (8 KiB, such as a very long review reason) is `json_budget`.
pub fn write_retrospective_snapshot_atomic(
    path: &Path,
    report: &RetrospectiveReport,
    forbidden_dirs: &[&Path],
) -> Result<usize> {
    let path = checked_output(path, forbidden_dirs)?;
    let bytes = canonical::to_vec_serialize(report).map_err(|_| reject("retrospective_snapshot_malformed"))?;
    check_retrospective(&bytes)?;
    sfs::write_private_file_atomic(&path, &bytes)?;
    Ok(bytes.len())
}

/// Read a retrospective snapshot: the canonical bytes, whose schema and digest were checked. It
/// is not a full check of the report; the console makes its own.
pub fn read_retrospective_snapshot_bytes_bounded(path: &Path) -> Result<Vec<u8>> {
    let path = checked_path(path)?;
    let bytes = sfs::read_private_file_bounded(&path, MAX_RETROSPECTIVE_BYTES as u64, ModeRule::OwnerOnly)?;
    check_retrospective(&bytes)?;
    Ok(bytes)
}

/// Link the requested cases of a hot work queue and write the report at `output_path`.
///
/// `conn` must be query-only (`store_not_read_only` otherwise); the store is only read. The
/// output must not be in the directory of the store itself, whether or not `forbidden_dirs`
/// names it; a directory below that one is refused only if named.
pub fn export_retrospective_from_store(
    conn: &Connection,
    req: &RetrospectiveRequest,
    output_path: &Path,
    forbidden_dirs: &[&Path],
) -> Result<RetrospectiveReport> {
    let output = checked_output(output_path, forbidden_dirs)?;
    let store = conn.path().map(Path::new).filter(|p| p.is_absolute()).and_then(Path::parent);
    if let (Some(store), Some(dir)) = (store, output.parent())
        && sfs::inode_of(&fs::metadata(store)?) == sfs::inode_of(&fs::metadata(dir)?)
    {
        return Err(reject("snapshot_in_forbidden_directory"));
    }
    let report = retrospective::link_from_store(conn, req)?;
    write_retrospective_snapshot_atomic(output_path, &report, forbidden_dirs)?;
    Ok(report)
}

/// Replace (or create) the custody audit snapshot at `path`; its size in bytes. See the module
/// notes for what is refused. Anomalies, incomplete cases and an unfinished scan are written as
/// they are; only a report [`custody_audit::parse`] would not take back is refused.
pub fn write_custody_audit_snapshot_atomic(
    path: &Path,
    report: &CustodyReport,
    forbidden_dirs: &[&Path],
) -> Result<usize> {
    let path = checked_output(path, forbidden_dirs)?;
    let text = report.to_canonical_json()?;
    custody_audit::parse(text.as_bytes())?;
    sfs::write_private_file_atomic(&path, text.as_bytes())?;
    Ok(text.len())
}

/// Read a custody audit snapshot, strictly ([`custody_audit::parse`]).
pub fn read_custody_audit_snapshot_bounded(path: &Path) -> Result<CustodyReport> {
    let path = checked_path(path)?;
    let max = custody_audit::MAX_REPORT_BYTES as u64;
    custody_audit::parse(&sfs::read_private_file_bounded(&path, max, ModeRule::OwnerOnly)?)
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
