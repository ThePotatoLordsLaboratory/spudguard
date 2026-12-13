//! The backlog summary as a file: project the outbox together with the handset acknowledgements,
//! and write the owner-only JSON file `spud-console` shows at `/notifications/backlog`.
//!
//! - [`project_from_databases`] only reads, so read-only connections do.
//! - [`write_backlog_snapshot_atomic`] writes exactly [`Backlog::canonical`]: the bytes the console
//!   accepts, and nothing it would refuse for size.
//! - Nothing here decides when: the caller owns the clock, the databases, the path and the
//!   interval. On any error it has no new summary, and the file it wrote before is still there.

use crate::backlog::{self, Backlog, MAX_SUMMARY_BYTES};
use crate::error::{NotifyError, Result};
use crate::handset_ack::{VerifiedReceipts, verified_receipts};
use rusqlite::Connection;
use spud_store::StoreError;
use spud_store::fs::write_private_file_atomic;
use std::fs::symlink_metadata;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// Summarize the outbox with the acknowledgements the handset ledger verified.
///
/// `ack_conn` may be `None`, the outbox connection itself, or another database. One without a
/// ledger acknowledges nothing, and gets none. Every verified event the outbox does not have is
/// counted as a refused receipt (`unknown_notification`), so [`crate::probe`] wants a ledger of
/// its own.
///
/// Bounds: [`backlog::MAX_ROWS`], [`backlog::MAX_RECENT`], and at most [`backlog::MAX_CHALLENGES`]
/// receipts. Errors: storage failures of either database; a ledger that cannot be read is not
/// shown as "nothing acknowledged".
pub fn project_from_databases(outbox_conn: &Connection, ack_conn: Option<&Connection>, now: f64) -> Result<Backlog> {
    // Acknowledgements first: the outbox read after them has every record they are about.
    let verified = match ack_conn {
        Some(conn) => verified_receipts(conn)?,
        None => VerifiedReceipts::default(),
    };
    backlog::project(outbox_conn, &verified.to_ack_evidence(), now)
}

/// Absolute, without `..`, and no directory on the way is missing or a symbolic link.
fn checked_path(path: &Path) -> Result<PathBuf> {
    let plain = path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
    let parent = path.parent().filter(|_| path.is_absolute() && plain && path.as_os_str().len() <= 4096);
    let parent = parent.ok_or(NotifyError::rejected("notification_snapshot_path"))?;
    for dir in parent.ancestors() {
        match symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_symlink() => return Err(StoreError::Symlink.into()),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(StoreError::Missing.into()),
            Err(e) => return Err(StoreError::from(e).into()),
        }
    }
    // Without a trailing `/`, which would make the checks that follow look through a link.
    Ok(path.components().collect())
}

/// Replace (or create) the snapshot at `path`: mode 0600, all of it or none of it.
///
/// [`write_private_file_atomic`] does the writing: a fresh `O_EXCL|O_NOFOLLOW` temporary in the
/// same directory, fsync, rename, directory fsync, and no temporary left after an error. It also
/// refuses a directory that is not this user's alone, and a `path` that is a symbolic link, a
/// directory, or a file others can reach.
///
/// Errors: `notification_snapshot_path` (relative, `..`, or no file name),
/// `notification_snapshot_budget` (over [`MAX_SUMMARY_BYTES`]), and the storage codes.
pub fn write_backlog_snapshot_atomic(path: &Path, summary: &Backlog) -> Result<()> {
    let path = checked_path(path)?;
    let text = summary.canonical();
    if text.len() > MAX_SUMMARY_BYTES {
        return Err(NotifyError::rejected("notification_snapshot_budget"));
    }
    Ok(write_private_file_atomic(&path, text.as_bytes())?)
}

#[cfg(test)]
mod tests;
