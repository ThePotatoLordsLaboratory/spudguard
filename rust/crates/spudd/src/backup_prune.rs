//! Remove old live-backup snapshots while keeping the content-addressed object store.
use crate::{
    Error, Result,
    live_backup::{guard_destination, read_last_backup, read_publish_order, verify_snapshot, SNAPSHOTS_DIR, OBJECTS_DIR},
};
use serde::Serialize;
use spud_backup::files;
use std::{
    collections::BTreeMap,
    fs,
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime},
};

const SNAPSHOT_PREFIX: &str = "snap-";
const STAGING_PREFIX: &str = ".staging-";
const STAGING_MAX_AGE: Duration = Duration::from_secs(86_400);

#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PruneReport {
    pub kept: Vec<String>,
    pub removed: Vec<String>,
    pub bytes_freed: u64,
    pub skipped: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staging_removed: Option<Vec<String>>,
}

fn plain_absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(Error::new("backup_absolute_path_required"));
    }
    Ok(())
}

fn snapshot_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    if name.starts_with(SNAPSHOT_PREFIX) && !name.contains('/') {
        Some(name.to_owned())
    } else {
        None
    }
}

fn dir_size(path: &Path) -> Result<u64> {
    let mut total = 0u64;
    if !path.is_dir() {
        return Ok(0);
    }
    let mut stack = vec![path.to_path_buf()];
    while let Some(here) = stack.pop() {
        let entries = fs::read_dir(&here).map_err(|_| Error::new("backup_io_failure"))?;
        for entry in entries {
            let entry = entry.map_err(|_| Error::new("backup_io_failure"))?;
            let meta = entry.metadata().map_err(|_| Error::new("backup_io_failure"))?;
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

fn list_snapshots(snapshots: &Path) -> Result<Vec<PathBuf>> {
    let mut names = Vec::new();
    if !snapshots.is_dir() {
        return Ok(names);
    }
    for entry in fs::read_dir(snapshots).map_err(|_| Error::new("backup_io_failure"))? {
        let entry = entry.map_err(|_| Error::new("backup_io_failure"))?;
        let path = entry.path();
        let meta = entry.metadata().map_err(|_| Error::new("backup_io_failure"))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        if snapshot_name(&path).is_some() {
            names.push(path);
        }
    }
    names.sort_by(|a, b| {
        let na = a.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let nb = b.file_name().and_then(|n| n.to_str()).unwrap_or("");
        na.cmp(nb)
    });
    Ok(names)
}

fn staging_older_than(path: &Path, now: SystemTime) -> Result<bool> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::new("backup_io_failure"))?;
    if meta.file_type().is_symlink() {
        return Ok(false);
    }
    let modified = meta.modified().unwrap_or(now);
    Ok(now.duration_since(modified).unwrap_or(Duration::ZERO) >= STAGING_MAX_AGE)
}

/// `list` (sorted by name) in the order the snapshots were published, oldest first, and the newest:
/// names the destination's order file does not hold (written before it existed) come first, by
/// name; then the file's order. The newest is the snapshot the last finished backup named, when it
/// is there, else the last of that order. Neither depends on the clock, which names snapshots.
fn publish_order(out: &Path, list: Vec<PathBuf>) -> (Vec<PathBuf>, Option<PathBuf>) {
    let order: BTreeMap<String, usize> =
        read_publish_order(out).unwrap_or_default().into_iter().enumerate().map(|(i, n)| (n, i)).collect();
    let mut list = list;
    // A stable sort keeps the name order among the names the file does not hold.
    list.sort_by_key(|p| snapshot_name(p).and_then(|n| order.get(&n).copied()).map_or((0, 0), |i| (1, i)));
    let marked = read_last_backup(out).map(|last| last.snapshot);
    let newest = marked
        .and_then(|name| list.iter().find(|p| snapshot_name(p).as_deref() == Some(name.as_str())).cloned())
        .or_else(|| list.last().cloned());
    (list, newest)
}

/// Report or remove snapshots beyond the newest `keep` entries, by the order they were published
/// ([`publish_order`]); the newest is never removed.
pub fn prune_backups(out: &Path, keep: u32, apply: bool, now: SystemTime) -> Result<PruneReport> {
    plain_absolute(out)?;
    if !(2..=1000).contains(&keep) {
        return Err(Error::new("prune_keep_range"));
    }
    spud_store::fs::check_private_dir(out)?;
    let _guard = guard_destination(out)?;
    let snapshots = out.join(SNAPSHOTS_DIR);
    let objects = out.join(OBJECTS_DIR);
    let mut skipped = BTreeMap::new();
    if objects.is_dir() {
        skipped.insert("objects".into(), "never_pruned_in_this_version".into());
    }
    let mut staging_removed = Vec::new();
    if snapshots.is_dir() {
        for entry in fs::read_dir(&snapshots).map_err(|_| Error::new("backup_io_failure"))? {
            let entry = entry.map_err(|_| Error::new("backup_io_failure"))?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(Error::new("backup_io_failure"))?;
            if !name.starts_with(STAGING_PREFIX) {
                continue;
            }
            let path = entry.path();
            let meta = entry.metadata().map_err(|_| Error::new("backup_io_failure"))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if staging_older_than(&path, now)? {
                skipped.insert(name.to_owned(), "staging_older_than_one_day".into());
                if apply {
                    files::remove_tree(&path).map_err(|e| Error::new(e.code()))?;
                    staging_removed.push(name.to_owned());
                }
            } else if !apply {
                skipped.insert(name.to_owned(), "staging_too_new".into());
            }
        }
    }
    let list = list_snapshots(&snapshots)?;
    if list.is_empty() {
        return Ok(PruneReport {
            kept: Vec::new(),
            removed: Vec::new(),
            bytes_freed: 0,
            skipped,
            staging_removed: if staging_removed.is_empty() { None } else { Some(staging_removed) },
        });
    }
    let (list, newest) = publish_order(out, list);
    let newest = newest.ok_or(Error::new("backup_snapshot_path"))?;
    if verify_snapshot(&newest, false).is_err() {
        skipped.insert(
            newest.file_name().and_then(|n| n.to_str()).unwrap_or("newest").into(),
            "newest_snapshot_failed_verify".into(),
        );
        let kept: Vec<_> = list.iter().filter_map(|p| snapshot_name(p)).collect();
        return Ok(PruneReport {
            kept,
            removed: Vec::new(),
            bytes_freed: 0,
            skipped,
            staging_removed: if staging_removed.is_empty() { None } else { Some(staging_removed) },
        });
    }
    let keep_n = usize::try_from(keep).map_err(|_| Error::new("prune_keep_range"))?;
    let excess = list.len().saturating_sub(keep_n);
    // The newest is never a candidate, wherever it falls in the order.
    let (list, newest_last): (Vec<PathBuf>, Vec<PathBuf>) = list.into_iter().partition(|p| *p != newest);
    let list: Vec<PathBuf> = list.into_iter().chain(newest_last).collect();
    let mut removed = Vec::new();
    let mut bytes_freed = 0u64;
    if excess > 0 {
        for path in list.iter().take(excess) {
            let name = snapshot_name(path).ok_or(Error::new("backup_snapshot_path"))?;
            if apply {
                bytes_freed = bytes_freed.saturating_add(dir_size(path)?);
                files::remove_tree(path).map_err(|e| Error::new(e.code()))?;
            }
            removed.push(name);
        }
    }
    let kept: Vec<_> = list.iter().skip(excess).filter_map(|p| snapshot_name(p)).collect();
    // Names that do not match stay on disk and are not listed.
    Ok(PruneReport {
        kept,
        removed,
        bytes_freed,
        skipped,
        staging_removed: if staging_removed.is_empty() { None } else { Some(staging_removed) },
    })
}

pub fn wall_now() -> SystemTime {
    SystemTime::now()
}
