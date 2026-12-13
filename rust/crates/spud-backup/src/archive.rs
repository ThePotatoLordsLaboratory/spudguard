//! Networkless v1 restore into independent inodes. Incremental v2/v3 publication
//! requires a separately wired sealed-object verifier and is explicitly refused
//! by the v1 receiver rather than silently losing referenced objects.
use crate::{
    budget::Budget,
    bundle,
    error::{Result, ensure},
    files, verify,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
};
pub fn restore_snapshot(snapshot: &Path, parent: &Path, name: &str, budget: &Budget) -> Result<PathBuf> {
    let final_path = bundle::destination(parent, name)?;
    files::private_root(snapshot, "snapshot_permissions")?;
    // Never stage or publish inside the snapshot being restored.
    files::ensure_outside(parent, snapshot, "restore_destination_inside_snapshot")?;
    let names = member_names(snapshot)?;
    let stage = files::mkdtemp(parent, ".restore-stage-")?;
    let result = (|| {
        let actual = copy_members(snapshot, names, &stage, budget)?;
        verify::snapshot(&stage, actual.contains_key("operator.sqlite"), budget)?;
        files::fsync_directory(&stage)?;
        files::publish_before_deadline(&stage, &final_path, budget, "backup_validation_deadline")?;
        files::fsync_directory(parent)?;
        Ok(final_path)
    })();
    if result.is_err() && files::lexists(&stage).unwrap_or(false) {
        let _ = files::remove_tree(&stage);
    }
    result
}

/// The snapshot's member names, refusing an incomplete one before any byte is written.
pub(crate) fn member_names(snapshot: &Path) -> Result<BTreeSet<OsString>> {
    let names = files::list_names(snapshot, 5, "snapshot_member")?;
    ensure(
        bundle::REQUIRED.iter().all(|n| names.contains(std::ffi::OsStr::new(n))),
        "missing_bundle_member",
    )?;
    Ok(names)
}

/// Copy the members into `stage` and check them against the manifest. No database is opened.
pub(crate) fn copy_members(
    snapshot: &Path,
    names: BTreeSet<OsString>,
    stage: &Path,
    budget: &Budget,
) -> Result<BTreeMap<String, files::FileFact>> {
    let mut actual = BTreeMap::new();
    for name in names {
        let n = name.to_str().ok_or(crate::BackupError::rejected("snapshot_member"))?;
        let limit = bundle::limit(n).ok_or(crate::BackupError::rejected("snapshot_member"))?;
        let mut out = files::create_new_private(&stage.join(n))?;
        let fact = files::copy_checked(&snapshot.join(n), Some(&mut out), limit, budget, files::SNAPSHOT_COPY)?;
        out.sync_all()?;
        if n != "manifest.json" {
            actual.insert(n.to_owned(), fact);
        }
    }
    let manifest = spud_store::fs::read_private_file_bounded(
        &stage.join("manifest.json"),
        65536,
        spud_store::fs::ModeRule::ExactlyOwnerRw,
    )?;
    bundle::manifest(&manifest, &actual)?;
    Ok(actual)
}
