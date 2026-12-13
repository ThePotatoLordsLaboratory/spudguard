//! The backup posture snapshot: read the recorded evidence, let [`crate::posture`] judge it, and
//! replace the one file the console's `/backups/posture` page shows.
//!
//! [`refresh_posture_snapshot`] does all of it; the parts are public for a caller that wants to look
//! at the report before it is written.
//!
//! Rules:
//! - One bad file stops everything. Evidence that is missing, unsafe, too large, not canonical,
//!   contradictory or unknown is an error, never a file left out: what a left-out file would have
//!   said could be the failure. The last good snapshot then stays as it is, and the console says how
//!   old it is.
//! - Nothing is concluded here. Evidence from several files is put side by side and
//!   [`posture::evaluate`] says what it shows. Two files that disagree about who controls a vault are
//!   refused, so half-answers cannot add up to independent custody.
//! - No archive is opened, and no clock is read: the caller passes the time.
//! - The caller keeps the evidence. A second drill of the same archive replaces the file of the
//!   first; two records of one recovery point are refused.
//!
//! Errors are fixed codes. Besides those of [`crate::posture`] and [`spud_store::StoreError`]:
//!
//! | Code | What is wrong |
//! |---|---|
//! | `posture_path` | not absolute, has `..`, or names no file |
//! | `posture_directory` | a directory that is missing, not ours, not owner-only, or reached through a symlink |
//! | `posture_evidence_missing` | no evidence, or a named file that is not there |
//! | `posture_evidence_limit` | more than [`MAX_EVIDENCE_FILES`] |
//! | `posture_evidence_name` | something in the evidence directory that is not a `.json` file |
//! | `posture_evidence_empty` | a file that names no target |
//! | `posture_evidence_not_canonical` | other bytes than the producer's |
//! | `posture_custody_conflict` | two files disagree about a vault |
//! | `posture_output_is_evidence` | the snapshot would lie among the evidence |
//! | `posture_snapshot_limit` | a report larger than the console reads |

use crate::error::{BackupError, Result, ensure};
use crate::files;
use crate::posture::{
    self, BackupEvidence, BackupPosture, EVIDENCE_SCHEMA, EvaluationClock, MAX_EVIDENCE_BYTES, MAX_POSTURE_BYTES,
    MaxAges, TargetEvidence,
};
use spud_proto::Sha256Hex;
use spud_store::StoreError;
use spud_store::fs::{ModeRule, read_private_file_bounded, write_private_file_atomic};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

#[cfg(test)]
mod tests;

/// Most evidence files in one collection.
pub const MAX_EVIDENCE_FILES: usize = 64;

/// Where the evidence lies: canonical `spudguard.backup-evidence.v1`, owner-only files in
/// owner-only directories.
#[derive(Clone, Copy, Debug)]
pub enum EvidenceSource<'a> {
    /// These files.
    Files(&'a [PathBuf]),
    /// Every file in this directory, which holds nothing but `.json` evidence.
    Directory(&'a Path),
}

impl EvidenceSource<'_> {
    /// The files, in an order that does not depend on the file system.
    fn paths(&self) -> Result<Vec<PathBuf>> {
        let paths = match self {
            Self::Files(paths) => paths.to_vec(),
            Self::Directory(dir) => {
                let dir = owner_only_dir(dir)?;
                let names = files::list_names(dir, MAX_EVIDENCE_FILES, "posture_evidence_limit")?;
                let mut paths = Vec::new();
                for name in names {
                    ensure(Path::new(&name).extension() == Some(OsStr::new("json")), "posture_evidence_name")?;
                    paths.push(dir.join(name));
                }
                paths
            }
        };
        ensure(!paths.is_empty(), "posture_evidence_missing")?;
        ensure(paths.len() <= MAX_EVIDENCE_FILES, "posture_evidence_limit")?;
        Ok(paths)
    }

    /// Would a file at `path` (checked) be read as evidence?
    fn covers(&self, path: &Path) -> Result<bool> {
        match self {
            Self::Files(paths) => {
                for p in *paths {
                    if plain(p)? == path {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Self::Directory(dir) => Ok(Some(plain(dir)?) == path.parent()),
        }
    }
}

// ------------------------------------------------------------------ custody

/// An absolute path without `..`.
fn plain(path: &Path) -> Result<&Path> {
    ensure(path.is_absolute() && !path.components().any(|c| c == Component::ParentDir), "posture_path")?;
    Ok(path)
}

/// Check a directory: an absolute path with no `..` and no symlink in it, ours, and owner-only.
pub fn owner_only_dir(path: &Path) -> Result<&Path> {
    let path = plain(path)?;
    let resolved = files::private(path, true, "posture_directory").and_then(|_| Ok(std::fs::canonicalize(path)?));
    match resolved {
        Ok(resolved) => ensure(resolved == path, "posture_directory")?,
        Err(e) if e.is_not_found() => return Err(BackupError::rejected("posture_directory")),
        Err(e) => return Err(e),
    }
    Ok(path)
}

/// Check the path of a file by its directory ([`owner_only_dir`]). The file need not exist.
pub fn owner_only_member(path: &Path) -> Result<PathBuf> {
    let path = plain(path)?;
    match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) => Ok(owner_only_dir(dir)?.join(name)),
        _ => Err(BackupError::rejected("posture_path")),
    }
}

// --------------------------------------------------------------- collection

/// Read and check one evidence file.
fn read_evidence(path: &Path) -> Result<BackupEvidence> {
    let path = owner_only_member(path)?;
    // No-follow, a regular file of ours, owner-only, one link, and never more than the limit in memory.
    let bytes =
        read_private_file_bounded(&path, MAX_EVIDENCE_BYTES as u64, ModeRule::OwnerOnly).map_err(|e| match e {
            StoreError::Missing => BackupError::rejected("posture_evidence_missing"),
            e => e.into(),
        })?;
    let evidence = BackupEvidence::parse(&bytes)?;
    let canonical = spud_proto::canonical(&evidence).map_err(|e| BackupError::rejected(e.code()))?;
    ensure(canonical.as_bytes() == bytes, "posture_evidence_not_canonical")?;
    ensure(!evidence.targets.is_empty(), "posture_evidence_empty")?;
    Ok(evidence)
}

/// Put what another file says about the same target beside what is known. Nothing is dropped:
/// [`posture::evaluate`] refuses two records of one recovery point.
fn join(known: &mut TargetEvidence, found: TargetEvidence) -> Result<()> {
    for vault in found.vaults {
        match known.vaults.iter().find(|v| v.vault == vault.vault) {
            Some(v) => ensure(*v == vault, "posture_custody_conflict")?,
            None => known.vaults.push(vault),
        }
    }
    known.points.extend(found.points);
    Ok(())
}

/// Read every evidence file, or fail. The result is unjudged.
pub fn collect_evidence(source: EvidenceSource<'_>) -> Result<BackupEvidence> {
    let mut targets: BTreeMap<Sha256Hex, TargetEvidence> = BTreeMap::new();
    for path in source.paths()? {
        for found in read_evidence(&path)?.targets {
            match targets.entry(found.target.clone()) {
                Entry::Vacant(e) => drop(e.insert(found)),
                Entry::Occupied(mut e) => join(e.get_mut(), found)?,
            }
        }
    }
    Ok(BackupEvidence { schema: EVIDENCE_SCHEMA.to_owned(), targets: targets.into_values().collect() })
}

/// Read every evidence file, or fail, and judge the whole at the time given.
pub fn collect_and_evaluate_posture(
    source: EvidenceSource<'_>,
    max_age: MaxAges,
    clock: EvaluationClock,
) -> Result<BackupPosture> {
    posture::evaluate(&collect_evidence(source)?, max_age, clock)
}

// ----------------------------------------------------------------- snapshot

/// Replace the snapshot at `path` with `posture`, in one step: canonical `spudguard.backup-posture.v1`,
/// mode `0600`, in an existing owner-only directory. A reader sees the old file or the new one.
///
/// On an error the old snapshot is untouched, with one exception: if only the last step fails
/// (syncing the directory), the new one is in place and may not survive a power cut.
pub fn write_posture_snapshot_atomic(path: &Path, posture: &BackupPosture) -> Result<()> {
    publish(path, posture.to_canonical_json()?.as_bytes())
}

fn publish(path: &Path, json: &[u8]) -> Result<()> {
    let path = owner_only_member(path)?;
    ensure(json.len() <= MAX_POSTURE_BYTES, "posture_snapshot_limit")?;
    // What a reader will do: nothing it would refuse takes the place of a good snapshot.
    BackupPosture::parse(json)?;
    // Refuses a destination that is a symlink, a directory or not owner-only. Otherwise: a new
    // sibling (`O_EXCL`, no-follow, `0600`), synced, renamed over the destination, and the
    // directory synced; the sibling is removed if any of that fails.
    Ok(write_private_file_atomic(&path, json)?)
}

/// Collect the evidence, judge it and replace the snapshot at `output`; the report, as written.
pub fn refresh_posture_snapshot(
    source: EvidenceSource<'_>,
    output: &Path,
    max_age: MaxAges,
    clock: EvaluationClock,
) -> Result<BackupPosture> {
    // Checked before anything is read: the snapshot must not become, or replace, evidence.
    let output = owner_only_member(output)?;
    ensure(!source.covers(&output)?, "posture_output_is_evidence")?;
    let posture = collect_and_evaluate_posture(source, max_age, clock)?;
    write_posture_snapshot_atomic(&output, &posture)?;
    Ok(posture)
}
