//! Offline posture check the owner turns on: two more keys of `[intel]`, nothing unless set.
//!
//! ```toml
//! [intel]
//! posture_pack = "/srv/example/intel/posture-pack.json"          # what the host should look like
//! posture_snapshot = "/srv/example/intel/posture-snapshot.json"  # what an export saw it look like
//! ```
//!
//! **Off is as before.** Without the keys nothing is read. With them the running manager does
//! nothing either: this module is called by whoever wants the comparison, once, and reads the two
//! files then. Nothing is probed and nothing is fetched.
//!
//! **Advice only.** [`evaluate_offline`] gives back the library's [`PostureReport`], which carries
//! [`Authority::None`](spud_intel::context::Authority::None). It opens no store of the manager, and
//! no rule, verdict, case or action reads what it gives.
//!
//! **The files.** Both must be regular files of the manager's own account with no access for
//! anyone else (`0600`), not linked twice, in a directory of that account nobody else can enter
//! (`0700`), and are opened without following a link. One that fails custody, size or content is
//! refused and there is no report at all. A pack or snapshot that is merely old is not refused:
//! the report says `stale` or `expired`, and never `pass`.
//!
//! **Secrets.** A file that looks as if it carries one is refused whole
//! ([`IntelError::SecretBearing`]). An error here names the key and a fixed code, never a path and
//! never a word of a file.
//!
//! **The report on disk.** [`write_posture_snapshot_atomic`] writes the report's canonical
//! `spudguard.posture-pack.v1` JSON, `0600`, into a private directory that is already there.
use crate::opt_in_intel::{IntelSection, read};
use spud_intel::IntelError;
use spud_intel::limits::{MAX_PACK_BYTES, MAX_PACK_REPORT_BYTES, MAX_PACK_SNAPSHOT_BYTES};
use spud_intel::posture_pack::{HostSnapshot, PosturePack, PostureReport};
use spud_store::fs::write_private_file_atomic;
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Which of the two files an error is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostureInput {
    /// `posture_pack`.
    Pack,
    /// `posture_snapshot`.
    Snapshot,
}

impl PostureInput {
    /// Its key in `[intel]`.
    pub const fn key(self) -> &'static str {
        match self {
            PostureInput::Pack => "posture_pack",
            PostureInput::Snapshot => "posture_snapshot",
        }
    }
}

impl fmt::Display for PostureInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// Why there is no report. Fixed words only: never a path, never a word of a file.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PostureError {
    /// One key is set and this one is not.
    #[error("intel.{0}: not_configured")]
    NotConfigured(PostureInput),
    /// The section itself is not valid (one that did not come from a site file).
    #[error("intel_section_invalid")]
    Section,
    /// The file could not be read as a private file.
    #[error("intel.{0}: {1}")]
    Custody(PostureInput, &'static str),
    /// The file was read and refused, for example as [`IntelError::SecretBearing`].
    #[error("intel.{0}: {1}")]
    Refused(PostureInput, IntelError),
    /// The two files cannot be compared, or the report cannot be written out.
    #[error("{0}")]
    Report(IntelError),
    /// The report could not be put where it was asked for.
    #[error("posture_output: {0}")]
    Output(&'static str),
}

impl PostureError {
    /// Stable, log-safe code, without the key.
    pub fn code(&self) -> &'static str {
        match self {
            PostureError::NotConfigured(_) => "not_configured",
            PostureError::Section => "intel_section_invalid",
            PostureError::Custody(_, code) | PostureError::Output(code) => code,
            PostureError::Refused(_, e) | PostureError::Report(e) => e.code(),
        }
    }
}

impl From<PostureError> for crate::Error {
    fn from(e: PostureError) -> Self {
        crate::Error::new(e.code())
    }
}

/// The owner's pack and the host snapshot it is compared with, held in memory.
#[derive(Debug)]
pub struct OfflinePosture {
    pack: PosturePack,
    snapshot: HostSnapshot,
}

impl OfflinePosture {
    /// Read both files the section names. `None`, and nothing read, when it names neither.
    pub fn open(section: &IntelSection) -> Result<Option<Self>, PostureError> {
        if !section.posture_configured() {
            return Ok(None);
        }
        // Checked again here: a section need not come from the site file.
        section.validate().map_err(|_| PostureError::Section)?;
        let named = |path: &Option<PathBuf>, input| path.clone().ok_or(PostureError::NotConfigured(input));
        let pack = named(&section.posture_pack, PostureInput::Pack)?;
        let snapshot = named(&section.posture_snapshot, PostureInput::Snapshot)?;
        Ok(Some(Self {
            pack: load(PostureInput::Pack, &pack, MAX_PACK_BYTES, PosturePack::parse)?,
            snapshot: load(PostureInput::Snapshot, &snapshot, MAX_PACK_SNAPSHOT_BYTES, HostSnapshot::parse)?,
        }))
    }

    /// Compare the two. `now` is seconds since the epoch; old evidence makes a report that says it
    /// is old, evidence dated in the future or of another host makes none.
    pub fn evaluate(&self, now: i64) -> Result<PostureReport, PostureError> {
        self.pack.evaluate(&self.snapshot, now).map_err(PostureError::Report)
    }
}

/// Read both files and compare them: the whole offline check. `None` when neither key is set.
pub fn evaluate_offline(section: &IntelSection, now: i64) -> Result<Option<PostureReport>, PostureError> {
    OfflinePosture::open(section)?.map(|posture| posture.evaluate(now)).transpose()
}

fn load<T>(
    input: PostureInput,
    path: &Path,
    max: usize,
    parse: fn(&[u8]) -> spud_intel::Result<T>,
) -> Result<T, PostureError> {
    let bytes = read(path, max).map_err(|code| PostureError::Custody(input, code))?;
    parse(&bytes).map_err(|e| PostureError::Refused(input, e))
}

/// Write `report` to `path` as canonical JSON, `0600`, replacing an older report in one step; a
/// reader sees the old one or the new one. The directory must be there and be private (`0700`).
/// A file already at `path` that is not itself such a report is left alone and refused, so that a
/// mistyped path can never cost the pack, the snapshot or the manager's own state.
pub fn write_posture_snapshot_atomic(path: &Path, report: &PostureReport) -> Result<(), PostureError> {
    path_form(path).map_err(PostureError::Output)?;
    let bytes = report.to_canonical_json().map_err(PostureError::Report)?;
    // What cannot be read back (a hand-made report that contradicts itself) is not written.
    PostureReport::parse(&bytes).map_err(PostureError::Report)?;
    match read(path, MAX_PACK_REPORT_BYTES) {
        Ok(old) if PostureReport::parse(&old).is_ok() => {}
        Ok(_) | Err("file_too_large") => return Err(PostureError::Output("posture_output_not_a_report")),
        Err(MISSING) => {}
        Err(code) => return Err(PostureError::Output(code)),
    }
    write_private_file_atomic(path, &bytes).map_err(|e| PostureError::Output(e.code()))
}

/// What [`read`] says of a file that is not there.
const MISSING: &str = "db_missing";

/// The form of a path: absolute, bounded, naming a file, nothing to climb out of.
pub(crate) fn path_form(path: &Path) -> Result<(), &'static str> {
    if !path.is_absolute() || path.as_os_str().len() > crate::opt_in_intel::MAX_PATH_BYTES {
        return Err("absolute_path_required");
    }
    if path.components().any(|c| !matches!(c, Component::RootDir | Component::Normal(_))) {
        return Err("parent_directory_refused");
    }
    if path.file_name().is_none() {
        return Err("file_name_required");
    }
    Ok(())
}
