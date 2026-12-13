//! Disposable restore drill: restore one v1 archive into a directory made to be thrown away, check
//! what came out, and hand the result to [`crate::posture`] as evidence.
//!
//! [`run_disposable_restore_drill`], in order:
//! 1. Check the target by name. It must be absent, or an empty `0700` directory of ours; never a
//!    symlink, and never inside the source. A refusal creates and changes nothing.
//! 2. Hash the source. If it is not the archive the job recorded, the drill has failed: nothing is
//!    restored.
//! 3. Integrity: restore the members and compare each with the manifest, as received and again as
//!    read back from the target.
//! 4. Application: every database passes SQLite's `integrity_check` and SpudGuard's own checks
//!    (case digests, ledger and audit chains), and holds the expected tables and rows.
//! 5. Hash the source again: it must be unchanged.
//! 6. Remove everything restored, unless the caller asked to inspect it.
//!
//! `Ok` means the drill reached a conclusion, good **or bad**: a [`DrillReport`] of a damaged archive
//! is evidence of failure and has to be recorded. `Err` means it reached none (target refused, source
//! unreadable or changed meanwhile, deadline, I/O, incomplete teardown): there is no evidence, and
//! nothing restored is left unless removing it is what failed.
//!
//! What a report does not say:
//! - Only the files named in the source are covered, as the SHA-256 the caller recorded: of a bundle,
//!   the file; of a snapshot directory, its `manifest.json`, which pins every other member.
//! - The vault, the job's outcome, the hold and the verifier's independence are the caller's
//!   statements ([`RecordedRun`]). Each is `unknown` until stated, and no result of a drill makes a
//!   vault independent.
//! - Removing is unlinking, not wiping. A killed process leaves its target behind, and the next drill
//!   refuses that target.
//!
//! The source is only ever read: no-follow, read-only, and never opened as a database.

use crate::budget::Budget;
use crate::error::{BackupError, Result, ensure};
use crate::files::{self, FileFact, Signature};
use crate::posture::{
    Answer, BackupEvidence, EVIDENCE_SCHEMA, Hold, MAX_TIME_S, Outcome, PointEvidence, RestoreEvidence, TargetEvidence,
    VaultEvidence, VerificationEvidence,
};
use crate::{archive, bundle, sqlite, verify};
use rusqlite::ErrorCode;
use spud_proto::Sha256Hex;
use spud_store::StoreError;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// Most [`ExpectedTable`] entries in one request.
pub const MAX_EXPECTED_TABLES: usize = 64;
/// Where the restored files lie inside the target.
pub const RESTORED: &str = "restored";
const MANIFEST: &str = "manifest.json";
const DEADLINE: &str = "backup_validation_deadline";

/// Tables every v1 member holds.
const TABLES: [(&str, &str); 6] = [
    ("queue.sqlite", "events"),
    ("queue.sqlite", "archived_events"),
    ("ledger.sqlite", "entries"),
    ("archive.sqlite", "events"),
    ("operator.sqlite", "audit"),
    ("operator.sqlite", "cases"),
];

/// The archive to restore. Its directory and files must be owner-only.
#[derive(Clone, Copy, Debug)]
pub enum DrillSource<'a> {
    /// An exported v1 bundle (one gzip file).
    Bundle(&'a Path),
    /// A received v1 snapshot (a directory).
    Snapshot(&'a Path),
}

/// What happens to the restored files of a drill that reached a conclusion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Teardown {
    #[default]
    Dispose,
    /// Keep them in the target; the caller removes them.
    KeepForInspection,
}

/// A table the restored archive must hold, and the fewest rows it may have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedTable {
    /// Such as `ledger.sqlite`. Expecting it makes it required.
    pub member: String,
    pub table: String,
    pub min_rows: u32,
}

/// What to check, besides what every v1 archive must be.
#[derive(Clone, Debug)]
pub struct DrillRequest {
    /// The archive's digest, as the backup job recorded it.
    pub archive: Sha256Hex,
    /// The budget's clock is known to be right. If not, the evidence carries no time.
    pub clock_qualified: bool,
    pub teardown: Teardown,
    pub expected_tables: Vec<ExpectedTable>,
}

impl DrillRequest {
    /// The archive, an unqualified clock, disposal, no further expectations.
    pub fn new(archive: Sha256Hex) -> Self {
        Self { archive, clock_qualified: false, teardown: Teardown::default(), expected_tables: Vec::new() }
    }

    fn check(&self) -> Result<()> {
        ensure(!self.archive.is_zero(), "drill_archive_digest")?;
        ensure(self.expected_tables.len() <= MAX_EXPECTED_TABLES, "drill_expectation")?;
        for e in &self.expected_tables {
            // The name becomes part of a statement.
            let plain = e.table.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            ensure(plain && (1..=64).contains(&e.table.len()), "drill_expectation")?;
            ensure(e.member != MANIFEST && bundle::limit(&e.member).is_some(), "drill_expectation")?;
        }
        Ok(())
    }
}

/// What a drill found. Only [`run_disposable_restore_drill`] makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillReport {
    archive: Sha256Hex,
    at: Option<i64>,
    integrity: Outcome,
    application: Outcome,
    failure: Option<&'static str>,
    files: BTreeMap<String, FileFact>,
    kept: Option<PathBuf>,
}

impl DrillReport {
    /// The archive this is about.
    pub fn archive(&self) -> &Sha256Hex {
        &self.archive
    }

    /// When the drill began (unix seconds); `None` without a qualified clock.
    pub fn drilled_at(&self) -> Option<i64> {
        self.at
    }

    /// The archive is the recorded one, and all its members came out as its manifest says.
    pub fn integrity_check_passed(&self) -> bool {
        self.integrity == Outcome::Passed
    }

    /// The restored databases are sound and hold what they should. Never true on its own.
    pub fn application_check_passed(&self) -> bool {
        self.application == Outcome::Passed
    }

    /// Why a check failed: a stable code, safe to log.
    pub fn failure(&self) -> Option<&'static str> {
        self.failure
    }

    /// The restored members, if integrity passed.
    pub fn files(&self) -> &BTreeMap<String, FileFact> {
        &self.files
    }

    /// Where the restored files still are; `None` when there are none.
    pub fn kept(&self) -> Option<&Path> {
        self.kept.as_deref()
    }

    /// The evidence of this drill, together with what the caller states about the run it was of.
    pub fn to_recovery_point(&self, run: &RecordedRun) -> Result<RecoveryPoint> {
        let evidence = BackupEvidence {
            schema: EVIDENCE_SCHEMA.to_owned(),
            targets: vec![TargetEvidence {
                target: run.target.clone(),
                vaults: vec![run.vault.clone()],
                points: vec![PointEvidence {
                    vault: run.vault.vault.clone(),
                    archive: Some(self.archive.clone()),
                    outcome: run.outcome,
                    written_at: run.written_at,
                    hold: run.hold,
                    verification: Some(VerificationEvidence {
                        archive: self.archive.clone(),
                        independent: run.independent_verifier,
                        outcome: self.integrity,
                        at: self.at,
                    }),
                    restore: Some(RestoreEvidence {
                        archive: self.archive.clone(),
                        disposable: Answer::Yes,
                        integrity: self.integrity,
                        application: self.application,
                        at: self.at,
                    }),
                }],
            }],
        };
        // Refuse here what posture would refuse later.
        let json = spud_proto::canonical(&evidence).map_err(|e| BackupError::rejected(e.code()))?;
        Ok(RecoveryPoint { evidence: BackupEvidence::parse(json.as_bytes())?, json })
    }
}

/// What is recorded about the backup run that wrote the archive. The drill can establish none of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedRun {
    /// Digest of the target's name.
    pub target: Sha256Hex,
    /// Where the archive lies, and who controls that.
    pub vault: VaultEvidence,
    pub outcome: Outcome,
    /// When the run ended (unix seconds); `None` when the time is not trusted.
    pub written_at: Option<i64>,
    pub hold: Hold,
    /// The drill was run by something other than the job that wrote the archive.
    pub independent_verifier: Answer,
}

impl RecordedRun {
    /// Nothing but the names is stated: everything else is `unknown`.
    pub fn unknown(target: Sha256Hex, vault: Sha256Hex) -> Self {
        Self {
            target,
            vault: VaultEvidence {
                vault,
                writable_by_target: Answer::Unknown,
                shares_root_key: Answer::Unknown,
                distinct_custody: Answer::Unknown,
            },
            outcome: Outcome::Unknown,
            written_at: None,
            hold: Hold::Unknown,
            independent_verifier: Answer::Unknown,
        }
    }
}

/// One recovery point, drilled: a valid [`BackupEvidence`] of one target, vault and point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPoint {
    evidence: BackupEvidence,
    json: String,
}

impl RecoveryPoint {
    /// For [`crate::posture::evaluate`].
    pub fn evidence(&self) -> &BackupEvidence {
        &self.evidence
    }

    /// The same as canonical `spudguard.backup-evidence.v1`.
    pub fn to_canonical_json(&self) -> &str {
        &self.json
    }
}

/// The digest an archive is recorded under (see the module documentation).
pub fn archive_digest(source: DrillSource<'_>, budget: &Budget) -> Result<Sha256Hex> {
    Ok(observe(source, budget)?.digest)
}

/// Restore `source` into the disposable directory `target` and check it. See the module
/// documentation for the order, and for what `Ok` and `Err` mean.
pub fn run_disposable_restore_drill(
    source: DrillSource<'_>,
    target: &Path,
    request: &DrillRequest,
    budget: &Budget,
) -> Result<DrillReport> {
    request.check()?;
    let target = Target::check(target)?;
    if let DrillSource::Snapshot(path) = source {
        files::ensure_outside(target.parent()?, path, "drill_target_inside_source")?;
    }
    let mut report = DrillReport {
        archive: request.archive.clone(),
        at: drilled_at(request, budget),
        integrity: Outcome::Unknown,
        application: Outcome::Unknown,
        failure: None,
        files: BTreeMap::new(),
        kept: None,
    };
    let before = observe(source, budget)?;
    if before.digest != request.archive {
        report.integrity = Outcome::Failed;
        report.failure = Some("drill_archive_mismatch");
        return Ok(report);
    }

    let disposable = Disposable::create(target)?;
    match conclude(restore(source, &before, &disposable.stage, budget), budget)? {
        Err(code) => {
            report.integrity = Outcome::Failed;
            report.failure = Some(code);
        }
        Ok(restored) => {
            report.integrity = Outcome::Passed;
            let checked = application(&disposable.stage, &restored, &request.expected_tables, budget);
            match conclude(checked, budget)? {
                Err(code) => {
                    report.application = Outcome::Failed;
                    report.failure = Some(code);
                }
                Ok(()) => report.application = Outcome::Passed,
            }
            report.files = restored;
        }
    }
    ensure(observe(source, budget)? == before, "drill_source_changed")?;
    match request.teardown {
        Teardown::Dispose => disposable.dispose()?,
        Teardown::KeepForInspection => report.kept = Some(disposable.keep()?),
    }
    Ok(report)
}

fn drilled_at(request: &DrillRequest, budget: &Budget) -> Option<i64> {
    let now = budget.wall();
    // Below 1 is a clock that could not be read; a cast of anything else in range is exact.
    (request.clock_qualified && now >= 1.0 && now <= MAX_TIME_S as f64).then_some(now as i64)
}

/// A refused archive is a conclusion (`Ok(Err(code))`); a drill that could not be carried out is not.
pub(crate) fn conclude<T>(result: Result<T>, budget: &Budget) -> Result<std::result::Result<T, &'static str>> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(e) if budget.is_expired() || e.is_interrupted() => Err(e),
        Err(e) if not_the_archive(&e) => Err(e),
        Err(e) => Ok(Err(e.code())),
    }
}

/// The disk, the memory or the restored files themselves could not be used: whatever the archive
/// is like, this says nothing about it.
fn not_the_archive(e: &BackupError) -> bool {
    match e {
        BackupError::Rejected(_) => false,
        // A stream that ends early is a short archive, not a failing disk.
        BackupError::Io(e) => e.kind() != std::io::ErrorKind::UnexpectedEof,
        BackupError::Sqlite(e) | BackupError::Store(StoreError::Sqlite(e)) => matches!(
            e.sqlite_error_code(),
            Some(
                ErrorCode::SystemIoFailure
                    | ErrorCode::OutOfMemory
                    | ErrorCode::DiskFull
                    | ErrorCode::CannotOpen
                    | ErrorCode::PermissionDenied
                    | ErrorCode::DatabaseBusy
                    | ErrorCode::DatabaseLocked
            )
        ),
        // Who owns a restored file, who has it open: never its content.
        BackupError::Store(_) => true,
    }
}

// ------------------------------------------------------------------- source

/// The source's identity and content: equal before and after means untouched.
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    digest: Sha256Hex,
    members: BTreeMap<OsString, (Signature, FileFact)>,
}

fn observe(source: DrillSource<'_>, budget: &Budget) -> Result<Observed> {
    let mut members = BTreeMap::new();
    let mut read = |path: &Path, limit: u64| -> Result<String> {
        let signature = files::signature(&files::lstat(path)?);
        let fact = files::copy_checked(path, None, limit, budget, files::SNAPSHOT_COPY)?;
        let sha256 = fact.sha256.clone();
        members.insert(path.file_name().unwrap_or_default().to_owned(), (signature, fact));
        Ok(sha256)
    };
    let digest = match source {
        DrillSource::Bundle(path) => Some(read(path, bundle::INPUT_LIMIT)?),
        DrillSource::Snapshot(path) => {
            files::private_root(path, "snapshot_permissions")?;
            let mut manifest = None;
            for name in files::list_names(path, bundle::REQUIRED.len() + 1, "snapshot_member")? {
                let known = name.to_str().and_then(bundle::limit);
                let sha256 = read(&path.join(&name), known.ok_or(BackupError::rejected("snapshot_member"))?)?;
                if name == MANIFEST {
                    manifest = Some(sha256);
                }
            }
            manifest
        }
    };
    let digest = digest.ok_or(BackupError::rejected("missing_bundle_member"))?;
    let digest = Sha256Hex::parse(&digest).map_err(|_| BackupError::rejected("drill_archive_digest"))?;
    Ok(Observed { digest, members })
}

// ------------------------------------------------------------------- target

/// A checked target: nothing is created yet.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    path: PathBuf,
    parent_id: (u64, u64),
    existing: Option<(u64, u64)>,
}

impl Target {
    fn check(path: &Path) -> Result<Self> {
        let path = files::absolute(path)?;
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(BackupError::rejected("drill_target_path"));
        };
        let parent_id = spud_store::fs::inode_of(&files::private(parent, true, "drill_target_permissions")?);
        ensure(std::fs::canonicalize(parent)? == parent, "drill_target_path")?;
        // Rebuilt without a trailing slash, which would make `lstat` follow a symlink.
        let path = parent.join(name);
        let existing = if files::lexists(&path)? {
            let meta = files::lstat(&path)?;
            ensure(!meta.file_type().is_symlink(), "drill_target_symlink")?;
            files::private(&path, true, "drill_target_permissions")?;
            ensure(meta.mode() & 0o7777 == 0o700, "drill_target_permissions")?;
            files::list_names(&path, 0, "drill_target_not_empty")?;
            Some(spud_store::fs::inode_of(&meta))
        } else {
            None
        };
        Ok(Self { path, parent_id, existing })
    }

    fn parent(&self) -> Result<&Path> {
        self.path.parent().ok_or(BackupError::rejected("drill_target_path"))
    }
}

/// The target in use. Dropped early, it removes what the drill restored.
#[derive(Debug)]
struct Disposable {
    target: Target,
    stage: PathBuf,
    stage_id: (u64, u64),
    armed: bool,
}

impl Disposable {
    fn create(target: Target) -> Result<Self> {
        // Hashing the source may have taken a while. An empty directory at
        // the same name still has to be the one the caller supplied.
        ensure(Target::check(&target.path)? == target, "drill_target_changed")?;
        if target.existing.is_none() {
            files::make_private_dir(&target.path)?;
        }
        let stage = target.path.join(RESTORED);
        // Exclusive, so this also decides between two drills that both found the target empty:
        // until it succeeds nothing in there is ours to remove.
        if let Err(e) = files::make_private_dir(&stage) {
            if target.existing.is_none() {
                let _ = std::fs::remove_dir(&target.path);
            }
            return Err(match e {
                BackupError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    BackupError::rejected("drill_target_not_empty")
                }
                e => e,
            });
        }
        let stage_id = spud_store::fs::inode_of(&files::private(&stage, true, "drill_target_changed")?);
        Ok(Self { stage, target, stage_id, armed: true })
    }

    fn check_stage(&self) -> Result<()> {
        // If the directory was moved aside, its replacement is never ours to
        // remove or to return to an operator as a checked restoration.
        files::private_root(&self.stage, "drill_target_changed")?;
        ensure(spud_store::fs::inode_of(&files::lstat(&self.stage)?) == self.stage_id, "drill_target_changed")
    }

    /// Remove what the drill made and nothing else: a directory the caller made stays, empty.
    fn remove(&self) -> Result<()> {
        self.check_stage()?;
        files::remove_tree(&self.stage)?;
        if self.target.existing.is_some() {
            files::list_names(&self.target.path, 0, "drill_teardown").map(drop)
        } else {
            std::fs::remove_dir(&self.target.path).map_err(|_| BackupError::rejected("drill_teardown"))
        }
    }

    fn dispose(mut self) -> Result<()> {
        self.armed = false;
        self.remove()
    }

    fn keep(mut self) -> Result<PathBuf> {
        self.check_stage()?;
        self.armed = false;
        Ok(self.stage.clone())
    }
}

impl Drop for Disposable {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.remove();
        }
    }
}

// ------------------------------------------------------------------- checks

/// Restore into `stage`, and read it back.
fn restore(
    source: DrillSource<'_>,
    observed: &Observed,
    stage: &Path,
    budget: &Budget,
) -> Result<BTreeMap<String, FileFact>> {
    let restored = match source {
        DrillSource::Bundle(path) => {
            let meta = files::private(path, false, "segment_permissions")?;
            let hashed = observed.members.values().any(|(signature, _)| *signature == files::signature(&meta));
            ensure(hashed, "snapshot_file_changed")?;
            bundle::extract(files::open_checked(path, &meta, "snapshot_file_changed")?, stage, budget)?
        }
        DrillSource::Snapshot(path) => archive::copy_members(path, archive::member_names(path)?, stage, budget)?,
    };
    let mut names = files::list_names(stage, restored.len() + 1, "drill_restored_inventory")?;
    ensure(names.remove(std::ffi::OsStr::new(MANIFEST)), "drill_restored_inventory")?;
    ensure(names.iter().eq(restored.keys().map(std::ffi::OsStr::new)), "drill_restored_inventory")?;
    if let DrillSource::Snapshot(_) = source {
        let copied = read_back(stage, MANIFEST, budget)?;
        ensure(copied.sha256 == observed.digest.as_str(), "drill_restored_file")?;
    }
    for (name, fact) in &restored {
        ensure(read_back(stage, name, budget)? == *fact, "drill_restored_file")?;
    }
    Ok(restored)
}

fn read_back(stage: &Path, name: &str, budget: &Budget) -> Result<FileFact> {
    let limit = bundle::limit(name).ok_or(BackupError::rejected("drill_restored_inventory"))?;
    files::copy_checked(&stage.join(name), None, limit, budget, files::SNAPSHOT_COPY)
}

fn application(
    stage: &Path,
    restored: &BTreeMap<String, FileFact>,
    expected: &[ExpectedTable],
    budget: &Budget,
) -> Result<()> {
    // Runs SQLite's `integrity_check` on every member before it reads one.
    verify::content(stage, restored.contains_key("operator.sqlite"), budget)?;
    let standard = TABLES.iter().filter(|(member, _)| restored.contains_key(*member)).map(|(m, t)| (*m, *t, 0));
    let further = expected.iter().map(|e| (e.member.as_str(), e.table.as_str(), e.min_rows));
    for (member, table, min_rows) in standard.chain(further) {
        ensure(restored.contains_key(member), "drill_expected_member")?;
        let db = sqlite::open_untrusted(&stage.join(member), budget, DEADLINE)?;
        // A view of that name would not do.
        let present = sqlite::schema_rows(&db, "main")?.iter().any(|(kind, name, _)| kind == "table" && name == table);
        ensure(present, "drill_expected_table")?;
        let sql = format!("SELECT count(*) FROM (SELECT 1 FROM \"{table}\" LIMIT ?1)");
        let rows: u32 = db.query_row(&sql, [min_rows], |r| r.get(0))?;
        ensure(rows >= min_rows, "drill_expected_rows")?;
    }
    // Last, so that a table that is missing or only pretended is reported as just that.
    verify::surface(stage, restored.contains_key("operator.sqlite"), budget)
}
