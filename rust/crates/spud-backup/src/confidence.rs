//! How far the newest backup can be trusted, in four words and one sentence, and a check of the
//! newest bundle that changes nothing.
//!
//! - [`assess_confidence`] judges recorded evidence. What is missing, undated or in the future is
//!   not assumed to be good: only a recent backup, a check of *that* backup, a restore drill that
//!   passed and an offline copy together are [`BackupConfidenceLevel::High`].
//! - [`verify_latest_bundle_readonly`] looks at one directory of v1 backups and checks the newest.
//!   It opens files and databases for reading, and writes nothing, not even a temporary file.

use crate::budget::Budget;
use crate::error::{BackupError, Result, ensure};
use crate::files::{self, FileFact};
use crate::posture::{Assurance, BackupPosture, CheckState, MAX_FUTURE_SKEW_S, MAX_TIME_S, TargetPosture, TrustDomain};
use crate::{archive, bundle, restore_drill, verify, wire};
use serde::{Deserialize, Deserializer, Serialize, de};
use sha2::{Digest, Sha256};
use spud_proto::Value;
use spud_proto::strict::{Limits, parse};
use spud_store::fs::LeasedFile;
use std::collections::BTreeMap;
use std::fs::Metadata;
use std::io::Read;
use std::path::{Path, PathBuf};

/// A backup older than this is stale.
pub const MAX_BACKUP_AGE_S: i64 = 86_400;
/// A restore drill older than this says little about today's backups.
pub const MAX_RESTORE_DRILL_AGE_S: i64 = 30 * 86_400;
/// Most entries of a backup directory.
pub const MAX_DIRECTORY_ENTRIES: usize = 512;
const MANIFEST: &str = "manifest.json";
const DEADLINE: &str = "backup_validation_deadline";
const FILE_CHANGED: &str = "snapshot_file_changed";

// -------------------------------------------------------------------- card

/// How far the newest backup can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupConfidenceLevel {
    /// Recent, checked, restored from within 30 days, and there is an offline copy.
    High,
    /// Recent and checked; a restore or an offline copy is not shown.
    Moderate,
    /// Something is wrong: a failure, or too old.
    Degraded,
    /// Not enough is known to say.
    Unknown,
}

/// What is recorded. `None` is "not known", and is never read as good. Times are Unix seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BackupConfidenceInput {
    /// When the newest complete backup was written.
    pub last_backup_at: Option<i64>,
    /// Whether the last backup run succeeded. A recent time alone does not say so.
    pub last_backup_ok: Option<bool>,
    /// When that backup was last checked.
    pub last_verify_at: Option<i64>,
    pub last_verify_ok: Option<bool>,
    /// When a backup was last restored as a test.
    pub last_restore_drill_at: Option<i64>,
    pub last_restore_drill_ok: Option<bool>,
    /// A copy that whoever controls this machine cannot change.
    pub offline_copy_present: Option<bool>,
}

/// Everything [`BackupConfidenceCard::reasons`] can say.
pub mod reason {
    pub const ALL_CURRENT: &str = "all_current";
    pub const BACKUP_FAILED: &str = "backup_failed";
    pub const BACKUP_STALE: &str = "backup_stale";
    pub const BACKUP_UNKNOWN: &str = "backup_unknown";
    pub const CLOCK_UNKNOWN: &str = "clock_unknown";
    pub const OFFLINE_COPY_MISSING: &str = "offline_copy_missing";
    pub const OFFLINE_COPY_UNKNOWN: &str = "offline_copy_unknown";
    pub const RESTORE_DRILL_FAILED: &str = "restore_drill_failed";
    pub const RESTORE_DRILL_STALE: &str = "restore_drill_stale";
    pub const RESTORE_DRILL_UNKNOWN: &str = "restore_drill_unknown";
    pub const VERIFY_FAILED: &str = "verify_failed";
    pub const VERIFY_PRECEDES_BACKUP: &str = "verify_precedes_backup";
    pub const VERIFY_UNKNOWN: &str = "verify_unknown";
}

/// What each reason means, and what to do about it. The worst first: the first reason of a card
/// is the one its next step is about.
const REASONS: [(&str, BackupConfidenceLevel, &str, &str); 13] = {
    use BackupConfidenceLevel::{Degraded, High, Moderate, Unknown};
    use reason::*;
    [
        (
            VERIFY_FAILED,
            Degraded,
            "The newest backup failed its check.",
            "Make a new backup now and check it. Keep the failed one until you know why.",
        ),
        (
            BACKUP_FAILED,
            Degraded,
            "The last backup run failed.",
            "Look at the backup job's log, fix the cause and run it again.",
        ),
        (BACKUP_STALE, Degraded, "The newest backup is more than 24 hours old.", "Run a backup now and check it."),
        (
            RESTORE_DRILL_FAILED,
            Degraded,
            "The last test restore failed.",
            "Find out why the test restore failed, then repeat it.",
        ),
        (
            CLOCK_UNKNOWN,
            Unknown,
            "The time is not known, so no backup can be called recent.",
            "Set this machine's clock, then look again.",
        ),
        (
            BACKUP_UNKNOWN,
            Unknown,
            "No backup that is known to have worked, and when, is on record.",
            "Set up a backup, or run one now, and check it.",
        ),
        (VERIFY_UNKNOWN, Unknown, "The newest backup has not been checked.", "Check the newest backup."),
        (VERIFY_PRECEDES_BACKUP, Unknown, "The last check was of an older backup.", "Check the newest backup."),
        (
            RESTORE_DRILL_UNKNOWN,
            Moderate,
            "No test restore that passed is on record.",
            "Do a test restore into an empty folder.",
        ),
        (
            RESTORE_DRILL_STALE,
            Moderate,
            "The last test restore was more than 30 days ago.",
            "Repeat the test restore into an empty folder.",
        ),
        (
            OFFLINE_COPY_MISSING,
            Moderate,
            "There is no offline copy.",
            "Copy the newest backup to a drive, unplug it and store it elsewhere.",
        ),
        (
            OFFLINE_COPY_UNKNOWN,
            Moderate,
            "It is not known whether there is an offline copy.",
            "Copy the newest backup to a drive, unplug it and store it elsewhere.",
        ),
        (
            ALL_CURRENT,
            High,
            "The newest backup is recent, checked, kept offline too, and a test restore worked.",
            "Nothing to do now. Repeat the test restore within 30 days of the last one.",
        ),
    ]
};

/// One card for the operator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConfidenceCard {
    pub level: BackupConfidenceLevel,
    pub last_backup_age_secs: Option<i64>,
    pub last_verify_age_secs: Option<i64>,
    pub last_verify_ok: Option<bool>,
    pub restore_drill_age_secs: Option<i64>,
    pub offline_copy_present: Option<bool>,
    /// One sentence for each reason.
    pub plain_summary: String,
    pub recommended_next_step: String,
    /// Codes from [`reason`], the worst first.
    #[serde(deserialize_with = "known_reasons")]
    pub reasons: Vec<&'static str>,
}

fn known_reasons<'de, D: Deserializer<'de>>(source: D) -> std::result::Result<Vec<&'static str>, D::Error> {
    let given = Vec::<String>::deserialize(source)?;
    if given.len() > REASONS.len() {
        return Err(de::Error::custom("too_many_reasons"));
    }
    given
        .iter()
        .map(|g| REASONS.iter().map(|r| r.0).find(|r| r == g).ok_or_else(|| de::Error::custom("unknown_reason")))
        .collect()
}

/// Seconds since `at`, if that can be told.
fn age(at: Option<i64>, now: i64) -> Option<i64> {
    let at = at.filter(|at| (1..=MAX_TIME_S).contains(at))?;
    (at <= now + MAX_FUTURE_SKEW_S).then(|| (now - at).max(0))
}

/// Judge what is recorded. Only times within the posture clock tolerance count.
pub fn assess_confidence(input: &BackupConfidenceInput, now_utc_secs: i64) -> BackupConfidenceCard {
    assess(std::iter::once(*input), now_utc_secs)
}

/// Check each target against the display clock *before* taking the oldest times.
/// Otherwise an older target can hide a time in the future after a clock correction,
/// or a missing target can hide a stale one.
fn assess(mut inputs: impl Iterator<Item = BackupConfidenceInput>, now: i64) -> BackupConfidenceCard {
    let clock = (1..=MAX_TIME_S).contains(&now);
    let age = |at| if clock { age(at, now) } else { None };
    let mut found = Vec::new();
    let mut judge = |mut input: BackupConfidenceInput| {
        let backup = age(input.last_backup_at);
        let verify = age(input.last_verify_at);
        let drill = age(input.last_restore_drill_at);

        let mut note = |holds: bool, code: &'static str| {
            if holds {
                found.push(code);
            }
        };
        note(!clock, reason::CLOCK_UNKNOWN);
        note(input.last_backup_ok == Some(false), reason::BACKUP_FAILED);
        note(input.last_backup_ok.is_none() || (clock && backup.is_none()), reason::BACKUP_UNKNOWN);
        note(backup.is_some_and(|age| age > MAX_BACKUP_AGE_S), reason::BACKUP_STALE);
        match input.last_verify_ok {
            Some(false) => note(true, reason::VERIFY_FAILED),
            Some(true) if verify.is_some() => {
                let older = input.last_verify_at.zip(input.last_backup_at).is_some_and(|(check, made)| check < made);
                note(older, reason::VERIFY_PRECEDES_BACKUP);
            }
            _ => note(true, reason::VERIFY_UNKNOWN),
        }
        match (input.last_restore_drill_ok, drill) {
            (Some(false), _) => note(true, reason::RESTORE_DRILL_FAILED),
            (Some(true), Some(age)) => note(age > MAX_RESTORE_DRILL_AGE_S, reason::RESTORE_DRILL_STALE),
            _ => note(true, reason::RESTORE_DRILL_UNKNOWN),
        }
        match input.offline_copy_present {
            Some(true) => {}
            Some(false) => note(true, reason::OFFLINE_COPY_MISSING),
            None => note(true, reason::OFFLINE_COPY_UNKNOWN),
        }
        // Unknown dates cannot supply any of the aggregate ages.
        input.last_backup_at = input.last_backup_at.filter(|_| backup.is_some());
        input.last_verify_at = input.last_verify_at.filter(|_| verify.is_some());
        input.last_restore_drill_at = input.last_restore_drill_at.filter(|_| drill.is_some());
        input
    };
    let first = judge(inputs.next().unwrap_or_default());
    let input = inputs.map(judge).fold(first, BackupConfidenceInput::combine);
    if found.is_empty() {
        found.push(reason::ALL_CURRENT);
    }

    // In the order of the table, whose first reason found decides.
    let told: Vec<_> = REASONS.iter().filter(|r| found.contains(&r.0)).collect();
    BackupConfidenceCard {
        level: told.first().map_or(BackupConfidenceLevel::Unknown, |r| r.1),
        last_backup_age_secs: age(input.last_backup_at),
        last_verify_age_secs: age(input.last_verify_at),
        last_verify_ok: input.last_verify_ok,
        restore_drill_age_secs: age(input.last_restore_drill_at),
        offline_copy_present: input.offline_copy_present,
        plain_summary: told.iter().map(|r| r.2).collect::<Vec<_>>().join(" "),
        recommended_next_step: told.first().map_or(String::new(), |r| r.3.to_owned()),
        reasons: told.iter().map(|r| r.0).collect(),
    }
}

/// The card of a [`BackupPosture`].
pub fn from_posture(posture: &BackupPosture, now_utc_secs: i64) -> BackupConfidenceCard {
    assess(posture.targets().iter().map(BackupConfidenceInput::of_target), now_utc_secs)
}

impl BackupConfidenceInput {
    /// The oldest recorded times and worst answers, without a display clock.
    /// For a card, use [`from_posture`] to judge each target before summarizing.
    pub fn from_posture(posture: &BackupPosture) -> Self {
        posture.targets().iter().map(Self::of_target).reduce(Self::combine).unwrap_or_default()
    }

    fn combine(a: Self, b: Self) -> Self {
        Self {
            last_backup_at: oldest(a.last_backup_at, b.last_backup_at),
            last_backup_ok: worst(a.last_backup_ok, b.last_backup_ok),
            last_verify_at: oldest(a.last_verify_at, b.last_verify_at),
            last_verify_ok: worst(a.last_verify_ok, b.last_verify_ok),
            last_restore_drill_at: oldest(a.last_restore_drill_at, b.last_restore_drill_at),
            last_restore_drill_ok: worst(a.last_restore_drill_ok, b.last_restore_drill_ok),
            offline_copy_present: worst(a.offline_copy_present, b.offline_copy_present),
        }
    }

    fn of_target(target: &TargetPosture) -> Self {
        let mut input = Self::default();
        let latest = target.latest.as_ref();
        let is_latest = |p: &&crate::posture::PointPosture| {
            latest.is_some_and(|l| {
                (&l.vault, &l.archive, l.written_at, l.status)
                    == (&p.evidence.vault, &p.evidence.archive, p.evidence.written_at, p.status)
            })
        };
        let newest = target.points.iter().find(is_latest);
        if let Some(point) = newest {
            // Custody of an older archive says nothing about this one. A second
            // vault may supply the independent copy only for the same digest.
            let independent = target.points.iter().any(|p| {
                p.evidence.archive == point.evidence.archive
                    && p.trust_domain == TrustDomain::IndependentCustody
                    && p.assurance >= Assurance::IntegrityVerified
            });
            input.offline_copy_present = if independent {
                Some(true)
            } else if point.trust_domain == TrustDomain::SameRootKeyDomain {
                Some(false)
            } else {
                None
            };
            input.last_backup_ok = passed(point.written.state);
            input.last_backup_at = point.evidence.written_at.filter(|_| input.last_backup_ok == Some(true));
            input.last_verify_ok = passed(point.integrity.state);
            input.last_verify_at = point.evidence.verification.as_ref().and_then(|v| v.at);
        }
        // An older drill counts when its own archive was written and independently
        // checked. Keep failures even when no check succeeded.
        let drills = target.points.iter().filter_map(|p| {
            let ok = passed(p.restore.state)?;
            if ok && p.assurance != Assurance::DisposableRestoreProven {
                return None;
            }
            Some((p.evidence.restore.as_ref()?.at, ok))
        });
        if let Some((at, ok)) = drills.max_by_key(|(at, ok)| (*at, !*ok)) {
            (input.last_restore_drill_at, input.last_restore_drill_ok) = (at, Some(ok));
        }
        // But a failure nobody can date may be the last one, and a newest backup that could not be
        // restored is no better for an older one that could.
        let failed_at = |p: &crate::posture::PointPosture| {
            let restore = p.evidence.restore.as_ref()?;
            (p.restore.state == CheckState::Failed).then_some(restore.at)
        };
        let undated = target.points.iter().filter_map(failed_at).find(Option::is_none);
        if let Some(at) = undated.or_else(|| newest.and_then(failed_at)) {
            (input.last_restore_drill_at, input.last_restore_drill_ok) = (at, Some(false));
        }
        input
    }
}

fn passed(state: CheckState) -> Option<bool> {
    match state {
        // Too old is a pass; how old is too old is decided here, by its time.
        CheckState::Current | CheckState::Stale => Some(true),
        CheckState::Failed => Some(false),
        CheckState::Unknown | CheckState::Missing => None,
    }
}

fn oldest(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    a.zip(b).map(|(a, b)| a.min(b))
}

fn worst(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

// ------------------------------------------------------------------ verify

/// What a [`verify_latest_bundle_readonly`] looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyScope {
    /// Every digest, and every record inside the databases.
    Contents,
    /// Every digest. The databases stay packed: opening them would mean unpacking them somewhere.
    Digests,
}

/// What the newest bundle is worth. A bundle that failed is an answer, not an error.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct QuickVerifyReceipt {
    pub bundle_name: String,
    pub verified_ok: bool,
    /// Files whose digest was taken.
    pub checked_items: u64,
    /// Of the packed bundle, or of an unpacked one's manifest (which holds the other digests).
    pub bundle_sha256: Option<String>,
    /// Why it failed.
    pub failure_code: Option<&'static str>,
    pub scope: VerifyScope,
}

#[derive(Default)]
struct Progress {
    items: u64,
    sha256: Option<String>,
}

/// Check the newest bundle of `backup_dir`: an unpacked v1 snapshot directory, or a `.tar.gz` or
/// `.tgz` of one. `backup_dir` must be a private directory, with at most
/// [`MAX_DIRECTORY_ENTRIES`] entries and no symbolic link. Newest is by modification time.
///
/// `Err` means the check could not be carried out (no time, no permission, nothing there), which
/// says nothing about the backup. Incremental and live backups are not v1 bundles: they are
/// reported as not verified, with a code that says so.
pub fn verify_latest_bundle_readonly(backup_dir: &Path, budget: &Budget) -> Result<QuickVerifyReceipt> {
    budget.check("backup_validation_deadline")?;
    let (path, name, packed) = newest(backup_dir, budget)?;
    let mut progress = Progress::default();
    let result =
        if packed { check_packed(&path, budget, &mut progress) } else { check_unpacked(&path, budget, &mut progress) };
    let failure_code = restore_drill::conclude(result, budget)?.err();
    Ok(QuickVerifyReceipt {
        bundle_name: name,
        verified_ok: failure_code.is_none(),
        checked_items: progress.items,
        bundle_sha256: progress.sha256,
        failure_code,
        scope: if packed { VerifyScope::Digests } else { VerifyScope::Contents },
    })
}

/// Path and name of the newest bundle, and whether it is packed.
fn newest(backup_dir: &Path, budget: &Budget) -> Result<(PathBuf, String, bool)> {
    // Put together again without a trailing slash, with which a link is followed.
    let absolute = std::path::absolute(backup_dir)?;
    let directory: PathBuf = absolute.components().collect();
    ensure(directory.file_name().is_some(), "backup_directory")?;
    files::private_root(&directory, "backup_directory")?;
    let mut best: Option<((i64, i64, String), bool)> = None;
    for name in files::list_names(&directory, MAX_DIRECTORY_ENTRIES, "backup_directory_limit")? {
        budget.check("backup_validation_deadline")?;
        let meta = files::lstat(&directory.join(&name))?;
        ensure(!meta.file_type().is_symlink(), "backup_directory_symlink")?;
        // What is being received or restored is hidden until it is complete.
        let Some(name) = name.to_str().filter(|n| !n.starts_with('.')) else { continue };
        let packed = meta.is_file() && (name.ends_with(".tar.gz") || name.ends_with(".tgz"));
        if !(packed || meta.is_dir()) {
            continue;
        }
        use std::os::unix::fs::MetadataExt;
        let key = (meta.mtime(), meta.mtime_nsec(), name.to_owned());
        if best.as_ref().is_none_or(|(newest, _)| *newest < key) {
            best = Some((key, packed));
        }
    }
    let ((_, _, name), packed) = best.ok_or(BackupError::rejected("backup_missing"))?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    ensure(name.len() <= 128 && name.bytes().all(plain), "invalid_snapshot_name")?;
    Ok((directory.join(&name), name, packed))
}

fn check_unpacked(path: &Path, budget: &Budget, progress: &mut Progress) -> Result<()> {
    let manifest = path.join("manifest.json");
    // The semantic pass reopens the files after the digest pass retires its
    // leases. Retain only metadata across that boundary, never a raw handle.
    let mut identities = vec![(path.to_owned(), files::signature(&files::lstat(path)?))];
    let mut raw = Vec::new();
    let limit = |name: &str| bundle::limit(name).ok_or(BackupError::rejected("snapshot_member"));
    match files::lexists(&manifest)? {
        true => {
            identities.push((manifest.clone(), files::signature(&files::lstat(&manifest)?)));
            let fact =
                files::copy_checked(&manifest, Some(&mut raw), limit("manifest.json")?, budget, files::SNAPSHOT_COPY)?;
            (progress.items, progress.sha256) = (1, Some(fact.sha256));
        }
        false => return Err(BackupError::rejected("missing_bundle_member")),
    }
    other_kind(&raw)?;
    let mut actual = BTreeMap::new();
    for name in archive::member_names(path)? {
        let name = name.to_str().ok_or(BackupError::rejected("snapshot_member"))?;
        if name == "manifest.json" {
            continue;
        }
        let member = path.join(name);
        identities.push((member.clone(), files::signature(&files::lstat(&member)?)));
        let fact = files::copy_checked(&member, None, limit(name)?, budget, files::SNAPSHOT_COPY)?;
        actual.insert(name.to_owned(), fact);
        progress.items += 1;
    }
    bundle::manifest(&raw, &actual)?;
    verify::snapshot(path, actual.contains_key("operator.sqlite"), budget)?;
    budget.check(DEADLINE)?;
    for (member, before) in identities {
        ensure(files::signature(&files::lstat(&member)?) == before, FILE_CHANGED)?;
    }
    Ok(())
}

/// A backup this crate makes or knows of, that the v1 checks cannot judge.
fn other_kind(manifest: &[u8]) -> Result<()> {
    let Ok(Value::Object(m)) = parse(manifest, &Limits::with_max_bytes(65_536)) else { return Ok(()) };
    let version = m.get("schema_version").and_then(Value::as_number).and_then(|n| n.as_i64());
    ensure(!matches!(version, Some(2 | 3)), "snapshot_verifier_required")?;
    let live = |v: &Value| v.as_str().is_some_and(|s| s.starts_with("spudguard.live-backup"));
    ensure(!m.values().any(live), "live_backup_verifier_required")
}

fn check_packed(path: &Path, budget: &Budget, progress: &mut Progress) -> Result<()> {
    let mut source = HashedFile::open(path)?;
    let members = packed_members(&mut source, budget, progress);
    // Whatever the members are: the digest is of the whole file, and the file stayed the same.
    progress.sha256 = Some(source.finish(budget)?);
    let (raw, actual) = members?;
    let raw = raw.ok_or(BackupError::rejected("missing_bundle_member"))?;
    other_kind(&raw)?;
    let complete = |n: &&str| *n == MANIFEST || actual.contains_key(*n);
    ensure(bundle::REQUIRED.iter().all(complete), "missing_bundle_member")?;
    bundle::manifest(&raw, &actual)?;
    Ok(())
}

/// An owner-only file that is hashed as it is read, so it is read once.
struct HashedFile {
    path: PathBuf,
    before: Metadata,
    file: LeasedFile,
    size: u64,
    hash: Sha256,
}

impl HashedFile {
    fn open(path: &Path) -> Result<Self> {
        let before = files::private(path, false, "segment_permissions")?;
        ensure(before.len() <= bundle::INPUT_LIMIT, "snapshot_file_limit")?;
        let file = files::open_checked(path, &before, FILE_CHANGED)?;
        Ok(Self { path: path.to_owned(), before, file, size: 0, hash: Sha256::new() })
    }

    /// Read what is left. The digest, if the file was not changed or replaced since it was opened.
    fn finish(mut self, budget: &Budget) -> Result<String> {
        let mut buf = vec![0_u8; 65_536];
        loop {
            budget.check(DEADLINE)?;
            if wire::read_some(&mut self, &mut buf, budget)? == 0 {
                break;
            }
            ensure(self.size <= self.before.len(), FILE_CHANGED)?;
        }
        let before = files::signature(&self.before);
        let unchanged = self.size == self.before.len()
            && files::signature(&self.file.metadata()?) == before
            && files::signature(&files::private(&self.path, false, "segment_permissions")?) == before;
        ensure(unchanged, FILE_CHANGED)?;
        Ok(hex::encode(self.hash.finalize()))
    }
}

impl Read for HashedFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.file.read(buf)?;
        self.hash.update(buf.get(..n).unwrap_or_default());
        self.size = self.size.saturating_add(n as u64);
        Ok(n)
    }
}

/// The manifest of a packed v1 bundle, and what its other members are.
type Members = (Option<Vec<u8>>, BTreeMap<String, FileFact>);

fn packed_members(source: &mut HashedFile, budget: &Budget, progress: &mut Progress) -> Result<Members> {
    let mut tar = wire::read_stack(
        source,
        wire::StackLimits {
            input: bundle::INPUT_LIMIT,
            output: bundle::INPUT_LIMIT + 1024 * 1024,
            input_code: "bundle_too_large",
            output_code: "expanded_bundle_too_large",
        },
        Some(budget),
    )?;
    let mut raw: Option<Vec<u8>> = None;
    let mut actual = BTreeMap::new();
    while let Some(member) = tar.next_member()? {
        budget.check(DEADLINE)?;
        let known = member.name_str().and_then(|name| Some((name.to_owned(), bundle::limit(name)?)));
        let Some((name, cap)) = known.filter(|_| member.kind == wire::MemberKind::Regular) else {
            return Err(foreign(&mut tar, member, raw, budget)?);
        };
        let manifest = name == MANIFEST;
        let seen = if manifest { raw.is_some() } else { actual.contains_key(&name) };
        ensure(!seen && member.size <= cap, "invalid_bundle_member")?;
        let (mut hash, mut kept) = (Sha256::new(), Vec::new());
        let size = read_member(&mut tar, &member, budget, |chunk| {
            hash.update(chunk);
            if manifest {
                kept.extend_from_slice(chunk);
            }
        })?;
        progress.items += 1;
        if manifest {
            raw = Some(kept);
        } else {
            actual.insert(name, FileFact { size, sha256: hex::encode(hash.finalize()) });
        }
    }
    let mut rest = tar.drain_trailer("invalid_bundle_trailer")?;
    ensure(rest.read(&mut [0])? == 0, "invalid_bundle_trailer")?;
    Ok((raw, actual))
}

fn read_member<R: Read>(
    tar: &mut wire::ReadStack<R>,
    member: &wire::MemberHeader,
    budget: &Budget,
    mut each: impl FnMut(&[u8]),
) -> Result<u64> {
    let mut size = 0_u64;
    let mut buf = vec![0_u8; 65_536];
    loop {
        budget.check(DEADLINE)?;
        let n = tar.read_data(&mut buf)?;
        if n == 0 {
            break;
        }
        each(buf.get(..n).ok_or(BackupError::rejected("truncated_bundle_member"))?);
        size += n as u64;
    }
    ensure(size == member.size, "truncated_bundle_member")?;
    Ok(size)
}

/// Why a packed backup with a `member` no v1 bundle has is refused: if its manifest, read before
/// or still to come, is of another kind, then that. It is refused either way.
fn foreign<R: Read>(
    tar: &mut wire::ReadStack<R>,
    member: wire::MemberHeader,
    manifest: Option<Vec<u8>>,
    budget: &Budget,
) -> Result<BackupError> {
    let (mut manifest, mut member) = (manifest, Some(member));
    while let (None, Some(m)) = (&manifest, &member) {
        budget.check(DEADLINE)?;
        // A packed folder has the folder's name before that of the file.
        let named = m.name_str().is_some_and(|n| n.rsplit('/').next() == Some(MANIFEST));
        let small = bundle::limit(MANIFEST).is_some_and(|cap| m.size <= cap);
        if named && small && m.kind == wire::MemberKind::Regular {
            let mut kept = Vec::new();
            read_member(tar, m, budget, |chunk| kept.extend_from_slice(chunk))?;
            manifest = Some(kept);
        } else {
            member = tar.next_member()?;
        }
    }
    let other = manifest.and_then(|raw| other_kind(&raw).err());
    Ok(other.unwrap_or(BackupError::rejected("invalid_bundle_member")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::{
        Answer, BackupEvidence, EVIDENCE_SCHEMA, EvaluationClock, Hold, MaxAges, Outcome, PointEvidence,
        RestoreEvidence, TargetEvidence, VaultEvidence, VerificationEvidence, evaluate,
    };
    use proptest::prelude::*;
    use spud_proto::Sha256Hex;
    use spud_store::{DbPath, OpenOptions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::Duration;

    const NOW: i64 = 1_800_000_000;
    const HOUR: i64 = 3_600;
    const DAY: i64 = 86_400;

    /// Everything is as it should be.
    fn good() -> BackupConfidenceInput {
        BackupConfidenceInput {
            last_backup_at: Some(NOW - 2 * HOUR),
            last_backup_ok: Some(true),
            last_verify_at: Some(NOW - HOUR),
            last_verify_ok: Some(true),
            last_restore_drill_at: Some(NOW - 5 * DAY),
            last_restore_drill_ok: Some(true),
            offline_copy_present: Some(true),
        }
    }

    fn level(change: impl FnOnce(&mut BackupConfidenceInput)) -> BackupConfidenceLevel {
        let mut input = good();
        change(&mut input);
        assess_confidence(&input, NOW).level
    }

    use BackupConfidenceLevel::{Degraded, High, Moderate, Unknown};

    #[test]
    fn only_complete_evidence_is_high() {
        let card = assess_confidence(&good(), NOW);
        assert_eq!((card.level, card.reasons.as_slice()), (High, &[reason::ALL_CURRENT][..]));
        assert_eq!((card.last_backup_age_secs, card.last_verify_age_secs), (Some(2 * HOUR), Some(HOUR)));
    }

    #[test]
    fn unknown_evidence_is_never_high() {
        assert_eq!(assess_confidence(&BackupConfidenceInput::default(), NOW).level, Unknown);
        assert_eq!(level(|i| i.last_backup_at = None), Unknown);
        assert_eq!(level(|i| i.last_verify_at = None), Unknown);
        assert_eq!(level(|i| i.last_verify_ok = None), Unknown);
        assert_eq!(level(|i| i.last_verify_at = Some(NOW - 3 * HOUR)), Unknown);
        assert_eq!(level(|i| i.last_backup_at = Some(NOW + DAY)), Unknown);
        assert_eq!(level(|i| i.last_verify_at = Some(NOW + DAY)), Unknown);
        for now in [0, -1, i64::MIN, i64::MAX] {
            let card = assess_confidence(&good(), now);
            assert_eq!((card.level, card.reasons.first()), (Unknown, Some(&reason::CLOCK_UNKNOWN)), "{now}");
        }
        for at in [0, -1, i64::MIN, i64::MAX] {
            assert_eq!(level(|i| i.last_backup_at = Some(at)), Unknown, "{at}");
        }
    }

    /// A fresh time says that something was written, not that the run succeeded.
    #[test]
    fn a_backup_whose_run_is_not_known_to_have_worked_is_never_high() {
        let mut input = BackupConfidenceInput { last_backup_at: Some(NOW), last_backup_ok: None, ..good() };
        input.last_verify_at = Some(NOW);
        let card = assess_confidence(&input, NOW);
        assert_eq!((card.level, card.reasons.as_slice()), (Unknown, &[reason::BACKUP_UNKNOWN][..]));
        assert!(!card.plain_summary.contains("is recent"), "{}", card.plain_summary);
        // What is worse still comes first.
        input.last_backup_at = Some(NOW - DAY - 1);
        let card = assess_confidence(&input, NOW);
        assert_eq!(card.reasons, [reason::BACKUP_STALE, reason::BACKUP_UNKNOWN]);
        input = BackupConfidenceInput { last_backup_ok: Some(false), ..good() };
        assert_eq!(assess_confidence(&input, NOW).reasons, [reason::BACKUP_FAILED]);
        input.last_backup_ok = Some(true);
        assert_eq!(assess_confidence(&input, NOW).level, High);
    }

    #[test]
    fn a_failure_or_an_old_backup_is_degraded() {
        assert_eq!(level(|i| i.last_verify_ok = Some(false)), Degraded);
        assert_eq!(level(|i| (i.last_verify_ok, i.last_verify_at) = (Some(false), None)), Degraded);
        assert_eq!(level(|i| i.last_backup_ok = Some(false)), Degraded);
        assert_eq!(level(|i| i.last_restore_drill_ok = Some(false)), Degraded);
        assert_eq!(level(|i| i.last_backup_at = Some(NOW - DAY - 1)), Degraded);
        assert_eq!(level(|i| i.last_backup_at = Some(NOW - DAY)), High);
        // The failure is what the card asks about, whatever else is unknown.
        let failed = BackupConfidenceInput { last_verify_ok: Some(false), ..Default::default() };
        let card = assess_confidence(&failed, NOW);
        assert_eq!((card.level, card.reasons.first()), (Degraded, Some(&reason::VERIFY_FAILED)));
        assert!(card.recommended_next_step.starts_with("Make a new backup now"));
    }

    #[test]
    fn without_a_drill_or_an_offline_copy_it_is_moderate() {
        assert_eq!(level(|i| (i.last_restore_drill_at, i.last_restore_drill_ok) = (None, None)), Moderate);
        assert_eq!(level(|i| i.last_restore_drill_at = None), Moderate);
        assert_eq!(level(|i| i.last_restore_drill_ok = None), Moderate);
        assert_eq!(level(|i| i.last_restore_drill_at = Some(NOW - 30 * DAY - 1)), Moderate);
        assert_eq!(level(|i| i.last_restore_drill_at = Some(NOW - 30 * DAY)), High);
        assert_eq!(level(|i| i.offline_copy_present = None), Moderate);
        assert_eq!(level(|i| i.offline_copy_present = Some(false)), Moderate);
    }

    proptest! {
        /// High needs every single answer.
        #[test]
        fn high_is_earned(
            backup in proptest::option::of(NOW - 3 * DAY..NOW + DAY),
            verify in proptest::option::of(NOW - 3 * DAY..NOW + DAY),
            drill in proptest::option::of(NOW - 60 * DAY..NOW + DAY),
            ok: (Option<bool>, Option<bool>, Option<bool>, Option<bool>),
            now in prop_oneof![9 => Just(NOW), 1 => any::<i64>()],
        ) {
            let input = BackupConfidenceInput {
                last_backup_at: backup,
                last_backup_ok: ok.0,
                last_verify_at: verify,
                last_verify_ok: ok.1,
                last_restore_drill_at: drill,
                last_restore_drill_ok: ok.2,
                offline_copy_present: ok.3,
            };
            let card = assess_confidence(&input, now);
            if card.level == High {
                prop_assert_eq!(ok, (Some(true), Some(true), Some(true), Some(true)));
                prop_assert!(card.last_backup_age_secs.is_some_and(|a| a <= MAX_BACKUP_AGE_S));
                prop_assert!(card.last_verify_age_secs.is_some() && verify >= backup);
                prop_assert!(card.restore_drill_age_secs.is_some_and(|a| a <= MAX_RESTORE_DRILL_AGE_S));
            }
            let json = serde_json::to_string(&card).unwrap();
            prop_assert_eq!(serde_json::from_str::<BackupConfidenceCard>(&json).unwrap(), card);
        }
    }

    #[test]
    fn a_card_with_an_unknown_reason_is_refused() {
        let json = serde_json::to_string(&assess_confidence(&good(), NOW)).unwrap();
        assert!(serde_json::from_str::<BackupConfidenceCard>(&json.replace("all_current", "x")).is_err());
    }

    fn digest(n: u64) -> Sha256Hex {
        Sha256Hex::parse(&format!("{n:064x}")).unwrap()
    }

    fn target(n: u64, points: Vec<PointEvidence>) -> TargetEvidence {
        let vault = VaultEvidence {
            vault: digest(9),
            writable_by_target: Answer::No,
            shares_root_key: Answer::No,
            distinct_custody: Answer::Yes,
        };
        TargetEvidence { target: digest(n), vaults: vec![vault], points }
    }

    fn point(n: u64, age: i64, verify: Option<Outcome>, drill: bool) -> PointEvidence {
        let at = Some(NOW - age);
        PointEvidence {
            vault: digest(9),
            archive: Some(digest(n)),
            outcome: Outcome::Passed,
            written_at: at,
            hold: Hold::None,
            verification: verify.map(|outcome| VerificationEvidence {
                archive: digest(n),
                independent: Answer::Yes,
                outcome,
                at,
            }),
            restore: drill.then(|| RestoreEvidence {
                archive: digest(n),
                disposable: Answer::Yes,
                integrity: Outcome::Passed,
                application: Outcome::Passed,
                at,
            }),
        }
    }

    fn judged(targets: Vec<TargetEvidence>, clock: EvaluationClock) -> BackupConfidenceCard {
        let evidence = BackupEvidence { schema: EVIDENCE_SCHEMA.into(), targets };
        let ages = MaxAges { backup: DAY, verification: DAY, restore: 30 * DAY };
        from_posture(&evaluate(&evidence, ages, clock).unwrap(), NOW)
    }

    #[test]
    fn a_posture_becomes_a_card() {
        let clock = EvaluationClock::Qualified(NOW);
        let pass = Some(Outcome::Passed);
        let healthy = || vec![point(1, HOUR, pass, false), point(2, 10 * DAY, pass, true)];
        let card = judged(vec![target(1, healthy())], clock);
        assert_eq!((card.level, card.restore_drill_age_secs), (High, Some(10 * DAY)), "{card:?}");
        // One target without a backup, or with a failed one, is enough.
        assert_eq!(judged(vec![target(1, healthy()), target(2, vec![])], clock).level, Unknown);
        let bad = vec![point(3, HOUR, Some(Outcome::Failed), false)];
        assert_eq!(judged(vec![target(1, healthy()), target(2, bad)], clock).level, Degraded);
        let failed_run = PointEvidence { archive: None, outcome: Outcome::Failed, ..point(4, HOUR, None, false) };
        assert_eq!(judged(vec![target(1, vec![failed_run])], clock).level, Degraded);
        assert_eq!(judged(vec![target(1, vec![point(1, HOUR, None, true)])], clock).level, Unknown);
        assert_eq!(judged(vec![target(1, vec![point(1, HOUR, pass, false)])], clock).level, Moderate);
        assert_eq!(judged(vec![], clock).level, Unknown);
        assert_eq!(judged(vec![target(1, healthy())], EvaluationClock::Unqualified).level, Unknown);
    }

    #[test]
    fn every_target_must_still_be_current_at_display_time() {
        let pass = Some(Outcome::Passed);
        let old = || target(1, vec![point(1, HOUR, pass, true)]);
        let recorded = EvaluationClock::Qualified(NOW + HOUR);
        let ahead = |offset: i64| target(2, vec![point(2, -offset, pass, true)]);
        assert_eq!(judged(vec![old(), ahead(MAX_FUTURE_SKEW_S)], recorded).level, High);
        for targets in [vec![old(), ahead(MAX_FUTURE_SKEW_S + 1)], vec![ahead(HOUR), old()]] {
            let card = judged(targets, recorded);
            assert_eq!(card.level, Unknown);
            assert_eq!(
                (card.last_backup_age_secs, card.last_verify_age_secs, card.restore_drill_age_secs),
                (None, None, None)
            );
            assert!(card.reasons.contains(&reason::BACKUP_UNKNOWN));
            assert!(card.reasons.contains(&reason::VERIFY_UNKNOWN));
            assert!(card.reasons.contains(&reason::RESTORE_DRILL_UNKNOWN));
        }
        let mut newer = point(2, HOUR, pass, true);
        newer.verification.as_mut().unwrap().at = Some(NOW + HOUR);
        assert_eq!(judged(vec![old(), target(2, vec![newer.clone()])], recorded).level, Unknown);
        newer.verification.as_mut().unwrap().at = Some(NOW);
        newer.restore.as_mut().unwrap().at = Some(NOW + HOUR);
        assert_eq!(judged(vec![old(), target(2, vec![newer])], recorded).level, Moderate);
        let stale = target(2, vec![point(2, DAY + 1, pass, true)]);
        let card = judged(vec![target(1, vec![]), stale], recorded);
        assert_eq!(card.level, Degraded);
        assert!(card.reasons.contains(&reason::BACKUP_STALE));
    }

    #[test]
    fn an_independent_copy_must_match_the_newest_digest() {
        let pass = Some(Outcome::Passed);
        let card = |copied| {
            let mut local = point(1, HOUR, pass, true);
            local.vault = digest(8);
            let mut t = target(1, vec![local, point(copied, DAY, pass, true)]);
            t.vaults.push(VaultEvidence {
                vault: digest(8),
                writable_by_target: Answer::Yes,
                shares_root_key: Answer::Yes,
                distinct_custody: Answer::No,
            });
            judged(vec![t], EvaluationClock::Qualified(NOW))
        };
        assert_eq!(card(1).level, High);
        let older = card(2);
        assert_eq!((older.level, older.offline_copy_present), (Moderate, Some(false)));
        assert_eq!(older.reasons, [reason::OFFLINE_COPY_MISSING]);
    }

    #[test]
    fn a_drill_needs_its_own_verified_recovery_point() {
        let pass = Some(Outcome::Passed);
        for check in [None, Some(Outcome::Unknown), Some(Outcome::Failed), pass] {
            let points = vec![point(1, HOUR, pass, false), point(2, 3 * DAY, check, true)];
            let card = judged(vec![target(1, points)], EvaluationClock::Qualified(NOW));
            if check == pass {
                assert_eq!(card.level, High);
            } else {
                assert_eq!(card.level, Moderate);
                assert_eq!(card.reasons, [reason::RESTORE_DRILL_UNKNOWN]);
            }
        }
    }

    /// A drill that failed counts, whatever passed on an older backup.
    #[test]
    fn a_passing_drill_hides_no_failed_one() {
        let pass = Some(Outcome::Passed);
        let drilled = |n: u64, age: i64, drill: RestoreEvidence| PointEvidence {
            restore: Some(RestoreEvidence { archive: digest(n), ..drill }),
            ..point(n, age, pass, false)
        };
        let drill = |outcome, at| RestoreEvidence {
            archive: digest(1),
            disposable: Answer::Yes,
            integrity: outcome,
            application: Outcome::Passed,
            at,
        };
        let passed = || drilled(2, 10 * DAY, drill(Outcome::Passed, Some(NOW - HOUR)));
        let newest =
            |drill| judged(vec![target(1, vec![drilled(1, HOUR, drill), passed()])], EvaluationClock::Qualified(NOW));
        assert_eq!(newest(drill(Outcome::Passed, Some(NOW - HOUR))).level, High);
        // Of the newest backup: without a date, and before the other drill.
        for at in [None, Some(NOW - HOUR), Some(NOW - HOUR - 1)] {
            let card = newest(drill(Outcome::Failed, at));
            assert_eq!(
                (card.level, card.reasons.as_slice()),
                (Degraded, &[reason::RESTORE_DRILL_FAILED][..]),
                "{at:?}"
            );
            assert_eq!(card.restore_drill_age_secs, at.map(|at| NOW - at));
        }
        // Of an older backup: without a date it may be the last drill; with one it was repeated.
        let older = |at| {
            let points = vec![point(1, HOUR, pass, true), drilled(3, 5 * DAY, drill(Outcome::Failed, at))];
            judged(vec![target(1, points)], EvaluationClock::Qualified(NOW))
        };
        assert_eq!((older(None).level, older(None).restore_drill_age_secs), (Degraded, None));
        assert_eq!(older(Some(NOW - DAY)).level, High);
        // Of another target, and a time no clock can judge.
        let good = || target(1, vec![point(1, HOUR, pass, true)]);
        let bad = || target(2, vec![drilled(1, HOUR, drill(Outcome::Failed, None)), passed()]);
        for targets in [vec![good(), bad()], vec![bad(), good()]] {
            for clock in [EvaluationClock::Qualified(NOW), EvaluationClock::Unqualified] {
                let card = judged(targets.clone(), clock);
                assert_eq!(card.level, Degraded);
                assert!(card.reasons.contains(&reason::RESTORE_DRILL_FAILED));
            }
        }
    }

    // ------------------------------------------------- the newest bundle

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    fn db(path: &Path, sql: &str) {
        let db = spud_store::open_rw(&DbPath::new(path).unwrap(), &OpenOptions::python_shared()).unwrap();
        db.execute_batch(sql).unwrap();
    }

    /// A packed backup of three empty stores.
    fn packed() -> Vec<u8> {
        let (source, temp) = (dir(), dir());
        let columns = "id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,state TEXT,attempts INTEGER,result TEXT,created REAL,updated REAL";
        db(
            &source.path().join("queue.sqlite"),
            &format!(
                "CREATE TABLE events({columns});CREATE TABLE archived_events(id TEXT PRIMARY KEY,body_digest TEXT,archived REAL);"
            ),
        );
        db(
            &source.path().join("archive.sqlite"),
            &format!(
                "CREATE TABLE events({columns},archived REAL,notification TEXT,delivery_attempts TEXT,record_digest TEXT);"
            ),
        );
        db(
            &source.path().join("ledger.sqlite"),
            "CREATE TABLE entries(seq INTEGER PRIMARY KEY,kind TEXT,body TEXT,previous TEXT,hash TEXT);",
        );
        let mut bytes = Vec::new();
        crate::export::export_snapshot(&mut bytes, source.path(), temp.path(), None, &Budget::default()).unwrap();
        bytes
    }

    fn save(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn set_age(path: &Path, seconds: i64) {
        let time = nix::sys::time::TimeSpec::new(NOW - seconds, 0);
        nix::sys::stat::utimensat(
            nix::fcntl::AT_FDCWD,
            path,
            &time,
            &time,
            nix::sys::stat::UtimensatFlags::NoFollowSymlink,
        )
        .unwrap();
    }

    /// Every path below `root`, with its identity and times.
    fn observe(root: &Path) -> Vec<(PathBuf, files::Signature)> {
        let mut out = vec![(root.to_owned(), files::signature(&files::lstat(root).unwrap()))];
        for entry in std::fs::read_dir(root).into_iter().flatten().map(|e| e.unwrap().path()) {
            if files::lstat(&entry).unwrap().is_dir() {
                out.extend(observe(&entry));
            } else {
                out.push((entry.clone(), files::signature(&files::lstat(&entry).unwrap())));
            }
        }
        out.sort();
        out
    }

    fn check(root: &Path) -> Result<QuickVerifyReceipt> {
        verify_latest_bundle_readonly(root, &Budget::default())
    }

    #[test]
    fn the_newest_bundle_is_checked_and_nothing_changes() {
        let root = dir();
        let bytes = packed();
        let unpacked = bundle::receive_bundle(bytes.as_slice(), root.path(), "snap-1", &Budget::default()).unwrap();
        save(&root.path().join("snap-2.tar.gz"), &bytes);
        save(&root.path().join("notes.txt"), b"not a bundle");
        std::fs::create_dir(root.path().join(".backup-stage-x")).unwrap();
        set_age(&unpacked, 100);
        set_age(&root.path().join("snap-2.tar.gz"), 50);

        let before = observe(root.path());
        let receipt = check(root.path()).unwrap();
        assert_eq!(
            receipt,
            QuickVerifyReceipt {
                bundle_name: "snap-2.tar.gz".into(),
                verified_ok: true,
                checked_items: 4,
                bundle_sha256: Some(spud_proto::digest::sha256_hex(&bytes).to_string()),
                failure_code: None,
                scope: VerifyScope::Digests,
            }
        );
        set_age(&unpacked, 10);
        let before_unpacked = observe(root.path());
        let receipt = check(root.path()).unwrap();
        assert_eq!((receipt.bundle_name.as_str(), receipt.verified_ok, receipt.checked_items), ("snap-1", true, 4));
        assert_eq!(receipt.scope, VerifyScope::Contents);
        assert_eq!(observe(root.path()), before_unpacked);
        set_age(&unpacked, 100);
        let paths = |seen: Vec<(PathBuf, files::Signature)>| seen.into_iter().map(|(p, _)| p).collect::<Vec<_>>();
        assert_eq!(paths(observe(root.path())), paths(before));
    }

    #[test]
    fn a_damaged_bundle_is_an_answer() {
        let root = dir();
        let mut bytes = packed();
        let unpacked = bundle::receive_bundle(bytes.as_slice(), root.path(), "snap-1", &Budget::default()).unwrap();
        db(&unpacked.join("ledger.sqlite"), "INSERT INTO entries VALUES(1,'a','null','b','c');");
        let receipt = check(root.path()).unwrap();
        assert_eq!((receipt.verified_ok, receipt.failure_code), (false, Some("manifest_file_mismatch")));

        let packed = root.path().join("snap-2.tar.gz");
        let len = bytes.len();
        for spoil in [|b: &mut Vec<u8>, n: usize| b[n - 8] ^= 1, |b: &mut Vec<u8>, n: usize| b.truncate(n / 2)] {
            spoil(&mut bytes, len);
            save(&packed, &bytes);
            set_age(&packed, -10);
            let receipt = check(root.path()).unwrap();
            assert!(!receipt.verified_ok && receipt.failure_code.is_some(), "{receipt:?}");
            assert_eq!(receipt.bundle_name, "snap-2.tar.gz");
        }
        std::fs::remove_file(&packed).unwrap();

        // Newer than any bundle, and no bundle at all: that is not passed over.
        let empty = root.path().join("snap-3");
        files::make_private_dir(&empty).unwrap();
        set_age(&empty, -20);
        assert_eq!(check(root.path()).unwrap().failure_code, Some("missing_bundle_member"));
        for (manifest, code) in [
            (r#"{"schema_version":3}"#, "snapshot_verifier_required"),
            (r#"{"format":"spudguard.live-backup"}"#, "live_backup_verifier_required"),
        ] {
            save(&empty.join("manifest.json"), manifest.as_bytes());
            set_age(&empty, -20);
            let receipt = check(root.path()).unwrap();
            assert_eq!((receipt.verified_ok, receipt.failure_code), (false, Some(code)));
        }
    }

    /// A packed backup with these members.
    fn pack(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut gzip = wire::gzip_writer(Vec::new());
        let mut tar = wire::TarWriter::new(&mut gzip);
        for (name, data) in members {
            tar.append_bytes(name, data, &Budget::default()).unwrap();
        }
        tar.finish().unwrap();
        gzip.finish().unwrap()
    }

    #[test]
    fn a_packed_backup_of_another_kind_is_called_that() {
        const V2: &[u8] = br#"{"schema_version":2}"#;
        const V3: &[u8] = br#"{"schema_version":3}"#;
        const LIVE: &[u8] = br#"{"format":"spudguard.live-backup","format_version":1}"#;
        const V1: &[u8] = br#"{"schema_version":1}"#;
        let root = dir();
        let catalog = ("archive-catalog.sqlite", &b"x"[..]);
        for (members, code) in [
            (&[("manifest.json", V2), catalog][..], "snapshot_verifier_required"),
            (&[("manifest.json", V3), ("queue.sqlite", b"x"), catalog], "snapshot_verifier_required"),
            (&[("manifest.json", V3)], "snapshot_verifier_required"),
            (&[("manifest.json", LIVE), ("shadow-queue.sqlite", b"x")], "live_backup_verifier_required"),
            // The manifest comes later, and in a folder.
            (&[catalog, ("manifest.json", V2)], "snapshot_verifier_required"),
            (&[("b/objects/1", b"x"), ("b/snapshots/1/manifest.json", LIVE)], "live_backup_verifier_required"),
            // Not of another kind: what no v1 bundle holds is refused as before.
            (&[("manifest.json", V1), catalog], "invalid_bundle_member"),
            (&[("manifest.json", V2), ("manifest.json", V2)], "invalid_bundle_member"),
            (&[catalog], "invalid_bundle_member"),
            (&[catalog, ("manifest.json", V1), ("manifest.json", V2)], "invalid_bundle_member"),
            (&[catalog, ("manifest.json", b"{")], "invalid_bundle_member"),
        ] {
            let bytes = pack(members);
            save(&root.path().join("snap-1.tar.gz"), &bytes);
            let receipt = check(root.path()).unwrap();
            assert_eq!((receipt.verified_ok, receipt.failure_code), (false, Some(code)), "{members:?}");
            // Of the whole file, however early it was refused.
            assert_eq!(receipt.bundle_sha256, Some(spud_proto::digest::sha256_hex(&bytes).to_string()));
        }
    }

    #[test]
    fn a_file_that_changes_while_it_is_read_is_refused() {
        let root = dir();
        let path = root.path().join("snap-1.tar.gz");
        // Longer than one read, and no archive, so that most of it is left to the end.
        let bytes: Vec<u8> = (0..200_000_u32).map(|n| n.to_le_bytes()[0]).collect();
        let read = |change: &dyn Fn()| {
            save(&path, &bytes);
            let mut source = HashedFile::open(&path).unwrap();
            source.read_exact(&mut [0; 100]).unwrap();
            change();
            source.finish(&Budget::default()).map_err(|e| e.code())
        };
        assert_eq!(read(&|| ()).unwrap(), spud_proto::digest::sha256_hex(&bytes).to_string());
        let grow = || {
            use std::io::Write;
            std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"x").unwrap();
        };
        assert_eq!(read(&grow), Err(FILE_CHANGED));
        assert_eq!(
            read(&|| std::fs::File::options().write(true).open(&path).unwrap().set_len(5).unwrap()),
            Err(FILE_CHANGED)
        );
        let replace = || {
            save(&root.path().join("new"), &bytes);
            std::fs::rename(root.path().join("new"), &path).unwrap();
        };
        assert_eq!(read(&replace), Err(FILE_CHANGED));
        // The time alone.
        assert_eq!(read(&|| set_age(&path, 7)), Err(FILE_CHANGED));
    }

    #[test]
    fn a_directory_that_cannot_be_trusted_is_refused() {
        let outer = dir();
        let root = outer.path().join("backups");
        files::make_private_dir(&root).unwrap();
        assert_eq!(check(&root).unwrap_err().code(), "backup_missing");
        assert!(check(&outer.path().join("none")).unwrap_err().is_not_found());
        save(&outer.path().join("file"), b"");
        assert_eq!(check(&outer.path().join("file")).unwrap_err().code(), "backup_directory");
        let link = outer.path().join("link");
        symlink(&root, &link).unwrap();
        for path in [link.clone(), link.join("")] {
            assert_eq!(check(&path).unwrap_err().code(), "backup_directory", "{path:?}");
        }
        symlink("/nonexistent", root.join("snap-1")).unwrap();
        assert_eq!(check(&root).unwrap_err().code(), "backup_directory_symlink");
        std::fs::remove_file(root.join("snap-1")).unwrap();
        for n in 0..=MAX_DIRECTORY_ENTRIES {
            save(&root.join(format!("f{n}")), b"");
        }
        assert_eq!(check(&root).unwrap_err().code(), "backup_directory_limit");

        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check(&root).unwrap_err().code(), "backup_directory");
    }

    #[test]
    fn no_time_is_no_answer() {
        let root = dir();
        save(&root.path().join("snap-1.tar.gz"), &packed());
        let clock = std::sync::Arc::new(crate::SystemClock);
        for budget in [Budget::expired(clock.clone()), Budget::after(clock, Duration::ZERO)] {
            assert!(verify_latest_bundle_readonly(root.path(), &budget).is_err());
        }
    }
}
