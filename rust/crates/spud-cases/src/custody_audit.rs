//! Read-only custody, completeness and archive-segment audit of a case store.
//!
//! [`audit_case_custody`] reads a work queue (or a cold archive) and, when the caller supplies
//! them, its cold archive, its archive segments and its closing ledger. It recomputes every
//! stored digest, follows every stored reference and compares the stored running totals with
//! the evidence actually held. It reports; it never writes, repairs, deletes, closes or
//! reopens anything, and a report carries [`Authority::None`].
//!
//! ## Reading
//! - Every connection must already be read-only (opened so, or `PRAGMA query_only = ON`);
//!   anything else is refused with `store_not_read_only`. Segments are opened by
//!   [`SegmentReader`], which opens read-only.
//! - The queue's read transaction is taken first. Archiving and sealing write the queue in the
//!   same transaction as the archive and the catalog, and the queue keeps a DELETE journal, so
//!   while it is held no case can move between the stores being read. For the same reason a
//!   long audit of a **live** queue holds its writers back: give a deadline, or audit a copy.
//! - Memory is bounded: rows are streamed, an oversized row is reported without being loaded,
//!   and the lists in a report are capped. The counts are not capped: `truncated` and
//!   `total_anomalies` say how much is not listed.
//!
//! ## What is an anomaly, and what is not
//! An **incomplete case** is not an anomaly. It is evidence that must stay visible, so it is
//! counted and listed apart (`incomplete_cases`, `incomplete`), whether or not its record is
//! also damaged. A store the caller did not supply is named in `unchecked`, and a reference that
//! could only be followed into it counts as `unverified_refs`: neither "fine" nor "missing".
//!
//! ## What it cannot see
//! - Nothing in these stores is keyed, so someone who can rewrite a store can also rewrite its
//!   digests. What holds best is the case id, which is the digest of the event body: a changed
//!   body cannot keep its id. A hot case's `state` and `result`, and the counters, carry no
//!   digest; they are only checked against each other, against the evidence and against
//!   [`AuditOptions::baseline`], an earlier report kept somewhere else.
//! - Segments carry no sequence number, so a removed one shows as a missing part, a part the
//!   catalog does not name, or a shortfall against the queue's running totals.
//! - A published part that is not registered yet (an interrupted or running preparation) shows
//!   as `segment_part_uncataloged` until the next preparation registers it.
//!
//! ## No stored text leaves
//! A report holds fixed codes, numbers, known counter names and hex digests only. A case is named
//! by its id when that is canonical, else by the SHA-256 of the id.

use crate::autoclose::ledger::{self, Loc};
use crate::cases::{MAX_EVENT_BYTES, MAX_RESULT_BYTES};
use crate::deadline::{self, DEADLINE_CODE, Deadline};
use crate::error::{CasesError, Result};
use crate::segments::{self, MAX_DIRECTORY_ENTRIES, Phase, SegmentReader};
use crate::sql::{self, reject};
use crate::state::State;
use rusqlite::{Connection, ErrorCode, OptionalExtension};
use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;
use spud_proto::{Map, Value};
use spud_store::StoreError;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::path::Path;

/// Report schema name.
pub const SCHEMA: &str = "spudguard.case-custody-audit.v1";
/// Most findings one report lists.
pub const MAX_FINDINGS: usize = 256;
/// Most incomplete cases one report lists.
pub const MAX_INCOMPLETE_LISTED: usize = 256;
/// Most case and ledger rows one audit reads.
pub const MAX_ROWS: u64 = 1_000_000;
/// Largest report [`parse`] accepts.
pub const MAX_REPORT_BYTES: usize = 256 * 1024;

/// References kept for lookup in sealed segments.
const MAX_PENDING_REFS: usize = 10_000;
/// Most ids one [`SegmentReader::find_digests`] call takes.
const LOOKUP_IDS: usize = 1000;
/// Most rows read from one counter table (as the queue's own health read).
const MAX_COUNTER_ROWS: i64 = 10_000;
/// Longest stored id, state or name read from a store.
const MAX_NAME_BYTES: usize = 512;
/// Largest hot row loaded: its body, its result and the short columns.
const MAX_HOT_ROW_BYTES: i64 = MAX_EVENT_BYTES + MAX_RESULT_BYTES + 4096;
/// The hot columns read (archive rows are read whole: [`segments::COLUMNS`]).
const HOT_COLUMNS: [&str; 6] = ["id", "body", "body_digest", "state", "result", "updated"];

/// Counter tables of a queue: table, name column, value column, prefix in a report.
const COUNTER_TABLES: [(&str, &str, &str, &str); 4] = [
    ("counters", "name", "value", ""),
    ("notification_counters", "name", "value", "notification."),
    ("detection_failures", "code", "count", "detection."),
    ("manager_wire_failures", "code", "count", "wire."),
];
/// The counters a report names, sorted. Others are only counted: a name is stored text.
const KNOWN_COUNTERS: [&str; 20] = [
    "accepted_events",
    "archived_cases",
    "claims",
    "completed_attempts",
    "dense_group_seed_claims",
    "detection.failed_requests",
    "duplicates",
    "fairness_claims",
    "lease_recoveries",
    "notification.batch_requests_failed",
    "notification.batch_requests_published",
    "notification.batch_requests_rate_limited",
    "notification.failed",
    "notification.published",
    "operator_retries",
    "ordinary_byte_reserve_refusals",
    "overflow_batches",
    "pressure_archived_cases",
    "unaccepted_events",
    "wire.failed_requests",
];

/// What a report authorizes: nothing, ever.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authority {
    /// No authority to act.
    None,
}

/// The kind of store the audit was pointed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditedStore {
    /// The hot work queue.
    Queue,
    /// A cold archive on its own.
    Archive,
}

/// A store that belongs to the audited one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// The cold archive.
    Archive,
    /// The closing ledger.
    Ledger,
    /// The work queue (when only an archive is audited).
    Queue,
    /// The archive segments.
    Segments,
}

impl Scope {
    fn subject(self) -> &'static str {
        match self {
            Scope::Archive => "store:archive",
            Scope::Ledger => "store:ledger",
            Scope::Queue => "store:queue",
            Scope::Segments => "store:segments",
        }
    }
}

/// Why a scan stopped before everything was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanLimit {
    /// The deadline passed.
    Deadline,
    /// The row, reference, counter or directory-entry bound was reached.
    RowLimit,
    /// SQLite could not read on.
    StoreDamaged,
}

/// The one-word outcome. An incomplete case never changes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// At least one anomaly (whether or not the scan was complete).
    AnomaliesFound,
    /// No anomaly so far, but not everything was read: not a clean result.
    ScanIncomplete,
    /// Everything supplied was read and no anomaly was found. `unchecked` says what was not
    /// supplied.
    NoAnomaliesFound,
}

/// Anomaly classes, in report order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingClass {
    /// Stored evidence does not match its digest, or cannot be read to check it.
    DigestMismatch,
    /// Evidence that the store's own records say exists is missing without trace.
    SegmentGap,
    /// A reference leads nowhere, or evidence has no parent.
    DanglingReference,
    /// A running total went down, or is lower than the evidence proves.
    CounterRegression,
    /// A record contradicts itself or is held twice.
    InvalidRecord,
}

/// The fixed reason codes, most severe class first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// A case's body does not match its `body_digest`.
    BodyDigestMismatch,
    /// An archived record does not match its `record_digest`.
    RecordDigestMismatch,
    /// A case's id is not the one its body states and hashes to.
    EventIdentityMismatch,
    /// A case row is oversized, not text, or not strict JSON: its digest cannot be checked.
    RecordUnreadable,
    /// The queue's marker and the archived record disagree on the body digest.
    ArchivedDigestMismatch,
    /// A segment file's bytes do not match the hash it is named by.
    SegmentFileAltered,
    /// A segment's record count or content chain does not match the catalog.
    SegmentCatalogMismatch,
    /// A segment's schema or one of its records fails its own checks.
    SegmentRecordInvalid,
    /// A ledger row's facts do not match their digest.
    ClosingFactsAltered,
    /// A case and the ledger disagree about the closing they both record.
    ClosingLinkMismatch,
    /// The segment catalog is missing.
    SegmentCatalogMissing,
    /// A cataloged segment file is missing.
    SegmentPartMissing,
    /// A cataloged segment file is not a private regular file of this user, or changed while read.
    SegmentPartUnreadable,
    /// A segment file the catalog does not name.
    SegmentPartUncataloged,
    /// Fewer cases are held than the queue accepted.
    AcceptedEvidenceMissing,
    /// Fewer archived cases are held than the queue archived.
    ArchivedEvidenceMissing,
    /// Fewer cases are held than the baseline report counted.
    CaseTotalFell,
    /// Ledger row numbers are missing where pruning cannot have removed them.
    ClosingSequenceGap,
    /// The queue marks a case as archived, but the archive does not hold it.
    ArchivedRecordMissing,
    /// The archive holds a case the queue has no marker for.
    ArchiveMarkerMissing,
    /// A case's review record cites a case that no store holds.
    EvidenceReferenceMissing,
    /// A waiting notification names a case that is not in the queue.
    NotificationCaseMissing,
    /// A delivery attempt names a case that no store holds.
    DeliveryCaseMissing,
    /// A ledger row names a case that no store holds.
    ClosingCaseMissing,
    /// A case says the ledger recorded its closing, and the ledger did not.
    ClosingOutcomeMissing,
    /// A running total is lower than the evidence held proves.
    CounterBehindEvidence,
    /// A running total is lower than in the baseline report.
    CounterFell,
    /// A running total is negative or not a whole number.
    CounterInvalid,
    /// SQLite's integrity check failed, or SQLite could not read on.
    StoreDamaged,
    /// The segment catalog fails its own checks.
    SegmentCatalogInvalid,
    /// The closing ledger fails its own checks.
    ClosingLedgerInvalid,
    /// A case's state is none of the known ones.
    StateInvalid,
    /// A finished case's state is not the one its review record ends in.
    StateResultMismatch,
    /// A case's review record is not a strict JSON object.
    ResultUnreadable,
    /// The same case is held in two places at once.
    CaseHeldTwice,
}

impl Reason {
    /// The class this reason counts under.
    pub fn class(self) -> FindingClass {
        use Reason as R;
        match self {
            R::BodyDigestMismatch
            | R::RecordDigestMismatch
            | R::EventIdentityMismatch
            | R::RecordUnreadable
            | R::ArchivedDigestMismatch
            | R::SegmentFileAltered
            | R::SegmentCatalogMismatch
            | R::SegmentRecordInvalid
            | R::ClosingFactsAltered
            | R::ClosingLinkMismatch => FindingClass::DigestMismatch,
            R::SegmentCatalogMissing
            | R::SegmentPartMissing
            | R::SegmentPartUnreadable
            | R::SegmentPartUncataloged
            | R::AcceptedEvidenceMissing
            | R::ArchivedEvidenceMissing
            | R::CaseTotalFell
            | R::ClosingSequenceGap => FindingClass::SegmentGap,
            R::ArchivedRecordMissing
            | R::ArchiveMarkerMissing
            | R::EvidenceReferenceMissing
            | R::NotificationCaseMissing
            | R::DeliveryCaseMissing
            | R::ClosingCaseMissing
            | R::ClosingOutcomeMissing => FindingClass::DanglingReference,
            R::CounterBehindEvidence | R::CounterFell | R::CounterInvalid => FindingClass::CounterRegression,
            R::StoreDamaged
            | R::SegmentCatalogInvalid
            | R::ClosingLedgerInvalid
            | R::StateInvalid
            | R::StateResultMismatch
            | R::ResultUnreadable
            | R::CaseHeldTwice => FindingClass::InvalidRecord,
        }
    }
}

/// One anomaly.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// The class of `reason`.
    pub class: FindingClass,
    /// What is wrong.
    pub reason: Reason,
    /// Where: `case:<id>`, `id-sha256:<hex>` (an id or name that
    /// is not one of the expected ones), `row:<rowid>` (no
    /// readable id), `segment:<sha256>`, `counter:<name>`, `outcome:<seq>` or `store:<name>`.
    pub subject: String,
    /// For a number: what it should be at least.
    pub expected: Option<i64>,
    /// For a number: what it is.
    pub found: Option<i64>,
}

/// Why a case is incomplete. The first that applies is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    /// Stored in state `incomplete`.
    StoredIncomplete,
    /// Its review record says `incomplete`, though its state does not.
    RecordedIncomplete,
    /// Finished, but it has no review record.
    ReviewRecordMissing,
    /// Evidence its review record cites is missing.
    LinkedEvidenceMissing,
}

/// One incomplete case: preserved as it is, and shown.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncompleteCase {
    /// Why.
    pub reason: IncompleteReason,
    /// The case (as [`Finding::subject`]).
    pub subject: String,
}

/// Exact counts (never capped).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    /// Cases in the stores read: `hot_cases + archived_cases + sealed_cases`.
    pub total_cases: u64,
    /// Cases in the queue.
    pub hot_cases: u64,
    /// Cases in the cold archive, not sealed yet.
    pub archived_cases: u64,
    /// Cases in sealed segments, as the catalog counts them.
    pub sealed_cases: u64,
    /// Incomplete cases among the rows read. Not an anomaly.
    pub incomplete_cases: u64,
    /// Findings of class `dangling_reference`.
    pub dangling_refs: u64,
    /// Findings of class `digest_mismatch`.
    pub digest_mismatches: u64,
    /// Findings of class `segment_gap`.
    pub segment_gaps: u64,
    /// Findings of class `counter_regression`.
    pub counter_regressions: u64,
    /// Findings of class `invalid_record`.
    pub invalid_records: u64,
    /// The five classes together.
    pub total_anomalies: u64,
    /// References that could not be followed, because the store they may lead into was not
    /// supplied or could not be read. Not an anomaly, and not a pass.
    pub unverified_refs: u64,
}

impl Counts {
    fn of(&self, class: FindingClass) -> u64 {
        match class {
            FindingClass::DigestMismatch => self.digest_mismatches,
            FindingClass::SegmentGap => self.segment_gaps,
            FindingClass::DanglingReference => self.dangling_refs,
            FindingClass::CounterRegression => self.counter_regressions,
            FindingClass::InvalidRecord => self.invalid_records,
        }
    }
}

/// One audit's result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyReport {
    /// [`SCHEMA`].
    pub schema: String,
    /// Always [`Authority::None`].
    pub authority: Authority,
    /// Always true: the audit refuses a connection it could write through.
    pub read_only_verified: bool,
    /// The outcome.
    pub status: Status,
    /// What was audited.
    pub store: AuditedStore,
    /// Stores that belong to it and were not supplied, sorted.
    pub unchecked: Vec<Scope>,
    /// Why not everything was read, sorted. Empty when everything was.
    pub scan_limits: Vec<ScanLimit>,
    /// Exact counts.
    pub counts: Counts,
    /// The queue's known running totals, for [`AuditOptions::baseline`] of a later audit.
    pub counters: BTreeMap<String, i64>,
    /// Running totals with another name.
    pub other_counters: u64,
    /// Anomalies, sorted, at most [`MAX_FINDINGS`].
    pub findings: Vec<Finding>,
    /// True if there are more anomalies than `findings` lists.
    pub truncated: bool,
    /// Incomplete cases, sorted, at most [`MAX_INCOMPLETE_LISTED`].
    pub incomplete: Vec<IncompleteCase>,
    /// True if there are more incomplete cases than `incomplete` lists.
    pub incomplete_truncated: bool,
}

impl CustodyReport {
    /// The report as canonical JSON. The same stores give the same bytes.
    pub fn to_canonical_json(&self) -> Result<String> {
        spud_proto::canonical::to_string_serialize(self).map_err(|_| reject("custody_report_malformed"))
    }

    fn outcome(&self) -> Status {
        if self.counts.total_anomalies > 0 {
            Status::AnomaliesFound
        } else if !self.scan_limits.is_empty() {
            Status::ScanIncomplete
        } else {
            Status::NoAnomaliesFound
        }
    }

    fn consistent(&self) -> bool {
        use FindingClass as C;
        let c = &self.counts;
        let total = |parts: &[u64]| parts.iter().try_fold(0_u64, |sum, n| sum.checked_add(*n));
        let listed = |class| self.findings.iter().filter(|f| f.class == class).count() as u64;
        let classes = [C::DigestMismatch, C::SegmentGap, C::DanglingReference, C::CounterRegression, C::InvalidRecord];
        let (findings, incomplete) = (self.findings.len() as u64, self.incomplete.len() as u64);
        self.schema == SCHEMA
            && self.read_only_verified
            && self.status == self.outcome()
            && self.unchecked.contains(&Scope::Queue) == (self.store == AuditedStore::Archive)
            && self.unchecked.is_sorted_by(|a, b| a < b)
            && self.scan_limits.is_sorted_by(|a, b| a < b)
            && total(&[c.hot_cases, c.archived_cases, c.sealed_cases]) == Some(c.total_cases)
            && total(&classes.map(|class| c.of(class))) == Some(c.total_anomalies)
            && self.counters.iter().all(|(name, value)| KNOWN_COUNTERS.contains(&name.as_str()) && *value >= 0)
            && self.findings.len() <= MAX_FINDINGS
            && findings <= c.total_anomalies
            && self.truncated == (findings < c.total_anomalies)
            && classes.into_iter().all(|class| listed(class) <= c.of(class))
            && self.findings.is_sorted()
            && self.findings.iter().all(|f| {
                f.class == f.reason.class() && f.expected.is_some() == f.found.is_some() && valid_subject(&f.subject)
            })
            && self.incomplete.len() <= MAX_INCOMPLETE_LISTED
            && incomplete <= c.incomplete_cases
            && self.incomplete_truncated == (incomplete < c.incomplete_cases)
            && self.incomplete.is_sorted()
            && self.incomplete.iter().all(|i| valid_subject(&i.subject))
    }
}

/// Read a report back, strictly: exact fields, known codes, the caps, counts that agree with
/// each other and with the lists, and the canonical bytes themselves.
pub fn parse(bytes: &[u8]) -> Result<CustodyReport> {
    let limits = Limits::with_max_bytes(MAX_REPORT_BYTES).no_floats().max_depth(8);
    let report: CustodyReport =
        spud_proto::strict::from_slice(bytes, &limits).map_err(|_| reject("custody_report_malformed"))?;
    if !report.consistent() {
        return Err(reject("custody_report_inconsistent"));
    }
    if report.to_canonical_json()?.as_bytes() != bytes {
        return Err(reject("custody_report_not_canonical"));
    }
    Ok(report)
}

/// A store beside the audited one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Companion<T> {
    /// Not supplied: the report names it in `unchecked`.
    #[default]
    NotChecked,
    /// The caller states that this installation has none; a reference into it is dangling.
    Absent,
    /// Supplied, and audited.
    Present(T),
}

impl<T: Copy> Companion<T> {
    fn present(self) -> Option<T> {
        match self {
            Companion::Present(t) => Some(t),
            Companion::NotChecked | Companion::Absent => None,
        }
    }
    fn unchecked(&self) -> bool {
        matches!(self, Companion::NotChecked)
    }
}

/// Bounds of one audit (only ever lowered from the constants).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditLimits {
    /// Most findings listed.
    pub max_findings: usize,
    /// Most incomplete cases listed.
    pub max_incomplete: usize,
    /// Most rows read.
    pub max_rows: u64,
}

impl Default for AuditLimits {
    fn default() -> Self {
        AuditLimits { max_findings: MAX_FINDINGS, max_incomplete: MAX_INCOMPLETE_LISTED, max_rows: MAX_ROWS }
    }
}

/// What to audit beside the store itself, and how far.
#[derive(Clone, Debug, Default)]
pub struct AuditOptions<'a> {
    /// The queue's cold archive (refused when the audited store is itself an archive).
    pub archive: Companion<&'a Connection>,
    /// The archive segment directory.
    pub segments: Companion<&'a Path>,
    /// The closing ledger, as its own connection.
    pub ledger: Companion<&'a Connection>,
    /// An earlier report on the same queue: totals that fell since are reported.
    pub baseline: Option<&'a CustodyReport>,
    /// Bounds.
    pub limits: AuditLimits,
    /// When to stop. The report then says `deadline`.
    pub deadline: Option<Deadline>,
}

/// Audit a work queue or a cold archive. See the module notes.
///
/// `Err` means there is no result: a connection is not read-only, a store is not one this audit
/// knows, or storage failed (for example, it is locked). Everything found *in* a store is in the
/// report instead.
pub fn audit_case_custody(store: &Connection, opts: &AuditOptions<'_>) -> Result<CustodyReport> {
    for conn in [Some(store), opts.archive.present(), opts.ledger.present()].into_iter().flatten() {
        require_read_only(conn)?;
    }
    // The audited store first: see "Reading" in the module notes.
    let _store = ReadSnapshot::begin(store)?;
    let _archive = opts.archive.present().map(ReadSnapshot::begin).transpose()?;
    let _ledger = opts.ledger.present().map(ReadSnapshot::begin).transpose()?;
    let kind = store_kind(store)?;
    if let Some(archive) = opts.archive.present()
        && (kind == AuditedStore::Archive || store_kind(archive)? != AuditedStore::Archive)
    {
        return Err(reject("custody_archive_store"));
    }
    if opts.baseline.is_some_and(|b| b.store != kind) {
        return Err(reject("custody_baseline_store"));
    }
    let mut audit = Audit::new(store, kind, opts);
    audit.run()?;
    Ok(audit.report())
}

fn require_read_only(conn: &Connection) -> Result<()> {
    if conn.is_readonly("main")? || sql::query_i64(conn, "PRAGMA query_only", [])? == 1 {
        return Ok(());
    }
    Err(reject("store_not_read_only"))
}

/// A read transaction: the caller's own if one is open, else one that ends with this value.
struct ReadSnapshot<'a>(Option<&'a Connection>);

impl<'a> ReadSnapshot<'a> {
    fn begin(conn: &'a Connection) -> Result<Self> {
        let snapshot = if conn.is_autocommit() {
            conn.execute_batch("BEGIN")?;
            ReadSnapshot(Some(conn))
        } else {
            ReadSnapshot(None)
        };
        // BEGIN alone takes no lock; a read does.
        sql::query_i64(conn, "SELECT count(*) FROM main.sqlite_schema", [])?;
        Ok(snapshot)
    }
}

impl Drop for ReadSnapshot<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.0 {
            let _ = conn.execute_batch("ROLLBACK");
        }
    }
}

/// A table, not a view: a view could leave rows out.
fn has_table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.prepare_cached("SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=?1")?.exists([name])?)
}

fn store_kind(conn: &Connection) -> Result<AuditedStore> {
    let unknown = || reject("custody_store_schema");
    if !has_table(conn, "events")? {
        return Err(unknown());
    }
    let mut columns = BTreeSet::new();
    let mut stmt = conn.prepare("PRAGMA main.table_info(events)")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        if columns.len() > 64 {
            return Err(unknown());
        }
        columns.insert(row.get::<_, String>(1)?);
    }
    let all = |names: &[&str]| names.iter().all(|n| columns.contains(*n));
    if columns.len() == segments::COLUMNS.len() && all(&segments::COLUMNS) {
        return Ok(AuditedStore::Archive);
    }
    if all(&HOT_COLUMNS)
        && all(&["priority", "lease_token"])
        && has_table(conn, "archived_events")?
        && has_table(conn, "counters")?
    {
        return Ok(AuditedStore::Queue);
    }
    Err(unknown())
}

fn holds(conn: &Connection, sql: &str, id: &str) -> Result<bool> {
    Ok(conn.prepare_cached(sql)?.exists([id])?)
}

fn sqlite_code(e: &CasesError) -> Option<ErrorCode> {
    match e {
        CasesError::Store(StoreError::Sqlite(e)) => e.sqlite_error_code(),
        _ => None,
    }
}

fn is_deadline(e: &CasesError) -> bool {
    // A segment connection's progress handler interrupts it at the deadline.
    e.rejection() == Some(DEADLINE_CODE) || sqlite_code(e) == Some(ErrorCode::OperationInterrupted)
}

fn is_damage(e: &CasesError) -> bool {
    matches!(sqlite_code(e), Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase))
}

/// SQL giving the bytes of a short text column, or NULL when it is anything else.
fn short_text(column: &str) -> String {
    format!(
        "CASE WHEN typeof({column})='text' AND length(CAST({column} AS BLOB))<={MAX_NAME_BYTES} THEN CAST({column} AS BLOB) END"
    )
}

fn text(bytes: Option<Vec<u8>>) -> Option<String> {
    bytes.and_then(|b| String::from_utf8(b).ok())
}

fn unsigned(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn case_subject(id: &str) -> String {
    if sql::is_event_id(id) {
        format!("case:{id}")
    } else {
        format!("id-sha256:{}", spud_proto::digest::sha256_hex(id.as_bytes()).as_str())
    }
}

fn valid_subject(subject: &str) -> bool {
    let Some((kind, name)) = subject.split_once(':') else { return false };
    match kind {
        "case" => sql::is_event_id(name),
        "id-sha256" | "segment" => sql::is_hex(name, 64),
        "counter" => KNOWN_COUNTERS.contains(&name),
        "row" | "outcome" => name.parse::<i64>().is_ok_and(|n| n.to_string() == name),
        "store" => matches!(name, "archive" | "ledger" | "queue" | "segments"),
        _ => false,
    }
}

/// Keeps the smallest `cap` items pushed.
struct Bounded<T> {
    heap: BinaryHeap<T>,
    cap: usize,
}

impl<T: Ord> Bounded<T> {
    fn new(cap: usize) -> Self {
        Bounded { heap: BinaryHeap::new(), cap }
    }
    fn push(&mut self, item: T) {
        self.heap.push(item);
        if self.heap.len() > self.cap {
            self.heap.pop();
        }
    }
    fn into_sorted(self) -> Vec<T> {
        self.heap.into_sorted_vec()
    }
}

/// Where a case row is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Hot,
    Cold,
    Sealed,
}

/// What one case row shows on its own.
#[derive(Default)]
struct Examined {
    /// Digest-class problem, if any (one per row).
    altered: Option<Reason>,
    /// Review-record problem, if any.
    result: Option<Reason>,
    incomplete: Option<IncompleteReason>,
    /// Canonical case ids the review record cites.
    cites: BTreeSet<String>,
    /// `automatic_closing` of the review record: ledger row number and facts digest.
    closing: Option<(Option<i64>, Option<String>)>,
}

/// A reference not found in the queue or the archive; it may still be in a segment.
struct Pending {
    target: String,
    reason: Reason,
    subject: String,
    /// The citing case is already counted as incomplete, or is not a case at all.
    counted: bool,
}

struct Audit<'a> {
    opts: &'a AuditOptions<'a>,
    kind: AuditedStore,
    hot: Option<&'a Connection>,
    cold: Option<&'a Connection>,
    /// The ledger, once it has passed its own checks.
    ledger: Option<&'a Connection>,
    /// The first day whose ledger rows pruning cannot have removed yet.
    ledger_floor: Option<i64>,
    /// Sealed cases, once the catalog has been read (0 when there are no segments).
    sealed: Option<u64>,
    /// Every segment was read and passed, so an id not found in one is really not there.
    segments_whole: bool,
    counts: Counts,
    findings: Bounded<Finding>,
    incomplete: Bounded<IncompleteCase>,
    scan_limits: BTreeSet<ScanLimit>,
    counters: BTreeMap<String, i64>,
    other_counters: u64,
    pending: Vec<Pending>,
    damaged: BTreeSet<Scope>,
    rows_left: u64,
}

impl<'a> Audit<'a> {
    fn new(store: &'a Connection, kind: AuditedStore, opts: &'a AuditOptions<'a>) -> Self {
        let queue = kind == AuditedStore::Queue;
        let absent = matches!(opts.segments, Companion::Absent);
        Audit {
            opts,
            kind,
            hot: queue.then_some(store),
            cold: if queue { opts.archive.present() } else { Some(store) },
            ledger: None,
            ledger_floor: None,
            sealed: absent.then_some(0),
            segments_whole: absent,
            counts: Counts::default(),
            findings: Bounded::new(opts.limits.max_findings.min(MAX_FINDINGS)),
            incomplete: Bounded::new(opts.limits.max_incomplete.min(MAX_INCOMPLETE_LISTED)),
            scan_limits: BTreeSet::new(),
            counters: BTreeMap::new(),
            other_counters: 0,
            pending: Vec::new(),
            damaged: BTreeSet::new(),
            rows_left: opts.limits.max_rows.min(MAX_ROWS),
        }
    }

    fn run(&mut self) -> Result<()> {
        // The ledger's checks come first: cases are compared with it as they are read.
        if let Some(conn) = self.opts.ledger.present() {
            let outcome = self.open_ledger(conn);
            self.settle(Scope::Ledger, outcome)?;
        }
        if let Some(conn) = self.hot {
            let outcome = self.read_queue(conn);
            self.settle(Scope::Queue, outcome)?;
        }
        if let Some(conn) = self.cold {
            let outcome = self.read_archive(conn);
            self.settle(Scope::Archive, outcome)?;
        }
        let mut reader = None;
        if let Some(directory) = self.opts.segments.present() {
            reader = self.open_segments(directory)?;
            if let Some(reader) = &reader {
                let outcome = self.read_segments(reader, directory);
                self.settle(Scope::Segments, outcome)?;
            }
        }
        if let Some(conn) = self.ledger {
            let outcome = self.read_ledger(conn);
            self.settle(Scope::Ledger, outcome)?;
        }
        let outcome = self.resolve_pending(reader.as_ref());
        self.settle(Scope::Segments, outcome)?;
        if let Some(conn) = self.hot {
            let read = self.read_counters(conn);
            if read.is_ok() {
                self.compare_totals();
            }
            self.settle(Scope::Queue, read)?;
        }
        Ok(())
    }

    fn report(mut self) -> CustodyReport {
        let c = &mut self.counts;
        c.total_cases = c.hot_cases.saturating_add(c.archived_cases).saturating_add(c.sealed_cases);
        let mut unchecked = BTreeSet::new();
        if self.kind == AuditedStore::Archive {
            unchecked.insert(Scope::Queue);
        } else if self.opts.archive.unchecked() {
            unchecked.insert(Scope::Archive);
        }
        if self.opts.segments.unchecked() {
            unchecked.insert(Scope::Segments);
        }
        if self.opts.ledger.unchecked() {
            unchecked.insert(Scope::Ledger);
        }
        let (findings, incomplete) = (self.findings.into_sorted(), self.incomplete.into_sorted());
        let mut report = CustodyReport {
            schema: SCHEMA.to_owned(),
            authority: Authority::None,
            read_only_verified: true,
            status: Status::ScanIncomplete,
            store: self.kind,
            unchecked: unchecked.into_iter().collect(),
            scan_limits: self.scan_limits.into_iter().collect(),
            truncated: (findings.len() as u64) < self.counts.total_anomalies,
            incomplete_truncated: (incomplete.len() as u64) < self.counts.incomplete_cases,
            counts: self.counts,
            counters: self.counters,
            other_counters: self.other_counters,
            findings,
            incomplete,
        };
        report.status = report.outcome();
        report
    }

    // ---- recording ----

    fn add(&mut self, reason: Reason, subject: String) {
        self.add_numbers(reason, subject, None);
    }

    fn add_numbers(&mut self, reason: Reason, subject: String, numbers: Option<(i64, i64)>) {
        let class = reason.class();
        let c = &mut self.counts;
        let count = match class {
            FindingClass::DigestMismatch => &mut c.digest_mismatches,
            FindingClass::SegmentGap => &mut c.segment_gaps,
            FindingClass::DanglingReference => &mut c.dangling_refs,
            FindingClass::CounterRegression => &mut c.counter_regressions,
            FindingClass::InvalidRecord => &mut c.invalid_records,
        };
        *count = count.saturating_add(1);
        c.total_anomalies = c.total_anomalies.saturating_add(1);
        let (expected, found) = numbers.unzip();
        self.findings.push(Finding { class, reason, subject, expected, found });
    }

    fn add_incomplete(&mut self, reason: IncompleteReason, subject: String) {
        self.counts.incomplete_cases = self.counts.incomplete_cases.saturating_add(1);
        self.incomplete.push(IncompleteCase { reason, subject });
    }

    fn unverified(&mut self, n: u64) {
        self.counts.unverified_refs = self.counts.unverified_refs.saturating_add(n);
    }

    fn damage(&mut self, scope: Scope) {
        if self.damaged.insert(scope) {
            self.add(Reason::StoreDamaged, scope.subject().to_owned());
        }
    }

    /// End of one phase: a deadline or unreadable pages stop the phase, not the report. Any
    /// other storage error is the caller's.
    fn settle(&mut self, scope: Scope, outcome: Result<()>) -> Result<()> {
        match outcome {
            Err(e) if is_deadline(&e) => {
                self.scan_limits.insert(ScanLimit::Deadline);
            }
            Err(e) if is_damage(&e) => {
                self.damage(scope);
                self.scan_limits.insert(ScanLimit::StoreDamaged);
            }
            other => return other,
        }
        Ok(())
    }

    /// One more row may be read: the deadline and the row bound.
    fn take_row(&mut self) -> Result<bool> {
        deadline::budget(self.opts.deadline.as_ref())?;
        if self.rows_left == 0 {
            self.scan_limits.insert(ScanLimit::RowLimit);
            return Ok(false);
        }
        self.rows_left -= 1;
        Ok(true)
    }

    fn check_integrity(&mut self, conn: &Connection, scope: Scope) -> Result<()> {
        deadline::budget(self.opts.deadline.as_ref())?;
        let answer: String = conn.query_row("PRAGMA main.integrity_check(1)", [], |r| r.get(0))?;
        if answer != "ok" {
            self.damage(scope);
        }
        Ok(())
    }

    // ---- references ----

    /// Follow a reference to a case. `counted` as in [`Pending`].
    fn refer(&mut self, target: &str, reason: Reason, subject: &str, counted: bool) -> Result<()> {
        if let Some(hot) = self.hot
            && (holds(hot, "SELECT 1 FROM main.events WHERE id=?1", target)?
                || holds(hot, "SELECT 1 FROM main.archived_events WHERE id=?1", target)?)
        {
            // A marker is followed on its own, so a reference to a marked case is not reported twice.
            return Ok(());
        }
        if let Some(cold) = self.cold
            && holds(cold, "SELECT 1 FROM main.events WHERE id=?1", target)?
        {
            return Ok(());
        }
        if self.pending.len() >= MAX_PENDING_REFS {
            self.scan_limits.insert(ScanLimit::RowLimit);
            self.unverified(1);
            return Ok(());
        }
        self.pending.push(Pending { target: target.to_owned(), reason, subject: subject.to_owned(), counted });
        Ok(())
    }

    /// Look the remaining references up in the segments; what is still not found is dangling if
    /// every store was read, and unverified otherwise.
    fn resolve_pending(&mut self, reader: Option<&SegmentReader>) -> Result<()> {
        let pending = std::mem::take(&mut self.pending);
        let whole = self.hot.is_some() && !self.opts.archive.unchecked() && self.segments_whole;
        let found = if whole { self.sealed_ids(reader, &pending) } else { Ok(None) };
        let found = match found {
            Ok(Some(found)) => found,
            other => {
                self.unverified(pending.len() as u64);
                return other.map(|_| ());
            }
        };
        let mut said = BTreeSet::new();
        for p in pending {
            if found.contains(&p.target) || !said.insert((p.reason, p.subject.clone())) {
                continue;
            }
            if !p.counted {
                self.add_incomplete(IncompleteReason::LinkedEvidenceMissing, p.subject.clone());
            }
            self.add(p.reason, p.subject);
        }
        Ok(())
    }

    fn sealed_ids(&self, reader: Option<&SegmentReader>, pending: &[Pending]) -> Result<Option<BTreeSet<String>>> {
        let mut found = BTreeSet::new();
        let Some(reader) = reader else { return Ok(Some(found)) };
        // A segment only ever holds canonical ids (its own check), so no other can be in one.
        let wanted: BTreeSet<&String> = pending.iter().map(|p| &p.target).filter(|t| sql::is_event_id(t)).collect();
        let wanted: Vec<String> = wanted.into_iter().cloned().collect();
        for ids in wanted.chunks(LOOKUP_IDS) {
            match reader.find_digests(ids) {
                Ok(ids) => found.extend(ids.into_keys()),
                // A part changed, or an id is in two parts: nothing can be said from here.
                Err(e) if e.is_integrity() && !is_deadline(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        Ok(Some(found))
    }

    // ---- cases ----

    fn read_queue(&mut self, conn: &'a Connection) -> Result<()> {
        self.counts.hot_cases = unsigned(sql::query_i64(conn, "SELECT count(*) FROM main.events", [])?);
        self.check_integrity(conn, Scope::Queue)?;
        self.read_cases(conn, Place::Hot)?;
        self.read_markers(conn)?;
        if has_table(conn, "notifications")? {
            self.read_case_names(conn, "notifications", Reason::NotificationCaseMissing)?;
        }
        if has_table(conn, "notification_attempts")? {
            self.read_case_names(conn, "notification_attempts", Reason::DeliveryCaseMissing)?;
        }
        Ok(())
    }

    fn read_archive(&mut self, conn: &'a Connection) -> Result<()> {
        self.counts.archived_cases = unsigned(sql::query_i64(conn, "SELECT count(*) FROM main.events", [])?);
        self.check_integrity(conn, Scope::Archive)?;
        self.read_cases(conn, Place::Cold)
    }

    fn read_cases(&mut self, conn: &Connection, place: Place) -> Result<()> {
        let (columns, max): (&[&str], i64) = match place {
            Place::Hot => (&HOT_COLUMNS, MAX_HOT_ROW_BYTES),
            Place::Cold | Place::Sealed => (&segments::COLUMNS, crate::retention::MAX_ARCHIVED_RECORD_BYTES),
        };
        let size = columns.iter().map(|c| format!("coalesce(length(CAST({c} AS BLOB)),0)")).collect::<Vec<_>>();
        let list = format!(
            "SELECT rowid,{},{},{} FROM main.events ORDER BY rowid",
            short_text("id"),
            short_text("state"),
            size.join("+")
        );
        let one = format!("SELECT {} FROM main.events WHERE rowid=?1", columns.join(","));
        let mut list = conn.prepare(&list)?;
        let mut one = conn.prepare(&one)?;
        let mut rows = list.query([])?;
        while let Some(row) = rows.next()? {
            if !self.take_row()? {
                break;
            }
            let rowid: i64 = row.get(0)?;
            let id = text(row.get(1)?);
            let state = text(row.get(2)?);
            let bytes: i64 = row.get(3)?;
            let record = if bytes > max { None } else { read_map(&mut one, rowid)? };
            self.read_case(place, rowid, id.as_deref(), state.as_deref(), record.as_ref())?;
        }
        Ok(())
    }

    /// One case row. `record` is absent when the row cannot be read whole.
    fn read_case(
        &mut self,
        place: Place,
        rowid: i64,
        id: Option<&str>,
        state: Option<&str>,
        record: Option<&Map>,
    ) -> Result<()> {
        let subject = id.map_or_else(|| format!("row:{rowid}"), case_subject);
        let known = match state.map(State::parse) {
            Some(Ok(State::NeedsReview | State::Incomplete)) => true,
            Some(Ok(State::Pending | State::Processing)) => place == Place::Hot,
            _ => false,
        };
        if !known {
            self.add(Reason::StateInvalid, subject.clone());
        }
        let seen = match (id, record) {
            (Some(id), Some(record)) => examine(place, id, state, record),
            // The state is still known, so an incomplete case stays visible.
            _ => Examined {
                altered: Some(Reason::RecordUnreadable),
                incomplete: (state == Some("incomplete")).then_some(IncompleteReason::StoredIncomplete),
                ..Examined::default()
            },
        };
        for reason in [seen.altered, seen.result].into_iter().flatten() {
            self.add(reason, subject.clone());
        }
        if let Some(reason) = seen.incomplete {
            self.add_incomplete(reason, subject.clone());
        }
        let Some(id) = id else { return Ok(()) };
        self.read_custody(place, id, &subject)?;
        for target in seen.cites.iter().filter(|t| t.as_str() != id) {
            self.refer(target, Reason::EvidenceReferenceMissing, &subject, seen.incomplete.is_some())?;
        }
        if let Some((seq, facts)) = seen.closing {
            let updated = sql::number(record.and_then(|r| r.get("updated")));
            self.read_closing_link(id, &subject, seq, facts.as_deref(), updated)?;
        }
        Ok(())
    }

    /// Every case is held in exactly one place, and the archive has the queue's marker for it.
    fn read_custody(&mut self, place: Place, id: &str, subject: &str) -> Result<()> {
        let Some(hot) = self.hot else { return Ok(()) };
        let in_hot = place != Place::Hot && holds(hot, "SELECT 1 FROM main.events WHERE id=?1", id)?;
        let marked = holds(hot, "SELECT 1 FROM main.archived_events WHERE id=?1", id)?;
        let in_cold = match self.cold {
            Some(cold) if place == Place::Sealed => holds(cold, "SELECT 1 FROM main.events WHERE id=?1", id)?,
            _ => false,
        };
        if in_hot || in_cold || (marked && place != Place::Cold) {
            self.add(Reason::CaseHeldTwice, subject.to_owned());
        }
        if place == Place::Cold && !marked {
            self.add(Reason::ArchiveMarkerMissing, subject.to_owned());
        }
        Ok(())
    }

    /// Every marker has its archived record, with the same body digest.
    fn read_markers(&mut self, conn: &Connection) -> Result<()> {
        let archive = match self.opts.archive {
            Companion::Present(archive) => Some(archive),
            Companion::Absent => None,
            Companion::NotChecked => {
                let markers = sql::query_i64(conn, "SELECT count(*) FROM main.archived_events", [])?;
                self.unverified(unsigned(markers));
                return Ok(());
            }
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT rowid,{},{} FROM main.archived_events ORDER BY rowid",
            short_text("id"),
            short_text("body_digest")
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if !self.take_row()? {
                break;
            }
            let rowid: i64 = row.get(0)?;
            let id = text(row.get(1)?);
            let digest: Option<Vec<u8>> = row.get(2)?;
            let subject = id.as_deref().map_or_else(|| format!("row:{rowid}"), case_subject);
            let held: Option<Option<Vec<u8>>> = match (archive, &id) {
                (Some(archive), Some(id)) => archive
                    .prepare_cached(&format!("SELECT {} FROM main.events WHERE id=?1", short_text("body_digest")))?
                    .query_row([id], |r| r.get(0))
                    .optional()?,
                _ => None,
            };
            match held {
                None => self.add(Reason::ArchivedRecordMissing, subject),
                Some(held) if held.is_none() || held != digest => self.add(Reason::ArchivedDigestMismatch, subject),
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// The case ids a notification table names. A waiting notification's case must be in the
    /// queue (archiving removes the notification with it); a delivery attempt outlives it.
    fn read_case_names(&mut self, conn: &Connection, table: &str, reason: Reason) -> Result<()> {
        let mut stmt = conn.prepare(&format!("SELECT DISTINCT {} FROM main.{table}", short_text("event_id")))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if !self.take_row()? {
                break;
            }
            let Some(id) = text(row.get(0)?) else {
                self.add(reason, Scope::Queue.subject().to_owned());
                continue;
            };
            if reason == Reason::DeliveryCaseMissing {
                self.refer(&id, reason, &case_subject(&id), true)?;
            } else if !holds(conn, "SELECT 1 FROM main.events WHERE id=?1", &id)? {
                self.add(reason, case_subject(&id));
            }
        }
        Ok(())
    }

    // ---- segments ----

    fn open_segments(&mut self, directory: &Path) -> Result<Option<SegmentReader>> {
        let reason = match SegmentReader::open(directory, None, self.opts.deadline.clone()) {
            Ok(reader) => return Ok(Some(reader)),
            Err(e) if is_deadline(&e) => {
                self.scan_limits.insert(ScanLimit::Deadline);
                return Ok(None);
            }
            Err(e) if e.is_not_found() => Reason::SegmentCatalogMissing,
            Err(e) if e.is_integrity() || is_damage(&e) => Reason::SegmentCatalogInvalid,
            Err(e) => return Err(e),
        };
        self.add(reason, Scope::Segments.subject().to_owned());
        Ok(None)
    }

    fn read_segments(&mut self, reader: &SegmentReader, directory: &Path) -> Result<()> {
        let catalog = reader.catalog()?;
        let sealed = || catalog.iter().filter(|r| r.phase == Phase::Sealed);
        self.counts.sealed_cases = sealed().map(|r| unsigned(r.records)).sum();
        self.sealed = Some(self.counts.sealed_cases);
        let mut whole = true;
        for row in &catalog {
            deadline::budget(self.opts.deadline.as_ref())?;
            let problem = match reader.check(row) {
                Ok(_) => None,
                Err(e) if is_deadline(&e) => return Err(e),
                Err(e) if e.is_not_found() => Some(Reason::SegmentPartMissing),
                Err(e) if is_damage(&e) => Some(Reason::SegmentRecordInvalid),
                Err(e) => Some(match e.rejection() {
                    Some("segment_permissions" | "segment_size_limit" | "segment_changed") => {
                        Reason::SegmentPartUnreadable
                    }
                    Some("segment_file_integrity") => Reason::SegmentFileAltered,
                    Some("segment_catalog_integrity") => Reason::SegmentCatalogMismatch,
                    Some(_) => Reason::SegmentRecordInvalid,
                    None => return Err(e),
                }),
            };
            if let Some(reason) = problem {
                whole = false;
                self.add(reason, format!("segment:{}", row.sha256));
            } else if row.phase == Phase::Sealed {
                // A prepared part is still a copy of archived cases: checked, not counted.
                let path = reader.part_path(&row.sha256)?;
                let part = segments::read_connection(&path, self.opts.deadline.as_ref())?;
                self.read_cases(&part, Place::Sealed)?;
            }
        }
        self.segments_whole = whole;
        let known: BTreeSet<&str> = catalog.iter().map(|r| r.sha256.as_str()).collect();
        for (seen, entry) in std::fs::read_dir(directory)?.enumerate() {
            if seen >= MAX_DIRECTORY_ENTRIES {
                self.scan_limits.insert(ScanLimit::RowLimit);
                break;
            }
            let name = entry?.file_name();
            let Some(sha) = name.to_str().and_then(|n| n.strip_suffix(".sqlite")) else { continue };
            if sql::is_hex(sha, 64) && !known.contains(sha) {
                self.add(Reason::SegmentPartUncataloged, format!("segment:{sha}"));
            }
        }
        Ok(())
    }

    // ---- closing ledger ----

    fn open_ledger(&mut self, conn: &'a Connection) -> Result<()> {
        deadline::budget(self.opts.deadline.as_ref())?;
        match ledger::verify_known(conn, Loc::Main) {
            Ok(_) => {}
            Err(e) if e.is_integrity() => {
                self.add(Reason::ClosingLedgerInvalid, Scope::Ledger.subject().to_owned());
                return Ok(());
            }
            Err(e) => return Err(e),
        }
        self.check_integrity(conn, Scope::Ledger)?;
        // `ledger::prune` removes a row by age unless it was sampled, reopened or disagreed with.
        // So the oldest plain row left marks an age nothing has been pruned at.
        self.ledger_floor =
            conn.query_row(&format!("SELECT min(day) FROM main.auto_outcomes WHERE {PLAIN_ROW}"), [], |r| r.get(0))?;
        self.ledger = Some(conn);
        Ok(())
    }

    fn read_ledger(&mut self, conn: &Connection) -> Result<()> {
        let mut stmt = conn.prepare(&format!(
            "SELECT seq,{},{},{},{PLAIN_ROW},CASE WHEN typeof(facts)='text' AND length(CAST(facts AS BLOB))<={} \
             THEN CAST(facts AS BLOB) END FROM main.auto_outcomes ORDER BY seq",
            short_text("case_id"),
            short_text("anchor_case_id"),
            short_text("facts_sha256"),
            ledger::MAX_FACTS_BYTES
        ))?;
        let mut rows = stmt.query([])?;
        // The last row number, once past the oldest plain row: rows are numbered as they are
        // decided, so nothing after that one is old enough to have been pruned.
        let mut last: Option<i64> = None;
        while let Some(row) = rows.next()? {
            if !self.take_row()? {
                break;
            }
            let seq: i64 = row.get(0)?;
            let (case_id, digest) = (text(row.get(1)?), text(row.get(3)?));
            let facts: Option<Vec<u8>> = row.get(5)?;
            let subject = format!("outcome:{seq}");
            let computed = facts.map(|f| spud_proto::digest::sha256_hex(&f));
            if computed.is_none() || computed.as_ref().map(|d| d.as_str()) != digest.as_deref() {
                self.add(Reason::ClosingFactsAltered, subject.clone());
            }
            if let Some(last) = last
                && seq.saturating_sub(last) > 1
            {
                self.add_numbers(Reason::ClosingSequenceGap, subject.clone(), Some((last.saturating_add(1), seq)));
            }
            if last.is_some() || row.get::<_, bool>(4)? {
                last = Some(seq);
            }
            match case_id {
                Some(id) => self.refer(&id, Reason::ClosingCaseMissing, &subject, true)?,
                None => self.add(Reason::ClosingCaseMissing, subject.clone()),
            }
            if let Some(anchor) = text(row.get(2)?) {
                self.refer(&anchor, Reason::ClosingCaseMissing, &subject, true)?;
            }
        }
        Ok(())
    }

    /// A case that says it was closed automatically, and the ledger's row for it.
    fn read_closing_link(
        &mut self,
        id: &str,
        subject: &str,
        seq: Option<i64>,
        facts: Option<&str>,
        updated: Option<f64>,
    ) -> Result<()> {
        let Some(conn) = self.ledger else {
            match self.opts.ledger {
                Companion::Absent => self.add(Reason::ClosingOutcomeMissing, subject.to_owned()),
                _ => self.unverified(1),
            }
            return Ok(());
        };
        let row: Option<(i64, Option<Vec<u8>>)> = conn
            .prepare_cached(&format!(
                "SELECT seq,{} FROM main.auto_outcomes WHERE case_id=?1 AND outcome='closed'",
                short_text("facts_sha256")
            ))?
            .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        match row {
            Some((row_seq, digest)) => {
                if Some(row_seq) != seq || text(digest).as_deref() != facts {
                    self.add(Reason::ClosingLinkMismatch, subject.to_owned());
                }
            }
            // The case was last changed when it was closed. A closing older than the floor may
            // have been pruned.
            None => match (updated, self.ledger_floor) {
                (Some(updated), Some(floor)) if ledger::day_of(updated as i64) >= floor => {
                    self.add(Reason::ClosingOutcomeMissing, subject.to_owned());
                }
                _ => self.unverified(1),
            },
        }
        Ok(())
    }

    // ---- running totals ----

    fn read_counters(&mut self, conn: &Connection) -> Result<()> {
        deadline::budget(self.opts.deadline.as_ref())?;
        for (table, name, value, prefix) in COUNTER_TABLES {
            if !has_table(conn, table)? {
                continue;
            }
            let mut stmt = conn.prepare(&format!(
                "SELECT {},CASE WHEN typeof({value})='integer' THEN {value} END FROM main.{table} LIMIT {}",
                short_text(name),
                MAX_COUNTER_ROWS + 1
            ))?;
            let mut rows = stmt.query([])?;
            let mut read = 0;
            while let Some(row) = rows.next()? {
                if read == MAX_COUNTER_ROWS {
                    self.scan_limits.insert(ScanLimit::RowLimit);
                    break;
                }
                read += 1;
                let name = text(row.get(0)?).map(|n| format!("{prefix}{n}"));
                let known = name.as_deref().filter(|n| KNOWN_COUNTERS.contains(n));
                let value = row.get::<_, Option<i64>>(1)?.filter(|v| *v >= 0);
                match (known, value) {
                    (Some(name), Some(value)) => {
                        self.counters.insert(name.to_owned(), value);
                    }
                    (Some(name), None) => self.add(Reason::CounterInvalid, format!("counter:{name}")),
                    (None, value) => {
                        self.other_counters = self.other_counters.saturating_add(1);
                        if value.is_none() {
                            self.add(Reason::CounterInvalid, case_subject(name.as_deref().unwrap_or_default()));
                        }
                    }
                }
            }
        }
        if self.scan_limits.contains(&ScanLimit::StoreDamaged) {
            // The cases could not all be counted; that is already reported.
            return Ok(());
        }
        // Nothing is ever deleted: a case the queue accepted is in the queue, marked as
        // archived, or sealed; a case it archived is marked or sealed.
        let markers = unsigned(sql::query_i64(conn, "SELECT count(*) FROM main.archived_events", [])?);
        let archived = markers.saturating_add(self.sealed.unwrap_or(0));
        let held = self.counts.hot_cases.saturating_add(archived);
        for (name, held, missing) in [
            ("accepted_events", held, Reason::AcceptedEvidenceMissing),
            ("archived_cases", archived, Reason::ArchivedEvidenceMissing),
        ] {
            let held = i64::try_from(held).unwrap_or(i64::MAX);
            let total = self.counters.get(name).copied().unwrap_or(0);
            let subject = format!("counter:{name}");
            if total < held {
                self.add_numbers(Reason::CounterBehindEvidence, subject, Some((held, total)));
            } else if total > held && self.sealed.is_some() {
                self.add_numbers(missing, subject, Some((total, held)));
            } else if total > held {
                self.unverified(unsigned(total.saturating_sub(held)));
            }
        }
        Ok(())
    }

    fn compare_totals(&mut self) {
        let Some(baseline) = self.opts.baseline else { return };
        let damaged = self.scan_limits.contains(&ScanLimit::StoreDamaged);
        for (name, was) in &baseline.counters {
            let now = self.counters.get(name).copied().unwrap_or(0);
            if now < *was {
                self.add_numbers(Reason::CounterFell, format!("counter:{name}"), Some((*was, now)));
            }
        }
        // Cases move between the queue, the archive and the segments, so only totals over all
        // three compare.
        let then = !baseline.unchecked.iter().any(|s| matches!(s, Scope::Archive | Scope::Segments));
        if then && !damaged && !self.opts.archive.unchecked() && self.sealed.is_some() {
            let c = &self.counts;
            let now = c.hot_cases.saturating_add(c.archived_cases).saturating_add(c.sealed_cases);
            if now < baseline.counts.total_cases {
                let number = |n| i64::try_from(n).unwrap_or(i64::MAX);
                self.add_numbers(
                    Reason::CaseTotalFell,
                    Scope::Queue.subject().to_owned(),
                    Some((number(baseline.counts.total_cases), number(now))),
                );
            }
        }
    }
}

/// A ledger row that `ledger::prune` removes by age alone.
const PLAIN_ROW: &str = "(sampled_day IS NULL AND reopened_at IS NULL AND review IS NULL)";

/// A whole row, or `None` if it holds a value no digest can cover (a blob, text that is not
/// UTF-8, a number that is not finite).
fn read_map(stmt: &mut rusqlite::Statement<'_>, rowid: i64) -> Result<Option<Map>> {
    let names: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let mut rows = stmt.query([rowid])?;
    let Some(row) = rows.next()? else { return Ok(None) };
    let mut map = Map::new();
    for (i, name) in names.into_iter().enumerate() {
        match sql::to_value(row.get_ref(i)?) {
            Ok(value) => {
                map.insert(name, value);
            }
            Err(_) => return Ok(None),
        }
    }
    Ok(Some(map))
}

/// The one digest-class problem of a readable row, most telling first.
fn altered(place: Place, id: &str, record: &Map) -> Option<Reason> {
    let stored = |name: &str| record.get(name).and_then(Value::as_str);
    let Some(Ok(body)) = stored("body").map(|b| sql::strict_json(b, &sql::BODY_LIMITS)) else {
        return Some(Reason::RecordUnreadable);
    };
    let Some(event) = body.as_object() else { return Some(Reason::RecordUnreadable) };
    if !sql::digest_matches(&body, stored("body_digest")) {
        return Some(Reason::BodyDigestMismatch);
    }
    if place != Place::Hot {
        let computed = spud_proto::digest::digest_excluding(record, "record_digest");
        if stored("record_digest") != Some(computed.as_str()) {
            return Some(Reason::RecordDigestMismatch);
        }
    }
    let stated = event.get("event_id").and_then(Value::as_str);
    if stated != Some(id) || spud_proto::digest::event_id_for(event).as_str() != id {
        return Some(Reason::EventIdentityMismatch);
    }
    None
}

fn examine(place: Place, id: &str, state: Option<&str>, record: &Map) -> Examined {
    let mut seen = Examined { altered: altered(place, id, record), ..Examined::default() };
    let finished = matches!(state, Some("needs_review" | "incomplete"));
    let result = match record.get("result") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => match sql::strict_json(s, &sql::RESULT_LIMITS) {
            Ok(Value::Object(result)) => Some(result),
            _ => {
                seen.result = Some(Reason::ResultUnreadable);
                None
            }
        },
        Some(_) => {
            seen.result = Some(Reason::ResultUnreadable);
            None
        }
    };
    let said = |name: &str| result.as_ref().and_then(|r| r.get(name)).and_then(Value::as_str).unwrap_or_default();
    if state == Some("incomplete") {
        seen.incomplete = Some(IncompleteReason::StoredIncomplete);
    } else if finished && said("status") == "incomplete" {
        seen.incomplete = Some(IncompleteReason::RecordedIncomplete);
    } else if finished && result.is_none() && seen.result.is_none() {
        seen.incomplete = Some(IncompleteReason::ReviewRecordMissing);
    }
    let Some(result) = &result else { return seen };
    if finished && State::finish(said("status"), said("execution")).ok().map(State::as_str) != state {
        seen.result = Some(Reason::StateResultMismatch);
    }
    seen.cites = cited(result);
    seen.closing = result.get("automatic_closing").map(|closing| {
        let facts = closing.get("facts_sha256").and_then(Value::as_str).map(str::to_owned);
        (closing.get("ledger_seq").and_then(Value::as_i64), facts)
    });
    seen
}

/// The canonical case ids a review record cites. Any other citation (an alias, a context item)
/// names nothing in these stores.
fn cited(result: &Map) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut take = |value: Option<&Value>| {
        let items = match value {
            Some(Value::Array(items)) => items.as_slice(),
            Some(one) => std::slice::from_ref(one),
            None => &[],
        };
        out.extend(items.iter().filter_map(Value::as_str).filter(|s| sql::is_event_id(s)).map(str::to_owned));
    };
    for name in ["seed_id", "evidence_ids", "context_evidence_ids", "group_citations"] {
        take(result.get(name));
    }
    take(result.get("group_review").and_then(|g| g.get("seed_event_id")));
    for name in ["primary_evidence", "context_evidence"] {
        take(result.get("verdict").and_then(|v| v.get(name)));
    }
    out
}
