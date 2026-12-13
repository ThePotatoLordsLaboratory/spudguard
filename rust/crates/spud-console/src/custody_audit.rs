//! The case custody page: a read-only view of one report of `spud-cases`' custody audit
//! (`spudguard.case-custody-audit.v1`): whether the stored cases are whole, which are incomplete,
//! and what the audit was not given to check.
//!
//! Rules:
//! - Pure: bytes in, markup out. No I/O; nothing here opens a store, runs an audit, or repairs,
//!   closes or reopens a case.
//! - This crate does not depend on `spud-cases`, so its schema is written out again here, as
//!   strictly as its own reader keeps it: a status, a count or a list the rest of the report does
//!   not bear out refuses the report whole.
//! - **An incomplete case is not damage.** It is evidence kept as it is, so it has a card of its
//!   own and never adds to, or hides among, the integrity anomalies.
//! - **What was not checked is never shown as clean.** A store the audit was not given, a
//!   reference it could not follow and a scan that stopped are said before anything else but
//!   damage itself, and each takes "none found" away.
//! - **Nothing on the page is drawn as good.** The report carries no time, so nothing in it can be
//!   read as what is so now.
//! - Every word on the page is fixed here. What is drawn of the file is numbers, hex digests and
//!   names of fixed lists, each checked before it is drawn: no free text has a place in it.

use std::collections::BTreeMap;

use maud::{Markup, html};
use serde::Deserialize;
use spud_proto::strict::Limits;

use crate::bounded_json::{nullable, parse_canonical};
use crate::logic::Tone;
use crate::views::{badge, card, fold, kv, notice};

/// The schema the report names.
pub const REPORT_SCHEMA: &str = "spudguard.case-custody-audit.v1";
/// Largest report read, in bytes (the writer's own bound).
pub const MAX_REPORT_JSON_BYTES: usize = 256 * 1024;
/// Most anomalies listed (the writer counts the rest).
pub const MAX_FINDINGS: usize = 256;
/// Most incomplete cases listed (the writer counts the rest).
pub const MAX_INCOMPLETE_LISTED: usize = 256;
/// Strict JSON limits for the report.
pub const REPORT_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_REPORT_JSON_BYTES,
    max_depth: 4,
    max_string_bytes: 96,
    max_container_items: 256,
    max_total_values: 4096,
    allow_floats: false,
};

/// The page's title.
pub const TITLE: &str = "Case custody audit";
/// The alert a page with an anomaly opens with.
pub const ANOMALIES: &str = "The audit found damaged or missing evidence.";
/// The notice of a page on which something was not checked.
pub const NOT_ALL_CHECKED: &str = "Not everything was checked.";
/// The notice of a page whose audit stopped early.
pub const STOPPED: &str = "The audit did not finish.";

/// Not canonical JSON of this schema's shape, or over a bound.
const FORMAT: &str = "custody_audit_format";
/// Another schema or version.
const UNSUPPORTED: &str = "custody_audit_unsupported";
/// It claims authority.
const AUTHORITY: &str = "custody_audit_claims_authority";
/// Its members contradict each other.
const CONTRADICTION: &str = "custody_audit_contradiction";

type Result<T> = std::result::Result<T, &'static str>;

// ------------------------------------------------------------------ codes

/// The kind of store the audit was pointed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AuditedStore {
    Queue,
    Archive,
}

/// A store, in the writer's own order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    Archive,
    Ledger,
    Queue,
    Segments,
}

impl Scope {
    /// As the page lists them.
    const ALL: [Scope; 4] = [Scope::Queue, Scope::Archive, Scope::Segments, Scope::Ledger];

    const fn words(self) -> &'static str {
        match self {
            Scope::Archive => "Cold archive",
            Scope::Ledger => "Closing ledger",
            Scope::Queue => "Work queue",
            Scope::Segments => "Archive segments",
        }
    }

    const fn in_a_sentence(self) -> &'static str {
        match self {
            Scope::Archive => "the cold archive",
            Scope::Ledger => "the closing ledger",
            Scope::Queue => "the work queue",
            Scope::Segments => "the archive segments",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "archive" => Some(Scope::Archive),
            "ledger" => Some(Scope::Ledger),
            "queue" => Some(Scope::Queue),
            "segments" => Some(Scope::Segments),
            _ => None,
        }
    }
}

/// Why the audit stopped, in the writer's own order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ScanLimit {
    Deadline,
    RowLimit,
    StoreDamaged,
}

impl ScanLimit {
    const fn words(self) -> &'static str {
        match self {
            ScanLimit::Deadline => "It ran out of time.",
            ScanLimit::RowLimit => "It reached the most it reads in one run.",
            ScanLimit::StoreDamaged => "A store could not be read any further.",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    AnomaliesFound,
    ScanIncomplete,
    NoAnomaliesFound,
}

/// The classes of anomaly, in the writer's own order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Class {
    DigestMismatch,
    SegmentGap,
    DanglingReference,
    CounterRegression,
    InvalidRecord,
}

impl Class {
    const ALL: [Class; 5] =
        [Class::DigestMismatch, Class::SegmentGap, Class::DanglingReference, Class::CounterRegression, Class::InvalidRecord];

    /// Its name, and what it means.
    const fn words(self) -> (&'static str, &'static str) {
        match self {
            Class::DigestMismatch => ("Digest mismatches", "Stored evidence is not what its digest says, or cannot be read to check it."),
            Class::SegmentGap => ("Segment gaps", "Evidence the store's own records say exists is gone without a trace."),
            Class::DanglingReference => ("Dangling references", "A record points at something no store holds, or belongs to nothing."),
            Class::CounterRegression => ("Running totals that fell", "A total that only grows went down, or is lower than the evidence proves."),
            Class::InvalidRecord => ("Invalid records", "A record contradicts itself, cannot be read, or is held twice."),
        }
    }
}

/// The reasons, in the writer's own order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    BodyDigestMismatch,
    RecordDigestMismatch,
    EventIdentityMismatch,
    RecordUnreadable,
    ArchivedDigestMismatch,
    SegmentFileAltered,
    SegmentCatalogMismatch,
    SegmentRecordInvalid,
    ClosingFactsAltered,
    ClosingLinkMismatch,
    SegmentCatalogMissing,
    SegmentPartMissing,
    SegmentPartUnreadable,
    SegmentPartUncataloged,
    AcceptedEvidenceMissing,
    ArchivedEvidenceMissing,
    CaseTotalFell,
    ClosingSequenceGap,
    ArchivedRecordMissing,
    ArchiveMarkerMissing,
    EvidenceReferenceMissing,
    NotificationCaseMissing,
    DeliveryCaseMissing,
    ClosingCaseMissing,
    ClosingOutcomeMissing,
    CounterBehindEvidence,
    CounterFell,
    CounterInvalid,
    StoreDamaged,
    SegmentCatalogInvalid,
    ClosingLedgerInvalid,
    StateInvalid,
    StateResultMismatch,
    ResultUnreadable,
    CaseHeldTwice,
}

impl Reason {
    /// The one class it counts under.
    const fn class(self) -> Class {
        use Reason::*;
        match self {
            BodyDigestMismatch | RecordDigestMismatch | EventIdentityMismatch | RecordUnreadable | ArchivedDigestMismatch
            | SegmentFileAltered | SegmentCatalogMismatch | SegmentRecordInvalid | ClosingFactsAltered | ClosingLinkMismatch => {
                Class::DigestMismatch
            }
            SegmentCatalogMissing | SegmentPartMissing | SegmentPartUnreadable | SegmentPartUncataloged | AcceptedEvidenceMissing
            | ArchivedEvidenceMissing | CaseTotalFell | ClosingSequenceGap => Class::SegmentGap,
            ArchivedRecordMissing | ArchiveMarkerMissing | EvidenceReferenceMissing | NotificationCaseMissing | DeliveryCaseMissing
            | ClosingCaseMissing | ClosingOutcomeMissing => Class::DanglingReference,
            CounterBehindEvidence | CounterFell | CounterInvalid => Class::CounterRegression,
            StoreDamaged | SegmentCatalogInvalid | ClosingLedgerInvalid | StateInvalid | StateResultMismatch | ResultUnreadable
            | CaseHeldTwice => Class::InvalidRecord,
        }
    }

    /// Its name in the file, and what it says.
    const fn words(self) -> (&'static str, &'static str) {
        use Reason::*;
        match self {
            BodyDigestMismatch => ("body_digest_mismatch", "What the case holds does not match its digest."),
            RecordDigestMismatch => ("record_digest_mismatch", "The archived record does not match its digest."),
            EventIdentityMismatch => ("event_identity_mismatch", "The case's id is not the one its contents give."),
            RecordUnreadable => ("record_unreadable", "The case cannot be read, so its digest cannot be checked."),
            ArchivedDigestMismatch => ("archived_digest_mismatch", "The queue and the archive disagree about what the case holds."),
            SegmentFileAltered => ("segment_file_altered", "The segment file is not the one its name says."),
            SegmentCatalogMismatch => ("segment_catalog_mismatch", "The segment does not hold what the catalog says."),
            SegmentRecordInvalid => ("segment_record_invalid", "The segment, or a record in it, fails its own checks."),
            ClosingFactsAltered => ("closing_facts_altered", "The facts a closing was decided on do not match their digest."),
            ClosingLinkMismatch => ("closing_link_mismatch", "The case and the ledger disagree about its closing."),
            SegmentCatalogMissing => ("segment_catalog_missing", "The segment catalog is missing."),
            SegmentPartMissing => ("segment_part_missing", "A segment file the catalog names is missing."),
            SegmentPartUnreadable => ("segment_part_unreadable", "A segment file the catalog names is not a private file that could be read."),
            SegmentPartUncataloged => ("segment_part_uncataloged", "A segment file the catalog does not name."),
            AcceptedEvidenceMissing => ("accepted_evidence_missing", "Fewer cases are held than the queue accepted."),
            ArchivedEvidenceMissing => ("archived_evidence_missing", "Fewer archived cases are held than the queue archived."),
            CaseTotalFell => ("case_total_fell", "Fewer cases are held than an earlier audit counted."),
            ClosingSequenceGap => ("closing_sequence_gap", "Ledger entries are missing where none can have been cleared away."),
            ArchivedRecordMissing => ("archived_record_missing", "The queue says the case is archived, and the archive does not hold it."),
            ArchiveMarkerMissing => ("archive_marker_missing", "The archive holds a case the queue never marked as archived."),
            EvidenceReferenceMissing => ("evidence_reference_missing", "Its review cites a case no store holds."),
            NotificationCaseMissing => ("notification_case_missing", "A notification waits for a case that is not in the queue."),
            DeliveryCaseMissing => ("delivery_case_missing", "A delivery was tried for a case no store holds."),
            ClosingCaseMissing => ("closing_case_missing", "The ledger closed a case no store holds."),
            ClosingOutcomeMissing => ("closing_outcome_missing", "The case says the ledger recorded its closing, and the ledger did not."),
            CounterBehindEvidence => ("counter_behind_evidence", "The total is lower than the evidence held proves."),
            CounterFell => ("counter_fell", "The total is lower than at an earlier audit."),
            CounterInvalid => ("counter_invalid", "The total is below zero, or not a whole number."),
            StoreDamaged => ("store_damaged", "The store failed its own integrity check, or could not be read on."),
            SegmentCatalogInvalid => ("segment_catalog_invalid", "The segment catalog fails its own checks."),
            ClosingLedgerInvalid => ("closing_ledger_invalid", "The closing ledger fails its own checks."),
            StateInvalid => ("state_invalid", "The case is in a state no case can be in."),
            StateResultMismatch => ("state_result_mismatch", "The case's state is not the one its review ends in."),
            ResultUnreadable => ("result_unreadable", "The case's review record cannot be read."),
            CaseHeldTwice => ("case_held_twice", "The case is held in two places at once."),
        }
    }
}

/// Why a case is incomplete, in the writer's own order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum IncompleteReason {
    StoredIncomplete,
    RecordedIncomplete,
    ReviewRecordMissing,
    LinkedEvidenceMissing,
}

impl IncompleteReason {
    /// Its name in the file, and what it says.
    const fn words(self) -> (&'static str, &'static str) {
        match self {
            IncompleteReason::StoredIncomplete => ("stored_incomplete", "Its review did not finish, and it is kept as incomplete."),
            IncompleteReason::RecordedIncomplete => ("recorded_incomplete", "Its review says it did not finish, though its state does not."),
            IncompleteReason::ReviewRecordMissing => ("review_record_missing", "It is marked finished and has no review record."),
            IncompleteReason::LinkedEvidenceMissing => ("linked_evidence_missing", "Evidence its review cites is missing."),
        }
    }
}

/// The running totals a report names, sorted, as the writer lists them. It only counts others.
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

fn counter(name: &str) -> Option<&'static str> {
    KNOWN_COUNTERS.into_iter().find(|c| *c == name)
}

/// What an anomaly or an incomplete case is about: a digest, a number or a name of a fixed list.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Subject {
    /// A case, by its id.
    Case(String),
    /// Something whose id is not one the writer knows, by the digest of that id.
    Digest(String),
    /// A case row with no readable id.
    Row(i64),
    /// A segment file, by its hash.
    Segment(String),
    Counter(&'static str),
    /// A ledger entry.
    Outcome(i64),
    Store(Scope),
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Subject {
    fn parse(text: &str) -> Option<Self> {
        let (kind, name) = text.split_once(':')?;
        let digest = |s: &str| is_digest(s).then(|| s.to_owned());
        // One spelling per number.
        let number = || name.parse::<i64>().ok().filter(|n| n.to_string() == name);
        match kind {
            "case" => digest(name.strip_prefix("evt-")?).map(|_| Subject::Case(name.to_owned())),
            "id-sha256" => digest(name).map(Subject::Digest),
            "row" => number().map(Subject::Row),
            "segment" => digest(name).map(Subject::Segment),
            "counter" => counter(name).map(Subject::Counter),
            "outcome" => number().map(Subject::Outcome),
            "store" => Scope::parse(name).map(Subject::Store),
            _ => None,
        }
    }

    fn render(&self) -> Markup {
        let code = |s: &str| html! { code.wrap { (s) } };
        match self {
            Subject::Case(id) => html! { "Case " (code(id)) },
            Subject::Digest(sha) => html! { "Unknown id, digest " (code(sha)) },
            Subject::Row(n) => html! { "Case row " (n) },
            Subject::Segment(sha) => html! { "Segment " (code(sha)) },
            Subject::Counter(name) => html! { "Total " (code(name)) },
            Subject::Outcome(n) => html! { "Ledger entry " (n) },
            Subject::Store(s) => html! { (s.words()) },
        }
    }
}

// ------------------------------------------------------------------ schema

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFinding {
    class: Class,
    reason: Reason,
    subject: String,
    #[serde(deserialize_with = "nullable")]
    expected: Option<i64>,
    #[serde(deserialize_with = "nullable")]
    found: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIncomplete {
    reason: IncompleteReason,
    subject: String,
}

/// Exact counts, whatever the lists leave out.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    total_cases: u64,
    hot_cases: u64,
    archived_cases: u64,
    sealed_cases: u64,
    incomplete_cases: u64,
    dangling_refs: u64,
    digest_mismatches: u64,
    segment_gaps: u64,
    counter_regressions: u64,
    invalid_records: u64,
    total_anomalies: u64,
    unverified_refs: u64,
}

impl Counts {
    const fn of(&self, class: Class) -> u64 {
        match class {
            Class::DigestMismatch => self.digest_mismatches,
            Class::SegmentGap => self.segment_gaps,
            Class::DanglingReference => self.dangling_refs,
            Class::CounterRegression => self.counter_regressions,
            Class::InvalidRecord => self.invalid_records,
        }
    }
}

/// The report as written. Unknown members are refused, and one that is absent is refused too.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema: String,
    authority: String,
    read_only_verified: bool,
    status: Status,
    store: AuditedStore,
    unchecked: Vec<Scope>,
    scan_limits: Vec<ScanLimit>,
    counts: Counts,
    counters: BTreeMap<String, i64>,
    other_counters: u64,
    findings: Vec<RawFinding>,
    truncated: bool,
    incomplete: Vec<RawIncomplete>,
    incomplete_truncated: bool,
}

#[derive(Clone, Debug)]
struct Finding {
    reason: Reason,
    subject: Subject,
    /// What a number should be at least, and what it is.
    numbers: Option<(i64, i64)>,
}

/// A checked report.
#[derive(Clone, Debug)]
pub struct CustodyReport {
    status: Status,
    store: AuditedStore,
    unchecked: Vec<Scope>,
    scan_limits: Vec<ScanLimit>,
    counts: Counts,
    counters: Vec<(&'static str, i64)>,
    other_counters: u64,
    findings: Vec<Finding>,
    incomplete: Vec<(IncompleteReason, Subject)>,
}

// ------------------------------------------------------------------ checks

fn sum(parts: &[u64]) -> Option<u64> {
    parts.iter().try_fold(0u64, |total, n| total.checked_add(*n))
}

impl Raw {
    /// The outcome the rest of the report gives.
    fn outcome(&self) -> Status {
        if self.counts.total_anomalies > 0 {
            Status::AnomaliesFound
        } else if !self.scan_limits.is_empty() {
            Status::ScanIncomplete
        } else {
            Status::NoAnomaliesFound
        }
    }

    /// The status, the stores and the counts agree.
    fn counts_consistent(&self) -> bool {
        let c = &self.counts;
        self.status == self.outcome()
            // An archive audited on its own is audited without its queue, and only then.
            && self.unchecked.contains(&Scope::Queue) == (self.store == AuditedStore::Archive)
            && self.unchecked.is_sorted_by(|a, b| a < b)
            && self.scan_limits.is_sorted_by(|a, b| a < b)
            && sum(&[c.hot_cases, c.archived_cases, c.sealed_cases]) == Some(c.total_cases)
            && sum(&Class::ALL.map(|class| c.of(class))) == Some(c.total_anomalies)
            && self.counters.values().all(|n| *n >= 0)
    }

    /// The two lists are in order, agree with the counts, and say so when they leave anything out.
    fn lists_consistent(&self) -> bool {
        let c = &self.counts;
        let listed = |class| self.findings.iter().filter(|f| f.class == class).count() as u64;
        let (findings, incomplete) = (self.findings.len() as u64, self.incomplete.len() as u64);
        findings <= c.total_anomalies
            && self.truncated == (findings < c.total_anomalies)
            && Class::ALL.into_iter().all(|class| listed(class) <= c.of(class))
            && self.findings.is_sorted()
            && self.findings.iter().all(|f| f.class == f.reason.class() && f.expected.is_some() == f.found.is_some())
            && incomplete <= c.incomplete_cases
            && self.incomplete_truncated == (incomplete < c.incomplete_cases)
            && self.incomplete.is_sorted()
    }
}

fn check(raw: Raw) -> Result<CustodyReport> {
    if raw.schema != REPORT_SCHEMA {
        return Err(UNSUPPORTED);
    }
    if raw.authority != "none" {
        return Err(AUTHORITY);
    }
    if raw.findings.len() > MAX_FINDINGS || raw.incomplete.len() > MAX_INCOMPLETE_LISTED {
        return Err(FORMAT);
    }
    // The audit refuses a store it could write to, so a report that says otherwise is not one.
    if !raw.read_only_verified || !raw.counts_consistent() || !raw.lists_consistent() {
        return Err(CONTRADICTION);
    }
    let subject = |s: &str| Subject::parse(s).ok_or(FORMAT);
    Ok(CustodyReport {
        status: raw.status,
        store: raw.store,
        counts: raw.counts,
        counters: raw.counters.iter().map(|(name, n)| Ok((counter(name).ok_or(FORMAT)?, *n))).collect::<Result<_>>()?,
        other_counters: raw.other_counters,
        findings: raw
            .findings
            .iter()
            .map(|f| Ok(Finding { reason: f.reason, subject: subject(&f.subject)?, numbers: f.expected.zip(f.found) }))
            .collect::<Result<_>>()?,
        incomplete: raw.incomplete.iter().map(|i| Ok((i.reason, subject(&i.subject)?))).collect::<Result<_>>()?,
        unchecked: raw.unchecked,
        scan_limits: raw.scan_limits,
    })
}

/// Strictly parse and check a report.
pub fn parse(bytes: &[u8]) -> Result<CustodyReport> {
    let value = parse_canonical(bytes, &REPORT_JSON_LIMITS).ok_or(FORMAT)?;
    check(Raw::deserialize(value).map_err(|_| FORMAT)?)
}

// ------------------------------------------------------------------ render

/// "1 case", "2 cases".
fn many(n: u64, one: &str, more: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { more })
}

/// "a", "a and b", "a, b and c".
fn listed(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [most @ .., last] => format!("{} and {last}", most.join(", ")),
    }
}

impl CustodyReport {
    /// Whether the audit left anything out: a store, a reference, or the rest of its scan.
    fn partial(&self) -> bool {
        !self.unchecked.is_empty() || !self.scan_limits.is_empty() || self.counts.unverified_refs > 0
    }

    /// The stores it was not given, in a sentence.
    fn not_given(&self) -> String {
        listed(&Scope::ALL.into_iter().filter(|s| self.unchecked.contains(s)).map(Scope::in_a_sentence).collect::<Vec<_>>())
    }
}

/// The page, from a checked report.
pub fn render(r: &CustodyReport) -> Markup {
    html! {
        (notice(Tone::Unknown, "Recorded, not live.", "This is what one audit found. The report carries no time of its own, so how old it is is not known."))
        (warnings(r))
        (summary_card(r))
        (stores_card(r))
        (incomplete_card(r))
        (anomalies_card(r))
        @if !r.counters.is_empty() || r.other_counters > 0 { (totals(r)) }
        (card("What this cannot tell", None, html! {
            ul {
                li { "The stores carry no key, so whoever can rewrite a store can rewrite its digests too. An audit that finds nothing is no proof that nothing was changed." }
                li { "A case's state, and the running totals, carry no digest. They are only compared with the rest of the evidence." }
                li { "Sealed cases are counted as the segment catalog counts them, whether or not their files are there." }
            }
            p.fine { "Read-only. The console does not authenticate who wrote the report, and nothing on this page repairs, closes or reopens a case." }
        }))
    }
}

/// Damage first, then everything that was not checked.
fn warnings(r: &CustodyReport) -> Markup {
    let c = &r.counts;
    html! {
        @if c.total_anomalies > 0 {
            (notice(Tone::Bad, ANOMALIES, &format!("{} in the case records. Nothing was repaired.", many(c.total_anomalies, "integrity anomaly", "integrity anomalies"))))
        }
        @if !r.scan_limits.is_empty() {
            (notice(Tone::Warn, STOPPED, &format!(
                "{} What it did not reach is not known, and is not clean.",
                r.scan_limits.iter().map(|l| l.words()).collect::<Vec<_>>().join(" ")
            )))
        }
        @if !r.unchecked.is_empty() {
            (notice(Tone::Warn, NOT_ALL_CHECKED, &format!("The audit was not given {}. Whether any of that is whole is not known.", r.not_given())))
        }
        @if c.unverified_refs > 0 {
            (notice(Tone::Warn, "References not followed.", &format!(
                "{} could not be followed. That is neither found nor missing.",
                many(c.unverified_refs, "reference", "references")
            )))
        }
    }
}

fn summary_card(r: &CustodyReport) -> Markup {
    let c = &r.counts;
    let result = match r.status {
        Status::AnomaliesFound => html! { (badge(Tone::Bad, "Anomalies found")) " · Evidence is damaged or missing. The list is below." },
        Status::ScanIncomplete => html! { (badge(Tone::Unknown, "Not finished")) " · Nothing wrong was found before it stopped. That is not a clean result." },
        Status::NoAnomaliesFound if r.partial() => {
            html! { (badge(Tone::Unknown, "Not fully checked")) " · Nothing wrong was found in what was read. That is not a clean result." }
        }
        Status::NoAnomaliesFound => html! { (badge(Tone::Info, "No anomalies found")) " · In the stores the audit was given, when it ran." },
    };
    card(TITLE, Some("Whether the stored cases are whole, from a recorded audit"), kv(vec![
        ("Result", result),
        ("Integrity anomalies", match c.total_anomalies {
            0 if r.partial() => html! { "None found in what was read" },
            0 => html! { "None found" },
            n => badge(Tone::Bad, &n.to_string()),
        }),
        ("Incomplete cases", match c.incomplete_cases {
            0 => html! { "None among the cases read" },
            n => html! { (badge(Tone::Warn, &n.to_string())) " · Kept as they are. Not damage." },
        }),
        ("Not checked", match r.unchecked.as_slice() {
            [] if r.scan_limits.is_empty() => html! { "Every store was given to the audit, or said not to exist" },
            [] => html! { (badge(Tone::Warn, "The audit stopped early")) },
            _ => html! { (badge(Tone::Warn, &listed(&Scope::ALL.into_iter().filter(|s| r.unchecked.contains(s)).map(Scope::words).collect::<Vec<_>>()))) },
        }),
        ("References not followed", html! { (c.unverified_refs) }),
        ("Cases", html! {
            (c.total_cases) " in all: " (c.hot_cases) " in the queue, " (c.archived_cases) " in the archive, " (c.sealed_cases) " in sealed segments"
        }),
        ("Audited", html! { (match r.store {
            AuditedStore::Queue => "The work queue",
            AuditedStore::Archive => "A cold archive on its own",
        }) }),
        ("Read-only", html! { "The report says the audit could not write to any store." }),
        ("Authority", html! { "None. It allows nothing to be done." }),
    ]))
}

/// What became of each store. One the audit was not given is never drawn as read.
fn stores_card(r: &CustodyReport) -> Markup {
    let audited = match r.store {
        AuditedStore::Queue => Scope::Queue,
        AuditedStore::Archive => Scope::Archive,
    };
    card("What the audit read", Some("A store that was not checked may be whole or damaged"), kv(Scope::ALL.into_iter().map(|s| {
        (s.words(), if r.unchecked.contains(&s) {
            html! { (badge(Tone::Warn, "Not checked")) " · The audit was not given it." }
        } else if !r.scan_limits.is_empty() {
            html! { (badge(Tone::Unknown, "May not be fully read")) " · The audit stopped early." }
        } else if s == audited {
            html! { (badge(Tone::Info, "Read")) }
        } else {
            html! { (badge(Tone::Info, "Read, or said not to exist")) " · The report does not say which." }
        })
    }).collect()))
}

/// How much of a list the report leaves out.
fn left_out(total: u64, shown: usize) -> Markup {
    html! {
        @if total > shown as u64 {
            p.notice.tone-warn { "The report lists " (shown) " of " (total) "." }
        }
    }
}

/// Apart from the anomalies, always: an incomplete case is evidence, not damage.
fn incomplete_card(r: &CustodyReport) -> Markup {
    let total = r.counts.incomplete_cases;
    card("Incomplete cases", Some("Evidence kept as it is. Not damage, and not counted as an anomaly"), html! {
        @if total == 0 {
            p { @if r.partial() { "None among the cases read. What was not checked may hold some." } @else { "None among the cases read." } }
        } @else {
            p { (many(total, "case is", "cases are")) " incomplete." @if r.partial() { " What was not checked may hold more." } }
            (left_out(total, r.incomplete.len()))
            table.stack {
                thead { tr { th scope="col" { "Case" } th scope="col" { "Why it is incomplete" } } }
                tbody { @for (reason, subject) in &r.incomplete {
                    @let (code, words) = reason.words();
                    tr {
                        th scope="row" { (subject.render()) }
                        td data-label="Why it is incomplete" { (words) " " code.wrap { (code) } }
                    }
                } }
            }
        }
    })
}

fn anomalies_card(r: &CustodyReport) -> Markup {
    let total = r.counts.total_anomalies;
    card("Integrity anomalies", Some("Evidence that is damaged, missing or contradicts itself"), html! {
        @if total == 0 {
            p { @if r.partial() { "None found in what was read. What was not checked may hold some." } @else { "None found." } }
        } @else if r.partial() {
            p { "What was not checked may hold more." }
        }
        dl.kv { @for class in Class::ALL {
            @let ((name, means), n) = (class.words(), r.counts.of(class));
            div.kv-row { dt { (name) } dd { @if n == 0 { "None found" } @else { (badge(Tone::Bad, &n.to_string())) " · " (means) } } }
        } }
        @if total > 0 {
            (left_out(total, r.findings.len()))
            table.stack {
                thead { tr { th scope="col" { "Where" } th scope="col" { "What is wrong" } } }
                tbody { @for f in &r.findings {
                    @let (code, words) = f.reason.words();
                    tr {
                        th scope="row" { (f.subject.render()) }
                        td data-label="What is wrong" {
                            (words)
                            @if let Some((expected, found)) = f.numbers { " At least " (expected) " expected, " (found) " found." }
                            " " code.wrap { (code) }
                        }
                    }
                } }
            }
        }
    })
}

/// The totals a later audit is compared with.
fn totals(r: &CustodyReport) -> Markup {
    fold(None, "Running totals the audit read", html! {
        p { "A later audit can be compared with these. A total that fell is an anomaly." }
        dl.kv { @for (name, n) in &r.counters { div.kv-row { dt { code.wrap { (name) } } dd { (n) } } } }
        @if r.other_counters > 0 { p { (many(r.other_counters, "total has", "totals have")) " a name this audit does not know." } }
    })
}

#[cfg(test)]
#[path = "custody_audit_tests.rs"]
pub(crate) mod tests;
