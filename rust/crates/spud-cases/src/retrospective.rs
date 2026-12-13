//! Operator-initiated retrospective links across a small selected case set.
//!
//! An operator names between [`MIN_SELECTED_CASES`] and [`MAX_SELECTED_CASES`] cases. This
//! module reports the verifiable facts those cases share (a source address, an asset, a rule,
//! a principal, an artifact digest, or observation times within a bounded window) and cites
//! the evidence each shared fact came from. It is a read-only projection:
//!
//! - Only the selected cases are read. Nothing else in a store is scanned, listed or linked.
//! - Each selected case's own record (state, severity, original verdict, evidence count and
//!   digest, opened time, clock flags) is copied as it is. A link never merges cases,
//!   never changes or replaces a verdict, never orders events in time and never assigns cause
//!   or responsibility. A time-window link says only that observation times fall within the
//!   window; it is always marked `clock_ordering_uncertain`.
//! - Every cap is a hard bound. When one is reached, or a selected case is missing or its
//!   evidence cannot be read here, or a requested link kind has no backing field in what was
//!   read for a selected case, the report says so: `incomplete` is true and `bounds_hit` names
//!   each reason. Nothing is dropped silently, and an absent field is never reported as "no
//!   match".
//! - The report is deterministic: the same selection and the same stored facts give the same
//!   bytes and the same [`RetrospectiveReport::report_digest`], whatever the input order.
//!
//! [`link_snapshots`] is the pure builder over caller-supplied [`CaseSnapshot`]s;
//! [`link_from_store`] reads the hot work queue through a connection that must be query-only
//! (`PRAGMA query_only = ON`) and issues only `SELECT` statements inside one read snapshot.
//! [`snapshot_from_case`] turns any loaded [`Case`] (for example one read from an archive
//! through [`crate::CaseSource`]) into a snapshot for the pure builder.
//!
//! # What a stored case can show
//!
//! A stored case's `events.body` is the normalized alert written at intake
//! (`spud-ingest` `intake::normalize`, `native::validate_unifi`, `native::validate_nas`). Its
//! top-level fields are exactly `schema_version, observed_at, collector_id, source_format,
//! source_digest, provenance, identity_assurance, src_ip, src_port, dst_ip, dst_port,
//! transport, signature_id, signature, category, detector_severity, detector_severity_raw,
//! signature_revision, action, limitations, event_id`, plus `source_metadata` (Wazuh alerts
//! only: `agent_id_claim`, `manager_name_claim`, `review_context_sha256`, optional
//! `fim_area`/`fim_change`) or `source_occurrence` (UniFi and NAS native events; UniFi may add
//! `ips` and `mapping_version`). It has no device id, no user or principal name (Wazuh's
//! authentication context is folded into `review_context_sha256`) and no file digest. The
//! `events.result` column is the review record (status, reason, review metadata and model
//! output); its fields are not verified indicators and only `status` and `reason` are read.
//!
//! So from a store: source IP (`src_ip`), rule (`signature_id`), observation time
//! (`observed_at`) and, for Wazuh alerts only, the asset (`manager_name_claim/agent:agent_id_claim`)
//! can link. Principal and artifact-digest links, and asset links for any case without the
//! Wazuh claim pair, cannot be observed: when such a kind is requested the case carries an
//! [`UnavailableKind`] and the report is incomplete ([`BoundReason::IndicatorsUnavailable`]).
//! A caller that assembles complete [`CaseSnapshot`]s from richer evidence (for example the
//! review evidence documents) can link every kind through [`link_snapshots`].

use crate::cases::{Case, MAX_EVENT_BYTES, MAX_RESULT_BYTES};
use crate::error::Result;
use crate::sql::{self, reject};
use rusqlite::Connection;
use serde::Serialize;
use spud_proto::digest::Sha256Hex;
use spud_proto::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Fewest distinct cases a retrospective request may select.
pub const MIN_SELECTED_CASES: usize = 2;
/// Most case ids a retrospective request may name (before and after de-duplication).
pub const MAX_SELECTED_CASES: usize = 16;
/// Most evidence items considered per case; more is reported as [`BoundReason::EvidenceBoundHit`].
pub const MAX_EVIDENCE_PER_CASE: usize = 64;
/// Most distinct indicators considered per case; more is [`BoundReason::IndicatorBoundHit`].
pub const MAX_INDICATORS_PER_CASE: usize = 64;
/// Most links in one report; more is [`BoundReason::LinkBoundHit`].
pub const MAX_LINKS: usize = 128;
/// Most evidence citations on one link; more is [`BoundReason::RefBoundHit`].
pub const MAX_REFS_PER_LINK: usize = 32;
/// Longest indicator value (characters).
pub const MAX_VALUE_CHARS: usize = 128;
/// Longest evidence reference (characters).
pub const MAX_REF_CHARS: usize = 200;
/// Time window used when a request names none (seconds).
pub const DEFAULT_TIME_WINDOW_SECS: u32 = 900;
/// Largest time window a request may name (seconds).
pub const MAX_TIME_WINDOW_SECS: u32 = 86_400;
/// Latest accepted observation time (2100-01-01, as in [`crate::correlation`]).
const MAX_TIMESTAMP: f64 = 4_102_444_800.0;
/// Report schema name.
pub const SCHEMA: &str = "spudguard.retrospective_links.v1";
/// What every report states about its links.
pub const STATEMENT: &str = "Shared recorded facts only. A link does not merge cases, change a verdict, order events in time or assign cause or responsibility.";

/// A canonical case id (`evt-` and 64 lowercase hex digits).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CaseId(String);

impl CaseId {
    /// Parse a canonical case id; anything else is `invalid_case_id`.
    pub fn parse(s: &str) -> Result<Self> {
        if sql::is_event_id(s) { Ok(CaseId(s.to_owned())) } else { Err(reject("invalid_case_id")) }
    }

    /// The id text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The kind of shared fact a link records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// The same canonical source IP address (never an unspecified address).
    SharedSourceIp,
    /// The same canonical asset or machine identifier.
    SharedAsset,
    /// The same exact detection rule id.
    SharedRuleId,
    /// The same exact user, account or principal name.
    SharedPrincipal,
    /// The same SHA-256 artifact or file digest.
    SharedArtifactDigest,
    /// Evidence observation times (`observed_at`, never the case's `opened_at`) within the
    /// request's window. Never an ordering or a cause.
    OverlappingTimeWindow,
}

/// Every link kind, in report order.
pub const ALL_LINK_KINDS: [LinkKind; 6] = [
    LinkKind::SharedSourceIp,
    LinkKind::SharedAsset,
    LinkKind::SharedRuleId,
    LinkKind::SharedPrincipal,
    LinkKind::SharedArtifactDigest,
    LinkKind::OverlappingTimeWindow,
];

/// Why a selected case cannot show a requested link kind at all. Absence of the backing field
/// is not absence of a match, so each of these makes the report incomplete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableKind {
    /// The stored record has no user, account or principal field.
    StoreLacksPrincipalFields,
    /// The stored record has no artifact or file digest field.
    StoreLacksArtifactDigestFields,
    /// The stored record is not a Wazuh alert and has no asset field.
    StoreLacksNonWazuhAssetFields,
    /// The stored Wazuh asset claim is incomplete (manager name unspecified or a claim empty).
    StoredAssetClaimIncomplete,
}

/// The kind of one indicator recorded on a piece of evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    /// A source IP address.
    SourceIp,
    /// An asset or machine identifier.
    Asset,
    /// A detection rule id.
    RuleId,
    /// A user, account or principal name.
    Principal,
    /// A SHA-256 artifact or file digest.
    ArtifactDigest,
}

impl IndicatorKind {
    /// The link kind this indicator supports.
    pub fn link_kind(self) -> LinkKind {
        match self {
            IndicatorKind::SourceIp => LinkKind::SharedSourceIp,
            IndicatorKind::Asset => LinkKind::SharedAsset,
            IndicatorKind::RuleId => LinkKind::SharedRuleId,
            IndicatorKind::Principal => LinkKind::SharedPrincipal,
            IndicatorKind::ArtifactDigest => LinkKind::SharedArtifactDigest,
        }
    }
}

/// An operator's retrospective request, as received.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetrospectiveRequest {
    /// The selected case ids (canonical; duplicates are removed and counted).
    pub case_ids: Vec<String>,
    /// Time window for [`LinkKind::OverlappingTimeWindow`] (default [`DEFAULT_TIME_WINDOW_SECS`]).
    pub time_window_secs: Option<u32>,
    /// Link kinds to compute (default: all). An empty list is refused.
    pub link_kinds: Option<Vec<LinkKind>>,
}

/// A checked request: sorted distinct ids, a bounded window and a non-empty kind set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedRequest {
    /// Distinct selected ids, sorted.
    pub case_ids: Vec<CaseId>,
    /// How many repeated ids were removed.
    pub duplicates_removed: usize,
    /// The time window (seconds).
    pub time_window_secs: u32,
    /// The link kinds to compute.
    pub link_kinds: BTreeSet<LinkKind>,
}

impl RetrospectiveRequest {
    /// Check the request; every refusal is fail-closed with a stable code.
    pub fn validate(&self) -> Result<ValidatedRequest> {
        if self.case_ids.is_empty() {
            return Err(reject("no_cases_selected"));
        }
        if self.case_ids.len() > MAX_SELECTED_CASES {
            return Err(reject("too_many_cases_selected"));
        }
        let mut ids = BTreeSet::new();
        for raw in &self.case_ids {
            ids.insert(CaseId::parse(raw)?);
        }
        if ids.len() < MIN_SELECTED_CASES {
            return Err(reject("too_few_cases_selected"));
        }
        let time_window_secs = self.time_window_secs.unwrap_or(DEFAULT_TIME_WINDOW_SECS);
        if time_window_secs == 0 || time_window_secs > MAX_TIME_WINDOW_SECS {
            return Err(reject("invalid_time_window"));
        }
        let link_kinds: BTreeSet<LinkKind> = match &self.link_kinds {
            None => ALL_LINK_KINDS.into_iter().collect(),
            Some(kinds) if kinds.is_empty() || kinds.len() > ALL_LINK_KINDS.len() => {
                return Err(reject("invalid_link_kinds"));
            }
            Some(kinds) => kinds.iter().copied().collect(),
        };
        Ok(ValidatedRequest {
            duplicates_removed: self.case_ids.len() - ids.len(),
            case_ids: ids.into_iter().collect(),
            time_window_secs,
            link_kinds,
        })
    }
}

/// One indicator as recorded on a piece of evidence (not yet canonical).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct RawIndicator {
    /// What the value is.
    pub kind: IndicatorKind,
    /// The recorded value.
    pub value: String,
}

/// One piece of a case's evidence.
#[derive(Clone, Debug, PartialEq)]
pub struct EvidenceItem {
    /// A stable reference back to the evidence (for a stored case, its event id).
    pub evidence_ref: String,
    /// When the evidence was observed (Unix seconds), if recorded.
    pub observed_at: Option<f64>,
    /// The indicators recorded on it.
    pub indicators: Vec<RawIndicator>,
}

/// The verdict a case already carries, copied exactly.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct OriginalVerdict {
    /// Stored status.
    pub status: Option<String>,
    /// Stored reason.
    pub reason: Option<String>,
}

/// One selected case as loaded, input to [`link_snapshots`].
#[derive(Clone, Debug, PartialEq)]
pub struct CaseSnapshot {
    /// The case id.
    pub case_id: CaseId,
    /// Stored state.
    pub state: String,
    /// Stored severity.
    pub severity: Option<String>,
    /// Stored verdict.
    pub original_verdict: Option<OriginalVerdict>,
    /// When the case was opened (Unix seconds). From a store this is the queue's `created`:
    /// when the manager admitted the case, on the manager's clock. It is not an observation
    /// time and is never used for time links.
    pub opened_at: Option<f64>,
    /// The case's observation time is missing or is not a valid time.
    pub clock_uncertainty: bool,
    /// The case's own record says its source clock or timestamp is not trusted (for example
    /// every UniFi native event and every NAS audit event). Routine, so kept apart from
    /// [`CaseSnapshot::clock_uncertainty`]; time links are marked uncertain regardless.
    pub source_clock_untrusted: bool,
    /// False when the case's evidence is archived away or otherwise not loaded here.
    pub evidence_available: bool,
    /// The verified digest of the stored record body, when read from a store.
    pub record_digest: Option<Sha256Hex>,
    /// Link kinds this case cannot show, and why. Requesting one makes the report incomplete.
    /// Empty when the caller supplies complete evidence.
    pub unavailable_indicators: BTreeMap<LinkKind, UnavailableKind>,
    /// The case's evidence.
    pub evidence: Vec<EvidenceItem>,
}

/// A selected case's record, copied unchanged, with what this report considered of it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PreservedCase {
    /// The case id.
    pub case_id: CaseId,
    /// Stored state.
    pub state: String,
    /// Stored severity.
    pub severity: Option<String>,
    /// Stored verdict, exactly as recorded.
    pub original_verdict: Option<OriginalVerdict>,
    /// When the case was opened (only a finite value is shown); not an observation time.
    pub opened_at: Option<f64>,
    /// The case's observation time is missing or invalid.
    pub clock_uncertainty: bool,
    /// The case's own record says its source clock or timestamp is not trusted.
    pub source_clock_untrusted: bool,
    /// False when the case's evidence was not available here.
    pub evidence_available: bool,
    /// Verified digest of the stored record body, when read from a store.
    pub record_digest: Option<Sha256Hex>,
    /// Evidence items supplied for the case.
    pub evidence_count: usize,
    /// Evidence items considered (at most [`MAX_EVIDENCE_PER_CASE`]).
    pub evidence_considered: usize,
    /// Digest over all supplied evidence in canonical order.
    pub evidence_digest: Sha256Hex,
    /// References of the evidence considered, sorted.
    pub evidence_refs: Vec<String>,
    /// Distinct canonical indicators considered (at most [`MAX_INDICATORS_PER_CASE`]).
    pub indicators_considered: usize,
    /// Indicators refused as malformed, empty or unspecified.
    pub indicators_rejected: usize,
    /// Timestamps refused as non-finite or out of range.
    pub invalid_timestamps: usize,
}

/// A citation of one piece of evidence on one case.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct EvidenceRef {
    /// The case.
    pub case_id: CaseId,
    /// The evidence reference on that case.
    pub evidence_ref: String,
}

/// One shared fact among two or more selected cases.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Link {
    /// What is shared.
    pub kind: LinkKind,
    /// The canonical shared value (for a time link, the window).
    pub value: String,
    /// The cases sharing it, sorted by id (never by time).
    pub case_ids: Vec<CaseId>,
    /// Citations of the evidence supporting it, sorted (at most [`MAX_REFS_PER_LINK`]).
    pub supporting_evidence_refs: Vec<EvidenceRef>,
    /// More citations existed than are listed.
    pub refs_truncated: bool,
    /// True on every time link: clocks may disagree; no order or cause is claimed.
    pub clock_ordering_uncertain: bool,
}

/// Why a report is incomplete.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum BoundReason {
    /// A selected case was not found.
    MissingCase { case_id: CaseId },
    /// A selected case's evidence is archived away or not loaded here.
    ArchivedEvidenceUnavailable { case_id: CaseId },
    /// A selected case's stored record failed its size, format or integrity check.
    EvidenceUnreadable { case_id: CaseId },
    /// A requested link kind has no backing field on a selected case; no match on that kind
    /// can be claimed or ruled out for it.
    IndicatorsUnavailable { case_id: CaseId, kind: LinkKind, unavailable: UnavailableKind },
    /// A case had more evidence than [`MAX_EVIDENCE_PER_CASE`].
    EvidenceBoundHit { case_id: CaseId, supplied: usize, kept: usize },
    /// A case had more distinct indicators than [`MAX_INDICATORS_PER_CASE`].
    IndicatorBoundHit { case_id: CaseId, found: usize, kept: usize },
    /// A link had more citations than [`MAX_REFS_PER_LINK`].
    RefBoundHit { kind: LinkKind, value: String, found: usize, kept: usize },
    /// More links than [`MAX_LINKS`] were found.
    LinkBoundHit { found: usize, kept: usize },
}

/// The retrospective report.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RetrospectiveReport {
    /// [`SCHEMA`].
    pub schema: &'static str,
    /// [`STATEMENT`].
    pub statement: &'static str,
    /// Distinct selected ids, sorted.
    pub selected_case_ids: Vec<CaseId>,
    /// Repeated ids removed from the request.
    pub duplicates_removed: usize,
    /// The time window used (seconds).
    pub time_window_secs: u32,
    /// The link kinds computed.
    pub link_kinds: Vec<LinkKind>,
    /// The selected cases whose records were read, unchanged, sorted by id.
    pub cases: Vec<PreservedCase>,
    /// Selected ids that were not found.
    pub missing_case_ids: Vec<CaseId>,
    /// Selected ids found but whose evidence could not be read here.
    pub unavailable_case_ids: Vec<CaseId>,
    /// Shared facts, sorted by kind, value and case ids.
    pub links: Vec<Link>,
    /// True when any bound was hit or any selected case is missing or unavailable.
    pub incomplete: bool,
    /// Every reason the report is incomplete, sorted.
    pub bounds_hit: Vec<BoundReason>,
    /// Always `none`: a report grants no action.
    pub execution: &'static str,
    /// SHA-256 over the canonical report without this field.
    pub report_digest: Sha256Hex,
}

/// A selected case as found by a loader.
enum Loaded {
    Snapshot(CaseSnapshot),
    Unavailable(BoundReason),
}

/// Build the report from caller-supplied snapshots. Only snapshots whose ids are selected are
/// read; any other snapshot is ignored. The snapshots are not changed.
pub fn link_snapshots(snapshots: &[CaseSnapshot], request: &RetrospectiveRequest) -> Result<RetrospectiveReport> {
    let validated = request.validate()?;
    let mut by_id: BTreeMap<&CaseId, &CaseSnapshot> = BTreeMap::new();
    for snapshot in snapshots {
        if by_id.insert(&snapshot.case_id, snapshot).is_some() {
            return Err(reject("duplicate_case_snapshot"));
        }
    }
    let mut loaded = BTreeMap::new();
    for id in &validated.case_ids {
        let entry = match by_id.get(id) {
            Some(snapshot) => Loaded::Snapshot((*snapshot).clone()),
            None => Loaded::Unavailable(BoundReason::MissingCase { case_id: id.clone() }),
        };
        loaded.insert(id.clone(), entry);
    }
    build(&validated, loaded)
}

/// Build the report from the hot work queue. The connection must be query-only; only the
/// selected ids are looked up, inside one read snapshot, with `SELECT` statements alone. A
/// selected id that is only in `archived_events` is reported as
/// [`BoundReason::ArchivedEvidenceUnavailable`]; sealed parts are not opened here.
pub fn link_from_store(conn: &Connection, request: &RetrospectiveRequest) -> Result<RetrospectiveReport> {
    let validated = request.validate()?;
    if sql::query_i64(conn, "PRAGMA query_only", [])? != 1 {
        return Err(reject("store_not_read_only"));
    }
    let own_transaction = conn.is_autocommit();
    if own_transaction {
        conn.execute_batch("BEGIN")?;
    }
    let loaded = (|| -> Result<BTreeMap<CaseId, Loaded>> {
        let mut out = BTreeMap::new();
        for id in &validated.case_ids {
            out.insert(id.clone(), load_hot(conn, id)?);
        }
        Ok(out)
    })();
    if own_transaction {
        let _ = conn.execute_batch("ROLLBACK");
    }
    build(&validated, loaded?)
}

fn load_hot(conn: &Connection, id: &CaseId) -> Result<Loaded> {
    let row = sql::query_one(
        conn,
        "SELECT length(CAST(body AS BLOB)) AS body_len, length(CAST(result AS BLOB)) AS result_len, created FROM events WHERE id=?1",
        [id.as_str()],
    )?;
    let Some(row) = row else {
        let has_markers = sql::query_i64(
            conn,
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='archived_events'",
            [],
        )? > 0;
        let archived =
            has_markers && sql::query_i64(conn, "SELECT count(*) FROM archived_events WHERE id=?1", [id.as_str()])? > 0;
        return Ok(Loaded::Unavailable(if archived {
            BoundReason::ArchivedEvidenceUnavailable { case_id: id.clone() }
        } else {
            BoundReason::MissingCase { case_id: id.clone() }
        }));
    };
    let unreadable = || Ok(Loaded::Unavailable(BoundReason::EvidenceUnreadable { case_id: id.clone() }));
    let body_ok = sql::column_number(&row, "body_len").is_some_and(|n| n <= MAX_EVENT_BYTES as f64);
    let result_ok = match sql::column(&row, "result_len") {
        None | Some(rusqlite::types::Value::Null) => true,
        Some(_) => sql::column_number(&row, "result_len").is_some_and(|n| n <= MAX_RESULT_BYTES as f64),
    };
    if !body_ok || !result_ok {
        return unreadable();
    }
    let case = match crate::queue::hot_get(conn, id.as_str()) {
        Ok(case) => case,
        Err(e) if e.is_integrity() => return unreadable(),
        Err(e) => return Err(e),
    };
    let opened_at = sql::column_number(&row, "created");
    match snapshot_from_case(id, &case, opened_at) {
        Ok(snapshot) => Ok(Loaded::Snapshot(snapshot)),
        Err(e) if e.is_integrity() => unreadable(),
        Err(e) => Err(e),
    }
}

/// Limitation words that mean the source's clock or timestamp is not trusted.
const SOURCE_CLOCK_WORDS: [&str; 2] = ["clock", "timestamp"];

/// Turn a loaded case into a snapshot. The event body is the case's one evidence item
/// (reference: the case id), read only at the stored field paths listed in the module notes:
///
/// - `src_ip` as a source IP; `signature_id` (text or integer) as a rule id; `observed_at` as
///   the observation time.
/// - `source_metadata.manager_name_claim` and `source_metadata.agent_id_claim` (Wazuh alerts)
///   as the asset `manager/agent:id`. Without the pair the asset is
///   [`UnavailableKind::StoreLacksNonWazuhAssetFields`]; with an empty claim or the manager
///   name `unspecified`, [`UnavailableKind::StoredAssetClaimIncomplete`].
/// - Principal and artifact digest are never stored in an event body: always
///   [`UnavailableKind::StoreLacksPrincipalFields`] and
///   [`UnavailableKind::StoreLacksArtifactDigestFields`].
///
/// `clock_uncertainty` is true only when `observed_at` is missing or not a valid time.
/// `source_clock_untrusted` is true when a `limitations` entry mentions the clock or the
/// timestamp (every UniFi native and NAS audit event says so).
pub fn snapshot_from_case(id: &CaseId, case: &Case, opened_at: Option<f64>) -> Result<CaseSnapshot> {
    let Value::Object(event) = &case.event else { return Err(reject("invalid_case")) };
    if event.get("event_id").and_then(Value::as_str) != Some(id.as_str()) {
        return Err(reject("case_id_mismatch"));
    }
    let text = |m: &Map, key: &str| m.get(key).and_then(Value::as_str).map(str::to_owned);
    let mut indicators = Vec::new();
    let mut unavailable = BTreeMap::from([
        (LinkKind::SharedPrincipal, UnavailableKind::StoreLacksPrincipalFields),
        (LinkKind::SharedArtifactDigest, UnavailableKind::StoreLacksArtifactDigestFields),
    ]);
    if let Some(value) = text(event, "src_ip") {
        indicators.push(RawIndicator { kind: IndicatorKind::SourceIp, value });
    }
    let claims = event
        .get("source_metadata")
        .and_then(Value::as_object)
        .and_then(|meta| Some((text(meta, "manager_name_claim")?, text(meta, "agent_id_claim")?)));
    match claims {
        None => {
            unavailable.insert(LinkKind::SharedAsset, UnavailableKind::StoreLacksNonWazuhAssetFields);
        }
        Some((manager, agent)) if manager.is_empty() || agent.is_empty() || manager == "unspecified" => {
            unavailable.insert(LinkKind::SharedAsset, UnavailableKind::StoredAssetClaimIncomplete);
        }
        Some((manager, agent)) => {
            indicators.push(RawIndicator { kind: IndicatorKind::Asset, value: format!("{manager}/agent:{agent}") });
        }
    }
    let rule = match event.get("signature_id") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => n.as_i64().map(|n| n.to_string()),
        _ => None,
    };
    if let Some(value) = rule {
        indicators.push(RawIndicator { kind: IndicatorKind::RuleId, value });
    }
    let observed_at = sql::number(event.get("observed_at"));
    let source_clock_untrusted = event.get("limitations").and_then(Value::as_array).is_some_and(|items| {
        items.iter().filter_map(Value::as_str).any(|s| {
            let lower = s.to_ascii_lowercase();
            SOURCE_CLOCK_WORDS.iter().any(|w| lower.contains(w))
        })
    });
    let original_verdict = match &case.result {
        None => None,
        Some(Value::Object(r)) => Some(OriginalVerdict { status: text(r, "status"), reason: text(r, "reason") }),
        Some(_) => return Err(reject("invalid_case")),
    };
    Ok(CaseSnapshot {
        case_id: id.clone(),
        state: match &case.state {
            Value::String(s) => s.clone(),
            other => sql::canonical(other),
        },
        severity: text(event, "detector_severity"),
        original_verdict,
        opened_at,
        clock_uncertainty: valid_time(observed_at).is_none(),
        source_clock_untrusted,
        evidence_available: true,
        record_digest: Some(spud_proto::digest::digest_value(&case.event)),
        unavailable_indicators: unavailable,
        evidence: vec![EvidenceItem { evidence_ref: id.as_str().to_owned(), observed_at, indicators }],
    })
}

fn valid_time(t: Option<f64>) -> Option<f64> {
    t.filter(|t| t.is_finite() && (0.0..=MAX_TIMESTAMP).contains(t))
}

fn valid_ref(r: &str) -> bool {
    !r.is_empty()
        && r.chars().count() <= MAX_REF_CHARS
        && !r.chars().any(|c| c.is_whitespace() || sql::is_hiding_char(c))
}

/// The canonical form of an indicator value, or `None` when it cannot support a link.
pub fn canonical_indicator(kind: IndicatorKind, raw: &str) -> Option<String> {
    match kind {
        IndicatorKind::SourceIp => {
            if raw.contains('%') {
                return None;
            }
            let ip: IpAddr = raw.parse().ok()?;
            (!ip.is_unspecified()).then(|| ip.to_string())
        }
        IndicatorKind::ArtifactDigest => {
            let lower = raw.to_ascii_lowercase();
            (sql::is_hex(&lower, 64) && lower.bytes().any(|b| b != b'0')).then_some(lower)
        }
        IndicatorKind::Asset | IndicatorKind::RuleId | IndicatorKind::Principal => {
            let ok = !raw.is_empty()
                && raw.chars().count() <= MAX_VALUE_CHARS
                && raw.trim() == raw
                && !raw.chars().any(|c| (c.is_whitespace() && c != ' ') || sql::is_hiding_char(c));
            ok.then(|| raw.to_owned())
        }
    }
}

/// Digest projection of one evidence item (canonical, order-free).
#[derive(Serialize)]
struct EvidenceDigestItem<'a> {
    evidence_ref: &'a str,
    observed_at: Option<f64>,
    indicators: Vec<&'a RawIndicator>,
}

/// One case after bounding: what links are computed from.
struct Considered {
    preserved: PreservedCase,
    indicators: BTreeMap<(IndicatorKind, String), BTreeSet<String>>,
    times: Vec<(f64, String)>,
}

fn consider(snapshot: &CaseSnapshot, kinds: &BTreeSet<LinkKind>, bounds: &mut Vec<BoundReason>) -> Result<Considered> {
    let id = &snapshot.case_id;
    let mut evidence: Vec<&EvidenceItem> = snapshot.evidence.iter().collect();
    evidence.sort_by(|a, b| a.evidence_ref.cmp(&b.evidence_ref));
    let mut seen = BTreeSet::new();
    for item in &evidence {
        if !valid_ref(&item.evidence_ref) {
            return Err(reject("invalid_evidence_ref"));
        }
        if !seen.insert(item.evidence_ref.as_str()) {
            return Err(reject("duplicate_evidence_ref"));
        }
    }
    let digest_items: Vec<EvidenceDigestItem<'_>> = evidence
        .iter()
        .map(|item| {
            let mut indicators: Vec<&RawIndicator> = item.indicators.iter().collect();
            indicators.sort();
            EvidenceDigestItem {
                evidence_ref: &item.evidence_ref,
                observed_at: item.observed_at.filter(|t| t.is_finite()),
                indicators,
            }
        })
        .collect();
    let evidence_digest = spud_proto::digest::digest(&digest_items).map_err(|_| reject("evidence_digest_failed"))?;
    let supplied = evidence.len();
    if supplied > MAX_EVIDENCE_PER_CASE {
        evidence.truncate(MAX_EVIDENCE_PER_CASE);
        bounds.push(BoundReason::EvidenceBoundHit { case_id: id.clone(), supplied, kept: MAX_EVIDENCE_PER_CASE });
    }
    if !snapshot.evidence_available {
        bounds.push(BoundReason::ArchivedEvidenceUnavailable { case_id: id.clone() });
    }
    for (kind, unavailable) in &snapshot.unavailable_indicators {
        if kinds.contains(kind) {
            bounds.push(BoundReason::IndicatorsUnavailable {
                case_id: id.clone(),
                kind: *kind,
                unavailable: *unavailable,
            });
        }
    }
    let mut invalid_timestamps = usize::from(snapshot.opened_at.is_some_and(|t| valid_time(Some(t)).is_none()));
    let mut rejected = 0_usize;
    let mut indicators: BTreeMap<(IndicatorKind, String), BTreeSet<String>> = BTreeMap::new();
    let mut times = Vec::new();
    for item in &evidence {
        match (item.observed_at, valid_time(item.observed_at)) {
            (_, Some(t)) => times.push((t, item.evidence_ref.clone())),
            (Some(_), None) => invalid_timestamps += 1,
            (None, None) => {}
        }
        for raw in &item.indicators {
            match canonical_indicator(raw.kind, &raw.value) {
                Some(value) => {
                    indicators.entry((raw.kind, value)).or_default().insert(item.evidence_ref.clone());
                }
                None => rejected += 1,
            }
        }
    }
    let found = indicators.len();
    if found > MAX_INDICATORS_PER_CASE {
        indicators = indicators.into_iter().take(MAX_INDICATORS_PER_CASE).collect();
        bounds.push(BoundReason::IndicatorBoundHit { case_id: id.clone(), found, kept: MAX_INDICATORS_PER_CASE });
    }
    times.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(Considered {
        preserved: PreservedCase {
            case_id: id.clone(),
            state: snapshot.state.clone(),
            severity: snapshot.severity.clone(),
            original_verdict: snapshot.original_verdict.clone(),
            opened_at: snapshot.opened_at.filter(|t| t.is_finite()),
            clock_uncertainty: snapshot.clock_uncertainty,
            source_clock_untrusted: snapshot.source_clock_untrusted,
            evidence_available: snapshot.evidence_available,
            record_digest: snapshot.record_digest.clone(),
            evidence_count: supplied,
            evidence_considered: evidence.len(),
            evidence_digest,
            evidence_refs: evidence.iter().map(|e| e.evidence_ref.clone()).collect(),
            indicators_considered: indicators.len(),
            indicators_rejected: rejected,
            invalid_timestamps,
        },
        indicators,
        times,
    })
}

fn bounded_refs(
    kind: LinkKind,
    value: &str,
    refs: BTreeSet<EvidenceRef>,
    bounds: &mut Vec<BoundReason>,
) -> (Vec<EvidenceRef>, bool) {
    let found = refs.len();
    if found > MAX_REFS_PER_LINK {
        bounds.push(BoundReason::RefBoundHit { kind, value: value.to_owned(), found, kept: MAX_REFS_PER_LINK });
        (refs.into_iter().take(MAX_REFS_PER_LINK).collect(), true)
    } else {
        (refs.into_iter().collect(), false)
    }
}

fn build(validated: &ValidatedRequest, loaded: BTreeMap<CaseId, Loaded>) -> Result<RetrospectiveReport> {
    let mut bounds = Vec::new();
    let mut missing_case_ids = Vec::new();
    let mut unavailable_case_ids = Vec::new();
    let mut considered = Vec::new();
    for (id, entry) in loaded {
        match entry {
            Loaded::Snapshot(snapshot) => {
                if snapshot.case_id != id {
                    return Err(reject("case_id_mismatch"));
                }
                considered.push(consider(&snapshot, &validated.link_kinds, &mut bounds)?);
            }
            Loaded::Unavailable(reason) => {
                if matches!(reason, BoundReason::MissingCase { .. }) {
                    missing_case_ids.push(id);
                } else {
                    unavailable_case_ids.push(id);
                }
                bounds.push(reason);
            }
        }
    }

    let mut links = Vec::new();
    // Shared indicators: one link per (kind, value) carried by two or more cases.
    let mut shared: BTreeMap<(IndicatorKind, String), BTreeMap<CaseId, BTreeSet<String>>> = BTreeMap::new();
    for case in &considered {
        for (key, refs) in &case.indicators {
            shared.entry(key.clone()).or_default().insert(case.preserved.case_id.clone(), refs.clone());
        }
    }
    for ((indicator, value), cases) in shared {
        let kind = indicator.link_kind();
        if cases.len() < 2 || !validated.link_kinds.contains(&kind) {
            continue;
        }
        let refs: BTreeSet<EvidenceRef> = cases
            .iter()
            .flat_map(|(case_id, refs)| {
                refs.iter().map(|r| EvidenceRef { case_id: case_id.clone(), evidence_ref: r.clone() })
            })
            .collect();
        let (supporting_evidence_refs, refs_truncated) = bounded_refs(kind, &value, refs, &mut bounds);
        links.push(Link {
            kind,
            value,
            case_ids: cases.into_keys().collect(),
            supporting_evidence_refs,
            refs_truncated,
            clock_ordering_uncertain: false,
        });
    }
    // Time windows: one link per pair whose observation times come within the window. Only
    // evidence `observed_at` values are used (never `opened_at`, the admission time). Each case
    // spans [first, last] of its valid observation times; the gap is the distance between the
    // two spans (zero when they overlap) and the pair links when the gap is at most the window.
    // Every such link is marked `clock_ordering_uncertain`: source clocks may disagree.
    if validated.link_kinds.contains(&LinkKind::OverlappingTimeWindow) {
        let window = f64::from(validated.time_window_secs);
        let value = format!("within_{}s", validated.time_window_secs);
        for (index, a) in considered.iter().enumerate() {
            for b in considered.iter().skip(index + 1) {
                let (Some(a_first), Some(a_last), Some(b_first), Some(b_last)) =
                    (a.times.first(), a.times.last(), b.times.first(), b.times.last())
                else {
                    continue;
                };
                let gap = (a_first.0.max(b_first.0) - a_last.0.min(b_last.0)).max(0.0);
                if gap > window {
                    continue;
                }
                let refs: BTreeSet<EvidenceRef> = [a, b]
                    .iter()
                    .flat_map(|c| {
                        c.times
                            .iter()
                            .map(|(_, r)| EvidenceRef { case_id: c.preserved.case_id.clone(), evidence_ref: r.clone() })
                    })
                    .collect();
                let kind = LinkKind::OverlappingTimeWindow;
                let (supporting_evidence_refs, refs_truncated) = bounded_refs(kind, &value, refs, &mut bounds);
                links.push(Link {
                    kind,
                    value: value.clone(),
                    case_ids: vec![a.preserved.case_id.clone(), b.preserved.case_id.clone()],
                    supporting_evidence_refs,
                    refs_truncated,
                    clock_ordering_uncertain: true,
                });
            }
        }
    }
    links.sort_by(|a, b| (a.kind, &a.value, &a.case_ids).cmp(&(b.kind, &b.value, &b.case_ids)));
    let found = links.len();
    if found > MAX_LINKS {
        links.truncate(MAX_LINKS);
        // Citation bounds of links that are no longer listed stay recorded: they were hit.
        bounds.push(BoundReason::LinkBoundHit { found, kept: MAX_LINKS });
    }
    bounds.sort();
    bounds.dedup();

    let mut report = RetrospectiveReport {
        schema: SCHEMA,
        statement: STATEMENT,
        selected_case_ids: validated.case_ids.clone(),
        duplicates_removed: validated.duplicates_removed,
        time_window_secs: validated.time_window_secs,
        link_kinds: validated.link_kinds.iter().copied().collect(),
        cases: considered.into_iter().map(|c| c.preserved).collect(),
        missing_case_ids,
        unavailable_case_ids,
        links,
        incomplete: !bounds.is_empty(),
        bounds_hit: bounds,
        execution: "none",
        report_digest: Sha256Hex::zero(),
    };
    report.report_digest = report_digest(&report)?;
    Ok(report)
}

/// SHA-256 over the canonical report with `report_digest` removed.
pub fn report_digest(report: &RetrospectiveReport) -> Result<Sha256Hex> {
    let Value::Object(map) = spud_proto::ser::to_value(report).map_err(|_| reject("report_digest_failed"))? else {
        return Err(reject("report_digest_failed"));
    };
    Ok(spud_proto::digest::digest_excluding(&map, "report_digest"))
}

#[cfg(test)]
#[path = "retrospective_tests.rs"]
mod tests;
