//! The hybrid line 1 guard the owner turns on ([`spud_ai::line1_guard`]): `[ai_layers]` of the
//! site file, nothing unless set.
//!
//! ```toml
//! [ai_layers]
//! enable_hybrid_line1_guard = true          # this module; needs [review.front]
//! enable_scenario_playbooks_shadow = true   # crate::opt_in_playbooks; needs [review]
//! ```
//!
//! **Off is as before.** Without the key nothing here runs: no file is read or written, line 1's
//! cases, rows, counts and health record are what they were.
//!
//! **What it does when on.** Before line 1 is asked about a case, fixed rules look at it
//! ([`spud_ai::line1_guard::pre_screen_for_line1`]). A case that is high or critical, carries a
//! never-excused signal or a defense signal, lacks evidence, or is on a protected machine is **not
//! asked of line 1**: it is recorded as not asked (`line1_guard:<reason>`), which is what sends it
//! straight to line 2. So is every case while the drift guard is tripped
//! (`line1_guard:drift_fallback`). No decision here closes, clears or acts on anything: there is
//! no announced change the guard can verify for itself, so "routine by announcement" is never
//! claimed, and the other two answers only ever add work for line 2. When line 1 was asked and
//! would clear, the clear stands only when the guard agrees; otherwise it is recorded as passed on
//! (`passed_on:line1_guard`).
//!
//! **What counts as missing evidence.** A layer the document names in `not_shown`, unless it is a
//! context layer this site has no source for (`not_available`). The record's own line, the rules'
//! layer and the case's members always count.
//!
//! **Drift.** Each answer of line 1 is kept, as codes and numbers, until its truth is known: line
//! 2's verdict on the case (`expected_activity` or `suspicious`, not abstaining), or the owner's
//! "it was wrong" answer when that is there first. Then it is one sample of the library's drift
//! guard. Where the owner says the model misread the case but not that it was routine or
//! suspicious, line 2's verdict is no truth and the answer waits on. A clear that cannot be kept
//! does not stand. A tripped guard stays tripped: this build has no way to reset it.
//!
//! **The file.** [`FILE`] in the state directory (owner-only, replaced atomically, canonical JSON,
//! bounded): the drift guard's snapshot and at most [`MAX_PENDING`] answers whose truth is not
//! known. [`MARKER`] beside it says the guard was started here once. **Fails closed:** a file that
//! is corrupt, unreadable, or gone while the marker is there trips the guard
//! (`saved_state_unreadable`), and the file is then left exactly as it is. A state that cannot be
//! saved, or truths that cannot be read, put every case past line 1 until they can be. Removing
//! both files is starting over: whoever can write the owner-only state directory can do that.
use crate::Result;
use crate::front_store::CLOCK_SLACK_SECONDS;
use crate::live_review::MachineFacts;
use crate::playbook::Answer;
use serde::Deserialize;
use spud_ai::evidence_v2::{EvidenceV2, Layer, Why};
use spud_ai::line1_guard::{
    CalibrationGuard, CalibrationSample, CountBucket, DriftReason, EXECUTION_AUTHORITY, GroundTruth, HIGH_RISK_SCORE,
    Line1Gate, Line1TrustState, NeverExcuseSignal, PreScreenDecision, PreScreenInput, ShadowCheck, SourceKind,
    StructuredFeatures, ZoneCode, evaluate_line1_gate, pre_screen_for_line1, severity_rank,
};
use spud_proto::types::Severity;
use spud_proto::{Map, Value, canonical, map_of, strict};
use spud_store::StoreError;
use spud_store::fs::{ModeRule, read_private_file_bounded, write_private_file_atomic};
use spud_store::rusqlite::{Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// The guard's state in the state directory.
pub const FILE: &str = "line1-guard.json";
/// Says the guard was started in this state directory once.
pub const MARKER: &str = "line1-guard.started";
/// `schema` of [`FILE`].
pub const SCHEMA: &str = "spudguard.line1-guard-state.v1";
/// The version of the feature vector's meaning and order.
pub const FEATURE_VECTOR_VERSION: u32 = 1;
/// Most answers whose truth is not known yet; a new one then takes the oldest one's place.
pub const MAX_PENDING: usize = 256;
/// How long such an answer is kept.
pub const KEEP_PENDING_SECONDS: i64 = 35 * 86_400;
/// The not-asked code of a case while the drift guard is tripped.
pub const DRIFT_FALLBACK: &str = "line1_guard:drift_fallback";
/// The code of a case line 1 would clear and the guard does not let stand.
pub const CLEAR_WITHHELD: &str = "passed_on:line1_guard";

const MAX_FILE_BYTES: usize = 256 * 1024;
const MAX_CASE_ID: usize = 256;
/// Codes of one case kept; past it only a never-excused signal not met yet is.
const MAX_CODES: usize = 64;
/// From this rule level on a case is high.
const HIGH_LEVEL: i64 = 10;

const INVALID: &str = "line1_guard_state_invalid";
const UNREADABLE: &str = "line1_guard_state_unreadable";
const MISSING: &str = "line1_guard_state_missing";
const SAVE_FAILED: &str = "line1_guard_save_failed";
const TRUTH_UNREADABLE: &str = "line1_guard_truth_unreadable";

/// `[ai_layers]` of the site file. Absent, or a flag absent: off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiLayersSection {
    /// The hybrid line 1 guard (this module). Nothing without `[review.front]`.
    #[serde(default)]
    pub enable_hybrid_line1_guard: bool,
    /// The scenario playbooks in shadow ([`crate::opt_in_playbooks`]). Nothing without a reviewer.
    #[serde(default)]
    pub enable_scenario_playbooks_shadow: bool,
}

// ------------------------------------------------------------------------------ what is known

/// What the manager knows of a case, as codes, counts and flags. No text of the case is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseFacts {
    /// The detector's severity.
    pub severity: Option<Severity>,
    /// Every rule and signal code of the case.
    pub codes: Vec<String>,
    /// The codes and the document could be read whole.
    pub known_whole: bool,
    /// The document carries a defense signal.
    pub defense_signal: bool,
    /// Layers of evidence missing.
    pub missing_layers: u32,
    /// The machine is protected, or the site does not name it.
    pub protected: bool,
    /// What raised the case.
    pub source: SourceKind,
    /// Where its two ends are.
    pub zone: ZoneCode,
    /// The machine's other cases around it.
    pub corroborating: u32,
    /// How often the baseline has seen it.
    pub baseline_seen: u64,
    /// Records in the case.
    pub repeats: u64,
    /// The owner is away, or that is not known.
    pub owner_away: bool,
    /// Never seen before, or that is not known.
    pub first_appearance: bool,
}

impl CaseFacts {
    /// What the fixed rules are asked. An announced change is never claimed as verified: the
    /// manager has compared no digest here, and the case would not have reached line 1 if its
    /// own rules had closed it.
    pub fn pre_screen_input(&self) -> PreScreenInput {
        let mut never_excuse: Vec<NeverExcuseSignal> = Vec::new();
        for signal in self.codes.iter().filter_map(|c| NeverExcuseSignal::from_trigger_code(c)) {
            if !never_excuse.contains(&signal) {
                never_excuse.push(signal);
            }
        }
        PreScreenInput {
            severity: self.severity,
            never_excuse,
            has_defense_signal: self.defense_signal,
            evidence_complete: self.known_whole,
            missing_layer_count: self.missing_layers,
            is_protected_asset: self.protected,
            announced_change_verified: false,
        }
    }

    /// The case as numbers: no text of any kind.
    pub fn features(&self) -> StructuredFeatures {
        StructuredFeatures {
            severity_rank: self.severity.map_or(3, severity_rank),
            source_kind_code: self.source,
            zone_code: self.zone,
            corroborating_item_count: self.corroborating,
            missing_layer_count: self.missing_layers,
            baseline_seen_bucket: CountBucket::of(self.baseline_seen),
            repeat_count_bucket: CountBucket::of(self.repeats),
            owner_away: self.owner_away,
            first_appearance: self.first_appearance,
            is_protected_asset: self.protected,
        }
    }
}

/// The message of each item of `doc`, by kind, the seed's under `seed`. `None` when one cannot be
/// read (never for a checked document).
fn messages(doc: &EvidenceV2) -> Option<BTreeMap<String, Value>> {
    let mut out = BTreeMap::new();
    for (n, item) in doc.item_values().iter().enumerate() {
        let text = item.get("message")?.as_str()?;
        let message = strict::parse(text.as_bytes(), &strict::Limits::with_max_bytes(64 * 1024)).ok()?;
        let kind = if n == 0 { "seed" } else { item.get("kind")?.as_str()? };
        out.insert(kind.to_owned(), message);
    }
    Some(out)
}

/// Every rule and signal code of a case: its own first, then the document's (the seed's rule and
/// each shown member's), then `more`. Each once, at most [`MAX_CODES`] and one for each further
/// never-excused signal. And whether that is all of them.
pub(crate) fn case_codes(event: &Map, doc: Option<&EvidenceV2>, more: &[String]) -> (Vec<String>, bool) {
    let shown = doc.and_then(messages).unwrap_or_default();
    let own = event.get("signature_id").and_then(Value::as_str);
    let seed = shown.get("seed").and_then(|m| m.get("rule")?.get("id")?.as_str());
    let members = shown.get("case_members").and_then(|m| m.get("members")?.as_array()).map_or(&[][..], Vec::as_slice);
    let members = members.iter().filter_map(|m| m.get("rule")?.as_str());
    let mut out: Vec<String> = Vec::new();
    let mut whole = true;
    for code in own.into_iter().chain(seed).chain(members).chain(more.iter().map(String::as_str)) {
        if code.is_empty() || out.iter().any(|c| c == code) {
            continue;
        }
        let signal = NeverExcuseSignal::from_trigger_code(code);
        let new_signal = signal.is_some() && !out.iter().any(|c| NeverExcuseSignal::from_trigger_code(c) == signal);
        if code.len() <= MAX_CASE_ID && (out.len() < MAX_CODES || new_signal) {
            out.push(code.to_owned());
        } else {
            whole = false;
        }
    }
    (out, whole)
}

/// Where the ends of the case are, by the site's own networks. Anything not known is unknown.
fn zone(event: &Map, machines: &MachineFacts) -> ZoneCode {
    // `Some(None)`: an address that is there and cannot be placed.
    let end = |key: &str| {
        let text = event.get(key).and_then(Value::as_str)?;
        Some(text.parse::<IpAddr>().ok().and_then(|ip| machines.outside(ip)))
    };
    match (end("src_ip"), end("dst_ip")) {
        (None, None) | (Some(None), _) | (_, Some(None)) => ZoneCode::Unknown,
        (_, Some(Some(true))) => ZoneCode::Outbound,
        (Some(Some(true)), _) => ZoneCode::Inbound,
        _ => ZoneCode::Internal,
    }
}

/// Layers of evidence the document is missing ([module documentation](self)).
fn missing_layers(doc: &EvidenceV2) -> u32 {
    let own = [Layer::Line, Layer::RulesContext, Layer::CaseMembers];
    let missing = doc.not_shown().iter().filter(|n| n.why != Why::NotAvailable || own.contains(&n.layer)).count();
    u32::try_from(missing).unwrap_or(u32::MAX)
}

/// What is known of a case. `more`: the codes its decision rows recorded as second opinions,
/// `None` when they could not be read.
pub(crate) fn case_facts(
    event: &Map,
    doc: &EvidenceV2,
    machines: &MachineFacts,
    protected: bool,
    more: Option<&[String]>,
    owner_away: bool,
) -> CaseFacts {
    let shown = messages(doc);
    let count = |kind: &str, read: &dyn Fn(&Value) -> Option<u64>| shown.as_ref().and_then(|m| read(m.get(kind)?));
    let source = match crate::review_native::Native::of(event) {
        Some(crate::review_native::Native::Flow) => SourceKind::Flow,
        Some(crate::review_native::Native::Gateway) => SourceKind::Gateway,
        Some(crate::review_native::Native::Storage) => SourceKind::Storage,
        None if crate::agent_decide::is_agent_case(event) => SourceKind::Agent,
        None => SourceKind::Unknown,
    };
    let rules = shown.as_ref().and_then(|m| m.get("rules_context"));
    let (codes, all_codes) = case_codes(event, Some(doc), more.unwrap_or_default());
    CaseFacts {
        severity: event.get("detector_severity").and_then(Value::as_str).and_then(Severity::parse),
        codes,
        known_whole: all_codes && more.is_some() && shown.is_some() && rules.is_some(),
        defense_signal: rules.is_some_and(|r| r.get("signals").is_some()),
        missing_layers: missing_layers(doc),
        protected: protected || !doc.machine().is_ok_and(|m| !m.protected),
        source,
        zone: zone(event, machines),
        corroborating: count("nearby_context", &|m| u64::try_from(m.get("other_cases")?.as_array()?.len()).ok())
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0),
        baseline_seen: count("baseline_context", &|m| m.get("same_combination")?.get("seen")?.as_u64()).unwrap_or(0),
        repeats: count("case_members", &|m| m.get("count")?.as_u64()).unwrap_or(1),
        owner_away,
        first_appearance: rules.and_then(|r| r.get("first_appearance")?.as_bool()).unwrap_or(true),
    }
}

// --------------------------------------------------------------------------------- the state

/// An answer of line 1 whose truth is not known yet.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    case_id: String,
    at: i64,
    would_clear: bool,
    /// The probability of expected activity line 1 gave, in basis points.
    expected_bps: i64,
    shadow_disagreed: bool,
    high: bool,
}

impl Pending {
    fn check(&self) -> bool {
        (1..=MAX_CASE_ID).contains(&self.case_id.len())
            && self.at >= 0
            && (0..=10_000).contains(&self.expected_bps)
            && (self.would_clear || !self.shadow_disagreed)
    }

    fn to_value(&self) -> Value {
        Value::Object(map_of([
            ("case_id", Value::from(self.case_id.as_str())),
            ("at", Value::from(self.at)),
            ("would_clear", Value::from(self.would_clear)),
            ("expected_bps", Value::from(self.expected_bps)),
            ("shadow_disagreed", Value::from(self.shadow_disagreed)),
            ("high", Value::from(self.high)),
        ]))
    }

    fn from_value(v: &Value) -> Option<Self> {
        let m = v.as_object().filter(|m| m.len() == 6)?;
        let flag = |key: &str| m.get(key)?.as_bool();
        let pending = Pending {
            case_id: m.get("case_id")?.as_str()?.to_owned(),
            at: m.get("at")?.as_i64()?,
            would_clear: flag("would_clear")?,
            expected_bps: m.get("expected_bps")?.as_i64()?,
            shadow_disagreed: flag("shadow_disagreed")?,
            high: flag("high")?,
        };
        pending.check().then_some(pending)
    }

    fn sample(&self, suspicious: bool, high: bool) -> Option<CalibrationSample> {
        let shadow = match (self.would_clear, self.shadow_disagreed) {
            (false, _) => ShadowCheck::NoNeuralClear,
            (true, false) => ShadowCheck::Agrees,
            (true, true) => ShadowCheck::DisagreementWithNeuralClear { score: HIGH_RISK_SCORE },
        };
        let high_or_critical = self.high || high;
        let truth = if suspicious { GroundTruth::Suspicious { high_or_critical } } else { GroundTruth::Routine };
        CalibrationSample::new(self.would_clear, self.expected_bps as f64 / 10_000.0, shadow, truth).ok()
    }
}

fn encode(calibration: &CalibrationGuard, pending: &[Pending]) -> Vec<u8> {
    canonical::to_vec(&Value::Object(map_of([
        ("schema", Value::from(SCHEMA)),
        ("calibration", calibration.snapshot()),
        ("pending", Value::Array(pending.iter().map(Pending::to_value).collect())),
    ])))
}

/// Read the state strictly: exactly the canonical text this module writes, every part valid.
fn decode(bytes: &[u8]) -> Option<(CalibrationGuard, Vec<Pending>)> {
    let value = strict::parse(bytes, &strict::Limits::with_max_bytes(MAX_FILE_BYTES)).ok()?;
    let m = value.as_object().filter(|m| m.len() == 3)?;
    if m.get("schema").and_then(Value::as_str) != Some(SCHEMA) || canonical::to_vec(&value) != bytes {
        return None;
    }
    let calibration = CalibrationGuard::restore(Some(m.get("calibration")?));
    // Tripped for this reason only when the snapshot itself cannot be read: one is never saved.
    if calibration.state() == (Line1TrustState::ShadowFallbackRequired { reason: DriftReason::SavedStateUnreadable }) {
        return None;
    }
    let list = m.get("pending")?.as_array().filter(|l| l.len() <= MAX_PENDING)?;
    let pending = list.iter().map(Pending::from_value).collect::<Option<Vec<_>>>()?;
    Some((calibration, pending))
}

/// What the guard says of a case before line 1 is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Screen {
    /// Line 1 may be asked: what its answer is held against.
    Ask(Screened),
    /// Line 1 is not asked: line 2 takes the case. The not-asked code.
    Line2(String),
}

/// A case line 1 is asked about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Screened {
    input: PreScreenInput,
    features: StructuredFeatures,
}

/// Since-start counts and the last features, for health.
#[derive(Default)]
struct Telemetry {
    screened: u64,
    bypassed: BTreeMap<&'static str, u64>,
    drift_bypassed: u64,
    gate: BTreeMap<&'static str, u64>,
    samples: u64,
    expired: u64,
    displaced: u64,
    last: Option<(StructuredFeatures, &'static str)>,
}

/// The guard in the running manager.
pub(crate) struct Line1Guard {
    state_dir: PathBuf,
    calibration: CalibrationGuard,
    pending: Vec<Pending>,
    /// Why the saved state could not be used. Nothing is written then.
    fault: Option<&'static str>,
    save_fault: Option<&'static str>,
    truth_fault: Option<&'static str>,
    /// What the owner said of the answers waiting, as of `owner_read`.
    owner: BTreeMap<String, OwnerSays>,
    /// The newest of the owner's answers when `owner` was read. `None`: to be read, as at the
    /// start and whenever an answer is added to the ones waiting.
    owner_read: Option<i64>,
    dirty: bool,
    away: crate::announce_away::Notes,
    telemetry: Telemetry,
}

impl Line1Guard {
    /// The guard of the state directory `state`. Never fails: what cannot be read trips it.
    pub(crate) fn open(state: &Path) -> Self {
        let mut guard = Self {
            state_dir: state.to_owned(),
            calibration: CalibrationGuard::new(),
            pending: Vec::new(),
            fault: None,
            save_fault: None,
            truth_fault: None,
            owner: BTreeMap::new(),
            owner_read: None,
            dirty: false,
            away: Default::default(),
            telemetry: Telemetry::default(),
        };
        let marker = state.join(MARKER);
        let read = read_private_file_bounded(&state.join(FILE), MAX_FILE_BYTES as u64, ModeRule::ExactlyOwnerRw);
        match read {
            Ok(bytes) => match decode(&bytes) {
                Some((calibration, pending)) => (guard.calibration, guard.pending) = (calibration, pending),
                None => guard.fault = Some(INVALID),
            },
            // Anything at the marker's name, or a name that cannot be looked at, is a start.
            Err(StoreError::Missing) => match std::fs::symlink_metadata(&marker) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    guard.dirty = true;
                    guard.save();
                }
                _ => guard.fault = Some(MISSING),
            },
            Err(_) => guard.fault = Some(UNREADABLE),
        }
        if let Some(code) = guard.fault {
            guard.calibration = CalibrationGuard::restore(None);
            eprintln!("spudd: the line 1 guard's saved state cannot be used: {code}; line 1 is not asked");
        } else if guard.save_fault.is_none()
            && std::fs::symlink_metadata(&marker).is_err()
            && write_private_file_atomic(&marker, b"started\n").is_err()
        {
            // Without the marker a lost state would look like a first start.
            guard.save_fault = Some(SAVE_FAILED);
            guard.dirty = true;
        }
        guard
    }

    fn save(&mut self) {
        if self.fault.is_some() || !self.dirty {
            return;
        }
        let bytes = encode(&self.calibration, &self.pending);
        let marker = self.state_dir.join(MARKER);
        let saved = write_private_file_atomic(&self.state_dir.join(FILE), &bytes).is_ok()
            && (std::fs::symlink_metadata(&marker).is_ok() || write_private_file_atomic(&marker, b"started\n").is_ok());
        self.dirty = !saved;
        self.save_fault = if saved { None } else { Some(SAVE_FAILED) };
    }

    /// Save what changed (called when no transaction of the queue is open).
    pub(crate) fn keep(&mut self) {
        self.save();
    }

    /// Why every case goes past line 1 now, if it does.
    fn fallback(&self) -> Option<&'static str> {
        let tripped = match self.calibration.state() {
            Line1TrustState::Active => None,
            Line1TrustState::ShadowFallbackRequired { reason } => Some(reason.code()),
        };
        self.fault.or(tripped).or(self.save_fault).or(self.truth_fault)
    }

    /// Whether the owner is away at `now`; not knowing counts as away, which only raises.
    pub(crate) fn owner_away(&mut self, now: f64) -> bool {
        self.away.refresh(&self.state_dir);
        self.away.away(now).0 != Answer::No
    }

    /// Look at a case before line 1 is asked about it. A reason of the case's own is told before
    /// the drift fallback.
    pub(crate) fn screen(&mut self, facts: &CaseFacts) -> Screen {
        self.telemetry.screened += 1;
        let input = facts.pre_screen_input();
        match pre_screen_for_line1(&input) {
            PreScreenDecision::MustBypassToLine2 { reason } => {
                *self.telemetry.bypassed.entry(reason.code()).or_default() += 1;
                Screen::Line2(format!("line1_guard:{}", reason.code()))
            }
            // Never said without a verified announcement; were it ever, the case is asked as
            // any other and nothing is closed on it.
            PreScreenDecision::DeterministicAnnouncedRoutine | PreScreenDecision::EligibleForLine1Screen => {
                if self.fallback().is_some() {
                    self.telemetry.drift_bypassed += 1;
                    return Screen::Line2(DRIFT_FALLBACK.to_owned());
                }
                Screen::Ask(Screened { input, features: facts.features() })
            }
        }
    }

    /// Line 1 answered: keep the answer for the drift guard and say whether a clear may stand.
    /// In memory only until [`Line1Guard::keep`].
    pub(crate) fn answered(
        &mut self,
        case_id: &str,
        screened: &Screened,
        would_clear: bool,
        expected: f64,
        now: f64,
    ) -> bool {
        let check = screened.features.cross_check(would_clear);
        self.telemetry.last = Some((screened.features, check.code()));
        let gate = evaluate_line1_gate(&screened.input, &self.calibration, &screened.features, Some(would_clear));
        let code = match gate {
            Line1Gate::GoToLine2 { reason } => reason.code(),
            other => other.code(),
        };
        *self.telemetry.gate.entry(code).or_default() += 1;
        let pending = Pending {
            case_id: case_id.to_owned(),
            at: now.max(0.0).floor() as i64,
            would_clear,
            expected_bps: if expected.is_finite() { (expected * 10_000.0).round() as i64 } else { -1 },
            shadow_disagreed: matches!(check, ShadowCheck::DisagreementWithNeuralClear { .. }),
            high: screened.input.severity.is_none_or(Severity::is_urgent),
        };
        let tracked = pending.check();
        if tracked {
            self.pending.retain(|p| p.case_id != case_id);
            if self.pending.len() >= MAX_PENDING {
                self.pending.remove(0);
                self.telemetry.displaced += 1;
            }
            self.pending.push(pending);
            self.owner_read = None;
            self.dirty = true;
        }
        // A clear the drift guard could never judge does not stand.
        tracked && gate == Line1Gate::ClearStands && self.fallback().is_none()
    }

    /// Once a pass: give the drift guard the answers whose truth became known, drop the ones
    /// kept too long, and save. One dated further ahead than a small step of the clock was
    /// written by a clock since corrected and is dated now, so it still ends.
    pub(crate) fn settle(&mut self, conn: &Connection, now: f64) {
        if self.fault.is_some() {
            return;
        }
        let t = now.max(0.0).floor() as i64;
        let mut waiting = Vec::with_capacity(self.pending.len());
        // Whether line 2 has any verdict; `None` when the stores could not be read.
        let reviews = if self.pending.is_empty() { Some(false) } else { self.look(conn).ok() };
        let mut unread = reviews.is_none();
        for mut pending in std::mem::take(&mut self.pending) {
            let owner = self.owner.get(&pending.case_id).copied();
            match reviews.map_or(Ok(None), |reviews| truth(conn, reviews, owner, &pending.case_id)) {
                Ok(Some((suspicious, high))) => {
                    if let Some(sample) = pending.sample(suspicious, high) {
                        self.calibration.record(sample);
                        self.telemetry.samples += 1;
                    }
                    self.dirty = true;
                    continue;
                }
                Ok(None) => {}
                Err(_) => unread = true,
            }
            if pending.at as f64 > now + CLOCK_SLACK_SECONDS {
                pending.at = t;
                self.dirty = true;
            }
            if t.saturating_sub(pending.at) > KEEP_PENDING_SECONDS {
                self.telemetry.expired += 1;
                self.dirty = true;
                continue;
            }
            waiting.push(pending);
        }
        self.pending = waiting;
        self.truth_fault = unread.then_some(TRUTH_UNREADABLE);
        self.save();
    }

    /// Read what the owner said of the answers waiting, only when the owner has said more since
    /// or another answer waits: the owner's table is looked through whole. Its rows are only ever
    /// added. Returns whether line 2 has any verdict.
    fn look(&mut self, conn: &Connection) -> Result<bool> {
        let (reviews, checks): (bool, bool) = conn.query_row(
            "SELECT coalesce(max(name='manager_reviews'),0),coalesce(max(name='manager_owner_checks'),0) FROM sqlite_master \
             WHERE type='table' AND name IN ('manager_reviews','manager_owner_checks')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if !checks {
            (self.owner, self.owner_read) = (BTreeMap::new(), None);
            return Ok(reviews);
        }
        let newest: i64 = conn.query_row("SELECT coalesce(max(seq),0) FROM manager_owner_checks", [], |r| r.get(0))?;
        if self.owner_read != Some(newest) {
            let waiting: BTreeSet<&str> = self.pending.iter().map(|p| p.case_id.as_str()).collect();
            let mut said = BTreeMap::new();
            // The newest answer about a case decides. One about an action says nothing of the case,
            // and Line 3's advice is no owner's answer (Astra R1 of Wave 33, P1 #1).
            let mut statement = conn.prepare(&format!(
                "SELECT case_id,wrong FROM manager_owner_checks WHERE wrong IS NOT 'action_wrong' AND {} ORDER BY seq",
                crate::owner_checks::HUMAN_ONLY
            ))?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let case_id: String = row.get(0)?;
                if waiting.contains(case_id.as_str()) {
                    match row.get::<_, Option<String>>(1)?.as_deref().and_then(OwnerSays::of) {
                        Some(says) => said.insert(case_id, says),
                        None => said.remove(&case_id),
                    };
                }
            }
            (self.owner, self.owner_read) = (said, Some(newest));
        }
        Ok(reviews)
    }

    /// The `line1_guard` object of line 1's health.
    pub(crate) fn health(&self) -> serde_json::Value {
        let fallback = self.fallback();
        let calibration: serde_json::Value =
            serde_json::from_str(&canonical::to_string(&self.calibration.to_value())).unwrap_or_default();
        let t = &self.telemetry;
        serde_json::json!({
            "mode": "shadow",
            "screened": t.screened,
            "pre_screen_bypassed": t.bypassed.values().sum::<u64>(),
            "pre_screen_bypassed_by_reason": t.bypassed,
            "drift_fallback_active": fallback.is_some(),
            "drift_fallback_reason": fallback,
            "drift_bypassed": t.drift_bypassed,
            "gate": t.gate,
            "calibration": calibration,
            "samples_since_start": t.samples,
            "answers_waiting_for_truth": self.pending.len(),
            "answers_expired": t.expired,
            "answers_displaced": t.displaced,
            "feature_vector_version": FEATURE_VECTOR_VERSION,
            "last_features": t.last.map(|(f, check)| serde_json::json!({
                "vector": f.vector(), "risk_score": f.shadow_risk_score(), "shadow_check": check,
            })),
            "counter_scope": "since_start",
            "state_fault": self.fault.or(self.save_fault).or(self.truth_fault),
            "execution": EXECUTION_AUTHORITY,
            "authority": EXECUTION_AUTHORITY,
        })
    }
}

/// What the owner's newest answer about a case says it was, when it says the model or the rules
/// misjudged it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnerSays {
    Suspicious,
    Routine,
    /// The model misread it, and the answer names neither: line 2's verdict is no truth.
    Neither,
}

impl OwnerSays {
    /// By the answer's `wrong` code ([`spud_console::answers::Wrong`]). `None` for one that says
    /// nothing of what the case was.
    fn of(wrong: &str) -> Option<Self> {
        match wrong {
            "needed_me" | "model_misread_suspicious" => Some(Self::Suspicious),
            "did_not_need_me" | "model_misread_routine" => Some(Self::Routine),
            "model_misread_worth_a_look" | "model_misread_cannot_tell" => Some(Self::Neither),
            _ => None,
        }
    }
}

/// What a case truly was: (suspicious, high by its rule's level). What the `owner` says, else
/// line 2's verdict (`reviews`: there are any). `None` while neither says.
fn truth(conn: &Connection, reviews: bool, owner: Option<OwnerSays>, case_id: &str) -> Result<Option<(bool, bool)>> {
    if owner == Some(OwnerSays::Neither) {
        return Ok(None);
    }
    let mut level = None;
    let mut line2 = None;
    if reviews {
        let row: Option<(Option<String>, Option<bool>, Option<i64>)> = conn
            .prepare_cached(
                "SELECT disposition,abstained,level FROM manager_reviews WHERE case_id=?1 AND outcome='verdict'",
            )?
            .query_row([case_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        if let Some((disposition, abstained, at)) = row {
            level = at;
            line2 = match (disposition.as_deref(), abstained) {
                (_, Some(true)) => None,
                (Some("expected_activity"), _) => Some(false),
                (Some("suspicious"), _) => Some(true),
                _ => None,
            };
        }
    }
    let suspicious = match owner {
        Some(OwnerSays::Suspicious) => Some(true),
        Some(OwnerSays::Routine) => Some(false),
        Some(OwnerSays::Neither) => None,
        None => line2,
    };
    Ok(suspicious.map(|suspicious| (suspicious, level.is_some_and(|l| l >= HIGH_LEVEL))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(case_id: &str, at: i64) -> Pending {
        Pending {
            case_id: case_id.to_owned(),
            at,
            would_clear: true,
            expected_bps: 9_700,
            shadow_disagreed: false,
            high: false,
        }
    }

    #[test]
    fn the_saved_state_is_read_back_whole_and_nothing_else_is_accepted() {
        let guard = CalibrationGuard::new();
        let list = vec![pending("case-1", 10), Pending { shadow_disagreed: true, ..pending("case-2", 20) }];
        let bytes = encode(&guard, &list);
        assert!(decode(&bytes).is_some_and(|(_, read)| read == list));
        // Every single-byte cut, a space more, and a byte changed into another.
        for n in 0..bytes.len() {
            assert!(decode(bytes.get(..n).unwrap_or_default()).is_none(), "cut at {n}");
        }
        let mut spaced = bytes.clone();
        spaced.push(b' ');
        assert!(decode(&spaced).is_none());
        for (from, to) in [
            ("guard-state.v1", "guard-state.v2"),
            ("\"at\":10", "\"at\":-1"),
            ("9700", "10001"),
            ("\"active\"", "\"actve\""),
        ] {
            let text = String::from_utf8_lossy(&bytes).replace(from, to);
            assert!(text.as_bytes() != bytes && decode(text.as_bytes()).is_none(), "{to}");
        }
        // More answers than are ever kept.
        let many: Vec<Pending> = (0..=MAX_PENDING).map(|n| pending(&format!("case-{n}"), 1)).collect();
        assert!(decode(&encode(&guard, &many)).is_none());
        let full = encode(&guard, many.get(1..).unwrap_or_default());
        assert!(full.len() <= MAX_FILE_BYTES && decode(&full).is_some());
    }

    #[test]
    fn a_full_list_of_the_longest_answers_fits_the_file() {
        let id = "x".repeat(MAX_CASE_ID - 3);
        let list: Vec<Pending> =
            (0..MAX_PENDING).map(|n| pending(&format!("{id}{n:03}"), i64::from(i32::MAX))).collect();
        assert!(list.iter().all(Pending::check));
        assert!(encode(&CalibrationGuard::new(), &list).len() <= MAX_FILE_BYTES);
    }

    type Tested = std::result::Result<(), Box<dyn std::error::Error>>;

    fn dir() -> std::io::Result<tempfile::TempDir> {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir()
    }

    /// A store with line 2's tables, and the owner's when `owner`.
    fn store(owner: bool) -> Result<Connection> {
        let conn = Connection::open_in_memory()?;
        crate::review_store::prepare(&conn)?;
        if owner {
            conn.execute_batch(crate::owner_checks::SCHEMA)?;
        }
        Ok(conn)
    }

    fn line2_says(conn: &Connection, case_id: &str, disposition: &str) -> Result<()> {
        conn.execute(
            "INSERT INTO manager_reviews(case_id,kind,level,asked_at,outcome,disposition,abstained,day) \
             VALUES(?1,'',3,0,'verdict',?2,0,0)",
            [case_id, disposition],
        )?;
        Ok(())
    }

    /// The owner's `seq`th answer: "right" without a `wrong` code.
    fn owner_says(conn: &Connection, seq: i64, case_id: &str, wrong: Option<&str>) -> Result<()> {
        conn.execute(
            "INSERT INTO manager_owner_checks(seq,at,day,taken,actor,case_id,about_rules,about_front,about_second,answer,\
             wrong,has_note,shown_sha256,inbox_hash,counted) VALUES(?1,0,0,0,'owner',?2,'','','',?3,?4,0,'','',0)",
            (seq, case_id, if wrong.is_some() { "wrong" } else { "right" }, wrong),
        )?;
        Ok(())
    }

    /// Line 3's `seq`th advisory row (`line3:<model>`), as an earlier build might have taken in.
    fn advice_says(conn: &Connection, seq: i64, case_id: &str, wrong: Option<&str>) -> Result<()> {
        conn.execute(
            "INSERT INTO manager_owner_checks(seq,at,day,taken,actor,case_id,about_rules,about_front,about_second,answer,\
             wrong,has_note,shown_sha256,inbox_hash,counted) VALUES(?1,0,0,0,'line3:qwen-big',?2,'','','',?3,?4,0,'','',0)",
            (seq, case_id, if wrong.is_some() { "wrong" } else { "right" }, wrong),
        )?;
        Ok(())
    }

    /// A case line 1 may be asked about.
    fn routine() -> CaseFacts {
        CaseFacts {
            severity: Some(Severity::Low),
            codes: vec!["5715".into()],
            known_whole: true,
            defense_signal: false,
            missing_layers: 0,
            protected: false,
            source: SourceKind::Agent,
            zone: ZoneCode::Internal,
            corroborating: 0,
            baseline_seen: 12,
            repeats: 1,
            owner_away: false,
            first_appearance: false,
        }
    }

    /// A guard of `dir` and the ids of the cases waiting for their truth, newly added.
    fn guard_with(dir: &tempfile::TempDir, ids: &[&str]) -> Line1Guard {
        let mut guard = Line1Guard::open(dir.path());
        add(&mut guard, ids);
        guard
    }

    fn add(guard: &mut Line1Guard, ids: &[&str]) {
        for id in ids {
            let facts = routine();
            let screened = Screened { input: facts.pre_screen_input(), features: facts.features() };
            assert!(guard.answered(id, &screened, true, 0.97, 100.0), "{id}");
        }
    }

    fn waiting(guard: &Line1Guard) -> Vec<&str> {
        guard.pending.iter().map(|p| p.case_id.as_str()).collect()
    }

    #[test]
    fn a_clear_that_cannot_be_kept_for_the_drift_guard_does_not_stand() -> Tested {
        let dir = dir()?;
        let mut guard = Line1Guard::open(dir.path());
        let Screen::Ask(screened) = guard.screen(&routine()) else { return Err("line 1 may be asked".into()) };
        let long = "x".repeat(MAX_CASE_ID + 1);
        for (id, expected) in [("", 0.97), (long.as_str(), 0.97), ("case-1", f64::NAN), ("case-1", 1.5)] {
            assert!(!guard.answered(id, &screened, true, expected, 100.0), "{id} {expected}");
            assert!(guard.pending.is_empty());
        }
        assert!(guard.answered("case-1", &screened, true, 0.97, 100.0));
        assert_eq!(waiting(&guard), ["case-1"]);
        Ok(())
    }

    #[test]
    fn what_the_owner_rejected_of_line_2_is_never_the_truth() -> Tested {
        for (n, wrong) in ["model_misread_worth_a_look", "model_misread_cannot_tell"].into_iter().enumerate() {
            for verdict in ["expected_activity", "suspicious"] {
                let (dir, conn) = (dir()?, store(true)?);
                let mut guard = guard_with(&dir, &["case-1"]);
                line2_says(&conn, "case-1", verdict)?;
                owner_says(&conn, 1, "case-1", Some(wrong))?;
                assert_eq!(truth(&conn, true, OwnerSays::of(wrong), "case-1")?, None, "{wrong}");
                guard.settle(&conn, 200.0);
                guard.settle(&conn, 240.0);
                assert_eq!((waiting(&guard), guard.telemetry.samples), (vec!["case-1"], 0), "{wrong} {verdict}");
                // An answer about an action takes nothing of it back.
                owner_says(&conn, 2, "case-1", Some("action_wrong"))?;
                guard.settle(&conn, 280.0);
                assert_eq!(guard.telemetry.samples, 0, "{wrong} {verdict}");
                // One that names what it was does, and so does "it was right".
                owner_says(&conn, 3, "case-1", [None, Some("model_misread_routine")].get(n).copied().flatten())?;
                guard.settle(&conn, 320.0);
                assert_eq!((waiting(&guard).len(), guard.telemetry.samples), (0, 1), "{wrong} {verdict}");
                let drifted = n == 0 && verdict == "suspicious";
                assert_eq!(guard.fallback().is_some(), drifted, "{wrong} {verdict}");
            }
        }
        // Without an answer of the owner's line 2's verdict is the truth.
        let (dir, conn) = (dir()?, store(true)?);
        let mut guard = guard_with(&dir, &["case-1"]);
        line2_says(&conn, "case-1", "expected_activity")?;
        guard.settle(&conn, 200.0);
        assert_eq!((waiting(&guard).len(), guard.telemetry.samples), (0, 1));
        Ok(())
    }

    /// Astra R1 of Wave 33, P1 #1: Line 3's advice is never the owner's answer for line 1's
    /// calibration: line 2's verdict stays the truth of a case Line 3 called otherwise, and a case
    /// only Line 3 said something of still waits for its truth.
    #[test]
    fn line3_advice_never_enters_line1_calibration() -> Tested {
        let (dir, conn) = (dir()?, store(true)?);
        let mut guard = guard_with(&dir, &["case-1", "case-2"]);
        line2_says(&conn, "case-1", "expected_activity")?;
        advice_says(&conn, 1, "case-1", Some("model_misread_suspicious"))?;
        advice_says(&conn, 2, "case-2", Some("did_not_need_me"))?;
        guard.settle(&conn, 200.0);
        guard.settle(&conn, 240.0);
        assert!(guard.owner.is_empty(), "{:?}", guard.owner);
        // Case 1 settles on line 2's routine verdict (line 1 cleared it: no drift); case 2 waits.
        assert_eq!((waiting(&guard), guard.telemetry.samples), (vec!["case-2"], 1));
        assert!(guard.fallback().is_none());
        // Advice the other way about case 2 changes nothing either; the owner's own answer does.
        advice_says(&conn, 3, "case-2", None)?;
        guard.settle(&conn, 280.0);
        assert_eq!((waiting(&guard), guard.telemetry.samples), (vec!["case-2"], 1));
        owner_says(&conn, 4, "case-2", Some("did_not_need_me"))?;
        guard.settle(&conn, 320.0);
        assert_eq!((waiting(&guard).len(), guard.telemetry.samples), (0, 2));
        assert!(guard.fallback().is_none());
        Ok(())
    }

    #[test]
    fn the_owner_s_answers_are_read_when_there_are_more_or_another_case_waits() -> Tested {
        let (dir, conn) = (dir()?, store(false)?);
        let mut guard = guard_with(&dir, &["case-1", "case-2", "case-3"]);
        let all = ["case-1", "case-2", "case-3"];
        // No table of the owner's yet, then an empty one.
        guard.settle(&conn, 200.0);
        assert_eq!((waiting(&guard), guard.owner_read, guard.truth_fault), (all.to_vec(), None, None));
        conn.execute_batch(crate::owner_checks::SCHEMA)?;
        guard.settle(&conn, 240.0);
        assert_eq!((waiting(&guard), guard.owner_read, guard.truth_fault), (all.to_vec(), Some(0), None));
        // Answers that come on later passes.
        owner_says(&conn, 1, "case-2", Some("did_not_need_me"))?;
        guard.settle(&conn, 280.0);
        assert_eq!((waiting(&guard), guard.owner_read), (vec!["case-1", "case-3"], Some(1)));
        owner_says(&conn, 2, "case-9", Some("did_not_need_me"))?;
        owner_says(&conn, 3, "case-1", None)?;
        guard.settle(&conn, 320.0);
        assert_eq!((waiting(&guard), guard.owner_read), (vec!["case-1", "case-3"], Some(3)));
        // Nothing more said: the table is not looked through again.
        conn.execute("UPDATE manager_owner_checks SET wrong='did_not_need_me' WHERE seq=3", [])?;
        guard.settle(&conn, 360.0);
        assert_eq!(waiting(&guard), ["case-1", "case-3"]);
        // A case that waits only now was answered about before.
        add(&mut guard, &["case-9"]);
        guard.settle(&conn, 400.0);
        assert_eq!(waiting(&guard), ["case-3"]);
        // A manager started again reads what was said while it was down.
        drop(guard);
        owner_says(&conn, 4, "case-3", Some("needed_me"))?;
        let mut guard = Line1Guard::open(dir.path());
        assert_eq!((waiting(&guard), guard.owner_read), (vec!["case-3"], None));
        guard.settle(&conn, 440.0);
        assert_eq!((waiting(&guard).len(), guard.fallback().is_some()), (0, true));
        Ok(())
    }

    #[test]
    fn a_pass_with_nothing_new_does_not_look_through_the_owner_s_answers() -> Tested {
        use std::sync::atomic::{AtomicU64, Ordering};
        let (dir, mut conn) = (dir()?, store(true)?);
        let ids: Vec<String> = (0..MAX_PENDING).map(|n| format!("case-{n}")).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let mut guard = guard_with(&dir, &ids);
        let answers = 4_000;
        for seq in 1..=answers {
            owner_says(&conn, seq, "case-of-another-day", Some("needed_me"))?;
        }
        // The steps of SQLite's own machine.
        let steps = std::sync::Arc::new(AtomicU64::new(0));
        let seen = steps.clone();
        conn.progress_handler(
            1,
            Some(move || {
                seen.fetch_add(1, Ordering::Relaxed);
                false
            }),
        )?;
        guard.settle(&conn, 200.0);
        let first = steps.swap(0, Ordering::Relaxed);
        guard.settle(&conn, 240.0);
        let again = steps.swap(0, Ordering::Relaxed);
        assert_eq!((guard.pending.len(), guard.truth_fault), (MAX_PENDING, None));
        // One look through the table, not one a case; then none at all.
        assert!((answers as u64..answers as u64 * 20).contains(&first), "{first}");
        assert!((1..10_000).contains(&again), "{again}");
        Ok(())
    }

    /// A case's document: what raised it, its rules and nothing missing.
    fn document() -> std::result::Result<EvidenceV2, Box<dyn std::error::Error>> {
        let canonical_of = |v: serde_json::Value| -> std::result::Result<String, Box<dyn std::error::Error>> {
            Ok(canonical::to_string(&strict::parse(v.to_string().as_bytes(), &strict::Limits::EVENT)?))
        };
        let item = |id: &str, kind: &str, message: String| {
            serde_json::json!({"device_id": "asset-002", "event_id": id, "kind": kind, "severity": "low",
                "time": "2023-11-14T22:13:21Z", "message": message})
        };
        let seed = canonical_of(serde_json::json!({
            "rule": {"groups": ["login"], "id": "5715", "level": 3, "says": "A login."},
            "untrusted": {"account": "user1", "line": "Accepted password for user1 from 192.0.2.10 port 50021 ssh2"},
            "what": {"address_outside": false, "method": "password", "outcome": "accepted", "source": "journal",
                     "source_address": "192.0.2.10", "writer_verified": true}}))?;
        let rules = canonical_of(serde_json::json!({"actions": "none", "closing": "stays_open",
            "first_appearance": false, "never_close": []}))?;
        let text = canonical_of(serde_json::json!({"evidence_version": 2,
            "items": [item("evt-1", "login", seed), item("E2", "rules_context", rules)],
            "machine": {"containment_eligible": true, "name": "host1", "protected": false, "role": "server"},
            "not_shown": [{"layer": "network_context", "why": "not_available"}]}))?;
        Ok(EvidenceV2::from_slice(text.as_bytes())?)
    }

    #[test]
    fn a_case_of_more_codes_than_are_kept_is_not_known_whole() -> Tested {
        let doc = document()?;
        let event = map_of([("detector_severity", Value::from("low")), ("signature_id", Value::from("5715"))]);
        let facts = |more: &[String]| case_facts(&event, &doc, &MachineFacts::default(), false, Some(more), false);
        let codes = |n: usize| -> Vec<String> { (0..n).map(|n| format!("made-up-{n}")).collect() };
        // With the case's own code, as many as are kept; said twice, an empty one and no more.
        let mut full = codes(MAX_CODES - 1);
        full.extend(["5715".to_owned(), String::new(), "made-up-0".to_owned()]);
        let known = facts(&full);
        assert_eq!((known.codes.len(), known.known_whole), (MAX_CODES, true));
        assert_eq!(pre_screen_for_line1(&known.pre_screen_input()), PreScreenDecision::EligibleForLine1Screen);
        // One more, or one too long to keep: not known whole, so not line 1's.
        for more in [codes(MAX_CODES), vec!["x".repeat(MAX_CASE_ID + 1)]] {
            let cut = facts(&more);
            assert!(cut.codes.len() <= MAX_CODES && !cut.known_whole);
            let reason = spud_ai::line1_guard::BypassReason::MissingEvidence;
            let missing = PreScreenDecision::MustBypassToLine2 { reason };
            assert_eq!(pre_screen_for_line1(&cut.pre_screen_input()), missing);
        }
        // A never-excused signal past the last one kept is kept and told, once a signal.
        let mut hidden = codes(MAX_CODES + 10);
        hidden.extend(["80718", "80720", "nas-delete"].map(str::to_owned));
        let cut = facts(&hidden);
        assert_eq!(cut.codes.get(MAX_CODES..), Some(&["80718".to_owned(), "nas-delete".to_owned()][..]));
        let reason = spud_ai::line1_guard::BypassReason::NeverExcused(NeverExcuseSignal::TrustOrAccountTamper);
        let told = PreScreenDecision::MustBypassToLine2 { reason };
        assert_eq!((cut.known_whole, pre_screen_for_line1(&cut.pre_screen_input())), (false, told));
        Ok(())
    }
}
