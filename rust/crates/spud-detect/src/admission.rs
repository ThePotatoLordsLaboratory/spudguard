//! Admission reservations, not a second scheduler. EvidenceSink must commit
//! durably before returning Retained. The parent dispatches eligible model/page
//! reservations only within its EXISTING aggregate budgets; eligibility here is
//! neither dispatch nor authorization. Baseline alerts bypass this NEW-rule API.
use crate::rules::direct_rule;
use crate::{
    Error, Event, Fact, Id, LEGACY_RULE_COUNT, Level, Liveness, MAX_KEYS, MAX_STATE_BYTES, MAX_STREAMS, Observation,
    Peer, RULE_COUNT, Rule, Sequence, increment,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceAdmission {
    Retained,
    RefusedCapacity,
    Failed,
}
/// Implementations must be bounded, private, durable and idempotent on peer,
/// epoch, sequence and event_id. Never delete old evidence to return Retained.
pub trait EvidenceSink {
    fn retain(&mut self, evidence: &Evidence) -> EvidenceAdmission;
}
#[derive(Clone, Copy, Debug)]
pub struct Evidence {
    pub peer: Peer,
    pub event: Event,
    pub observation: Observation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Disabled,
    Ineligible,
    Eligible,
    Saturated,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingAdmission {
    NoMatch,
    Retained,
    CountedOnly,
    RefusedCapacity,
}

/// Identifies a rollup; boundaries never cross stream/device/epoch/vantage/
/// target/rule. Epoch is additional isolation, not source identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollupKey {
    pub peer: Peer,
    pub epoch: u64,
    pub rule: Rule,
    pub target: Id,
    pub vantage: Id,
    pub window: u64,
}
#[derive(Clone, Copy, Debug)]
pub struct Finding {
    pub key: RollupKey,
    pub count: u64,
    pub first_seconds: u64,
    pub last_seconds: u64,
    pub representative: Id,
    pub supporting: Option<Id>,
    pub severity: Level,
    pub source_severity: Level,
    pub incomplete: bool,
    pub late: bool,
    /// Always false. No executable response or quarantine API exists here.
    pub enforcement: bool,
}
pub const FINDING_SCHEMA: &str = "spudguard.detect.finding.v1";
impl Finding {
    /// Fixed-field proto projection for the parent ledger; no raw logs, names,
    /// URLs, argv, learned suppression, model advice or executable actions.
    pub fn to_value(&self) -> Result<spud_proto::Value, Error> {
        spud_proto::Value::try_from(serde_json::json!({
            "schema": FINDING_SCHEMA,
            "device": self.key.peer.device(), "stream": self.key.peer.stream(),
            "epoch": self.key.epoch, "rule": self.key.rule.code(),
            "target": self.key.target, "vantage": self.key.vantage, "window": self.key.window,
            "count": self.count, "first_seconds": self.first_seconds, "last_seconds": self.last_seconds,
            "representative": self.representative, "supporting": self.supporting,
            "severity": self.severity, "source_severity": self.source_severity,
            "incomplete": self.incomplete, "late": self.late, "enforcement": false
        }))
        .map_err(|_| Error::Boundary)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessResult {
    pub observation: Observation,
    pub evidence: EvidenceAdmission,
    pub finding_admission: FindingAdmission,
    pub finding: Option<Finding>,
    pub model: Admission,
    pub page: Admission,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionCounters {
    pub evidence_retained: u64,
    pub evidence_refused: u64,
    pub findings: u64,
    pub finding_refused: u64,
    pub counted_only: u64,
    pub model_eligible: u64,
    pub model_refused: u64,
    pub page_eligible: u64,
    pub page_refused: u64,
    pub correlation_refused: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Disabled by default. Evidence and source health still operate offline.
    pub rules_enabled: bool,
    /// Exact v1 selection; toggling preserves evidence, joins and findings. A list written by
    /// a build that knew [`LEGACY_RULE_COUNT`] rules is read with the later rules selected.
    #[serde(default = "all_rule_versions", deserialize_with = "selected_list")]
    pub selected_versions: [bool; RULE_COUNT],
    pub max_keys: usize,
    pub state_bytes: usize,
    pub keys_per_source: usize,
    pub integrity_reserved_keys: usize,
    pub model_per_hour: u16,
    pub model_per_day: u16,
    pub model_per_source_hour: u16,
    /// Explicit per-rule qualification, separate for AI and pages. A list written by a build
    /// that knew [`LEGACY_RULE_COUNT`] rules is read with the later rules not qualified.
    #[serde(deserialize_with = "qualified_list")]
    pub qualified_model: [bool; RULE_COUNT],
    #[serde(deserialize_with = "qualified_list")]
    pub qualified_page: [bool; RULE_COUNT],
    pub pages_per_rule_source_15min: u8,
}
fn all_rule_versions() -> [bool; RULE_COUNT] { [true; RULE_COUNT] }
/// A per-rule list of [`RULE_COUNT`] entries, or of [`LEGACY_RULE_COUNT`] entries (a build
/// before `sg-privilege-denied-v1`), the later rules then set to `pad`. Any other length is
/// refused.
fn rule_list<'de, D: serde::Deserializer<'de>>(d: D, pad: bool) -> Result<[bool; RULE_COUNT], D::Error> {
    let list = Vec::<bool>::deserialize(d)?;
    if list.len() != RULE_COUNT && list.len() != LEGACY_RULE_COUNT {
        return Err(serde::de::Error::invalid_length(list.len(), &"a per-rule list of 7 or 8 entries"));
    }
    let mut out = [pad; RULE_COUNT];
    for (slot, value) in out.iter_mut().zip(list) {
        *slot = value;
    }
    Ok(out)
}
fn selected_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[bool; RULE_COUNT], D::Error> {
    rule_list(d, true)
}
fn qualified_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[bool; RULE_COUNT], D::Error> {
    rule_list(d, false)
}
impl Config {
    /// The canonical bytes a build that knew only the first [`LEGACY_RULE_COUNT`] rules wrote
    /// for these same settings, or `None` when the settings say something such a build could
    /// not (a later rule deselected, or qualified for the model or pages). A parent that keeps
    /// a digest of the settings uses it to accept a store an older build wrote, once, on
    /// upgrade.
    pub fn legacy_canonical_bytes(&self) -> Result<Option<Vec<u8>>, Error> {
        let later = |list: &[bool; RULE_COUNT], pad: bool| list.iter().skip(LEGACY_RULE_COUNT).all(|v| *v == pad);
        if !(later(&self.selected_versions, true)
            && later(&self.qualified_model, false)
            && later(&self.qualified_page, false))
        {
            return Ok(None);
        }
        let mut value = spud_proto::to_value(self).map_err(|_| Error::Boundary)?;
        let spud_proto::Value::Object(map) = &mut value else { return Err(Error::Boundary) };
        for key in ["selected_versions", "qualified_model", "qualified_page"] {
            match map.get_mut(key) {
                Some(spud_proto::Value::Array(list)) => list.truncate(LEGACY_RULE_COUNT),
                _ => return Err(Error::Boundary),
            }
        }
        Ok(Some(spud_proto::canonical::to_vec(&value)))
    }
}
impl Default for Config {
    fn default() -> Self {
        Self {
            rules_enabled: false,
            selected_versions: all_rule_versions(),
            max_keys: MAX_KEYS,
            state_bytes: MAX_STATE_BYTES,
            keys_per_source: 1024,
            integrity_reserved_keys: 64,
            model_per_hour: 0,
            model_per_day: 0,
            model_per_source_hour: 0,
            qualified_model: [false; RULE_COUNT],
            qualified_page: [false; RULE_COUNT],
            pages_per_rule_source_15min: 0,
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    #[serde(with = "RollupKeyState")]
    key: RollupKey,
    #[serde(with = "finding_option")]
    finding: Option<Finding>,
    #[serde(deserialize_with = "required_option")]
    exec: Option<(u64, Id, bool, bool, Level)>,
    #[serde(deserialize_with = "required_option")]
    trust: Option<(u64, Id, bool, bool, Level)>,
    case_eligible: bool,
    /// Manager day on which the finding was first counted, including counted-only
    /// findings. Historical eligible slots do not consume a later day's quota.
    #[serde(deserialize_with = "required_option")]
    case_day: Option<u64>,
}
/// A counted notification reservation, not a dispatched notification. The parent
/// must durably persist the updated checkpoint and its existing notification
/// outbox together before acknowledging or sending this digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageDigest {
    pub peer: Peer,
    pub rule: Rule,
    pub held: u64,
    pub first_window: u64,
    pub last_window: u64,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DigestState {
    active: u64,
    pending: u64,
    first_window: u64,
    last_window: u64,
    #[serde(deserialize_with = "required_option")]
    issued_window: Option<u64>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceAdmission {
    #[serde(with = "crate::types::PeerState")]
    peer: Peer,
    keys: usize,
    day: u64,
    rollups: [u8; RULE_COUNT],
    hour: u64,
    model_count: u16,
    page_window: u64,
    pages: [u8; RULE_COUNT],
    digests: [DigestState; RULE_COUNT],
}

#[derive(Clone)]
pub struct Detector {
    config: Config,
    liveness: Liveness,
    slots: Vec<Slot>,
    sources: Vec<SourceAdmission>,
    now: u64,
    hour: u64,
    day: u64,
    hour_models: u16,
    day_models: u16,
    model_in_flight: bool,
    nonintegrity_keys: usize,
    counters: AdmissionCounters,
}
impl Detector {
    pub fn new(config: Config) -> Result<Self, Error> {
        if config.max_keys == 0
            || config.max_keys > MAX_KEYS
            || config.keys_per_source == 0
            || config.keys_per_source > 1024
            || config.state_bytes > MAX_STATE_BYTES
            || config.integrity_reserved_keys > config.max_keys
            || config.model_per_hour > 10
            || config.model_per_day > 100
            || config.model_per_source_hour > config.model_per_hour
            || config.pages_per_rule_source_15min > 3
        {
            return Err(Error::InvalidLimits);
        }
        let required = std::mem::size_of::<Self>()
            + Liveness::maximum_reserved_bytes()
            + MAX_STREAMS * std::mem::size_of::<SourceAdmission>()
            + config.max_keys * std::mem::size_of::<Slot>();
        if required > config.state_bytes {
            return Err(Error::InvalidLimits);
        }
        let liveness = Liveness::new(180, 300)?;
        let mut slots = Vec::new();
        slots.try_reserve_exact(config.max_keys).map_err(|_| Error::Capacity)?;
        let mut sources = Vec::new();
        sources.try_reserve_exact(MAX_STREAMS).map_err(|_| Error::Capacity)?;
        let this = Self {
            config,
            liveness,
            slots,
            sources,
            now: 0,
            hour: 0,
            day: 0,
            hour_models: 0,
            day_models: 0,
            model_in_flight: false,
            nonintegrity_keys: 0,
            counters: AdmissionCounters::default(),
        };
        if this.reserved_bytes() > config.state_bytes {
            return Err(Error::Capacity);
        }
        Ok(this)
    }
    /// Disable or restore an exact known version without clearing historical state.
    pub fn select_rule_version(&mut self, code: &str, enabled: bool) -> Result<(), Error> {
        let rule = crate::RULES.iter().find(|r| r.code() == code).ok_or(Error::Boundary)?;
        *self.config.selected_versions.get_mut(rule.index()).ok_or(Error::Boundary)? = enabled;
        Ok(())
    }
    pub fn reserved_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.liveness.reserved_bytes()
            + self.slots.capacity() * std::mem::size_of::<Slot>()
            + self.sources.capacity() * std::mem::size_of::<SourceAdmission>()
    }
    pub fn counters(&self) -> AdmissionCounters {
        self.counters
    }
    pub fn keys(&self) -> usize {
        self.slots.len()
    }
    /// All health control methods remain routed through this object so the
    /// admission clock cannot regress relative to its source-health clock.
    pub fn enroll(
        &mut self,
        device: Id,
        stream: u16,
        enrollment: Id,
        epoch: u64,
        boot: Id,
        now: u64,
    ) -> Result<Peer, Error> {
        self.tick(now)?;
        let peer = self.liveness.enroll(device, stream, enrollment, epoch, boot, now)?;
        self.sources.push(SourceAdmission {
            peer,
            keys: 0,
            day: now / 86400,
            rollups: [0; RULE_COUNT],
            hour: now / 3600,
            model_count: 0,
            page_window: now / 900,
            pages: [0; RULE_COUNT],
            digests: [DigestState::default(); RULE_COUNT],
        });
        Ok(peer)
    }
    pub fn begin_epoch(&mut self, peer: Peer, epoch: u64, boot: Id, now: u64) -> Result<(), Error> {
        self.tick(now)?;
        self.liveness.begin_epoch(peer, epoch, boot, now)
    }
    pub fn expect_progress(&mut self, peer: Peer, now: u64, deadline: u64) -> Result<(), Error> {
        self.tick(now)?;
        self.liveness.expect_progress(peer, now, deadline)
    }
    pub fn source_snapshot(&mut self, peer: Peer, now: u64) -> Result<crate::LivenessSnapshot, Error> {
        self.tick(now)?;
        self.liveness.snapshot(peer, now)
    }
    pub fn release_model(&mut self) {
        self.model_in_flight = false;
    }
    fn tick(&mut self, now: u64) -> Result<(), Error> {
        if now < self.now {
            return Err(Error::MonotonicRegression);
        }
        self.now = now;
        if self.hour != now / 3600 {
            self.hour = now / 3600;
            self.hour_models = 0;
        }
        if self.day != now / 86400 {
            self.day = now / 86400;
            self.day_models = 0;
        }
        Ok(())
    }
    pub fn process(
        &mut self,
        peer: Peer,
        event: Event,
        now: u64,
        sink: &mut impl EvidenceSink,
    ) -> Result<ProcessResult, Error> {
        // Liveness records regressions too; no evidence/sequence mutation on an
        // invalid manager clock. The parent's ingress refusal ledger is separate.
        if now < self.now {
            let _ = self.liveness.observe(peer, &event, now);
            return Err(Error::MonotonicRegression);
        }
        self.tick(now)?;
        let observation = self.liveness.observe(peer, &event, now)?;
        let evidence = sink.retain(&Evidence { peer, event, observation });
        if evidence == EvidenceAdmission::Retained {
            increment(&mut self.counters.evidence_retained, 1);
        } else {
            increment(&mut self.counters.evidence_refused, 1);
        }
        let mut result = ProcessResult {
            observation,
            evidence,
            finding_admission: FindingAdmission::NoMatch,
            finding: None,
            model: Admission::Disabled,
            page: Admission::Disabled,
        };
        if !observation.accepted || !self.config.rules_enabled || matches!(event.fact, Fact::Heartbeat) {
            return Ok(result);
        }
        let source_index = self.sources.iter().position(|s| s.peer == peer).ok_or(Error::UnknownPeer)?;
        self.refresh_source(source_index)?;
        let incomplete = !observation.complete || evidence != EvidenceAdmission::Retained;
        let late = observation.sequence == Sequence::Late;
        // At most two fixed finding outputs can arise. The correlated rule is
        // returned preferentially; the direct finding is retained in its slot
        // and counted. Both are inspectable through findings().
        if let Some(rule) = direct_rule(&event)
            && self.config.selected_versions.get(rule.index()).copied().unwrap_or(false) {
            self.record(peer, &event, rule, None, incomplete, late, source_index, &mut result)?;
        }
        if event.native_context_verified && matches!(event.fact,
            Fact::ServiceExec | Fact::InterpreterExec { parent: crate::ExecParent::ServiceChild, .. }
            | Fact::TrustChange | Fact::PersistenceChange | Fact::AuthActivity | Fact::NewManagementEdge) {
            self.correlate(peer, &event, incomplete, late, source_index, &mut result)?;
            if event.fact == Fact::AuthActivity {
                // Join the same original auth event/ID to the service candidate.
                self.join(peer, &event, Rule::ServicePersistence, incomplete, late, source_index, &mut result)?;
            }
        }
        // One downstream reservation per input. Health loss never gets AI.
        if let Some(finding) = result.finding {
            let r = finding.key.rule;
            let fresh = !finding.late && evidence == EvidenceAdmission::Retained;
            result.model = self.model_admission(r, fresh, source_index)?;
            result.page = self.page_admission(r, fresh, source_index)?;
        }
        Ok(result)
    }
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.slots.iter().filter_map(|s| s.finding.as_ref())
    }
    fn refresh_source(&mut self, index: usize) -> Result<(), Error> {
        let s = self.sources.get_mut(index).ok_or(Error::UnknownPeer)?;
        if s.day != self.day {
            s.day = self.day;
            s.rollups = [0; RULE_COUNT];
        }
        if s.hour != self.hour {
            s.hour = self.hour;
            s.model_count = 0;
        }
        if s.page_window != self.now / 900 {
            for digest in &mut s.digests {
                if digest.active > 0 {
                    if digest.pending == 0 { digest.first_window = s.page_window; }
                    digest.last_window = s.page_window;
                    increment(&mut digest.pending, digest.active);
                    digest.active = 0;
                }
            }
            s.page_window = self.now / 900;
            s.pages = [0; RULE_COUNT];
        }
        Ok(())
    }
    fn slot(&mut self, key: RollupKey, source: usize) -> Result<Option<usize>, Error> {
        if let Some(index) = self.slots.iter().position(|s| s.key == key) {
            return Ok(Some(index));
        }
        let source_state = self.sources.get(source).ok_or(Error::UnknownPeer)?;
        let source_has_keys = source_state.keys > 0;
        // At normal capacity, preserve one slot for every possible enrolled
        // stream. Tiny explicit fixture budgets cannot guarantee 64 sources.
        let source_keys = source_state.keys;
        let claimed_sources = self.sources.iter().filter(|s| s.keys > 0).count();
        let reserve =
            if self.config.max_keys >= MAX_STREAMS * 2 { MAX_STREAMS.saturating_sub(claimed_sources) } else { 0 };
        if (source_has_keys && self.config.max_keys - self.slots.len() <= reserve)
            || (source_has_keys
                && !key.rule.integrity()
                && self.config.max_keys - self.config.integrity_reserved_keys - self.nonintegrity_keys <= reserve)
            || self.slots.len() >= self.config.max_keys
            || source_keys >= self.config.keys_per_source
            || (!key.rule.integrity()
                && self.nonintegrity_keys >= self.config.max_keys - self.config.integrity_reserved_keys)
        {
            return Ok(None);
        }
        self.slots.push(Slot { key, finding: None, exec: None, trust: None, case_eligible: false, case_day: None });
        self.sources.get_mut(source).ok_or(Error::UnknownPeer)?.keys += 1;
        if !key.rule.integrity() {
            self.nonintegrity_keys += 1;
        }
        Ok(self.slots.len().checked_sub(1))
    }
    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        peer: Peer,
        event: &Event,
        rule: Rule,
        supporting: Option<Id>,
        incomplete: bool,
        late: bool,
        source: usize,
        result: &mut ProcessResult,
    ) -> Result<(), Error> {
        let key = RollupKey {
            peer,
            epoch: event.epoch,
            rule,
            target: event.target,
            vantage: event.vantage,
            window: event.event_seconds / 240,
        };
        let Some(index) = self.slot(key, source)? else {
            increment(&mut self.counters.finding_refused, 1);
            if result.finding.is_none() {
                result.finding_admission = FindingAdmission::RefusedCapacity;
            }
            return Ok(());
        };
        let device_rollups = self
            .sources
            .iter()
            .filter(|s| s.peer.device() == peer.device() && s.day == self.day)
            .filter_map(|s| s.rollups.get(rule.index()))
            .map(|n| u16::from(*n))
            .sum::<u16>();
        let slot = self.slots.get_mut(index).ok_or(Error::Capacity)?;
        let new = slot.finding.is_none();
        let finding = slot.finding.get_or_insert(Finding {
            key,
            count: 0,
            first_seconds: event.event_seconds,
            last_seconds: event.event_seconds,
            representative: event.event_id,
            supporting,
            severity: event.severity.max(rule.floor()),
            source_severity: event.severity,
            incomplete,
            late,
            enforcement: false,
        });
        increment(&mut finding.count, 1);
        finding.first_seconds = finding.first_seconds.min(event.event_seconds);
        finding.last_seconds = finding.last_seconds.max(event.event_seconds);
        finding.source_severity = finding.source_severity.max(event.severity);
        finding.severity = finding.severity.max(event.severity).max(rule.floor());
        finding.incomplete |= incomplete;
        finding.late |= late;
        if supporting.is_some() {
            finding.supporting = supporting;
        }
        increment(&mut self.counters.findings, 1);
        let quota =
            self.sources.get_mut(source).and_then(|s| s.rollups.get_mut(rule.index())).ok_or(Error::Capacity)?;
        if new {
            slot.case_day = Some(self.day);
            slot.case_eligible = device_rollups < 5;
            if slot.case_eligible {
                *quota = quota.saturating_add(1);
            }
        }
        if !slot.case_eligible {
            increment(&mut self.counters.counted_only, 1);
            if result.finding.is_none() {
                result.finding_admission = FindingAdmission::CountedOnly;
            }
            // Finding remains retained. No sixth daily case/model/page rollup.
        } else {
            result.finding_admission = FindingAdmission::Retained;
            result.finding = Some(*finding);
        }
        Ok(())
    }
    fn correlate(
        &mut self,
        peer: Peer,
        event: &Event,
        incomplete: bool,
        late: bool,
        source: usize,
        result: &mut ProcessResult,
    ) -> Result<(), Error> {
        let rule = if matches!(event.fact, Fact::NewManagementEdge | Fact::AuthActivity) {
            Rule::ManagementAuth
        } else { Rule::ServicePersistence };
        self.join(peer, event, rule, incomplete, late, source, result)
    }
    #[allow(clippy::too_many_arguments)]
    fn join(
        &mut self, peer: Peer, event: &Event, rule: Rule, incomplete: bool,
        late: bool, source: usize, result: &mut ProcessResult,
    ) -> Result<(), Error> {
        // Candidate windows deliberately use ZERO as key; timestamp comparison
        // handles ±120s across bucket boundaries. Finite state never expires or
        // evicts evidence silently. Exhaustion requires explicit parent archival.
        let key = RollupKey {
            peer,
            epoch: event.epoch,
            rule,
            target: event.target,
            vantage: event.vantage,
            window: 0,
        };
        if !self.config.selected_versions.get(key.rule.index()).copied().unwrap_or(false) { return Ok(()); }
        let Some(index) = self.slot(key, source)? else {
            increment(&mut self.counters.correlation_refused, 1);
            return Ok(());
        };
        let slot = self.slots.get_mut(index).ok_or(Error::Capacity)?;
        let other = if matches!(event.fact, Fact::ServiceExec | Fact::InterpreterExec { .. } | Fact::NewManagementEdge) { slot.trust } else { slot.exec };
        // Only the latest component is used; replaced candidate IDs remain in
        // the evidence sink. More complex chains/upstream parity are unsupported.
        let own = if matches!(event.fact, Fact::ServiceExec | Fact::InterpreterExec { .. } | Fact::NewManagementEdge) { &mut slot.exec } else { &mut slot.trust };
        if own.is_none_or(|(seconds, _, _, _, _)| event.event_seconds >= seconds) {
            *own = Some((event.event_seconds, event.event_id, incomplete, late, event.severity));
        }
        if let Some((seconds, id, other_incomplete, other_late, other_severity)) = other
            && event.event_seconds.abs_diff(seconds) <= 120
            && id != event.event_id
        {
            let correlated = Event { severity: event.severity.max(other_severity), ..*event };
            self.record(
                peer,
                &correlated,
                key.rule,
                Some(id),
                incomplete || other_incomplete,
                late || other_late,
                source,
                result,
            )?;
        }
        Ok(())
    }
    fn model_admission(&mut self, rule: Rule, fresh: bool, source: usize) -> Result<Admission, Error> {
        if self.config.model_per_hour == 0 || !self.config.qualified_model.get(rule.index()).copied().unwrap_or(false) {
            return Ok(Admission::Disabled);
        }
        if !fresh || matches!(rule, Rule::SourceLoss | Rule::CronSuccess) {
            return Ok(Admission::Ineligible);
        }
        let s = self.sources.get_mut(source).ok_or(Error::UnknownPeer)?;
        let reserve = u16::from(self.config.model_per_hour > 1 && !rule.integrity());
        if self.model_in_flight
            || self.hour_models >= self.config.model_per_hour.saturating_sub(reserve)
            || self.day_models >= self.config.model_per_day
            || s.model_count >= self.config.model_per_source_hour
        {
            increment(&mut self.counters.model_refused, 1);
            return Ok(Admission::Saturated);
        }
        self.model_in_flight = true;
        self.hour_models += 1;
        self.day_models += 1;
        s.model_count += 1;
        increment(&mut self.counters.model_eligible, 1);
        Ok(Admission::Eligible)
    }
    /// Reserve at most one counted digest per rule/source/15-minute manager
    /// window, covering closed windows only. Undrained counts coalesce across
    /// windows in fixed space and survive checkpoints. Evidence is unaffected.
    pub fn take_page_digest(&mut self, peer: Peer, rule: Rule, now: u64) -> Result<Option<PageDigest>, Error> {
        self.tick(now)?;
        let source = self.sources.iter().position(|s| s.peer == peer).ok_or(Error::UnknownPeer)?;
        self.refresh_source(source)?;
        let digest = self.sources.get_mut(source).and_then(|s| s.digests.get_mut(rule.index()))
            .ok_or(Error::Capacity)?;
        if digest.pending == 0 || digest.issued_window == Some(now / 900) {
            return Ok(None);
        }
        let result = PageDigest { peer, rule, held: digest.pending,
            first_window: digest.first_window, last_window: digest.last_window };
        digest.pending = 0;
        digest.issued_window = Some(now / 900);
        Ok(Some(result))
    }
    fn page_admission(&mut self, rule: Rule, fresh: bool, source: usize) -> Result<Admission, Error> {
        if rule == Rule::CronSuccess { return Ok(Admission::Disabled); }
        if self.config.pages_per_rule_source_15min == 0
            || !self.config.qualified_page.get(rule.index()).copied().unwrap_or(false)
        {
            return Ok(Admission::Disabled);
        }
        if !fresh {
            return Ok(Admission::Ineligible);
        }
        let count = self.sources.get_mut(source).and_then(|s| s.pages.get_mut(rule.index())).ok_or(Error::Capacity)?;
        if *count >= self.config.pages_per_rule_source_15min {
            let digest = self.sources.get_mut(source)
                .and_then(|s| s.digests.get_mut(rule.index())).ok_or(Error::Capacity)?;
            increment(&mut digest.active, 1);
            increment(&mut self.counters.page_refused, 1);
            return Ok(Admission::Saturated);
        }
        *count += 1;
        increment(&mut self.counters.page_eligible, 1);
        Ok(Admission::Eligible)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Detector", deny_unknown_fields)]
pub(crate) struct DetectorState {
    config: Config,
    #[serde(with = "crate::liveness::LivenessState")]
    liveness: Liveness,
    slots: Vec<Slot>,
    sources: Vec<SourceAdmission>,
    now: u64,
    hour: u64,
    day: u64,
    hour_models: u16,
    day_models: u16,
    model_in_flight: bool,
    nonintegrity_keys: usize,
    counters: AdmissionCounters,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "RollupKey", deny_unknown_fields)]
struct RollupKeyState {
    #[serde(with = "crate::types::PeerState")]
    peer: Peer,
    epoch: u64,
    rule: Rule,
    target: Id,
    vantage: Id,
    window: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Finding", deny_unknown_fields)]
struct FindingState {
    #[serde(with = "RollupKeyState")]
    key: RollupKey,
    count: u64,
    first_seconds: u64,
    last_seconds: u64,
    representative: Id,
    #[serde(deserialize_with = "required_option")]
    supporting: Option<Id>,
    severity: Level,
    source_severity: Level,
    incomplete: bool,
    late: bool,
    /// Always false. No executable response or quarantine API exists here.
    enforcement: bool,
}

// Serde's implicit Option default otherwise accepts a missing key as None.
// Persisted optional fields must be present, using an explicit null for None.
fn required_option<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

mod finding_option {
    use super::*;
    #[derive(Serialize, Deserialize)]
    struct Wrapper(#[serde(with = "FindingState")] Finding);
    pub fn serialize<S: serde::Serializer>(value: &Option<Finding>, serializer: S) -> Result<S::Ok, S::Error> {
        value.map(Wrapper).serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Finding>, D::Error> {
        Ok(Option::<Wrapper>::deserialize(deserializer)?.map(|w| w.0))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    schema: String,
    build: String,
    policy: String,
    #[serde(with = "DetectorState")]
    detector: Detector,
}
pub const SNAPSHOT_SCHEMA: &str = "spudguard.detector.checkpoint.v2";
pub const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
/// Code binding, not an attestation. Parent must independently qualify these exact bytes.
pub fn build_digest() -> String {
    let source = [
        include_str!("admission.rs"),
        include_str!("liveness.rs"),
        include_str!("boundary.rs"),
        include_str!("native.rs"),
        include_str!("rules.rs"),
        include_str!("types.rs"),
        include_str!("lib.rs"),
        env!("CARGO_PKG_VERSION"),
    ]
    .concat();
    spud_proto::digest::sha256_hex(source.as_bytes()).as_str().to_owned()
}
fn policy_digest(config: &Config) -> Result<String, Error> {
    let bytes = spud_proto::canonical::to_vec_serialize(config).map_err(|_| Error::Boundary)?;
    Ok(spud_proto::digest::sha256_hex(&bytes).as_str().to_owned())
}
impl Detector {
    /// Trusted local persistence only; never a wire enrollment or peer decoder.
    pub fn checkpoint(&self) -> Result<Vec<u8>, Error> {
        let state = Checkpoint {
            schema: SNAPSHOT_SCHEMA.into(),
            build: build_digest(),
            policy: policy_digest(&self.config)?,
            detector: self.clone(),
        };
        let bytes = spud_proto::canonical::to_vec_serialize(&state).map_err(|_| Error::Boundary)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }
    /// Byte/member/depth limits precede deserialization. No default or blank-state fallback.
    /// The parent verifies the durable digest and supplies the independently selected policy.
    pub fn restore(bytes: &[u8], config: Config) -> Result<Self, Error> {
        let limits = spud_proto::strict::Limits {
            max_bytes: MAX_SNAPSHOT_BYTES,
            max_depth: 16,
            max_string_bytes: 128,
            max_container_items: MAX_KEYS,
            max_total_values: 1_000_000,
            allow_floats: false,
        };
        let saved: Checkpoint = spud_proto::from_slice(bytes, &limits).map_err(|_| Error::Boundary)?;
        if saved.schema != SNAPSHOT_SCHEMA
            || saved.build != build_digest()
            || saved.policy != policy_digest(&config)?
            || policy_digest(&saved.detector.config)? != saved.policy
        {
            return Err(Error::Boundary);
        }
        let mut d = saved.detector;
        let _ = Self::new(config)?; // all constructor budget checks
        if d.slots.len() > config.max_keys
            || d.sources.len() > MAX_STREAMS
            || d.now > i64::MAX as u64
            || d.now / 3600 != d.hour
            || d.now / 86400 != d.day
            || d.hour_models > config.model_per_hour
            || d.day_models > config.model_per_day
        {
            return Err(Error::Boundary);
        }
        // Control-only calls advance the admission clock but not the liveness clock;
        // synchronize it before validating the persisted structure.
        d.liveness.restore_validate(d.now)?;
        if d.liveness.enrolled() != d.sources.len() {
            return Err(Error::Boundary);
        }
        let mut nonintegrity = 0;
        let mut source_hour_models = 0u64;
        let mut source_day_models = 0u64;
        let mut source_lifetime_models = 0u64;
        let mut source_lifetime_pages = 0u64;
        let mut source_accepted = 0u64;
        let mut held_pages = 0u64;
        for (i, source) in d.sources.iter().enumerate() {
            let (initial_epoch, epoch, _, accepted, restarts) =
                d.liveness.restore_bounds(source.peer).ok_or(Error::Boundary)?;
            source_accepted = source_accepted.saturating_add(accepted);
            let mut referenced_epochs = BTreeSet::from([initial_epoch, epoch]);
            referenced_epochs.extend(d.liveness.historical_epochs(source.peer));
            referenced_epochs
                .extend(d.slots.iter().filter(|slot| slot.key.peer == source.peer).map(|slot| slot.key.epoch));
            if referenced_epochs.len() as u64 > restarts.saturating_add(1) {
                return Err(Error::Boundary);
            }
            let keys = d.slots.iter().filter(|slot| slot.key.peer == source.peer).count();
            if keys != source.keys
                || keys > config.keys_per_source
                || !d.liveness.peers().any(|peer| peer == source.peer)
                || d.sources.iter().take(i).any(|s| s.peer == source.peer)
                || source.day > d.day
                || source.hour > d.hour
                || source.page_window > d.now / 900
                || source.hour / 24 != source.day
                || source.page_window / 4 != source.hour
                || source.model_count > config.model_per_source_hour
                || source.rollups.iter().any(|n| *n > 5)
                || source.pages.iter().any(|n| *n > config.pages_per_rule_source_15min)
                || source
                    .pages
                    .iter()
                    .enumerate()
                    .any(|(i, n)| *n > 0 && !config.qualified_page.get(i).copied().unwrap_or(false))
            {
                return Err(Error::Boundary);
            }
            for (index, digest) in source.digests.iter().enumerate() {
                held_pages = held_pages.saturating_add(digest.active).saturating_add(digest.pending);
                if (digest.active > 0 && source.pages.get(index).copied().unwrap_or(0)
                    != config.pages_per_rule_source_15min)
                    || digest.active > d.counters.page_refused
                    || digest.pending > d.counters.page_refused
                    || (digest.pending > 0 && (digest.first_window > digest.last_window
                        || digest.last_window >= source.page_window))
                    || digest.issued_window.is_some_and(|w| w > d.now / 900)
                    || ((digest.active > 0 || digest.pending > 0)
                        && (!config.qualified_page.get(index).copied().unwrap_or(false)
                            || config.pages_per_rule_source_15min == 0))
                { return Err(Error::Boundary); }
            }
            if source.hour == d.hour {
                source_hour_models = source_hour_models.saturating_add(u64::from(source.model_count));
            }
            if source.day == d.day {
                source_day_models = source_day_models.saturating_add(u64::from(source.model_count));
            }
            source_lifetime_models = source_lifetime_models.saturating_add(u64::from(source.model_count));
            source_lifetime_pages =
                source_lifetime_pages.saturating_add(source.pages.iter().map(|n| u64::from(*n)).sum::<u64>());
            let mut eligible = [0u8; RULE_COUNT];
            for slot in d
                .slots
                .iter()
                .filter(|s| s.key.peer == source.peer && s.case_eligible && s.case_day == Some(source.day))
            {
                let count = eligible.get_mut(slot.key.rule.index()).ok_or(Error::Boundary)?;
                *count = count.checked_add(1).ok_or(Error::Boundary)?;
            }
            if eligible != source.rollups {
                return Err(Error::Boundary);
            }
        }
        let mut case_totals = BTreeMap::new();
        let mut source_rule_findings = BTreeMap::new();
        let mut source_direct_findings = BTreeMap::new();
        let mut finding_count = 0u64;
        for (i, slot) in d.slots.iter().enumerate() {
            let (source_index, source) =
                d.sources.iter().enumerate().find(|(_, s)| s.peer == slot.key.peer).ok_or(Error::Boundary)?;
            let (initial_epoch, epoch, watermark, accepted, _) =
                d.liveness.restore_bounds(slot.key.peer).ok_or(Error::Boundary)?;
            let candidate = matches!(slot.key.rule, Rule::ServicePersistence | Rule::ManagementAuth) && slot.key.window == 0;
            if d.slots.iter().take(i).any(|s| s.key == slot.key)
                || accepted == 0
                || slot.key.epoch > epoch
                || slot.key.epoch < initial_epoch
                || slot.finding.is_some() != slot.case_day.is_some()
                || slot.case_day.is_some_and(|day| day > source.day)
                || (slot.finding.is_none() && slot.case_eligible)
                || (!candidate && (slot.exec.is_some() || slot.trust.is_some() || slot.finding.is_none()))
                || (candidate && slot.exec.is_none() && slot.trust.is_none())
                || (candidate && slot.finding.is_some() && (slot.exec.is_none() || slot.trust.is_none()))
                || [slot.exec, slot.trust].iter().flatten().any(|(seconds, _, _, _, _)| {
                    *seconds > i64::MAX as u64 || (slot.key.epoch == epoch && *seconds > watermark)
                })
                || slot.finding.is_some_and(|f| {
                    f.key != slot.key
                        || f.count == 0
                        || f.enforcement
                        || f.last_seconds < f.first_seconds
                        || f.last_seconds > i64::MAX as u64
                        || f.first_seconds / 240 != slot.key.window
                        || f.last_seconds / 240 != slot.key.window
                        || (slot.key.epoch == epoch && f.last_seconds > watermark)
                        || matches!(f.key.rule, Rule::ServicePersistence | Rule::ManagementAuth) != f.supporting.is_some()
                        || f.severity < f.source_severity
                        || f.severity < f.key.rule.floor()
                })
            {
                return Err(Error::Boundary);
            }
            if let Some(f) = slot.finding {
                finding_count = finding_count.saturating_add(f.count);
                let count = source_rule_findings.entry((source_index, slot.key.rule.index())).or_insert(0u64);
                *count = count.saturating_add(f.count);
                if *count > accepted {
                    return Err(Error::Boundary);
                }
                // Direct facts are mutually exclusive per accepted event.
                // Persistence can share a TrustChange input and is checked by
                // its individual bound, rather than counted a second time.
                if !matches!(slot.key.rule, Rule::ServicePersistence | Rule::ManagementAuth) {
                    let direct = source_direct_findings.entry(source_index).or_insert(0u64);
                    *direct = direct.saturating_add(f.count);
                    if *direct > accepted {
                        return Err(Error::Boundary);
                    }
                }
            }
            if slot.case_eligible {
                let day = slot.case_day.ok_or(Error::Boundary)?;
                let count = case_totals.entry((slot.key.peer.device().0, day, slot.key.rule.index())).or_insert(0u8);
                *count = count.checked_add(1).ok_or(Error::Boundary)?;
                if *count > 5 {
                    return Err(Error::Boundary);
                }
            }
            if !slot.key.rule.integrity() {
                nonintegrity += 1;
            }
        }
        let model_possible = config.rules_enabled
            && config.model_per_hour > 0
            && config.model_per_day > 0
            && config.model_per_source_hour > 0
            && crate::RULES.iter().any(|rule| {
                *rule != Rule::SourceLoss && config.qualified_model.get(rule.index()).copied().unwrap_or(false)
            });
        let page_possible = config.rules_enabled
            && config.pages_per_rule_source_15min > 0
            && config.qualified_page.iter().any(|enabled| *enabled);
        if source_hour_models != u64::from(d.hour_models)
            || source_day_models > u64::from(d.day_models)
            || d.hour_models > d.day_models
            || u64::from(d.day_models) > d.counters.model_eligible
            || source_lifetime_models > d.counters.model_eligible
            || held_pages > d.counters.page_refused
            || source_lifetime_pages > d.counters.page_eligible
            || (d.model_in_flight && d.counters.model_eligible == 0)
            || (!model_possible && (d.counters.model_eligible > 0 || d.model_in_flight))
            || (!page_possible && d.counters.page_eligible > 0)
            || finding_count != d.counters.findings
            || source_accepted > d.counters.evidence_retained.saturating_add(d.counters.evidence_refused)
            || d.counters.counted_only > d.counters.findings
            || (!config.rules_enabled && !d.slots.is_empty())
        {
            return Err(Error::Boundary);
        }
        if nonintegrity != d.nonintegrity_keys || nonintegrity > config.max_keys - config.integrity_reserved_keys {
            return Err(Error::Boundary);
        }
        d.slots.try_reserve_exact(config.max_keys.saturating_sub(d.slots.len())).map_err(|_| Error::Capacity)?;
        d.sources.try_reserve_exact(MAX_STREAMS.saturating_sub(d.sources.len())).map_err(|_| Error::Capacity)?;
        if d.reserved_bytes() > config.state_bytes {
            return Err(Error::Capacity);
        }
        Ok(d)
    }
    pub fn manager_seconds(&self) -> u64 {
        self.now
    }
    pub fn peers(&self) -> impl Iterator<Item = Peer> + '_ {
        self.liveness.peers()
    }
    /// On restart/reboot no saved arrival can prove present liveness. Quotas,
    /// counters, gaps, pending stimuli and old timestamps remain intact.
    pub fn invalidate_clock(&mut self) {
        self.liveness.invalidate_clock();
    }
}
