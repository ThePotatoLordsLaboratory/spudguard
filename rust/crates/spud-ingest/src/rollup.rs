//! Count-preserving rollup of event bursts (BN-02, `docs/DEFENSE-RESEARCH.md`).
//!
//! A flood of events becomes a bounded set of rollups. Nothing is dropped without being counted:
//! every event [`BurstRollup`] is given ends in exactly one of
//!
//! 1. the rollup of its key (authenticated source, class, severity, grouping digest),
//! 2. the overflow tally of its source, lane and severity, when no rollup could be opened for it,
//! 3. `unenrolled_events`, when its source is not on the roster,
//! 4. `rejected_events`, when it is not a well-formed normalized event.
//!
//! So `observed_events` is always the sum of the four. Critical events are rolled up like any
//! other: the count, the times, the severity and samples of the evidence stay.
//!
//! **Fairness.** A rollup is never evicted to make room for another; a new key is refused instead.
//! Each [`Lane`] has its own capacity, so ordinary traffic cannot use what is reserved for
//! integrity records and critical events. In each lane every place on the roster has `floor` slots
//! no other source can use, and no source may hold more than `per_source`. All quotas are by
//! [`AuthenticatedSource`], the identity the transport proved. What an event claims about its
//! origin reaches the grouping digest at most.
//!
//! **Output.** [`RollupReport`] holds numbers, digests and fixed codes. No text of an event can
//! reach it: the types here have nowhere to keep one. It carries [`Authority::None`].
//!
//! Counts are of arrivals. An event delivered twice counts twice; removing duplicates is the
//! caller's work. Nothing here reads a clock or does I/O.

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use spud_proto::types::ids::EventId;
use spud_proto::types::severity::Severity;
use spud_proto::types::time::{MAX_TIMESTAMP_SECS, Timestamp};
use spud_proto::{Map, Rejected, Sha256Hex, Value};
use std::collections::BTreeMap;

/// Schema of [`RollupReport`].
pub const ROLLUP_SCHEMA: &str = "spudguard.ingest-rollup.v1";
/// Most evidence identifiers a rollup keeps: the earliest, the latest and [`MAX_MIDDLE`] between.
pub const MAX_SAMPLES: usize = MAX_MIDDLE + 2;
/// Evidence identifiers kept by arrival, spread evenly over the burst.
pub const MAX_MIDDLE: usize = 6;
/// Most state a [`Limits`] may ask for (the BN-02 ceiling).
pub const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;
/// An event whose own time is later than its receipt by more than this is counted as ahead.
pub const CLOCK_TOLERANCE_MS: i64 = 300_000;

/// Overflow tallies a source can have: ordinary low, medium and high; critical; and integrity in
/// each of the four severities.
const OVERFLOW_TALLIES: usize = 8;
/// Upper estimate of one rollup's memory: its entry in a B-tree whose nodes are as empty as they
/// may be (5 of 11, plus links), and its evidence samples on the heap.
const ROLLUP_BYTES: usize = (size_of::<Key>() + size_of::<Tally>() + 16) * 11 / 5 + MAX_MIDDLE * 32 + 16;

/// What a report may be used for. There is one answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Authority {
    /// Evidence only: it permits no action.
    None,
}

/// The identity the transport proved: the digest of the device key that authenticated the
/// connection. Make it only from there, never from a field of an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthenticatedSource([u8; 32]);

impl AuthenticatedSource {
    /// From the device key digest of the authenticated connection.
    pub fn from_device_digest(digest: &Sha256Hex) -> Self {
        Self(digest.to_bytes())
    }
}

/// Which events belong together: a digest, so whatever text it was made from stays out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupingDigest([u8; 32]);

impl GroupingDigest {
    /// Digest of the fields in this order. `None` and an empty text are different.
    pub fn of(fields: &[Option<&str>]) -> Self {
        let mut h = Sha256::new();
        h.update(b"spudguard.ingest-rollup.grouping.v1");
        for field in fields {
            match field {
                Some(text) => {
                    h.update([1u8]);
                    h.update((text.len() as u64).to_be_bytes());
                    h.update(text.as_bytes());
                }
                None => h.update([0u8]),
            }
        }
        Self(h.finalize().into())
    }
}

/// What kind of event it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventClass {
    /// Loss, gaps, tampering or silence of a sensor or stream.
    Integrity,
    /// Sign-ins and sessions.
    Authentication,
    /// Use or change of privilege.
    Privilege,
    /// Changed files, services and credentials.
    Persistence,
    /// Started programs.
    Execution,
    /// Network detections.
    Network,
    /// Inventory, exposure and posture.
    Posture,
    /// Anything else.
    Other,
}

/// A capacity of its own. Never claimed: it follows from the class and the severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lane {
    /// Everything else.
    Ordinary,
    /// Critical events of any class but integrity (reserved).
    Critical,
    /// Integrity records of any severity (reserved, also against critical events).
    Integrity,
}

impl Lane {
    /// The lane of an event.
    pub fn of(class: EventClass, severity: Severity) -> Self {
        match (class, severity) {
            (EventClass::Integrity, _) => Lane::Integrity,
            (_, Severity::Critical) => Lane::Critical,
            _ => Lane::Ordinary,
        }
    }

    /// Capacity ordinary traffic cannot use.
    pub fn is_reserved(self) -> bool {
        self != Lane::Ordinary
    }
}

/// One value for each lane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerLane<T> {
    /// For [`Lane::Ordinary`].
    pub ordinary: T,
    /// For [`Lane::Critical`].
    pub critical: T,
    /// For [`Lane::Integrity`].
    pub integrity: T,
}

impl<T> PerLane<T> {
    fn get(&self, lane: Lane) -> &T {
        match lane {
            Lane::Ordinary => &self.ordinary,
            Lane::Critical => &self.critical,
            Lane::Integrity => &self.integrity,
        }
    }

    fn get_mut(&mut self, lane: Lane) -> &mut T {
        match lane {
            Lane::Ordinary => &mut self.ordinary,
            Lane::Critical => &mut self.critical,
            Lane::Integrity => &mut self.integrity,
        }
    }
}

/// How many rollups a lane may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneLimits {
    /// In all.
    pub total: usize,
    /// Of one source.
    pub per_source: usize,
    /// Kept free for each place on the roster, taken or not.
    pub floor: usize,
}

/// The bounds of a [`BurstRollup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Places on the roster.
    pub max_sources: usize,
    /// Rollups in each lane.
    pub lanes: PerLane<LaneLimits>,
}

impl Default for Limits {
    fn default() -> Self {
        let reserved = LaneLimits { total: 384, per_source: 32, floor: 4 };
        Limits {
            max_sources: 64,
            lanes: PerLane {
                ordinary: LaneLimits { total: 1536, per_source: 256, floor: 8 },
                critical: reserved,
                integrity: reserved,
            },
        }
    }
}

impl Limits {
    /// Upper estimate of the state these limits allow, in bytes.
    pub fn state_bytes(&self) -> usize {
        [self.lanes.ordinary.total, self.lanes.critical.total, self.lanes.integrity.total]
            .into_iter()
            .fold(self.max_sources.saturating_mul(OVERFLOW_TALLIES), usize::saturating_add)
            .saturating_mul(ROLLUP_BYTES)
    }

    fn check(&self) -> Result<(), Rejected> {
        let sound = |l: &LaneLimits| {
            l.floor >= 1
                && l.floor <= l.per_source
                && l.per_source <= l.total
                && l.floor.saturating_mul(self.max_sources) <= l.total
        };
        let lanes = &self.lanes;
        if self.max_sources == 0 || ![lanes.ordinary, lanes.critical, lanes.integrity].iter().all(sound) {
            return Err(Rejected::new("rollup_limits"));
        }
        if self.state_bytes() > MAX_STATE_BYTES {
            return Err(Rejected::new("rollup_state_limit"));
        }
        Ok(())
    }
}

/// One event, reduced to what a rollup needs.
#[derive(Clone, Copy, Debug)]
pub struct Observation {
    source: AuthenticatedSource,
    class: EventClass,
    severity: Severity,
    grouping: GroupingDigest,
    evidence: [u8; 32],
    observed_ms: Option<i64>,
    received_ms: i64,
}

impl Observation {
    /// `observed_ms` is the time the source gave; one outside 1970..=2100 is taken as no time, so
    /// it cannot keep an event from being counted. `received_ms` is this machine's own clock.
    pub fn new(
        source: AuthenticatedSource,
        class: EventClass,
        severity: Severity,
        grouping: GroupingDigest,
        evidence: &EventId,
        observed_ms: Option<i64>,
        received_ms: i64,
    ) -> Result<Self, Rejected> {
        let evidence = evidence.digest().ok_or(Rejected::new("invalid_event_id"))?.to_bytes();
        let observed_ms = observed_ms.filter(|ms| (0..=MAX_TIMESTAMP_SECS.saturating_mul(1000)).contains(ms));
        Ok(Self { source, class, severity, grouping, evidence, observed_ms, received_ms })
    }

    /// From an item [`crate::intake::normalize`] made. The severity is the item's own. Events are
    /// grouped by rule, target and vantage; the address an event came from does not split them.
    pub fn from_normalized(
        source: AuthenticatedSource,
        class: EventClass,
        received_ms: i64,
        item: &Map,
    ) -> Result<Self, Rejected> {
        let text = |name: &str| item.get(name).and_then(Value::as_str);
        let severity =
            text("detector_severity").and_then(Severity::parse).ok_or(Rejected::new("invalid_detector_severity"))?;
        if !crate::intake::has_valid_event_id(item) {
            return Err(Rejected::new("invalid_event_id"));
        }
        let evidence = EventId::parse(text("event_id").unwrap_or_default())?;
        let observed = item.get("observed_at").and_then(|v| Timestamp::from_value(v).ok()).map(|t| t.as_millis_floor());
        let port = item.get("dst_port").map(spud_proto::canonical::to_string);
        let meta = item.get("source_metadata");
        let meta = |name: &str| meta.and_then(|m| m.get(name)).and_then(Value::as_str);
        let grouping = GroupingDigest::of(&[
            text("source_format"),
            text("signature_id"),
            text("signature"),
            text("collector_id"),
            meta("manager_name_claim"),
            meta("agent_id_claim"),
            meta("fim_area"),
            meta("fim_change"),
            text("dst_ip"),
            port.as_deref(),
        ]);
        Self::new(source, class, severity, grouping, &evidence, observed, received_ms)
    }

    fn lane(&self) -> Lane {
        Lane::of(self.class, self.severity)
    }

    fn key(&self) -> Key {
        Key { source: self.source, class: self.class, severity: self.severity, grouping: self.grouping }
    }
}

/// What became of one event. Every outcome was counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// It opened a rollup.
    Opened,
    /// It joined one.
    Counted,
    /// No rollup could be opened: the source holds as many as it may in this lane.
    SourceCap,
    /// No rollup could be opened: what the sources share of this lane is used up.
    LaneCap,
    /// The source is not on the roster.
    Unenrolled,
    /// Not a well-formed normalized event.
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    source: AuthenticatedSource,
    class: EventClass,
    severity: Severity,
    grouping: GroupingDigest,
}

/// The earliest and the latest of the times noted.
#[derive(Clone, Copy, Debug)]
struct Span {
    first: i64,
    last: i64,
    /// Times that were earlier than one already noted.
    backward: u64,
}

impl Span {
    fn note(span: &mut Option<Span>, at: i64) {
        match span {
            None => *span = Some(Span { first: at, last: at, backward: 0 }),
            Some(s) => {
                if at < s.last {
                    s.backward = s.backward.saturating_add(1);
                }
                s.first = s.first.min(at);
                s.last = s.last.max(at);
            }
        }
    }
}

/// What is known of a group of events.
#[derive(Clone, Debug, Default)]
struct Tally {
    total: u64,
    seen: Option<Span>,
    received: Option<Span>,
    untimed: u64,
    ahead: u64,
    earliest: Option<(i64, [u8; 32])>,
    latest: Option<(i64, [u8; 32])>,
    /// Every `2^spread`-th arrival, the first included.
    middle: Vec<[u8; 32]>,
    spread: u32,
}

impl Tally {
    fn note(&mut self, o: &Observation) {
        self.sample(o.evidence);
        self.total = self.total.saturating_add(1);
        Span::note(&mut self.received, o.received_ms);
        match o.observed_ms {
            Some(at) => {
                Span::note(&mut self.seen, at);
                if at.saturating_sub(o.received_ms) > CLOCK_TOLERANCE_MS {
                    self.ahead = self.ahead.saturating_add(1);
                }
            }
            None => self.untimed = self.untimed.saturating_add(1),
        }
        // An event with no time of its own takes its place by when it was received.
        let at = o.observed_ms.unwrap_or(o.received_ms);
        if self.earliest.is_none_or(|(t, _)| at < t) {
            self.earliest = Some((at, o.evidence));
        }
        if self.latest.is_none_or(|(t, _)| at >= t) {
            self.latest = Some((at, o.evidence));
        }
    }

    /// Keep every `2^spread`-th arrival; when there is no room, keep every second one of those.
    fn sample(&mut self, evidence: [u8; 32]) {
        if self.middle.capacity() == 0 {
            self.middle.reserve_exact(MAX_MIDDLE);
        }
        if !self.total.is_multiple_of(1u64.checked_shl(self.spread).unwrap_or(0)) {
            return;
        }
        if self.middle.len() >= MAX_MIDDLE {
            let mut keep = false;
            self.middle.retain(|_| {
                keep = !keep;
                keep
            });
            self.spread = self.spread.saturating_add(1);
        }
        self.middle.push(evidence);
    }

    fn summary(&self) -> Summary {
        let first = self.earliest.map(|(_, e)| e);
        let last = self.latest.map(|(_, e)| e).filter(|e| Some(*e) != first);
        let mut ids: Vec<[u8; 32]> = first.into_iter().collect();
        for e in &self.middle {
            if Some(*e) != last && !ids.contains(e) {
                ids.push(*e);
            }
        }
        ids.extend(last);
        Summary {
            total_count: self.total,
            first_seen_at: self.seen.map(|s| s.first),
            last_seen_at: self.seen.map(|s| s.last),
            out_of_order_count: self.seen.map_or(0, |s| s.backward),
            untimed_count: self.untimed,
            ahead_of_receipt_count: self.ahead,
            first_received_at: self.received.map(|s| s.first),
            last_received_at: self.received.map(|s| s.last),
            receipt_backward_count: self.received.map_or(0, |s| s.backward),
            sample_evidence_ids: ids
                .into_iter()
                .map(|e| EventId::from_digest(&Sha256Hex::from_bytes(e)).as_str().to_owned())
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Overflow {
    tally: Tally,
    /// The key refused last, so that a burst of one refused key counts as one.
    last_key: Option<Key>,
}

#[derive(Clone, Debug, Default)]
struct SourceState {
    held: PerLane<usize>,
    overflow: BTreeMap<(Lane, Severity), Overflow>,
}

/// Counters since this [`BurstRollup`] was made. They never go down and nothing resets them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// Every event given.
    pub observed_events: u64,
    /// Events no rollup could be opened for.
    pub overflow_events: u64,
    /// Rollups that could not be opened. An upper bound: a refused key is remembered only until
    /// the next one of its source, lane and severity.
    pub overflow_buckets: u64,
    /// Of `overflow_events`, those refused because their source held as many as it may.
    pub source_cap_events: u64,
    /// Of `overflow_events`, those refused because what the sources share was used up.
    pub lane_cap_events: u64,
    /// Events of sources not on the roster.
    pub unenrolled_events: u64,
    /// Events that were not well formed.
    pub rejected_events: u64,
    /// A critical event or an integrity record was refused a rollup.
    pub integrity_lane_saturated: bool,
}

impl Totals {
    /// Whether every event is in a rollup.
    pub fn is_complete(&self) -> bool {
        self.overflow_events == 0 && self.unenrolled_events == 0 && self.rejected_events == 0
    }

    fn codes(&self) -> Vec<&'static str> {
        [
            (self.rejected_events > 0, "event_rejected"),
            (self.integrity_lane_saturated, "integrity_lane_saturated"),
            (self.lane_cap_events > 0, "lane_bucket_cap"),
            (self.source_cap_events > 0, "source_bucket_cap"),
            (self.unenrolled_events > 0, "source_not_enrolled"),
        ]
        .into_iter()
        .filter_map(|(hit, code)| hit.then_some(code))
        .collect()
    }
}

/// Rolls bursts of events up, within fixed bounds. See the [module](self).
#[derive(Debug)]
pub struct BurstRollup {
    limits: Limits,
    window: u64,
    sources: BTreeMap<AuthenticatedSource, SourceState>,
    /// Rollups beyond their source's floor.
    shared: PerLane<usize>,
    rollups: BTreeMap<Key, Tally>,
    totals: Totals,
}

impl BurstRollup {
    /// With these bounds and these sources on the roster.
    pub fn new(limits: Limits, roster: impl IntoIterator<Item = AuthenticatedSource>) -> Result<Self, Rejected> {
        limits.check()?;
        let mut this = Self {
            limits,
            window: 0,
            sources: BTreeMap::new(),
            shared: PerLane::default(),
            rollups: BTreeMap::new(),
            totals: Totals::default(),
        };
        for source in roster {
            this.enroll(source)?;
        }
        Ok(this)
    }

    /// Put a source on the roster. Refused when every place is taken.
    pub fn enroll(&mut self, source: AuthenticatedSource) -> Result<(), Rejected> {
        if !self.sources.contains_key(&source) && self.sources.len() >= self.limits.max_sources {
            return Err(Rejected::new("rollup_roster_limit"));
        }
        self.sources.entry(source).or_default();
        Ok(())
    }

    /// Count one event.
    pub fn observe(&mut self, o: &Observation) -> Admission {
        let totals = &mut self.totals;
        bump(&mut totals.observed_events);
        let Some(source) = self.sources.get_mut(&o.source) else {
            bump(&mut totals.unenrolled_events);
            return Admission::Unenrolled;
        };
        let (key, lane) = (o.key(), o.lane());
        if let Some(tally) = self.rollups.get_mut(&key) {
            tally.note(o);
            return Admission::Counted;
        }
        let limits = self.limits.lanes.get(lane);
        let held = source.held.get_mut(lane);
        let shared = self.shared.get_mut(lane);
        // What is left when every place on the roster has its floor, taken or not.
        let shareable = limits.total.saturating_sub(limits.floor.saturating_mul(self.limits.max_sources));
        let refused = if *held >= limits.per_source {
            bump(&mut totals.source_cap_events);
            Admission::SourceCap
        } else if *held >= limits.floor && *shared >= shareable {
            bump(&mut totals.lane_cap_events);
            Admission::LaneCap
        } else {
            if *held >= limits.floor {
                *shared = shared.saturating_add(1);
            }
            *held = held.saturating_add(1);
            self.rollups.entry(key).or_default().note(o);
            return Admission::Opened;
        };
        bump(&mut totals.overflow_events);
        totals.integrity_lane_saturated |= lane.is_reserved();
        let overflow = source.overflow.entry((lane, o.severity)).or_default();
        if overflow.last_key.replace(key) != Some(key) {
            bump(&mut totals.overflow_buckets);
        }
        overflow.tally.note(o);
        refused
    }

    /// Count one event in the form [`crate::intake::normalize`] makes. `source` is who sent it,
    /// never what it says.
    pub fn observe_normalized(
        &mut self,
        source: AuthenticatedSource,
        class: EventClass,
        received_ms: i64,
        item: &Map,
    ) -> Admission {
        if !self.sources.contains_key(&source) {
            bump(&mut self.totals.observed_events);
            bump(&mut self.totals.unenrolled_events);
            return Admission::Unenrolled;
        }
        match Observation::from_normalized(source, class, received_ms, item) {
            Ok(o) => self.observe(&o),
            Err(_) => {
                bump(&mut self.totals.observed_events);
                bump(&mut self.totals.rejected_events);
                Admission::Rejected
            }
        }
    }

    /// The counters.
    pub fn totals(&self) -> Totals {
        self.totals
    }

    /// Rollups held now.
    pub fn len(&self) -> usize {
        self.rollups.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.rollups.is_empty()
    }

    /// What is known now.
    pub fn report(&self) -> RollupReport {
        let rollups = self.rollups.iter().map(|(key, tally)| Rollup {
            authenticated_source_id: hex::encode(key.source.0),
            event_class: key.class,
            severity: key.severity,
            severity_preserved: true,
            lane: Lane::of(key.class, key.severity),
            grouping_digest: hex::encode(key.grouping.0),
            summary: tally.summary(),
        });
        let overflow = self.sources.iter().flat_map(|(source, state)| {
            state.overflow.iter().map(|(&(lane, severity), overflow)| OverflowRollup {
                authenticated_source_id: hex::encode(source.0),
                lane,
                severity,
                severity_preserved: true,
                summary: overflow.tally.summary(),
            })
        });
        RollupReport {
            schema: ROLLUP_SCHEMA,
            authority: Authority::None,
            time_unit: "ms",
            window: self.window,
            complete: self.totals.is_complete(),
            loss_codes: self.totals.codes(),
            totals: self.totals,
            rollups: rollups.collect(),
            overflow: overflow.collect(),
        }
    }

    /// Report, then start the next window with every slot free. The roster and [`Totals`] stay:
    /// a loss in one window still shows in every later report. What the report holds is kept
    /// nowhere else, so store it.
    pub fn close_window(&mut self) -> RollupReport {
        let report = self.report();
        self.window = self.window.saturating_add(1);
        self.rollups.clear();
        self.shared = PerLane::default();
        for state in self.sources.values_mut() {
            *state = SourceState::default();
        }
        report
    }
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// The count, times and evidence of a group of events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Events. Stops at the largest number; never starts over.
    pub total_count: u64,
    /// Earliest time the source gave; `None` when it gave none.
    pub first_seen_at: Option<i64>,
    /// Latest time the source gave.
    pub last_seen_at: Option<i64>,
    /// Events whose time was earlier than one already counted.
    pub out_of_order_count: u64,
    /// Events without a usable time.
    pub untimed_count: u64,
    /// Events whose time was more than [`CLOCK_TOLERANCE_MS`] later than their receipt. While this
    /// is not zero, `last_seen_at` may be a time that has not been.
    pub ahead_of_receipt_count: u64,
    /// Earliest receipt, by this machine's clock.
    pub first_received_at: Option<i64>,
    /// Latest receipt.
    pub last_received_at: Option<i64>,
    /// Times this machine's clock was behind an earlier reading.
    pub receipt_backward_count: u64,
    /// At most [`MAX_SAMPLES`] different identifiers: the earliest first, the latest last, and
    /// between them arrivals spread over the burst, the first arrival always among them.
    pub sample_evidence_ids: Vec<String>,
}

/// One rollup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Rollup {
    /// [`AuthenticatedSource`], in hexadecimal.
    pub authenticated_source_id: String,
    /// The class of every event in it.
    pub event_class: EventClass,
    /// The severity of every event in it, as the source's detector gave it.
    pub severity: Severity,
    /// Always true: the severity is part of the key.
    pub severity_preserved: bool,
    /// The lane it is in.
    pub lane: Lane,
    /// [`GroupingDigest`], in hexadecimal.
    pub grouping_digest: String,
    /// Counts, times and evidence.
    #[serde(flatten)]
    pub summary: Summary,
}

/// Events no rollup could be opened for: their class and grouping are lost, nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OverflowRollup {
    /// [`AuthenticatedSource`], in hexadecimal.
    pub authenticated_source_id: String,
    /// The lane that had no room.
    pub lane: Lane,
    /// The severity of every event in it.
    pub severity: Severity,
    /// Always true.
    pub severity_preserved: bool,
    /// Counts, times and evidence.
    #[serde(flatten)]
    pub summary: Summary,
}

/// What [`BurstRollup`] knows. `rollups` and `overflow` are of this window, `totals` of all.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RollupReport {
    /// [`ROLLUP_SCHEMA`].
    pub schema: &'static str,
    /// [`Authority::None`].
    pub authority: Authority,
    /// Unit of every time: `ms`, since 1970.
    pub time_unit: &'static str,
    /// Windows closed before this one. A gap means a report was lost.
    pub window: u64,
    /// Whether every event ever given went into a rollup.
    pub complete: bool,
    /// Why not: fixed codes, sorted.
    pub loss_codes: Vec<&'static str>,
    /// Counters since the start.
    pub totals: Totals,
    /// Sorted by source, class, severity and grouping.
    pub rollups: Vec<Rollup>,
    /// Sorted by source, lane and severity.
    pub overflow: Vec<OverflowRollup>,
}

impl RollupReport {
    /// Canonical JSON: the same report always gives the same bytes.
    pub fn to_canonical_json(&self) -> Result<String, Rejected> {
        spud_proto::canonical(self).map_err(|_| Rejected::new("rollup_not_canonical"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(n: u8) -> Observation {
        let source = AuthenticatedSource([1; 32]);
        let id = EventId::from_digest(&Sha256Hex::from_bytes([n; 32]));
        let group = GroupingDigest::of(&[Some("rule")]);
        Observation::new(source, EventClass::Network, Severity::Critical, group, &id, Some(5), 5).unwrap()
    }

    #[test]
    fn a_full_counter_stays_full() {
        let mut tally = Tally { total: u64::MAX - 1, ..Tally::default() };
        for n in 0..3 {
            tally.note(&observation(n));
        }
        assert_eq!(tally.summary().total_count, u64::MAX);
        assert!(tally.middle.len() <= MAX_MIDDLE);

        let mut rollup = BurstRollup::new(Limits::default(), [AuthenticatedSource([1; 32])]).unwrap();
        rollup.totals.observed_events = u64::MAX;
        assert_eq!(rollup.observe(&observation(1)), Admission::Opened);
        assert_eq!(rollup.totals().observed_events, u64::MAX);
        let json = rollup.report().to_canonical_json().unwrap();
        assert!(json.contains(r#""observed_events":18446744073709551615"#), "{json}");
    }

    #[test]
    fn arrivals_are_sampled_evenly_and_never_beyond_the_bound() {
        let mut tally = Tally::default();
        for n in 0..=255u8 {
            tally.note(&observation(n));
            assert!(tally.middle.len() <= MAX_MIDDLE);
            assert_eq!(tally.middle.first(), Some(&[0; 32]));
        }
        let kept: Vec<u8> = tally.middle.iter().map(|e| e[0]).collect();
        assert_eq!(kept, [0, 64, 128, 192]);
    }
}
