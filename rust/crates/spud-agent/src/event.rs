//! Agent events and the sink boundary.
//!
//! Every event is a canonical JSON v2 document (`spud_proto::canonical::v2`):
//!
//! ```text
//! {"data":{…},"event_id":"evt-…","observed_ms":…,"route":"alert|retain_only",
//!  "schema":"spudguard.agent.event.v1","source":"journal|tail|audit|fim|…"}
//! ```
//!
//! `event_id` is `"evt-" + digest({"data","schema","source"})`: it excludes the
//! observation time, so re-reading the same input after a crash yields the same
//! ID and the sink deduplicates it (the Python `collector.py` at-least-once plus
//! dedup contract). Producers therefore put a uniqueness basis in `data`
//! (journal cursor; file identity plus offset; audit serial; FIM version; health
//! sequence).
//!
//! Size: at most [`MAX_EVENT_BYTES`] encoded (AGENT-REA §4: 16 KiB event body).
//! Untrusted text is budgeted with [`bounded_text`]/[`BytesField`] by its
//! *escaped* length, so the cap holds even for control or non-ASCII input.

use crate::error::AgentError;
use base64::Engine as _;
use spud_proto::canonical::v2::{self, V2Limits};
use spud_proto::digest::{digest_map, sha256_hex};
use spud_proto::types::EventId;
use spud_proto::{Map, Number, Value};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

/// Event document schema.
pub const EVENT_SCHEMA: &str = "spudguard.agent.event.v1";
/// Maximum encoded event size.
pub const MAX_EVENT_BYTES: usize = 16 * 1024;

/// Where an event came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Source {
    /// journald via the journalctl helper.
    Journal,
    /// A tailed text file.
    Tail,
    /// The auditd log.
    Audit,
    /// File integrity monitoring.
    Fim,
    /// Heartbeat / health snapshot.
    Health,
    /// Sequence canary (`spudguard-canary seq=N`).
    Canary,
    /// Explicit loss or uncertainty record.
    Gap,
    /// Metadata-only quarantine marker for a rejected input record.
    Quarantine,
    /// Policy decision audit.
    Policy,
    /// Metadata inventory fragment from an approved export.
    Inventory,
    /// Lightweight host socket/connection diff collector (`/proc/net/*`).
    Net,
    /// A copy of a black-box record, shipped by a pull (B1). Its data holds the original's
    /// event id, source, time, route and data; its own event id is new.
    Pull,
    /// The black box's own reports: pull results, state changes, clear results (D6).
    Blackbox,
}

impl Source {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Journal => "journal",
            Source::Tail => "tail",
            Source::Audit => "audit",
            Source::Fim => "fim",
            Source::Health => "health",
            Source::Canary => "canary",
            Source::Gap => "gap",
            Source::Quarantine => "quarantine",
            Source::Policy => "policy",
            Source::Inventory => "inventory",
            Source::Net => "net",
            Source::Pull => "pull",
            Source::Blackbox => "blackbox",
        }
    }

    /// Parse wire name.
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "journal" => Some(Source::Journal),
            "tail" => Some(Source::Tail),
            "audit" => Some(Source::Audit),
            "fim" => Some(Source::Fim),
            "health" => Some(Source::Health),
            "canary" => Some(Source::Canary),
            "gap" => Some(Source::Gap),
            "quarantine" => Some(Source::Quarantine),
            "policy" => Some(Source::Policy),
            "inventory" => Some(Source::Inventory),
            "net" => Some(Source::Net),
            "pull" => Some(Source::Pull),
            "blackbox" => Some(Source::Blackbox),
            _ => None,
        }
    }

    /// Spool lane: health, gap, canary, quarantine and policy evidence use the
    /// reserved control lane (AGENT-REA §4: 10 % reserved for health/gap).
    pub fn lane(self) -> Lane {
        match self {
            Source::Journal
            | Source::Tail
            | Source::Audit
            | Source::Fim
            | Source::Inventory
            | Source::Net
            | Source::Pull => Lane::Data,
            Source::Health
            | Source::Canary
            | Source::Gap
            | Source::Quarantine
            | Source::Policy
            | Source::Blackbox => Lane::Control,
        }
    }
}

/// Spool lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lane {
    /// Ordinary telemetry.
    Data,
    /// Health and loss evidence (reserved capacity).
    Control,
}

impl Lane {
    /// Storage name.
    pub fn as_str(self) -> &'static str {
        match self {
            Lane::Data => "data",
            Lane::Control => "control",
        }
    }
}

/// Manager-side routing hint. Retain-only events are stored but never page
/// (widened identifiers route to retain-only by default).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    /// Eligible for detection and alerting.
    Alert,
    /// Stored for context; never notifies on its own.
    RetainOnly,
}

impl Route {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Route::Alert => "alert",
            Route::RetainOnly => "retain_only",
        }
    }
}

/// One encoded, bounded event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentEvent {
    id: EventId,
    source: Source,
    route: Route,
    observed_ms: i64,
    /// When the sensor collected it (the turn's time). Equal to `observed_ms` unless the
    /// record carries a time of its own ([`AgentEvent::build_at`]). Not on the wire.
    collected_ms: i64,
    /// Its own time was later than its collection and was replaced by the collection time.
    clamped: bool,
    encoded: Vec<u8>,
}

/// A record more than this much older than its collection is counted as old
/// (`collected_old_<source>`): a backlog read late shows in the sensor's health.
pub const OLD_RECORD_MS: i64 = 5 * 60 * 1000;

fn v2_limits() -> V2Limits {
    V2Limits { max_bytes: MAX_EVENT_BYTES, ..V2Limits::default() }
}

impl AgentEvent {
    /// Build and encode an event. Fails with `v2_too_large` if the encoded
    /// document exceeds [`MAX_EVENT_BYTES`] (producers budget their text first).
    pub fn build(source: Source, route: Route, observed_ms: i64, data: Map) -> Result<AgentEvent, AgentError> {
        Self::encode(source, route, observed_ms, observed_ms, false, data)
    }

    /// Build an event whose envelope time is when it happened: `own_ms`, the record's own
    /// time, never later than `collected_ms` (a later one, from a clock stepped back between
    /// the event and its collection, is replaced by `collected_ms` and marked as clamped).
    /// No lower bound: an old record keeps its old time. Without an own time it is
    /// [`AgentEvent::build`] at `collected_ms`. The event id is the same either way: it does
    /// not cover the time.
    pub fn build_at(
        source: Source,
        route: Route,
        own_ms: Option<i64>,
        collected_ms: i64,
        data: Map,
    ) -> Result<AgentEvent, AgentError> {
        let (observed, clamped) = match own_ms {
            Some(t) if t > collected_ms => (collected_ms, true),
            Some(t) => (t.max(0), false),
            None => (collected_ms, false),
        };
        Self::encode(source, route, observed, collected_ms, clamped, data)
    }

    fn encode(
        source: Source,
        route: Route,
        observed_ms: i64,
        collected_ms: i64,
        clamped: bool,
        data: Map,
    ) -> Result<AgentEvent, AgentError> {
        let data = Value::Object(data);
        let mut basis = Map::new();
        basis.insert("data".into(), data.clone());
        basis.insert("schema".into(), Value::from(EVENT_SCHEMA));
        basis.insert("source".into(), Value::from(source.as_str()));
        let id = EventId::from_digest(&digest_map(&basis));
        let mut doc = basis;
        doc.insert("event_id".into(), Value::from(id.as_str()));
        doc.insert("observed_ms".into(), int(observed_ms));
        doc.insert("route".into(), Value::from(route.as_str()));
        let encoded = v2::to_vec(&Value::Object(doc), &v2_limits())?;
        Ok(AgentEvent { id, source, route, observed_ms, collected_ms, clamped, encoded })
    }

    /// Re-encode changed data with the original envelope and collection accounting.
    pub(crate) fn with_data(&self, data: Map) -> Result<Self, AgentError> {
        Self::encode(self.source, self.route, self.observed_ms, self.collected_ms, self.clamped, data)
    }

    /// Stable content-derived ID.
    pub fn id(&self) -> &EventId {
        &self.id
    }

    /// Source.
    pub fn source(&self) -> Source {
        self.source
    }

    /// Lane.
    pub fn lane(&self) -> Lane {
        self.source.lane()
    }

    /// Route.
    pub fn route(&self) -> Route {
        self.route
    }

    /// The envelope time (ms): when it happened, for a record with a time of its own
    /// (never later than its collection), otherwise when it was collected.
    pub fn observed_ms(&self) -> i64 {
        self.observed_ms
    }

    /// When the sensor collected it (ms).
    pub fn collected_ms(&self) -> i64 {
        self.collected_ms
    }

    /// Its own time was later than its collection and was replaced by the collection time.
    pub fn clamped(&self) -> bool {
        self.clamped
    }

    /// It was more than [`OLD_RECORD_MS`] old when collected.
    pub fn old(&self) -> bool {
        self.collected_ms.saturating_sub(self.observed_ms) > OLD_RECORD_MS
    }

    /// Canonical v2 bytes.
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// Decode the document again (diagnostics and tests).
    pub fn to_value(&self) -> Result<Value, AgentError> {
        let limits = spud_proto::strict::Limits::with_max_bytes(MAX_EVENT_BYTES).max_depth(v2::MAX_DEPTH);
        spud_proto::strict::parse(&self.encoded, &limits).map_err(|e| AgentError::Encode(e.into()))
    }
}

/// Integer value helper (`spud_proto::Value` has no `From<i64>`).
pub fn int(v: i64) -> Value {
    Value::Number(Number::from_i64(v))
}

/// Unsigned integer saturated into i64 (v2 is i64 only).
pub fn uint(v: u64) -> Value {
    int(i64::try_from(v).unwrap_or(i64::MAX))
}

/// Optional string helper.
pub fn opt_str(v: Option<&str>) -> Value {
    v.map_or(Value::Null, Value::from)
}

/// Upper bound of the canonical (Python `ensure_ascii`) escaped length of a char.
fn escaped_len(c: char) -> usize {
    match c {
        '"' | '\\' => 2,
        c if (c as u32) < 0x20 => 6,
        c if (c as u32) < 0x80 => 1,
        c if (c as u32) <= 0xffff => 6,
        _ => 12,
    }
}

/// Truncate `s` so its canonical escaped form is at most `max_escaped` bytes.
/// Returns the text and whether it was truncated.
pub fn bounded_text(s: &str, max_escaped: usize) -> (String, bool) {
    let mut used = 0usize;
    for (i, c) in s.char_indices() {
        let n = escaped_len(c);
        if used.saturating_add(n) > max_escaped {
            return (s.get(..i).unwrap_or_default().to_owned(), true);
        }
        used = used.saturating_add(n);
    }
    (s.to_owned(), false)
}

/// Untrusted bytes carried as UTF-8 text when valid, else base64 with a flag
/// (RUST-AND-REA-PROGRAM.md §3.6.4: binary journal fields are explicit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BytesField {
    /// The carried text (possibly truncated).
    pub value: String,
    /// `utf8` or `base64`.
    pub encoding: &'static str,
    /// Whether `value` is a prefix of the original.
    pub truncated: bool,
    /// Original length in bytes.
    pub bytes: usize,
    /// SHA-256 of the full original bytes.
    pub sha256: String,
}

impl BytesField {
    /// Encode `raw` within an escaped-length budget.
    pub fn new(raw: &[u8], max_escaped: usize) -> BytesField {
        let sha256 = sha256_hex(raw).as_str().to_owned();
        match std::str::from_utf8(raw) {
            Ok(text) => {
                let (value, truncated) = bounded_text(text, max_escaped);
                BytesField { value, encoding: "utf8", truncated, bytes: raw.len(), sha256 }
            }
            Err(_) => {
                let max_raw = (max_escaped / 4).saturating_mul(3);
                let take = raw.len().min(max_raw);
                let value = base64::engine::general_purpose::STANDARD.encode(raw.get(..take).unwrap_or_default());
                BytesField { value, encoding: "base64", truncated: take < raw.len(), bytes: raw.len(), sha256 }
            }
        }
    }

    /// [`Self::new`] for collected log text after [`crate::text_mask`]: the carried
    /// value is the masked text (UTF-8), while `bytes` and `sha256` still describe the
    /// original, as for any other value. Returns the field and how many spans were masked.
    pub fn masked(raw: &[u8], max_escaped: usize) -> (BytesField, usize) {
        match crate::text_mask::mask_bytes(raw) {
            None => (BytesField::new(raw, max_escaped), 0),
            Some((text, n)) => {
                let (value, truncated) = bounded_text(&text, max_escaped);
                let sha256 = sha256_hex(raw).as_str().to_owned();
                (BytesField { value, encoding: "utf8", truncated, bytes: raw.len(), sha256 }, n)
            }
        }
    }

    /// As an object: `{"bytes","encoding","sha256","truncated","value"}`.
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("bytes".into(), Value::from(self.bytes));
        m.insert("encoding".into(), Value::from(self.encoding));
        m.insert("sha256".into(), Value::from(self.sha256.as_str()));
        m.insert("truncated".into(), Value::Bool(self.truncated));
        m.insert("value".into(), Value::from(self.value.as_str()));
        Value::Object(m)
    }
}

/// Result of a successful admission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Admission {
    /// Newly stored events.
    pub accepted: usize,
    /// Events whose ID was already stored (replay after a crash or retry).
    pub duplicates: usize,
}

/// Why a sink refused a batch. A refusal admits **nothing** (all-or-nothing),
/// so producers keep their cursor and retry later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SinkError {
    /// Capacity reached (backpressure).
    #[error("queue_full")]
    Full,
    /// The sink is not available.
    #[error("sink_unavailable")]
    Unavailable,
    /// Storage failure (code from spud-store).
    #[error("{0}")]
    Store(&'static str),
}

impl SinkError {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            SinkError::Full => "queue_full",
            SinkError::Unavailable => "sink_unavailable",
            SinkError::Store(code) => code,
        }
    }
}

/// The boundary between collectors and delivery. `spud-wire`/`spudd` supply
/// the transport at integration; [`crate::spool::SpoolSink`] is the durable
/// local queue. Implementations must be all-or-nothing per batch and
/// idempotent per event ID.
pub trait EventSink {
    /// Admit a batch.
    fn admit(&mut self, batch: &[AgentEvent]) -> Result<Admission, SinkError>;
}

impl<T: EventSink + ?Sized> EventSink for &mut T {
    fn admit(&mut self, batch: &[AgentEvent]) -> Result<Admission, SinkError> {
        (**self).admit(batch)
    }
}

impl<T: EventSink + ?Sized> EventSink for Box<T> {
    fn admit(&mut self, batch: &[AgentEvent]) -> Result<Admission, SinkError> {
        (**self).admit(batch)
    }
}

/// A sink shared between the agent's worker threads.
pub struct SharedSink {
    inner: Arc<Mutex<Box<dyn EventSink + Send>>>,
}

impl Clone for SharedSink {
    fn clone(&self) -> Self {
        SharedSink { inner: Arc::clone(&self.inner) }
    }
}

impl SharedSink {
    /// Wrap a sink.
    pub fn new(sink: Box<dyn EventSink + Send>) -> Self {
        SharedSink { inner: Arc::new(Mutex::new(sink)) }
    }
}

impl EventSink for SharedSink {
    fn admit(&mut self, batch: &[AgentEvent]) -> Result<Admission, SinkError> {
        let mut guard = self.inner.lock().map_err(|_| SinkError::Unavailable)?;
        guard.admit(batch)
    }
}

/// In-memory sink with a capacity, for tests and dry runs (Python
/// `WorkQueue(max_events=N)` semantics: all-or-nothing, dedup by ID).
#[derive(Debug, Default)]
pub struct MemorySink {
    /// Maximum stored events.
    pub capacity: usize,
    /// Stored events in admission order.
    pub events: Vec<AgentEvent>,
    ids: BTreeSet<EventId>,
    /// When set, the next admission fails with this error (one shot).
    pub fail_next: Option<SinkError>,
}

impl MemorySink {
    /// A sink holding at most `capacity` events.
    pub fn with_capacity(capacity: usize) -> Self {
        MemorySink { capacity, ..MemorySink::default() }
    }

    /// Number of stored events.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Decoded documents (tests).
    pub fn documents(&self) -> Vec<Value> {
        self.events.iter().filter_map(|e| e.to_value().ok()).collect()
    }
}

impl EventSink for MemorySink {
    fn admit(&mut self, batch: &[AgentEvent]) -> Result<Admission, SinkError> {
        if let Some(e) = self.fail_next.take() {
            return Err(e);
        }
        let mut fresh = BTreeSet::new();
        let mut duplicates = 0usize;
        for e in batch {
            if self.ids.contains(e.id()) || !fresh.insert(e.id().clone()) {
                duplicates = duplicates.saturating_add(1);
            }
        }
        if self.events.len().saturating_add(fresh.len()) > self.capacity {
            return Err(SinkError::Full);
        }
        let mut accepted = 0usize;
        for e in batch {
            if self.ids.insert(e.id().clone()) {
                self.events.push(e.clone());
                accepted = accepted.saturating_add(1);
            }
        }
        Ok(Admission { accepted, duplicates })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// An own time changes only the envelope time: the id and the data are those of the same
    /// record stamped with its collection. A time after the collection is replaced by it and
    /// marked; an old one is kept and is old past five minutes.
    #[test]
    fn an_own_time_changes_the_envelope_only() {
        let data = spud_proto::map_of([("k", "v")]);
        let now = 1_700_000_000_000;
        let stamped = AgentEvent::build(Source::Journal, Route::Alert, now, data.clone()).unwrap();
        let cases = [
            (Some(now - 3_600_000), now - 3_600_000, false, true),
            (Some(now - OLD_RECORD_MS), now - OLD_RECORD_MS, false, false),
            (Some(now - 1_000), now - 1_000, false, false),
            (Some(now), now, false, false),
            (Some(now + 1), now, true, false),
            (None, now, false, false),
        ];
        for (own, observed, clamped, old) in cases {
            let e = AgentEvent::build_at(Source::Journal, Route::Alert, own, now, data.clone()).unwrap();
            assert_eq!(e.id(), stamped.id());
            assert_eq!(e.to_value().unwrap().get("data"), stamped.to_value().unwrap().get("data"));
            assert_eq!((e.observed_ms(), e.collected_ms(), e.clamped(), e.old()), (observed, now, clamped, old), "{own:?}");
            assert_eq!(e.to_value().unwrap().get("observed_ms").and_then(Value::as_i64), Some(observed));
        }
    }

    #[test]
    fn event_id_excludes_observation_time() {
        let data = spud_proto::map_of([("k", "v")]);
        let a = AgentEvent::build(Source::Tail, Route::Alert, 1, data.clone()).unwrap();
        let b = AgentEvent::build(Source::Tail, Route::Alert, 2, data).unwrap();
        assert_eq!(a.id(), b.id());
        assert_ne!(a.encoded(), b.encoded());
        let doc = a.to_value().unwrap();
        assert_eq!(doc.get("schema").and_then(Value::as_str), Some(EVENT_SCHEMA));
        assert_eq!(doc.get("event_id").and_then(Value::as_str), Some(a.id().as_str()));
    }

    #[test]
    fn oversized_event_is_refused_not_truncated_silently() {
        let big = "x".repeat(MAX_EVENT_BYTES);
        let data = spud_proto::map_of([("k", big.as_str())]);
        let err = AgentEvent::build(Source::Tail, Route::Alert, 1, data).unwrap_err();
        assert_eq!(err.code(), "v2_too_large");
    }

    #[test]
    fn memory_sink_is_all_or_nothing_and_dedups() {
        let mut sink = MemorySink::with_capacity(2);
        let e = |k: &str| AgentEvent::build(Source::Tail, Route::Alert, 0, spud_proto::map_of([("k", k)])).unwrap();
        assert_eq!(sink.admit(&[e("1"), e("2")]).unwrap(), Admission { accepted: 2, duplicates: 0 });
        assert_eq!(sink.admit(&[e("1")]).unwrap(), Admission { accepted: 0, duplicates: 1 });
        assert_eq!(sink.admit(&[e("1"), e("3")]), Err(SinkError::Full));
        assert_eq!(sink.len(), 2);
    }

    proptest! {
        #[test]
        fn bounded_text_respects_escaped_budget(s in "\\PC{0,200}|[\\x00-\\x1f\"\\\\]{0,50}", max in 0usize..300) {
            let (t, truncated) = bounded_text(&s, max);
            let escaped = spud_proto::canonical::to_string(&Value::from(t.as_str()));
            // The canonical form adds two quote characters.
            prop_assert!(escaped.len() <= max + 2);
            prop_assert!(s.starts_with(&t));
            prop_assert_eq!(truncated, t.len() < s.len());
        }

        #[test]
        fn bytes_field_always_fits(raw in proptest::collection::vec(any::<u8>(), 0..2000), max in 4usize..600) {
            let f = BytesField::new(&raw, max);
            let escaped = spud_proto::canonical::to_string(&Value::from(f.value.as_str()));
            prop_assert!(escaped.len() <= max + 2);
            prop_assert_eq!(f.bytes, raw.len());
        }

        #[test]
        fn events_from_arbitrary_text_encode_or_refuse_without_panic(s in "\\PC{0,3000}") {
            let (t, _) = bounded_text(&s, 8192);
            let data = spud_proto::map_of([("message", t.as_str())]);
            let e = AgentEvent::build(Source::Journal, Route::Alert, 1, data).unwrap();
            prop_assert!(e.encoded().len() <= MAX_EVENT_BYTES);
            prop_assert!(e.to_value().is_ok());
        }
    }
}
