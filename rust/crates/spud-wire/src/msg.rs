//! Wire messages: bounded canonical JSON v2 documents inside length-prefixed frames.
//!
//! RUST-AND-REA-PROGRAM.md §3.6.4 replaced the REA proposal's canonical CBOR with
//! bounded canonical JSON v2, so there is one serializer to audit. Each message
//! is a v2 object whose `schema` names its type; every other field is decoded
//! with `deny_unknown_fields` (Python `exact_keys`). Decoding is strict
//! (duplicate keys, floats, NaN, depth > 16, oversize: all rejected) and every
//! message is shape-checked after decoding **and before encoding**, so this
//! crate never emits a message it would refuse.
//!
//! The message enum deliberately has **no** remote command, action, config,
//! update or arbitrary-read variant (U01 capability 18/19). Version 3 (`HELLO_ACK`)
//! may carry an optional bounded [`BlackboxPullRequest`] naming only a time window,
//! fixed telemetry source tokens, and record/byte ceilings against the sensor's
//! already-collected black-box ring (gated by the sensor's local policy ceiling).
//! Version 4 also permits a bounded, opaque signed clear v2 carrier in HELLO_ACK.
//!
//! | Type | Direction | Purpose |
//! |---|---|---|
//! | `HELLO` | agent → manager | version, device, epoch, stream cursors, offered limits |
//! | `HELLO_ACK` | manager → agent | negotiated limits, asset ID, durable commit marks |
//! | `DATA` | agent → manager | one batch of sequenced events on one stream |
//! | `COMMIT_ACK` | manager → agent | highest contiguous **durably committed** sequence |
//! | `CREDIT` | manager → agent | shrink/restore the unacknowledged window |
//! | `HEALTH` | agent → manager | observed spool state and loss intervals |
//! | `HEARTBEAT` | both | liveness only |
//! | `GOAWAY` | both | closing with a token code |
//! | `ENROLL` / `ENROLLED` | enrollment listener only | single-use grant exchange |
//!
//! **Sessions.** Version 1 ([`crate::limits::PROTOCOL_VERSION`]): HELLO, HELLO_ACK, then up to
//! a few DATA → COMMIT_ACK exchanges, then the connection closes. Version 2
//! ([`crate::limits::SESSION_VERSION`], chosen in HELLO_ACK only if HELLO offered it): the same
//! exchanges continue while the agent has batches, one batch in flight, each acknowledged only
//! after it is stored. The agent ends with GOAWAY [`goaway::DONE`] when its spool is empty; the
//! manager ends with GOAWAY [`goaway::IDLE`], [`goaway::BUDGET`] or [`goaway::LIFETIME`] before
//! a budget could be exceeded, or [`goaway::REVOKED`] when the device's enrollment changed.
//! A batch not acknowledged when a session ends stays in the agent's spool and is sent again
//! (with the same sequence numbers) in the next session.

use crate::clear_v2::MAX_CLEAR_V2_BYTES;
use crate::enroll::SignedGrant;
use crate::error::{WireError, ensure};
use crate::ids::{AssetId, DeviceId, StreamName, is_code_token, is_label, is_printable, parse_hex_exact};
use crate::limits::{
    CLEAR_DELIVERY_VERSION, MAX_BATCH_EVENTS, MAX_CURSOR_BYTES, MAX_EVENT_BODY_DEPTH, MAX_EVENT_BYTES, MAX_FRAME_BYTES,
    MAX_HEALTH_LOSSES, MAX_INFLIGHT_BATCHES, MAX_INFLIGHT_BYTES, MAX_PULL_BYTES, MAX_PULL_RECORDS, MAX_PULL_SOURCES,
    MAX_PULL_WINDOW_MS, MAX_SEQUENCE, MAX_STREAMS, MIN_PULL_BYTES, PULL_ALLOWED_SOURCES, PULL_VERSION, SessionLimits,
};
use serde::{Deserialize, Serialize};
use spud_proto::canonical::v2::{self, V2Limits};
use spud_proto::{Sha256Hex, Value};
use std::collections::BTreeSet;

/// Message schema names.
pub mod schema {
    /// HELLO.
    pub const HELLO: &str = "spudguard.wire.hello.v1";
    /// HELLO_ACK.
    pub const HELLO_ACK: &str = "spudguard.wire.hello_ack.v1";
    /// DATA.
    pub const DATA: &str = "spudguard.wire.data.v1";
    /// COMMIT_ACK.
    pub const COMMIT_ACK: &str = "spudguard.wire.commit_ack.v1";
    /// CREDIT.
    pub const CREDIT: &str = "spudguard.wire.credit.v1";
    /// HEALTH.
    pub const HEALTH: &str = "spudguard.wire.health.v1";
    /// HEARTBEAT.
    pub const HEARTBEAT: &str = "spudguard.wire.heartbeat.v1";
    /// GOAWAY.
    pub const GOAWAY: &str = "spudguard.wire.goaway.v1";
    /// ENROLL.
    pub const ENROLL: &str = "spudguard.wire.enroll.v1";
    /// ENROLLED.
    pub const ENROLLED: &str = "spudguard.wire.enrolled.v1";
}

/// GOAWAY codes of a version-2 session.
pub mod goaway {
    /// Agent: nothing more to send.
    pub const DONE: &str = "done";
    /// Manager: nothing arrived within the idle deadline.
    pub const IDLE: &str = "idle";
    /// Manager: the next batch could exceed the session's frame, byte or record budget.
    pub const BUDGET: &str = "session_budget";
    /// Manager: the session reached its lifetime.
    pub const LIFETIME: &str = "session_lifetime";
    /// Manager: the device is no longer enrolled as it was when the session began.
    pub const REVOKED: &str = "revoked";
    /// A clean end: the agent connects again when it has more to send.
    pub fn is_clean(code: &str) -> bool {
        matches!(code, DONE | IDLE | BUDGET | LIFETIME)
    }
}

/// v2 limits for every wire document.
pub const WIRE_V2_LIMITS: V2Limits = V2Limits {
    max_bytes: MAX_FRAME_BYTES,
    max_depth: v2::MAX_DEPTH,
    max_object_fields: 256,
    max_array_len: 4096,
    max_string_bytes: MAX_EVENT_BYTES,
};

/// Per-stream cursor the agent reports in HELLO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamCursor {
    /// Stream.
    pub stream: StreamName,
    /// Highest sequence whose ACK the agent has durably stored.
    pub acked_through: i64,
    /// Highest sequence the agent has allocated (admitted) on this stream.
    pub highest_seq: i64,
}

/// HELLO (agent → manager).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// Supported protocol versions.
    pub versions: Vec<i64>,
    /// Claimed device; must equal the TLS-authenticated identity.
    pub device: DeviceId,
    /// Durable identity epoch.
    pub epoch: i64,
    /// Generation of the agent's manager pin set.
    pub pin_generation: i64,
    /// Digest of the agent's local signed policy.
    pub policy_digest: Sha256Hex,
    /// Agent version label.
    pub agent_version: String,
    /// Current boot ID.
    pub boot_id: String,
    /// Stream cursors.
    pub streams: Vec<StreamCursor>,
    /// Limits the agent offers.
    pub limits: SessionLimits,
}

/// Manager's durable commit mark for one stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamCommit {
    /// Stream.
    pub stream: StreamName,
    /// Highest contiguous durably committed sequence.
    pub committed_through: i64,
}

/// Bounded, read-only request for a slice of the sensor's already-collected local
/// black box (`HELLO_ACK` in protocol version 3+). Never names host paths, shell
/// commands, or configuration overrides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlackboxPullRequest {
    /// Unique pull identifier (operator or manager generated token).
    pub pull_id: String,
    /// Related case or incident identifier for audit logging.
    pub case_id: String,
    /// Inclusive window start (ms since Unix epoch).
    pub from_ms: i64,
    /// Inclusive window end (ms since Unix epoch).
    pub to_ms: i64,
    /// Non-empty subset of [`PULL_ALLOWED_SOURCES`].
    pub sources: Vec<String>,
    /// Hard cap on staged/shipped records for this pull.
    pub max_records: i64,
    /// Hard cap on staged/shipped event bytes for this pull.
    pub max_bytes: i64,
    /// H5: when the manager stops waiting for this pull (ms since the Unix epoch, the manager's
    /// clock). A sensor refuses a request past it (`pull_expired`) and ends a pull it accepted
    /// there, with what it shipped. 0: not stated (a request saved by an earlier build); never
    /// sent on the wire.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expires_ms: i64,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

impl BlackboxPullRequest {
    /// Validate pull request field syntax and protocol bounds.
    pub fn validate(&self) -> Result<(), WireError> {
        ensure(is_label(&self.pull_id, 64), "pull_id")?;
        ensure(is_label(&self.case_id, 128), "pull_case_id")?;
        ensure(
            self.from_ms >= 0
                && self.to_ms >= self.from_ms
                && self.to_ms.saturating_sub(self.from_ms) <= MAX_PULL_WINDOW_MS,
            "pull_window",
        )?;
        ensure(!self.sources.is_empty() && self.sources.len() <= MAX_PULL_SOURCES, "pull_sources")?;
        let mut seen = BTreeSet::new();
        for source in &self.sources {
            ensure(PULL_ALLOWED_SOURCES.contains(&source.as_str()), "pull_sources")?;
            ensure(seen.insert(source.as_str()), "pull_sources")?;
        }
        ensure((1..=MAX_PULL_RECORDS).contains(&self.max_records), "pull_max_records")?;
        ensure((MIN_PULL_BYTES..=MAX_PULL_BYTES).contains(&self.max_bytes), "pull_max_bytes")?;
        ensure(self.expires_ms >= 0, "pull_expires")
    }
}

/// HELLO_ACK (manager → agent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloAck {
    /// Selected version.
    pub version: i64,
    /// Authenticated device.
    pub device: DeviceId,
    /// Immutable asset the device maps to.
    pub asset_id: AssetId,
    /// Accepted epoch.
    pub epoch: i64,
    /// Effective session limits.
    pub limits: SessionLimits,
    /// Durable commit marks for the streams named in HELLO.
    pub streams: Vec<StreamCommit>,
    /// Optional scoped black-box pull request (only accepted when `version >= 3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull: Option<BlackboxPullRequest>,
    /// Optional signed black-box clear ticket (only accepted when `version >= 3`). The sensor
    /// checks the signature against its own local key; the gateway only carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear: Option<Box<crate::clear::BlackboxClearTicket>>,
    /// The manager's positive statement, for this session, that it enrolls and stores this
    /// sensor's black-box records (sources `blackbox` and `pull`; only when `version >= 3`). A
    /// sensor sends none of them in a session without it (B-4); absent means no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blackbox: bool,
}

/// One admitted source record. Its canonical v1 bytes are what the per-event
/// digest covers (Python `protocol_store`: `sha256 == digest(record)`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventRecord {
    /// Source kind (`journal`, `fim`, `audit`, ...).
    pub source: String,
    /// Boot ID at capture.
    pub boot_id: Option<String>,
    /// Source cursor reference (journal cursor, file offset, ...).
    pub cursor: Option<String>,
    /// Source observation time (ms since the epoch).
    pub observed_ms: i64,
    /// Agent receive time (ms since the epoch).
    pub received_ms: i64,
    /// The body was truncated at capture.
    pub truncated: bool,
    /// This record is (or follows) explicit gap/loss evidence.
    pub gap: bool,
    /// Untrusted body: a v2 object (integers only, depth ≤ 12).
    pub body: Value,
}

/// One sequenced event in a DATA batch (Python batch item `{seq, record, sha256}`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireEvent {
    /// Per-(device, epoch, stream) sequence.
    pub seq: i64,
    /// The record.
    pub record: EventRecord,
    /// sha256 of the record's canonical bytes (stable per-event ID).
    pub sha256: Sha256Hex,
}

/// DATA (agent → manager).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Data {
    /// Claimed device; must equal the TLS identity.
    pub device: DeviceId,
    /// Epoch.
    pub epoch: i64,
    /// Stream.
    pub stream: StreamName,
    /// Sequence of the first event.
    pub first_seq: i64,
    /// Number of events.
    pub count: i64,
    /// Agent policy digest at send time.
    pub policy_digest: Sha256Hex,
    /// Events, contiguous from `first_seq`.
    pub events: Vec<WireEvent>,
}

/// COMMIT_ACK (manager → agent): sent only after a durable commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitAck {
    /// Stream.
    pub stream: StreamName,
    /// Epoch.
    pub epoch: i64,
    /// Highest contiguous durably committed sequence on the stream.
    pub committed_through: i64,
    /// Newly committed events in the acknowledged batch.
    pub accepted: i64,
    /// Identical retries in the acknowledged batch.
    pub duplicates: i64,
}

/// CREDIT (manager → agent).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credit {
    /// Allowed unacknowledged batches (clamped to the session limits).
    pub max_inflight_batches: i64,
    /// Allowed unacknowledged bytes (clamped to the session limits).
    pub max_inflight_bytes: i64,
}

/// One explicit loss interval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LossInterval {
    /// Stream that lost records.
    pub stream: StreamName,
    /// Reason code (`spool_full`, `journal_vacuum`, `inotify_overflow`, ...).
    pub reason: String,
    /// Records lost (at least 1; a lower bound when unknown).
    pub count: i64,
    /// Interval start.
    pub from_ms: i64,
    /// Interval end.
    pub to_ms: i64,
}

/// HEALTH (agent → manager). Observed state only: a healthy report never
/// clears persistent loss or tamper evidence on the manager.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    /// Observation time.
    pub observed_ms: i64,
    /// Records waiting in the spool.
    pub spool_records: i64,
    /// Bytes waiting in the spool.
    pub spool_bytes: i64,
    /// Unreported loss intervals.
    pub losses: Vec<LossInterval>,
}

/// HEARTBEAT (both directions): liveness only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    /// Sender wall-clock time.
    pub at_ms: i64,
}

/// GOAWAY (both directions).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoAway {
    /// Token code (`[a-z0-9_]{1,64}`).
    pub code: String,
}

/// ENROLL (agent → enrollment listener).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enroll {
    /// The owner-signed single-use grant.
    pub grant: SignedGrant,
    /// Device Ed25519 public key (lowercase hex, 32 bytes).
    pub device_key: String,
    /// Ed25519 proof of possession over the TLS-bound enrollment challenge (hex, 64 bytes).
    pub proof: String,
}

/// ENROLLED (enrollment listener → agent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrolled {
    /// Device identity (client pin).
    pub device: DeviceId,
    /// Immutable asset.
    pub asset_id: AssetId,
    /// Manager-authorized epoch.
    pub epoch: i64,
    /// Manager pin-set generation the agent must persist.
    pub pin_generation: i64,
}

/// Every wire message.
#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    /// HELLO.
    Hello(Hello),
    /// HELLO_ACK.
    HelloAck(HelloAck),
    /// HELLO_ACK carrying clear v2. The field is top-level in the existing ACK schema.
    /// A separate variant keeps existing `HelloAck` struct literals valid.
    HelloAckWithClearV2 {
        /// Base ACK for version 4, with black-box support and no pull or legacy clear.
        ack: HelloAck,
        /// Opaque ticket bytes as lowercase ASCII hex. The receiving endpoint verifies the ticket.
        clear_v2_hex: String,
    },
    /// DATA.
    Data(Data),
    /// COMMIT_ACK.
    CommitAck(CommitAck),
    /// CREDIT.
    Credit(Credit),
    /// HEALTH.
    Health(Health),
    /// HEARTBEAT.
    Heartbeat(Heartbeat),
    /// GOAWAY.
    GoAway(GoAway),
    /// ENROLL.
    Enroll(Enroll),
    /// ENROLLED.
    Enrolled(Enrolled),
}

fn seq_ok(v: i64) -> bool {
    (0..=MAX_SEQUENCE).contains(&v)
}

fn unique_streams<'a>(names: impl Iterator<Item = &'a StreamName>) -> Result<(), WireError> {
    let mut seen = BTreeSet::new();
    for n in names {
        ensure(seen.insert(n), "duplicate_stream")?;
        ensure(seen.len() <= MAX_STREAMS, "too_many_streams")?;
    }
    Ok(())
}

/// Check an untrusted event body: an object, integers within i64, no floats,
/// depth ≤ [`MAX_EVENT_BODY_DEPTH`], containers within [`WIRE_V2_LIMITS`]. Recursion is cut off
/// at the depth bound. A body outside those container limits can never be framed, so it is
/// refused here: once queued, it would stop every record behind it.
pub fn check_body(body: &Value) -> Result<(), WireError> {
    ensure(body.as_object().is_some(), "event_body")?;
    check_value(body, 0)
}

fn check_value(v: &Value, depth: usize) -> Result<(), WireError> {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => ensure(!n.is_f64() && n.as_i64().is_some(), "event_body_number"),
        Value::Array(items) => {
            let depth = depth.saturating_add(1);
            ensure(depth <= MAX_EVENT_BODY_DEPTH, "event_body_depth")?;
            ensure(items.len() <= WIRE_V2_LIMITS.max_array_len, "event_body_budget")?;
            items.iter().try_for_each(|i| check_value(i, depth))
        }
        Value::Object(map) => {
            let depth = depth.saturating_add(1);
            ensure(depth <= MAX_EVENT_BODY_DEPTH, "event_body_depth")?;
            ensure(map.len() <= WIRE_V2_LIMITS.max_object_fields, "event_body_budget")?;
            map.values().try_for_each(|i| check_value(i, depth))
        }
    }
}

impl EventRecord {
    /// Validate the record and return its canonical bytes (≤ `max_event_bytes`).
    pub fn canonical_bytes(&self, max_event_bytes: usize) -> Result<Vec<u8>, WireError> {
        ensure(is_label(&self.source, 64), "event_source")?;
        if let Some(b) = &self.boot_id {
            ensure(is_label(b, 64), "event_boot_id")?;
        }
        if let Some(c) = &self.cursor {
            ensure(is_printable(c, MAX_CURSOR_BYTES), "event_cursor")?;
        }
        ensure(self.observed_ms >= 0 && self.received_ms >= 0, "event_time")?;
        check_body(&self.body)?;
        let bytes = spud_proto::canonical::to_vec_serialize(self)?;
        ensure(bytes.len() <= max_event_bytes.min(MAX_EVENT_BYTES), "event_too_large")?;
        Ok(bytes)
    }

    /// The record digest (`sha256(canonical(record))`).
    pub fn digest(&self) -> Result<Sha256Hex, WireError> {
        Ok(spud_proto::digest::sha256_hex(&self.canonical_bytes(MAX_EVENT_BYTES)?))
    }
}

impl WireEvent {
    /// Build a sequenced event, computing its digest.
    pub fn new(seq: i64, record: EventRecord) -> Result<Self, WireError> {
        ensure((1..=MAX_SEQUENCE).contains(&seq), "batch_sequence")?;
        let sha256 = record.digest()?;
        Ok(WireEvent { seq, record, sha256 })
    }
}

impl Data {
    /// Build a batch from contiguous events.
    pub fn new(
        device: DeviceId,
        epoch: i64,
        stream: StreamName,
        policy_digest: Sha256Hex,
        events: Vec<WireEvent>,
    ) -> Result<Self, WireError> {
        let first_seq = events.first().map(|e| e.seq).ok_or(WireError::Rejected("batch_records"))?;
        let count = i64::try_from(events.len()).map_err(|_| WireError::Rejected("batch_records"))?;
        let data = Data { device, epoch, stream, first_seq, count, policy_digest, events };
        data.validate(&SessionLimits::PROTOCOL_MAX)?;
        Ok(data)
    }

    /// Sequence of the last event.
    pub fn last_seq(&self) -> i64 {
        self.first_seq.saturating_add(self.count).saturating_sub(1)
    }

    /// Full batch validation under session limits (Python `validate_batch`):
    /// epoch, contiguous sequences (`batch_sequence`), record shape and size,
    /// and per-record integrity (`batch_record_integrity`).
    pub fn validate(&self, limits: &SessionLimits) -> Result<(), WireError> {
        ensure(self.epoch >= 1, "invalid_epoch")?;
        ensure((1..=MAX_SEQUENCE).contains(&self.first_seq), "batch_sequence")?;
        let max_events = limits.batch_events().min(MAX_BATCH_EVENTS);
        ensure(
            usize::try_from(self.count).is_ok_and(|c| c == self.events.len())
                && (1..=max_events).contains(&self.events.len()),
            "batch_records",
        )?;
        let mut expected = self.first_seq;
        for ev in &self.events {
            ensure(ev.seq == expected && ev.seq <= MAX_SEQUENCE, "batch_sequence")?;
            let bytes = ev.record.canonical_bytes(limits.event_bytes())?;
            ensure(spud_proto::digest::sha256_hex(&bytes) == ev.sha256, "batch_record_integrity")?;
            expected = expected.saturating_add(1);
        }
        Ok(())
    }
}

impl Hello {
    fn validate(&self) -> Result<(), WireError> {
        ensure(!self.versions.is_empty() && self.versions.len() <= 8, "hello_versions")?;
        ensure(self.versions.iter().all(|v| *v >= 1), "hello_versions")?;
        ensure(self.epoch >= 1, "invalid_epoch")?;
        ensure(self.pin_generation >= 1, "pin_generation")?;
        ensure(is_label(&self.agent_version, 64), "agent_version")?;
        ensure(is_label(&self.boot_id, 64), "boot_id")?;
        unique_streams(self.streams.iter().map(|s| &s.stream))?;
        for s in &self.streams {
            ensure(seq_ok(s.acked_through) && seq_ok(s.highest_seq), "stream_cursor")?;
            ensure(s.acked_through <= s.highest_seq, "stream_cursor")?;
        }
        self.limits.validate()
    }
}

impl HelloAck {
    fn validate(&self) -> Result<(), WireError> {
        ensure(self.version >= 1, "hello_versions")?;
        ensure(self.epoch >= 1, "invalid_epoch")?;
        unique_streams(self.streams.iter().map(|s| &s.stream))?;
        ensure(self.streams.iter().all(|s| seq_ok(s.committed_through)), "stream_cursor")?;
        if let Some(pull) = &self.pull {
            ensure(self.version >= PULL_VERSION, "hello_ack_pull_version")?;
            pull.validate()?;
        }
        if let Some(clear) = &self.clear {
            ensure(self.version >= PULL_VERSION, "hello_ack_clear_version")?;
            clear.validate()?;
        }
        ensure(!self.blackbox || self.version >= PULL_VERSION, "hello_ack_blackbox_version")?;
        self.limits.validate()
    }
}

impl CommitAck {
    fn validate(&self) -> Result<(), WireError> {
        ensure(self.epoch >= 1, "invalid_epoch")?;
        ensure(seq_ok(self.committed_through), "ack_range")?;
        let max = i64::try_from(MAX_BATCH_EVENTS).unwrap_or(i64::MAX);
        ensure((0..=max).contains(&self.accepted) && (0..=max).contains(&self.duplicates), "ack_range")
    }
}

impl Credit {
    fn validate(&self) -> Result<(), WireError> {
        let b = i64::try_from(MAX_INFLIGHT_BATCHES).unwrap_or(i64::MAX);
        let y = i64::try_from(MAX_INFLIGHT_BYTES).unwrap_or(i64::MAX);
        ensure(
            (1..=b).contains(&self.max_inflight_batches) && (1..=y).contains(&self.max_inflight_bytes),
            "credit_range",
        )
    }
}

impl Health {
    fn validate(&self) -> Result<(), WireError> {
        ensure(self.observed_ms >= 0 && self.spool_records >= 0 && self.spool_bytes >= 0, "health_range")?;
        ensure(self.losses.len() <= MAX_HEALTH_LOSSES, "health_losses")?;
        for l in &self.losses {
            ensure(is_code_token(&l.reason, 64), "loss_reason")?;
            ensure(l.count >= 1 && l.from_ms >= 0 && l.from_ms <= l.to_ms, "loss_interval")?;
        }
        Ok(())
    }
}

impl Enroll {
    fn validate(&self) -> Result<(), WireError> {
        self.grant.validate_shape()?;
        ensure(parse_hex_exact::<32>(&self.device_key).is_some(), "device_key")?;
        ensure(parse_hex_exact::<64>(&self.proof).is_some(), "enroll_proof")
    }
}

impl Message {
    /// The message's schema name.
    pub fn schema(&self) -> &'static str {
        match self {
            Message::Hello(_) => schema::HELLO,
            Message::HelloAck(_) | Message::HelloAckWithClearV2 { .. } => schema::HELLO_ACK,
            Message::Data(_) => schema::DATA,
            Message::CommitAck(_) => schema::COMMIT_ACK,
            Message::Credit(_) => schema::CREDIT,
            Message::Health(_) => schema::HEALTH,
            Message::Heartbeat(_) => schema::HEARTBEAT,
            Message::GoAway(_) => schema::GOAWAY,
            Message::Enroll(_) => schema::ENROLL,
            Message::Enrolled(_) => schema::ENROLLED,
        }
    }

    /// Short, log-safe kind (`hello`, `data`, ...).
    pub fn kind(&self) -> &'static str {
        match self {
            Message::Hello(_) => "hello",
            Message::HelloAck(_) | Message::HelloAckWithClearV2 { .. } => "hello_ack",
            Message::Data(_) => "data",
            Message::CommitAck(_) => "commit_ack",
            Message::Credit(_) => "credit",
            Message::Health(_) => "health",
            Message::Heartbeat(_) => "heartbeat",
            Message::GoAway(_) => "goaway",
            Message::Enroll(_) => "enroll",
            Message::Enrolled(_) => "enrolled",
        }
    }

    /// GOAWAY with a static code.
    pub fn goaway(code: &'static str) -> Message {
        Message::GoAway(GoAway { code: code.to_owned() })
    }

    /// Limits-independent shape validation (both directions).
    pub fn validate_shape(&self) -> Result<(), WireError> {
        match self {
            Message::Hello(m) => m.validate(),
            Message::HelloAck(m) => m.validate(),
            Message::HelloAckWithClearV2 { ack, clear_v2_hex } => {
                ensure(ack.version == CLEAR_DELIVERY_VERSION, "hello_ack_clear_v2_version")?;
                ensure(ack.blackbox, "hello_ack_clear_v2_blackbox")?;
                ensure(ack.pull.is_none() && ack.clear.is_none(), "hello_ack_clear_v2_conflict")?;
                ensure(
                    !clear_v2_hex.is_empty()
                        && clear_v2_hex.len() <= 2 * MAX_CLEAR_V2_BYTES
                        && clear_v2_hex.len().is_multiple_of(2)
                        && clear_v2_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "hello_ack_clear_v2_hex",
                )?;
                ack.validate()
            }
            Message::Data(m) => m.validate(&SessionLimits::PROTOCOL_MAX),
            Message::CommitAck(m) => m.validate(),
            Message::Credit(m) => m.validate(),
            Message::Health(m) => m.validate(),
            Message::Heartbeat(m) => ensure(m.at_ms >= 0, "heartbeat_time"),
            Message::GoAway(m) => ensure(is_code_token(&m.code, 64), "goaway_code"),
            Message::Enroll(m) => m.validate(),
            Message::Enrolled(m) => ensure(m.epoch >= 1 && m.pin_generation >= 1, "invalid_epoch"),
        }
    }

    fn body_value(&self) -> Result<Value, WireError> {
        Ok(match self {
            Message::Hello(m) => spud_proto::to_value(m)?,
            Message::HelloAck(m) => spud_proto::to_value(m)?,
            Message::HelloAckWithClearV2 { ack, clear_v2_hex } => {
                let mut value = spud_proto::to_value(ack)?;
                let map = value.as_object_mut().ok_or(WireError::Codec("v2_schema_required"))?;
                map.insert("clear_v2_hex".to_owned(), Value::from(clear_v2_hex.clone()));
                value
            }
            Message::Data(m) => spud_proto::to_value(m)?,
            Message::CommitAck(m) => spud_proto::to_value(m)?,
            Message::Credit(m) => spud_proto::to_value(m)?,
            Message::Health(m) => spud_proto::to_value(m)?,
            Message::Heartbeat(m) => spud_proto::to_value(m)?,
            Message::GoAway(m) => spud_proto::to_value(m)?,
            Message::Enroll(m) => spud_proto::to_value(m)?,
            Message::Enrolled(m) => spud_proto::to_value(m)?,
        })
    }

    /// Validate and encode the v2 payload (no frame header).
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate_shape()?;
        let mut value = self.body_value()?;
        let map = value.as_object_mut().ok_or(WireError::Codec("v2_schema_required"))?;
        ensure(!map.contains_key("schema"), "schema_field_collision")?;
        map.insert("schema".to_owned(), Value::from(self.schema()));
        Ok(v2::to_vec(&value, &WIRE_V2_LIMITS)?)
    }

    /// Validate, encode and frame (4-byte big-endian length + payload).
    pub fn to_frame(&self) -> Result<Vec<u8>, WireError> {
        Ok(spud_proto::frame::encode(&self.encode()?)?)
    }

    /// Strict-parse a v2 payload and decode it by `schema` (unknown schemas rejected).
    pub fn decode(payload: &[u8]) -> Result<Message, WireError> {
        let mut value = v2::parse(payload, &WIRE_V2_LIMITS)?;
        let map = value.as_object_mut().ok_or(WireError::Codec("v2_schema_required"))?;
        let schema = match map.remove("schema") {
            Some(Value::String(s)) => s,
            _ => return Err(WireError::Codec("v2_schema_required")),
        };
        let msg = match schema.as_str() {
            schema::HELLO => Message::Hello(spud_proto::from_value(value)?),
            schema::HELLO_ACK => match map.remove("clear_v2_hex") {
                Some(Value::String(clear_v2_hex)) => {
                    ensure(!map.contains_key("pull") && !map.contains_key("clear"), "hello_ack_clear_v2_conflict")?;
                    Message::HelloAckWithClearV2 { ack: spud_proto::from_value(value)?, clear_v2_hex }
                }
                Some(_) => return Err(WireError::Rejected("hello_ack_clear_v2_hex")),
                None => Message::HelloAck(spud_proto::from_value(value)?),
            },
            schema::DATA => Message::Data(spud_proto::from_value(value)?),
            schema::COMMIT_ACK => Message::CommitAck(spud_proto::from_value(value)?),
            schema::CREDIT => Message::Credit(spud_proto::from_value(value)?),
            schema::HEALTH => Message::Health(spud_proto::from_value(value)?),
            schema::HEARTBEAT => Message::Heartbeat(spud_proto::from_value(value)?),
            schema::GOAWAY => Message::GoAway(spud_proto::from_value(value)?),
            schema::ENROLL => Message::Enroll(spud_proto::from_value(value)?),
            schema::ENROLLED => Message::Enrolled(spud_proto::from_value(value)?),
            _ => return Err(WireError::Rejected("unknown_message_schema")),
        };
        msg.validate_shape()?;
        Ok(msg)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;
    use spud_proto::map_of;

    pub(crate) fn record(n: i64) -> EventRecord {
        EventRecord {
            source: "journal".into(),
            boot_id: Some("b0a7".into()),
            cursor: Some(format!("s=abc;i={n}")),
            observed_ms: 1_793_636_000_000 + n,
            received_ms: 1_793_636_000_100 + n,
            truncated: false,
            gap: false,
            body: Value::Object(map_of([("MESSAGE", Value::from(format!("line {n}"))), ("_UID", Value::from(0))])),
        }
    }

    pub(crate) fn device() -> DeviceId {
        DeviceId::from_spki_der(b"device")
    }

    pub(crate) fn policy() -> Sha256Hex {
        spud_proto::digest::sha256_hex(b"policy")
    }

    pub(crate) fn batch(first: i64, n: i64) -> Data {
        let events = (first..first + n).map(|s| WireEvent::new(s, record(s)).unwrap()).collect();
        Data::new(device(), 1, StreamName::new("journal").unwrap(), policy(), events).unwrap()
    }

    fn all_messages() -> Vec<Message> {
        vec![
            Message::Hello(Hello {
                versions: vec![1],
                device: device(),
                epoch: 1,
                pin_generation: 1,
                policy_digest: policy(),
                agent_version: "0.1.0".into(),
                boot_id: "b0a7".into(),
                streams: vec![StreamCursor {
                    stream: StreamName::new("journal").unwrap(),
                    acked_through: 3,
                    highest_seq: 9,
                }],
                limits: SessionLimits::PROTOCOL_MAX,
            }),
            Message::HelloAck(HelloAck {
                version: 1,
                device: device(),
                asset_id: AssetId::new("vm9001").unwrap(),
                epoch: 1,
                limits: SessionLimits::PROTOCOL_MAX,
                streams: vec![StreamCommit { stream: StreamName::new("journal").unwrap(), committed_through: 3 }],
                pull: None,
                clear: None,
                blackbox: false,
            }),
            Message::Data(batch(4, 3)),
            Message::CommitAck(CommitAck {
                stream: StreamName::new("journal").unwrap(),
                epoch: 1,
                committed_through: 6,
                accepted: 3,
                duplicates: 0,
            }),
            Message::Credit(Credit { max_inflight_batches: 1, max_inflight_bytes: 65536 }),
            Message::Health(Health {
                observed_ms: 5,
                spool_records: 2,
                spool_bytes: 300,
                losses: vec![LossInterval {
                    stream: StreamName::new("journal").unwrap(),
                    reason: "spool_full".into(),
                    count: 4,
                    from_ms: 1,
                    to_ms: 2,
                }],
            }),
            Message::Heartbeat(Heartbeat { at_ms: 7 }),
            Message::goaway("shutdown"),
            Message::Enrolled(Enrolled {
                device: device(),
                asset_id: AssetId::new("vm9001").unwrap(),
                epoch: 2,
                pin_generation: 1,
            }),
        ]
    }

    #[test]
    fn every_message_roundtrips_byte_identically() {
        for m in all_messages() {
            let bytes = m.encode().unwrap();
            let back = Message::decode(&bytes).unwrap();
            assert_eq!(back, m, "{}", m.kind());
            assert_eq!(back.encode().unwrap(), bytes);
            let v = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::default()).unwrap();
            assert_eq!(v2::schema_of(&v), Some(m.schema()));
        }
    }

    /// Ported from test_protocol_store.py::test_stale_import_future_batch_unknown_fields_rejected
    /// (the unknown-fields part; clocks are not part of the wire batch).
    #[test]
    fn test_stale_import_future_batch_unknown_fields_rejected() {
        let ok = String::from_utf8(Message::Heartbeat(Heartbeat { at_ms: 1 }).encode().unwrap()).unwrap();
        let extra = ok.replace("{\"at_ms\":1", "{\"at_ms\":1,\"zz\":1");
        assert_ne!(ok, extra);
        assert_eq!(Message::decode(extra.as_bytes()).unwrap_err().code(), "invalid_schema");
        let unknown = ok.replace("heartbeat.v1", "heartbeat.v9");
        assert_eq!(Message::decode(unknown.as_bytes()).unwrap_err().code(), "unknown_message_schema");
        let missing = r#"{"schema":"spudguard.wire.heartbeat.v1"}"#;
        assert_eq!(Message::decode(missing.as_bytes()).unwrap_err().code(), "invalid_schema");
        let noschema = r#"{"at_ms":1}"#;
        assert_eq!(Message::decode(noschema.as_bytes()).unwrap_err().code(), "v2_schema_required");
    }

    /// Ported from test_defense.py::test_duplicate_json_and_nonfinite_values_refused (wire form).
    #[test]
    fn test_duplicate_json_and_nonfinite_values_refused() {
        let dup = br#"{"schema":"spudguard.wire.heartbeat.v1","at_ms":1,"at_ms":2}"#;
        assert_eq!(Message::decode(dup).unwrap_err().code(), "duplicate_json_key");
        let nan = br#"{"schema":"spudguard.wire.heartbeat.v1","at_ms":NaN}"#;
        assert_eq!(Message::decode(nan).unwrap_err().code(), "nonfinite_json");
        let float = br#"{"schema":"spudguard.wire.heartbeat.v1","at_ms":1.0}"#;
        assert_eq!(Message::decode(float).unwrap_err().code(), "json_float_not_allowed");
        let big = br#"{"schema":"spudguard.wire.heartbeat.v1","at_ms":99999999999999999999}"#;
        assert!(Message::decode(big).is_err());
    }

    #[test]
    fn batch_validation_matches_python_codes() {
        let good = batch(1, 3);
        good.validate(&SessionLimits::PROTOCOL_MAX).unwrap();
        // Non-contiguous sequence.
        let mut b = good.clone();
        b.events[1].seq = 5;
        assert_eq!(b.validate(&SessionLimits::PROTOCOL_MAX).unwrap_err().code(), "batch_sequence");
        // Record changed but digest kept.
        let mut b = good.clone();
        b.events[0].record.observed_ms += 1;
        assert_eq!(b.validate(&SessionLimits::PROTOCOL_MAX).unwrap_err().code(), "batch_record_integrity");
        // Count mismatch.
        let mut b = good.clone();
        b.count = 2;
        assert_eq!(b.validate(&SessionLimits::PROTOCOL_MAX).unwrap_err().code(), "batch_records");
        // Over the negotiated batch size.
        let small = SessionLimits::PROTOCOL_MAX.with_window(2, 1);
        assert_eq!(good.validate(&small).unwrap_err().code(), "batch_records");
        // Empty batch.
        assert!(Data::new(device(), 1, StreamName::new("journal").unwrap(), policy(), vec![]).is_err());
        // Sequence zero.
        assert!(WireEvent::new(0, record(0)).is_err());
    }

    #[test]
    fn event_body_bounds() {
        let mut r = record(1);
        r.body = Value::from(1);
        assert_eq!(r.digest().unwrap_err().code(), "event_body");
        let mut deep = Value::Object(map_of([("x", Value::from(1))]));
        for _ in 0..MAX_EVENT_BODY_DEPTH {
            deep = Value::Object(map_of([("x", deep)]));
        }
        let mut r = record(1);
        r.body = deep;
        assert_eq!(r.digest().unwrap_err().code(), "event_body_depth");
        let mut r = record(1);
        r.body = Value::Object(map_of([("f", Value::from_f64(0.5).unwrap())]));
        assert_eq!(r.digest().unwrap_err().code(), "event_body_number");
        let mut r = record(1);
        r.body = Value::Object(map_of([("m", Value::from("x".repeat(MAX_EVENT_BYTES)))]));
        assert_eq!(r.digest().unwrap_err().code(), "event_too_large");
        let mut r = record(1);
        r.cursor = Some("has space".into());
        assert_eq!(r.digest().unwrap_err().code(), "event_cursor");
    }

    #[test]
    fn full_batch_fits_frame_and_depth() {
        // 64 events of maximum-ish size cannot exceed the frame cap after the
        // batch-bytes check; a maximally deep body still fits v2 depth 16.
        let mut deep = Value::Object(map_of([("x", Value::from(1))]));
        for _ in 0..MAX_EVENT_BODY_DEPTH - 1 {
            deep = Value::Object(map_of([("x", deep)]));
        }
        assert_eq!(deep.depth(), MAX_EVENT_BODY_DEPTH);
        let mut r = record(1);
        r.body = deep;
        let ev = WireEvent::new(1, r).unwrap();
        let d = Data::new(device(), 1, StreamName::new("journal").unwrap(), policy(), vec![ev]).unwrap();
        let bytes = Message::Data(d.clone()).encode().unwrap();
        assert_eq!(Message::decode(&bytes).unwrap(), Message::Data(d));
    }

    #[test]
    fn codes_are_valid() {
        for code in [
            "batch_sequence",
            "batch_record_integrity",
            "batch_records",
            "event_body",
            "event_body_depth",
            "unknown_message_schema",
            "schema_field_collision",
        ] {
            assert!(spud_proto::Rejected::is_valid_code(code));
        }
    }

    /// HELLO cursors drive the manager's commit marks: a decoded HELLO refuses duplicate,
    /// excess and inverted stream cursors and sequences outside `0..=MAX_SEQUENCE`.
    #[test]
    fn hello_decode_refuses_duplicate_excess_and_inverted_stream_cursors() {
        let Some(Message::Hello(hello)) = all_messages().into_iter().next() else { panic!("first fixture is HELLO") };
        let cursor = |name: &str, acked_through: i64, highest_seq: i64| StreamCursor {
            stream: StreamName::new(name).unwrap(),
            acked_through,
            highest_seq,
        };
        let decode = |streams: Vec<StreamCursor>| {
            let mut value = spud_proto::to_value(&Hello { streams, ..hello.clone() }).unwrap();
            value.as_object_mut().unwrap().insert("schema".into(), Value::from(schema::HELLO));
            Message::decode(&v2::to_vec(&value, &WIRE_V2_LIMITS).unwrap()).map(|_| ()).map_err(|e| e.code())
        };
        assert_eq!(decode(vec![cursor("journal", 3, 9)]), Ok(()));
        assert_eq!(decode(vec![cursor("journal", 3, 9), cursor("journal", 0, 1)]), Err("duplicate_stream"));
        assert_eq!(decode((0..MAX_STREAMS).map(|i| cursor(&format!("s{i}"), 0, 0)).collect()), Ok(()));
        assert_eq!(
            decode((0..=MAX_STREAMS).map(|i| cursor(&format!("s{i}"), 0, 0)).collect()),
            Err("too_many_streams")
        );
        assert_eq!(decode(vec![cursor("journal", 10, 9)]), Err("stream_cursor"));
        assert_eq!(decode(vec![cursor("journal", -1, 9)]), Err("stream_cursor"));
        assert_eq!(decode(vec![cursor("journal", 0, MAX_SEQUENCE + 1)]), Err("stream_cursor"));
    }

    fn hello_ack(version: i64) -> HelloAck {
        HelloAck {
            version,
            device: device(),
            asset_id: AssetId::new("vm9001").unwrap(),
            epoch: 1,
            limits: SessionLimits::PROTOCOL_MAX,
            streams: vec![StreamCommit { stream: StreamName::new("telemetry").unwrap(), committed_through: 0 }],
            pull: None,
            clear: None,
            blackbox: false,
        }
    }

    fn legacy_hello_ack_bytes(version: i64, pull: &str) -> String {
        format!(
            concat!(
                r#"{{"asset_id":"vm9001","device":"263a4dbe41488fb87214b0032339dbb9f0c8da14c16dfcf13084bf3c2552eca5","epoch":1,"#,
                r#""limits":{{"ack_timeout_ms":30000,"heartbeat_ms":10000,"idle_timeout_ms":30000,"max_batch_bytes":131072,"#,
                r#""max_batch_events":64,"max_event_bytes":16384,"max_inflight_batches":4,"max_inflight_bytes":524288}},"#,
                r#"{}"schema":"spudguard.wire.hello_ack.v1","streams":[{{"committed_through":0,"stream":"telemetry"}}],"version":{}}}"#,
            ),
            pull, version,
        )
    }

    #[test]
    fn v1_v2_hello_ack_omits_pull_and_v3_pull_validates_strictly() {
        let base_ack = |version, pull| HelloAck { pull, ..hello_ack(version) };
        // Legacy v1/v2 wire encoding omits the "pull" field completely.
        for ver in [1, 2] {
            let encoded = Message::HelloAck(base_ack(ver, None)).encode().unwrap();
            let text = std::str::from_utf8(&encoded).unwrap();
            assert!(!text.contains("\"pull\""), "{text}");
            assert_eq!(text, legacy_hello_ack_bytes(ver, ""));
            assert_eq!(Message::decode(&encoded).unwrap(), Message::HelloAck(base_ack(ver, None)));
        }

        let valid_pull = BlackboxPullRequest {
            pull_id: "pull-001".into(),
            case_id: "evt-abc123".into(),
            from_ms: 1_800_000_000_000,
            to_ms: 1_800_000_900_000,
            sources: vec!["journal".into(), "audit".into(), "net".into()],
            max_records: 500,
            max_bytes: 512 * 1024,
            expires_ms: 1_800_000_960_000,
        };
        // Sending pull on version < 3 is rejected.
        assert_eq!(
            Message::HelloAck(base_ack(2, Some(valid_pull.clone()))).encode().unwrap_err().code(),
            "hello_ack_pull_version"
        );
        // A clear ticket is refused below version 3 as well.
        let ticket = crate::clear::sign_clear_ticket(
            crate::clear::ClearTicketBody {
                schema: crate::clear::CLEAR_TICKET_SCHEMA.into(),
                key_id: "0123456789abcdef".into(),
                device: device(),
                box_epoch: "0123456789abcdef".into(),
                from_segment: 1,
                through_segment: 2,
                through_chain: "ab".repeat(32),
                ticket_no: 1,
                request_id: "cd".repeat(16),
                issued_ms: 1_000,
                expires_ms: 2_000,
            },
            &crate::clear::SigningKey::from_bytes(&[3; 32]),
        )
        .unwrap();
        let mut with_clear = base_ack(2, None);
        with_clear.clear = Some(Box::new(ticket.clone()));
        assert_eq!(Message::HelloAck(with_clear).encode().unwrap_err().code(), "hello_ack_clear_version");
        let mut v3_clear = base_ack(PULL_VERSION, None);
        v3_clear.clear = Some(Box::new(ticket));
        assert_clear_delivery_rejected(
            HelloAck { clear: v3_clear.clear.clone(), ..clear_delivery_ack() },
            "hello_ack_clear_v2_conflict",
        );
        let bytes = Message::HelloAck(v3_clear.clone()).encode().unwrap();
        assert_eq!(Message::decode(&bytes).unwrap(), Message::HelloAck(v3_clear));
        // B-4: the box-support statement is refused below version 3, round-trips at 3, and an
        // ack without it encodes exactly as before (the member is left out).
        let mut v2_box = base_ack(2, None);
        v2_box.blackbox = true;
        assert_eq!(Message::HelloAck(v2_box).encode().unwrap_err().code(), "hello_ack_blackbox_version");
        let mut v3_box = base_ack(PULL_VERSION, None);
        v3_box.blackbox = true;
        let bytes = Message::HelloAck(v3_box.clone()).encode().unwrap();
        assert_eq!(Message::decode(&bytes).unwrap(), Message::HelloAck(v3_box));
        let plain = Message::HelloAck(base_ack(2, None)).encode().unwrap();
        assert!(!String::from_utf8_lossy(&plain).contains("blackbox"));

        // Valid v3 pull roundtrips identically, its expiry (H5) included.
        let v3_msg = Message::HelloAck(base_ack(PULL_VERSION, Some(valid_pull.clone())));
        assert_clear_delivery_rejected(
            HelloAck { pull: Some(valid_pull.clone()), ..clear_delivery_ack() },
            "hello_ack_clear_v2_conflict",
        );
        let bytes = v3_msg.encode().unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("\"expires_ms\":1800000960000"));
        let pull_bytes = concat!(
            r#""pull":{"case_id":"evt-abc123","expires_ms":1800000960000,"from_ms":1800000000000,"#,
            r#""max_bytes":524288,"max_records":500,"pull_id":"pull-001","sources":["journal","audit","net"],"to_ms":1800000900000},"#,
        );
        assert_eq!(bytes, legacy_hello_ack_bytes(PULL_VERSION, pull_bytes).as_bytes());
        assert_eq!(Message::decode(&bytes).unwrap(), v3_msg);
        // H5: an expiry not stated (0) is left out and decodes as 0; a negative one is refused.
        let mut unstated = valid_pull.clone();
        unstated.expires_ms = 0;
        let bytes = Message::HelloAck(base_ack(PULL_VERSION, Some(unstated.clone()))).encode().unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("expires_ms"));
        assert_eq!(Message::decode(&bytes).unwrap(), Message::HelloAck(base_ack(PULL_VERSION, Some(unstated))));
        let mut negative = valid_pull.clone();
        negative.expires_ms = -1;
        assert_eq!(negative.validate().unwrap_err().code(), "pull_expires");

        // Bounds & disallow path/command strings in sources.
        let mut bad = valid_pull.clone();
        bad.sources = vec!["/etc/passwd".into()];
        assert_eq!(bad.validate().unwrap_err().code(), "pull_sources");

        let mut bad_dup = valid_pull.clone();
        bad_dup.sources = vec!["net".into(), "net".into()];
        assert_eq!(bad_dup.validate().unwrap_err().code(), "pull_sources");

        let mut bad_win = valid_pull.clone();
        bad_win.to_ms = bad_win.from_ms + MAX_PULL_WINDOW_MS + 1;
        assert_eq!(bad_win.validate().unwrap_err().code(), "pull_window");

        let mut bad_rev = valid_pull.clone();
        bad_rev.to_ms = bad_rev.from_ms - 1;
        assert_eq!(bad_rev.validate().unwrap_err().code(), "pull_window");

        let mut bad_bytes = valid_pull;
        bad_bytes.max_bytes = MAX_PULL_BYTES + 1;
        assert_eq!(bad_bytes.validate().unwrap_err().code(), "pull_max_bytes");
    }

    fn clear_delivery_ack() -> HelloAck {
        HelloAck { blackbox: true, ..hello_ack(CLEAR_DELIVERY_VERSION) }
    }

    fn clear_delivery_payload(ack: &HelloAck, fields: &str) -> String {
        let mut plain = Message::HelloAck(ack.clone()).encode().unwrap();
        assert_eq!(plain.pop(), Some(b'}'));
        format!("{},{fields}}}", String::from_utf8(plain).unwrap())
    }

    fn assert_clear_delivery_rejected(ack: HelloAck, code: &str) {
        let msg = Message::HelloAckWithClearV2 { ack, clear_v2_hex: "ab".into() };
        assert_eq!(msg.encode().unwrap_err().code(), code);
        let mut payload = msg.body_value().unwrap();
        payload.as_object_mut().unwrap().insert("schema".into(), Value::from(schema::HELLO_ACK));
        let bytes = v2::to_vec(&payload, &WIRE_V2_LIMITS).unwrap();
        assert_eq!(Message::decode(&bytes).unwrap_err().code(), code);
    }

    #[test]
    fn hello_ack_clear_delivery_v4_roundtrips_and_bounds_hex() {
        let ack = clear_delivery_ack();
        let plain = Message::HelloAck(ack.clone());
        let bytes = plain.encode().unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("clear_v2_hex"));
        assert_eq!(Message::decode(&bytes).unwrap(), plain);
        for hex in ["09af".into(), "09".repeat(MAX_CLEAR_V2_BYTES)] {
            let msg = Message::HelloAckWithClearV2 { ack: ack.clone(), clear_v2_hex: hex.clone() };
            let bytes = msg.encode().unwrap();
            let value = v2::parse(&bytes, &WIRE_V2_LIMITS).unwrap();
            let map = value.as_object().unwrap();
            assert_eq!(map.get("schema"), Some(&Value::from(schema::HELLO_ACK)));
            assert_eq!(map.get("clear_v2_hex"), Some(&Value::from(hex)));
            let back = Message::decode(&bytes).unwrap();
            assert_eq!(back, msg);
            assert_eq!(back.encode().unwrap(), bytes);
        }
        let oversized = "ab".repeat(MAX_CLEAR_V2_BYTES + 1);
        for (hex, decode_code) in [
            ("", "hello_ack_clear_v2_hex"),
            ("a", "hello_ack_clear_v2_hex"),
            ("AB", "hello_ack_clear_v2_hex"),
            ("az", "hello_ack_clear_v2_hex"),
            ("éc", "hello_ack_clear_v2_hex"),
            (&oversized, "json_budget"),
        ] {
            let msg = Message::HelloAckWithClearV2 { ack: ack.clone(), clear_v2_hex: hex.into() };
            assert_eq!(msg.encode().unwrap_err().code(), "hello_ack_clear_v2_hex");
            let payload = clear_delivery_payload(&ack, &format!(r#""clear_v2_hex":"{hex}""#));
            assert_eq!(Message::decode(payload.as_bytes()).unwrap_err().code(), decode_code);
        }
        for invalid in ["null", "12", "{}"] {
            let payload = clear_delivery_payload(&ack, &format!(r#""clear_v2_hex":{invalid}"#));
            assert_eq!(Message::decode(payload.as_bytes()).unwrap_err().code(), "hello_ack_clear_v2_hex");
        }
    }

    #[test]
    fn hello_ack_clear_delivery_requires_v4_box_support_and_exclusive_carriage() {
        for version in [1, 2, 3, 5] {
            let ack = HelloAck { version, ..clear_delivery_ack() };
            assert_clear_delivery_rejected(ack, "hello_ack_clear_v2_version");
            let payload = clear_delivery_payload(&hello_ack(version), r#""unknown":true"#);
            assert_eq!(Message::decode(payload.as_bytes()).unwrap_err().code(), "invalid_schema");
        }
        let ack = HelloAck { blackbox: false, ..clear_delivery_ack() };
        assert_clear_delivery_rejected(ack, "hello_ack_clear_v2_blackbox");

        // Field presence alone conflicts with the carrier, including explicit null.
        let ack = clear_delivery_ack();
        for field in [r#""pull":null"#, r#""clear":null"#] {
            let payload = clear_delivery_payload(&ack, &format!(r#""clear_v2_hex":"ab",{field}"#));
            assert_eq!(Message::decode(payload.as_bytes()).unwrap_err().code(), "hello_ack_clear_v2_conflict");
        }
        let payload = clear_delivery_payload(&ack, r#""clear_v2_hex":"ab","unknown":true"#);
        assert_eq!(Message::decode(payload.as_bytes()).unwrap_err().code(), "invalid_schema");
    }

    #[test]
    fn hello_ack_clear_delivery_malformed_frame_poisons_codec() {
        use crate::codec::WireCodec;
        use bytes::BytesMut;
        use tokio_util::codec::Decoder;

        let ack = clear_delivery_ack();
        let payload = clear_delivery_payload(&ack, r#""clear_v2_hex":"ab","clear_v2_hex":"ef""#);
        let frame = spud_proto::frame::encode(payload.as_bytes()).unwrap();
        let mut codec = WireCodec::default();
        assert_eq!(codec.decode(&mut BytesMut::from(frame.as_slice())).unwrap_err().code(), "duplicate_json_key");

        let valid = Message::HelloAckWithClearV2 { ack, clear_v2_hex: "ab".into() }.to_frame().unwrap();
        assert_eq!(codec.decode(&mut BytesMut::from(valid.as_slice())).unwrap_err().code(), "duplicate_json_key");
        let mut codec = WireCodec::default();
        let mut truncated = BytesMut::from(&valid[..valid.len() - 1]);
        assert_eq!(codec.decode_eof(&mut truncated).unwrap_err().code(), "frame_truncated");
    }

    proptest! {
        #[test]
        fn decode_arbitrary_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = Message::decode(&bytes);
        }

        #[test]
        fn decode_mutated_valid_message_never_panics(idx in 0usize..9, pos in any::<usize>(), byte in any::<u8>()) {
            let msgs = all_messages();
            let m = &msgs[idx % msgs.len()];
            let mut bytes = m.encode().unwrap();
            let p = pos % bytes.len();
            bytes[p] = byte;
            if let Ok(back) = Message::decode(&bytes) {
                // Anything accepted must re-encode to a valid message.
                back.encode().unwrap();
            }
        }

        #[test]
        fn batch_roundtrip(first in 1i64..1_000_000, n in 1i64..8, text in "[ -~]{0,40}") {
            let events: Vec<WireEvent> = (first..first + n).map(|s| {
                let mut r = record(s);
                r.body = Value::Object(map_of([("m", Value::from(text.clone())), ("n", Value::from(s))]));
                WireEvent::new(s, r).unwrap()
            }).collect();
            let d = Data::new(device(), 1, StreamName::new("journal").unwrap(), policy(), events).unwrap();
            let m = Message::Data(d);
            let bytes = m.encode().unwrap();
            prop_assert_eq!(Message::decode(&bytes).unwrap(), m);
        }
    }
}
