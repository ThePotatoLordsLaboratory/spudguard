//! Durable bounded telemetry spool. Admission and sequence allocation are atomic;
//! only a validated durable COMMIT_ACK removes records. No remote execution.
//!
//! Guarantees: a collector's reading position moves only in the same transaction (WAL,
//! `synchronous=FULL`) that admits the records before it, so the position never passes a record
//! that is not durably here; a record leaves only when an acknowledgement for it, no higher
//! than what was offered, has been stored; a record is offered again with the same sequence
//! number until then, so the gateway can recognize a resend as a duplicate.
use crate::error::{AgentError, reject};
use crate::event::{Admission, AgentEvent, EventSink, Lane, SinkError};
use crate::keep_local;
use spud_proto::{Sha256Hex, strict};
use spud_store::rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use spud_wire::ids::{DeviceId, StreamName};
use spud_wire::msg::{CommitAck, Data, EventRecord, WireEvent};
use std::sync::{Arc, atomic::{AtomicU64, Ordering}};
use std::time::Duration;

pub(crate) const PROOF_RECORD_BYTES: usize = 4096;
const PROOF_BACKLOG_BYTES: u64 = 65_536;
const PROOF_BACKLOG_ROWS: u64 = 24;
const _: () = assert!(PROOF_BACKLOG_BYTES <= crate::supervisor::SPOOL_BYTES_MIN / 16);
// Room for the single-record DATA envelope, digest, sequence and frame header.
const SINGLE_RECORD_FRAME_ROOM: usize = 512;

#[derive(Clone, Default)]
pub(crate) struct ProofTransport(Arc<AtomicU64>);

impl ProofTransport {
    fn establish(&self, limits: spud_wire::limits::SessionLimits) {
        let caps = ((limits.max_event_bytes as u64) << 32) | limits.max_batch_bytes as u64;
        self.0.store(caps, Ordering::Relaxed);
    }

    fn carries(&self, bytes: usize) -> bool {
        let caps = self.0.load(Ordering::Relaxed);
        (caps >> 32) as usize >= bytes && (caps as u32) as usize >= bytes + SINGLE_RECORD_FRAME_ROOM
    }

    pub(crate) fn carries_proof(&self) -> bool {
        self.carries(PROOF_RECORD_BYTES)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bytes: u64,
    pub records: u64,
    pub control_reserve_percent: u8,
}
impl Default for Limits {
    fn default() -> Self {
        Self { bytes: 64 * 1024 * 1024, records: 16_384, control_reserve_percent: 10 }
    }
}

#[derive(Clone)]
pub(crate) struct BoxSpool {
    pub(crate) enabled: bool,
    dirty: Option<std::sync::Arc<std::sync::Mutex<bool>>>,
    pub(crate) proof_transport: Option<ProofTransport>,
}

impl BoxSpool {
    pub(crate) fn load(db: &Connection, enabled: Option<bool>) -> Result<Self, AgentError> {
        let (dirty, has_schema) = db.query_row(
            "SELECT (SELECT value FROM sequences WHERE name='blackbox_spool_dirty'),
                EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='blackbox_peer')",
            [],
            |r| Ok((r.get::<_, Option<bool>>(0)?, r.get::<_, bool>(1)?)),
        )?;
        let enabled = enabled.unwrap_or(has_schema);
        let dirty = dirty.unwrap_or(has_schema);
        Ok(Self {
            enabled,
            dirty: (enabled || dirty).then(|| std::sync::Arc::new(std::sync::Mutex::new(dirty))),
            proof_transport: None,
        })
    }
}

pub struct SpoolSink<'a> {
    db: &'a Connection,
    device: DeviceId,
    epoch: i64,
    policy: Sha256Hex,
    limits: Limits,
    box_spool: BoxSpool,
    compare_collector: Option<&'a str>,
    #[cfg(test)]
    pub(crate) withdrawal_scans: std::cell::Cell<u64>,
    #[cfg(test)]
    pub(crate) batch_passes: std::cell::Cell<u64>,
}
fn wire_error(e: spud_wire::error::WireError) -> AgentError {
    reject(e.code())
}
fn stream() -> Result<StreamName, AgentError> {
    StreamName::new("telemetry").map_err(wire_error)
}
fn without_busy_wait<T>(
    db: &Connection,
    operation: impl FnOnce() -> Result<T, AgentError>,
) -> Result<T, AgentError> {
    let timeout: u32 = db.query_row("PRAGMA busy_timeout", [], |r| r.get(0))?;
    db.busy_timeout(Duration::ZERO)?;
    let result = operation();
    if db.busy_timeout(Duration::from_millis(u64::from(timeout))).is_err() {
        tracing::warn!("blackbox_proof_busy_timeout_restore");
    }
    result
}

/// The wire record of an event. Its `observed_ms` (and `received_ms`, which the gateway
/// requires to be equal) is the event's envelope time: when it happened, for a record with a
/// time of its own, otherwise when it was collected.
fn record(event: &AgentEvent) -> Result<EventRecord, AgentError> {
    Ok(EventRecord {
        source: event.source().as_str().into(),
        boot_id: None,
        cursor: Some(event.id().as_str().into()),
        observed_ms: event.observed_ms(),
        received_ms: event.observed_ms(),
        truncated: false,
        gap: matches!(event.source(), crate::event::Source::Gap),
        body: event.to_value()?,
    })
}
/// [`SpoolSink::fill_percent`] on a connection, so it can be asked inside an admission's own
/// transaction (S8: the pull gate counts the copies being admitted).
pub fn data_fill_percent(db: &Connection, limits: &Limits) -> Result<u8, AgentError> {
    let (bytes, count): (i64, i64) =
        db.query_row("SELECT coalesce(sum(bytes),0),count(*) FROM spool", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let data_percent = 100u64.saturating_sub(u64::from(limits.control_reserve_percent)).max(1);
    let data_bytes_cap = (limits.bytes.saturating_mul(data_percent) / 100).max(1);
    let data_records_cap = (limits.records.saturating_mul(data_percent) / 100).max(1);
    let bytes_pct = (u64::try_from(bytes).unwrap_or(0).saturating_mul(100) / data_bytes_cap).min(100);
    let records_pct = (u64::try_from(count).unwrap_or(0).saturating_mul(100) / data_records_cap).min(100);
    Ok(bytes_pct.max(records_pct) as u8)
}

/// Whether an event's wire record passes the wire's own record checks, so it can never be the
/// record that stops the line.
pub fn wire_record_fits(event: &AgentEvent) -> bool {
    record(event).is_ok_and(|r| r.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).is_ok())
}

// Keys are fixed by the release. An unrecognised kind cannot create a counter.
const COMPARE_KINDS: [&str; 8] = [
    "net_conn_new", "net_listener_baseline", "net_listener_new", "net_listener_gone",
    "net_watch_port", "net_scan_burst", "net_coverage", "other",
];

#[derive(Default)]
struct CompareCounts {
    eligible: u64,
    tagged: u64,
    fallback: u64,
    bytes: [u64; COMPARE_KINDS.len()],
}

impl CompareCounts {
    fn save(&self, db: &Connection, collector: &str, admission: &Admission) -> Result<(), AgentError> {
        let matched = self.tagged + self.fallback;
        let accepted = admission.accepted as u64;
        for (name, n) in [
            ("admitted", accepted), ("eligible", self.eligible), ("matched", matched),
            ("unmatched", accepted - matched), ("tagged", self.tagged), ("fallback", self.fallback),
            ("retries", admission.duplicates as u64),
        ] {
            if n > 0 {
                crate::state::bump(db, &format!("w6:{collector}:{}:{name}", keep_local::NET_RULE), n)?;
            }
        }
        for (kind, bytes) in COMPARE_KINDS.iter().zip(self.bytes) {
            if bytes > 0 {
                crate::state::bump(db, &format!("w6:{collector}:{}:bytes:{kind}", keep_local::NET_RULE), bytes)?;
            }
        }
        Ok(())
    }
}

/// The spool key is the producer's stable ID; the transmitted cursor and envelope ID
/// identify the actual tagged bytes. A queued row always wins, even across config undo.
/// Only accept the precise W6 transformation of the same original data on such a retry.
fn same_compare_retry(event: &AgentEvent, data: &spud_proto::Value, stored: &EventRecord) -> bool {
    if !keep_local::eligible(event)
        || !data.get("collector_id").and_then(spud_proto::Value::as_str).is_some_and(|id| keep_local::matches_net(id, data))
        || stored.body.get("data").and_then(|d| d.get("local_rule")).and_then(spud_proto::Value::as_str) != Some(keep_local::NET_RULE)
    { return false; }
    keep_local::tag_net(event, data).and_then(|ev| record(&ev)).is_ok_and(|tagged|
        tagged.cursor == stored.cursor && tagged.body.get("event_id") == stored.body.get("event_id")
            && tagged.body.get("data") == stored.body.get("data") && tagged.source == stored.source
            && tagged.body.get("route") == stored.body.get("route"))
}



impl<'a> SpoolSink<'a> {
    pub fn new(
        db: &'a Connection,
        device: DeviceId,
        epoch: i64,
        policy: Sha256Hex,
        limits: Limits,
    ) -> Result<Self, AgentError> {
        Self::with_box_spool(db, device, epoch, policy, limits, BoxSpool::load(db, None)?)
    }

    pub(crate) fn for_proof_root(
        db: &'a Connection,
        device: DeviceId,
        epoch: i64,
        policy: Sha256Hex,
        limits: Limits,
    ) -> Result<Self, AgentError> {
        without_busy_wait(db, || Self::new(db, device, epoch, policy, limits))
    }

    pub(crate) fn with_box_spool(
        db: &'a Connection, device: DeviceId, epoch: i64, policy: Sha256Hex, limits: Limits, box_spool: BoxSpool,
    ) -> Result<Self, AgentError> {
        if epoch < 1
            || limits.bytes == 0
            || limits.bytes > 64 * 1024 * 1024
            || limits.records == 0
            || limits.records > 16_384
            || !(1..=50).contains(&limits.control_reserve_percent)
        {
            return Err(reject("spool_config"));
        }
        // Rust-owned auxiliary schema only; never a Python/shared database.
        // The covering index makes the capacity totals (count, sum of bytes)
        // an index scan instead of a read of every stored record body.
        db.execute_batch("CREATE TABLE IF NOT EXISTS uplink_identity(id INTEGER PRIMARY KEY CHECK(id=1),device TEXT NOT NULL,epoch INTEGER NOT NULL,policy TEXT NOT NULL,acked INTEGER NOT NULL DEFAULT 0,sent INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS spool_bytes ON spool(bytes);")?;
        db.execute(
            "INSERT OR IGNORE INTO uplink_identity(id,device,epoch,policy) VALUES(1,?1,?2,?3)",
            params![device.to_string(), epoch, policy.as_str()],
        )?;
        let identity: (String, i64, String) =
            db.query_row("SELECT device,epoch,policy FROM uplink_identity WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        if identity != (device.to_string(), epoch, policy.as_str().to_owned()) {
            return Err(reject("spool_identity_conflict"));
        }
        Ok(Self {
            db,
            device,
            epoch,
            policy,
            limits,
            box_spool,
            compare_collector: None,
            #[cfg(test)]
            withdrawal_scans: std::cell::Cell::new(0),
            #[cfg(test)]
            batch_passes: std::cell::Cell::new(0),
        })
    }
    /// Build HELLO from durable allocation and ACK cursors, never caller claims.
    pub fn hello(
        &self,
        boot_id: &str,
        pin_generation: i64,
        limits: spud_wire::limits::SessionLimits,
    ) -> Result<spud_wire::msg::Hello, AgentError> {
        self.hello_with_versions(boot_id, pin_generation, limits, false)
    }

    /// Build HELLO, optionally advertising `PULL_VERSION` (v3) when local
    /// black-box pull policy permits pull descriptors from `HELLO_ACK`.
    pub fn hello_with_versions(
        &self,
        boot_id: &str,
        pin_generation: i64,
        limits: spud_wire::limits::SessionLimits,
        offer_pull: bool,
    ) -> Result<spud_wire::msg::Hello, AgentError> {
        let acked: i64 = self.db.query_row("SELECT acked FROM uplink_identity WHERE id=1", [], |r| r.get(0))?;
        let high = crate::state::sequence(self.db, "uplink")?;
        let mut versions = vec![spud_wire::limits::PROTOCOL_VERSION, spud_wire::limits::SESSION_VERSION];
        if offer_pull {
            versions.push(spud_wire::limits::PULL_VERSION);
        }
        let hello = spud_wire::msg::Hello {
            versions,
            device: self.device,
            epoch: self.epoch,
            pin_generation,
            policy_digest: self.policy.clone(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            boot_id: boot_id.into(),
            streams: vec![spud_wire::msg::StreamCursor {
                stream: stream()?,
                acked_through: acked,
                highest_seq: high as i64,
            }],
            limits,
        };
        spud_wire::msg::Message::Hello(hello.clone()).validate_shape().map_err(wire_error)?;
        Ok(hello)
    }

    /// Maximum percent (0..=100) of the spool's data-lane byte or record cap currently in use.
    pub fn fill_percent(&self) -> Result<u8, AgentError> {
        data_fill_percent(self.db, &self.limits)
    }

    /// The state database this spool lives in.
    pub fn db(&self) -> &Connection {
        self.db
    }

    pub(crate) fn establish_proof_transport(&self, limits: spud_wire::limits::SessionLimits) {
        if let Some(transport) = &self.box_spool.proof_transport {
            transport.establish(limits);
        }
    }

    /// Proof is best effort. Never wait on the withdrawal mutex or a competing writer.
    pub(crate) fn admit_proof(
        &self,
        batch: &[AgentEvent],
        checkpoint: impl FnOnce(&Connection) -> Result<(), AgentError>,
    ) -> Result<(), AgentError> {
        let bodies = batch.iter()
            .map(|event| record(event)?.canonical_bytes(PROOF_RECORD_BYTES).map_err(wire_error))
            .collect::<Result<Vec<_>, _>>()?;
        let added_bytes = bodies.iter().map(|body| body.len() as u64).sum::<u64>();
        let added_count = batch.len() as u64;
        let mut dirty = self.box_spool.dirty.as_ref().ok_or_else(|| reject("box_spool_lock"))?
            .try_lock().map_err(|_| reject("box_spool_lock"))?;
        without_busy_wait(self.db, || {
            let tx = Transaction::new_unchecked(self.db, TransactionBehavior::Immediate)?;
            let (bytes, count): (i64, i64) =
                tx.query_row("SELECT coalesce(sum(bytes),0),count(*) FROM spool", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let reserve = u64::from(100 - self.limits.control_reserve_percent);
            let bytes = u64::try_from(bytes).map_err(|_| reject("spool_integrity"))?.saturating_add(added_bytes);
            let count = (count as u64).saturating_add(added_count);
            if count.saturating_mul(2) >= self.limits.records || count > self.limits.records * reserve / 100
                || bytes.saturating_mul(2) >= self.limits.bytes || bytes > self.limits.bytes * reserve / 100
            {
                return Err(reject("queue_full"));
            }
            // Count compatible rows already queued by older proof producers as well.
            let (proof_bytes, proof_count): (i64, i64) = tx.query_row(
                "SELECT coalesce(sum(bytes),0),count(*) FROM spool
                 WHERE source='blackbox' AND json_type(CAST(body AS TEXT),'$.body.data.proof')='object'",
                [], |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if u64::try_from(proof_bytes).map_err(|_| reject("spool_integrity"))?.saturating_add(added_bytes) > PROOF_BACKLOG_BYTES
                || (proof_count as u64).saturating_add(added_count) > PROOF_BACKLOG_ROWS
            {
                return Err(reject("queue_full"));
            }
            let mut high = crate::state::sequence(&tx, "uplink")?;
            for (event, body) in batch.iter().zip(&bodies) {
                high += 1;
                if high > spud_wire::limits::MAX_SEQUENCE as u64 {
                    return Err(reject("sequence_overflow"));
                }
                tx.execute(
                    "INSERT INTO spool(seq,event_id,source,lane,bytes,body,admitted_ms) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![high as i64, event.id().as_str(), event.source().as_str(), event.lane().as_str(),
                        body.len() as i64, body, event.collected_ms()],
                )?;
            }
            crate::state::set_sequence(&tx, "uplink", high)?;
            if !*dirty {
                crate::state::set_sequence(&tx, "blackbox_spool_dirty", 1)?;
            }
            checkpoint(&tx)?;
            tx.commit()?;
            *dirty = true;
            Ok(())
        })
    }

    /// This spool's capacity limits.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// The sensor's device identity.
    pub fn device(&self) -> DeviceId {
        self.device
    }
    /// Whether the encoded DATA of the first `n` of `events` is at most `max` bytes. The
    /// records are lent to the message and put back: a batch is parsed records, several
    /// times its encoded size in memory, and a copy of it was the uplink's largest allocation.
    fn prefix_fits(
        &self,
        events: &mut Vec<WireEvent>,
        n: usize,
        stream: &StreamName,
        max: usize,
    ) -> Result<bool, AgentError> {
        use spud_wire::{error::WireError, msg::Message};
        let rest = events.split_off(n.min(events.len()));
        let prefix = std::mem::take(events);
        let msg = Message::Data(
            Data::new(self.device, self.epoch, stream.clone(), self.policy.clone(), prefix).map_err(wire_error)?,
        );
        let fits = match msg.encode() {
            Ok(bytes) => Ok(bytes.len() <= max),
            Err(WireError::Codec("v2_too_large")) => Ok(false),
            Err(e) => Err(wire_error(e)),
        };
        if let Message::Data(data) = msg {
            *events = data.events;
        }
        events.extend(rest);
        fits
    }

    /// Oldest contiguous records, bounded by both event count and encoded DATA bytes.
    /// Export marks the largest offered sequence durably before a caller sends it.
    pub fn offer(&self, limits: spud_wire::limits::SessionLimits) -> Result<Option<Data>, AgentError> {
        limits.validate().map_err(wire_error)?;
        let tx = Transaction::new_unchecked(self.db, TransactionBehavior::Immediate)?;
        let max = (limits.max_batch_bytes as usize).min(spud_wire::limits::MAX_FRAME_BYTES);
        let stream = stream()?;
        let mut events = Vec::new();
        {
            let mut stmt = tx.prepare("SELECT seq,length(body),body FROM spool ORDER BY seq LIMIT ?1")?;
            let mut rows = stmt.query([limits.max_batch_events])?;
            let mut fixed_len = 0;
            let mut items_len = 0;
            while let Some(row) = rows.next()? {
                let seq: i64 = row.get(0)?;
                let body_len = usize::try_from(row.get::<_, i64>(1)?).map_err(|_| reject("spool_integrity"))?;
                if events.is_empty() {
                    // Exact canonical envelope size for a one-digit count and empty items.
                    // Device, policy, schema and stream consist solely of safe ASCII.
                    fixed_len = format!(
                        r#"{{"count":0,"device":"{}","epoch":{},"events":[],"first_seq":{seq},"policy_digest":"{}","schema":"{}","stream":"{stream}"}}"#,
                        self.device, self.epoch, self.policy, spud_wire::msg::schema::DATA,
                    ).len();
                }
                // Each stored canonical record is embedded verbatim. Account for the
                // sequence's decimal width, digest, field names and item separator.
                let item_len = body_len.saturating_add(
                    r#"{"record":,"seq":,"sha256":""}"#.len() + 64 + seq.to_string().len()
                    + usize::from(!events.is_empty()),
                );
                let count_width_growth = usize::from(events.len() + 1 >= 10);
                let candidate = fixed_len.saturating_add(items_len).saturating_add(item_len)
                    .saturating_add(count_width_growth);
                if !events.is_empty() && candidate > max {
                    break;
                }
                items_len = items_len.saturating_add(item_len);
                let body: Vec<u8> = row.get(2)?;
                let rec: EventRecord = spud_proto::from_slice(&body, &strict::Limits::with_max_bytes(16 * 1024))
                    .map_err(|_| reject("spool_integrity"))?;
                let sha256 =
                    spud_proto::digest::sha256_hex(&rec.canonical_bytes(limits.event_bytes()).map_err(wire_error)?);
                events.push(WireEvent { seq, record: rec, sha256 });
            }
        }
        if events.is_empty() {
            return Ok(None);
        }
        let held = events.len();
        // The longest prefix whose encoded DATA fits: usually all of it (one encoding), else
        // found by halving (a few). Before, the batch was rebuilt and encoded after every
        // record, which grew with the square of its length.
        let mut fits = |n: usize| self.prefix_fits(&mut events, n, &stream, max);
        let take = if fits(held)? {
            held
        } else {
            if !fits(1)? {
                return Err(reject("spool_record_exceeds_session"));
            }
            let (mut good, mut bad) = (1usize, held);
            while bad - good > 1 {
                let mid = good + (bad - good) / 2;
                if fits(mid)? { good = mid } else { bad = mid }
            }
            good
        };
        events.truncate(take);
        let Some(last) = events.last().map(|e| e.seq) else { return Ok(None) };
        let batch = Data::new(self.device, self.epoch, stream, self.policy.clone(), events).map_err(wire_error)?;
        batch.validate(&limits).map_err(wire_error)?;
        tx.execute("UPDATE uplink_identity SET sent=max(sent,?1) WHERE id=1", [last])?;
        tx.commit()?;
        Ok(Some(batch))
    }
    pub fn acknowledge(&self, ack: &CommitAck) -> Result<(), AgentError> {
        spud_wire::msg::Message::CommitAck(ack.clone()).validate_shape().map_err(wire_error)?;
        let tx = Transaction::new_unchecked(self.db, TransactionBehavior::Immediate)?;
        let (acked, sent): (i64, i64) =
            tx.query_row("SELECT acked,sent FROM uplink_identity WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        if ack.epoch != self.epoch
            || ack.stream != stream()?
            || ack.committed_through < acked
            || ack.committed_through > sent
        {
            return Err(reject("invalid_commit_ack"));
        }
        if ack.committed_through == acked {
            // Nothing newly acknowledged (every HELLO_ACK of an up-to-date agent): no write.
            return Ok(());
        }
        tx.execute("DELETE FROM spool WHERE seq<=?1", [ack.committed_through])?;
        tx.execute("UPDATE uplink_identity SET acked=?1 WHERE id=1", [ack.committed_through])?;
        // Gap rows whose report the manager now holds are no longer needed here.
        crate::state::release_acknowledged_gaps(&tx, ack.committed_through)?;
        tx.commit()?;
        Ok(())
    }
    fn custody_required(&self) -> Result<bool, AgentError> {
        let Some(state_dir) = self.db.path().and_then(|path| std::path::Path::new(path).parent()) else {
            return Ok(false);
        };
        crate::blackbox::box_spool_marked(state_dir)
    }

    pub(crate) fn check_box_transport(
        &self,
        box_supported: bool,
        limits: spud_wire::limits::SessionLimits,
    ) -> Result<(), AgentError> {
        // The support bit covers both enrolled return sources. Pull copies can
        // use the full wire record cap, which also covers custody results and proof.
        let record_bytes = spud_wire::limits::MAX_EVENT_BYTES;
        if (!box_supported
            || limits.event_bytes() < record_bytes
            || limits.batch_bytes() < record_bytes + SINGLE_RECORD_FRAME_ROOM)
            && self.custody_required()?
        {
            return Err(reject("blackbox_clear_transport_required"));
        }
        Ok(())
    }

    /// B-4: take the box's records (sources `blackbox` and `pull`) that the manager does not
    /// hold out of the spool, for a session whose manager did not say it stores them (an older
    /// manager, or a rollback). Called right after HELLO_ACK's commit marks are applied, so
    /// every record above `acked` is one the manager has not stored; the records after a
    /// withdrawn one move down, so the stream stays contiguous, and a gap row follows its
    /// report record. Returns how many were withdrawn (counted in `box_rows_withdrawn`).
    pub fn withdraw_box_rows(&self) -> Result<u64, AgentError> {
        if self.custody_required()? {
            // Returning an error also stops this unsupported session before offer().
            return Err(reject("blackbox_clear_transport_required"));
        }
        let Some(dirty) = &self.box_spool.dirty else { return Ok(0) };
        let mut dirty = dirty.lock().map_err(|_| reject("box_spool_lock"))?;
        if !*dirty {
            return Ok(0);
        }
        let tx = Transaction::new_unchecked(self.db, TransactionBehavior::Immediate)?;
        let acked: i64 = tx.query_row("SELECT acked FROM uplink_identity WHERE id=1", [], |r| r.get(0))?;
        #[cfg(test)]
        self.withdrawal_scans.set(self.withdrawal_scans.get() + 1);
        let gone = tx.execute("DELETE FROM spool WHERE seq>?1 AND source IN ('blackbox','pull')", [acked])?;
        if gone == 0 {
            Self::clear_box_marker(&tx)?;
            tx.commit()?;
            *dirty = false;
            return Ok(0);
        }
        let rest: Vec<i64> = {
            let mut st = tx.prepare("SELECT seq FROM spool WHERE seq>?1 ORDER BY seq")?;
            let rows = st.query_map([acked], |r| r.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        let moves: Vec<(i64, i64)> = rest
            .iter()
            .enumerate()
            .map(|(i, old)| (*old, acked.saturating_add(1).saturating_add(i as i64)))
            .filter(|(old, new)| old != new)
            .collect();
        // Through sequences no record holds (negative), as `order_turn` does.
        for (old, _) in &moves {
            tx.execute("UPDATE spool SET seq=?2 WHERE seq=?1", [*old, -*old])?;
            tx.execute("UPDATE gaps SET report_seq=?2 WHERE report_seq=?1", [*old, -*old])?;
        }
        for (old, new) in &moves {
            tx.execute("UPDATE spool SET seq=?2 WHERE seq=?1", [-*old, *new])?;
            tx.execute("UPDATE gaps SET report_seq=?2 WHERE report_seq=?1", [-*old, *new])?;
        }
        let high = acked.saturating_add(rest.len() as i64);
        // The one place the uplink sequence moves back: the sequences above `acked` were never
        // committed by any manager (the commit marks of this session's HELLO_ACK were applied
        // before this), so the renumbered records take them over. `set_sequence` only advances.
        tx.execute("UPDATE sequences SET value=?1 WHERE name='uplink'", [high])?;
        tx.execute("UPDATE uplink_identity SET sent=min(sent,?1) WHERE id=1", [high])?;
        crate::state::bump(&tx, "box_rows_withdrawn", gone as u64)?;
        Self::clear_box_marker(&tx)?;
        tx.commit()?;
        *dirty = false;
        Ok(gone as u64)
    }

    fn clear_box_marker(db: &Connection) -> Result<(), AgentError> {
        db.execute(
            "INSERT INTO sequences(name,value) VALUES('blackbox_spool_dirty',0)
             ON CONFLICT(name) DO UPDATE SET value=0",
            [],
        )?;
        Ok(())
    }

    /// Scope this turn only from the supervisor's validated source and compare rule.
    pub(crate) fn configure_compare(&mut self, source: &'a crate::supervisor::SourceConfig, rules: &[keep_local::KeepLocalRule]) {
        self.compare_collector = rules.iter().any(|r| keep_local::scoped_source(r, source)).then_some(source.id.as_str());
    }

    /// When W6 and legacy rules coexist, the exact compare predicate takes precedence.
    pub(crate) fn compare_match(&self, event: &AgentEvent) -> Result<bool, AgentError> {
        let Some(collector) = self.compare_collector.filter(|_| keep_local::eligible(event)) else { return Ok(false) };
        Ok(event.to_value()?.get("data").is_some_and(|data| keep_local::matches_net(collector, data)))
    }

    fn checked_tag(&self, event: &AgentEvent, data: &spud_proto::Value) -> Option<Vec<u8>> {
        let limits = self.box_spool.proof_transport.as_ref()?;
        let tagged = keep_local::tag_net(event, data).ok()?;
        let body = record(&tagged).ok()?.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).ok()?;
        limits.carries(body.len()).then_some(body)
    }

    fn admit_inner(&self, batch: &[AgentEvent]) -> Result<Admission, AgentError> {
        let Some(collector) = self.compare_collector else { return self.admit_checkpoint(batch, |_| Ok(())) };
        let result = self.admit_batch::<false, true, true>(batch, true, |_| Ok(()));
        // Added bytes can fill the data lane before a later record in a mixed batch.
        // The first transaction rolled back. Retry all originals atomically.
        let result = match result {
            Err(e) if e.code() == "queue_full" =>
                self.admit_batch::<false, true, true>(batch, false, |_| Ok(())),
            other => other,
        };
        if result.is_err()
            && crate::state::bump(self.db, &format!("w6:{collector}:{}:rejected_batches", keep_local::NET_RULE), 1).is_err()
        { tracing::warn!("keep_local_reject_counter_unavailable"); }
        result
    }

    pub(crate) fn admit_checkpoint(&self, batch: &[AgentEvent], checkpoint: impl FnOnce(&Connection) -> Result<(), AgentError>) -> Result<Admission, AgentError> {
        self.admit_batch::<false, true, false>(batch, false, checkpoint)
    }

    pub(crate) fn admit_custody_result(&self, batch: &[AgentEvent], checkpoint: impl FnOnce(&Connection) -> Result<(), AgentError>) -> Result<Admission, AgentError> {
        self.admit_batch::<true, false, false>(batch, false, checkpoint)
    }

    pub(crate) fn admit_without_reserve(&self, batch: &[AgentEvent], checkpoint: impl FnOnce(&Connection) -> Result<(), AgentError>) -> Result<Admission, AgentError> {
        self.admit_batch::<false, false, false>(batch, false, checkpoint)
    }

    // Compile out custody, reserve and compare work on the existing admission paths.
    fn admit_batch<const EXACT: bool, const CONTROL_RESERVE: bool, const COMPARE: bool>(
        &self, batch: &[AgentEvent], compare_tags: bool,
        checkpoint: impl FnOnce(&Connection) -> Result<(), AgentError>,
    ) -> Result<Admission, AgentError> {
        if batch.len() > 64 {
            return Err(reject("spool_batch_limit"));
        }
        let box_batch = self.box_spool.enabled && {
            #[cfg(test)]
            self.batch_passes.set(self.batch_passes.get() + 1);
            batch.iter().any(|event| matches!(event.source(), crate::event::Source::Blackbox | crate::event::Source::Pull))
        };
        // Serialize marker transitions and boxed admissions across collector and uploader.
        let _box_guard = if box_batch {
            let mut dirty = self.box_spool.dirty.as_ref().ok_or_else(|| reject("box_spool_lock"))?
                .lock().map_err(|_| reject("box_spool_lock"))?;
            if !*dirty {
                crate::state::set_sequence(self.db, "blackbox_spool_dirty", 1)?;
                *dirty = true;
            }
            Some(dirty)
        } else {
            None
        };
        let tx = Transaction::new_unchecked(self.db, TransactionBehavior::Immediate)?;
        let mut out = Admission::default();
        let mut compare = CompareCounts::default();
        // Records admitted with an own time more than five minutes before their collection,
        // and with an own time after it (replaced by the collection time), per source.
        let mut old: std::collections::BTreeMap<&'static str, u64> = Default::default();
        let mut clamped: std::collections::BTreeMap<&'static str, u64> = Default::default();
        // Totals once per transaction (the write lock is held), then kept
        // exact as records are added below.
        let (mut bytes, mut count): (i64, i64) =
            tx.query_row("SELECT coalesce(sum(bytes),0),count(*) FROM spool", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        #[cfg(test)]
        self.batch_passes.set(self.batch_passes.get() + 1);
        for event in batch {
            let existing: Option<Vec<u8>> = tx
                .query_row("SELECT body FROM spool WHERE event_id=?1", [event.id().as_str()], |r| r.get(0))
                .optional()?;
            let original = record(event)?;
            let data = original.body.get("data").ok_or_else(|| reject("spool_integrity"))?;
            let mut body = original.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).map_err(wire_error)?;
            if let Some(existing) = existing {
                let old: EventRecord = spud_proto::from_slice(&existing, &strict::Limits::EVENT)
                    .map_err(|_| reject("spool_integrity"))?;
                let conflict = if EXACT {
                    existing != body
                } else {
                    old.body.get("data") != Some(data) && !same_compare_retry(event, data, &old)
                };
                if conflict { return Err(reject("spool_replay_conflict")); }
                out.duplicates += 1;
                continue;
            }
            if COMPARE && let Some(collector) = self.compare_collector {
                if keep_local::eligible(event) {
                    compare.eligible += 1;
                    if keep_local::matches_net(collector, data) {
                        let tagged = compare_tags.then(|| self.checked_tag(event, data)).flatten();
                        if let Some(tagged) = tagged {
                            body = tagged;
                            compare.tagged += 1;
                        } else {
                            compare.fallback += 1;
                        }
                    }
                }
                let kind = data.get("kind").and_then(spud_proto::Value::as_str);
                let bucket = COMPARE_KINDS.iter().position(|&k| Some(k) == kind).unwrap_or(COMPARE_KINDS.len() - 1);
                if let Some(total) = compare.bytes.get_mut(bucket) {
                    *total = total.saturating_add(body.len() as u64);
                }
            }
            let percent = if CONTROL_RESERVE && event.lane() == Lane::Control {
                100
            } else { 100 - u64::from(self.limits.control_reserve_percent) };
            if (bytes as u64).saturating_add(body.len() as u64) > self.limits.bytes * percent / 100
                || count as u64 + 1 > self.limits.records * percent / 100
            {
                return Err(reject("queue_full"));
            }
            let high =
                crate::state::sequence(&tx, "uplink")?.checked_add(1).ok_or_else(|| reject("sequence_overflow"))?;
            if high > spud_wire::limits::MAX_SEQUENCE as u64 {
                return Err(reject("sequence_overflow"));
            }
            tx.execute(
                "INSERT INTO spool(seq,event_id,source,lane,bytes,body,admitted_ms) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    high as i64,
                    event.id().as_str(),
                    event.source().as_str(),
                    event.lane().as_str(),
                    body.len() as i64,
                    body,
                    // When it was collected (the backlog's age in the health record), not
                    // when it happened.
                    event.collected_ms()
                ],
            )?;
            if event.old() {
                *old.entry(event.source().as_str()).or_default() += 1;
            }
            if event.clamped() {
                *clamped.entry(event.source().as_str()).or_default() += 1;
            }
            crate::state::set_sequence(&tx, "uplink", high)?;
            bytes = bytes.saturating_add(body.len() as i64);
            count = count.saturating_add(1);
            out.accepted += 1;
        }
        for (source, n) in old {
            crate::state::bump(&tx, &format!("collected_old_{source}"), n)?;
        }
        for (source, n) in clamped {
            crate::state::bump(&tx, &format!("time_clamped_{source}"), n)?;
        }
        if COMPARE && let Some(collector) = self.compare_collector {
            compare.save(&tx, collector, &out)?;
        }
        checkpoint(&tx)?;
        tx.commit()?;
        Ok(out)
    }
}
/// Records one source admitted in one collection slice: spool sequences `from..=to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub source: String,
    pub from: i64,
    pub to: i64,
}

/// When a spooled record says it happened: its envelope time (a native journal record's own
/// time, an audit record's own time stamp, otherwise the time of the turn that collected it),
/// never later than its collection (`admitted_ms`).
fn happened_ms(admitted_ms: i64, body: &[u8]) -> i64 {
    spud_proto::from_slice::<EventRecord>(body, &strict::Limits::with_max_bytes(16 * 1024))
        .map_or(admitted_ms, |rec| rec.observed_ms.min(admitted_ms))
}

/// Put what one supervisor turn collected in the order it happened. `runs` are the turn's
/// slices in the order they ran. Each source's records keep their own order (a source's
/// stream is never reordered, whatever its times say); between sources, the record that
/// happened first goes first ([`happened_ms`], the envelope time, so the order and the
/// envelope times agree; equal times: the one admitted first). A k-way merge over the turn's
/// records, so the work is bounded by the turn's record budget, and it is the same set of
/// sequence numbers, given out again. Only records not yet offered (above `sent`) move: a
/// sequence already sent is never given to another record. Runs in the caller's write
/// transaction. Returns the records that moved (0 when they were already in order, the
/// usual case for a turn in which one source had records).
pub fn order_turn(db: &Connection, runs: &[Run]) -> Result<u64, AgentError> {
    use std::{cmp::Reverse, collections::BinaryHeap};
    if runs.iter().all(|r| runs.first().is_some_and(|f| f.source == r.source)) {
        return Ok(0);
    }
    let sent: i64 = db
        .query_row("SELECT sent FROM uplink_identity WHERE id=1", [], |r| r.get(0))
        .optional()?
        .unwrap_or(0);
    // Each source's records in admission order, with their observed times.
    let mut sources: Vec<(&str, Vec<(i64, i64)>)> = Vec::new();
    {
        let mut st = db.prepare_cached(
            "SELECT seq,admitted_ms,body FROM spool WHERE seq BETWEEN ?1 AND ?2 ORDER BY seq",
        )?;
        for run in runs {
            let from = run.from.max(sent.saturating_add(1));
            if from > run.to {
                continue;
            }
            let rows = st.query_map([from, run.to], |r| {
                let body: Vec<u8> = r.get(2)?;
                Ok((r.get::<_, i64>(0)?, happened_ms(r.get(1)?, &body)))
            })?;
            let rows = rows.collect::<Result<Vec<_>, _>>()?;
            if rows.is_empty() {
                continue;
            }
            match sources.iter_mut().find(|(s, _)| *s == run.source) {
                Some((_, list)) => list.extend(rows),
                None => sources.push((run.source.as_str(), rows)),
            }
        }
    }
    if sources.len() < 2 {
        return Ok(0);
    }
    let mut slots: Vec<i64> = sources.iter().flat_map(|(_, l)| l.iter().map(|(seq, _)| *seq)).collect();
    slots.sort_unstable();
    let mut heads = vec![0usize; sources.len()];
    let mut heap = BinaryHeap::new();
    for (g, (_, list)) in sources.iter().enumerate() {
        if let Some((seq, at)) = list.first() {
            heap.push(Reverse((*at, *seq, g)));
        }
    }
    let mut moves: Vec<(i64, i64)> = Vec::new();
    for slot in &slots {
        let Some(Reverse((_, seq, g))) = heap.pop() else { return Err(reject("spool_integrity")) };
        if seq != *slot {
            moves.push((seq, *slot));
        }
        let (Some(head), Some((_, list))) = (heads.get_mut(g), sources.get(g)) else {
            return Err(reject("spool_integrity"));
        };
        *head += 1;
        if let Some((next, at)) = list.get(*head) {
            heap.push(Reverse((*at, *next, g)));
        }
    }
    if moves.is_empty() {
        return Ok(0);
    }
    // Two steps, through sequences no record holds (negative), so no two rows ever share one.
    let mut away = db.prepare_cached("UPDATE spool SET seq=?2 WHERE seq=?1")?;
    for (old, _) in &moves {
        away.execute([*old, -*old])?;
    }
    for (old, new) in &moves {
        away.execute([-*old, *new])?;
    }
    Ok(moves.len() as u64)
}

impl EventSink for SpoolSink<'_> {
    fn admit(&mut self, batch: &[AgentEvent]) -> Result<Admission, SinkError> {
        self.admit_inner(batch)
            .map_err(|e| if e.code() == "queue_full" { SinkError::Full } else { SinkError::Store(e.code()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Route, Source};
    fn ev(n: i64) -> AgentEvent {
        AgentEvent::build(
            Source::Tail,
            Route::Alert,
            n,
            std::collections::BTreeMap::from([("offset".into(), spud_proto::Value::from(n))]),
        )
        .unwrap()
    }
    #[test]
    fn scoped_net_compare_preserves_mixed_spool_occurrences_and_bounds() {
        use crate::supervisor::Config;
        use spud_proto::{Map, Value};
        use spud_wire::limits::SessionLimits;

        let dir = crate::state::testutil::tmpdir();
        let device = DeviceId::from_bytes([1; 32]);
        let policy = spud_proto::digest::sha256_hex(b"fixture");
        let config = format!(r#"
            state_dir = "{}"
            device = "{device}"
            epoch = 1
            policy_digest = "{policy}"
            [[sources]]
            id = "sample"
            kind = "net_conn"
            [[sources]]
            id = "second"
            kind = "net_conn"
            [[keep_local]]
            id = "routine-net-conn"
            compare_collector = "sample"
        "#, dir.path().display());
        let cfg: Config = toml::from_str(&config).unwrap();
        cfg.validate().unwrap();
        for wrong in [config.replace("compare_collector = \"sample\"", "compare_collector = \"absent\""),
            config.replacen("kind = \"net_conn\"", "kind = \"net_conn\"\ndelivery = \"alert_only\"", 1),
            config.replacen("kind = \"net_conn\"", "kind = \"tail\"", 1),
            format!("{config}\nclasses = [\"all\"]"),
        ] {
            assert!(toml::from_str::<Config>(&wrong).unwrap().validate_global().is_err());
        }
        let make = |source, route, collector: &str, kind: &str, n: i64, padding: usize| {
            AgentEvent::build_at(source, route, Some(1_001), 1_000, Map::from([
                ("collector_id".into(), Value::from(collector)), ("kind".into(), Value::from(kind)),
                ("n".into(), Value::from(n)), ("padding".into(), Value::from("x".repeat(padding))),
            ])).unwrap()
        };
        let tuple = |n, padding| make(Source::Net, Route::RetainOnly, "sample", "net_conn_new", n, padding);
        let active = &cfg.sources[0];
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let mut spool = SpoolSink::new(&db, device, 1, policy, Limits::default()).unwrap();
        spool.box_spool.proof_transport = Some(Default::default());
        let wire = |e: &AgentEvent| record(e).unwrap().canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).unwrap();
        let off = tuple(0, 0);
        spool.configure_compare(active, &[]);
        assert_eq!(spool.admit(std::slice::from_ref(&off)).unwrap().accepted, 1);
        spool.configure_compare(&cfg.sources[1], &cfg.keep_local);
        // Data claims the selected collector even on this other collector's turn.
        let outside = tuple(1, 0);
        spool.admit(std::slice::from_ref(&outside)).unwrap();
        spool.configure_compare(active, &cfg.keep_local);
        let no_ack = tuple(2, 0);
        spool.admit(std::slice::from_ref(&no_ack)).unwrap();
        let near = tuple(9, 400);
        let limits = SessionLimits { max_event_bytes: wire(&near).len() as i64, ..Default::default() };
        spool.establish_proof_transport(limits);
        let mixed = [
            tuple(3, 0),
            make(Source::Net, Route::Alert, "sample", "net_conn_new", 4, 0),
            make(Source::Health, Route::RetainOnly, "sample", "net_conn_new", 5, 0),
            make(Source::Journal, Route::RetainOnly, "sample", "net_conn_new", 6, 0),
            make(Source::Net, Route::RetainOnly, "second", "net_conn_new", 7, 0),
            make(Source::Net, Route::RetainOnly, "sample", "net_listener_gone", 8, 0),
            near,
        ];
        assert_eq!(spool.admit(&mixed).unwrap().accepted, mixed.len());
        assert_eq!(spool.admit(&mixed).unwrap().duplicates, mixed.len());
        assert_eq!(spool.admit(std::slice::from_ref(&off)).unwrap().duplicates, 1);
        spool.configure_compare(active, &[]);
        assert_eq!(spool.admit(&mixed[..1]).unwrap().duplicates, 1);
        let expected = [&off, &outside, &no_ack].into_iter().chain(mixed.iter()).collect::<Vec<_>>();
        let batch = spool.offer(limits).unwrap().unwrap();
        assert_eq!(batch.events.len(), expected.len());
        for (index, (item, original)) in batch.events.iter().zip(expected.iter()).enumerate() {
            assert_eq!(item.seq, index as i64 + 1);
            if index == 3 {
                let tagged = keep_local::tag_net(original, original.to_value().unwrap().get("data").unwrap()).unwrap();
                assert_ne!(tagged.id(), original.id());
                assert_eq!(item.record.cursor.as_deref(), Some(tagged.id().as_str()));
                assert!(tagged.clamped());
                assert_eq!(item.record.canonical_bytes(limits.event_bytes()).unwrap(), wire(&tagged));
            } else {
                assert_eq!(item.record.canonical_bytes(limits.event_bytes()).unwrap(), wire(original));
            }
        }
        let count = |name| crate::state::counter(&db, &format!("w6:sample:routine-net-conn:{name}")).unwrap();
        assert_eq!((count("admitted"), count("eligible"), count("matched")), (8, 5, 3));
        assert_eq!((count("tagged"), count("fallback"), count("unmatched"), count("retries")), (1, 2, 5, 8));
        assert_eq!(crate::state::counter(&db, "time_clamped_net").unwrap(), 8);
        spool.configure_compare(active, &cfg.keep_local);
        let pending = [tuple(10, 0), tuple(11, 0)];
        let used: i64 = db.query_row("SELECT sum(bytes) FROM spool", [], |r| r.get(0)).unwrap();
        let needed = u64::try_from(used).unwrap() + pending.iter().map(|row| wire(row).len() as u64).sum::<u64>();
        // With a 50% reserve the data lane has exactly room for these two originals.
        spool.limits.control_reserve_percent = 50;
        spool.limits.bytes = (needed - 1) * 2;
        assert_eq!(spool.admit(&pending), Err(SinkError::Full));
        assert_eq!(crate::state::sequence(&db, "uplink").unwrap(), 10);
        assert_eq!(count("admitted"), 8);
        spool.limits.bytes = needed * 2;
        assert_eq!(spool.admit(&pending).unwrap().accepted, 2);
        let offered = spool.offer(limits).unwrap().unwrap();
        for (item, original) in offered.events[10..].iter().zip(&pending) {
            assert_eq!(item.record.canonical_bytes(limits.event_bytes()).unwrap(), wire(original));
        }
        assert_eq!(crate::state::sequence(&db, "uplink").unwrap(), 12);
        assert_eq!((count("fallback"), count("rejected_batches")), (4, 1));
    }

    #[test]
    fn durable_replay_ack_bounds_and_sequences_survive_reopen() {
        let dir = crate::state::testutil::tmpdir();
        let device = DeviceId::from_bytes([1; 32]);
        let policy = spud_proto::digest::sha256_hex(b"policy");
        {
            let db = crate::state::open_state(dir.path(), 1).unwrap();
            let mut spool = SpoolSink::new(&db, device, 1, policy.clone(), Limits::default()).unwrap();
            assert_eq!(spool.admit(&[ev(1), ev(2)]).unwrap().accepted, 2);
            assert_eq!(spool.admit(&[ev(1)]).unwrap().duplicates, 1);
            let batch = spool.offer(Default::default()).unwrap().unwrap();
            assert_eq!(batch.first_seq, 1);
            let mut ack =
                CommitAck { stream: stream().unwrap(), epoch: 1, committed_through: 3, accepted: 2, duplicates: 0 };
            assert!(spool.acknowledge(&ack).is_err());
            ack.committed_through = 2;
            spool.acknowledge(&ack).unwrap();
            assert!(spool.offer(Default::default()).unwrap().is_none());
        }
        let db = crate::state::open_state(dir.path(), 2).unwrap();
        let mut spool = SpoolSink::new(&db, device, 1, policy, Limits::default()).unwrap();
        spool.admit(&[ev(3)]).unwrap();
        assert_eq!(spool.offer(Default::default()).unwrap().unwrap().first_seq, 3);
    }
    #[test]
    fn full_batch_rolls_back_without_consuming_sequences() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let mut spool = SpoolSink::new(
            &db,
            DeviceId::from_bytes([1; 32]),
            1,
            spud_proto::digest::sha256_hex(b"p"),
            Limits { records: 2, ..Limits::default() },
        )
        .unwrap();
        assert_eq!(spool.admit(&[ev(1), ev(2)]).unwrap_err(), SinkError::Full);
        assert_eq!(crate::state::sequence(&db, "uplink").unwrap(), 0);
        assert!(spool.offer(Default::default()).unwrap().is_none());
    }
    #[test]
    fn box_marker_survives_interruption_before_the_first_row_is_committed() {
        fn open_spool(db: &Connection) -> SpoolSink<'_> {
            SpoolSink::with_box_spool(db, DeviceId::from_bytes([1; 32]), 1, spud_proto::digest::sha256_hex(b"p"), Limits::default(), BoxSpool::load(db, Some(true)).unwrap())
                .unwrap()
        }
        for resume_admission in [false, true] {
            let dir = crate::state::testutil::tmpdir();
            let boxed = AgentEvent::build(Source::Blackbox, Route::RetainOnly, 1, Default::default()).unwrap();
            {
                let db = crate::state::open_state(dir.path(), 1).unwrap();
                let mut spool = open_spool(&db);
                db.execute_batch(
                    "CREATE TEMP TRIGGER interrupt_box_admission BEFORE INSERT ON spool
                     BEGIN SELECT RAISE(ABORT,'fixture_interrupted'); END;",
                ).unwrap();
                assert!(spool.admit(std::slice::from_ref(&boxed)).is_err());
            }
            let db = crate::state::open_state(dir.path(), 2).unwrap();
            let mut spool = open_spool(&db);
            assert_eq!(crate::state::sequence(&db, "blackbox_spool_dirty").unwrap(), 1);
            assert_eq!(crate::state::sequence(&db, "uplink").unwrap(), 0);
            assert!(spool.offer(Default::default()).unwrap().is_none());

            if resume_admission {
                assert_eq!(spool.admit(std::slice::from_ref(&boxed)).unwrap().accepted, 1);
            }
            assert_eq!(spool.withdraw_box_rows().unwrap(), u64::from(resume_admission));
            assert_eq!(spool.withdrawal_scans.get(), 1);
            assert_eq!(crate::state::sequence(&db, "blackbox_spool_dirty").unwrap(), 0);
            assert_eq!(spool.withdraw_box_rows().unwrap(), 0);
            assert_eq!(spool.withdrawal_scans.get(), 1);

            // A later supporting session can record again, even after the clean marker.
            assert_eq!(spool.admit(std::slice::from_ref(&boxed)).unwrap().accepted, 1);
            assert_eq!(spool.withdraw_box_rows().unwrap(), 1);
        }
    }

    /// B-4: a session whose manager does not store box records withdraws the queued ones above
    /// the acknowledged point; what follows is renumbered so the stream stays contiguous (a
    /// gap row keeps pointing at its own record), the uplink sequence follows, and a spool
    /// without box rows is not written at all.
    #[test]
    fn withdrawn_box_rows_leave_a_contiguous_stream() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let mut spool =
            SpoolSink::with_box_spool(&db, DeviceId::from_bytes([1; 32]), 1, spud_proto::digest::sha256_hex(b"p"), Limits::default(), BoxSpool::load(&db, Some(true)).unwrap())
                .unwrap();
        let boxed = |n: i64, src: Source| {
            AgentEvent::build(
                src,
                Route::RetainOnly,
                n,
                std::collections::BTreeMap::from([("n".into(), spud_proto::Value::from(n))]),
            )
            .unwrap()
        };
        // Nothing of the box: a read, no write.
        spool.admit(&[ev(1)]).unwrap();
        let changes = db.total_changes();
        assert_eq!(spool.withdraw_box_rows().unwrap(), 0);
        assert_eq!(db.total_changes(), changes);
        // seq 1 ordinary and 2 box, both acknowledged (and so gone), then 3 ordinary, 4 box, 5 ordinary,
        // 6 copy, 7 ordinary; a gap row reported as seq 7.
        spool.admit(&[boxed(2, Source::Blackbox)]).unwrap();
        let ack = CommitAck { stream: stream().unwrap(), epoch: 1, committed_through: 2, accepted: 2, duplicates: 0 };
        spool.offer(Default::default()).unwrap().unwrap();
        spool.acknowledge(&ack).unwrap();
        spool.admit(&[ev(3), boxed(4, Source::Blackbox), ev(5), boxed(6, Source::Pull), ev(7)]).unwrap();
        crate::state::record_gap(&db, "tail", "fixture", "rotated", (None, None, None), (None, None), (None, None), 1)
            .unwrap();
        db.execute("UPDATE gaps SET report_seq=7", []).unwrap();
        assert_eq!(spool.withdraw_box_rows().unwrap(), 2);
        assert_eq!(spool.withdrawal_scans.get(), 1);
        assert_eq!(crate::state::sequence(&db, "blackbox_spool_dirty").unwrap(), 0);
        let rows: Vec<(i64, String)> = {
            let mut st = db.prepare("SELECT seq,source FROM spool ORDER BY seq").unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
        };
        let want: Vec<(i64, String)> =
            [(3, "tail"), (4, "tail"), (5, "tail")].iter().map(|(n, s)| (*n, (*s).to_owned())).collect();
        assert_eq!(rows, want, "the rest follow on from the acknowledged point");
        let offsets: Vec<i64> = {
            let mut st = db.prepare("SELECT body FROM spool WHERE seq>2 ORDER BY seq").unwrap();
            st.query_map([], |r| r.get::<_, Vec<u8>>(0))
                .unwrap()
                .map(|b| {
                    let v = spud_proto::strict::parse(&b.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
                    v.get("body").unwrap().get("data").unwrap().get("offset").unwrap().as_i64().unwrap()
                })
                .collect()
        };
        assert_eq!(offsets, [3, 5, 7], "the order is kept");
        let report: i64 = db.query_row("SELECT report_seq FROM gaps", [], |r| r.get(0)).unwrap();
        assert_eq!(report, 5, "the gap row follows its record");
        assert_eq!(crate::state::sequence(&db, "uplink").unwrap(), 5);
        assert_eq!(crate::state::counter(&db, "box_rows_withdrawn").unwrap(), 2);
        let batch = spool.offer(Default::default()).unwrap().unwrap();
        assert_eq!((batch.first_seq, batch.events.len()), (3, 3));
        spool.admit(&[ev(8)]).unwrap();
        let next: i64 = db.query_row("SELECT max(seq) FROM spool", [], |r| r.get(0)).unwrap();
        assert_eq!(next, 6, "the next admission follows on");
    }
}

#[cfg(test)]
mod order_tests {
    use super::*;
    use crate::event::{Route, Source};
    fn journal(n: i64, realtime_ms: i64, observed: i64) -> AgentEvent {
        let data = std::collections::BTreeMap::from([
            ("n".to_owned(), spud_proto::Value::from(n)),
            ("realtime_us".to_owned(), spud_proto::Value::from(realtime_ms * 1000)),
        ]);
        AgentEvent::build_at(Source::Journal, Route::RetainOnly, Some(realtime_ms), observed, data).unwrap()
    }
    fn audit(n: i64, observed: i64) -> AgentEvent {
        let data = std::collections::BTreeMap::from([("n".to_owned(), spud_proto::Value::from(n))]);
        AgentEvent::build(Source::Audit, Route::RetainOnly, observed, data).unwrap()
    }
    fn order(db: &Connection) -> Vec<(String, i64)> {
        let mut st = db.prepare("SELECT source,body FROM spool ORDER BY seq").unwrap();
        st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .unwrap()
            .map(|r| {
                let (source, body) = r.unwrap();
                let rec: EventRecord = spud_proto::from_slice(&body, &strict::Limits::EVENT).unwrap();
                (source, rec.body.get("data").unwrap().get("n").unwrap().as_i64().unwrap())
            })
            .collect()
    }

    /// An audit burst read first and journal lines that happened before it leave in the order
    /// they happened; each source keeps its own order even where its times go backwards; a
    /// record already offered keeps its sequence; the same sequences are given out again.
    #[test]
    fn a_turn_leaves_in_the_order_it_happened_and_each_source_keeps_its_own() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let mut spool =
            SpoolSink::new(&db, DeviceId::from_bytes([5; 32]), 1, spud_proto::digest::sha256_hex(b"p"), Limits::default())
                .unwrap();
        let now = 10_000;
        // Turn one: the audit slice (three records, stamped with the turn), then the journal
        // slice: lines that happened 3 s and 1 s before, then 1.5 s and 2 s before (times going
        // backwards: the journal's own order is kept).
        spool.admit(&[audit(1, now), audit(2, now), audit(3, now)]).unwrap();
        spool.admit(&[journal(1, now - 3000, now), journal(2, now - 1000, now)]).unwrap();
        spool.admit(&[journal(3, now - 1500, now), journal(4, now - 2000, now)]).unwrap();
        let runs = vec![
            Run { source: "a".into(), from: 1, to: 3 },
            Run { source: "j".into(), from: 4, to: 5 },
            Run { source: "j".into(), from: 6, to: 7 },
        ];
        let moved = order_turn(&db, &runs).unwrap();
        let a = |n| ("audit".to_owned(), n);
        let j = |n| ("journal".to_owned(), n);
        assert_eq!(order(&db), [j(1), j(2), j(3), j(4), a(1), a(2), a(3)]);
        assert_eq!(moved, 7);
        // Already in order (each source's records one after the other in time): nothing moves.
        let in_order = vec![Run { source: "j".into(), from: 1, to: 4 }, Run { source: "a".into(), from: 5, to: 7 }];
        assert_eq!(order_turn(&db, &in_order).unwrap(), 0);
        let seqs: Vec<i64> = db.prepare("SELECT seq FROM spool ORDER BY seq").unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        assert_eq!(seqs, [1, 2, 3, 4, 5, 6, 7]);
        // Turn two: the first two records were offered before the turn's bookkeeping. They keep
        // their sequences; the rest is ordered after them.
        spool.admit(&[audit(4, now + 1000), audit(5, now + 1000)]).unwrap();
        // A journal clock ahead of the reader counts as the time it was read: after the audit.
        spool.admit(&[journal(5, now + 9000, now + 1000)]).unwrap();
        db.execute("UPDATE uplink_identity SET sent=9", []).unwrap();
        let runs = vec![Run { source: "a".into(), from: 8, to: 9 }, Run { source: "j".into(), from: 10, to: 10 }];
        assert_eq!(order_turn(&db, &runs).unwrap(), 0, "only one source has records not yet offered");
        assert_eq!(order(&db)[7..], [a(4), a(5), j(5)]);
        // A single source never moves.
        assert_eq!(order_turn(&db, &runs[..1]).unwrap(), 0);
    }
}

#[cfg(test)]
mod offer_size_tests {
    use super::*;
    use crate::event::{Route, Source};

    /// The batch is the longest prefix of the spool whose encoded DATA fits the byte limit:
    /// the same batch the old record-by-record encoding chose, for every limit tried.
    #[test]
    fn offer_takes_the_longest_prefix_that_fits() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let mut spool =
            SpoolSink::new(&db, DeviceId::from_bytes([2; 32]), 1, spud_proto::digest::sha256_hex(b"p"), Limits::default())
                .unwrap();
        let events: Vec<AgentEvent> = (1..=40)
            .map(|n| {
                let pad = "x".repeat(usize::try_from(n * 37 % 900).unwrap());
                let data = std::collections::BTreeMap::from([
                    ("n".to_owned(), spud_proto::Value::from(n)),
                    ("pad".to_owned(), spud_proto::Value::from(pad)),
                ]);
                AgentEvent::build(Source::Tail, Route::RetainOnly, n, data).unwrap()
            })
            .collect();
        spool.admit(&events).unwrap();
        let all = spool.offer(Default::default()).unwrap().unwrap();
        assert_eq!(all.events.len(), 40);
        for max in [17_000i64, 20_000, 24_321, 30_000] {
            let limits = spud_wire::limits::SessionLimits { max_batch_bytes: max, ..Default::default() };
            let batch = spool.offer(limits).unwrap().unwrap();
            let fits = |n: usize| {
                let d = Data::new(batch.device, 1, batch.stream.clone(), batch.policy_digest.clone(), all.events[..n].to_vec())
                    .unwrap();
                spud_wire::msg::Message::Data(d).encode().unwrap().len() <= max as usize
            };
            let n = batch.events.len();
            assert_eq!(batch.events, all.events[..n]);
            assert!(fits(n) && (n == 40 || !fits(n + 1)), "max {max}: {n} records");
        }
    }

    /// Measuring a batch lends its records out and takes the same ones back, in order: none
    /// is copied, whatever prefix is asked about.
    #[test]
    fn measuring_a_batch_copies_no_record() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let sink =
            SpoolSink::new(&db, DeviceId::from_bytes([2; 32]), 1, spud_proto::digest::sha256_hex(b"p"), Limits::default())
                .unwrap();
        let mut events: Vec<WireEvent> =
            (1..=8).map(|n| WireEvent::new(n, record(&sized_event(Source::Tail, n, 100)).unwrap()).unwrap()).collect();
        let same = events.clone();
        let at = |events: &[WireEvent]| -> Vec<*const u8> { events.iter().map(|e| e.record.source.as_ptr()).collect() };
        let held = at(&events);
        let stream = stream().unwrap();
        let mut sizes = Vec::new();
        for n in 1..=8usize {
            let data = Data::new(sink.device, 1, stream.clone(), sink.policy.clone(), same[..n].to_vec()).unwrap();
            sizes.push(spud_wire::msg::Message::Data(data).encode().unwrap().len());
        }
        for n in [8usize, 1, 4, 7] {
            let size = sizes[n - 1];
            assert!(sink.prefix_fits(&mut events, n, &stream, size).unwrap());
            assert!(!sink.prefix_fits(&mut events, n, &stream, size - 1).unwrap());
            assert_eq!(events, same);
            assert_eq!(at(&events), held, "the records themselves, not copies");
        }
    }

    fn sized_event(source: Source, n: i64, padding: usize) -> AgentEvent {
        let mut data = spud_proto::Map::from([("n".into(), n.into())]);
        let pad = spud_proto::Value::from("x".repeat(padding));
        if source == Source::Blackbox {
            data.insert("proof".into(), spud_proto::Value::Object(spud_proto::Map::from([("pad".into(), pad)])));
        } else {
            data.insert("pad".into(), pad);
        }
        AgentEvent::build(source, Route::RetainOnly, n, data).unwrap()
    }

    #[test]
    fn offer_over_codec_ceiling_exports_the_older_ordinary_prefix() {
        use spud_wire::msg::Message;
        for source in [Source::Blackbox, Source::Tail] {
            let dir = crate::state::testutil::tmpdir();
            let db = crate::state::open_state(dir.path(), 1).unwrap();
            let mut sink = SpoolSink::with_box_spool(
                &db, DeviceId::from_bytes([2; 32]), 1, spud_proto::digest::sha256_hex(b"p"),
                Limits::default(), BoxSpool::load(&db, Some(true)).unwrap(),
            ).unwrap();
            let deferred: Vec<_> = (17..=24).map(|n| sized_event(source, n, 3_200)).collect();
            let ordinary: Vec<_> = (1..=16).map(|n| sized_event(Source::Tail, n, 15_700 + n as usize % 3 * 80)).collect();
            sink.admit(&ordinary).unwrap();
            if source == Source::Blackbox {
                sink.admit_proof(&deferred, |_| Ok(())).unwrap();
            } else {
                sink.admit(&deferred).unwrap();
            }
            let as_batch = |events| Data::new(sink.device, sink.epoch, stream().unwrap(), sink.policy.clone(), events).unwrap();
            let all: Vec<_> = ordinary.iter().chain(&deferred).enumerate().map(|(i, event)| {
                WireEvent::new(i as i64 + 1, record(event).unwrap()).unwrap()
            }).collect();
            let limits = spud_wire::limits::SessionLimits::PROTOCOL_MAX;
            assert_eq!(Message::Data(as_batch(all.clone())).encode().unwrap_err().code(), "v2_too_large");
            let prefix = sink.offer(limits).unwrap().unwrap();
            assert!(!prefix.events.is_empty());
            assert!(prefix.events.len() < ordinary.len());
            assert_eq!(prefix.events, all[..prefix.events.len()]);
            assert!(Message::Data(prefix.clone()).encode().unwrap().len() <= limits.batch_bytes());
            assert!(Message::Data(as_batch(all[..=prefix.events.len()].to_vec())).encode().unwrap().len() > limits.batch_bytes());
        }
    }

    #[test]
    fn proof_backlog_caps_bound_ordinary_admission_and_leave_control_room() {
        for (padding, record_limit) in [(3_350, 16_384), (100, 256)] {
            let fill = |with_proof| {
                let dir = crate::state::testutil::tmpdir();
                let db = crate::state::open_state(dir.path(), 1).unwrap();
                let limits = Limits { bytes: crate::supervisor::SPOOL_BYTES_MIN, records: record_limit, control_reserve_percent: 10 };
                let mut sink = SpoolSink::with_box_spool(
                    &db, DeviceId::from_bytes([2; 32]), 1, spud_proto::digest::sha256_hex(b"p"),
                    limits, BoxSpool::load(&db, Some(true)).unwrap(),
                ).unwrap();
                let mut proof_rows = 0;
                let mut proof_bytes = 0;
                if with_proof {
                    loop {
                        let event = sized_event(Source::Blackbox, proof_rows + 1, padding);
                        let len = record(&event).unwrap().canonical_bytes(PROOF_RECORD_BYTES).unwrap().len() as u64;
                        match sink.admit_proof(&[event], |_| Ok(())) {
                            Ok(()) => {
                                proof_rows += 1;
                                proof_bytes += len;
                            }
                            Err(e) => {
                                assert_eq!(e.code(), "queue_full");
                                assert!(proof_bytes + len > PROOF_BACKLOG_BYTES || proof_rows as u64 == PROOF_BACKLOG_ROWS);
                                break;
                            }
                        }
                        assert!(proof_rows as u64 <= PROOF_BACKLOG_ROWS);
                    }
                    assert!(proof_rows > 0);
                    if padding == 100 {
                        assert_eq!(proof_rows as u64, PROOF_BACKLOG_ROWS);
                    } else {
                        assert!((proof_rows as u64) < PROOF_BACKLOG_ROWS);
                    }
                }
                let mut accepted = 0;
                let mut accepted_bytes = 0;
                loop {
                    let event = sized_event(Source::Tail, accepted + 1, 2_000);
                    let len = record(&event).unwrap().canonical_bytes(PROOF_RECORD_BYTES).unwrap().len() as u64;
                    match sink.admit_inner(&[event]) {
                        Ok(_) => {
                            accepted += 1;
                            accepted_bytes += len;
                        }
                        Err(e) => {
                            assert_eq!(e.code(), "queue_full");
                            // Admission granularity is one complete ordinary row.
                            break;
                        }
                    }
                }
                for (source, n) in [(Source::Gap, 1), (Source::Health, 1), (Source::Health, 2)] {
                    assert_eq!(sink.admit(&[sized_event(source, n, 0)]).unwrap().accepted, 1);
                }
                (accepted, accepted_bytes, proof_rows, proof_bytes)
            };
            let (ordinary, ordinary_bytes, _, _) = fill(false);
            let (shared, shared_bytes, proof_rows, proof_bytes) = fill(true);
            assert!(shared < ordinary);
            if padding == 100 {
                assert_eq!(ordinary - shared, proof_rows);
            } else {
                assert!(ordinary_bytes - shared_bytes <= PROOF_BACKLOG_BYTES);
                assert!(proof_bytes <= PROOF_BACKLOG_BYTES);
            }
        }
    }

}

#[cfg(test)]
mod pull_version_tests {
    use super::*;
    use crate::event::{Route, Source};

    #[test]
    fn hello_with_versions_and_fill_percent_track_policy_and_usage() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let mut spool = SpoolSink::new(
            &db,
            DeviceId::from_bytes([7; 32]),
            1,
            spud_proto::digest::sha256_hex(b"p"),
            Limits { bytes: 4 * 1024 * 1024, records: 100, control_reserve_percent: 10 },
        )
        .unwrap();
        assert_eq!(spool.hello("boot-1", 1, Default::default()).unwrap().versions, vec![1, 2]);
        assert_eq!(
            spool.hello_with_versions("boot-1", 1, Default::default(), true).unwrap().versions,
            vec![1, 2, spud_wire::limits::PULL_VERSION]
        );
        assert_eq!(spool.fill_percent().unwrap(), 0);
        let events: Vec<AgentEvent> = (0..45)
            .map(|n| {
                let data = std::collections::BTreeMap::from([("n".to_owned(), spud_proto::Value::from(n))]);
                AgentEvent::build(Source::Tail, Route::RetainOnly, n + 1, data).unwrap()
            })
            .collect();
        spool.admit(&events).unwrap();
        assert_eq!(spool.fill_percent().unwrap(), 50);
    }
}
