//! Offline-only durable detector adapter. The WorkQueue Db remains the single store.
//! Every accepted detector input, finding update and checkpoint shares one transaction.
//! No wire identity adapter or global model/page scheduler is supplied here.
//! In the gateway store, records that have left keep tombstones for each device's newest
//! `DRAINED_WINDOW` (1024) sequences only (see `DRAIN_DDL`); a resend from further back is refused.
use crate::{
    Error, Result, object,
    runtime::{DetectionReview, Manager},
};
use serde::{Deserialize, Serialize};
use spud_detect::{Config, Delivery, Detector, Event, Evidence, EvidenceAdmission, EvidenceSink, Id, Peer};
use spud_proto::{Map, Value};
use spud_store::{
    Db,
    rusqlite::{Connection, OptionalExtension, params},
};

pub const MAX_DURABLE_EVIDENCE: u64 = 1000;
/// Waiting records that are not health records, at most: the rest of the room is kept for
/// health records.
pub(crate) const ORDINARY_RECORDS: i64 = 900;
/// Waiting records every source of a device is kept room for (when the device's allowance has
/// that much), so one source cannot crowd out the device's others. A source below this is never
/// held back by the per-source share; the device's and the store's other bounds still apply.
pub(crate) const SOURCE_FLOOR: i64 = 8;

/// Waiting records one source of a device may have, at most: a share of the device's own
/// allowance (`allowance`, the most the device may ever have waiting). Every other source of the
/// device that has waiting records, but fewer than [`SOURCE_FLOOR`], is kept its floor; the rest
/// is split equally between this source and the other sources that hold a floor or more. One
/// source alone (the others having nothing waiting) may therefore use the whole allowance; two
/// bursting sources of one device split it. Never less than this source's own floor. `counts`
/// holds each source's waiting records now (sources with none are not in it).
pub(crate) fn source_share(
    allowance: i64,
    source: &str,
    counts: &std::collections::BTreeMap<String, i64>,
) -> i64 {
    let floor = SOURCE_FLOOR.min(allowance.max(1));
    let (mut held, mut busy) = (0i64, 1i64);
    for (other, have) in counts {
        if other == source || other == "health" || *have <= 0 {
            continue;
        }
        if *have >= floor {
            busy += 1;
        } else {
            held += floor - *have;
        }
    }
    (allowance.saturating_sub(held) / busy).max(floor)
}
pub const MAX_EVIDENCE_BYTES: usize = 2048;
pub const MAX_CHECKPOINT_BYTES: usize = spud_detect::MAX_SNAPSHOT_BYTES + 65536;
const SCHEMA: &str = "spudguard.durable-offline-detection.v2";
pub(crate) const DDL: &str = "CREATE TABLE manager_wire_failures(code TEXT PRIMARY KEY,count INTEGER NOT NULL);
CREATE TABLE manager_wire_origin(id INTEGER PRIMARY KEY CHECK(id=1),schema TEXT NOT NULL);
INSERT INTO manager_wire_origin VALUES(1,'spudguard.manager-wire.v1');
CREATE TABLE manager_wire_peers(device TEXT PRIMARY KEY,binding BLOB NOT NULL,detector_id TEXT NOT NULL UNIQUE);
CREATE TABLE manager_wire_records(device TEXT NOT NULL,epoch INTEGER NOT NULL,seq INTEGER NOT NULL,event_id TEXT NOT NULL,source TEXT NOT NULL,body BLOB NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(device,epoch,seq),UNIQUE(device,event_id));
CREATE TABLE manager_wire_cursors(device TEXT PRIMARY KEY,epoch INTEGER NOT NULL,seq INTEGER NOT NULL);
CREATE TABLE manager_wire_health(device TEXT PRIMARY KEY,records INTEGER NOT NULL,through_seq INTEGER NOT NULL,live_verified INTEGER NOT NULL CHECK(live_verified=0));
CREATE TABLE detection_checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, body BLOB NOT NULL, digest TEXT NOT NULL);
CREATE TABLE detection_evidence(id TEXT PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, body BLOB NOT NULL, digest TEXT NOT NULL);
CREATE TABLE detection_findings(id TEXT PRIMARY KEY, body BLOB NOT NULL, digest TEXT NOT NULL);
CREATE TABLE detection_refusals(code TEXT PRIMARY KEY, count INTEGER NOT NULL, first_digest TEXT NOT NULL, last_digest TEXT NOT NULL);
CREATE TABLE detection_failures(code TEXT PRIMARY KEY, count INTEGER NOT NULL);
CREATE TABLE detection_origin(id INTEGER PRIMARY KEY CHECK(id=1), schema TEXT NOT NULL);
INSERT INTO detection_origin VALUES(1,'spudguard.durable-offline-detection.v2');";

fn reject(code: &'static str) -> Error {
    Error::new(code)
}
fn detected(e: spud_detect::Error) -> Error {
    reject(e.code())
}
fn digest(bytes: &[u8]) -> String {
    spud_proto::digest::sha256_hex(bytes).as_str().to_owned()
}
fn encode<T: Serialize>(data: &T) -> Result<Vec<u8>> {
    spud_proto::canonical::to_vec_serialize(data).map_err(|_| reject("detection_encode_failed"))
}
fn build() -> String {
    digest(
        [
            include_str!("durable.rs"),
            include_str!("runtime.rs"),
            include_str!("lib.rs"),
            include_str!("gateway.rs"),
            include_str!("projection.rs"),
            env!("CARGO_PKG_VERSION"),
            &spud_detect::build_digest(),
        ]
        .concat()
        .as_bytes(),
    )
}
fn policy(config: &Config) -> Result<String> {
    Ok(digest(&encode(config)?))
}
/// The policy digest a build before `sg-privilege-denied-v1` (seven rules) wrote for the same
/// settings, when it could have written them (see `Config::legacy_canonical_bytes`).
fn legacy_policy(config: &Config) -> Result<Option<String>> {
    Ok(config.legacy_canonical_bytes().map_err(detected)?.map(|bytes| digest(&bytes)))
}

/// Only local test/parent code can explicitly construct this capability. This is
/// simulated trusted enrollment, NOT endpoint authentication and never a JSON type.
pub struct SimulatedEnrollment {
    device: Id,
    stream: u16,
    enrollment: Id,
    epoch: u64,
    boot: Id,
}
impl SimulatedEnrollment {
    pub fn trusted_local_test(device: Id, stream: u16, enrollment: Id, epoch: u64, boot: Id) -> Self {
        Self { device, stream, enrollment, epoch, boot }
    }
}
#[derive(Clone, Copy)]
pub struct OfflinePeer {
    peer: Peer,
}
/// The real boot/clock attestation adapter is pending. Uncertain readings freeze
/// quota time permanently for this state; changing boot cannot earn new budget.
#[derive(Clone, Copy)]
pub struct OfflineClock {
    reading: Option<(Id, u64)>,
}
impl OfflineClock {
    pub fn trusted_simulated(boot: Id, seconds: u64) -> Self {
        Self { reading: Some((boot, seconds)) }
    }
    pub fn uncertain() -> Self {
        Self { reading: None }
    }
}
/// Native proof and delivery are adapter inputs, absent from the strict wire JSON.
/// This capability explicitly retains test provenance; it is never a live proof.
#[derive(Clone, Copy)]
pub struct SimulatedContext {
    delivery: Delivery,
    native_verified: bool,
}
impl SimulatedContext {
    pub fn trusted_local_test(delivery: Delivery, native_verified: bool) -> Self {
        Self { delivery, native_verified }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: String,
    build: String,
    policy: String,
    detector: Value,
    clock_boot: Option<Id>,
    clock_tick: u64,
    clock_uncertain: bool,
    evidence_count: u64,
    evidence_chain: String,
    refusals: u64,
    restarts: u64,
    wire_count: u64,
    wire_chain: String,
    wire_bindings: String,
    /// Gateway store only. Absent (and not encoded) until the first record leaves the store,
    /// so offline and shadow checkpoints keep their exact bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wire_drain: Option<WireDrain>,
}
/// Where the integrity chains restart after records have left the gateway store. The
/// bases are the chain values just after the last drained row, so `wire_chain` and
/// `evidence_chain` still cover the whole history.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDrain {
    drained: u64,
    wire_base: String,
    evidence_base: String,
}
/// Tables of the gateway store only. Created by [`Manager::enable_wire_drain`].
///
/// `manager_wire_drained_through` holds, per device, the epoch and sequence of the last record
/// that left the store and how many have; it is never pruned. `manager_wire_drained` holds a
/// tombstone (digest and event id) of each drained record of the newest [`DRAINED_WINDOW`]
/// sequences of each device: a record sent again inside that window is acknowledged as a
/// duplicate when its body is the same and refused (`wire_replay_conflict`) when it differs, and
/// an event id reused inside it is refused. Older tombstones, and every tombstone of an older
/// epoch of the device, are deleted by the drain that makes them old, at most
/// [`PRUNE_PER_DRAIN`] in one drain. A record at or below a device's last drained sequence whose
/// tombstone is gone can no longer be judged and is refused (`wire_replay_beyond_window`),
/// never acknowledged. An event id last used outside the window is no longer recognised.
const DRAIN_DDL: &str = "CREATE TABLE IF NOT EXISTS manager_wire_drained_through(peer INTEGER PRIMARY KEY,device TEXT NOT NULL UNIQUE,epoch INTEGER NOT NULL,seq INTEGER NOT NULL,count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS manager_wire_drained(peer INTEGER NOT NULL,epoch INTEGER NOT NULL,seq INTEGER NOT NULL,digest TEXT NOT NULL,event_id TEXT NOT NULL,PRIMARY KEY(peer,epoch,seq),UNIQUE(peer,event_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS manager_wire_arrivals(record INTEGER PRIMARY KEY,stored_at INTEGER NOT NULL);";
/// Tombstones kept per device: those of its newest this many drained sequences (16 full
/// batches). An agent sends again only what was not acknowledged, and the current agent's
/// HELLO moves its spool past everything stored, so a resend reaches back at most a batch or a
/// few. 64 devices' full windows take about 18 MiB (about 275 bytes a tombstone with its
/// indexes), which leaves the default 64 MiB budget room for the 1000 waiting records.
pub(crate) const DRAINED_WINDOW: i64 = 1024;
/// Tombstones one drain deletes at most, so one transaction never holds the store long: a
/// store of an older build with about 130,000 tombstones is brought down to its windows over
/// seven drains.
pub(crate) const PRUNE_PER_DRAIN: i64 = 20_000;
/// A test fault of [`Manager::drain_wire`]: fail, and roll back, after that many records have
/// left, or after the old tombstones are deleted and the drain checked, just before commit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DrainFault {
    AfterRecords(u32),
    BeforeCommit,
}
/// What one drain did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Drained {
    /// Records that left the store.
    pub records: u32,
    /// Tombstones deleted because they fell out of their device's window.
    pub pruned: u32,
    /// The drain deleted [`PRUNE_PER_DRAIN`] tombstones; older ones may be left for the next.
    pub capped: bool,
}
pub(crate) struct DurableDetection {
    config: Config,
    state: State,
    detector: Detector,
    revision: i64,
    trusted_clock: bool,
}
#[derive(Debug)]
pub struct DetectionAck {
    pub durable: bool,
    pub duplicate: bool,
    pub offline_only: bool,
    pub provenance: &'static str,
    pub sequence_accepted: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEvidence {
    schema: String,
    provenance: String,
    peer_device: Id,
    peer_stream: u16,
    input: Event,
    effective: Event,
    observation: spud_detect::Observation,
}
struct TransactionSink<'a> {
    tx: &'a Connection,
    key: &'a str,
    event_id: &'a str,
    input: Event,
    bytes: Option<Vec<u8>>,
    failed: bool,
    verified: bool,
    peer: Peer,
}
impl EvidenceSink for TransactionSink<'_> {
    fn retain(&mut self, evidence: &Evidence) -> EvidenceAdmission {
        let encoded = encode(&StoredEvidence {
            schema: if self.verified { "spudguard.verified-evidence.v2" } else { "spudguard.offline-evidence.v2" }
                .into(),
            provenance: if self.verified {
                "mtls_enrolled_observation_unverified"
            } else {
                "trusted_simulated_local_offline"
            }
            .into(),
            peer_device: self.peer.device(),
            peer_stream: self.peer.stream(),
            input: self.input,
            effective: evidence.event,
            observation: evidence.observation,
        });
        let Ok(bytes) = encoded else {
            self.failed = true;
            return EvidenceAdmission::Failed;
        };
        if bytes.len() > MAX_EVIDENCE_BYTES {
            self.failed = true;
            return EvidenceAdmission::RefusedCapacity;
        }
        if self
            .tx
            .execute(
                "INSERT INTO detection_evidence VALUES(?1,?2,?3,?4)",
                params![self.key, self.event_id, &bytes, digest(&bytes)],
            )
            .is_err()
        {
            self.failed = true;
            return EvidenceAdmission::Failed;
        }
        self.bytes = Some(bytes);
        EvidenceAdmission::Retained
    }
}
impl DurableDetection {
    pub(crate) fn open(db: &mut Db, config: Config, first_state: bool, other_build: OtherBuild) -> Result<Self> {
        // Persistent origin is created with the checkpoint. Existing state never
        // recreates missing tables/checkpoints or defaults to a blank evaluator.
        let exists: bool =
            db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='detection_origin')", [], |r| r.get(0))?;
        if !exists {
            if !first_state {
                return Err(reject("detection_checkpoint_missing"));
            }
            let detector = Detector::new(config).map_err(detected)?;
            let state = State {
                schema: SCHEMA.into(),
                build: build(),
                policy: policy(&config)?,
                detector: snapshot_value(&detector)?,
                clock_boot: None,
                clock_tick: 0,
                clock_uncertain: false,
                evidence_count: 0,
                evidence_chain: digest(b"spudguard.offline-evidence.genesis.v2"),
                refusals: 0,
                restarts: 0,
                wire_count: 0,
                wire_chain: digest(b"spudguard.wire.genesis.v1"),
                wire_bindings: digest(b""),
                wire_drain: None,
            };
            let tx = db.immediate()?;
            tx.execute_batch(DDL)?;
            save(&tx, &state, 0, true)?;
            tx.commit()?;
        }
        let (mut state, revision) = load(db, config, other_build)?;
        let adopted = state.build != build();
        let restored = Detector::restore(&spud_proto::canonical::to_vec(&state.detector), config).map_err(detected);
        // A detector snapshot from another build may not load. Liveness is rebuilt on every
        // open anyway, so an adopted state starts its detector fresh rather than refusing to run.
        let (mut detector, detector_reset) = match restored {
            Ok(detector) => (detector, false),
            Err(_) if adopted => (Detector::new(config).map_err(detected)?, true),
            Err(error) => return Err(error),
        };
        if adopted {
            state.build = build();
        }
        validate_evidence(db, &state)?;
        validate_wire(db, &state)?;
        validate_findings(db, &detector)?;
        // Every open invalidates cached liveness; historical clocks/counters stay.
        detector.invalidate_clock();
        let mut this = Self { config, state, detector, revision, trusted_clock: false };
        if exists {
            let tx = db.immediate()?;
            for (code, hit) in [(ADOPTED, adopted), (ADOPTED_DETECTOR_RESET, detector_reset)] {
                if hit {
                    tx.execute(
                        "INSERT INTO detection_failures(code,count) VALUES(?1,1) ON CONFLICT(code) DO UPDATE SET count=count+1",
                        [code],
                    )?;
                }
            }
            this.state.restarts = this.state.restarts.saturating_add(1);
            this.state.detector = snapshot_value(&this.detector)?;
            save(&tx, &this.state, this.revision, false)?;
            tx.commit()?;
            this.revision += 1;
        }
        Ok(this)
    }
    fn staged(&self) -> Result<Self> {
        // Restore reserves full validated capacities; Vec::clone need not retain
        // reservations and would break the detector's logical memory guarantee.
        Ok(Self {
            config: self.config,
            state: self.state.clone(),
            detector: Detector::restore(&self.detector.checkpoint().map_err(detected)?, self.config)
                .map_err(detected)?,
            revision: self.revision,
            trusted_clock: self.trusted_clock,
        })
    }
    fn clock(&mut self, clock: OfflineClock) -> u64 {
        let now = self.detector.manager_seconds();
        self.trusted_clock = false;
        if !self.state.clock_uncertain {
            if let Some((boot, seconds)) = clock.reading {
                if let Some(previous_boot) = self.state.clock_boot {
                    if boot == previous_boot
                        && seconds >= self.state.clock_tick
                        && seconds <= i64::MAX as u64
                        && let Some(next) =
                            now.checked_add(seconds - self.state.clock_tick).filter(|v| *v <= i64::MAX as u64)
                    {
                        self.state.clock_tick = seconds;
                        self.trusted_clock = true;
                        return next;
                    }
                } else if seconds <= i64::MAX as u64 {
                    self.state.clock_boot = Some(boot);
                    self.state.clock_tick = seconds;
                    self.trusted_clock = true;
                    return now;
                }
            }
            self.state.clock_uncertain = true;
        }
        self.detector.invalidate_clock();
        now
    }
    fn commit(mut self, tx: spud_store::rusqlite::Transaction<'_>) -> Result<Self> {
        self.state.detector = snapshot_value(&self.detector)?;
        save(&tx, &self.state, self.revision, false)?;
        tx.commit()?;
        self.revision = self.revision.checked_add(1).ok_or(reject("detection_revision_exhausted"))?;
        Ok(self)
    }
    fn check_revision(&self, db: &Connection) -> Result<()> {
        validate_origin(db)?;
        let current: Option<(i64, Vec<u8>, String)> = db.query_row(
            "SELECT revision,body,digest FROM detection_checkpoint WHERE id=1 AND length(body)<=?1 AND length(digest)=64",
            [MAX_CHECKPOINT_BYTES as i64], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let (revision, bytes, sha) = current.ok_or(reject("detection_checkpoint_missing_or_oversized"))?;
        if revision != self.revision {
            return Err(reject("detection_stale_writer"));
        }
        if digest(&bytes) != sha || digest(&encode(&self.state)?) != sha {
            return Err(reject("detection_checkpoint_digest"));
        }
        Ok(())
    }
}
fn snapshot_value(detector: &Detector) -> Result<Value> {
    let bytes = detector.checkpoint().map_err(detected)?;
    spud_proto::strict::parse(&bytes, &snapshot_limits()).map_err(|_| reject("detection_checkpoint_invalid"))
}
fn snapshot_limits() -> spud_proto::strict::Limits {
    spud_proto::strict::Limits {
        max_bytes: MAX_CHECKPOINT_BYTES,
        max_depth: 20,
        max_string_bytes: 128,
        max_container_items: spud_detect::MAX_KEYS,
        max_total_values: 1_001_000,
        allow_floats: false,
    }
}
fn save(db: &Connection, state: &State, revision: i64, initial: bool) -> Result<()> {
    if revision == i64::MAX {
        return Err(reject("detection_revision_exhausted"));
    }
    let bytes = encode(state)?;
    if bytes.len() > MAX_CHECKPOINT_BYTES {
        return Err(reject("detection_checkpoint_capacity"));
    }
    let n = if initial {
        db.execute("INSERT INTO detection_checkpoint VALUES(1,0,?1,?2)", params![&bytes, digest(&bytes)])?
    } else {
        db.execute(
            "UPDATE detection_checkpoint SET revision=revision+1,body=?1,digest=?2 WHERE id=1 AND revision=?3",
            params![&bytes, digest(&bytes), revision],
        )?
    };
    if n != 1 {
        return Err(reject("detection_stale_writer"));
    }
    Ok(())
}
/// What to do with a checkpoint that another build of this program wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OtherBuild {
    /// Throwaway replay state: never mix builds.
    Refuse,
    /// Long-lived service state: an upgrade keeps it. The adoption is counted.
    Adopt,
}
/// Counter names in `detection_failures` for adopted checkpoints.
pub(crate) const ADOPTED: &str = "checkpoint_adopted_from_other_build";
pub(crate) const ADOPTED_DETECTOR_RESET: &str = "detector_reset_on_adoption";
/// Counter name in `detection_failures`: an enrolled peer given back to a detector that had
/// lost it (see [`Manager::verified_hello`]).
pub(crate) const PEER_RESTORED: &str = "wire_peer_restored";

fn load(db: &Connection, config: Config, other_build: OtherBuild) -> Result<(State, i64)> {
    let (mut state, revision) = match other_build {
        OtherBuild::Refuse => load_readback(db)?,
        OtherBuild::Adopt => read_checkpoint(db)?,
    };
    let current = policy(&config)?;
    if state.policy != current {
        // A store written by a build that knew seven rules holds the digest of the same
        // settings with seven-entry rule lists. Only an upgrade (another build, adopted) takes
        // it, and it then carries the current digest; any other difference still refuses.
        let upgraded = other_build == OtherBuild::Adopt
            && state.build != build()
            && legacy_policy(&config)?.is_some_and(|legacy| legacy == state.policy);
        if !upgraded {
            return Err(reject("detection_checkpoint_policy"));
        }
        state.policy = current;
    }
    Ok((state, revision))
}
fn load_readback(db: &Connection) -> Result<(State, i64)> {
    let (state, revision) = read_checkpoint(db)?;
    if state.build != build() {
        return Err(reject("detection_checkpoint_binding"));
    }
    Ok((state, revision))
}
/// Every check on a stored checkpoint except which build wrote it.
fn read_checkpoint(db: &Connection) -> Result<(State, i64)> {
    validate_origin(db)?;
    // SQL byte length gate BEFORE rusqlite allocates a blob. No read-all fallback.
    let row: Option<(i64, Vec<u8>, String)> = db.query_row(
        "SELECT revision,body,digest FROM detection_checkpoint WHERE id=1 AND length(body)<=?1 AND length(digest)=64",
        [MAX_CHECKPOINT_BYTES as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
    let (revision, bytes, expected) = row.ok_or(reject("detection_checkpoint_missing_or_oversized"))?;
    if revision < 0 || digest(&bytes) != expected {
        return Err(reject("detection_checkpoint_digest"));
    }
    let state: State =
        spud_proto::from_slice(&bytes, &snapshot_limits()).map_err(|_| reject("detection_checkpoint_invalid"))?;
    if state.schema != SCHEMA || state.evidence_count > MAX_DURABLE_EVIDENCE || state.evidence_chain.len() != 64 {
        return Err(reject("detection_checkpoint_binding"));
    }
    Ok((state, revision))
}
fn validate_origin(db: &Connection) -> Result<()> {
    // The cached manager must re-admit current durable provenance in the same
    // transaction before any transition or repair ACK, not only at startup.
    let (rows, admitted): (i64, i64) = db.query_row(
        "SELECT count(*),coalesce(sum(id=1 AND typeof(schema)='text' AND schema=?1),0) FROM detection_origin",
        [SCHEMA],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if rows != 1 || admitted != 1 {
        return Err(reject("detection_checkpoint_version"));
    }
    Ok(())
}
fn validate_evidence(db: &Connection, state: &State) -> Result<()> {
    let mut query = db.prepare("SELECT length(body),CASE WHEN length(body)<=2048 THEN body ELSE NULL END,CASE WHEN length(digest)=64 THEN digest ELSE NULL END,CASE WHEN length(id)=64 THEN id END,CASE WHEN length(event_id)=64 THEN event_id END FROM detection_evidence ORDER BY rowid LIMIT 1001")?;
    // Read length separately from body: get_ref does not allocate on invalid length.
    let mut rows = query.query([])?;
    let mut count = 0u64;
    let mut chain = match &state.wire_drain {
        Some(drain) => drain.evidence_base.clone(),
        None => digest(b"spudguard.offline-evidence.genesis.v2"),
    };
    let mut verified = 0u64;
    while let Some(row) = rows.next()? {
        count += 1;
        let length: i64 = row.get(0)?;
        if count > MAX_DURABLE_EVIDENCE || !(0..=MAX_EVIDENCE_BYTES as i64).contains(&length) {
            return Err(reject("detection_evidence_capacity"));
        }
        let bytes: Vec<u8> = row.get(1)?;
        let expected: String = row.get(2)?;
        if expected.len() != 64 || digest(&bytes) != expected {
            return Err(reject("detection_evidence_digest"));
        }
        let key: String = row.get(3)?;
        let event_key: String = row.get(4)?;
        let saved: StoredEvidence =
            spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::with_max_bytes(MAX_EVIDENCE_BYTES))
                .map_err(|_| reject("detection_evidence_invalid"))?;
        if key != input_key_for(saved.peer_device, saved.peer_stream, &saved.input)?
            || event_key != input_event_id_for(saved.peer_device, saved.peer_stream, &saved.input)?
        {
            return Err(reject("detection_evidence_identity"));
        }
        let peer_id = digest(&encode(&saved.peer_device)?);
        if saved.schema == "spudguard.verified-evidence.v2"
            && saved.provenance == "mtls_enrolled_observation_unverified"
        {
            validate_verified_evidence(db, &saved, &peer_id)?;
            verified += 1;
        } else if saved.schema == "spudguard.offline-evidence.v2"
            && saved.provenance == "trusted_simulated_local_offline"
        {
            let promoted: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM manager_wire_peers WHERE detector_id=?1)",
                [&peer_id],
                |r| r.get(0),
            )?;
            if promoted {
                return Err(reject("detection_evidence_origin"));
            }
        } else {
            return Err(reject("detection_evidence_origin"));
        }
        chain = evidence_chain(&chain, &key, &event_key, &expected)?;
    }
    if count != state.evidence_count || chain != state.evidence_chain || verified != state.wire_count {
        return Err(reject("detection_evidence_checkpoint_mismatch"));
    }
    Ok(())
}

fn evidence_chain(previous: &str, key: &str, event_key: &str, body_digest: &str) -> Result<String> {
    Ok(digest(&encode(&(previous, key, event_key, body_digest))?))
}

// This private stored configuration codec cannot mint a VerifiedPeer. It is
// used only to reproduce a pure projection from a checkpoint-bound registry row.
#[derive(Deserialize)]
struct StoredBinding(
    spud_wire::ids::DeviceId,
    spud_wire::ids::AssetId,
    Id,
    Id,
    Id,
    Id,
    Id,
    i64,
    spud_proto::Sha256Hex,
    i64,
    std::collections::BTreeMap<String, spud_detect::Level>,
);
fn validate_verified_evidence(db: &Connection, saved: &StoredEvidence, peer_id: &str) -> Result<()> {
    let found: Option<(String, Vec<u8>)> = db.query_row("SELECT device,binding FROM manager_wire_peers WHERE detector_id=?1 AND length(binding)<=8192 AND length(device)=64", [peer_id], |r| Ok((r.get(0)?,r.get(1)?))).optional()?;
    let (device, binding) = found.ok_or(reject("detection_evidence_peer"))?;
    let StoredBinding(
        wire_device,
        asset,
        detector_device,
        enrollment,
        boot,
        target,
        vantage,
        epoch,
        policy,
        generation,
        sources,
    ) = spud_proto::from_slice(&binding, &spud_proto::strict::Limits::with_max_bytes(8192))
        .map_err(|_| reject("detection_evidence_peer"))?;
    if saved.peer_stream != 1
        || detector_device != saved.peer_device
        || wire_device.to_string() != device
        || epoch < 1
        || saved.input.epoch != epoch as u64
    {
        return Err(reject("detection_evidence_peer"));
    }
    let expected = crate::gateway::Enrollment {
        device: wire_device,
        asset,
        detector_device,
        enrollment,
        boot,
        target,
        vantage,
        epoch,
        policy,
        generation,
        sources,
    };
    let sequence = i64::try_from(saved.input.sequence).map_err(|_| reject("detection_evidence_wire"))?;
    let record: Option<(Vec<u8>, String)> = db.query_row("SELECT body,event_id FROM manager_wire_records WHERE device=?1 AND epoch=?2 AND seq=?3 AND length(body)<=16384 AND length(event_id)=68", params![device, epoch, sequence], |r| Ok((r.get(0)?,r.get(1)?))).optional()?;
    let (body, id) = record.ok_or(reject("detection_evidence_wire"))?;
    let record: spud_wire::msg::EventRecord =
        spud_proto::from_slice(&body, &spud_proto::strict::Limits::with_max_bytes(16384))
            .map_err(|_| reject("detection_evidence_wire"))?;
    let wire = spud_wire::msg::WireEvent { seq: sequence, sha256: spud_proto::digest::sha256_hex(&body), record };
    let projection = crate::projection::project(&expected, &wire)?;
    if projection.id != id
        || encode(&projection.event)? != encode(&saved.input)?
        || encode(&saved.effective)? != encode(&saved.input)?
        || !saved.observation.accepted
    {
        return Err(reject("detection_evidence_wire"));
    }
    Ok(())
}
fn finding_key(finding: &spud_detect::Finding) -> Result<String> {
    let f = finding.key;
    Ok(digest(&encode(&(f.peer.device(), f.peer.stream(), f.epoch, f.rule.code(), f.target, f.vantage, f.window))?))
}
fn persist_findings(db: &Connection, detector: &Detector) -> Result<()> {
    for finding in detector.findings() {
        let bytes = spud_proto::canonical::to_vec(&finding.to_value().map_err(detected)?);
        if bytes.len() > MAX_EVIDENCE_BYTES {
            return Err(reject("detection_finding_capacity"));
        }
        db.execute("INSERT INTO detection_findings VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET body=excluded.body,digest=excluded.digest",
            params![finding_key(finding)?, &bytes, digest(&bytes)])?;
    }
    Ok(())
}
fn validate_findings(db: &Connection, detector: &Detector) -> Result<()> {
    let count: i64 = db.query_row("SELECT count(*) FROM detection_findings", [], |r| r.get(0))?;
    if count != detector.findings().count() as i64 {
        return Err(reject("detection_findings_checkpoint_mismatch"));
    }
    for finding in detector.findings() {
        let expected = digest(&spud_proto::canonical::to_vec(&finding.to_value().map_err(detected)?));
        let found: Option<(Vec<u8>, String)> = db
            .query_row(
                "SELECT body,digest FROM detection_findings WHERE id=?1 AND length(body)<=2048 AND length(digest)=64",
                [finding_key(finding)?],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if !found.is_some_and(|(bytes, sha)| digest(&bytes) == sha && sha == expected) {
            return Err(reject("detection_findings_checkpoint_mismatch"));
        }
    }
    Ok(())
}
fn refusal(db: &Connection, state: &mut State, code: &'static str, input_digest: &str) -> Result<()> {
    // Fixed error taxonomy, finite rows, saturating counters. No raw failed input.
    state.refusals = state.refusals.saturating_add(1);
    db.execute("INSERT INTO detection_refusals VALUES(?1,1,?2,?2) ON CONFLICT(code) DO UPDATE SET count=min(9223372036854775807,count+1),last_digest=excluded.last_digest",
        (code, input_digest))?;
    Ok(())
}
fn input_key(peer: Peer, event: &Event) -> Result<String> {
    input_key_for(peer.device(), peer.stream(), event)
}
fn input_event_id(peer: Peer, event: &Event) -> Result<String> {
    input_event_id_for(peer.device(), peer.stream(), event)
}
fn input_key_for(device: Id, stream: u16, event: &Event) -> Result<String> {
    Ok(digest(&encode(&(device, stream, event.epoch, event.sequence))?))
}
fn input_event_id_for(device: Id, stream: u16, event: &Event) -> Result<String> {
    Ok(digest(&encode(&(device, stream, event.epoch, event.event_id))?))
}

impl Manager {
    pub fn enroll_simulated(&mut self, enrollment: SimulatedEnrollment, clock: OfflineClock) -> Result<OfflinePeer> {
        self.refuse_verified_simulation(enrollment.device)?;
        let mut stage = self.detection.staged()?;
        let tx = self.queue.0.db_mut().immediate()?;
        stage.check_revision(&tx)?;
        let now = stage.clock(clock);
        let result = stage.detector.enroll(
            enrollment.device,
            enrollment.stream,
            enrollment.enrollment,
            enrollment.epoch,
            enrollment.boot,
            now,
        );
        if let Err(e) = result {
            refusal(&tx, &mut stage.state, e.code(), &digest(b"enrollment_refusal"))?;
        }
        self.detection = stage.commit(tx)?;
        Ok(OfflinePeer { peer: result.map_err(detected)? })
    }
    /// Resume an existing simulated capability; never enrolls or changes an epoch.
    pub fn simulated_peer(&self, device: Id, stream: u16) -> Result<OfflinePeer> {
        self.refuse_verified_simulation(device)?;
        self.detection
            .detector
            .peers()
            .find(|p| p.device() == device && p.stream() == stream)
            .map(|peer| OfflinePeer { peer })
            .ok_or(reject("unknown_peer"))
    }
    pub fn begin_simulated_epoch(
        &mut self,
        peer: OfflinePeer,
        epoch: u64,
        boot: Id,
        clock: OfflineClock,
    ) -> Result<()> {
        self.refuse_verified_simulation(peer.peer.device())?;
        let mut stage = self.detection.staged()?;
        let tx = self.queue.0.db_mut().immediate()?;
        stage.check_revision(&tx)?;
        let now = stage.clock(clock);
        let result = stage.detector.begin_epoch(peer.peer, epoch, boot, now);
        if let Err(e) = result {
            refusal(&tx, &mut stage.state, e.code(), &digest(b"epoch_refusal"))?;
        }
        self.detection = stage.commit(tx)?;
        result.map_err(detected)
    }
    /// Parent-known simulated stimulus only; no remote stimulus is sent.
    pub fn expect_simulated_progress(
        &mut self,
        peer: OfflinePeer,
        after_seconds: u64,
        clock: OfflineClock,
    ) -> Result<()> {
        self.refuse_verified_simulation(peer.peer.device())?;
        if !(1..=86400).contains(&after_seconds) {
            return Err(reject("invalid_limits"));
        }
        let mut stage = self.detection.staged()?;
        let tx = self.queue.0.db_mut().immediate()?;
        stage.check_revision(&tx)?;
        let now = stage.clock(clock);
        let deadline = now.checked_add(after_seconds).ok_or(reject("invalid_limits"))?;
        let result = stage.detector.expect_progress(peer.peer, now, deadline);
        if let Err(e) = result {
            refusal(&tx, &mut stage.state, e.code(), &digest(b"stimulus_refusal"))?;
        }
        self.detection = stage.commit(tx)?;
        result.map_err(detected)
    }
    /// Unauthenticated import/UDP/JSON cannot obtain peer or epoch capabilities.
    pub fn refuse_detector_import(&mut self, bytes: &[u8]) -> Result<()> {
        self.persist_detection_refusal("operator_import_unverified", bytes)?;
        Err(reject("operator_import_unverified"))
    }
    fn persist_detection_refusal(&mut self, code: &'static str, bytes: &[u8]) -> Result<()> {
        let mut stage = self.detection.staged()?;
        let tx = self.queue.0.db_mut().immediate()?;
        stage.check_revision(&tx)?;
        let sha = if bytes.len() <= spud_detect::MAX_EVENT_BYTES {
            digest(bytes)
        } else {
            digest(b"oversized_input_not_hashed")
        };
        refusal(&tx, &mut stage.state, code, &sha)?;
        self.detection = stage.commit(tx)?;
        Ok(())
    }
    pub fn detect_simulated(
        &mut self,
        peer: OfflinePeer,
        bytes: &[u8],
        context: SimulatedContext,
        clock: OfflineClock,
    ) -> Result<DetectionAck> {
        let result = self.detect_simulated_transaction(peer, bytes, context, clock);
        if result.is_err() {
            // Separate diagnostic commit after rollback. No detector transition
            // is installed. If even diagnostics cannot commit, the caller gets
            // an explicit storage failure, never an ACK or fake durable count.
            let tx = self.queue.0.db_mut().immediate()?;
            tx.execute("INSERT INTO detection_failures VALUES('failed_requests',1) ON CONFLICT(code) DO UPDATE SET count=min(9223372036854775807,count+1)", [])?;
            tx.commit()?;
        }
        result
    }
    fn detect_simulated_transaction(
        &mut self,
        peer: OfflinePeer,
        bytes: &[u8],
        context: SimulatedContext,
        clock: OfflineClock,
    ) -> Result<DetectionAck> {
        self.refuse_verified_simulation(peer.peer.device())?;
        let input = match spud_detect::parse_event(bytes, context.delivery, context.native_verified) {
            Ok(event) => event,
            Err(e) => {
                self.persist_detection_refusal(e.code(), bytes)?;
                return Err(detected(e));
            }
        };
        let mut stage = self.detection.staged()?;
        let tx = self.queue.0.db_mut().immediate()?;
        stage.check_revision(&tx)?;
        if !stage.detector.peers().any(|p| p == peer.peer) {
            refusal(&tx, &mut stage.state, "unknown_peer", &digest(bytes))?;
            self.detection = stage.commit(tx)?;
            return Err(reject("unknown_peer"));
        }
        let key = input_key(peer.peer, &input)?;
        let event_id = input_event_id(peer.peer, &input)?;
        let old: Option<(Vec<u8>, String)> = tx
            .query_row(
                "SELECT body,digest FROM detection_evidence WHERE id=?1 AND length(body)<=2048 AND length(digest)=64",
                [&key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((old, sha)) = old {
            if digest(&old) != sha {
                return Err(reject("detection_evidence_digest"));
            }
            let saved: StoredEvidence =
                spud_proto::from_slice(&old, &spud_proto::strict::Limits::with_max_bytes(MAX_EVIDENCE_BYTES))
                    .map_err(|_| reject("detection_evidence_invalid"))?;
            if encode(&saved.input)? != encode(&input)? {
                refusal(&tx, &mut stage.state, "detection_replay_conflict", &digest(bytes))?;
                self.detection = stage.commit(tx)?;
                return Err(reject("detection_replay_conflict"));
            }
            // Lost ACK retries do not refresh time or increment findings/quotas.
            return Ok(DetectionAck {
                durable: true,
                duplicate: true,
                offline_only: true,
                provenance: "trusted_simulated_local_offline",
                sequence_accepted: saved.observation.accepted,
            });
        }
        if stage.state.evidence_count >= MAX_DURABLE_EVIDENCE {
            refusal(&tx, &mut stage.state, "detection_evidence_capacity", &digest(bytes))?;
            self.detection = stage.commit(tx)?;
            return Err(reject("detection_evidence_capacity"));
        }
        let now = stage.clock(clock);
        let event = Event { delivery: if stage.trusted_clock { input.delivery } else { Delivery::Spooled }, ..input };
        let mut sink = TransactionSink {
            tx: &tx,
            key: &key,
            event_id: &event_id,
            input,
            bytes: None,
            failed: false,
            verified: false,
            peer: peer.peer,
        };
        let processed = stage.detector.process(peer.peer, event, now, &mut sink);
        // Sink failure rolls back the entire staged transition. The live detector
        // remains unchanged; retry can neither lose quota nor double-count findings.
        if sink.failed {
            return Err(reject("detection_evidence_commit_failed"));
        }
        let evidence_bytes = sink.bytes.take();
        let outcome = match processed {
            Ok(value) => value,
            Err(e) => {
                refusal(&tx, &mut stage.state, e.code(), &digest(bytes))?;
                self.detection = stage.commit(tx)?;
                return Err(detected(e));
            }
        };
        let retained = evidence_bytes.ok_or(reject("detection_evidence_missing"))?;
        stage.state.evidence_count += 1;
        stage.state.evidence_chain = evidence_chain(&stage.state.evidence_chain, &key, &event_id, &digest(&retained))?;
        persist_findings(&tx, &stage.detector)?;
        self.detection = stage.commit(tx)?;
        Ok(DetectionAck {
            durable: true,
            duplicate: false,
            offline_only: true,
            provenance: "trusted_simulated_local_offline",
            sequence_accepted: outcome.observation.accepted,
        })
    }
    pub fn detection_source(&mut self, peer: OfflinePeer) -> Result<spud_detect::LivenessSnapshot> {
        self.detection
            .staged()?
            .detector
            .source_snapshot(peer.peer, self.detection.detector.manager_seconds())
            .map_err(detected)
    }
    pub fn detection_status(&self) -> Result<Value> {
        Ok(Value::Object(object([
            ("schema", "spudguard.offline-detection-status.v1".into()),
            ("evidence", self.detection.state.evidence_count.into()),
            ("findings", self.detection.detector.findings().count().into()),
            ("refusals", self.detection.state.refusals.into()),
            ("restarts", self.detection.state.restarts.into()),
            (
                "failed_requests",
                self.queue
                    .0
                    .db()
                    .query_row("SELECT coalesce(sum(count),0) FROM detection_failures", [], |r| r.get::<_, i64>(0))?
                    .into(),
            ),
            ("clock_uncertain", (!self.detection.trusted_clock || self.detection.state.clock_uncertain).into()),
            (
                "counters",
                spud_proto::strict::parse(
                    &encode(&self.detection.detector.counters())?,
                    &spud_proto::strict::Limits::EVENT,
                )
                .map_err(|_| reject("detection_encode_failed"))?,
            ),
            ("rules_enabled", self.detection.config.rules_enabled.into()),
            ("new_model_budget", 0.into()),
            ("new_page_budget", 0.into()),
            ("provenance", "trusted_simulated_local_offline".into()),
            ("real_endpoint_authentication_verified", false.into()),
            ("execution", "none".into()),
        ])))
    }
    pub fn detection_findings(&self, limit: u32) -> Result<Value> {
        if !(1..=100).contains(&limit) {
            return Err(reject("invalid_query"));
        }
        let values = self
            .detection
            .detector
            .findings()
            .take(limit as usize)
            .map(|f| f.to_value().map_err(detected))
            .collect::<Result<Vec<_>>>()?;
        Ok(Value::Array(values))
    }
    /// Owned bounded annotation adapter. Only review context; no severity/action
    /// input, and no new model or notification queue.
    pub fn detection_review(&self) -> Result<RetainedDetectionReview> {
        Ok(RetainedDetectionReview {
            annotation: Value::Object(object([
                ("status", "retained_offline_detector".into()),
                ("untrusted_context", true.into()),
                ("scope", "manager_aggregate_no_event_association".into()),
                ("finding_count", self.detection.detector.findings().count().into()),
                ("provenance", "trusted_simulated_local_offline".into()),
                ("execution", "none".into()),
            ])),
        })
    }
}
pub struct RetainedDetectionReview {
    annotation: Value,
}
impl DetectionReview for RetainedDetectionReview {
    fn annotation(&mut self, _: &Map) -> Result<Value> {
        Ok(self.annotation.clone())
    }
}
/// Retain-only until a separately reviewed parent global admission adapter exists.
pub(crate) fn validate_offline_config(config: &Config) -> Result<()> {
    if config.model_per_hour != 0
        || config.model_per_day != 0
        || config.model_per_source_hour != 0
        || config.pages_per_rule_source_15min != 0
        || config.qualified_model.iter().any(|x| *x)
        || config.qualified_page.iter().any(|x| *x)
    {
        return Err(reject("offline_new_rule_admission_disabled"));
    }
    Ok(())
}

/// Read-only, bounded metadata; does not deserialize capabilities or assert health.
pub(crate) fn read_detection(db: &Connection, limit: u32) -> Result<Value> {
    if !(1..=100).contains(&limit) {
        return Err(reject("invalid_query"));
    }
    let (state, _) = load_readback(db)?;
    validate_evidence(db, &state)?;
    validate_wire(db, &state)?;
    // Config is inspected only as readback metadata; this path grants no policy,
    // enrollment, health or downstream eligibility. Validate the full structure.
    let cfg_value =
        state.detector.get("detector").and_then(|v| v.get("config")).ok_or(reject("detection_checkpoint_invalid"))?;
    let config: Config =
        spud_proto::from_slice(&spud_proto::canonical::to_vec(cfg_value), &spud_proto::strict::Limits::EVENT)
            .map_err(|_| reject("detection_checkpoint_invalid"))?;
    validate_offline_config(&config)?;
    if policy(&config)? != state.policy {
        return Err(reject("detection_checkpoint_policy"));
    }
    let detector = Detector::restore(&spud_proto::canonical::to_vec(&state.detector), config).map_err(detected)?;
    validate_findings(db, &detector)?;
    let mut query = db.prepare("SELECT CASE WHEN length(body)<=2048 THEN body ELSE NULL END,CASE WHEN length(digest)=64 THEN digest ELSE NULL END FROM detection_findings ORDER BY id LIMIT ?1")?;
    let mut rows = query.query([limit])?;
    let mut findings = Vec::new();
    while let Some(row) = rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        let sha: String = row.get(1)?;
        if digest(&bytes) != sha {
            return Err(reject("detection_finding_digest"));
        }
        let value = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::with_max_bytes(MAX_EVIDENCE_BYTES))
            .map_err(|_| reject("detection_finding_invalid"))?;
        findings.push(value);
    }
    let counters = state
        .detector
        .get("detector")
        .and_then(|v| v.get("counters"))
        .cloned()
        .ok_or(reject("detection_checkpoint_invalid"))?;
    Ok(Value::Object(object([
        ("schema", SCHEMA.into()),
        ("evidence", state.evidence_count.into()),
        ("verified_wire_records", state.wire_count.into()),
        ("refusals", state.refusals.into()),
        ("restarts", state.restarts.into()),
        ("counters", counters),
        ("findings", Value::Array(findings)),
        ("health", "unknown_read_only_snapshot".into()),
        ("provenance", "trusted_simulated_local_offline".into()),
        ("real_endpoint_authentication_verified", false.into()),
        ("execution", "none".into()),
    ])))
}

// Same WorkQueue connection and 32MiB page budget, never SqliteCommitStore's
// independent early ACK. Wire input, projection, health, findings, checkpoint
// and cursor commit atomically. Failed stages never replace the active detector.
fn store_byte_budget_full(max_bytes: u64, tx: &spud_store::rusqlite::Transaction<'_>) -> Result<bool> {
    if max_bytes == u64::MAX {
        return Ok(false);
    }
    let pages: i64 = tx.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let page: i64 = tx.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let bytes = u64::try_from(pages.max(0)).unwrap_or(u64::MAX).saturating_mul(u64::try_from(page.max(0)).unwrap_or(1));
    Ok(bytes >= max_bytes)
}
fn binding(e: &crate::gateway::Enrollment) -> Result<Vec<u8>> {
    encode(&(
        e.device,
        &e.asset,
        e.detector_device,
        e.enrollment,
        e.boot,
        e.target,
        e.vantage,
        e.epoch,
        &e.policy,
        e.generation,
        &e.sources,
    ))
}
/// The full readback of the stored wire state (every record, evidence row and finding against
/// the checkpoint's counts and chains), run only when another connection has committed to the
/// store since this connection last read it back. `PRAGMA data_version` changes exactly then;
/// this connection's own commits do not change it, and they are checked as they are made. So a
/// change by any other writer is still refused at the next transaction, as before, while the
/// store's own transactions no longer re-read every stored record (that was most of the
/// gateway's processor time per batch). A readback that fails leaves `verified` unset, so the
/// next transaction reads back in full again; any other failed transaction was rolled back and
/// left the store as it was verified (a refused batch must not make the next one expensive).
fn readback(db: &Connection, stage: &DurableDetection, verified: &mut Option<i64>) -> Result<()> {
    let version: i64 = db.query_row("PRAGMA data_version", [], |r| r.get(0))?;
    if *verified == Some(version) {
        return Ok(());
    }
    *verified = None;
    validate_wire(db, &stage.state)?;
    validate_evidence(db, &stage.state)?;
    validate_findings(db, &stage.detector)?;
    *verified = Some(version);
    Ok(())
}
/// After a drain, in a transaction whose store was read back in full first ([`readback`]): a
/// drain changes only the two chain bases, the counts and the drained floors; the rows left
/// are untouched and were verified. Recompute exactly those (digests over the stored keys, no
/// record parsed or projected again), so the next full readback passes as before.
fn validate_drained(db: &Connection, state: &State) -> Result<()> {
    let drain = state.wire_drain.as_ref().ok_or(reject("wire_drain_integrity"))?;
    drained_floors(db, drain.drained)?;
    let mut chain = drain.wire_base.clone();
    let mut count = 0;
    let mut st = db.prepare(
        "SELECT device,epoch,seq,event_id,source,digest FROM manager_wire_records ORDER BY rowid LIMIT 1001",
    )?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let row: (String, i64, i64, String, String, String) =
            (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
        chain = digest(&encode(&(chain, row))?);
        count += 1;
    }
    if count != state.wire_count || chain != state.wire_chain {
        return Err(reject("wire_checkpoint_integrity"));
    }
    let mut chain = drain.evidence_base.clone();
    let mut count = 0;
    let mut st = db.prepare("SELECT id,event_id,digest FROM detection_evidence ORDER BY rowid LIMIT 1001")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let (key, event_key, sha): (String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
        chain = evidence_chain(&chain, &key, &event_key, &sha)?;
        count += 1;
    }
    if count != state.evidence_count || chain != state.evidence_chain {
        return Err(reject("detection_evidence_checkpoint_mismatch"));
    }
    Ok(())
}
fn validate_wire(db: &Connection, state: &State) -> Result<()> {
    let schema: String = db.query_row("SELECT schema FROM manager_wire_origin WHERE id=1", [], |r| r.get(0))?;
    if schema != "spudguard.manager-wire.v1" {
        return Err(reject("wire_state_version"));
    }
    let peers: i64 = db.query_row("SELECT count(*) FROM manager_wire_peers", [], |r| r.get(0))?;
    let cursors: i64 = db.query_row("SELECT count(*) FROM manager_wire_cursors", [], |r| r.get(0))?;
    let health: i64 = db.query_row("SELECT count(*) FROM manager_wire_health", [], |r| r.get(0))?;
    if peers > 64 || cursors > peers || health > peers {
        return Err(reject("wire_state_capacity"));
    }
    let mut st = db.prepare("SELECT device,epoch,seq,event_id,source,CASE WHEN length(body)<=16384 THEN body END,digest FROM manager_wire_records ORDER BY device,epoch,seq LIMIT 1001")?;
    let mut rows = st.query([])?;
    if wire_bindings(db)? != state.wire_bindings {
        return Err(reject("wire_binding_integrity"));
    }
    let mut count = 0;
    let (mut chain, floors) = match &state.wire_drain {
        Some(drain) => (drain.wire_base.clone(), drained_floors(db, drain.drained)?),
        None => (digest(b"spudguard.wire.genesis.v1"), std::collections::BTreeMap::new()),
    };
    // Verify the insertion chain independently of sequence ordering.
    let mut chain_st = db.prepare(
        "SELECT device,epoch,seq,event_id,source,digest FROM manager_wire_records ORDER BY rowid LIMIT 1001",
    )?;
    let mut chain_rows = chain_st.query([])?;
    while let Some(r) = chain_rows.next()? {
        let row: (String, i64, i64, String, String, String) =
            (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
        chain = digest(&encode(&(chain, row))?);
    }
    let mut through = std::collections::BTreeMap::<String, (i64, i64)>::new();
    while let Some(row) = rows.next()? {
        count += 1;
        if count > 1000 {
            return Err(reject("wire_state_capacity"));
        }
        let device: String = row.get(0)?;
        let epoch: i64 = row.get(1)?;
        let seq: i64 = row.get(2)?;
        let id: String = row.get(3)?;
        let source: String = row.get(4)?;
        let body: Vec<u8> = row.get(5)?;
        let sha: String = row.get(6)?;
        if digest(&body) != sha || !crate::gateway::known_source(&source) || !id.starts_with("evt-") {
            return Err(reject("wire_state_integrity"));
        }
        let record: spud_wire::msg::EventRecord =
            spud_proto::from_slice(&body, &spud_proto::strict::Limits::with_max_bytes(16384))
                .map_err(|_| reject("wire_state_integrity"))?;
        if record.source != source {
            return Err(reject("wire_state_integrity"));
        }
        // After a drain a device's present rows continue right after its last drained one.
        let start = floors.get(&device).copied().unwrap_or((epoch, 0));
        let prior = through.entry(device).or_insert(start);
        if prior.0 != epoch || seq != prior.1 + 1 {
            return Err(reject("wire_state_sequence"));
        }
        prior.1 = seq;
    }
    if count != state.wire_count || chain != state.wire_chain {
        return Err(reject("wire_checkpoint_integrity"));
    }
    let mismatches: i64 = db.query_row("SELECT count(*) FROM manager_wire_health h WHERE typeof(h.records)!='integer' OR h.records<=0 OR typeof(h.through_seq)!='integer' OR h.through_seq<=0 OR NOT EXISTS(SELECT 1 FROM manager_wire_peers p WHERE p.device=h.device) OR h.records IS NOT (SELECT count(*) FROM manager_wire_records r WHERE r.device=h.device AND r.source='health') OR h.through_seq IS NOT (SELECT max(seq) FROM manager_wire_records r WHERE r.device=h.device AND r.source='health') OR h.live_verified IS NOT 0",[],|r|r.get(0))?;
    let missing_health: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM manager_wire_records r WHERE r.source='health' AND NOT EXISTS(SELECT 1 FROM manager_wire_health h WHERE h.device=r.device))", [], |r| r.get(0))?;
    let health_devices: i64 =
        db.query_row("SELECT count(DISTINCT device) FROM manager_wire_records WHERE source='health'", [], |r| {
            r.get(0)
        })?;
    if mismatches != 0 || missing_health || health_devices != health {
        return Err(reject("wire_health_integrity"));
    }
    for (device, floor) in floors {
        through.entry(device).or_insert(floor);
    }
    for (device, (epoch, seq)) in &through {
        let mark: (i64, i64) =
            db.query_row("SELECT epoch,seq FROM manager_wire_cursors WHERE device=?1", [device], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        if mark != (*epoch, *seq) {
            return Err(reject("wire_cursor_integrity"));
        }
    }
    if cursors != through.len() as i64 {
        return Err(reject("wire_cursor_integrity"));
    }
    Ok(())
}
impl Manager {
    /// A known, unchanged peer's hello writes nothing (no checkpoint, no sync); only a new peer,
    /// or one its detector had lost, is committed.
    pub(crate) fn verified_hello(
        &mut self,
        e: &crate::gateway::Enrollment,
        hello: &spud_wire::msg::Hello,
    ) -> Result<spud_wire::msg::HelloAck> {
        self.verified_hello_transaction(e, hello)
    }
    fn verified_hello_transaction(
        &mut self,
        e: &crate::gateway::Enrollment,
        hello: &spud_wire::msg::Hello,
    ) -> Result<spud_wire::msg::HelloAck> {
        if let Some(ack) = self.known_peer_hello(e, hello)? {
            return Ok(ack);
        }
        let mut stage = self.detection.staged()?;
        let tx = self.queue.0.db_mut().immediate()?;
        stage.check_revision(&tx)?;
        readback(&tx, &stage, &mut self.wire.verified)?;
        let device = e.device.to_string();
        let expected = binding(e)?;
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT binding FROM manager_wire_peers WHERE device=?1 AND length(binding)<=8192",
                [&device],
                |r| r.get(0),
            )
            .optional()?;
        let mut changed = old.is_none();
        if let Some(old) = old {
            if old != expected {
                return Err(reject("enrollment_binding_conflict"));
            }
            // The detector's peers live in its snapshot; the binding lives in its own table. An
            // upgrade whose detector cannot read the old snapshot starts a blank detector
            // (`detector_reset_on_adoption`) while the binding stays, and every later commit
            // then failed with `unknown_peer`. The binding just matched byte for byte, so this
            // is the same enrollment: give the detector its stream back. Its liveness restarts
            // at zero; the store's cursor and tombstones still decide every sequence.
            let known = stage.detector.peers().any(|p| p.device() == e.detector_device && p.stream() == 1);
            if !known {
                if stage.detector.peers().any(|p| p.device() == e.detector_device) {
                    return Err(reject("peer_origin_conflict"));
                }
                stage
                    .detector
                    .enroll(e.detector_device, 1, e.enrollment, e.epoch as u64, e.boot, stage.detector.manager_seconds())
                    .map_err(detected)?;
                tx.execute(
                    "INSERT INTO detection_failures(code,count) VALUES(?1,1) ON CONFLICT(code) DO UPDATE SET count=min(9223372036854775807,count+1)",
                    [PEER_RESTORED],
                )?;
                changed = true;
            }
        } else {
            let count: i64 = tx.query_row("SELECT count(*) FROM manager_wire_peers", [], |r| r.get(0))?;
            if count >= 64 {
                return Err(reject("wire_peer_capacity"));
            }
            // No simulated peer may be silently upgraded to authenticated status.
            if stage.detector.peers().any(|p| p.device() == e.detector_device) {
                return Err(reject("peer_origin_conflict"));
            }
            stage
                .detector
                .enroll(e.detector_device, 1, e.enrollment, e.epoch as u64, e.boot, stage.detector.manager_seconds())
                .map_err(detected)?;
            tx.execute(
                "INSERT INTO manager_wire_peers VALUES(?1,?2,?3)",
                params![device, expected, digest(&encode(&e.detector_device)?)],
            )?;
        }
        let through: i64 = tx
            .query_row(
                "SELECT seq FROM manager_wire_cursors WHERE device=?1 AND epoch=?2",
                params![device, e.epoch],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let cursor = hello.streams.first().ok_or(reject("hello_stream"))?;
        if through < cursor.acked_through || through > cursor.highest_seq {
            return Err(reject("hello_cursor_conflict"));
        }
        let bindings = wire_bindings(&tx)?;
        changed |= bindings != stage.state.wire_bindings;
        if changed {
            stage.state.wire_bindings = bindings;
            self.detection = stage.commit(tx)?;
        } else {
            // Nothing to store: the transaction ends without a write.
            drop(tx);
        }
        Ok(spud_wire::msg::HelloAck {
            version: 1,
            device: e.device,
            asset_id: e.asset.clone(),
            epoch: e.epoch,
            limits: hello.limits.intersect(&Default::default()),
            streams: vec![spud_wire::msg::StreamCommit { stream: cursor.stream.clone(), committed_through: through }],
            pull: None,
            clear: None,
            blackbox: false,
        })
    }
    /// The HELLO of a peer whose binding is stored byte for byte and whose stream the detector
    /// has: the same checks as the full path (revision, readback when due, binding, cursor),
    /// without copying the detector, and nothing to write. `None` sends it down the full path.
    fn known_peer_hello(
        &mut self,
        e: &crate::gateway::Enrollment,
        hello: &spud_wire::msg::Hello,
    ) -> Result<Option<spud_wire::msg::HelloAck>> {
        let tx = self.queue.0.db_mut().immediate()?;
        self.detection.check_revision(&tx)?;
        readback(&tx, &self.detection, &mut self.wire.verified)?;
        let device = e.device.to_string();
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT binding FROM manager_wire_peers WHERE device=?1 AND length(binding)<=8192",
                [&device],
                |r| r.get(0),
            )
            .optional()?;
        let known = self.detection.detector.peers().any(|p| p.device() == e.detector_device && p.stream() == 1);
        if old.as_deref() != Some(binding(e)?.as_slice()) || !known {
            return Ok(None);
        }
        let through: i64 = tx
            .query_row(
                "SELECT seq FROM manager_wire_cursors WHERE device=?1 AND epoch=?2",
                params![device, e.epoch],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let cursor = hello.streams.first().ok_or(reject("hello_stream"))?;
        if through < cursor.acked_through || through > cursor.highest_seq {
            return Err(reject("hello_cursor_conflict"));
        }
        drop(tx);
        Ok(Some(spud_wire::msg::HelloAck {
            version: 1,
            device: e.device,
            asset_id: e.asset.clone(),
            epoch: e.epoch,
            limits: hello.limits.intersect(&Default::default()),
            streams: vec![spud_wire::msg::StreamCommit { stream: cursor.stream.clone(), committed_through: through }],
            pull: None,
            clear: None,
            blackbox: false,
        }))
    }
    pub(crate) fn verified_commit(
        &mut self,
        e: &crate::gateway::Enrollment,
        data: &spud_wire::msg::Data,
    ) -> Result<spud_wire::msg::CommitAck> {
        let result = self.verified_commit_transaction(e, data);
        if result.is_err() {
            let tx = self.queue.0.db_mut().immediate()?;
            tx.execute("INSERT INTO manager_wire_failures VALUES('failed_requests',1) ON CONFLICT(code) DO UPDATE SET count=min(9223372036854775807,count+1)",[])?;
            tx.commit()?;
        }
        result
    }
    fn verified_commit_transaction(
        &mut self,
        e: &crate::gateway::Enrollment,
        data: &spud_wire::msg::Data,
    ) -> Result<spud_wire::msg::CommitAck> {
        let projections = data.events.iter().map(|w| crate::projection::project(e, w)).collect::<Result<Vec<_>>>()?;
        let mut stage = self.detection.staged()?;
        let tx = self.queue.0.db_mut().immediate()?;
        stage.check_revision(&tx)?;
        readback(&tx, &stage, &mut self.wire.verified)?;
        let device = e.device.to_string();
        let stored: Vec<u8> = tx.query_row(
            "SELECT binding FROM manager_wire_peers WHERE device=?1 AND length(binding)<=8192",
            [&device],
            |r| r.get(0),
        )?;
        if stored != binding(e)? {
            return Err(reject("enrollment_binding_conflict"));
        }
        let peer = stage
            .detector
            .peers()
            .find(|p| p.device() == e.detector_device && p.stream() == 1)
            .ok_or(reject("unknown_peer"))?;
        let mut through: i64 = tx
            .query_row(
                "SELECT seq FROM manager_wire_cursors WHERE device=?1 AND epoch=?2",
                params![device, e.epoch],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let mut accepted = 0;
        let mut duplicates = 0;
        // The other active devices' unused reserves (their counts do not change in this batch).
        let mut reserve_of_device = i64::MAX;
        // Health records one device may have waiting, when the room is shared: see below.
        let mut health_cap = i64::MAX;
        // The most this device may ever have waiting: its own ceiling, and the ordinary room less
        // every other active device's full reserve.
        let mut allowance = ORDINARY_RECORDS.min(self.wire.max_records).min(self.wire.max_device_records);
        let others_unused: Option<i64> = match self.wire_shares.clone() {
            None => None,
            Some(shares) => {
                let mut counts = std::collections::BTreeMap::<String, i64>::new();
                let mut statement = tx.prepare("SELECT device, count(*) FROM manager_wire_records GROUP BY device")?;
                let mut rows = statement.query([])?;
                while let Some(row) = rows.next()? {
                    counts.insert(row.get(0)?, row.get(1)?);
                }
                drop(rows);
                drop(statement);
                let unused = shares
                    .active
                    .iter()
                    .filter(|d| **d != device)
                    .map(|d| shares.reserve.saturating_sub(counts.get(d).copied().unwrap_or(0)).max(0))
                    .fold(0i64, i64::saturating_add);
                reserve_of_device = shares.reserve;
                // A device's own reserve, or its equal part of the room kept for health records
                // if that is larger: within its reserve a device can always store health records,
                // and no device's health records can take the whole store.
                let active = i64::try_from(shares.active.len().max(1)).unwrap_or(i64::MAX);
                let health_room = self.wire.max_records.saturating_sub(ORDINARY_RECORDS.min(self.wire.max_records));
                health_cap = shares.reserve.max(health_room / active);
                let others = i64::try_from(shares.active.iter().filter(|d| **d != device).count()).unwrap_or(i64::MAX);
                allowance = allowance.min(
                    ORDINARY_RECORDS.min(self.wire.max_records).saturating_sub(shares.reserve.saturating_mul(others)),
                );
                Some(unused)
            }
        };
        // (records, records that are not health, this device's records), and per source.
        let mut totals: Option<(i64, i64, i64)> = None;
        let mut by_source: Option<std::collections::BTreeMap<String, i64>> = None;
        // This device's last drained (epoch, sequence), read once per batch when first needed.
        let mut floor: Option<Option<(i64, i64)>> = None;
        for (wire, p) in data.events.iter().zip(projections) {
            let body = wire.record.canonical_bytes(16384).map_err(|e| reject(e.code()))?;
            let old: Option<(Vec<u8>,String)> = tx.query_row("SELECT body,digest FROM manager_wire_records WHERE device=?1 AND epoch=?2 AND seq=?3 AND length(body)<=16384",params![device,e.epoch,wire.seq],|r| Ok((r.get(0)?,r.get(1)?))).optional()?;
            if let Some((old, sha)) = old {
                if digest(&old) != sha || old != body {
                    return Err(reject("wire_replay_conflict"));
                }
                // The readback at the start of this transaction covers duplicates too.
                duplicates += 1;
                continue;
            }
            // A record that has left the gateway store is still a duplicate, judged by
            // the digest its tombstone keeps; a different body is still a conflict.
            if self.wire.drain
                && let Some(sha) = drained_digest(&tx, &device, e.epoch, wire.seq)?
            {
                if digest(&body) != sha {
                    return Err(reject("wire_replay_conflict"));
                }
                duplicates += 1;
                continue;
            }
            // At or below what has left the store, and its tombstone is gone (outside the kept
            // window, or of an older epoch): it can no longer be told from a different body
            // under an old sequence (an agent whose state went back in time). Refused, never
            // acknowledged, so such a record is never lost silently.
            if self.wire.drain {
                if floor.is_none() {
                    floor = Some(
                        tx.query_row(
                            "SELECT epoch,seq FROM manager_wire_drained_through WHERE device=?1",
                            [&device],
                            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                        )
                        .optional()?,
                    );
                }
                if let Some(Some((epoch, seq))) = floor
                    && (e.epoch < epoch || (e.epoch == epoch && wire.seq <= seq))
                {
                    return Err(reject("wire_replay_beyond_window"));
                }
            }
            if wire.seq != through + 1 {
                return Err(reject("wire_sequence_gap"));
            }
            // Store totals are read once per batch (each was a scan of every stored record, for
            // every record) and then kept exact as this batch adds rows.
            let (count, ordinary, device_count) = match totals {
                Some(t) => t,
                None => {
                    let (count, ordinary): (i64, i64) = tx.query_row(
                        "SELECT count(*),coalesce(sum(source!='health'),0) FROM manager_wire_records",
                        [],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?;
                    let device_count: i64 = if self.wire.max_device_records == i64::MAX && others_unused.is_none() {
                        0
                    } else {
                        tx.query_row("SELECT count(*) FROM manager_wire_records WHERE device=?1", [&device], |r| {
                            r.get(0)
                        })?
                    };
                    (count, ordinary, device_count)
                }
            };
            // Each source's waiting records, read once per batch and kept exact as it adds rows.
            if by_source.is_none() {
                let mut counts = std::collections::BTreeMap::new();
                let mut statement =
                    tx.prepare("SELECT source,count(*) FROM manager_wire_records WHERE device=?1 GROUP BY source")?;
                let mut rows = statement.query([&device])?;
                while let Some(row) = rows.next()? {
                    counts.insert(row.get::<_, String>(0)?, row.get::<_, i64>(1)?);
                }
                by_source = Some(counts);
            }
            let counts = by_source.get_or_insert_with(Default::default);
            let source_count = counts.get(&wire.record.source).copied().unwrap_or(0);
            let source_full = source_count >= source_share(allowance.max(1), &wire.record.source, counts);
            // Past its own reserve, a record of any kind may only borrow room that leaves every
            // other active device's unused reserve free in the whole store, and an ordinary one
            // also in the room for ordinary records. So with the consumer stopped, whatever one
            // device sends, in any order and of any kind, every other active device can still
            // store as many records as its reserve.
            let over_share = match others_unused {
                Some(unused) if device_count >= reserve_of_device => {
                    let room = self.wire.max_records.saturating_sub(count);
                    let ordinary_room = ORDINARY_RECORDS.min(self.wire.max_records).saturating_sub(ordinary);
                    room.saturating_sub(1) < unused || (!p.health && ordinary_room.saturating_sub(1) < unused)
                }
                _ => false,
            };
            let health_full = p.health && source_count >= health_cap;
            if count >= self.wire.max_records
                || device_count >= self.wire.max_device_records
                || over_share
                || health_full
                || store_byte_budget_full(self.wire.max_bytes, &tx)?
                || (!p.health && ordinary >= ORDINARY_RECORDS)
                || source_full
                || stage.state.evidence_count >= MAX_DURABLE_EVIDENCE
            {
                return Err(reject("manager_admission_full"));
            }
            let key = input_key(peer, &p.event)?;
            let id = input_event_id(peer, &p.event)?;
            let mut sink = TransactionSink {
                tx: &tx,
                key: &key,
                event_id: &id,
                input: p.event,
                bytes: None,
                failed: false,
                verified: true,
                peer,
            };
            let outcome =
                stage.detector.process(peer, p.event, stage.detector.manager_seconds(), &mut sink).map_err(detected)?;
            if sink.failed || !outcome.observation.accepted {
                return Err(reject("verified_detector_refusal"));
            }
            let retained = sink.bytes.take().ok_or(reject("detection_evidence_missing"))?;
            // The UNIQUE event keys of drained rows: the same outcome as the row still present.
            if self.wire.drain
                && let Some(epoch) = drained_event_epoch(&tx, &device, &p.id)?
            {
                return Err(reject(if epoch == e.epoch { "verified_detector_refusal" } else { "manager_store_failure" }));
            }
            stage.state.evidence_count += 1;
            stage.state.evidence_chain = evidence_chain(&stage.state.evidence_chain, &key, &id, &digest(&retained))?;
            tx.execute(
                "INSERT INTO manager_wire_records VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![device, e.epoch, wire.seq, p.id, wire.record.source, &body, digest(&body)],
            )?;
            if self.wire.drain {
                tx.execute(
                    "INSERT INTO manager_wire_arrivals VALUES(?1,?2)",
                    params![tx.last_insert_rowid(), unix_seconds()],
                )?;
            }
            stage.state.wire_count += 1;
            stage.state.wire_chain = digest(&encode(&(
                &stage.state.wire_chain,
                (&device, e.epoch, wire.seq, &p.id, &wire.record.source, digest(&body)),
            ))?);
            if p.health {
                tx.execute("INSERT INTO manager_wire_health VALUES(?1,1,?2,0) ON CONFLICT(device) DO UPDATE SET records=min(9223372036854775807,records+1),through_seq=excluded.through_seq",params![device,wire.seq])?;
            }
            totals = Some((
                count.saturating_add(1),
                ordinary.saturating_add(i64::from(wire.record.source != "health")),
                if self.wire.max_device_records == i64::MAX && others_unused.is_none() { 0 } else { device_count.saturating_add(1) },
            ));
            by_source.get_or_insert_with(Default::default).insert(wire.record.source.clone(), source_count.saturating_add(1));
            through = wire.seq;
            accepted += 1;
        }
        persist_findings(&tx, &stage.detector)?;
        tx.execute("INSERT INTO manager_wire_cursors VALUES(?1,?2,?3) ON CONFLICT(device) DO UPDATE SET epoch=excluded.epoch,seq=excluded.seq",params![device,e.epoch,through])?;
        self.detection = stage.commit(tx)?;
        self.wire.commits = self.wire.commits.saturating_add(1);
        if duplicates > 0 {
            self.wire.duplicate_batches = self.wire.duplicate_batches.saturating_add(1);
        }
        Ok(spud_wire::msg::CommitAck {
            stream: data.stream.clone(),
            epoch: e.epoch,
            committed_through: through,
            accepted,
            duplicates,
        })
    }
    /// Bounded immutable input readback. No model/case/notification eligibility.
    pub fn verified_evidence(&self, limit: u32) -> Result<Value> {
        read_wire(self.queue.0.db(), limit)
    }
    pub fn verified_health(&self) -> Result<Value> {
        read_wire_health(self.queue.0.db())
    }
    /// Records stored, database bytes, commits since this process opened the store,
    /// and commits that contained at least one duplicate.
    pub(crate) fn wire_usage(&self) -> Result<WireUsage> {
        let db = self.queue.0.db();
        let records: i64 = db.query_row("SELECT count(*) FROM manager_wire_records", [], |r| r.get(0))?;
        let pages: i64 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let page: i64 = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let bytes = u64::try_from(pages.max(0)).unwrap_or(0).saturating_mul(u64::try_from(page.max(0)).unwrap_or(0));
        let failure = |code: &str| -> Result<u64> {
            let n: Option<i64> = db
                .query_row("SELECT count FROM detection_failures WHERE code=?1", [code], |r| r.get(0))
                .optional()?;
            Ok(u64::try_from(n.unwrap_or(0).max(0)).unwrap_or(0))
        };
        Ok(WireUsage {
            records,
            bytes,
            detector_resets: failure(ADOPTED_DETECTOR_RESET)?,
            peers_restored: failure(PEER_RESTORED)?,
            commits: self.wire.commits,
            duplicate_batches: self.wire.duplicate_batches,
            max_records: self.wire.max_records,
            max_bytes: self.wire.max_bytes,
        })
    }
}
pub(crate) struct WireUsage {
    pub records: i64,
    pub bytes: u64,
    /// Opens on which the detector could not read its snapshot and started blank.
    pub detector_resets: u64,
    /// Enrolled peers given back to such a detector at their next hello.
    pub peers_restored: u64,
    pub commits: u64,
    pub duplicate_batches: u64,
    pub max_records: i64,
    pub max_bytes: u64,
}
fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}
/// Per device: the epoch and last sequence that left the store. At most 64 rows, and their
/// counts must add up to the checkpoint's drained total.
fn drained_floors(db: &Connection, drained: u64) -> Result<std::collections::BTreeMap<String, (i64, i64)>> {
    let mut st = db.prepare("SELECT device,epoch,seq,count FROM manager_wire_drained_through ORDER BY peer LIMIT 65")?;
    let mut rows = st.query([])?;
    let mut out = std::collections::BTreeMap::new();
    let mut total = 0u64;
    while let Some(row) = rows.next()? {
        let (device, epoch, seq, count): (String, i64, i64, i64) = (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?);
        let count = u64::try_from(count).map_err(|_| reject("wire_drain_integrity"))?;
        if out.len() >= 64 || seq < 1 || count < 1 || out.insert(device, (epoch, seq)).is_some() {
            return Err(reject("wire_drain_integrity"));
        }
        total = total.saturating_add(count);
    }
    if total != drained {
        return Err(reject("wire_drain_integrity"));
    }
    Ok(out)
}
fn drained_digest(db: &Connection, device: &str, epoch: i64, seq: i64) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT d.digest FROM manager_wire_drained d JOIN manager_wire_drained_through t ON t.peer=d.peer WHERE t.device=?1 AND d.epoch=?2 AND d.seq=?3 AND length(d.digest)=64",
            params![device, epoch, seq],
            |r| r.get(0),
        )
        .optional()?)
}
fn drained_event_epoch(db: &Connection, device: &str, event_id: &str) -> Result<Option<i64>> {
    Ok(db
        .query_row(
            "SELECT d.epoch FROM manager_wire_drained d JOIN manager_wire_drained_through t ON t.peer=d.peer WHERE t.device=?1 AND d.event_id=?2",
            params![device, event_id],
            |r| r.get(0),
        )
        .optional()?)
}
/// Delete the tombstones outside each device's window: every one of an epoch older than the
/// device's last drained one, and those of that epoch at or below its last drained sequence
/// less [`DRAINED_WINDOW`]. Oldest first, devices in table order, at most [`PRUNE_PER_DRAIN`]
/// in all. Returns how many were deleted.
fn prune_drained(tx: &Connection) -> Result<i64> {
    let mut st = tx.prepare("SELECT peer,epoch,seq FROM manager_wire_drained_through ORDER BY peer LIMIT 65")?;
    let floors = st
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(st);
    let mut removed = 0i64;
    for (peer, epoch, seq) in floors {
        let left = PRUNE_PER_DRAIN - removed;
        if left <= 0 {
            break;
        }
        let n = tx.execute(
            "DELETE FROM manager_wire_drained WHERE (peer,epoch,seq) IN (SELECT peer,epoch,seq FROM manager_wire_drained WHERE peer=?1 AND (epoch,seq)<=(?2,?3) ORDER BY epoch,seq LIMIT ?4)",
            params![peer, epoch, seq.saturating_sub(DRAINED_WINDOW), left],
        )?;
        removed = removed.saturating_add(i64::try_from(n).unwrap_or(i64::MAX));
    }
    Ok(removed)
}
/// After a drain, per device with a last drained record: its newest tombstone is that record's
/// (same epoch and sequence, a full digest), so the window always ends at the device's floor and
/// no tombstone lies above it; and unless this drain reached [`PRUNE_PER_DRAIN`], no tombstone
/// is left outside the window, so a device holds at most [`DRAINED_WINDOW`].
fn validate_windows(tx: &Connection, capped: bool) -> Result<()> {
    let mut st = tx.prepare("SELECT peer,epoch,seq FROM manager_wire_drained_through ORDER BY peer LIMIT 65")?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        let (peer, epoch, seq): (i64, i64, i64) = (row.get(0)?, row.get(1)?, row.get(2)?);
        let newest: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT epoch,seq,length(digest) FROM manager_wire_drained WHERE peer=?1 ORDER BY epoch DESC,seq DESC LIMIT 1",
                [peer],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if newest != Some((epoch, seq, 64)) {
            return Err(reject("wire_drain_integrity"));
        }
        if !capped {
            let old: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM manager_wire_drained WHERE peer=?1 AND (epoch,seq)<=(?2,?3))",
                params![peer, epoch, seq.saturating_sub(DRAINED_WINDOW)],
                |r| r.get(0),
            )?;
            if old {
                return Err(reject("wire_drain_integrity"));
            }
        }
    }
    Ok(())
}
/// Gateway drain bookkeeping for health.
pub(crate) struct DrainUsage {
    pub drained: u64,
    pub oldest_stored_at: Option<i64>,
}
impl Manager {
    /// Gateway store only: create the drain tables and let commits consult them.
    pub(crate) fn enable_wire_drain(&mut self) -> Result<()> {
        self.queue.0.db().execute_batch(DRAIN_DDL)?;
        self.wire.drain = true;
        Ok(())
    }
    pub(crate) fn drain_usage(&self) -> Result<DrainUsage> {
        let db = self.queue.0.db();
        let oldest: Option<i64> = db.query_row("SELECT min(stored_at) FROM manager_wire_arrivals", [], |r| r.get(0))?;
        Ok(DrainUsage { drained: self.detection.state.wire_drain.as_ref().map_or(0, |d| d.drained), oldest_stored_at: oldest })
    }
    /// Digest of a record that has left the store, if it has.
    pub(crate) fn drained_record_digest(&self, device: &str, epoch: i64, seq: i64) -> Result<Option<String>> {
        if !self.wire.drain {
            return Ok(None);
        }
        drained_digest(self.queue.0.db(), device, epoch, seq)
    }
    /// Remove up to `max` of the oldest stored records, oldest first, while each one is at or
    /// below `through_rowid`, is not the newest stored record, and `released` says the
    /// consumer has it. Each removed record
    /// leaves a tombstone with its digest and event id; the integrity chains move their base
    /// past it. One transaction: either every listed record leaves or none does.
    /// In the same transaction, the tombstones that fall out of their device's window
    /// ([`DRAINED_WINDOW`]) are deleted, at most [`PRUNE_PER_DRAIN`]; a drain that removes no
    /// record writes nothing. `fault` is a test fault (see [`DrainFault`]).
    pub(crate) fn drain_wire(
        &mut self,
        through_rowid: i64,
        max: u32,
        released: &dyn Fn(&str, i64, i64) -> bool,
        fault: Option<DrainFault>,
    ) -> Result<Drained> {
        self.drain_wire_transaction(through_rowid, max, released, fault)
    }
    fn drain_wire_transaction(
        &mut self,
        through_rowid: i64,
        max: u32,
        released: &dyn Fn(&str, i64, i64) -> bool,
        fault: Option<DrainFault>,
    ) -> Result<Drained> {
        if !self.wire.drain {
            return Err(reject("wire_drain_unavailable"));
        }
        let mut stage = self.detection.staged()?;
        let tx = self.queue.0.db_mut().immediate()?;
        stage.check_revision(&tx)?;
        readback(&tx, &stage, &mut self.wire.verified)?;
        let mut drain = stage.state.wire_drain.clone().unwrap_or_else(|| WireDrain {
            drained: 0,
            wire_base: digest(b"spudguard.wire.genesis.v1"),
            evidence_base: digest(b"spudguard.offline-evidence.genesis.v2"),
        });
        // The newest row always stays: SQLite gives a new row max(rowid)+1, so removing the
        // newest would let a later record reuse a rowid, and the export position is a rowid.
        let newest: Option<i64> = tx.query_row("SELECT max(rowid) FROM manager_wire_records", [], |r| r.get(0))?;
        let through_rowid = through_rowid.min(newest.unwrap_or(0).saturating_sub(1));
        let mut done = 0u32;
        while done < max {
            let oldest: Option<(i64, String, i64, i64, String, String, String)> = tx
                .query_row(
                    "SELECT rowid,device,epoch,seq,event_id,source,digest FROM manager_wire_records ORDER BY rowid LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
                )
                .optional()?;
            let Some((rowid, device, epoch, seq, event_id, source, sha)) = oldest else {
                break;
            };
            if rowid > through_rowid || !released(&device, epoch, seq) {
                break;
            }
            // The oldest evidence row must be this record's: both were written in one transaction.
            let evidence: (i64, String, String, Vec<u8>, String) = tx.query_row(
                "SELECT rowid,id,event_id,CASE WHEN length(body)<=2048 THEN body END,digest FROM detection_evidence ORDER BY rowid LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
            let (evidence_rowid, key, event_key, bytes, evidence_sha) = evidence;
            let saved: StoredEvidence =
                spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::with_max_bytes(MAX_EVIDENCE_BYTES))
                    .map_err(|_| reject("wire_drain_order"))?;
            let peer_id: String =
                tx.query_row("SELECT detector_id FROM manager_wire_peers WHERE device=?1", [&device], |r| r.get(0))?;
            if saved.schema != "spudguard.verified-evidence.v2"
                || saved.peer_stream != 1
                || digest(&encode(&saved.peer_device)?) != peer_id
                || i64::try_from(saved.input.epoch).ok() != Some(epoch)
                || i64::try_from(saved.input.sequence).ok() != Some(seq)
                || key != input_key_for(saved.peer_device, saved.peer_stream, &saved.input)?
            {
                return Err(reject("wire_drain_order"));
            }
            drain.wire_base =
                digest(&encode(&(&drain.wire_base, (&device, epoch, seq, &event_id, &source, &sha)))?);
            drain.evidence_base = evidence_chain(&drain.evidence_base, &key, &event_key, &evidence_sha)?;
            drain.drained = drain.drained.saturating_add(1);
            tx.execute(
                "INSERT INTO manager_wire_drained_through(device,epoch,seq,count) VALUES(?1,?2,?3,1) ON CONFLICT(device) DO UPDATE SET epoch=excluded.epoch,seq=excluded.seq,count=count+1",
                params![device, epoch, seq],
            )?;
            let peer: i64 =
                tx.query_row("SELECT peer FROM manager_wire_drained_through WHERE device=?1", [&device], |r| r.get(0))?;
            tx.execute("INSERT INTO manager_wire_drained VALUES(?1,?2,?3,?4,?5)", params![peer, epoch, seq, sha, event_id])?;
            tx.execute("DELETE FROM detection_evidence WHERE rowid=?1", [evidence_rowid])?;
            tx.execute("DELETE FROM manager_wire_records WHERE rowid=?1", [rowid])?;
            tx.execute("DELETE FROM manager_wire_arrivals WHERE record=?1", [rowid])?;
            if source == "health" {
                tx.execute("UPDATE manager_wire_health SET records=records-1 WHERE device=?1", [&device])?;
                tx.execute("DELETE FROM manager_wire_health WHERE device=?1 AND records<=0", [&device])?;
            }
            stage.state.wire_count = stage.state.wire_count.checked_sub(1).ok_or(reject("wire_drain_integrity"))?;
            stage.state.evidence_count =
                stage.state.evidence_count.checked_sub(1).ok_or(reject("wire_drain_integrity"))?;
            done += 1;
            if fault == Some(DrainFault::AfterRecords(done)) {
                return Err(reject("wire_drain_fault"));
            }
        }
        if done == 0 {
            return Ok(Drained::default());
        }
        stage.state.wire_drain = Some(drain);
        let pruned = prune_drained(&tx)?;
        let capped = pruned >= PRUNE_PER_DRAIN;
        // The drained state must read back exactly as the next full readback will check it.
        validate_drained(&tx, &stage.state)?;
        validate_windows(&tx, capped)?;
        if fault == Some(DrainFault::BeforeCommit) {
            return Err(reject("wire_drain_fault"));
        }
        self.detection = stage.commit(tx)?;
        Ok(Drained { records: done, pruned: u32::try_from(pruned).unwrap_or(u32::MAX), capped })
    }
}
pub(crate) fn read_wire(db: &Connection, limit: u32) -> Result<Value> {
    let (state, _) = load_readback(db)?;
    validate_wire(db, &state)?;
    validate_evidence(db, &state)?;
    if !(1..=100).contains(&limit) {
        return Err(reject("invalid_query"));
    }
    let mut st = db.prepare("SELECT device,epoch,seq,body,digest FROM manager_wire_records WHERE length(body)<=16384 ORDER BY rowid LIMIT ?1")?;
    let rows = st.query_map([limit], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (device, epoch, seq, body, sha) = row?;
        if digest(&body) != sha {
            return Err(reject("wire_state_integrity"));
        }
        out.push(Value::Object(object([
            ("device", device.into()),
            ("epoch", epoch.into()),
            ("sequence", seq.into()),
            (
                "record",
                spud_proto::strict::parse(&body, &spud_proto::strict::Limits::EVENT)
                    .map_err(|_| reject("wire_state_integrity"))?,
            ),
            ("provenance", "mtls_enrolled_observation_unverified".into()),
            ("native_verified", false.into()),
            ("action_authority", false.into()),
        ])));
    }
    Ok(Value::Array(out))
}
pub(crate) fn read_wire_health(db: &Connection) -> Result<Value> {
    let (state, _) = load_readback(db)?;
    validate_wire(db, &state)?;
    validate_evidence(db, &state)?;
    let records: i64 = db.query_row("SELECT coalesce(sum(records),0) FROM manager_wire_health", [], |r| r.get(0))?;
    Ok(Value::Object(object([
        ("health_records", records.into()),
        ("live_verified", false.into()),
        ("clock_verified", false.into()),
        ("model_jobs", 0.into()),
        ("pages", 0.into()),
        ("execution", "none".into()),
    ])))
}

fn wire_bindings(db: &Connection) -> Result<String> {
    let mut st = db.prepare("SELECT device,CASE WHEN length(binding)<=8192 THEN binding END,detector_id FROM manager_wire_peers ORDER BY device LIMIT 65")?;
    let mut rows = st.query([])?;
    let mut bytes = Vec::new();
    let mut n = 0;
    while let Some(row) = rows.next()? {
        n += 1;
        if n > 64 {
            return Err(reject("wire_peer_capacity"));
        }
        let device: String = row.get(0)?;
        let binding: Vec<u8> = row.get(1)?;
        let detector_id: String = row.get(2)?;
        if detector_id.len() != 64 {
            return Err(reject("wire_binding_integrity"));
        }
        bytes.extend(encode(&(device, binding, detector_id))?);
    }
    Ok(digest(&bytes))
}

impl Manager {
    fn refuse_verified_simulation(&self, device: Id) -> Result<()> {
        let (state, _) = load_readback(self.queue.0.db())?;
        validate_wire(self.queue.0.db(), &state)?;
        let verified: bool = self.queue.0.db().query_row(
            "SELECT EXISTS(SELECT 1 FROM manager_wire_peers WHERE detector_id=?1)",
            [digest(&encode(&device)?)],
            |r| r.get(0),
        )?;
        if verified {
            return Err(reject("verified_peer_not_simulated"));
        }
        Ok(())
    }
}

#[cfg(test)]
impl Manager {
    /// Test only: give enrolled devices with nothing stored the drained history an older build
    /// leaves (one that kept every tombstone), written in SQL in one transaction: for each
    /// `(device, epoch, older, n)`, a tombstone for each of the sequences `1..=older` of
    /// `epoch - 1` and `1..=n` of `epoch`, its floor `(epoch, n)` with count `older + n`, its
    /// cursor at `n`, and the checkpoint's drained total. The store must hold no record.
    pub(crate) fn test_add_drained_history(&mut self, devices: &[(String, i64, i64, i64)]) -> Result<()> {
        let mut stage = self.detection.staged()?;
        let tx = self.queue.0.db_mut().immediate()?;
        stage.check_revision(&tx)?;
        if stage.state.wire_count != 0 || stage.state.evidence_count != 0 {
            return Err(reject("test_store_not_empty"));
        }
        let mut drain = stage.state.wire_drain.clone().unwrap_or_else(|| WireDrain {
            drained: 0,
            wire_base: stage.state.wire_chain.clone(),
            evidence_base: stage.state.evidence_chain.clone(),
        });
        for (device, epoch, older, n) in devices {
            tx.execute(
                "INSERT INTO manager_wire_drained_through(device,epoch,seq,count) VALUES(?1,?2,?3,?4)",
                params![device, epoch, n, older + n],
            )?;
            let peer: i64 =
                tx.query_row("SELECT peer FROM manager_wire_drained_through WHERE device=?1", [device], |r| r.get(0))?;
            for (e, count) in [(epoch - 1, *older), (*epoch, *n)] {
                tx.execute(
                    "WITH RECURSIVE s(i) AS (SELECT 1 WHERE ?3>0 UNION ALL SELECT i+1 FROM s WHERE i<?3)
                     INSERT INTO manager_wire_drained SELECT ?1,?2,i,printf('%064x',i),'evt-'||printf('%032x%016x%016x',?1,?2,i) FROM s",
                    params![peer, e, count],
                )?;
            }
            tx.execute(
                "INSERT INTO manager_wire_cursors VALUES(?1,?2,?3) ON CONFLICT(device) DO UPDATE SET epoch=excluded.epoch,seq=excluded.seq",
                params![device, epoch, n],
            )?;
            drain.drained += u64::try_from(older + n).map_err(|_| reject("test_history"))?;
        }
        stage.state.wire_drain = Some(drain);
        validate_wire(&tx, &stage.state)?;
        self.detection = stage.commit(tx)?;
        Ok(())
    }
}
