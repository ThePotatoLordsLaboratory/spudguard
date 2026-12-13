use crate::{
    Error, Result, VERSION,
    adapters::{FixtureNormalizer, NotifyAdmission, QueuePort, SegmentDigests},
    fixture::PinnedFixture,
    object,
};
use spud_ai::{
    inference::transport::InferenceTransport,
    verdict::{AliasMap, VerdictScope},
};
use spud_core::queue::{WorkQueue, hooks::QueueHooks};
use spud_proto::{Map, Value, strict::Limits, types::Timestamp};
use spud_store::fs::{ModeRule, read_private_file_bounded};
use std::path::{Component, Path, PathBuf};

const MARKER: &[u8] = b"spudguard.offline-manager.v1\nno-live-transports\n";
/// Marks live-shadow state: live input, and still no publisher, model or executor.
pub(crate) const LIVE_MARKER: &[u8] = b"spudguard.shadow-live.v1\nlive-input-no-transports\n";
/// Hot cases a live-shadow queue may hold.
pub const LIVE_MAX_EVENTS: u32 = 10_000;

/// The two kinds of state directory. Neither can be opened as the other.
struct StateKind {
    marker: &'static str,
    marker_bytes: &'static [u8],
    other_marker: &'static str,
    mismatch: &'static str,
    queue_file: &'static str,
    archive_file: &'static str,
    max_events: u32,
    /// Answer sealed-part lookups from the index instead of sweeping every part.
    indexed: bool,
    /// Keep state across upgrades: accept a detection checkpoint another build wrote.
    adopt_other_build: bool,
    /// The page limit the queue database is opened with, in bytes.
    queue_bytes: u64,
    /// The byte capacity the queue's admission counts against (at most `queue_bytes`).
    queue_capacity: u64,
}
const OFFLINE: StateKind = StateKind {
    marker: "OFFLINE-ONLY",
    marker_bytes: MARKER,
    other_marker: "SHADOW-LIVE",
    mismatch: "offline_state_marker_mismatch",
    queue_file: "offline-queue.sqlite",
    archive_file: "offline-archive.sqlite",
    max_events: 1000,
    indexed: false,
    adopt_other_build: false,
    queue_bytes: spud_core::queue::QUEUE_BYTES,
    queue_capacity: spud_core::queue::QUEUE_BYTES,
};
const LIVE: StateKind = StateKind {
    marker: "SHADOW-LIVE",
    marker_bytes: LIVE_MARKER,
    other_marker: "OFFLINE-ONLY",
    mismatch: "shadow_state_marker_mismatch",
    queue_file: "shadow-queue.sqlite",
    archive_file: "shadow-archive.sqlite",
    max_events: LIVE_MAX_EVENTS,
    indexed: true,
    adopt_other_build: true,
    // The manager's own bookkeeping lives beside the cases: see [`crate::queue_budget`].
    queue_bytes: crate::queue_budget::LIVE_QUEUE_BYTES,
    queue_capacity: crate::queue_budget::LIVE_QUEUE_BYTES,
};
pub const MAX_STEPS: u32 = 100;
/// This seam cannot submit events, mutate source evidence, change severity or authorize actions.
/// A later parent adapter can call the independent detector here and return bounded metadata.
pub trait DetectionReview {
    fn annotation(&mut self, event: &Map) -> Result<Value>;
}
/// The default records the missing detector honestly; it never labels anything benign.
pub struct DetectionUnavailable;
impl DetectionReview for DetectionUnavailable {
    fn annotation(&mut self, _: &Map) -> Result<Value> {
        Ok(Value::Object(object([("status", "not_connected".into()), ("execution", "none".into())])))
    }
}

/// No in-memory persistence fallback. All state is owned by the existing WorkQueue/outbox ports.
pub struct Manager {
    pub(crate) queue: QueuePort,
    pub(crate) detection: crate::durable::DurableDetection,
    state: PathBuf,
    /// Host labels for evidence. Unconfigured by default: nothing is labelled.
    pub(crate) names: spud_ai::registry::SiteEnrollment,
    kind: &'static StateKind,
    /// Tighter admission ceiling for the gateway process. Offline replay leaves the
    /// historical caps (1_000 records, no byte ceiling) untouched.
    pub(crate) wire: WireMeter,
    /// The gateway's share per device ([`WireShares`]); none in other stores.
    pub(crate) wire_shares: Option<WireShares>,
    /// Shared with the queue's admission hook: cases from agent records queue a notification.
    agent_notify: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The live system's messages (`[publication] role = "live"`), shared with the admission hook.
    live_messages: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Shared with the queue's admission hook: closing by class in shadow ([`crate::closing`]),
    /// empty unless the live loop opened it.
    closing: crate::closing::Slot,
    /// Shared with the queue's admission hook: actions decided in shadow ([`crate::actions`]),
    /// empty unless the live loop opened it.
    actions: crate::actions::Slot,
}
/// The gateway's waiting room, shared fairly: every active device is guaranteed `reserve`
/// waiting records, and a device past its reserve may borrow from the common room only while
/// what is left still holds every other active device's unused reserve. One device's burst can
/// therefore never take the room another device is guaranteed; when even its own reserve is
/// full and nothing can be borrowed, the answer stays a refusal (`manager_admission_full`),
/// and the agent keeps the records and sends them again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct WireShares {
    pub reserve: i64,
    /// Device ids (as the store writes them) of the active devices.
    pub active: std::collections::BTreeSet<String>,
}

/// Record and byte ceilings checked before a new wire record is stored.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WireMeter {
    pub max_records: i64,
    pub max_bytes: u64,
    pub commits: u64,
    pub duplicate_batches: u64,
    /// Records one device may have waiting. Offline replay: no per-device ceiling.
    pub max_device_records: i64,
    /// Gateway store only: drained records leave a tombstone so a resend is still a duplicate.
    pub drain: bool,
    /// `PRAGMA data_version` when the stored wire state was last read back in full and found
    /// consistent. `None` until then and after any failed transaction (see `durable::readback`).
    pub verified: Option<i64>,
}
impl Default for WireMeter {
    fn default() -> Self {
        Self {
            max_records: 1000,
            max_bytes: u64::MAX,
            commits: 0,
            duplicate_batches: 0,
            max_device_records: i64::MAX,
            drain: false,
            verified: None,
        }
    }
}
const GATEWAY_STORE: StateKind = StateKind {
    marker: "GATEWAY-STORE",
    marker_bytes: b"spudguard.gateway-store.v1\nwire-records\n",
    other_marker: "SHADOW-LIVE",
    mismatch: "gateway_store_marker_mismatch",
    queue_file: "gateway-queue.sqlite",
    archive_file: "gateway-archive.sqlite",
    max_events: 1000,
    indexed: false,
    // A gateway is upgraded in place and must keep what agents delivered. The first upgrade
    // of the live manager failed on exactly this: the new build refused the old build's state.
    adopt_other_build: true,
    queue_bytes: GATEWAY_STORE_BYTES,
    // The wire records have their own budget (`set_wire_budget`); the queue's admission keeps
    // the default capacity.
    queue_capacity: spud_core::queue::QUEUE_BYTES,
};
#[derive(Debug, serde::Serialize)]
pub struct ReplayAck {
    pub fixture_sha256: String,
    pub accepted: usize,
    pub duplicates: usize,
    pub durable: bool,
    pub offline_only: bool,
}
#[derive(Debug, serde::Serialize)]
pub struct StepReport {
    pub processed: u32,
    pub investigated: u32,
    pub incomplete: u32,
    /// Fixed code for the last incomplete case; never model or evidence text.
    pub last_reason: Option<String>,
    pub execution: &'static str,
    pub model_adapter: &'static str,
}
/// Largest part one sealing batch may produce.
const SEAL_BATCH_BYTES: i64 = 16 * 1024 * 1024;
/// How far SQLite's own page limit of a gateway store lies above the configured byte budget,
/// so that admission's check against the budget always refuses before SQLite does.
const WIRE_PAGE_HEADROOM: u64 = 4 * 1024 * 1024;
/// The page limit a gateway store is opened with: the largest byte budget a gateway may be
/// given (1 GiB) and the margin above it. [`Manager::set_wire_budget`] then sets the limit that
/// goes with the configured budget. Opening with the queue's own 32 MiB would refuse a store
/// that has, within its budget, grown past that.
const GATEWAY_STORE_BYTES: u64 = 1024 * 1024 * 1024 + WIRE_PAGE_HEADROOM;
/// What one sealing pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct SealReport {
    pub parts: u32,
    pub records: u64,
}
/// The cold side of a state directory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ColdUsage {
    /// Archived cases not yet sealed into a part.
    pub waiting_records: i64,
    pub archive_file_bytes: u64,
    pub sealed_parts: i64,
    pub sealed_records: i64,
    pub sealed_bytes: i64,
    pub part_limit: i64,
}
/// Publication simulations exercise the REAL outbox state machine. Never a real transport.
#[derive(Clone, Copy)]
pub enum OfflinePublication {
    TestAccepted,
    TestFailure,
    TestRateLimited(u32),
}

/// Paths must be explicitly private replay artifacts, never system/live service paths.
pub fn check_replay_path(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Error::new("offline_absolute_path_required"));
    }
    let canonical = std::fs::canonicalize(path)?;
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let candidates = [PathBuf::from("/tmp"), project.join("target"), project.join("../private/replay")];
    for root in candidates {
        if let Ok(root) = std::fs::canonicalize(root)
            && canonical != root
            && canonical.starts_with(&root)
        {
            return Ok(());
        }
    }
    Err(Error::new("deployment_path_refused"))
}

pub(crate) const REPORT_STATE_MARKERS: [&str; 5] = [
    "OFFLINE-ONLY", "SHADOW-LIVE", "GATEWAY-STORE", crate::replay_explain::MARKER_FILE, crate::agent_sequences::MARKER_FILE,
];

/// Resolve a private output parent and refuse nested manager states or offline reports.
pub(crate) fn report_parent(path: &Path, state_refused: &'static str, lookup_failed: &'static str) -> Result<PathBuf> {
    let parent = std::fs::canonicalize(path)?;
    check_replay_path(&parent)?;
    spud_store::fs::check_private_dir(path)?;
    for dir in parent.ancestors() {
        if check_replay_path(dir).is_err() {
            break;
        }
        for marker in REPORT_STATE_MARKERS {
            match std::fs::symlink_metadata(dir.join(marker)) {
                Ok(_) => return Err(Error::new(state_refused)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(Error::new(lookup_failed)),
            }
        }
    }
    Ok(parent)
}
impl Manager {
    /// Requires an existing 0700 directory named offline-manager-*. It must be empty
    /// on first use. The marker prevents adoption of an existing/live queue.
    pub fn open(state: &Path) -> Result<Self> {
        Self::open_with_detection(state, spud_detect::Config::default())
    }
    /// Explicit offline retain-only rule selection; policy must match on restart.
    pub fn open_with_detection(state: &Path, config: spud_detect::Config) -> Result<Self> {
        crate::durable::validate_offline_config(&config)?;
        check_replay_path(state)?;
        spud_store::fs::check_private_dir(state)?;
        if !state.file_name().and_then(|s| s.to_str()).is_some_and(|s| s.starts_with("offline-manager-")) {
            return Err(Error::new("offline_state_name_required"));
        }
        Self::open_state(state, config, &OFFLINE, false, None, None)
    }
    /// Live-shadow state requires a private `shadow-manager-*` directory, initially empty except for a validated plan.
    /// It takes live input but, like offline state, has no publisher, model or executor,
    /// and every case in it is marked as a shadow copy.
    pub fn open_shadow_live(state: &Path, config: spud_detect::Config) -> Result<Self> {
        Self::open_shadow_live_with_admission(state, config, false, None, None)
    }
    pub(crate) fn open_shadow_live_with_admission(
        state: &Path,
        config: spud_detect::Config,
        network_first: bool,
        agent_new_cases_per_window: Option<i64>,
        cache_size_kib: Option<u32>,
    ) -> Result<Self> {
        crate::durable::validate_offline_config(&config)?;
        if !state.is_absolute() || state.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(Error::new("offline_absolute_path_required"));
        }
        spud_store::fs::check_private_dir(state)?;
        if !state.file_name().and_then(|s| s.to_str()).is_some_and(|s| s.starts_with("shadow-manager-")) {
            return Err(Error::new("shadow_state_name_required"));
        }
        Self::open_state(state, config, &LIVE, network_first, agent_new_cases_per_window, cache_size_kib)
    }
    fn open_state(
        state: &Path,
        config: spud_detect::Config,
        kind: &'static StateKind,
        network_first: bool,
        agent_new_cases_per_window: Option<i64>,
        cache_size_kib: Option<u32>,
    ) -> Result<Self> {
        if state.join(kind.other_marker).try_exists()? {
            return Err(Error::new("state_mode_mismatch"));
        }
        let marker = state.join(kind.marker);
        let first_state = !marker.try_exists()?;
        if first_state {
            for entry in std::fs::read_dir(state)? {
                // The CLI may have provisioned only a validated plan before the
                // first live start. Never adopt a queue or any other existing state.
                if kind.marker != LIVE.marker
                    || entry?.file_name() != spud_store::HOST_RESOURCES_FILENAME
                    || spud_store::load_host_resources(&state.join(spud_store::HOST_RESOURCES_FILENAME))?.is_none()
                {
                    return Err(Error::new("existing_state_refused"));
                }
            }
            spud_store::fs::create_private_file_excl(&marker)?;
            spud_store::fs::write_private_file_atomic(&marker, kind.marker_bytes)?;
        }
        if read_private_file_bounded(&marker, 128, ModeRule::ExactlyOwnerRw)? != kind.marker_bytes {
            return Err(Error::new(kind.mismatch));
        }
        let sealed: Box<dyn spud_core::queue::hooks::SealedDigests> = if kind.indexed {
            Box::new(crate::cold_index::IndexedDigests::default())
        } else {
            Box::new(SegmentDigests)
        };
        let agent_notify = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let live_messages = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closing = crate::closing::Slot::default();
        let actions = crate::actions::Slot::default();
        let hooks = QueueHooks {
            // The extra inputs exist only in live state; `indexed` is what marks it here.
            admission: Box::new(NotifyAdmission {
                native_feeds: kind.indexed,
                network_first,
                agent_new_cases_per_window,
                agent_notify: agent_notify.clone(),
                live_messages: live_messages.clone(),
                closing: closing.clone(),
                actions: actions.clone(),
            }),
            sealed,
            formats: Box::new(crate::feeds::Validator),
            ..Default::default()
        };
        let work_queue = WorkQueue::open_with_cache(
            &state.join(kind.queue_file),
            kind.max_events,
            3,
            hooks,
            kind.queue_bytes,
            kind.queue_capacity,
            cache_size_kib,
        )?.with_network_first(network_first);
        let mut queue = QueuePort::new(work_queue);
        crate::count_commits(queue.0.db_mut().conn_mut())?;
        queue.0.db().execute_batch(
            "CREATE TABLE IF NOT EXISTS manager_replay_sources(
            event_id TEXT NOT NULL,fixture_sha256 TEXT NOT NULL,collector_id TEXT NOT NULL,
            PRIMARY KEY(event_id,fixture_sha256))",
        )?;
        let other_build =
            if kind.adopt_other_build { crate::durable::OtherBuild::Adopt } else { crate::durable::OtherBuild::Refuse };
        let detection = crate::durable::DurableDetection::open(queue.0.db_mut(), config, first_state, other_build)?;
        Ok(Self {
            queue,
            detection,
            state: state.to_owned(),
            names: Default::default(),
            kind,
            wire: WireMeter::default(),
            wire_shares: None,
            agent_notify,
            live_messages,
            closing,
            actions,
        })
    }
    /// The state directory this manager owns.
    pub(crate) fn state_dir(&self) -> &Path {
        &self.state
    }
    /// The closing step's slot, shared with the admission hook.
    pub(crate) fn closing_slot(&self) -> &crate::closing::Slot {
        &self.closing
    }
    /// The action step's slot, shared with the admission hook.
    pub(crate) fn actions_slot(&self) -> &crate::actions::Slot {
        &self.actions
    }
    /// Whether a case from agent records admitted from now on queues a notification (the live
    /// loop sets this from `[feeds.agents] cases`; off by default).
    pub(crate) fn set_agent_case_notifications(&self, on: bool) {
        self.agent_notify.store(on, std::sync::atomic::Ordering::SeqCst);
    }
    /// Whether the notifications queued from now on are the live system's (`[publication] role
    /// = "live"`; set by the live loop, off by default): the real text and priority instead of the
    /// test ones, and the gateway device's, the storage servers' and the flow collector's high
    /// and critical cases queue one too.
    pub(crate) fn set_live_messages(&self, on: bool) {
        self.live_messages.store(on, std::sync::atomic::Ordering::SeqCst);
    }
    /// Wire store owned by the gateway. Not an offline-replay directory and not a
    /// live-shadow directory: the name is fixed, and either of those markers is refused.
    #[cfg(test)]
    pub(crate) fn open_gateway_store(state: &Path) -> Result<Self> {
        Self::open_gateway_store_with_cache(state, None)
    }

    pub(crate) fn open_gateway_store_with_cache(state: &Path, cache_size_kib: Option<u32>) -> Result<Self> {
        crate::durable::validate_offline_config(&spud_detect::Config::default())?;
        if !state.is_absolute() || state.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(Error::new("gateway_absolute_path_required"));
        }
        spud_store::fs::check_private_dir(state)?;
        if state.file_name().and_then(|s| s.to_str()) != Some("gateway-store") {
            return Err(Error::new("gateway_store_name_required"));
        }
        if state.join("SHADOW-LIVE").try_exists()? || state.join("OFFLINE-ONLY").try_exists()? {
            return Err(Error::new("gateway_state_refused"));
        }
        let mut manager = Self::open_state(state, spud_detect::Config::default(), &GATEWAY_STORE, false, None, cache_size_kib)?;
        manager.enable_wire_drain()?;
        Ok(manager)
    }
    /// Lower the wire admission ceiling. The durable hard caps stay in place.
    pub(crate) fn set_wire_budget(&mut self, max_records: i64, max_bytes: u64) -> Result<()> {
        if !(1..=1000).contains(&max_records) || !(1024 * 1024..=1024 * 1024 * 1024).contains(&max_bytes) {
            return Err(Error::new("store_budget"));
        }
        self.wire.max_records = max_records;
        self.wire.max_bytes = max_bytes;
        // The store is a queue database and was opened with the queue's own page limit (32 MiB),
        // below what the gateway may be given (64 MiB by default). At the lower one SQLite refused
        // every write that needed a new page (`store_disk_full`), long before admission's own
        // orderly check against `max_bytes` could say the store was full. The configured budget
        // is the limit: SQLite's is set a little above it, so admission always refuses first.
        let db = self.queue.0.db();
        let page: i64 = db.pragma_query_value(None, "page_size", |r| r.get(0))?;
        let page = u64::try_from(page).ok().filter(|p| *p > 0).ok_or_else(|| Error::new("store_budget"))?;
        let pages = (max_bytes.saturating_add(WIRE_PAGE_HEADROOM) / page).max(spud_core::queue::QUEUE_BYTES / page);
        let pages = i64::try_from(pages).map_err(|_| Error::new("store_budget"))?;
        db.pragma_update(None, "max_page_count", pages)?;
        Ok(())
    }
    /// Share the waiting room per device ([`WireShares`]). `reserve` times the number of
    /// active devices must fit in the room for ordinary records.
    pub(crate) fn set_wire_shares(&mut self, reserve: i64, active: std::collections::BTreeSet<String>) -> Result<()> {
        let devices = i64::try_from(active.len()).map_err(|_| Error::new("store_budget"))?;
        let room = crate::durable::ORDINARY_RECORDS.min(self.wire.max_records);
        if reserve < 1 || reserve.saturating_mul(devices) > room {
            return Err(Error::new("store_budget"));
        }
        self.wire_shares = Some(WireShares { reserve, active });
        Ok(())
    }
    /// Records one device may have waiting, at most the global record ceiling.
    pub(crate) fn set_wire_device_budget(&mut self, max_device_records: i64) -> Result<()> {
        if !(1..=self.wire.max_records).contains(&max_device_records) {
            return Err(Error::new("store_budget"));
        }
        self.wire.max_device_records = max_device_records;
        Ok(())
    }
    /// Use the operator's validated enrollment table for host labels.
    #[must_use]
    pub fn with_enrollment(mut self, names: spud_ai::registry::SiteEnrollment) -> Self {
        self.names = names;
        self
    }
    /// The enrollment table in use.
    pub fn names(&self) -> &spud_ai::registry::SiteEnrollment {
        &self.names
    }
    /// ACK is constructed only AFTER WorkQueue's atomic FULL-synchronous commit.
    /// Lost ACK is replayable using the same pinned fixture; dedup is durable.
    pub fn replay(&mut self, fixture: &PinnedFixture, now: Timestamp) -> Result<ReplayAck> {
        let mut bytes = Vec::new();
        for record in &fixture.records {
            let record_bytes = spud_proto::canonical::to_vec(record);
            if bytes.len().saturating_add(record_bytes.len()).saturating_add(1) > 4 * 1024 * 1024 {
                return Err(Error::new("fixture_replay_budget"));
            }
            bytes.extend(record_bytes);
            bytes.push(b'\n');
        }
        let hash = spud_proto::digest::sha256_hex(&bytes);
        let admitted = spud_core::recovery::replay_bytes(
            &mut self.queue.0,
            &bytes,
            hash.as_str(),
            &FixtureNormalizer(fixture),
            now,
        )?;
        // Queue commit precedes this separate, FULL-synchronous provenance commit.
        // A failure here yields NO ACK; replay repairs the receipt via durable dedup.
        // Source identity is independent of fixture packaging, so rebatching does not
        // create a new case or notification for the same normalized record.
        let tx = self.queue.0.db_mut().immediate()?;
        for record in &fixture.records {
            use spud_core::recovery::Normalizer;
            let event = FixtureNormalizer(fixture).normalize(record)?;
            let id = event.get("event_id").and_then(Value::as_str).ok_or(Error::new("invalid_event"))?;
            let receipts: i64 = tx.query_row("SELECT count(*) FROM manager_replay_sources", [], |r| r.get(0))?;
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM manager_replay_sources WHERE event_id=?1 AND fixture_sha256=?2)",
                (id, fixture.sha256.as_str()),
                |r| r.get(0),
            )?;
            if receipts >= 10000 && !exists {
                return Err(Error::new("offline_provenance_capacity"));
            }
            tx.execute(
                "INSERT OR IGNORE INTO manager_replay_sources VALUES(?1,?2,?3)",
                (id, fixture.sha256.as_str(), fixture.collector.as_str()),
            )?;
        }
        tx.commit()?;
        Ok(ReplayAck {
            fixture_sha256: fixture.sha256.clone(),
            accepted: admitted.accepted,
            duplicates: admitted.duplicates,
            durable: true,
            offline_only: true,
        })
    }
    /// Exactly `steps` maximum claims, each using the existing queue's lease/attempt budget.
    /// Transport adapters must bound their own duration; this synchronous offline driver
    /// never starts threads, sleepers or a competing scheduler.
    pub fn review(
        &mut self,
        model: &mut dyn InferenceTransport,
        detector: &mut dyn DetectionReview,
        now: Timestamp,
        steps: u32,
    ) -> Result<StepReport> {
        if !(1..=MAX_STEPS).contains(&steps) {
            return Err(Error::new("invalid_step_budget"));
        }
        let mut report = StepReport {
            processed: 0,
            investigated: 0,
            incomplete: 0,
            last_reason: None,
            execution: "none",
            model_adapter: model.adapter_name(),
        };
        for _ in 0..steps {
            let Some(claim) = self.queue.0.claim(now, model.lease_seconds())? else { break };
            let seed = claim.event.get("event_id").and_then(Value::as_str).ok_or(Error::new("invalid_event"))?;
            let fixture: Option<String> = self.queue.0.db().query_row(
                "SELECT min(fixture_sha256) FROM manager_replay_sources WHERE event_id=?1",
                [seed],
                |r| r.get(0),
            )?;
            let mut provenance = Map::new();
            if let Some(hash) = fixture {
                provenance.insert("fixture_sha256".into(), hash.into());
            }

            let outcome = if provenance.contains_key("fixture_sha256") {
                review_one(&claim.event, &self.names, model, detector, &mut provenance)
            } else {
                Err(Error::new("offline_replay_receipt_missing"))
            };
            self.queue.0.assert_current(&claim, now)?;
            let mut result = match outcome {
                Ok(r) => r,
                Err(e) => object([("status", "incomplete".into()), ("reason", e.code().into())]),
            };
            result.insert("review_attempt".into(), Value::Object(provenance));
            result.insert("execution".into(), "none".into());
            result.insert("manager_version".into(), VERSION.into());
            result.insert("package_version".into(), env!("CARGO_PKG_VERSION").into());
            result.insert("model_adapter".into(), model.adapter_name().into());
            result.insert("real_inference_verified".into(), false.into());
            result.insert("source_alert_retained".into(), true.into());
            result.insert("source_event_sha256".into(), spud_proto::digest::digest_map(&claim.event).as_str().into());
            result.insert("offline_replay".into(), claim.event.get("offline_replay").cloned().unwrap_or(Value::Null));
            self.queue.0.finish(&claim, &result, now)?;
            report.processed += 1;
            if result.get("status").and_then(Value::as_str) == Some("investigated") {
                report.investigated += 1;
            } else {
                report.incomplete += 1;
                report.last_reason = result.get("reason").and_then(Value::as_str).map(str::to_owned);
            }
            if matches!(result.get("reason").and_then(Value::as_str), Some("inference_busy" | "inference_rate_limited"))
            {
                break;
            }
        }
        Ok(report)
    }
    /// Explicit operator retry, not an automatic retry loop; attempts/counters never reset.
    pub fn retry(&mut self, event_id: &str) -> Result<()> {
        self.queue.0.retry(event_id).map_err(Into::into)
    }
    pub fn case(&self, event_id: &str) -> Result<spud_cases::cases::Case> {
        Ok(spud_cases::queue::hot_get(self.queue.0.db(), event_id)?)
    }
    pub fn cases(&self, limit: i64) -> Result<Map> {
        let queue = spud_cases::queue::ReadOnlyQueue::open(&self.state.join(self.kind.queue_file), false)?;
        Ok(spud_cases::case_query::query_cases(
            &queue,
            false,
            &Default::default(),
            spud_cases::case_query::Order::Oldest,
            limit,
            0,
        )?)
    }
    pub fn health(&self) -> Result<Value> {
        Ok(self.queue.0.health()?)
    }
    /// Bounded metadata-only retained outbox query; never exposes model or raw source text.
    pub fn outbox(&self, limit: u32) -> Result<Value> {
        outbox_query(self.queue.0.db(), limit)
    }

    /// Test-only publication outcome, with the same durable claim/retry/rate limits as notify.
    /// No callback can smuggle a real transport into this API.
    pub fn simulate_publication(&mut self, outcome: OfflinePublication, now: Timestamp) -> Result<bool> {
        let conn = self.queue.0.db_mut();
        let Some(claim) = spud_notify::outbox::claim_batch(conn, now.as_f64())? else { return Ok(false) };
        use spud_notify::outbox::PublishOutcome;
        let outcome = match outcome {
            OfflinePublication::TestAccepted => PublishOutcome::Accepted { message_id: None },
            OfflinePublication::TestFailure => PublishOutcome::Failed { code: "offline_test_failure" },
            OfflinePublication::TestRateLimited(retry_after_secs) => PublishOutcome::RateLimited { retry_after_secs },
        };
        spud_notify::outbox::finish_batch(conn, &claim, &outcome, now.as_f64())?;
        Ok(true)
    }
    /// Close up to `max` pending cases that no model will review. The source alert stays
    /// retained and the case is recorded as incomplete, never as clean. With the closing step
    /// open, each case's closing decision is recorded in the same transaction
    /// ([`crate::closing::finish`]); the case ends exactly as without it.
    pub fn finish_unreviewed(&mut self, now: Timestamp, max: u32) -> Result<u32> {
        let mut done = 0;
        while done < max {
            let Some(claim) = self.queue.0.claim(now, 120)? else { break };
            let result = object([
                ("status", "incomplete".into()),
                ("reason", "shadow_no_model".into()),
                ("source_alert_retained", true.into()),
                ("execution", "none".into()),
            ]);
            crate::closing::finish(self, &claim, &result, &[], now)?;
            done += 1;
        }
        Ok(done)
    }
    /// Move up to one batch of finished cases older than `hot_seconds` (at least an hour) to the
    /// cold archive, and drop receipts for cases that have left the hot queue. Evidence is
    /// moved, never deleted.
    pub fn retain(&mut self, now: Timestamp, hot_seconds: i64) -> Result<usize> {
        let opts = spud_cases::retention::RetentionOptions { age_seconds: hot_seconds, ..Default::default() };
        let cold = self.state.join(self.kind.archive_file);
        let outcome = spud_cases::retention::archive_completed(&mut self.queue, &cold, now.as_f64(), opts)?;
        if outcome.archived > 0 {
            self.queue
                .0
                .db()
                .execute("DELETE FROM manager_replay_sources WHERE event_id NOT IN (SELECT id FROM events)", [])?;
        }
        Ok(outcome.archived)
    }
    /// Seal archived cases into immutable parts, one batch of `batch_records` at a time, for
    /// as long as a full batch is waiting and at most `max_parts` times. The hot queue is
    /// written only in the last step of each batch, so batches stay small.
    pub fn seal_cases(&mut self, now: Timestamp, batch_records: i64, max_parts: u32) -> Result<SealReport> {
        use spud_cases::segments::{MAX_ARCHIVED, MAX_BYTES, SegmentStore, read_connection};
        let mut report = SealReport::default();
        let cold = self.state.join(self.kind.archive_file);
        if !(1..=MAX_ARCHIVED).contains(&batch_records) {
            return Err(Error::new("seal_batch_records"));
        }
        if !cold.try_exists()? {
            return Ok(report);
        }
        let directory = self.segment_directory();
        for _ in 0..max_parts {
            let waiting: i64 =
                read_connection(&cold, None)?.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
            if waiting < batch_records && !directory.try_exists()? {
                break;
            }
            let mut store = SegmentStore::open(&directory)?;
            let unfinished = store.catalog()?.iter().any(|row| row.phase.as_str() != "sealed");
            if waiting < batch_records && !unfinished {
                store.close()?;
                break;
            }
            // A part prepared earlier is finished first and must fit whatever size it was
            // prepared with, even if the batch size has since been lowered.
            let (records, bytes) =
                if unfinished { (MAX_ARCHIVED, MAX_BYTES as i64) } else { (batch_records, SEAL_BATCH_BYTES) };
            let row = store.prepare(&cold, now.as_f64(), None, Some(records), Some(bytes))?;
            let outcome = store.seal(&mut self.queue, &cold, &row.sha256, now.as_f64(), None)?;
            store.close()?;
            report.parts += 1;
            report.records = report.records.saturating_add(u64::try_from(outcome.records).unwrap_or(0));
        }
        Ok(report)
    }
    /// Whether the manager still holds case `event_id` anywhere: the hot queue, the cold archive
    /// or a sealed part (through the sealed index). Read-only.
    pub(crate) fn case_known(&self, event_id: &str) -> Result<bool> {
        use spud_store::rusqlite::OptionalExtension;
        let hot: Option<i64> =
            self.queue.0.db().conn().query_row("SELECT 1 FROM events WHERE id=?1", [event_id], |r| r.get(0)).optional()?;
        if hot.is_some() {
            return Ok(true);
        }
        let cold = self.state.join(self.kind.archive_file);
        if cold.try_exists()? {
            let archived: Option<i64> = spud_cases::segments::read_connection(&cold, None)?
                .query_row("SELECT 1 FROM events WHERE id=?1", [event_id], |r| r.get(0))
                .optional()?;
            if archived.is_some() {
                return Ok(true);
            }
        }
        let conn = self.queue.0.db().conn();
        let attached: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_database_list WHERE name='closings')", [], |r| r.get(0))?;
        if attached {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM closings.sqlite_master WHERE type='table' AND name='phone_shadow_events')", [], |r| r.get(0),
            )?;
            if exists && conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM closings.phone_shadow_events e WHERE id=?1
                 AND EXISTS(SELECT 1 FROM closings.auto_outcomes o WHERE o.case_id=e.id AND o.sampled_day IS NOT NULL))",
                [event_id], |r| r.get::<_, bool>(0),
            )? { return Ok(true); }
        }
        if !self.kind.indexed {
            return Ok(false);
        }
        use spud_core::queue::hooks::SealedDigests;
        let found = crate::cold_index::IndexedDigests::default().find_digests(&self.segment_directory(), &[event_id])?;
        Ok(!found.is_empty())
    }
    fn segment_directory(&self) -> PathBuf {
        self.state.join("archive-segments")
    }
    /// Cases waiting in the cold archive and what has been sealed so far.
    pub fn cold_usage(&self) -> Result<ColdUsage> {
        use spud_cases::segments::{MAX_PARTS, SegmentReader, read_connection};
        let cold = self.state.join(self.kind.archive_file);
        let mut usage = ColdUsage { part_limit: MAX_PARTS, ..Default::default() };
        if cold.try_exists()? {
            usage.waiting_records =
                read_connection(&cold, None)?.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
            usage.archive_file_bytes = std::fs::metadata(&cold)?.len();
        }
        let directory = self.segment_directory();
        if directory.try_exists()? {
            for row in SegmentReader::open(&directory, None, None)?.sealed(false)? {
                usage.sealed_parts += 1;
                usage.sealed_records = usage.sealed_records.saturating_add(row.records);
                usage.sealed_bytes = usage.sealed_bytes.saturating_add(row.bytes);
            }
        }
        Ok(usage)
    }
    /// Hot cases by state, and the bytes the hot queue uses.
    pub fn hot_usage(&self) -> Result<(std::collections::BTreeMap<String, i64>, u64)> {
        let mut states = std::collections::BTreeMap::new();
        let mut statement = self.queue.0.db().prepare("SELECT state,count(*) FROM events GROUP BY state")?;
        for row in statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (state, count) = row?;
            states.insert(state, count);
        }
        Ok((states, self.queue.0.used_bytes()?))
    }
    /// Times this state was opened by a build other than the one that last wrote it.
    pub fn adoptions(&self) -> Result<i64> {
        use spud_store::rusqlite::OptionalExtension;
        let count: Option<i64> = self
            .queue
            .0
            .db()
            .query_row("SELECT count FROM detection_failures WHERE code=?1", [crate::durable::ADOPTED], |r| r.get(0))
            .optional()?;
        Ok(count.unwrap_or(0))
    }
    /// Outbox rows by state.
    pub fn notification_states(&self) -> Result<std::collections::BTreeMap<String, i64>> {
        let mut states = std::collections::BTreeMap::new();
        let mut statement = self.queue.0.db().prepare("SELECT state,count(*) FROM notifications GROUP BY state")?;
        for row in statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (state, count) = row?;
            states.insert(state, count);
        }
        Ok(states)
    }
    pub fn refuse_mutation(&self) -> Result<()> {
        Err(Error::new("validated_response_adapter_unavailable"))
    }
}

pub(crate) fn review_one(
    event: &Map,
    names: &dyn spud_ai::registry::AssetNames,
    model: &mut dyn InferenceTransport,
    detector: &mut dyn DetectionReview,
    provenance: &mut Map,
) -> Result<Map> {
    let detection = annotation(detector, event)?;
    // Detection metadata stays outside the prompt and cannot grant authority.
    let request = ReviewRequest::build(event, names, spud_proto::types::ContractVersion::V1, MachineSays::UNNAMED, None)?;
    request.ask(model, detection, provenance)
}

fn annotation(detector: &mut dyn DetectionReview, event: &Map) -> Result<Value> {
    let detection = detector.annotation(event)?;
    if spud_proto::canonical::to_vec(&detection).len() > 4096 {
        return Err(Error::new("detection_annotation_budget"));
    }
    Ok(detection)
}

/// What the review evidence of a version 2 request says about the machine a case is about.
/// Version 1 never uses it: its request marks every machine protected and not eligible, as it
/// always did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MachineSays {
    /// The site marks the machine protected, or does not name it.
    pub protected: bool,
    /// The site lets a containment class (restricting or isolating a guest) name it, and it is
    /// not protected.
    pub containment_eligible: bool,
}

impl MachineSays {
    /// What a machine the site does not name gets: protected, not eligible.
    pub(crate) const UNNAMED: Self = Self { protected: true, containment_eligible: false };
}

/// The review of one case in the verdict contract version asked. Version 1 is exactly
/// [`review_one`], byte for byte. Version 2 asks through the same client with
/// `spud_ai::verdict_v2::review_request`, its evidence telling the truth about the machine
/// (`machine`), and validates the answer as version 2 only; the stored verdict then carries
/// `contract_version`, `rule_assessment` and `proposed_action` beside version 1's members.
/// The live reviewer builds the request first and asks with [`review_prepared`]; this is the same
/// in one step (tests).
#[cfg(test)]
pub(crate) fn review_one_versioned(
    event: &Map,
    names: &dyn spud_ai::registry::AssetNames,
    model: &mut dyn InferenceTransport,
    detector: &mut dyn DetectionReview,
    provenance: &mut Map,
    version: spud_proto::types::ContractVersion,
    machine: MachineSays,
) -> Result<Map> {
    if version == spud_proto::types::ContractVersion::V1 {
        return review_one(event, names, model, detector, provenance);
    }
    let detection = annotation(detector, event)?;
    let request = ReviewRequest::build(event, names, version, machine, None)?;
    request.ask(model, detection, provenance)
}

/// The review of one case with a request already built and checked ([`ReviewRequest`]), as
/// [`review_one_versioned`] asks it: the detection annotation first, then these exact bytes.
pub(crate) fn review_prepared(
    event: &Map,
    request: &ReviewRequest,
    model: &mut dyn InferenceTransport,
    detector: &mut dyn DetectionReview,
    provenance: &mut Map,
) -> Result<Map> {
    let detection = annotation(detector, event)?;
    request.ask(model, detection, provenance)
}

/// One review request, built once: its evidence, its citation scope and the exact bytes sent.
/// The live reviewer builds and checks it before a call takes a place in the budget
/// ([`ReviewRequest::fits`]), then hands this same value to the call, so what was checked and
/// what is sent (and its recorded digests) cannot differ.
pub(crate) struct ReviewRequest {
    version: spud_proto::types::ContractVersion,
    shown: Shown,
    scope: VerdictScope,
    bytes: Vec<u8>,
}

/// What a review shows the model: evidence version 1 (the projected case), or an evidence
/// version 2 document fitted to the model's budget.
pub(crate) enum Shown {
    V1(spud_ai::evidence::CaseEvidence),
    V2(Box<spud_ai::evidence_v2::Fitted>),
}

/// What a version 2 document is gathered from ([`crate::review_gather::gather`]): the site's
/// machine facts, what is kept with the case, the stores, and the model's prompt budget it is
/// fitted to.
pub(crate) struct Gathering<'a> {
    pub machines: &'a crate::live_review::MachineFacts,
    pub kept: crate::review_gather::Kept,
    pub stores: &'a mut dyn crate::review_gather::Stores,
    pub guard: &'a spud_ai::budget::PromptGuard<'a>,
    /// The instruction version of the request (`[review] instruction_version`; version 1 is the
    /// request before, byte for byte).
    pub instruction: spud_ai::evidence_v2::InstructionVersion,
}

impl ReviewRequest {
    /// The request for the case whose seed is `event`, in contract `version` (version 1 ignores
    /// `machine`), in evidence version 1 when `gathering` is `None` and evidence version 2
    /// otherwise. Fails with the projector's, the gatherer's (`kind_not_built`) or the evidence
    /// check's own code; a version 2 document that does not fit the budget even with every
    /// droppable layer left out fails with `evidence_over_budget`.
    pub(crate) fn build(
        event: &Map,
        names: &dyn spud_ai::registry::AssetNames,
        version: spud_proto::types::ContractVersion,
        machine: MachineSays,
        gathering: Option<Gathering<'_>>,
    ) -> Result<Self> {
        use spud_proto::types::ContractVersion;
        let machine = if version == ContractVersion::V1 { MachineSays::UNNAMED } else { machine };
        let guard = gathering.as_ref().map(|g| (g.guard, g.instruction));
        let evidence = review_evidence(event, names, version, machine, gathering)?;
        let evidence = match (evidence, guard) {
            (Evidence::V1(evidence), _) => evidence,
            (Evidence::V2(document), Some((guard, instruction))) => {
                let fitted = spud_ai::evidence_v2::fit_version(&document, guard, instruction)?;
                let bytes = fitted.request.clone();
                let scope = fitted.scope.scope.clone();
                return Ok(Self { version, shown: Shown::V2(Box::new(fitted)), scope, bytes });
            }
            (Evidence::V2(_), None) => return Err(Error::new("evidence_version_unknown")),
        };
        let seed = event.get("event_id").and_then(Value::as_str).ok_or(Error::new("invalid_event"))?;
        let scope = VerdictScope {
            seed_id: seed.to_owned(),
            observed: [seed.to_owned()].into(),
            context_only: Default::default(),
            aliases: Some(AliasMap::assign([seed])?),
        };
        let bytes = spud_proto::canonical::to_vec(&spud_ai::verdict_v2::review_request(version, evidence.data(), &scope));
        Ok(Self { version, shown: Shown::V1(evidence), scope, bytes })
    }

    /// The request in verdict version 2 for a document already fitted to the model's budget
    /// ([`spud_ai::evidence_v2::fit`]): line 3 ([`crate::live_action`]) is shown the document
    /// line 2 was shown, not one gathered again.
    pub(crate) fn from_fitted(fitted: spud_ai::evidence_v2::Fitted) -> Self {
        let bytes = fitted.request.clone();
        let scope = fitted.scope.scope.clone();
        Self { version: spud_proto::types::ContractVersion::V2, shown: Shown::V2(Box::new(fitted)), scope, bytes }
    }

    /// The evidence version shown (1 or 2).
    pub(crate) fn evidence_version(&self) -> i64 {
        match self.shown {
            Shown::V1(_) => 1,
            Shown::V2(_) => 2,
        }
    }

    /// The instruction version the request names, when it is another than version 1 (decision
    /// K5): `None` for version 1 and for evidence version 1.
    pub(crate) fn instruction_version(&self) -> Option<i64> {
        let Shown::V2(_) = self.shown else { return None };
        spud_ai::evidence_v2::request_instruction_version(&self.bytes)
            .ok()
            .filter(|v| *v != spud_ai::evidence_v2::InstructionVersion::V1)
            .map(spud_ai::evidence_v2::InstructionVersion::number)
    }

    /// The evidence exactly as sent (for version 2 the fitted document).
    pub(crate) fn evidence_data(&self) -> &Value {
        match &self.shown {
            Shown::V1(e) => e.data(),
            Shown::V2(f) => f.evidence.data(),
        }
    }

    /// The fingerprint of the evidence sent (SHA-256 of its canonical form), as the call's
    /// provenance records it (`evidence_sha256`).
    pub(crate) fn fingerprint(&self) -> &str {
        match &self.shown {
            Shown::V1(e) => e.fingerprint(),
            Shown::V2(f) => f.evidence.fingerprint(),
        }
    }

    /// The evidence version 2 document exactly as sent, as canonical JSON text: the bytes whose
    /// SHA-256 is [`ReviewRequest::fingerprint`]. `None` for evidence version 1.
    pub(crate) fn document(&self) -> Option<String> {
        match &self.shown {
            Shown::V1(_) => None,
            Shown::V2(f) => Some(spud_proto::canonical::to_string(f.evidence.data())),
        }
    }

    /// Whether the request fits: within the transport's byte limit, and the messages the model
    /// service builds from it ([`spud_ai::inference::gate_request::review_messages`], the same on
    /// the gate and HTTP paths) within `guard`'s token budget and the gate's character limits.
    /// A version 2 request was fitted when it was built ([`spud_ai::evidence_v2::fit`]).
    pub(crate) fn fits(&self, guard: &spud_ai::budget::PromptGuard<'_>) -> bool {
        if self.bytes.len() > spud_ai::inference::transport::MAX_REQUEST_BYTES {
            return false;
        }
        if let Shown::V2(_) = self.shown {
            return true;
        }
        let Ok(text) = std::str::from_utf8(&self.bytes) else { return false };
        let messages = spud_ai::inference::gate_request::review_messages(self.version, text, &self.scope.seed_id);
        guard.check(&messages).is_ok()
    }

    /// Ask `model` with these exact bytes and validate the answer in this request's version (and,
    /// for evidence version 2, against the document's own citation scope).
    pub(crate) fn ask(&self, model: &mut dyn InferenceTransport, detection: Value, provenance: &mut Map) -> Result<Map> {
        use spud_proto::types::ContractVersion;
        let request = &self.bytes;
        let fingerprint = match &self.shown {
            Shown::V1(e) => e.fingerprint(),
            Shown::V2(f) => f.evidence.fingerprint(),
        };
        provenance.insert("evidence_sha256".into(), fingerprint.into());
        provenance.insert("request_sha256".into(), spud_proto::digest::sha256_hex(request).as_str().into());
        if self.version != ContractVersion::V1 {
            provenance.insert("verdict_version".into(), Value::from(self.version.number()));
        }
        if let Shown::V2(fitted) = &self.shown {
            // Ids, kinds and codes only: never a fact of the document.
            provenance.insert("evidence_version".into(), Value::from(2));
            let items = fitted.scope.items.iter().map(|i| {
                Value::Object(object([("event_id", i.event_id.as_str().into()), ("kind", i.kind.as_str().into())]))
            });
            provenance.insert("items".into(), Value::Array(items.collect()));
            provenance.insert("own_ids".into(), Value::Array(fitted.scope.own_ids.iter().map(|i| Value::from(i.as_str())).collect()));
            provenance.insert("dropped".into(), Value::Array(fitted.dropped.iter().map(|l| Value::from(l.code())).collect()));
        }
        if request.len() > spud_ai::inference::transport::MAX_REQUEST_BYTES {
            return Err(Error::new("inference_context_budget"));
        }
        let response = model.review(request, &self.scope)?;
        if response.len() > spud_ai::inference::transport::MAX_RESPONSE_BYTES {
            return Err(Error::new("inference_response_budget"));
        }
        let raw_digest = spud_proto::digest::sha256_hex(&response);
        provenance.insert("response_sha256".into(), raw_digest.as_str().into());
        provenance.insert("response_bytes".into(), response.len().into());
        let reply = spud_proto::strict::parse(&response, &Limits::with_max_bytes(spud_ai::verdict::MAX_VERDICT_BYTES))
            .map_err(|e| Error::new(e.code()))?;
        let verdict = match &self.shown {
            Shown::V2(fitted) => spud_ai::evidence_v2::validate_reply(&reply, &fitted.scope)?.verdict.to_value(),
            Shown::V1(_) if self.version == ContractVersion::V1 => {
                spud_ai::verdict::validate_model_verdict(&reply, &self.scope)?.to_value()
            }
            Shown::V1(_) => spud_ai::verdict_v2::validate_model_verdict_for(self.version, &reply, &self.scope)?.to_value(),
        };
        Ok(object([
            ("status", "investigated".into()),
            ("reason", "offline_validated_verdict".into()),
            ("verdict", verdict),
            ("evidence_sha256", fingerprint.into()),
            ("request_sha256", spud_proto::digest::sha256_hex(request).as_str().into()),
            ("response_sha256", raw_digest.as_str().into()),
            ("detection_annotation_untrusted", detection),
        ]))
    }
}

/// The evidence of a review, before it is fitted and sent.
pub(crate) enum Evidence {
    V1(spud_ai::evidence::CaseEvidence),
    V2(spud_ai::evidence_v2::EvidenceV2),
}

/// The evidence a review in contract `version` shows the model for the case whose seed is
/// `event`. Evidence version 1 (`gathering` is `None`): version 1 the projected evidence as it
/// is; version 2 with the machine's `protected` and `containment_eligible` set to what the site
/// says (`machine`). Evidence version 2: the document [`crate::review_gather::gather`] makes
/// from the stores (verdict version 2 only). The one place both review paths and `spudd
/// export-review-cases` build it, so an exported case always holds what the reviewer would be
/// shown.
pub(crate) fn review_evidence(
    event: &Map,
    names: &dyn spud_ai::registry::AssetNames,
    version: spud_proto::types::ContractVersion,
    machine: MachineSays,
    gathering: Option<Gathering<'_>>,
) -> Result<Evidence> {
    if let Some(g) = gathering {
        if version != spud_proto::types::ContractVersion::V2 {
            return Err(Error::new("evidence_version_needs_verdict_v2"));
        }
        return Ok(Evidence::V2(crate::review_gather::gather_in(event, g.machines, names, g.kept, g.stores, g.instruction)?));
    }
    let projected = spud_ai::projector::evidence_for(event, names)?;
    if version == spud_proto::types::ContractVersion::V1 {
        return Ok(Evidence::V1(projected));
    }
    Ok(Evidence::V1(with_machine(&projected, machine)?))
}

/// The projected evidence with its one asset's `protected` and `containment_eligible` set to
/// what the site says. Nothing else changes: no name, address or other fact is added.
fn with_machine(projected: &spud_ai::evidence::CaseEvidence, machine: MachineSays) -> Result<spud_ai::evidence::CaseEvidence> {
    let mut data = projected.data().clone();
    let assets = match &mut data {
        Value::Object(map) => map.get_mut("assets").and_then(|a| match a {
            Value::Array(items) => Some(items),
            _ => None,
        }),
        _ => None,
    };
    let Some(assets) = assets else { return Err(Error::new("invalid_case_evidence")) };
    for asset in assets.iter_mut() {
        if let Value::Object(asset) = asset {
            asset.insert("protected".into(), Value::Bool(machine.protected));
            asset.insert("containment_eligible".into(), Value::Bool(machine.containment_eligible && !machine.protected));
        }
    }
    Ok(spud_ai::evidence::CaseEvidence::new(&data)?)
}

/// Explicit missing adapter. Never substitutes a successful fake model response.
pub struct InferenceUnavailable;
impl InferenceTransport for InferenceUnavailable {
    fn exchange(&mut self, _: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        Err(spud_ai::error::AiError::rejected("offline_model_not_supplied"))
    }
}
/// Explicit hash-pinned MODEL FIXTURE, not Foundation-Sec or a live inference result.
pub struct ModelFixture {
    bytes: Vec<u8>,
}
impl ModelFixture {
    pub fn load(path: &Path, expected_sha256: &str) -> Result<Self> {
        check_replay_path(path)?;
        crate::fixture::valid_hash(expected_sha256)?;
        let bytes =
            read_private_file_bounded(path, spud_ai::verdict::MAX_VERDICT_BYTES as u64, ModeRule::ExactlyOwnerRw)?;
        if spud_proto::digest::sha256_hex(&bytes).as_str() != expected_sha256 {
            return Err(Error::new("model_fixture_hash_mismatch"));
        }
        Ok(Self { bytes })
    }
}
impl InferenceTransport for ModelFixture {
    fn exchange(&mut self, _: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        Ok(self.bytes.clone())
    }
}

/// Strictly read-only case/outbox view. Missing stores are never initialized.
pub struct ReadView {
    queue: spud_cases::queue::ReadOnlyQueue,
}
impl ReadView {
    pub fn open(state: &Path) -> Result<Self> {
        check_replay_path(state)?;
        spud_store::fs::check_private_dir(state)?;
        if read_private_file_bounded(&state.join("OFFLINE-ONLY"), 128, ModeRule::ExactlyOwnerRw)? != MARKER {
            return Err(Error::new("offline_state_marker_mismatch"));
        }
        Ok(Self { queue: spud_cases::queue::ReadOnlyQueue::open(&state.join("offline-queue.sqlite"), false)? })
    }
    pub fn verified_evidence(&self, limit: u32) -> Result<Value> {
        crate::durable::read_wire(self.queue.db(), limit)
    }
    pub fn verified_health(&self) -> Result<Value> {
        crate::durable::read_wire_health(self.queue.db())
    }
    pub fn detection(&self, limit: u32) -> Result<Value> {
        crate::durable::read_detection(self.queue.db(), limit)
    }
    pub fn cases(&self, limit: i64) -> Result<Map> {
        Ok(spud_cases::case_query::query_cases(
            &self.queue,
            false,
            &Default::default(),
            spud_cases::case_query::Order::Oldest,
            limit,
            0,
        )?)
    }
    pub fn outbox(&self, limit: u32) -> Result<Value> {
        outbox_query(self.queue.db(), limit)
    }
}
fn outbox_query(conn: &spud_store::rusqlite::Connection, limit: u32) -> Result<Value> {
    if !(1..=100).contains(&limit) {
        return Err(Error::new("invalid_query"));
    }
    let mut query =
        conn.prepare("SELECT event_id,severity,state,attempts FROM notifications ORDER BY created,event_id LIMIT ?1")?;
    let rows = query.query_map([limit], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
    })?;
    let mut records = Vec::new();
    for row in rows {
        let (id, severity, state, attempts) = row?;
        records.push(Value::Object(object([
            ("event_id", id.into()),
            ("severity", severity.into()),
            ("state", state.into()),
            ("attempts", attempts.into()),
        ])));
    }
    Ok(Value::Object(object([
        ("records", records.into()),
        ("offline_only", true.into()),
        ("phone_delivery_verified", false.into()),
        ("real_publication_verified", false.into()),
    ])))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod feed_byte_reserve_tests {
    use super::*;
    use std::{io::Write, os::unix::fs::PermissionsExt};

    #[test]
    fn look_ahead_passes_a_candidate_that_needs_more_pages_and_admits_the_fitting_one_once() {
        // Same live hooks and reserve fraction, smaller on-disk fixture.
        static FIXTURE: StateKind = StateKind {
            queue_bytes: spud_core::queue::QUEUE_BYTES,
            queue_capacity: spud_core::queue::QUEUE_BYTES,
            ..LIVE
        };
        let state = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let feed_path = state.path().join("flow.jsonl");
        let site = crate::site::SiteConfig::from_toml_str(&format!("schema=1\n[feeds]\nlook_ahead_after_refusal=true\n[feeds.flow]\npath={feed_path:?}")).unwrap();
        let start = Timestamp::from_secs_f64(1_800_000_000.0).unwrap();
        let mut manager = Manager::open_state(state.path(), spud_detect::Config::default(), &FIXTURE, false, None, None).unwrap();
        crate::day_counts::start(manager.queue.0.db_mut(), crate::day_counts::Kind::Cases, start.as_f64()).unwrap();
        let mut feeds = crate::feeds::Feeds::open(site.feeds(), site.flow(), state.path(), start).unwrap();
        let alert = |n: u32, high: bool, src: &str| {
            spud_flow::detector::Alert {
                bytes_last_hour: None,
                defense_flow_type: if high { "vertical_scan" } else { "new_admin_path" },
                distinct_hosts: None,
                distinct_ports: high.then_some(20),
                dst_network: Some("local".into()),
                dstip: Some("192.0.2.20".into()),
                dstport: (!high).then_some(22),
                list: None,
                mac: None,
                observed_at: start.as_f64() + f64::from(n) / 100.0,
                sampling_rate: None,
                src_network: "external".into(),
                srcip: src.into(),
                bytes: None,
                direction: None,
                in_if: None,
                out_if: None,
                packets: None,
                proto: None,
                proto_num: None,
                srcport: None,
                tcp_flags: None,
            }.to_json_line().unwrap()
        };
        let initial: Vec<_> = (0..30).flat_map(|n| alert(n, true, "203.0.113.7")).collect();
        std::fs::write(&feed_path, &initial).unwrap();
        for _ in 0..6 {
            feeds.poll(&mut manager, start, 0);
        }
        assert_eq!(feeds.health(start).unwrap()["flow"]["admitted"], 30);

        let head = alert(30, true, "203.0.113.7");
        let larger = alert(31, false, "2001:db8:1111:2222:3333:4444:5555:6666");
        let smaller = alert(32, false, "203.0.113.8");
        assert!(larger.len() > smaller.len());
        let projected = |line: &[u8]| {
            crate::flow_alerts::project(line, &crate::flow_alerts::Networks::of(site.flow()), start.as_f64()).unwrap()
        };
        let large_id = projected(&larger)["event_id"].as_str().unwrap().to_owned();
        let small_id = projected(&smaller)["event_id"].as_str().unwrap().to_owned();
        {
            let db = manager.queue.0.db();
            // Model the larger candidate's extra index/overflow space in its
            // admission transaction. The trigger only affects this fixture row.
            assert!(large_id.bytes().all(|c| c.is_ascii_hexdigit() || b"evt-".contains(&c)));
            db.execute_batch(&format!(
                "CREATE TABLE fixture_padding(payload BLOB);
                 CREATE TABLE fixture_large(payload BLOB);
                 CREATE TRIGGER fixture_large_write AFTER INSERT ON events
                 WHEN NEW.id='{large_id}' BEGIN INSERT INTO fixture_large VALUES(zeroblob(16384)); END;",
            )).unwrap();
            let page = db.query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0)).unwrap() as u64;
            let desired = manager.queue.0.ordinary_byte_limit() - page;
            let used = manager.queue.0.used_bytes().unwrap();
            let fill = ((desired - used) / page) * (page - 4);
            db.execute("INSERT INTO fixture_padding VALUES(zeroblob(?1))", [i64::try_from(fill).unwrap()]).unwrap();
            assert_eq!(manager.queue.0.used_bytes().unwrap(), desired);
        }
        let mut input = std::fs::OpenOptions::new().append(true).open(&feed_path).unwrap();
        for line in [&head, &larger, &smaller] {
            input.write_all(line).unwrap();
        }
        let counter = |manager: &Manager| {
            manager.queue.0.db().query_row(
                "SELECT value FROM counters WHERE name='ordinary_byte_reserve_refusals'", [], |r| r.get::<_, i64>(0),
            ).unwrap()
        };

        feeds.poll(&mut manager, start, 0);
        let first = feeds.health(start).unwrap();
        assert_eq!(first["flow"]["offset"], initial.len());
        assert_eq!(first["flow"]["pause_reason"], "feed_urgent_window_limit");
        assert_eq!(counter(&manager), 1);
        assert!(manager.case(&large_id).is_err());
        assert!(manager.case(&small_id).is_ok());
        assert_eq!(manager.hot_usage().unwrap().0.values().sum::<i64>(), 31);
        assert_eq!(feeds.waiting(start.as_f64())[0].1["urgent_ahead_admitted"], 1);
        let later = Timestamp::from_secs_f64(start.as_f64() + 61.0).unwrap();
        feeds.poll(&mut manager, later, 0);
        assert_eq!(feeds.health(later).unwrap()["flow"]["offset"], initial.len());
        assert_eq!(counter(&manager), 2);
        assert_eq!(feeds.waiting(later.as_f64())[0].1["urgent_ahead_admitted"], 1);
        assert_eq!(manager.hot_usage().unwrap().0.values().sum::<i64>(), 31);
        assert!(manager.case(&small_id).is_ok());
    }
}
