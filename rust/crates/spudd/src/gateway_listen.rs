//! Gateway process: one configured listener, a durable device registry, and an export
//! the offline manager can follow later.
//!
//! Importing this module binds nothing. A socket is opened only by [`start`] or [`run`].
//! Enrollment is a local operator command. No frame, hello, or peer address can add a device.
//! A batch is still acknowledged only by [`crate::gateway::Gateway::serve`], after the
//! existing durable commit.
//!
//! Guarantees (each kept by a sync, GATEWAY-INSTALL.md "Durability"):
//! - a batch is acknowledged only after the store commit that holds it (`synchronous=FULL`),
//!   so an acknowledged batch survives a power cut; a batch sent again is a duplicate (a
//!   drained one too, by its tombstone, while it is among its device's newest
//!   1024 drained sequences, `DRAINED_WINDOW`), never stored as new; one sent again
//!   from further back is refused (`wire_replay_beyond_window`), never acknowledged;
//! - a record leaves the store only after its export line is synced, the export position past
//!   it saved, and the consumer has acknowledged it;
//! - after a crash the export holds each stored record at most once and skips none: lines past
//!   the saved position are kept only when they are exactly the next stored rows;
//! - `health.json`, `contacts.json` and `counters.json` are advisory and rebuilt; they are not
//!   synced more often than every few seconds.
//!
//! Failure handling: an unauthenticated peer gets a short handshake deadline, one connection
//! per address at a time, and is refused for a while after repeated failures; it never
//! triggers store work and never holds a session slot. Handshakes in progress have pools of
//! their own: [`OPEN_HANDSHAKES`] any address may use, and `max_connections` more kept for
//! addresses an enrolled device has authenticated from, so connections that never finish a
//! handshake cannot keep enrolled devices out. Every maintenance step that fails is recorded with a fixed code and
//! `health.json` is still written. A stored record leaves the store only after its export
//! line is durable, the position is saved, and the consumer has acknowledged it.

pub use crate::gateway_export::{
    CONSUMER_ACK_NAME, CONSUMER_ACK_SCHEMA, ConsumerAck, ConsumerDevice, ExportLine, ExportPosition, FaultOp, Faults,
    consumer_ack_bytes, export_line, load_consumer_ack, load_export_position, load_shared_consumer_ack,
    parse_consumer_ack, parse_export_line, parse_export_position,
};
use crate::{
    Error, Result,
    gateway::{Budgets, Enrollment, Gateway, Registry},
    gateway_export::{EXPORT_NAME, Exporter, POSITION_NAME, rows_waiting_export},
    runtime::Manager,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use spud_detect::{Id, Level};
use spud_store::fs::{
    ModeRule, check_private_dir, current_uid, ensure_private_dir, open_private_append, read_private_file_bounded,
    read_trusted_config, sync_dir, write_private_file_atomic,
};
use spud_wire::{
    ids::{AssetId, DeviceId},
    tls::{self, SpkiPin},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Notify, Semaphore, mpsc, oneshot},
    task::JoinHandle,
};

mod add_floors;
pub use add_floors::{gateway_add_floors, gateway_add_floors_store_worker};
#[cfg(test)]
mod busy_tests;

const MARKER_NAME: &str = "GATEWAY";
const MARKER: &[u8] = b"spudguard.gateway.v1\nlistener\n";
const REGISTRY_SCHEMA: &str = "spudguard.gateway.registry.v1";
const REQUEST_SCHEMA: &str = "spudguard.gateway.enroll-request.v1";
const HEALTH_SCHEMA: &str = "spudguard.gateway.health.v2";
const CONTACTS_SCHEMA: &str = "spudguard.gateway.contacts.v1";
const COUNTERS_SCHEMA: &str = "spudguard.gateway.counters.v1";
const APPLIED_SCHEMA: &str = "spudguard.gateway.registry-applied.v1";
const AUDIT_NAME: &str = "audit.log";
const REGISTRY_NAME: &str = "registry.json";
const LOCK_NAME: &str = "registry.lock";
const PRIVATE_NAME: &str = "private";
const HEALTH_NAME: &str = "health.json";
const CONTACTS_NAME: &str = "contacts.json";
const COUNTERS_NAME: &str = "counters.json";
const APPLIED_NAME: &str = "registry-applied.json";
const STORE_NAME: &str = "gateway-store";
/// Health is refreshed at most this often after connections, and maintenance runs at most
/// this often after commits.
const REFRESH: Duration = Duration::from_millis(500);
/// Shortest time between two passes started by commits, and between two health rewrites. The
/// consumer polls every two seconds, so exporting more often than this buys nothing and costs
/// a sync, a position rewrite and a health rewrite each time.
const PASS_EVERY: Duration = Duration::from_secs(2);
/// The same while the store, or one device's share of it, is at least half full: draining
/// soon is then what keeps batches from being refused.
const PASS_EVERY_PRESSED: Duration = REFRESH;
/// Connections that may wait for a session slot when all are taken, and for how long.
const SLOT_WAITERS: usize = 16;
const SLOT_WAIT: Duration = Duration::from_secs(1);
/// A connection from an address that already has one waits this long for it to finish.
const SOURCE_WAIT: Duration = Duration::from_millis(250);
/// Failure window for one address.
const SOURCE_WINDOW: Duration = Duration::from_secs(10);
/// Addresses remembered at once. In memory only, never in health or logs.
const SOURCE_TABLE: usize = 256;
/// Connections waiting for their address's earlier connection to finish.
const SOURCE_PENDING: usize = 4;
/// Handshakes in progress that any address may hold at once. A known source (one an enrolled,
/// active device has authenticated from) also has a pool of `max_connections` of its own.
pub const OPEN_HANDSHAKES: usize = 8;
/// Known sources remembered at once (least recently authenticated forgotten first), and how
/// long one is remembered without a new authentication. In memory only.
const KNOWN_SOURCES: usize = 64;
const KNOWN_FOR: Duration = Duration::from_secs(24 * 60 * 60);
/// Records drained per maintenance pass.
const DRAIN_BATCH: u32 = 256;
/// The smallest share of the waiting room an active device is guaranteed (when it fits).
pub const MIN_DEVICE_RESERVE: u64 = 16;

/// The active devices' ids, as the store writes them.
fn active_ids(file: &RegistryFile) -> BTreeSet<String> {
    file.devices.iter().filter(|d| d.status == "active").map(|d| d.device.clone()).collect()
}

/// Refusal and session-end reasons written into `health.json`. Every key is always present.
pub const REFUSAL_REASONS: &[&str] = &[
    "unknown_device",
    "wrong_certificate",
    "plaintext",
    "tls_version",
    "alpn_mismatch",
    "session_capacity",
    "source_limit",
    "device_session_conflict",
    "handshake_deadline",
    "idle_deadline",
    "session_deadline",
    "frame_too_large",
    "revoked",
    "store_full",
    "peer_reset",
    "stream_corrupt",
    "protocol",
];

/// Codes under which a session is counted in `enrolled_refused`: it had passed the pinned
/// handshake and the registry lookup, so an enrolled, active device was refused. Every other
/// code is counted as `other`.
pub const ENROLLED_REFUSAL_CODES: &[&str] = &[
    "unknown_peer",
    "enrollment_binding_conflict",
    "peer_origin_conflict",
    "wire_peer_capacity",
    "hello_identity_policy",
    "hello_cursor_conflict",
    "hello_stream",
    "data_identity_policy",
    "wire_sequence_gap",
    "wire_replay_conflict",
    "manager_admission_full",
    "verified_detector_refusal",
    "manager_store_failure",
    "manager_busy",
    "stale_enrollment",
    "peer_not_enrolled",
    "device_session_conflict",
    "expected_hello",
    "unexpected_message",
    "session_frame_budget",
    "session_record_budget",
    "session_byte_budget",
    "batch_bytes",
    "read_deadline",
    "write_deadline",
    "session_deadline",
    "peer_reset",
    "stream_corrupt",
    "other",
];

fn enrolled_code(code: &str) -> &'static str {
    ENROLLED_REFUSAL_CODES.iter().copied().find(|c| *c == code && *c != "other").unwrap_or("other")
}

fn d_connections() -> u32 {
    4
}
fn d_per_device() -> u32 {
    1
}
fn d_handshake() -> u64 {
    10_000
}
fn d_preauth() -> u64 {
    2_000
}
fn d_preauth_source() -> u32 {
    1
}
fn d_preauth_failures() -> u32 {
    16
}
fn d_idle() -> u64 {
    10_000
}
fn d_session() -> u64 {
    30_000
}
fn d_frames() -> u32 {
    64
}
fn d_session_bytes() -> u64 {
    512 * 1024
}
fn d_session_records() -> u32 {
    256
}
fn d_store_records() -> u64 {
    1000
}
fn d_store_bytes() -> u64 {
    64 * 1024 * 1024
}
fn d_export_bytes() -> u64 {
    1024 * 1024
}
fn d_export_keep() -> u32 {
    3
}
fn d_reload() -> u64 {
    1_000
}
fn d_health() -> u64 {
    30_000
}
fn d_grace() -> u64 {
    5_000
}

/// Operator configuration. No field has a default bind address.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub state_dir: PathBuf,
    /// `host:port`. Port 0 asks the kernel for an ephemeral port. There is no default.
    pub listen: String,
    /// When false, `0.0.0.0` and `::` are refused.
    #[serde(default)]
    pub allow_unspecified_bind: bool,
    pub ca_file: PathBuf,
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
    /// Absolute directory, outside `state_dir`, holding `registry.json` (mode 0644) and a
    /// `private/` directory (0700) with `audit.log` and `registry.lock`. Owned by the
    /// operator, read-only to the gateway. Without it the registry lives in `state_dir`.
    #[serde(default)]
    pub registry_dir: Option<PathBuf>,
    /// 1..=4. The protocol runtime accepts at most four sessions.
    #[serde(default = "d_connections")]
    pub max_connections: u32,
    /// 1. The protocol runtime allows one session per device.
    #[serde(default = "d_per_device")]
    pub max_per_device: u32,
    /// 1..=10000. Handshake deadline, milliseconds.
    #[serde(default = "d_handshake")]
    pub handshake_ms: u64,
    /// 100..=5000. Time from accept to an authenticated peer, milliseconds. The lesser of
    /// this and `handshake_ms` applies.
    #[serde(default = "d_preauth")]
    pub preauth_ms: u64,
    /// 1..=4 unauthenticated connections at a time from one address (IPv6: one /64).
    #[serde(default = "d_preauth_source")]
    pub max_preauth_per_source: u32,
    /// 1..=1000 failed unauthenticated connections from one address within 10 seconds,
    /// after which that address is refused for 10 seconds.
    #[serde(default = "d_preauth_failures")]
    pub max_preauth_failures: u32,
    /// 1..=10000. Idle read/write deadline, milliseconds.
    /// The runtime has one I/O deadline, the lesser of this and `handshake_ms`.
    #[serde(default = "d_idle")]
    pub idle_ms: u64,
    /// 1..=30000, and at least as long as the handshake and idle deadlines.
    #[serde(default = "d_session")]
    pub session_ms: u64,
    /// 2..=64 frames per session (HELLO included). A version-1 agent sends at most five; a
    /// version-2 session ends with GOAWAY before the next frame could go over.
    #[serde(default = "d_frames")]
    pub max_frames: u32,
    /// 1024..=1048576 bytes per session.
    #[serde(default = "d_session_bytes")]
    pub max_session_bytes: u64,
    /// 1..=256 records per session.
    #[serde(default = "d_session_records")]
    pub max_session_records: u32,
    /// 1..=1000 wire records waiting in the store. Above this, new batches are not acknowledged.
    #[serde(default = "d_store_records")]
    pub max_records: u64,
    /// 1..=max_records waiting records one device may have, at most. Default: no ceiling of
    /// its own; the share per device ([`Config::device_reserve`]) keeps every other active
    /// device's guaranteed room free whatever this is.
    #[serde(default)]
    pub max_records_per_device: Option<u64>,
    /// 1048576..=1073741824 bytes of the store file.
    #[serde(default = "d_store_bytes")]
    pub max_store_bytes: u64,
    /// 32768..=16777216. A line is never split across files.
    #[serde(default = "d_export_bytes")]
    pub export_max_bytes: u64,
    /// 1..=8 rotated export files kept. The oldest is deleted only after the consumer has
    /// acknowledged every line in it.
    #[serde(default = "d_export_keep")]
    pub export_keep: u32,
    /// 50..=30000. How often the registry file is reread. SIGHUP rereads at once.
    #[serde(default = "d_reload")]
    pub reload_ms: u64,
    /// 1000..=60000. Full maintenance interval. Health is also refreshed within half a second
    /// of a connection, and at shutdown.
    #[serde(default = "d_health")]
    pub health_ms: u64,
    /// 0..=30000. How long in-flight sessions may finish after stop.
    #[serde(default = "d_grace")]
    pub stop_grace_ms: u64,
    /// A consumer that runs as another account. Without it the export and the consumer's
    /// acknowledgement both live in `state_dir`, which only works for one account.
    #[serde(default)]
    pub consumer: Option<ConsumerConfig>,
    /// Optional read-only pull ticket inbox directory for v3 `HELLO_ACK` black-box pull requests.
    #[serde(default)]
    pub pull_inbox_dir: Option<PathBuf>,
}

/// Where the export and the consumer's acknowledgement are exchanged when the consumer runs
/// as a different account (see [`crate::exchange`] and GATEWAY-INSTALL.md, Consumer).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerConfig {
    /// Absolute directory outside `state_dir`, owned by the gateway's account, group the
    /// consumer's group, mode 2750. The export files are written here, mode 0640.
    pub export_dir: PathBuf,
    /// Absolute path of `consumer-ack.json` in a directory the consumer owns and only it can
    /// write. The file must be owned by `uid` and writable by nobody else.
    pub ack_file: PathBuf,
    /// The consumer's numeric account id. Not 0.
    pub uid: u32,
}

impl ConsumerConfig {
    fn validate(&self, state_dir: &Path) -> Result<()> {
        let plain = |p: &Path| {
            p.is_absolute() && !p.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
        };
        let ack_dir = self.ack_file.parent().unwrap_or(Path::new("/"));
        if !plain(&self.export_dir)
            || !plain(&self.ack_file)
            || self.uid == 0
            || self.export_dir.starts_with(state_dir)
            || state_dir.starts_with(&self.export_dir)
            || self.ack_file.starts_with(state_dir)
            || self.ack_file.starts_with(&self.export_dir)
            || ack_dir == Path::new("/")
            || self.export_dir.starts_with(ack_dir)
        {
            return Err(Error::new("gateway_config"));
        }
        Ok(())
    }
}

/// The shared export directory exists, is the gateway's own `0750`/`2750` directory, and holds
/// only export files and leftovers of interrupted writes. A refusing check writes nothing.
fn require_export_dir(dir: &Path) -> Result<()> {
    crate::exchange::check_shared_dir(dir).map_err(|_| Error::new("gateway_export_dir"))?;
    scan_children(dir, |name| name == EXPORT_NAME || rotated_export_name(name))
        .map_err(|_| Error::new("gateway_export_dir"))
}

impl Config {
    /// Read and validate a trusted TOML file. The same parser as the `gateway` command.
    pub fn load(path: &Path) -> Result<Self> {
        let (bytes, _) = read_trusted_config(path, 65_536)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::new("gateway_config"))?;
        Self::parse(text)
    }
    /// Parse TOML text. Unknown keys are refused.
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text).map_err(|_| Error::new("gateway_config"))?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn validate(&self) -> Result<()> {
        let addr: SocketAddr = self.listen.parse().map_err(|_| Error::new("gateway_config"))?;
        if addr.ip().is_unspecified() && !self.allow_unspecified_bind {
            return Err(Error::new("gateway_unspecified_bind"));
        }
        if !self.state_dir.is_absolute()
            || !self.ca_file.is_absolute()
            || !self.certificate_file.is_absolute()
            || !self.private_key_file.is_absolute()
        {
            return Err(Error::new("gateway_config"));
        }
        if let Some(dir) = &self.registry_dir
            && (!dir.is_absolute()
                || dir.components().any(|c| matches!(c, std::path::Component::ParentDir))
                || dir.starts_with(&self.state_dir)
                || self.state_dir.starts_with(dir))
        {
            return Err(Error::new("gateway_config"));
        }
        if let Some(dir) = &self.pull_inbox_dir
            && (!dir.is_absolute()
                || dir.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
                || dir.starts_with(&self.state_dir)
                || self.state_dir.starts_with(dir))
        {
            return Err(Error::new("gateway_config"));
        }
        let io_ok = (1..=10_000).contains(&self.handshake_ms) && (1..=10_000).contains(&self.idle_ms);
        let session_ok = (1..=30_000).contains(&self.session_ms)
            && self.session_ms >= self.handshake_ms
            && self.session_ms >= self.idle_ms;
        let per_device_ok = self.max_records_per_device.is_none_or(|n| (1..=self.max_records).contains(&n));
        if !io_ok
            || !session_ok
            || !per_device_ok
            || !(100..=5_000).contains(&self.preauth_ms)
            || !(1..=4).contains(&self.max_preauth_per_source)
            || !(1..=1_000).contains(&self.max_preauth_failures)
            || !(1..=4).contains(&self.max_connections)
            || self.max_per_device != 1
            || !(2..=64).contains(&self.max_frames)
            || !(1024..=1024 * 1024).contains(&self.max_session_bytes)
            || !(1..=256).contains(&self.max_session_records)
            || !(1..=1000).contains(&self.max_records)
            || !(1024 * 1024..=1024 * 1024 * 1024).contains(&self.max_store_bytes)
            || !(32_768..=crate::gateway_export::MAX_EXPORT_BYTES).contains(&self.export_max_bytes)
            || !(1..=8).contains(&self.export_keep)
            || !(50..=30_000).contains(&self.reload_ms)
            || !(1_000..=60_000).contains(&self.health_ms)
            || self.stop_grace_ms > 30_000
        {
            return Err(Error::new("gateway_config"));
        }
        if let Some(consumer) = &self.consumer {
            consumer.validate(&self.state_dir)?;
            refuse_foreign_state(&consumer.export_dir)?;
        }
        refuse_foreign_state(&self.state_dir)?;
        Ok(())
    }
    fn budgets(&self) -> Result<Budgets> {
        let io_ms = self.handshake_ms.min(self.idle_ms);
        Ok(Budgets {
            frames: self.max_frames,
            bytes: usize::try_from(self.max_session_bytes).map_err(|_| Error::new("gateway_config"))?,
            records: usize::try_from(self.max_session_records).map_err(|_| Error::new("gateway_config"))?,
            lifetime: Duration::from_millis(self.session_ms),
            io: Duration::from_millis(io_ms),
        })
    }
    fn listen_addr(&self) -> Result<SocketAddr> {
        self.listen.parse().map_err(|_| Error::new("gateway_config"))
    }
    fn preauth(&self) -> Duration {
        Duration::from_millis(self.preauth_ms.min(self.handshake_ms))
    }
    /// The per-device ceiling: the configured one, else the store's own.
    fn device_records(&self, _active: usize) -> u64 {
        self.max_records_per_device.unwrap_or(self.max_records)
    }
    /// Waiting records every active device is guaranteed, for this many active devices: a
    /// quarter of the ordinary room shared out, at least [`MIN_DEVICE_RESERVE`], and never
    /// more than an equal share (so the reserves always fit). With the default 1000 records
    /// (900 ordinary) and 25 devices that is 16 each: 384 kept for the other 24, and up to 516
    /// for one device that bursts (its sources split that between them, one alone may use it).
    pub fn device_reserve(&self, active: usize) -> u64 {
        let active = u64::try_from(active.max(1)).unwrap_or(1);
        let room = u64::try_from(crate::durable::ORDINARY_RECORDS).unwrap_or(900).min(self.max_records);
        let equal = (room / active).max(1);
        (room / active.saturating_mul(4)).max(MIN_DEVICE_RESERVE).min(equal)
    }
}

fn refuse_foreign_state(path: &Path) -> Result<()> {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name.starts_with("offline-manager-") || name.starts_with("shadow-manager-") {
        return Err(Error::new("gateway_state_refused"));
    }
    if path.join("OFFLINE-ONLY").try_exists()? || path.join("SHADOW-LIVE").try_exists()? {
        return Err(Error::new("gateway_state_refused"));
    }
    Ok(())
}

const STATE_FILES: &[&str] = &[
    MARKER_NAME,
    spud_store::HOST_RESOURCES_FILENAME,
    REGISTRY_NAME,
    AUDIT_NAME,
    LOCK_NAME,
    HEALTH_NAME,
    CONTACTS_NAME,
    COUNTERS_NAME,
    POSITION_NAME,
    APPLIED_NAME,
    CONSUMER_ACK_NAME,
    EXPORT_NAME,
];

/// `.NAME.tmp-PID-N`: what an interrupted atomic write leaves behind.
fn atomic_leftover(name: &str, allowed: &[&str]) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    allowed.iter().any(|file| {
        rest.strip_prefix(file).and_then(|r| r.strip_prefix(".tmp-")).is_some_and(|r| {
            let mut parts = r.split('-');
            let ok = |p: Option<&str>| p.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
            ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
        })
    })
}

fn allowed_child(name: &str) -> bool {
    STATE_FILES.contains(&name) || name == STORE_NAME || rotated_export_name(name) || atomic_leftover(name, STATE_FILES)
}

fn rotated_export_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("export.jsonl.") else {
        return false;
    };
    matches!(rest, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8")
}

fn scan_children(dir: &Path, allowed: impl Fn(&str) -> bool) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(Error::new("gateway_state_refused"));
        };
        if !allowed(&name) {
            return Err(Error::new("gateway_state_refused"));
        }
    }
    Ok(())
}

/// The directory must already exist, be private, and not be an offline or shadow state.
/// A refusing call writes nothing.
fn require_state_dir(dir: &Path) -> Result<()> {
    check_private_dir(dir)?;
    refuse_foreign_state(dir)?;
    scan_children(dir, allowed_child)?;
    Ok(())
}

fn claim_marker(dir: &Path) -> Result<()> {
    let path = dir.join(MARKER_NAME);
    match read_private_file_bounded(&path, 128, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) if bytes == MARKER => Ok(()),
        Ok(_) => Err(Error::new("gateway_state_marker")),
        Err(spud_store::StoreError::Missing) => write_private_file_atomic(&path, MARKER).map_err(Error::from),
        Err(e) => Err(e.into()),
    }
}

fn unix_now() -> Result<i64> {
    let elapsed =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| Error::new("invalid_clock"))?;
    i64::try_from(elapsed.as_secs()).map_err(|_| Error::new("invalid_clock"))
}

fn parse_id(text: &str) -> Result<Id> {
    let bytes = spud_wire::ids::parse_hex_exact::<16>(text).ok_or(Error::new("enrollment_request"))?;
    Ok(Id(bytes))
}

fn parse_level(text: &str) -> Result<Level> {
    match text {
        "low" => Ok(Level::Low),
        "medium" => Ok(Level::Medium),
        "high" => Ok(Level::High),
        "critical" => Ok(Level::Critical),
        _ => Err(Error::new("enrollment_request")),
    }
}

fn wire_err(e: spud_wire::error::WireError) -> Error {
    Error::new(e.code())
}

/// One device as stored. No private key and no certificate bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredDevice {
    pub status: String,
    pub device: String,
    pub asset: String,
    pub detector_device: String,
    pub enrollment: String,
    pub boot: String,
    pub target: String,
    pub vantage: String,
    pub epoch: i64,
    pub policy: String,
    pub generation: i64,
    pub sources: BTreeMap<String, String>,
    /// sha256 of the device certificate DER.
    pub fingerprint: String,
}

impl StoredDevice {
    fn to_enrollment(&self) -> Result<Enrollment> {
        if self.status != "active" && self.status != "revoked" {
            return Err(Error::new("registry_unreadable"));
        }
        let mut sources = BTreeMap::new();
        for (name, level) in &self.sources {
            if !crate::gateway::known_source(name) {
                return Err(Error::new("registry_unreadable"));
            }
            sources.insert(name.clone(), parse_level(level).map_err(|_| Error::new("registry_unreadable"))?);
        }
        Ok(Enrollment {
            device: DeviceId::parse(&self.device).map_err(|_| Error::new("registry_unreadable"))?,
            asset: AssetId::new(&self.asset).map_err(|_| Error::new("registry_unreadable"))?,
            detector_device: parse_id(&self.detector_device).map_err(|_| Error::new("registry_unreadable"))?,
            enrollment: parse_id(&self.enrollment).map_err(|_| Error::new("registry_unreadable"))?,
            boot: parse_id(&self.boot).map_err(|_| Error::new("registry_unreadable"))?,
            target: parse_id(&self.target).map_err(|_| Error::new("registry_unreadable"))?,
            vantage: parse_id(&self.vantage).map_err(|_| Error::new("registry_unreadable"))?,
            epoch: self.epoch,
            policy: spud_proto::Sha256Hex::parse(&self.policy).map_err(|_| Error::new("registry_unreadable"))?,
            generation: self.generation,
            sources,
        })
    }
}

/// Durable registry document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryFile {
    pub schema: String,
    pub devices: Vec<StoredDevice>,
}

impl RegistryFile {
    fn blank() -> Self {
        Self { schema: REGISTRY_SCHEMA.to_owned(), devices: Vec::new() }
    }
    fn active(&self) -> Result<Vec<Enrollment>> {
        self.devices.iter().filter(|d| d.status == "active").map(StoredDevice::to_enrollment).collect()
    }
    /// Shape, and every rule the live registry applies to the active devices: a file that
    /// passes here always loads into the running gateway.
    fn check(&self) -> Result<()> {
        if self.schema != REGISTRY_SCHEMA || self.devices.len() > 64 {
            return Err(Error::new("registry_unreadable"));
        }
        let mut seen = BTreeMap::<String, ()>::new();
        for device in &self.devices {
            if seen.insert(device.device.clone(), ()).is_some() {
                return Err(Error::new("registry_unreadable"));
            }
            let _ = device.to_enrollment()?;
            if spud_proto::Sha256Hex::parse(&device.fingerprint).is_err() {
                return Err(Error::new("registry_unreadable"));
            }
        }
        let live = Registry::empty();
        for enrollment in self.active()? {
            live.enroll(enrollment).map_err(|_| Error::new("registry_conflict"))?;
        }
        Ok(())
    }
}

/// Read and parse `registry.json` in `dir`. Missing means no devices. The same parser the
/// process uses.
pub fn load_registry(dir: &Path) -> Result<RegistryFile> {
    Ok(read_registry(dir)?.map(|(file, _)| file).unwrap_or_else(RegistryFile::blank))
}

/// The registry and the sha256 of its bytes; `None` when there is no file yet.
fn read_registry(dir: &Path) -> Result<Option<(RegistryFile, String)>> {
    match read_trusted_config(&dir.join(REGISTRY_NAME), 1024 * 1024) {
        Ok((bytes, sha)) => Ok(Some((parse_registry(&bytes)?, sha))),
        Err(spud_store::StoreError::Missing) => Ok(None),
        Err(_) => Err(Error::new("registry_unreadable")),
    }
}

pub fn parse_registry(bytes: &[u8]) -> Result<RegistryFile> {
    let file: RegistryFile = serde_json::from_slice(bytes).map_err(|_| Error::new("registry_unreadable"))?;
    file.check()?;
    Ok(file)
}

fn registry_sha(bytes: &[u8]) -> String {
    spud_proto::digest::sha256_hex(bytes).as_str().to_owned()
}

/// Bring the live registry to the file's active set. Every device the file does not show
/// active and unchanged is removed first, so its open session ends at its next frame; an
/// entry that changed in place is then admitted afresh under every live registry rule (the
/// durable store still refuses a binding that differs from what it holds). Errors are
/// returned only after every removal has been applied.
fn apply_registry(registry: &Registry, file: &RegistryFile) -> Result<()> {
    let wanted: Vec<Enrollment> = file.active()?;
    let mut first: Option<Error> = None;
    for old in registry.list()? {
        if !wanted.contains(&old) {
            registry.revoke(old.device)?;
        }
    }
    let have = registry.list()?;
    for device in wanted {
        if have.iter().any(|old| old.device == device.device) {
            continue;
        }
        if let Err(error) = registry.enroll(device) {
            first.get_or_insert(error);
        }
    }
    match first {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Remove every device from the live registry: a file that cannot be read proves nothing.
fn fail_closed(registry: &Registry) -> Result<()> {
    for old in registry.list()? {
        registry.revoke(old.device)?;
    }
    Ok(())
}

/// Where the registry, its audit trail and its lock live.
#[derive(Clone, Debug)]
struct RegistryHome {
    dir: PathBuf,
    /// Operator-owned `registry_dir`: registry 0644, audit and lock under `private/`.
    shared: bool,
}

impl RegistryHome {
    fn of(cfg: &Config) -> Self {
        match &cfg.registry_dir {
            Some(dir) => Self { dir: dir.clone(), shared: true },
            None => Self { dir: cfg.state_dir.clone(), shared: false },
        }
    }
    fn location(&self) -> &'static str {
        if self.shared { "registry_dir" } else { "state_dir" }
    }
    fn private_dir(&self) -> PathBuf {
        if self.shared { self.dir.join(PRIVATE_NAME) } else { self.dir.clone() }
    }
    /// Checks for the operator commands. Nothing is created here.
    fn check_for_operator(&self) -> Result<()> {
        if !self.shared {
            return require_state_dir(&self.dir);
        }
        check_shared_dir(&self.dir)?;
        scan_children(&self.dir, |name| {
            name == REGISTRY_NAME || name == PRIVATE_NAME || atomic_leftover(name, &[REGISTRY_NAME])
        })?;
        check_private_dir(&self.private_dir())?;
        scan_children(&self.private_dir(), |name| name == AUDIT_NAME || name == LOCK_NAME)?;
        Ok(())
    }
    fn write(&self, file: &RegistryFile) -> Result<String> {
        file.check()?;
        let bytes = serde_json::to_vec(file).map_err(|_| Error::new("registry_unreadable"))?;
        let _ = parse_registry(&bytes)?;
        self.write_bytes(&bytes)?;
        Ok(registry_sha(&bytes))
    }
    fn write_bytes(&self, bytes: &[u8]) -> Result<()> {
        let path = self.dir.join(REGISTRY_NAME);
        if self.shared { write_shared_atomic(&path, bytes) } else { Ok(write_private_file_atomic(&path, bytes)?) }
    }
    fn previous(&self) -> Result<Option<Vec<u8>>> {
        match read_trusted_config(&self.dir.join(REGISTRY_NAME), 1024 * 1024) {
            Ok((bytes, _)) => Ok(Some(bytes)),
            Err(spud_store::StoreError::Missing) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn restore(&self, previous: Option<&[u8]>) -> Result<()> {
        match previous {
            Some(bytes) => self.write_bytes(bytes),
            None => match std::fs::remove_file(self.dir.join(REGISTRY_NAME)) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err.into()),
            },
        }
    }
    /// Exclusive advisory lock held for the whole read-modify-write of a command.
    fn lock(&self) -> Result<spud_store::fs::PrivateAppend> {
        let file = open_private_append(&self.private_dir().join(LOCK_NAME))?;
        file.lock().map_err(|_| Error::new("registry_lock"))?;
        Ok(file)
    }
    fn append_audit(&self, line: &str) -> Result<()> {
        let mut file = open_private_append(&self.private_dir().join(AUDIT_NAME))?;
        std::io::Write::write_all(&mut file, line.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }
}

/// Operator-owned directory the gateway can read: a real directory, owned by root or the
/// caller, not writable by group or others.
fn check_shared_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(dir).map_err(|_| Error::new("registry_dir"))?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || (meta.uid() != 0 && meta.uid() != current_uid())
        || meta.mode() & 0o022 != 0
    {
        return Err(Error::new("registry_dir"));
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static REGISTRY_TEMP_NANOS: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Atomically replace a world-readable (0644) registry file in an operator-owned directory.
fn write_shared_atomic(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().ok_or(Error::new("registry_dir"))?;
    check_shared_dir(parent)?;
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.is_file()
    {
        return Err(Error::new("registry_dir"));
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    #[cfg(test)]
    let nanos = REGISTRY_TEMP_NANOS.with(|next| next.take().unwrap_or(nanos));
    let tmp = parent.join(format!(".{REGISTRY_NAME}.tmp-{}-{nanos}", std::process::id()));
    let mut created = false;
    let result = (|| -> Result<()> {
        // create_new never follows or reuses an existing name.
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
        created = true;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        std::io::Write::write_all(&mut file, data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        sync_dir(parent)?;
        Ok(())
    })();
    if created && result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollRequest {
    schema: String,
    device: String,
    certificate_pem: String,
    asset: String,
    epoch: i64,
    generation: i64,
    policy: String,
    detector_device: String,
    enrollment: String,
    boot: String,
    target: String,
    vantage: String,
    sources: BTreeMap<String, String>,
}

struct Prepared {
    line: String,
    /// The request's other fields, one `name=value` line each, printed after `line`.
    details: Vec<String>,
    device: String,
    stored: StoredDevice,
}

fn prepare_enroll(home: &RegistryHome, request: &Path, expected_sha256: Option<&str>) -> Result<Prepared> {
    home.check_for_operator()?;
    let (bytes, sha256) = read_trusted_config(request, 65_536)?;
    // Check the digest of the same bytes that are parsed and carried into apply_enroll.
    if expected_sha256.is_some_and(|expected| !sha256.eq_ignore_ascii_case(expected)) {
        return Err(Error::new("request_sha256_mismatch"));
    }
    let req: EnrollRequest = serde_json::from_slice(&bytes).map_err(|_| Error::new("enrollment_request"))?;
    if req.schema != REQUEST_SCHEMA || req.certificate_pem.len() > 65_536 {
        return Err(Error::new("enrollment_request"));
    }
    let certs = tls::certs_from_pem(req.certificate_pem.as_bytes()).map_err(wire_err)?;
    if certs.len() != 1 {
        return Err(Error::new("enrollment_request"));
    }
    let leaf = certs.first().ok_or(Error::new("enrollment_request"))?;
    let derived = SpkiPin::from_cert(leaf).map_err(wire_err)?.device_id();
    let fingerprint = spud_proto::digest::sha256_hex(leaf.as_ref()).to_string();
    let existing = load_registry(&home.dir)?;
    if let Some(prior) = existing.devices.iter().find(|d| d.device == req.device) {
        if prior.fingerprint != fingerprint || derived.to_string() != req.device {
            return Err(Error::new("enrollment_key_conflict"));
        }
        return Err(Error::new("already_enrolled"));
    }
    if derived.to_string() != req.device {
        return Err(Error::new("device_cert_mismatch"));
    }
    let stored = StoredDevice {
        status: "active".to_owned(),
        device: req.device,
        asset: req.asset,
        detector_device: req.detector_device,
        enrollment: req.enrollment,
        boot: req.boot,
        target: req.target,
        vantage: req.vantage,
        epoch: req.epoch,
        policy: req.policy,
        generation: req.generation,
        sources: req.sources,
        fingerprint: fingerprint.clone(),
    };
    // Shape-check before anything is printed or written.
    let enrollment = stored.to_enrollment().map_err(|_| Error::new("enrollment_request"))?;
    if enrollment.device.to_string() != stored.device {
        return Err(Error::new("enrollment_request"));
    }
    // Every rule the running gateway applies, against the registry as it is now.
    with_device(&existing, &stored)?;
    let line = format!(
        "device={} asset={} epoch={} generation={} policy={} fingerprint={}",
        stored.device, stored.asset, stored.epoch, stored.generation, stored.policy, fingerprint
    );
    let details = detail_lines(&stored, &sha256);
    Ok(Prepared { line, details, device: stored.device.clone(), stored })
}

/// The remaining binding fields and request digest, one `name=value` line each.
fn detail_lines(stored: &StoredDevice, sha256: &str) -> Vec<String> {
    let floors: Vec<String> = spud_agent::enroll_request::SOURCES
        .iter()
        .filter_map(|name| stored.sources.get(*name).map(|level| format!("{name}:{level}")))
        .collect();
    vec![
        format!("detector_device={}", stored.detector_device),
        format!("target={}", stored.target),
        format!("vantage={}", stored.vantage),
        format!("sources={}", floors.join(",")),
        format!("boot={}", stored.boot),
        format!("enrollment={}", stored.enrollment),
        format!("request_sha256={sha256}"),
    ]
}

/// The registry with one more device, checked as the live registry would load it.
///
/// Enrolment also refuses (`enrollment_target_conflict`) a device whose target and vantage
/// pair is already held by an active device: two devices would then claim to be the same
/// view of the same machine. The pair, not the target alone, because one machine may carry
/// both an endpoint sensor and a network sensor. Only enrolment checks this: registries
/// written before it was checked may hold such a pair and still load.
fn with_device(file: &RegistryFile, stored: &StoredDevice) -> Result<RegistryFile> {
    if file.devices.iter().any(|d| d.device == stored.device) {
        return Err(Error::new("already_enrolled"));
    }
    if file.devices.len() >= 64 {
        return Err(Error::new("registry_capacity"));
    }
    let mut next = file.clone();
    next.devices.push(stored.clone());
    next.devices.sort_by(|a, b| a.device.cmp(&b.device));
    next.check().map_err(|e| if e.code() == "registry_conflict" { Error::new("enrollment_conflict") } else { e })?;
    // After the live rules, so a request they refuse keeps the code it had before.
    let new = stored.to_enrollment().map_err(|_| Error::new("enrollment_request"))?;
    for enrolled in file.active()? {
        if enrolled.target == new.target && enrolled.vantage == new.vantage {
            return Err(Error::new("enrollment_target_conflict"));
        }
    }
    Ok(next)
}

/// The invoking operator: the kernel's login uid when one is set, and `SUDO_UID` when the
/// command runs under sudo. Either may be absent.
fn operator_ids() -> (Option<u64>, Option<u64>) {
    let login = std::fs::read_to_string("/proc/self/loginuid")
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .filter(|uid| *uid != u64::from(u32::MAX));
    let sudo = std::env::var("SUDO_UID").ok().and_then(|text| text.parse::<u64>().ok()).filter(|uid| *uid <= 0xffff_ffff);
    (login, sudo)
}

fn audit_line(action: &str, device: &str, fingerprint: &str) -> Result<String> {
    if !matches!(action, "enroll" | "revoke") {
        return Err(Error::new("audit_action"));
    }
    let (login, sudo) = operator_ids();
    let show = |v: Option<u64>| v.map_or_else(|| "null".to_owned(), |v| v.to_string());
    let line = format!(
        "{{\"time\":{},\"action\":\"{action}\",\"device\":\"{device}\",\"uid\":{},\"login_uid\":{},\"sudo_uid\":{},\"fingerprint\":\"{fingerprint}\"}}\n",
        unix_now()?,
        current_uid(),
        show(login),
        show(sudo),
    );
    let _ = parse_audit_line(line.trim_end_matches('\n'))?;
    Ok(line)
}

/// One audit line. The file is append-only; this is the parser a reader must use.
pub fn parse_audit_line(line: &str) -> Result<AuditLine> {
    let value: serde_json::Value = serde_json::from_str(line).map_err(|_| Error::new("audit_line"))?;
    let obj = value.as_object().ok_or(Error::new("audit_line"))?;
    let time = obj.get("time").and_then(|v| v.as_u64()).ok_or(Error::new("audit_line"))?;
    let action = obj.get("action").and_then(|v| v.as_str()).ok_or(Error::new("audit_line"))?;
    let device = obj.get("device").and_then(|v| v.as_str()).ok_or(Error::new("audit_line"))?;
    let uid = obj.get("uid").and_then(|v| v.as_u64()).ok_or(Error::new("audit_line"))?;
    let optional = |key: &str| -> Result<Option<u64>> {
        match obj.get(key) {
            Some(serde_json::Value::Null) => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or(Error::new("audit_line")),
            None => Err(Error::new("audit_line")),
        }
    };
    let login_uid = optional("login_uid")?;
    let sudo_uid = optional("sudo_uid")?;
    let fingerprint = obj.get("fingerprint").and_then(|v| v.as_str()).ok_or(Error::new("audit_line"))?;
    if !matches!(action, "enroll" | "revoke")
        || DeviceId::parse(device).is_err()
        || spud_proto::Sha256Hex::parse(fingerprint).is_err()
        || obj.len() != 7
    {
        return Err(Error::new("audit_line"));
    }
    Ok(AuditLine {
        time,
        action: action.to_owned(),
        device: device.to_owned(),
        uid,
        login_uid,
        sudo_uid,
        fingerprint: fingerprint.to_owned(),
    })
}

/// One parsed audit line. Counts and identifiers only. `uid` is the process's real user;
/// `login_uid` and `sudo_uid` name the operator behind it when known.
#[derive(Debug, PartialEq, Eq)]
pub struct AuditLine {
    pub time: u64,
    pub action: String,
    pub device: String,
    pub uid: u64,
    pub login_uid: Option<u64>,
    pub sudo_uid: Option<u64>,
    pub fingerprint: String,
}

/// Under the lock: write the new registry, then the audit line. If the audit line cannot be
/// written the previous registry is put back, so a change is never left without its line.
fn commit_change(home: &RegistryHome, next: &RegistryFile, audit: &str) -> Result<String> {
    let previous = home.previous()?;
    let sha = home.write(next)?;
    if let Err(error) = home.append_audit(audit) {
        home.restore(previous.as_deref())?;
        return Err(error);
    }
    Ok(sha)
}

fn apply_enroll(home: &RegistryHome, state: &Path, prepared: &Prepared) -> Result<String> {
    home.check_for_operator()?;
    let _lock = home.lock()?;
    add_floors::check_operator_intent(home, state)?;
    // Reread under the lock: another command may have changed the file since it was printed.
    let file = load_registry(&home.dir)?;
    let next = with_device(&file, &prepared.stored)?;
    let audit = audit_line("enroll", &prepared.device, &prepared.stored.fingerprint)?;
    commit_change(home, &next, &audit)
}

/// Print what would be enrolled. Without a matching `--confirm`, nothing is written.
pub fn gateway_enroll(config: &Path, request: &Path, confirm: Option<&str>) -> Result<()> {
    gateway_enroll_with_request_sha256(config, request, confirm, None)
}

/// Enroll with an optional digest of the exact request bytes reviewed by the operator.
pub fn gateway_enroll_with_request_sha256(
    config: &Path, request: &Path, confirm: Option<&str>, request_sha256: Option<&str>,
) -> Result<()> {
    let cfg = Config::load(config)?;
    let home = RegistryHome::of(&cfg);
    let prepared = prepare_enroll(&home, request, confirm.and(request_sha256))?;
    println!("{}", prepared.line);
    for detail in &prepared.details {
        println!("{detail}");
    }
    match confirm {
        Some(value) if value == prepared.device => {
            let sha = apply_enroll(&home, &cfg.state_dir, &prepared)?;
            println!("enrolled device={} applied={}", prepared.device, wait_applied(&cfg, &sha));
        }
        Some(_) => return Err(Error::new("confirm_mismatch")),
        None => return Err(Error::new("confirm_required")),
    }
    Ok(())
}

/// Mark a device revoked. An unknown id leaves the directory unchanged. Prints whether a
/// running gateway has applied the change (`applied=yes`), or not within the wait (`no`).
pub fn gateway_revoke(config: &Path, device: &str) -> Result<()> {
    let cfg = Config::load(config)?;
    let home = RegistryHome::of(&cfg);
    home.check_for_operator()?;
    let parsed = DeviceId::parse(device).map_err(|_| Error::new("invalid_device_id"))?;
    if parsed.to_string() != device {
        return Err(Error::new("invalid_device_id"));
    }
    let _lock = home.lock()?;
    add_floors::check_operator_intent(&home, &cfg.state_dir)?;
    let mut file = load_registry(&home.dir)?;
    let Some(entry) = file.devices.iter_mut().find(|d| d.device == device) else {
        return Err(Error::new("device_unknown"));
    };
    if entry.status == "revoked" {
        return Err(Error::new("already_revoked"));
    }
    let fingerprint = entry.fingerprint.clone();
    entry.status = "revoked".to_owned();
    let audit = audit_line("revoke", device, &fingerprint)?;
    let sha = commit_change(&home, &file, &audit)?;
    drop(_lock);
    println!("revoked device={device} applied={}", wait_applied(&cfg, &sha));
    Ok(())
}

/// What the running gateway last loaded. Written by the gateway after each reload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegistryApplied {
    pub schema: String,
    /// sha256 of the registry bytes applied; empty when the last reload failed.
    pub sha256: String,
    pub applied_at: u64,
}

pub fn parse_registry_applied(bytes: &[u8]) -> Result<RegistryApplied> {
    let file: RegistryApplied = serde_json::from_slice(bytes).map_err(|_| Error::new("registry_applied"))?;
    if file.schema != APPLIED_SCHEMA
        || !(file.sha256.is_empty() || spud_proto::Sha256Hex::parse(&file.sha256).is_ok())
    {
        return Err(Error::new("registry_applied"));
    }
    Ok(file)
}

/// The gateway's own reader for its file (private, owned by the gateway account).
pub fn load_registry_applied(dir: &Path) -> Result<RegistryApplied> {
    let bytes = read_private_file_bounded(&dir.join(APPLIED_NAME), 4096, ModeRule::ExactlyOwnerRw)?;
    parse_registry_applied(&bytes)
}

fn store_registry_applied(dir: &Path, sha: &str) -> Result<()> {
    let file = RegistryApplied {
        schema: APPLIED_SCHEMA.to_owned(),
        sha256: sha.to_owned(),
        applied_at: u64::try_from(unix_now()?).unwrap_or(0),
    };
    let bytes = serde_json::to_vec(&file).map_err(|_| Error::new("registry_applied"))?;
    let _ = parse_registry_applied(&bytes)?;
    write_private_file_atomic(&dir.join(APPLIED_NAME), &bytes)?;
    spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
    Ok(())
}

/// Why [`peek_private`] read nothing.
#[derive(Debug, PartialEq, Eq)]
enum Peek {
    /// The directory is sound and holds no file of that name.
    Missing,
    /// Refused: the directory or the file is not as the gateway leaves them.
    Refused,
}

/// What [`peek_private`] holds a file to, apart from where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeekShape {
    /// A regular file, not a symbolic link.
    regular: bool,
    links: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    len: u64,
}

impl PeekShape {
    fn of(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        PeekShape {
            regular: !m.file_type().is_symlink() && m.is_file(),
            links: m.nlink(),
            mode: m.mode() & 0o7777,
            uid: m.uid(),
            gid: m.gid(),
            len: m.len(),
        }
    }

    /// A private file of the directory's own owner and group (`owner`), whoever reads it.
    fn fits(self, owner: (u32, u32), max: u64) -> bool {
        self.regular && self.links == 1 && self.mode == 0o600 && (self.uid, self.gid) == owner && self.len <= max
    }
}

/// Read, without writing anything, a private file the gateway's account keeps in its state
/// directory, when the reader may be another account (root running an operator command). The
/// owner rule of [`read_private_file_bounded`] is replaced by agreement with the directory:
/// `dir` is a real directory of mode exactly 0700, pinned by a descriptor (`O_PATH |
/// O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`) whose `fstat` matches the `lstat` (device, inode,
/// owner, group, mode). The file is opened relative to that descriptor with `O_NOFOLLOW |
/// O_NONBLOCK | O_CLOEXEC`, and both its `lstat` before and its `fstat` after the open must be
/// the same regular file of one link, mode exactly 0600, the directory's owner and group, and
/// at most `max` bytes; at most `max + 1` bytes are read and more is refused. A file replaced
/// between the looks (the gateway's own atomic rewrite) is looked at again, three times at most.
fn peek_private(dir: &Path, name: &str, max: u64) -> std::result::Result<Vec<u8>, Peek> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let dir_meta = std::fs::symlink_metadata(dir).map_err(|_| Peek::Refused)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() || dir_meta.mode() & 0o7777 != 0o700 {
        return Err(Peek::Refused);
    }
    let pinned = spud_store::fs::ReaderDirectory::open(dir).map_err(|_| Peek::Refused)?;
    let held = pinned.metadata().map_err(|_| Peek::Refused)?;
    let same_dir = |m: &std::fs::Metadata| {
        m.is_dir()
            && (m.dev(), m.ino(), m.uid(), m.gid(), m.mode() & 0o7777)
                == (dir_meta.dev(), dir_meta.ino(), dir_meta.uid(), dir_meta.gid(), 0o700)
    };
    if !same_dir(&held) {
        return Err(Peek::Refused);
    }
    let sound = |m: &std::fs::Metadata| PeekShape::of(m).fits((dir_meta.uid(), dir_meta.gid()), max);
    let path = dir.join(name);
    for _ in 0..3 {
        let before = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Peek::Missing),
            Err(_) => return Err(Peek::Refused),
        };
        if !sound(&before) {
            return Err(Peek::Refused);
        }
        let mut file = match pinned.member(Path::new(name)) {
            Ok(f) => f,
            Err(spud_store::StoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(spud_store::StoreError::PathChanged) => continue,
            Err(_) => return Err(Peek::Refused),
        };
        let opened = file.metadata().map_err(|_| Peek::Refused)?;
        if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
            continue;
        }
        if !sound(&opened) {
            return Err(Peek::Refused);
        }
        let mut bytes = Vec::new();
        (&mut file).take(max.saturating_add(1)).read_to_end(&mut bytes).map_err(|_| Peek::Refused)?;
        if bytes.len() as u64 > max {
            return Err(Peek::Refused);
        }
        // The directory is still the one pinned (it was not moved aside and replaced).
        if !std::fs::symlink_metadata(dir).is_ok_and(|m| same_dir(&m)) {
            return Err(Peek::Refused);
        }
        return Ok(bytes);
    }
    Err(Peek::Refused)
}

/// The operator may be another account (root) than the gateway's: read the file without the
/// owner rule, through [`peek_private`] (the gateway's directory and owner, 0600, bounded,
/// regular, one link, never a symbolic link). Same parser.
fn peek_registry_applied(dir: &Path) -> Option<RegistryApplied> {
    let bytes = peek_private(dir, APPLIED_NAME, 4096).ok()?;
    parse_registry_applied(&bytes).ok()
}

/// The gateway's contacts as another account reads them (root, with a separate
/// `registry_dir`, while the state directory is the gateway account's), through
/// [`peek_private`]. No file yet is no contact yet, as with [`load_contacts`].
fn peek_contacts(dir: &Path) -> Option<ContactsFile> {
    match peek_private(dir, CONTACTS_NAME, 1024 * 1024) {
        Ok(bytes) => parse_contacts(&bytes).ok(),
        Err(Peek::Missing) => Some(ContactsFile { schema: CONTACTS_SCHEMA.to_owned(), devices: Vec::new() }),
        Err(Peek::Refused) => None,
    }
}

/// Wait up to two reload periods plus a second for the running gateway to apply `sha`.
fn wait_applied(cfg: &Config, sha: &str) -> &'static str {
    let deadline = Instant::now() + Duration::from_millis(cfg.reload_ms.saturating_mul(2).saturating_add(1_000));
    loop {
        if peek_registry_applied(&cfg.state_dir).is_some_and(|applied| applied.sha256 == sha) {
            return "yes";
        }
        if Instant::now() >= deadline {
            return "no";
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One line per device: status, last contact (unix seconds, 0 if none), waiting records.
pub fn gateway_devices(config: &Path) -> Result<String> {
    let cfg = Config::load(config)?;
    let home = RegistryHome::of(&cfg);
    home.check_for_operator()?;
    let file = load_registry(&home.dir)?;
    // With a separate registry directory the operator (root) is usually not the account that
    // owns the state: its contacts are then read through `peek_contacts`, which holds them to
    // the gateway's own directory and owner instead. "unavailable" only when that refuses too.
    let contacts = if home.shared {
        load_contacts(&cfg.state_dir).ok().or_else(|| peek_contacts(&cfg.state_dir))
    } else {
        Some(load_contacts(&cfg.state_dir)?)
    };
    let mut lines = Vec::new();
    for device in &file.devices {
        let contact = contacts.as_ref().and_then(|c| c.devices.iter().find(|c| c.device == device.device));
        let (last, records) = match (&contacts, contact) {
            (None, _) => ("unavailable".to_owned(), "unavailable".to_owned()),
            (Some(_), Some(c)) => (c.last_contact.to_string(), c.records.to_string()),
            (Some(_), None) => ("0".to_owned(), "0".to_owned()),
        };
        lines.push(format!("status={} device={} last_contact={last} records={records}", device.status, device.device));
    }
    Ok(lines.join("\n"))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    pub device: String,
    pub last_contact: i64,
    pub records: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContactsFile {
    pub schema: String,
    pub devices: Vec<Contact>,
}

pub fn load_contacts(dir: &Path) -> Result<ContactsFile> {
    let path = dir.join(CONTACTS_NAME);
    match read_private_file_bounded(&path, 1024 * 1024, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => parse_contacts(&bytes),
        Err(spud_store::StoreError::Missing) => {
            Ok(ContactsFile { schema: CONTACTS_SCHEMA.to_owned(), devices: Vec::new() })
        }
        Err(e) => Err(e.into()),
    }
}

pub fn parse_contacts(bytes: &[u8]) -> Result<ContactsFile> {
    let file: ContactsFile = serde_json::from_slice(bytes).map_err(|_| Error::new("contacts_unreadable"))?;
    if file.schema != CONTACTS_SCHEMA || file.devices.len() > 64 {
        return Err(Error::new("contacts_unreadable"));
    }
    for device in &file.devices {
        if DeviceId::parse(&device.device).is_err() || device.last_contact < 0 || device.records < 0 {
            return Err(Error::new("contacts_unreadable"));
        }
    }
    Ok(file)
}

fn store_contacts(dir: &Path, file: &ContactsFile) -> Result<()> {
    let bytes = serde_json::to_vec(file).map_err(|_| Error::new("contacts_unreadable"))?;
    let _ = parse_contacts(&bytes)?;
    write_private_file_atomic(&dir.join(CONTACTS_NAME), &bytes)?;
    spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CountersFile {
    pub schema: String,
    pub batches_stored: u64,
    pub duplicate_batches: u64,
}

pub fn load_counters(dir: &Path) -> Result<CountersFile> {
    let path = dir.join(COUNTERS_NAME);
    match read_private_file_bounded(&path, 4096, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => parse_counters(&bytes),
        Err(spud_store::StoreError::Missing) => {
            Ok(CountersFile { schema: COUNTERS_SCHEMA.to_owned(), batches_stored: 0, duplicate_batches: 0 })
        }
        Err(e) => Err(e.into()),
    }
}

pub fn parse_counters(bytes: &[u8]) -> Result<CountersFile> {
    let file: CountersFile = serde_json::from_slice(bytes).map_err(|_| Error::new("counters_unreadable"))?;
    if file.schema != COUNTERS_SCHEMA {
        return Err(Error::new("counters_unreadable"));
    }
    Ok(file)
}

fn store_counters(dir: &Path, file: &CountersFile) -> Result<()> {
    let bytes = serde_json::to_vec(file).map_err(|_| Error::new("counters_unreadable"))?;
    let _ = parse_counters(&bytes)?;
    write_private_file_atomic(&dir.join(COUNTERS_NAME), &bytes)?;
    spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
    Ok(())
}

/// Capacity of a gateway that owns its runtime. Embedded listeners have no
/// independent worker pool to report.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GatewayResources {
    pub worker_threads: usize,
    pub multi_thread: bool,
    pub max_blocking_threads: u16,
    pub memory_budget_mib: u32,
    pub cpu_cores: serde_json::Number,
    pub sqlite_cache_kib: u32,
}

impl GatewayResources {
    fn new(plan: &spud_proto::host_resources::ProgramHostResources, workers: usize) -> Result<Self> {
        Ok(Self {
            worker_threads: workers,
            multi_thread: workers > 1,
            max_blocking_threads: plan.max_blocking_threads,
            memory_budget_mib: plan.memory_budget_mib,
            cpu_cores: serde_json::Number::from_f64(plan.cpu_cores).ok_or(Error::new("program_cpu_cores"))?,
            sqlite_cache_kib: plan.sqlite_cache_size_kib(),
        })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_resources: Option<GatewayResources>,
    pub generated_at: u64,
    pub started_at: u64,
    pub listen: String,
    pub accepted: u64,
    pub refused: BTreeMap<String, u64>,
    pub sessions_open: u64,
    /// `accept()` failures; the listener waits briefly and carries on.
    pub accept_errors: u64,
    pub devices_enrolled: u64,
    pub devices_revoked: u64,
    /// `state_dir` or `registry_dir`.
    pub registry_location: String,
    /// Empty when the last reload applied the file. Otherwise a fixed code; while the file
    /// cannot be read no device is accepted.
    pub registry_error: String,
    pub batches_stored: u64,
    /// Records in the store now, the same as `waiting_records`.
    pub records_stored: u64,
    pub duplicate_batches: u64,
    pub oldest_contact_age: Option<u64>,
    pub newest_contact_age: Option<u64>,
    pub export_position: u64,
    /// Stored records not yet in the export.
    pub export_lag: u64,
    /// Empty when the last export step finished. `export_unacknowledged` means the next
    /// rotation would delete lines the consumer has not acknowledged, so export has stopped.
    pub export_error: String,
    /// `absent`, `ok`, or a fixed code (`consumer_ack_unreadable`, `consumer_ack_regressed`).
    pub consumer_ack: String,
    /// Records stored and not yet released by the consumer.
    pub waiting_records: u64,
    /// Records that have left the store since it was created.
    pub drained_records: u64,
    /// Seconds since the oldest waiting record was stored.
    pub oldest_waiting_age: Option<u64>,
    pub store_records: u64,
    pub store_record_limit: u64,
    pub device_record_limit: u64,
    /// Waiting records every active device is guaranteed (the share per device); a device
    /// past it may borrow what the others' reserves leave free. Absent in records of older
    /// builds.
    #[serde(default)]
    pub device_record_reserve: u64,
    pub store_bytes: u64,
    pub store_byte_limit: u64,
    pub maintenance_passes: u64,
    pub maintenance_failures: u64,
    /// The first failing step's code in the last pass, empty when every step succeeded.
    pub maintenance_error: String,
    pub last_error: String,
    pub stopping: u64,
    /// Sessions of an enrolled, active device (past the pinned handshake and the registry
    /// lookup) that were refused, by code: every member of [`ENROLLED_REFUSAL_CODES`].
    pub enrolled_refused: BTreeMap<String, u64>,
    /// Enrolled, active devices whose last session since this process started was refused.
    pub devices_failing: u64,
    /// Seconds since the earliest of their first refusals after their last success.
    pub failing_since_age: Option<u64>,
    /// The code of the newest refusal among them, from [`ENROLLED_REFUSAL_CODES`]; empty when
    /// none is failing.
    pub failing_code: String,
    /// Store opens whose detector could not read its saved state and started blank.
    pub detector_resets: u64,
    /// Enrolled devices given back to such a detector at their next hello.
    pub peers_restored: u64,
    /// This process's own work since it started: connections, handshakes, sessions, batches
    /// and disk syncs ([`spud_wire::meter`]). Absent in records of older builds.
    #[serde(default)]
    pub work: spud_wire::meter::Snapshot,
}

pub fn load_health(dir: &Path) -> Result<Health> {
    let bytes = read_private_file_bounded(&dir.join(HEALTH_NAME), 65_536, ModeRule::ExactlyOwnerRw)?;
    parse_health(&bytes)
}

fn is_code(text: &str) -> bool {
    text.len() <= 64 && text.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

pub fn parse_health(bytes: &[u8]) -> Result<Health> {
    let health: Health = serde_json::from_slice(bytes).map_err(|_| Error::new("health_unreadable"))?;
    if let Some(host) = &health.host_resources {
        let plan = spud_proto::host_resources::ProgramHostResources {
            memory_budget_mib: host.memory_budget_mib,
            max_blocking_threads: host.max_blocking_threads,
            cpu_cores: host.cpu_cores.as_f64().ok_or(Error::new("health_unreadable"))?,
            ..Default::default()
        };
        if !(1..=64).contains(&host.worker_threads)
            || plan.validate().is_err()
            || host.multi_thread != (host.worker_threads > 1)
            || host.sqlite_cache_kib != plan.sqlite_cache_size_kib()
        {
            return Err(Error::new("health_unreadable"));
        }
    }
    if health.schema != HEALTH_SCHEMA || health.refused.len() != REFUSAL_REASONS.len() {
        return Err(Error::new("health_unreadable"));
    }
    for reason in REFUSAL_REASONS {
        if !health.refused.contains_key(*reason) {
            return Err(Error::new("health_unreadable"));
        }
    }
    if !matches!(health.registry_location.as_str(), "state_dir" | "registry_dir")
        || ![
            &health.last_error,
            &health.registry_error,
            &health.export_error,
            &health.consumer_ack,
            &health.maintenance_error,
        ]
        .iter()
        .all(|s| is_code(s))
    {
        return Err(Error::new("health_unreadable"));
    }
    if health.enrolled_refused.len() != ENROLLED_REFUSAL_CODES.len()
        || ENROLLED_REFUSAL_CODES.iter().any(|code| !health.enrolled_refused.contains_key(*code))
        || health.devices_failing > 64
        || (health.devices_failing == 0)
            != (health.failing_since_age.is_none() && health.failing_code.is_empty())
        || (health.devices_failing > 0
            && (health.failing_since_age.is_none() || !ENROLLED_REFUSAL_CODES.contains(&health.failing_code.as_str())))
    {
        return Err(Error::new("health_unreadable"));
    }
    Ok(health)
}

fn refusal_reason(code: &str) -> &'static str {
    match code {
        "unknown_device" => "unknown_device",
        // Lookup fails only after a pin that was valid at the handshake has been removed.
        "peer_not_enrolled" | "stale_enrollment" | "revoked" => "revoked",
        "wrong_certificate" => "wrong_certificate",
        "plaintext" => "plaintext",
        "tls_version" => "tls_version",
        "alpn_mismatch" => "alpn_mismatch",
        "global_session_capacity" | "session_capacity" => "session_capacity",
        "device_session_conflict" => "device_session_conflict",
        "handshake_deadline" => "handshake_deadline",
        "read_deadline" | "write_deadline" | "idle_deadline" => "idle_deadline",
        "session_deadline" => "session_deadline",
        "frame_too_large" | "session_byte_budget" | "batch_bytes" => "frame_too_large",
        "manager_admission_full" | "store_full" => "store_full",
        "peer_reset" => "peer_reset",
        "stream_corrupt" => "stream_corrupt",
        _ => "protocol",
    }
}

struct Counts {
    accepted: AtomicU64,
    sessions: AtomicU64,
    accept_errors: AtomicU64,
    passes: AtomicU64,
    failures: AtomicU64,
    reasons: Mutex<BTreeMap<&'static str, u64>>,
    enrolled: Mutex<BTreeMap<&'static str, u64>>,
    last_error: Mutex<String>,
}

impl Counts {
    fn new() -> Self {
        let mut reasons = BTreeMap::new();
        for reason in REFUSAL_REASONS {
            reasons.insert(*reason, 0);
        }
        let enrolled = ENROLLED_REFUSAL_CODES.iter().map(|code| (*code, 0)).collect();
        Self {
            accepted: AtomicU64::new(0),
            sessions: AtomicU64::new(0),
            accept_errors: AtomicU64::new(0),
            passes: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            reasons: Mutex::new(reasons),
            enrolled: Mutex::new(enrolled),
            last_error: Mutex::new(String::new()),
        }
    }
    fn bump(&self, reason: &'static str, code: &str) {
        if let Ok(mut map) = self.reasons.lock()
            && let Some(slot) = map.get_mut(reason)
        {
            *slot = slot.saturating_add(1);
        }
        self.set_last(code);
    }
    fn set_last(&self, code: &str) {
        if code.is_empty() || !is_code(code) {
            return;
        }
        if let Ok(mut slot) = self.last_error.lock() {
            *slot = code.to_owned();
        }
    }
    fn reasons(&self) -> BTreeMap<String, u64> {
        self.reasons.lock().map(|map| map.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect()).unwrap_or_default()
    }
    fn bump_enrolled(&self, code: &'static str) {
        if let Ok(mut map) = self.enrolled.lock()
            && let Some(slot) = map.get_mut(code)
        {
            *slot = slot.saturating_add(1);
        }
    }
    fn enrolled(&self) -> BTreeMap<String, u64> {
        self.enrolled.lock().map(|map| map.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect()).unwrap_or_default()
    }
    fn last(&self) -> String {
        self.last_error.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

/// Unauthenticated connections per address. Bounded, in memory only.
struct SourceLimiter {
    cap: u32,
    max_failures: u32,
    entries: BTreeMap<IpAddr, SourceEntry>,
}

struct SourceEntry {
    open: u32,
    failures: u32,
    window: Instant,
    blocked_until: Option<Instant>,
    /// Last admit or release: the entry with the oldest is forgotten first when the table is full.
    touched: Instant,
}

#[derive(Debug, PartialEq, Eq)]
enum Admit {
    Yes,
    Busy,
    /// Refused for repeated failures, for a while.
    Blocked,
    /// Every remembered address has a connection open; the pool sizes keep this from happening.
    Full,
}

/// IPv4 (and IPv4-mapped IPv6) by address, other IPv6 by /64.
fn source_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let mut seg = v6.segments();
            for part in seg.iter_mut().skip(4) {
                *part = 0;
            }
            IpAddr::V6(std::net::Ipv6Addr::from(seg))
        }
    }
}

impl SourceLimiter {
    fn new(cap: u32, max_failures: u32) -> Self {
        Self { cap, max_failures, entries: BTreeMap::new() }
    }
    fn admit(&mut self, key: IpAddr, now: Instant) -> Admit {
        if !self.entries.contains_key(&key) && self.entries.len() >= SOURCE_TABLE {
            // Forget the least recently seen address with no connection open, blocked or not, so
            // a full table never refuses a new address; refuse only if every entry is open.
            let idle = self.entries.iter().filter(|(_, e)| e.open == 0).min_by_key(|(_, e)| e.touched).map(|(k, _)| *k);
            match idle {
                Some(old) => {
                    self.entries.remove(&old);
                }
                None => return Admit::Full,
            }
        }
        let entry = self.entries.entry(key).or_insert(SourceEntry {
            open: 0,
            failures: 0,
            window: now,
            blocked_until: None,
            touched: now,
        });
        entry.touched = now;
        if entry.blocked_until.is_some_and(|t| t > now) {
            return Admit::Blocked;
        }
        if entry.open >= self.cap {
            return Admit::Busy;
        }
        entry.open += 1;
        Admit::Yes
    }
    fn release(&mut self, key: IpAddr, failed: bool, now: Instant) {
        let Some(entry) = self.entries.get_mut(&key) else {
            return;
        };
        entry.open = entry.open.saturating_sub(1);
        entry.touched = now;
        if failed {
            if now.saturating_duration_since(entry.window) > SOURCE_WINDOW {
                entry.window = now;
                entry.failures = 0;
            }
            entry.failures = entry.failures.saturating_add(1);
            if entry.failures >= self.max_failures {
                entry.blocked_until = Some(now + SOURCE_WINDOW);
                entry.failures = 0;
                entry.window = now;
            }
        }
        if entry.open == 0 && entry.failures == 0 && entry.blocked_until.is_none_or(|t| t <= now) {
            self.entries.remove(&key);
        }
    }
}

/// Addresses (keyed as [`source_key`]) from which an enrolled, active device has authenticated.
/// Being known changes only which handshake pool a connection may use: the per-address limit,
/// the pre-authentication deadline, failure counting and blocking all still apply. At most
/// [`KNOWN_SOURCES`], the least recently authenticated forgotten first; an entry is forgotten
/// [`KNOWN_FOR`] after its last authentication. In memory only.
struct KnownSources {
    entries: BTreeMap<IpAddr, Instant>,
}

impl KnownSources {
    fn new() -> Self {
        Self { entries: BTreeMap::new() }
    }
    fn knows(&self, key: IpAddr, now: Instant) -> bool {
        self.entries.get(&key).is_some_and(|at| now.saturating_duration_since(*at) < KNOWN_FOR)
    }
    fn learn(&mut self, key: IpAddr, now: Instant) {
        self.entries.retain(|_, at| now.saturating_duration_since(*at) < KNOWN_FOR);
        self.entries.insert(key, now);
        while self.entries.len() > KNOWN_SOURCES {
            let Some(oldest) = self.entries.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k) else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

/// Refusals before the session stage that are kept in memory only. Their names are not in
/// `health.json`: that file's reader in earlier builds requires the exact `refused` keys and
/// refuses unknown fields, and a rolled-back build must still read what this one wrote.
#[derive(Default)]
struct PreauthCounts {
    /// A handshake refused because its pool was full. Not a failure against the address.
    handshake_capacity: AtomicU64,
    /// A known source refused because its address is blocked for repeated failures.
    known_source_blocked: AtomicU64,
    /// The values last written to the log.
    logged: Mutex<(u64, u64)>,
}

/// What [`Running::preauth_refusals`] reports: refusals before a session slot, since start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreauthRefusals {
    /// Handshakes refused because their pool was full (`handshake_capacity`). Many of these
    /// with few `session_capacity` refusals mean the handshake stage is being held, not that
    /// honest devices are crowding.
    pub handshake_capacity: u64,
    /// Connections from a known source refused because its address is blocked for repeated
    /// failures (`known_source_blocked`): something on a watched machine is hammering the
    /// gateway.
    pub known_source_blocked: u64,
}

impl PreauthCounts {
    fn get(&self) -> PreauthRefusals {
        PreauthRefusals {
            handshake_capacity: self.handshake_capacity.load(Ordering::Relaxed),
            known_source_blocked: self.known_source_blocked.load(Ordering::Relaxed),
        }
    }
    /// One log line when either figure changed since the last one. Called with health writes,
    /// so at most every few seconds however many refusals there are.
    fn log_changes(&self) {
        let now = self.get();
        if let Ok(mut logged) = self.logged.lock()
            && *logged != (now.handshake_capacity, now.known_source_blocked)
        {
            *logged = (now.handshake_capacity, now.known_source_blocked);
            tracing::warn!(
                handshake_capacity = now.handshake_capacity,
                known_source_blocked = now.known_source_blocked,
                "gateway_preauth_refusals"
            );
        }
    }
}

/// Holds one unauthenticated slot for an address until the peer authenticates (no failure)
/// or the connection ends first (one failure).
struct SourceGuard {
    app: Arc<App>,
    key: IpAddr,
    done: bool,
}

impl SourceGuard {
    fn finish(&mut self, failed: bool) {
        if self.done {
            return;
        }
        self.done = true;
        if let Ok(mut limiter) = self.app.limiter.lock() {
            limiter.release(self.key, failed, Instant::now());
        }
        self.app.released.notify_one();
    }
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        self.finish(true);
    }
}

/// Last store figures, kept for health refreshes that do not touch the store.
#[derive(Clone, Default)]
struct StoreStats {
    records: u64,
    max_records: u64,
    device_limit: u64,
    device_reserve: u64,
    bytes: u64,
    max_bytes: u64,
    drained: u64,
    oldest_stored_at: Option<i64>,
    lag: u64,
    position: u64,
    commits: u64,
    duplicate_batches: u64,
    detector_resets: u64,
    peers_restored: u64,
}

/// An enrolled device refused since its last success: when that run of refusals began, when
/// the newest one came, and its code.
#[derive(Clone, Copy)]
struct Failing {
    since: i64,
    last: i64,
    code: &'static str,
}

#[derive(Clone)]
struct RegistryState {
    enrolled: u64,
    revoked: u64,
    error: String,
    sha: Option<String>,
}

#[derive(Default)]
struct PassState {
    export_error: String,
    consumer: String,
    maintenance_error: String,
    last_ack: Option<ConsumerAck>,
}

/// Test hooks. Production uses [`Hooks::default`], which injects nothing.
#[doc(hidden)]
#[derive(Clone)]
pub struct Hooks {
    pub faults: Arc<Faults>,
    /// Consecutive `accept()` failures after which the listener gives up and the process exits.
    pub accept_failure_limit: u32,
    #[cfg(test)]
    busy_transport: Option<Arc<busy_tests::Backpressure>>,
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            faults: Arc::new(Faults::default()),
            accept_failure_limit: 600,
            #[cfg(test)]
            busy_transport: None,
        }
    }
}

struct App {
    host_resources: Option<GatewayResources>,
    config: Config,
    home: RegistryHome,
    registry: Arc<Registry>,
    manager: Arc<Mutex<Manager>>,
    counts: Counts,
    contacts: Mutex<BTreeMap<String, i64>>,
    /// In memory only, at most one entry per enrolled device.
    failing: Mutex<BTreeMap<DeviceId, Failing>>,
    export: Mutex<Exporter>,
    counter_base: CountersFile,
    stats: Mutex<StoreStats>,
    registry_state: Mutex<RegistryState>,
    pass: Mutex<PassState>,
    limiter: Mutex<SourceLimiter>,
    known: Mutex<KnownSources>,
    /// Handshakes in progress: any address, and known sources only (`max_connections`).
    open_handshakes: Arc<Semaphore>,
    known_handshakes: Arc<Semaphore>,
    preauth: Arc<PreauthCounts>,
    released: Notify,
    dirty: AtomicBool,
    seen_commits: AtomicU64,
    /// The last pass found the store or a device at least half way to its record limit.
    pressed: AtomicBool,
    /// Authenticated connections waiting for a session slot (at most [`SLOT_WAITERS`]).
    slot_waiters: std::sync::atomic::AtomicUsize,
    /// When the last pass, and the last health rewrite, were done.
    last_pass: Mutex<Option<Instant>>,
    /// Identity, size and modification time of the consumer's acknowledgement when the last
    /// pass read it: a new acknowledgement is drained by the next pass, not the next timer.
    ack_mark: Mutex<Option<AckMark>>,
    last_health: Mutex<Option<Instant>>,
    /// What contacts.json and counters.json last held when written. Advisory files: they are
    /// rewritten only by full passes, and only when they change.
    written: Mutex<(Option<ContactsFile>, Option<CountersFile>)>,
    started: i64,
    local: SocketAddr,
    notify: Arc<Notify>,
    hooks: Hooks,
}

type Request = oneshot::Sender<Result<()>>;
const REQUEST_CAPACITY: usize = 8;

struct Stop {
    flag: AtomicBool,
    notify: Notify,
}
impl Stop {
    fn new() -> Arc<Self> {
        Arc::new(Self { flag: AtomicBool::new(false), notify: Notify::new() })
    }
    fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
    fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
    async fn cancelled(self: &Arc<Self>) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// A running listener. Dropping it asks the loop to stop; [`Running::finished`] waits.
pub struct Running {
    pub local_addr: SocketAddr,
    state_dir: PathBuf,
    stop: Arc<Stop>,
    reload: mpsc::Sender<Request>,
    maintain: mpsc::Sender<Request>,
    notify: Arc<Notify>,
    preauth: Arc<PreauthCounts>,
    task: Option<JoinHandle<Result<()>>>,
    result: Option<Result<()>>,
    #[cfg(test)]
    app: Arc<App>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Running {
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }
    pub fn stop(&self) {
        self.stop.cancel();
    }
    /// Refusals before a session slot that are counted in memory only (not in `health.json`;
    /// they are also logged as `gateway_preauth_refusals` when they change).
    pub fn preauth_refusals(&self) -> PreauthRefusals {
        self.preauth.get()
    }
    pub async fn reload(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.reload.send(tx).await.map_err(|_| Error::new("gateway_stopped"))?;
        rx.await.map_err(|_| Error::new("gateway_stopped"))?
    }
    /// Run one maintenance pass now. Tests only.
    #[doc(hidden)]
    pub async fn maintain(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.maintain.send(tx).await.map_err(|_| Error::new("gateway_stopped"))?;
        rx.await.map_err(|_| Error::new("gateway_stopped"))?
    }
    pub async fn wait_health(&self, mut pred: impl FnMut(&Health) -> bool) -> Result<Health> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            // Create the waiter first so a notify that lands during the read is not missed.
            let notified = self.notify.notified();
            if let Ok(health) = load_health(&self.state_dir)
                && pred(&health)
            {
                return Ok(health);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(Error::new("gateway_health_timeout"));
            }
        }
    }
    /// Resolves when the listener task has ended, for whatever reason. A listener that ends
    /// without [`Running::stop`] returns its error (`gateway_accept`, or `gateway_listener_stopped`).
    pub async fn ended(&mut self) -> Result<()> {
        // A signal can cancel this wait in run(). Keep the join handle for the final drain.
        if let Some(task) = self.task.as_mut() {
            let result = match task.await {
                Ok(Ok(())) if !self.stop.is_cancelled() => Err(Error::new("gateway_listener_stopped")),
                Ok(result) => result,
                Err(_) => Err(Error::new("gateway_listener_stopped")),
            };
            self.task = None;
            self.result = Some(result);
        }
        match &self.result {
            Some(Ok(())) | None => Ok(()),
            Some(Err(error)) => Err(Error::new(error.code())),
        }
    }
    pub async fn finished(mut self) -> Result<()> {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            return task.await.map_err(|_| Error::new("manager_worker_failed"))?;
        }
        self.result.take().unwrap_or(Ok(()))
    }
}

/// Bind and serve until [`Running::stop`]. Does not install signal handlers.
pub async fn start(config: Config) -> Result<Running> {
    start_with(config, Hooks::default()).await
}

/// [`start`] with injected faults. Tests only.
#[doc(hidden)]
pub async fn start_with(config: Config, hooks: Hooks) -> Result<Running> {
    start_inner(config, hooks, None).await
}

async fn start_inner(
    config: Config,
    hooks: Hooks,
    plan: Option<spud_proto::host_resources::ProgramHostResources>,
) -> Result<Running> {
    config.validate()?;
    require_state_dir(&config.state_dir)?;
    if let Some(consumer) = &config.consumer {
        require_export_dir(&consumer.export_dir)?;
    }
    let home = RegistryHome::of(&config);
    claim_marker(&config.state_dir)?;
    let (roots, chain, key) = load_identity(&config)?;
    let registry = Arc::new(Registry::empty());
    let (file, sha) = match read_registry(&home.dir)? {
        Some((file, sha)) => (file, Some(sha)),
        None => (RegistryFile::blank(), None),
    };
    apply_registry(&registry, &file)?;
    let store = config.state_dir.join(STORE_NAME);
    ensure_private_dir(&store)?;
    let cache = plan.as_ref().map(|p| p.sqlite_cache_size_kib());
    let mut opened = Manager::open_gateway_store_with_cache(&store, cache)?;
    let max_records = i64::try_from(config.max_records).map_err(|_| Error::new("gateway_config"))?;
    opened.set_wire_budget(max_records, config.max_store_bytes)?;
    let active = file.devices.iter().filter(|d| d.status == "active").count();
    let device_limit = config.device_records(active);
    opened.set_wire_device_budget(i64::try_from(device_limit).map_err(|_| Error::new("gateway_config"))?)?;
    let device_reserve = config.device_reserve(active);
    opened.set_wire_shares(i64::try_from(device_reserve).map_err(|_| Error::new("gateway_config"))?, active_ids(&file))?;
    let manager = Arc::new(Mutex::new(opened));
    let mut gateway = Gateway::new(&roots, chain, key, Arc::clone(&registry), Arc::clone(&manager), config.budgets()?)?;
    if let Some(dir) = &config.pull_inbox_dir {
        gateway = gateway.with_pulls(Arc::new(crate::blackbox_pull::PullInbox::new(dir.clone())));
    }
    let gateway = Arc::new(gateway);
    let listener = TcpListener::bind(config.listen_addr()?).await.map_err(|_| Error::new("gateway_bind"))?;
    let local = listener.local_addr().map_err(|_| Error::new("gateway_bind"))?;
    // Advisory, and written again from here on: a damaged one is as good as none, and does not
    // keep every sensor's records out.
    let contacts = load_contacts(&config.state_dir).map(|c| c.devices).unwrap_or_else(|error| {
        tracing::warn!(code = error.code(), "gateway_contacts_set_aside");
        Vec::new()
    });
    let mut contact_map = BTreeMap::new();
    for device in contacts {
        contact_map.insert(device.device, device.last_contact);
    }
    let export = Exporter::open(
        &config.state_dir,
        config.consumer.as_ref().map(|c| c.export_dir.as_path()),
        config.export_max_bytes,
        usize::try_from(config.export_keep).unwrap_or(1),
        Arc::clone(&hooks.faults),
    )?;
    let counters = load_counters(&config.state_dir).unwrap_or_else(|error| {
        tracing::warn!(code = error.code(), "gateway_counters_set_aside");
        CountersFile { schema: COUNTERS_SCHEMA.to_owned(), batches_stored: 0, duplicate_batches: 0 }
    });
    store_registry_applied(&config.state_dir, sha.as_deref().unwrap_or(""))?;
    let registry_state = RegistryState {
        enrolled: u64::try_from(active).unwrap_or(0),
        revoked: u64::try_from(file.devices.len().saturating_sub(active)).unwrap_or(0),
        error: String::new(),
        sha,
    };
    let limiter = SourceLimiter::new(config.max_preauth_per_source, config.max_preauth_failures);
    let known_pool = usize::try_from(config.max_connections).unwrap_or(1);
    let app = Arc::new(App {
        host_resources: plan.as_ref()
            .map(|p| GatewayResources::new(p, tokio::runtime::Handle::current().metrics().num_workers()))
            .transpose()?,
        config,
        home,
        registry,
        manager,
        counts: Counts::new(),
        contacts: Mutex::new(contact_map),
        failing: Mutex::new(BTreeMap::new()),
        export: Mutex::new(export),
        counter_base: counters,
        stats: Mutex::new(StoreStats { device_limit, device_reserve, ..Default::default() }),
        registry_state: Mutex::new(registry_state),
        pass: Mutex::new(PassState::default()),
        limiter: Mutex::new(limiter),
        known: Mutex::new(KnownSources::new()),
        open_handshakes: Arc::new(Semaphore::new(OPEN_HANDSHAKES)),
        known_handshakes: Arc::new(Semaphore::new(known_pool)),
        preauth: Arc::new(PreauthCounts::default()),
        released: Notify::new(),
        dirty: AtomicBool::new(false),
        seen_commits: AtomicU64::new(0),
        pressed: AtomicBool::new(false),
        slot_waiters: std::sync::atomic::AtomicUsize::new(0),
        last_pass: Mutex::new(None),
        ack_mark: Mutex::new(None),
        last_health: Mutex::new(None),
        written: Mutex::new((None, None)),
        started: unix_now()?,
        local,
        notify: Arc::new(Notify::new()),
        hooks,
    });
    full_maintenance(&app, false).await?;
    let (reload, reload_rx) = mpsc::channel(REQUEST_CAPACITY);
    let (maintain, mut maintain_rx) = mpsc::channel(REQUEST_CAPACITY);
    let stop = Stop::new();
    let task_stop = Arc::clone(&stop);
    let task_app = Arc::clone(&app);
    let slots = usize::try_from(app.config.max_connections).unwrap_or(1);
    let sem = Arc::new(Semaphore::new(slots));
    let task = tokio::spawn(async move {
        let (halt, stopping) = oneshot::channel();
        let accepting = serve(Arc::clone(&task_app), listener, Arc::clone(&gateway), sem, task_stop, reload_rx, halt);
        let upkeep = housekeeping(&task_app, &gateway, &mut maintain_rx, stopping);
        let (outcome, ()) = tokio::join!(accepting, upkeep);
        // Sessions and their store work have settled, and the housekeeping writer has returned.
        // The final full pass also satisfies any explicit requests received just before stop.
        let last = full_maintenance(&task_app, true).await;
        while let Some(reply) = maintain_rx.recv().await {
            let _ = reply.send(last.as_ref().map(|_| ()).map_err(|e| Error::new(e.code())));
        }
        outcome.and(last)
    });
    Ok(Running {
        local_addr: local,
        state_dir: app.config.state_dir.clone(),
        stop,
        reload,
        maintain,
        notify: Arc::clone(&app.notify),
        preauth: Arc::clone(&app.preauth),
        task: Some(task),
        result: None,
        #[cfg(test)]
        app,
    })
}

fn load_identity(
    config: &Config,
) -> Result<(Vec<CertificateDer<'static>>, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let (ca, _) = read_trusted_config(&config.ca_file, 64 * 1024)?;
    let (cert, _) = read_trusted_config(&config.certificate_file, 64 * 1024)?;
    let key = read_private_file_bounded(&config.private_key_file, 64 * 1024, ModeRule::ExactlyOwnerRw)?;
    let roots = tls::certs_from_pem(&ca).map_err(wire_err)?;
    let chain = tls::certs_from_pem(&cert).map_err(wire_err)?;
    let key = tls::private_key_from_pem(&key).map_err(wire_err)?;
    Ok((roots, chain, key))
}

/// Process entry. SIGINT/SIGTERM stop the gateway. SIGHUP reloads the registry.
/// The process never stays up without its listener: if the listener task ends for any
/// reason other than a stop signal, this returns an error and the process exits non-zero.
pub fn run(config: Config) -> Result<()> {
    run_with_site(config, &crate::site::SiteConfig::unconfigured())
}

/// Use the gateway's own private plan, falling back to the site plan.
pub fn run_with_site(config: Config, site: &crate::site::SiteConfig) -> Result<()> {
    config.validate()?;
    let plan = site.program_resources(&config.state_dir)?;
    let runtime = crate::site::resources::build_spudd_runtime(&plan)?;
    runtime.block_on(async {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .try_init();
        let mut running = start_inner(config, Hooks::default(), Some(plan)).await?;
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        loop {
            tokio::select! {
                biased;
                _ = terminate.recv() => break,
                _ = interrupt.recv() => break,
                ended = running.ended() => {
                    let code = ended.err().map_or("gateway_listener_stopped", |e| e.code());
                    tracing::error!(code, "gateway_listener_ended");
                    return Err(Error::new(code));
                }
                _ = hangup.recv() => { let _ = running.reload().await; }
            }
        }
        running.stop();
        running.finished().await
    })
}

async fn accept_one(listener: &TcpListener, hooks: &Hooks) -> std::io::Result<(tokio::net::TcpStream, SocketAddr)> {
    if hooks.faults.hit(FaultOp::Accept) {
        return Err(std::io::Error::other("injected accept failure"));
    }
    listener.accept().await
}

struct Waiting {
    sock: tokio::net::TcpStream,
    key: IpAddr,
    until: tokio::time::Instant,
}

async fn serve(
    app: Arc<App>,
    listener: TcpListener,
    gateway: Arc<Gateway>,
    sem: Arc<Semaphore>,
    stop: Arc<Stop>,
    mut reload: mpsc::Receiver<Request>,
    halt_housekeeping: oneshot::Sender<()>,
) -> Result<()> {
    let mut sessions: Vec<JoinHandle<()>> = Vec::new();
    let mut waiting: VecDeque<Waiting> = VecDeque::new();
    let mut reload_tick = tokio::time::interval(Duration::from_millis(app.config.reload_ms));
    reload_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    reload_tick.tick().await;
    let mut accept_failures = 0u32;
    let mut outcome = Ok(());
    loop {
        let next_expiry = waiting.front().map(|w| w.until);
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            Some(reply) = reload.recv() => { let _ = reply.send(reload_app(&app).await); }
            _ = reload_tick.tick() => { let _ = reload_app(&app).await; }
            _ = app.released.notified(), if !waiting.is_empty() => {
                let now = tokio::time::Instant::now();
                for _ in 0..waiting.len() {
                    let Some(item) = waiting.pop_front() else { break };
                    if item.until <= now {
                        app.counts.bump("source_limit", "source_limit");
                        app.dirty.store(true, Ordering::Relaxed);
                        continue;
                    }
                    match admit_source(&app, item.key) {
                        Admit::Yes => open_session(&app, &gateway, &sem, &mut sessions, item.sock, item.key),
                        Admit::Busy => waiting.push_back(item),
                        refused @ (Admit::Blocked | Admit::Full) => refuse_source(&app, item.key, &refused),
                    }
                }
            }
            _ = tokio::time::sleep_until(next_expiry.unwrap_or_else(tokio::time::Instant::now)), if next_expiry.is_some() => {
                let now = tokio::time::Instant::now();
                while waiting.front().is_some_and(|w| w.until <= now) {
                    waiting.pop_front();
                    app.counts.bump("source_limit", "source_limit");
                    app.dirty.store(true, Ordering::Relaxed);
                }
            }
            accepted = accept_one(&listener, &app.hooks) => {
                match accepted {
                    Ok((sock, peer)) => {
                        accept_failures = 0;
                        spud_wire::meter::bump(spud_wire::meter::Meter::Connections);
                        let key = source_key(peer.ip());
                        match admit_source(&app, key) {
                            Admit::Yes => open_session(&app, &gateway, &sem, &mut sessions, sock, key),
                            Admit::Busy if waiting.len() < SOURCE_PENDING && waiting.iter().all(|w| w.key != key) => {
                                waiting.push_back(Waiting { sock, key, until: tokio::time::Instant::now() + SOURCE_WAIT });
                            }
                            refused @ (Admit::Busy | Admit::Blocked | Admit::Full) => {
                                drop(sock);
                                refuse_source(&app, key, &refused);
                            }
                        }
                    }
                    Err(_) if stop.is_cancelled() => break,
                    Err(_) => {
                        // EMFILE, ENOBUFS, ECONNABORTED and the like: wait a moment, carry on.
                        app.counts.accept_errors.fetch_add(1, Ordering::Relaxed);
                        app.counts.set_last("gateway_accept");
                        app.dirty.store(true, Ordering::Relaxed);
                        accept_failures = accept_failures.saturating_add(1);
                        tracing::warn!(code = "gateway_accept", accept_failures, "gateway_accept_failed");
                        if accept_failures >= app.hooks.accept_failure_limit {
                            outcome = Err(Error::new("gateway_accept"));
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
        sessions.retain(|handle| !handle.is_finished());
    }
    drop(listener);
    drop(waiting);
    let _ = halt_housekeeping.send(());
    let deadline = tokio::time::Instant::now() + Duration::from_millis(app.config.stop_grace_ms);
    for handle in &mut sessions {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if tokio::time::timeout(left, &mut *handle).await.is_err() {
            handle.abort();
            let _ = handle.await;
        }
    }
    let manager = Arc::clone(&app.manager);
    let _ = tokio::task::spawn_blocking(move || drop(manager.lock())).await;
    outcome
}

fn admit_source(app: &App, key: IpAddr) -> Admit {
    app.limiter.lock().map(|mut limiter| limiter.admit(key, Instant::now())).unwrap_or(Admit::Full)
}

/// Counted under `source_limit` as before; a known source refused for its failures is also
/// counted as `known_source_blocked`.
fn refuse_source(app: &App, key: IpAddr, admit: &Admit) {
    app.counts.bump("source_limit", "source_limit");
    if *admit == Admit::Blocked && app.known.lock().is_ok_and(|known| known.knows(key, Instant::now())) {
        app.preauth.known_source_blocked.fetch_add(1, Ordering::Relaxed);
        app.counts.set_last("known_source_blocked");
    }
    app.dirty.store(true, Ordering::Relaxed);
}

/// Start a connection's handshake stage if its pool has room: a known source takes a place
/// from its own pool first, then the open one; any other address only from the open one.
fn open_session(
    app: &Arc<App>,
    gateway: &Arc<Gateway>,
    sem: &Arc<Semaphore>,
    sessions: &mut Vec<JoinHandle<()>>,
    sock: tokio::net::TcpStream,
    key: IpAddr,
) {
    let mut guard = SourceGuard { app: Arc::clone(app), key, done: false };
    let known = app.known.lock().is_ok_and(|known| known.knows(key, Instant::now()));
    let place = if known {
        Arc::clone(&app.known_handshakes)
            .try_acquire_owned()
            .or_else(|_| Arc::clone(&app.open_handshakes).try_acquire_owned())
    } else {
        Arc::clone(&app.open_handshakes).try_acquire_owned()
    };
    let Ok(place) = place else {
        // Not the peer's fault: release without counting a failure. No TLS work, no store work.
        guard.finish(false);
        drop(sock);
        app.preauth.handshake_capacity.fetch_add(1, Ordering::Relaxed);
        app.counts.set_last("handshake_capacity");
        app.dirty.store(true, Ordering::Relaxed);
        return;
    };
    let app = Arc::clone(app);
    let gateway = Arc::clone(gateway);
    let sem = Arc::clone(sem);
    sessions.push(tokio::spawn(async move { drive(app, &gateway, &sem, sock, guard, place).await }));
}

async fn drive(
    app: Arc<App>,
    gateway: &Gateway,
    sem: &Arc<Semaphore>,
    sock: tokio::net::TcpStream,
    mut guard: SourceGuard,
    place: tokio::sync::OwnedSemaphorePermit,
) {
    let mut device = None;
    let outcome = one_connection(&app, gateway, sem, sock, &mut guard, place, &mut device).await;
    match outcome {
        Ok(()) => {
            app.counts.accepted.fetch_add(1, Ordering::Relaxed);
            if let Some(device) = device
                && let Ok(mut failing) = app.failing.lock()
            {
                failing.remove(&device);
            }
        }
        // Every slot stayed taken: crowding, not a fault of the device or its address; counted
        // as before, not as a refusal of the enrolled device.
        Err(error) if error.code() == "session_capacity" => {
            app.counts.bump("session_capacity", "session_capacity");
        }
        Err(error) => {
            let reason = refusal_reason(error.code());
            app.counts.bump(reason, error.code());
            if let Some(device) = device {
                // An enrolled, active device was refused: count it under its own code and
                // remember it until it next succeeds.
                let code = enrolled_code(error.code());
                app.counts.bump_enrolled(code);
                if let Ok(mut failing) = app.failing.lock()
                    && (failing.len() < 64 || failing.contains_key(&device))
                {
                    let now = unix_now().unwrap_or(0);
                    failing
                        .entry(device)
                        .and_modify(|f| {
                            f.last = now;
                            f.code = code;
                        })
                        .or_insert(Failing { since: now, last: now, code });
                }
                tracing::warn!(code = error.code(), reason, enrolled = true, "gateway_refused");
            } else {
                tracing::info!(code = error.code(), reason, "gateway_refused");
            }
        }
    }
    drop(guard);
    // Health is refreshed by the loop, at most every half second. Store work follows only
    // a commit, never a refused or unauthenticated connection.
    app.dirty.store(true, Ordering::Relaxed);
}

/// The handshake stage holding `place` (a handshake pool permit), then, once the device has
/// authenticated, a wait for a session slot as before ([`SLOT_WAITERS`], [`SLOT_WAIT`]), then
/// the session. `sessions_open` counts only sessions that hold a slot.
async fn one_connection(
    app: &App,
    gateway: &Gateway,
    sem: &Arc<Semaphore>,
    sock: tokio::net::TcpStream,
    guard: &mut SourceGuard,
    place: tokio::sync::OwnedSemaphorePermit,
    device: &mut Option<DeviceId>,
) -> Result<()> {
    let handshaken = handshake_stage(
        gateway,
        sock,
        app.config.preauth(),
        #[cfg(test)]
        app.hooks.busy_transport.clone(),
    )
    .await;
    drop(place);
    let peer = handshaken?;
    // Authenticated: the address's unauthenticated slot is released without a failure, and the
    // address is now a known source.
    guard.finish(false);
    if let Ok(mut known) = app.known.lock() {
        known.learn(guard.key, Instant::now());
    }
    *device = Some(peer.device());
    let slot = match Arc::clone(sem).try_acquire_owned() {
        Ok(slot) => slot,
        Err(_) if app.slot_waiters.fetch_add(1, Ordering::Relaxed) < SLOT_WAITERS => {
            // Every slot is taken. Sessions are short, so wait for one briefly instead of
            // dropping the connection (which the agent counts as a failure and backs off from).
            let waited = tokio::time::timeout(SLOT_WAIT, Arc::clone(sem).acquire_owned()).await;
            app.slot_waiters.fetch_sub(1, Ordering::Relaxed);
            match waited {
                Ok(Ok(slot)) => slot,
                _ => return Err(Error::new("session_capacity")),
            }
        }
        Err(_) => {
            app.slot_waiters.fetch_sub(1, Ordering::Relaxed);
            return Err(Error::new("session_capacity"));
        }
    };
    // An atomic batch of queued health records can exceed a device's reserve even in an
    // empty store. On reconnect, ask this peer for frames small enough to admit after a drain.
    let retry = app.failing.lock().map_err(|_| Error::new("session_unavailable"))?
        .get(&peer.device()).is_some_and(|f| f.code == "manager_admission_full");
    let batch_limit = if retry {
        let stats = app.stats.lock().map_err(|_| Error::new("store_stats"))?;
        retry_frame_records(stats.device_reserve, stats.device_limit)
    } else {
        spud_wire::limits::SessionLimits::PROTOCOL_MAX.max_batch_events
    };
    app.counts.sessions.fetch_add(1, Ordering::Relaxed);
    let outcome = gateway.session_with_batch_limit(peer, batch_limit).await;
    app.counts.sessions.fetch_sub(1, Ordering::Relaxed);
    drop(slot);
    outcome
}

/// Drain retains the newest row to protect the export cursor. It can belong to the
/// retrying device, so leave one slot for it even after a complete maintenance pass.
pub(crate) fn retry_frame_records(reserve: u64, device_limit: u64) -> i64 {
    i64::try_from(reserve.min(device_limit).saturating_sub(1).max(1)).unwrap_or(i64::MAX)
}

#[cfg(not(test))]
type ListenerStream = tokio::net::TcpStream;
#[cfg(test)]
type ListenerStream = busy_tests::Transport;

/// The first byte, then the pinned handshake and the registry lookup, all within `preauth`.
async fn handshake_stage(
    gateway: &Gateway,
    sock: tokio::net::TcpStream,
    preauth: Duration,
    #[cfg(test)] busy_transport: Option<Arc<busy_tests::Backpressure>>,
) -> Result<crate::gateway::Authenticated<ListenerStream>> {
    let started = tokio::time::Instant::now();
    let mut buf = [0u8; 1];
    // A client that never sends a byte must hit the handshake bound, not wait forever.
    let peeked = tokio::time::timeout(preauth, sock.peek(&mut buf)).await;
    match peeked {
        Err(_) => return Err(Error::new("handshake_deadline")),
        Ok(Ok(0)) => return Err(Error::new("plaintext")),
        Ok(Ok(_)) => {
            let byte = buf.first().copied().unwrap_or(0);
            if !(0x14..=0x17).contains(&byte) {
                return Err(Error::new("plaintext"));
            }
        }
        Ok(Err(_)) => return Err(Error::new("plaintext")),
    }
    let left = preauth.saturating_sub(started.elapsed()).max(Duration::from_millis(1));
    #[cfg(test)]
    let sock = busy_tests::Transport { sock, backpressure: busy_transport };
    gateway.handshake(sock, left).await
}

async fn reload_app(app: &Arc<App>) -> Result<()> {
    let owned = Arc::clone(app);
    let result = tokio::task::spawn_blocking(move || blocking_reload(&owned))
        .await
        .map_err(|_| Error::new("manager_worker_failed"))?;
    if let Err(ref error) = result {
        app.counts.set_last(error.code());
    }
    result
}

fn blocking_reload(app: &App) -> Result<()> {
    let previous = app.registry_state.lock().map(|s| s.sha.clone()).unwrap_or(None);
    let loaded = read_registry(&app.home.dir);
    let (file, sha) = match loaded {
        Ok(Some((file, sha))) => (file, sha),
        Ok(None) => (RegistryFile::blank(), String::new()),
        Err(error) => {
            // Fail closed: no device is provably active, so none stays enrolled.
            fail_closed(&app.registry)?;
            set_registry_state(app, None, error.code(), None);
            let _ = store_registry_applied(&app.config.state_dir, "");
            return Err(error);
        }
    };
    let applied = apply_registry(&app.registry, &file);
    let active = app.registry.list().map(|l| l.len()).unwrap_or(0);
    let active_count = file.devices.iter().filter(|d| d.status == "active").count();
    let limit = app.config.device_records(active_count);
    let reserve = app.config.device_reserve(active_count);
    if let Ok(mut manager) = app.manager.lock() {
        let _ = manager.set_wire_device_budget(i64::try_from(limit).unwrap_or(1));
        let _ = manager.set_wire_shares(i64::try_from(reserve).unwrap_or(1), active_ids(&file));
    }
    if let Ok(mut stats) = app.stats.lock() {
        stats.device_limit = limit;
        stats.device_reserve = reserve;
    }
    let code = applied.as_ref().err().map_or("", |e| e.code());
    let revoked = file.devices.len().saturating_sub(file.devices.iter().filter(|d| d.status == "active").count());
    // What is applied is on disk before it counts as known: a write that failed is tried again at
    // the next reload, not left saying an older registry is in force.
    let known = previous.as_deref() == Some(sha.as_str());
    let noted = if applied.is_ok() && !known { store_registry_applied(&app.config.state_dir, &sha) } else { Ok(()) };
    set_registry_state(app, Some((active, revoked)), code, noted.is_ok().then(|| sha.clone()));
    if !known || applied.is_err() {
        app.dirty.store(true, Ordering::Relaxed);
    }
    noted?;
    applied
}

fn set_registry_state(app: &App, counts: Option<(usize, usize)>, error: &str, sha: Option<String>) {
    if let Ok(mut state) = app.registry_state.lock() {
        if let Some((enrolled, revoked)) = counts {
            state.enrolled = u64::try_from(enrolled).unwrap_or(0);
            state.revoked = u64::try_from(revoked).unwrap_or(0);
        } else {
            state.enrolled = 0;
        }
        state.error = error.to_owned();
        state.sha = sha;
    }
}

type AckMark = (u64, u64, u64, i64, i64);

/// One `stat` of the consumer's acknowledgement file; `None` when there is none.
fn ack_mark(app: &App) -> Option<AckMark> {
    use std::os::unix::fs::MetadataExt;
    let path = match &app.config.consumer {
        Some(consumer) => consumer.ack_file.clone(),
        None => app.config.state_dir.join(crate::gateway_export::CONSUMER_ACK_NAME),
    };
    std::fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
}

fn due(at: &Mutex<Option<Instant>>, every: Duration) -> bool {
    at.lock().map(|t| t.is_none_or(|t| t.elapsed() >= every)).unwrap_or(true)
}

/// One writer for refreshes, periodic full passes and explicit full requests. A request received
/// during a pass is served by a later full pass. Reloads and accepts never wait for this queue.
async fn housekeeping(
    app: &Arc<App>,
    gateway: &Gateway,
    requests: &mut mpsc::Receiver<Request>,
    mut stopping: oneshot::Receiver<()>,
) {
    let now = tokio::time::Instant::now();
    let period = Duration::from_millis(app.config.health_ms);
    let mut full = tokio::time::interval_at(now + period, period);
    let mut light = tokio::time::interval_at(now + REFRESH, REFRESH);
    full.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    light.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let first = tokio::select! {
            biased;
            _ = &mut stopping => break,
            _ = full.tick() => None,
            Some(reply) = requests.recv() => Some(reply),
            _ = light.tick() => {
                let owned = Arc::clone(app);
                let commits = gateway.commits();
                let _ = tokio::task::spawn_blocking(move || refresh(&owned, commits)).await;
                continue;
            }
        };
        // Include callers already waiting for this full pass. Later callers remain in the
        // bounded channel, even when requests arrive faster than a pass can finish.
        let mut replies: Vec<_> = first.into_iter().collect();
        while replies.len() < REQUEST_CAPACITY {
            let Ok(reply) = requests.try_recv() else { break };
            replies.push(reply);
        }
        let result = full_maintenance(app, false).await;
        for reply in replies {
            let _ = reply.send(result.as_ref().map(|_| ()).map_err(|e| Error::new(e.code())));
        }
    }
    requests.close();
}

/// The acknowledgement stat, the light pass and health-only file writes all run off the listener.
fn refresh(app: &App, commits: u64) {
    let acknowledged = app.ack_mark.lock().map(|m| *m != ack_mark(app)).unwrap_or(true);
    if app.seen_commits.load(Ordering::Relaxed) != commits || acknowledged {
        let every = if app.pressed.load(Ordering::Relaxed) { PASS_EVERY_PRESSED } else { PASS_EVERY };
        if due(&app.last_pass, every) {
            app.seen_commits.store(commits, Ordering::Relaxed);
            let _ = blocking_maintenance(app, false, false);
            app.notify.notify_waiters();
        }
    } else if due(&app.last_health, PASS_EVERY) && app.dirty.swap(false, Ordering::Relaxed) {
        let _ = write_health(app, false);
        app.notify.notify_waiters();
    }
}

/// A full pass also checkpoints contacts and counters (startup, the timer, an explicit pass or stop).
async fn full_maintenance(app: &Arc<App>, stopping: bool) -> Result<()> {
    let owned = Arc::clone(app);
    let result = tokio::task::spawn_blocking(move || blocking_maintenance(&owned, stopping, true))
        .await
        .map_err(|_| Error::new("manager_worker_failed"))?;
    app.notify.notify_waiters();
    result
}

fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>> {
    m.lock().map_err(|_| Error::new("manager_busy"))
}

/// Every step runs; a failing step records its code and the next steps still run. Health is
/// always written last. Only a failure to write health is returned.
fn blocking_maintenance(app: &App, stopping: bool, full: bool) -> Result<()> {
    app.dirty.store(false, Ordering::Relaxed);
    if let Ok(mut at) = app.last_pass.lock() {
        *at = Some(Instant::now());
    }
    let mut first: Option<&'static str> = None;
    let mut note = |code: &'static str| {
        first.get_or_insert(code);
        app.counts.set_last(code);
    };
    let dir = &app.config.state_dir;
    // 1. What the consumer has acknowledged.
    if let Ok(mut mark) = app.ack_mark.lock() {
        *mark = ack_mark(app);
    }
    let mut pass = lock(&app.pass)?;
    let loaded = match &app.config.consumer {
        Some(consumer) => load_shared_consumer_ack(&consumer.ack_file, consumer.uid),
        None => load_consumer_ack(dir),
    };
    let ack = match loaded {
        Ok(None) => {
            pass.consumer = "absent".to_owned();
            None
        }
        Ok(Some(ack)) if pass.last_ack.as_ref().is_some_and(|old| ack.regressed_from(old)) => {
            pass.consumer = "consumer_ack_regressed".to_owned();
            note("consumer_ack_regressed");
            None
        }
        Ok(Some(ack)) => {
            pass.consumer = "ok".to_owned();
            pass.last_ack = Some(ack.clone());
            Some(ack)
        }
        Err(error) => {
            pass.consumer = "consumer_ack_unreadable".to_owned();
            note(if error.code() == "consumer_ack_unreadable" { "consumer_ack_unreadable" } else { "consumer_ack_read" });
            None
        }
    };
    // 2. Export: read under the store lock, write files without it.
    let mut export = lock(&app.export)?;
    let planned = { lock(&app.manager).and_then(|manager| export.plan(&manager)) };
    let exported = planned.and_then(|plan| export.apply(plan, ack.as_ref()));
    let touched = match exported {
        Ok(touched) => {
            pass.export_error.clear();
            touched
        }
        Err(error) => {
            let code = export_code(error.code());
            pass.export_error = code.to_owned();
            note(code);
            Vec::new()
        }
    };
    let position = export.position();
    // 3. Drain what is exported, saved, and acknowledged.
    if let Some(ack) = &ack {
        let through = i64::try_from(position).unwrap_or(i64::MAX);
        let fault = app.hooks.faults.hit(FaultOp::Drain).then_some(crate::durable::DrainFault::AfterRecords(1));
        let drained = lock(&app.manager)
            .and_then(|mut manager| manager.drain_wire(through, DRAIN_BATCH, &|d, e, s| ack.covers(d, e, s), fault));
        match drained {
            // One line a pass at most: tombstones kept per device stay within the window, and
            // `capped` says older ones are left for the next passes.
            Ok(done) if done.pruned > 0 => tracing::info!(
                removed = done.pruned,
                capped = done.capped,
                window = crate::durable::DRAINED_WINDOW,
                "gateway_tombstones_pruned"
            ),
            Ok(_) => {}
            Err(_) => note("drain_failed"),
        }
    }
    drop(export);
    // 4. Store figures.
    let figures = lock(&app.manager).and_then(|manager| {
        let usage = manager.wire_usage()?;
        let drain = manager.drain_usage()?;
        let counts = record_counts(&manager)?;
        let lag = rows_waiting_export(&manager, position)?;
        Ok((usage, drain, counts, lag))
    });
    let counts = match figures {
        Ok((usage, drain, counts, lag)) => {
            // A device past half its guaranteed share presses for quicker passes.
            let device_limit = app.stats.lock().map(|s| s.device_reserve.min(s.device_limit)).unwrap_or(u64::MAX);
            let half = |n: i64, of: u64| u64::try_from(n.max(0)).unwrap_or(0).saturating_mul(2) >= of;
            app.pressed.store(
                half(usage.records, u64::try_from(usage.max_records.max(1)).unwrap_or(1))
                    || counts.values().any(|n| half(*n, device_limit.max(1))),
                Ordering::Relaxed,
            );
            if let Ok(mut stats) = app.stats.lock() {
                stats.records = u64::try_from(usage.records.max(0)).unwrap_or(0);
                stats.max_records = u64::try_from(usage.max_records.max(0)).unwrap_or(0);
                stats.bytes = usage.bytes;
                stats.max_bytes = usage.max_bytes;
                stats.drained = drain.drained;
                stats.oldest_stored_at = drain.oldest_stored_at;
                stats.lag = lag;
                stats.position = position;
                stats.commits = usage.commits;
                stats.duplicate_batches = usage.duplicate_batches;
                stats.detector_resets = usage.detector_resets;
                stats.peers_restored = usage.peers_restored;
            }
            Some(counts)
        }
        Err(_) => {
            note("store_stats");
            None
        }
    };
    // 5. Contacts and counters.
    let now = unix_now().unwrap_or(0);
    if let Ok(mut contacts) = app.contacts.lock() {
        for device in touched {
            contacts.insert(device, now);
        }
        if let Some(counts) = counts.as_ref().filter(|_| full) {
            let mut file = ContactsFile { schema: CONTACTS_SCHEMA.to_owned(), devices: Vec::new() };
            let mut devices: Vec<&String> = counts.keys().chain(contacts.keys()).collect();
            devices.sort();
            devices.dedup();
            for device in devices {
                let last = contacts.get(device).copied().unwrap_or(0);
                let records = counts.get(device).copied().unwrap_or(0);
                file.devices.push(Contact { device: device.clone(), last_contact: last, records });
            }
            let mut written = lock(&app.written)?;
            if written.0.as_ref() != Some(&file) {
                if store_contacts(dir, &file).is_ok() {
                    written.0 = Some(file);
                } else {
                    written.0 = None;
                    note("contacts_write");
                }
            }
        }
    }
    let (batches, duplicates) = totals(app);
    let counters =
        CountersFile { schema: COUNTERS_SCHEMA.to_owned(), batches_stored: batches, duplicate_batches: duplicates };
    if full {
        let mut written = lock(&app.written)?;
        if written.1.as_ref() != Some(&counters) {
            if store_counters(dir, &counters).is_ok() {
                written.1 = Some(counters);
            } else {
                written.1 = None;
                note("counters_write");
            }
        }
    }
    // 6. Health, whatever failed.
    pass.maintenance_error = first.unwrap_or("").to_owned();
    drop(pass);
    app.counts.passes.fetch_add(1, Ordering::Relaxed);
    if first.is_some() {
        app.counts.failures.fetch_add(1, Ordering::Relaxed);
    }
    write_health(app, stopping)
}

fn export_code(code: &str) -> &'static str {
    match code {
        "export_unacknowledged" => "export_unacknowledged",
        "export_write" => "export_write",
        "export_sync" => "export_sync",
        "export_truncate" => "export_truncate",
        "export_open" => "export_open",
        "export_rotate" => "export_rotate",
        "export_position" => "export_position",
        "export_conflict" => "export_conflict",
        "export_record_too_large" => "export_record_too_large",
        "export_line" => "export_line",
        "manager_busy" => "manager_busy",
        _ => "export_failed",
    }
}

fn totals(app: &App) -> (u64, u64) {
    let stats = app.stats.lock().map(|s| (s.commits, s.duplicate_batches)).unwrap_or((0, 0));
    (
        app.counter_base.batches_stored.saturating_add(stats.0),
        app.counter_base.duplicate_batches.saturating_add(stats.1),
    )
}

fn record_counts(manager: &Manager) -> Result<BTreeMap<String, i64>> {
    let mut stmt = manager.queue.0.db().prepare("SELECT device, count(*) FROM manager_wire_records GROUP BY device")?;
    let mut rows = stmt.query([])?;
    let mut out = BTreeMap::new();
    while let Some(row) = rows.next()? {
        out.insert(row.get(0)?, row.get(1)?);
    }
    Ok(out)
}

/// Health from the counters and the last store figures. Touches no store.
fn write_health(app: &App, stopping: bool) -> Result<()> {
    let now = unix_now()?;
    let ages: Vec<u64> = app
        .contacts
        .lock()
        .map(|c| c.values().filter(|t| **t > 0).map(|t| u64::try_from(now.saturating_sub(*t)).unwrap_or(0)).collect())
        .unwrap_or_default();
    let stats = app.stats.lock().map(|s| s.clone()).unwrap_or_default();
    let registry = app.registry_state.lock().map(|s| s.clone()).map_err(|_| Error::new("manager_busy"))?;
    let (export_error, consumer, maintenance_error) = app
        .pass
        .lock()
        .map(|p| (p.export_error.clone(), p.consumer.clone(), p.maintenance_error.clone()))
        .unwrap_or_default();
    let (batches, duplicates) = totals(app);
    // Only devices that are still enrolled and active count as failing.
    let active = app.registry.list().unwrap_or_default();
    let failing: Vec<Failing> = app
        .failing
        .lock()
        .map(|f| f.iter().filter(|(d, _)| active.iter().any(|e| e.device == **d)).map(|(_, f)| *f).collect())
        .unwrap_or_default();
    let newest = failing.iter().max_by_key(|f| f.last);
    let health = Health {
        schema: HEALTH_SCHEMA.to_owned(),
        host_resources: app.host_resources.clone(),
        generated_at: u64::try_from(now.max(0)).unwrap_or(0),
        started_at: u64::try_from(app.started.max(0)).unwrap_or(0),
        listen: app.local.to_string(),
        accepted: app.counts.accepted.load(Ordering::Relaxed),
        refused: app.counts.reasons(),
        sessions_open: app.counts.sessions.load(Ordering::Relaxed),
        accept_errors: app.counts.accept_errors.load(Ordering::Relaxed),
        devices_enrolled: registry.enrolled,
        devices_revoked: registry.revoked,
        registry_location: app.home.location().to_owned(),
        registry_error: registry.error,
        batches_stored: batches,
        records_stored: stats.records,
        duplicate_batches: duplicates,
        oldest_contact_age: ages.iter().copied().max(),
        newest_contact_age: ages.iter().copied().min(),
        export_position: stats.position,
        export_lag: stats.lag,
        export_error,
        consumer_ack: if consumer.is_empty() { "absent".to_owned() } else { consumer },
        waiting_records: stats.records,
        drained_records: stats.drained,
        oldest_waiting_age: stats.oldest_stored_at.map(|t| u64::try_from(now.saturating_sub(t)).unwrap_or(0)),
        store_records: stats.records,
        store_record_limit: stats.max_records,
        device_record_limit: stats.device_limit,
        device_record_reserve: stats.device_reserve,
        store_bytes: stats.bytes,
        store_byte_limit: stats.max_bytes,
        maintenance_passes: app.counts.passes.load(Ordering::Relaxed),
        maintenance_failures: app.counts.failures.load(Ordering::Relaxed),
        maintenance_error,
        last_error: app.counts.last(),
        stopping: u64::from(stopping),
        enrolled_refused: app.counts.enrolled(),
        devices_failing: u64::try_from(failing.len()).unwrap_or(64),
        failing_since_age: failing
            .iter()
            .map(|f| f.since)
            .min()
            .map(|t| u64::try_from(now.saturating_sub(t)).unwrap_or(0)),
        failing_code: newest.map_or("", |f| f.code).to_owned(),
        detector_resets: stats.detector_resets,
        peers_restored: stats.peers_restored,
        work: spud_wire::meter::snapshot(),
    };
    if let Ok(mut at) = app.last_health.lock() {
        *at = Some(Instant::now());
    }
    app.preauth.log_changes();
    let bytes = serde_json::to_vec(&health).map_err(|_| Error::new("health_unreadable"))?;
    let _ = parse_health(&bytes)?;
    write_private_file_atomic(&app.config.state_dir.join(HEALTH_NAME), &bytes)?;
    spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    pub(super) mod add_floors;

    use super::*;

    fn device(n: u8, asset: &str, detector: u8, status: &str) -> StoredDevice {
        let mut sources = BTreeMap::new();
        sources.insert("tail".to_owned(), "high".to_owned());
        let hex = |b: u8| format!("{b:02x}").repeat(16);
        StoredDevice {
            status: status.to_owned(),
            device: format!("{n:02x}").repeat(32),
            asset: asset.to_owned(),
            detector_device: hex(detector),
            enrollment: hex(detector.wrapping_add(1)),
            boot: hex(detector.wrapping_add(2)),
            target: hex(detector.wrapping_add(3)),
            vantage: hex(detector.wrapping_add(4)),
            epoch: 1,
            policy: spud_proto::digest::sha256_hex(b"policy").to_string(),
            generation: 1,
            sources,
            fingerprint: spud_proto::digest::sha256_hex(&[n]).to_string(),
        }
    }

    #[test]
    fn a_registry_write_keeps_a_temporary_name_it_did_not_create() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o755)).tempdir().unwrap();
        let target = dir.path().join(REGISTRY_NAME);
        let occupied = dir.path().join(format!(".{REGISTRY_NAME}.tmp-{}-42", std::process::id()));
        std::fs::write(&occupied, b"retained").unwrap();
        REGISTRY_TEMP_NANOS.with(|next| next.set(Some(42)));
        assert!(write_shared_atomic(&target, b"replacement").is_err());
        assert_eq!(std::fs::read(&occupied).unwrap(), b"retained");
        assert!(!target.exists());
        REGISTRY_TEMP_NANOS.with(|next| next.set(Some(43)));
        write_shared_atomic(&target, b"replacement").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"replacement");
        assert_eq!(std::fs::read(&occupied).unwrap(), b"retained");
    }

    #[test]
    fn registry_check_applies_the_live_uniqueness_rules() {
        let file = RegistryFile {
            schema: REGISTRY_SCHEMA.into(),
            devices: vec![device(1, "a", 10, "active"), device(2, "a", 20, "active")],
        };
        assert_eq!(file.check().unwrap_err().code(), "registry_conflict");
        let file = RegistryFile {
            schema: REGISTRY_SCHEMA.into(),
            devices: vec![device(1, "a", 10, "active"), device(2, "b", 10, "active")],
        };
        assert_eq!(file.check().unwrap_err().code(), "registry_conflict");
        // A revoked device does not hold its asset or detector against a new one.
        let file = RegistryFile {
            schema: REGISTRY_SCHEMA.into(),
            devices: vec![device(1, "a", 10, "revoked"), device(2, "a", 10, "active")],
        };
        file.check().unwrap();
        let mut bad = device(3, "c", 30, "active");
        bad.epoch = 0;
        assert!(RegistryFile { schema: REGISTRY_SCHEMA.into(), devices: vec![bad] }.check().is_err());
    }

    #[test]
    fn apply_registry_removes_every_revoked_device_even_after_a_conflict() {
        let live = Registry::empty();
        let a = device(1, "a", 10, "active");
        let b = device(2, "b", 20, "active");
        let c = device(3, "c", 30, "active");
        let start = RegistryFile { schema: REGISTRY_SCHEMA.into(), devices: vec![a.clone(), b.clone(), c.clone()] };
        apply_registry(&live, &start).unwrap();
        assert_eq!(live.list().unwrap().len(), 3);
        // a changed in place, b and c revoked: the old a, b and c all leave; the new a is admitted.
        let mut changed = a.clone();
        changed.boot = format!("{:02x}", 99).repeat(16);
        let mut b_revoked = b.clone();
        b_revoked.status = "revoked".into();
        let mut c_revoked = c.clone();
        c_revoked.status = "revoked".into();
        let next =
            RegistryFile { schema: REGISTRY_SCHEMA.into(), devices: vec![changed.clone(), b_revoked, c_revoked] };
        apply_registry(&live, &next).unwrap();
        assert_eq!(live.list().unwrap(), vec![changed.to_enrollment().unwrap()]);
        // Unreadable: everyone leaves.
        apply_registry(&live, &start).unwrap();
        fail_closed(&live).unwrap();
        assert!(live.list().unwrap().is_empty());
    }

    #[test]
    fn source_limiter_allows_one_unauthenticated_connection_and_blocks_repeat_failures() {
        let mut limiter = SourceLimiter::new(1, 3);
        let now = Instant::now();
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let other: IpAddr = "192.0.2.8".parse().unwrap();
        assert_eq!(limiter.admit(ip, now), Admit::Yes);
        assert_eq!(limiter.admit(ip, now), Admit::Busy);
        assert_eq!(limiter.admit(other, now), Admit::Yes);
        limiter.release(ip, true, now);
        assert_eq!(limiter.admit(ip, now), Admit::Yes);
        limiter.release(ip, true, now);
        assert_eq!(limiter.admit(ip, now), Admit::Yes);
        limiter.release(ip, true, now);
        assert_eq!(limiter.admit(ip, now), Admit::Blocked);
        assert_eq!(limiter.admit(ip, now + SOURCE_WINDOW + Duration::from_millis(1)), Admit::Yes);
        // Authentication releases the slot without a failure.
        limiter.release(other, false, now);
        assert!(!limiter.entries.contains_key(&other));
        // The table is bounded.
        for n in 0..1000u32 {
            let key = IpAddr::V4(std::net::Ipv4Addr::from(0xc633_6400u32 + n));
            if limiter.admit(key, now) == Admit::Yes {
                limiter.release(key, true, now);
            }
        }
        assert!(limiter.entries.len() <= SOURCE_TABLE);
        let v6a: IpAddr = "2001:db8::1".parse().unwrap();
        let v6b: IpAddr = "2001:db8::2".parse().unwrap();
        assert_eq!(source_key(v6a), source_key(v6b));
    }

    #[test]
    fn a_full_source_table_forgets_the_oldest_idle_address_even_a_blocked_one() {
        let mut limiter = SourceLimiter::new(1, 1);
        let start = Instant::now();
        let addr = |n: u32| IpAddr::V4(std::net::Ipv4Addr::from(0xcb00_7100u32 + n));
        // A full table of blocked addresses, each seen a little later than the one before.
        for n in 0..u32::try_from(SOURCE_TABLE).unwrap() {
            let at = start + Duration::from_millis(u64::from(n));
            assert_eq!(limiter.admit(addr(n), at), Admit::Yes);
            limiter.release(addr(n), true, at);
        }
        assert_eq!(limiter.entries.len(), SOURCE_TABLE);
        let later = start + Duration::from_secs(1);
        assert_eq!(limiter.admit(addr(0), later), Admit::Blocked);
        // A new address is admitted; the least recently seen idle entry (addr 1: addr 0 was just
        // seen again) is forgotten, blocked or not.
        let fresh: IpAddr = "198.51.100.9".parse().unwrap();
        assert_eq!(limiter.admit(fresh, later), Admit::Yes);
        assert_eq!(limiter.entries.len(), SOURCE_TABLE);
        assert!(!limiter.entries.contains_key(&addr(1)));
        assert!(limiter.entries.contains_key(&addr(0)));
        // Only when every entry has a connection open is a new address refused.
        let mut limiter = SourceLimiter::new(1, 1);
        for n in 0..u32::try_from(SOURCE_TABLE).unwrap() {
            assert_eq!(limiter.admit(addr(n), start), Admit::Yes);
        }
        assert_eq!(limiter.admit(fresh, start), Admit::Full);
        limiter.release(addr(7), false, start);
        assert_eq!(limiter.admit(fresh, start), Admit::Yes);
    }

    #[test]
    fn known_sources_are_bounded_least_recent_first_and_expire() {
        let mut known = KnownSources::new();
        let start = Instant::now();
        let addr = |n: u32| IpAddr::V4(std::net::Ipv4Addr::from(0xc000_0200u32 + n));
        let count = u32::try_from(KNOWN_SOURCES).unwrap();
        for n in 0..count {
            known.learn(addr(n), start + Duration::from_secs(u64::from(n)));
        }
        let now = start + Duration::from_secs(u64::from(count));
        assert!((0..count).all(|n| known.knows(addr(n), now)));
        // Authenticating again makes an address recent; one more forgets the least recent.
        known.learn(addr(0), now);
        known.learn(addr(count), now);
        assert_eq!(known.entries.len(), KNOWN_SOURCES);
        assert!(known.knows(addr(0), now) && known.knows(addr(count), now));
        assert!(!known.knows(addr(1), now));
        assert!(!known.knows("198.51.100.1".parse().unwrap(), now));
        // A day after its last authentication an address is no longer known.
        let addr2_at = start + Duration::from_secs(2);
        assert!(known.knows(addr(2), addr2_at + KNOWN_FOR - Duration::from_secs(1)));
        assert!(!known.knows(addr(2), addr2_at + KNOWN_FOR));
        known.learn(addr(count + 1), now + KNOWN_FOR);
        assert_eq!(known.entries.len(), 1, "expired entries are dropped when one is learned");
    }

    /// A state directory as the gateway leaves it (0700) holding `contacts.json` (0600).
    fn peek_dir() -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("state");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        (t, dir)
    }

    fn contacts_bytes(last: i64, records: i64) -> Vec<u8> {
        let file = ContactsFile {
            schema: CONTACTS_SCHEMA.to_owned(),
            devices: vec![Contact { device: "ab".repeat(32), last_contact: last, records }],
        };
        serde_json::to_vec(&file).unwrap()
    }

    fn put(path: &Path, bytes: &[u8], mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// F12, live: with a separate `registry_dir`, `gateway-devices` runs as root while the
    /// gateway's account owns its state. The contacts are read through `peek_contacts`, held
    /// to the directory's owner rather than the reader's: numbers, not "unavailable".
    #[test]
    fn peek_contacts_reads_the_gateway_state_as_the_gateway_leaves_it() {
        let (_t, dir) = peek_dir();
        // No delivery yet: no file, no contact, as `load_contacts` says.
        assert_eq!(peek_contacts(&dir), Some(ContactsFile { schema: CONTACTS_SCHEMA.to_owned(), devices: Vec::new() }));
        put(&dir.join(CONTACTS_NAME), &contacts_bytes(1_800_000_000, 7), 0o600);
        let peeked = peek_contacts(&dir).unwrap();
        assert_eq!(peeked.devices.first().unwrap().last_contact, 1_800_000_000);
        assert_eq!(peeked.devices.first().unwrap().records, 7);
        assert_eq!(Some(peeked), load_contacts(&dir).ok(), "the same file as the gateway's own reader sees");
        // The bound: at most `max` bytes, one more is refused.
        let len = u64::try_from(contacts_bytes(1_800_000_000, 7).len()).unwrap();
        assert!(peek_private(&dir, CONTACTS_NAME, len).is_ok());
        assert_eq!(peek_private(&dir, CONTACTS_NAME, len - 1), Err(Peek::Refused));
        // Not the gateway's contacts (another schema): nothing, not a guess.
        put(&dir.join(CONTACTS_NAME), b"{\"schema\":\"other\",\"devices\":[]}", 0o600);
        assert_eq!(peek_contacts(&dir), None);
    }

    #[test]
    fn peek_contacts_refuses_what_the_gateway_would_not_have_left() {
        use std::os::unix::fs::PermissionsExt;
        let good = contacts_bytes(1_800_000_000, 7);
        // A file wider than 0600, or narrower.
        for mode in [0o640, 0o644, 0o400, 0o4600] {
            let (_t, dir) = peek_dir();
            put(&dir.join(CONTACTS_NAME), &good, mode);
            assert_eq!(peek_contacts(&dir), None, "{mode:o}");
        }
        // A directory not exactly 0700.
        for mode in [0o750, 0o755, 0o500, 0o1700] {
            let (_t, dir) = peek_dir();
            put(&dir.join(CONTACTS_NAME), &good, 0o600);
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(peek_contacts(&dir), None, "{mode:o}");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        // A symbolic link in place of the file, and in place of the directory.
        let (t, dir) = peek_dir();
        let real = t.path().join("elsewhere.json");
        put(&real, &good, 0o600);
        std::os::unix::fs::symlink(&real, dir.join(CONTACTS_NAME)).unwrap();
        assert_eq!(peek_contacts(&dir), None);
        let (t, dir) = peek_dir();
        put(&dir.join(CONTACTS_NAME), &good, 0o600);
        let link = t.path().join("state-link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert_eq!(peek_contacts(&link), None);
        assert!(peek_contacts(&dir).is_some());
        // A second link to the file.
        std::fs::hard_link(dir.join(CONTACTS_NAME), t.path().join("second-link.json")).unwrap();
        assert_eq!(peek_contacts(&dir), None);
        // Too large (more than 1 MiB), and not a regular file (a pipe is not waited for).
        let (_t, dir) = peek_dir();
        put(&dir.join(CONTACTS_NAME), &vec![b' '; 1024 * 1024 + 1], 0o600);
        assert_eq!(peek_private(&dir, CONTACTS_NAME, 1024 * 1024), Err(Peek::Refused));
        assert_eq!(peek_contacts(&dir), None);
        let (_t, dir) = peek_dir();
        std::fs::create_dir(dir.join(CONTACTS_NAME)).unwrap();
        assert_eq!(peek_contacts(&dir), None);
        let (_t, dir) = peek_dir();
        let fifo = std::process::Command::new("mkfifo").arg(dir.join(CONTACTS_NAME)).status();
        if fifo.is_ok_and(|s| s.success()) {
            std::fs::set_permissions(dir.join(CONTACTS_NAME), std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(peek_contacts(&dir), None);
        }
        // A directory that is not there is not "no contacts".
        assert_eq!(peek_contacts(&dir.join("absent")), None);
    }

    /// The owner rule is the directory's, not the reader's: a file of the directory's owner
    /// and group, whoever reads it; any other owner or group is refused.
    #[test]
    fn peek_holds_the_file_to_the_directory_owner_not_the_reader() {
        let gateway = (990, 991);
        let shape = PeekShape { regular: true, links: 1, mode: 0o600, uid: 990, gid: 991, len: 10 };
        assert!(shape.fits(gateway, 10));
        assert!(!shape.fits(gateway, 9), "longer than the bound");
        assert!(!shape.fits((0, 0), 10), "root's directory, the gateway's file");
        assert!(!PeekShape { uid: 0, ..shape }.fits(gateway, 10), "the reader's (root) file in the gateway's directory");
        assert!(!PeekShape { gid: 0, ..shape }.fits(gateway, 10), "another group");
        assert!(!PeekShape { links: 2, ..shape }.fits(gateway, 10));
        assert!(!PeekShape { mode: 0o644, ..shape }.fits(gateway, 10));
        assert!(!PeekShape { regular: false, ..shape }.fits(gateway, 10));
        // Run as root (as the operator commands are), the whole read: a directory and file of
        // another account are read by `peek_contacts`, which `load_contacts` refuses.
        if spud_store::fs::current_uid() == 0 {
            let (_t, dir) = peek_dir();
            let file = dir.join(CONTACTS_NAME);
            put(&file, &contacts_bytes(1_800_000_000, 7), 0o600);
            std::os::unix::fs::chown(&file, Some(65534), Some(65534)).unwrap();
            std::os::unix::fs::chown(&dir, Some(65534), Some(65534)).unwrap();
            assert!(load_contacts(&dir).is_err());
            assert_eq!(peek_contacts(&dir).unwrap().devices.first().unwrap().records, 7);
            std::os::unix::fs::chown(&file, Some(0), Some(65534)).unwrap();
            assert_eq!(peek_contacts(&dir), None, "a file not of the directory's owner");
        }
    }

    #[test]
    fn peek_registry_applied_is_held_to_the_same_rules() {
        let (_t, dir) = peek_dir();
        assert_eq!(peek_registry_applied(&dir), None);
        let applied = RegistryApplied { schema: APPLIED_SCHEMA.to_owned(), sha256: "cd".repeat(32), applied_at: 1_800_000_000 };
        let bytes = serde_json::to_vec(&applied).unwrap();
        put(&dir.join(APPLIED_NAME), &bytes, 0o600);
        assert_eq!(peek_registry_applied(&dir), Some(applied));
        put(&dir.join(APPLIED_NAME), &bytes, 0o644);
        assert_eq!(peek_registry_applied(&dir), None, "wider than 0600");
        put(&dir.join(APPLIED_NAME), &bytes, 0o600);
        std::fs::hard_link(dir.join(APPLIED_NAME), dir.join("second")).unwrap();
        assert_eq!(peek_registry_applied(&dir), None, "two links");
        std::fs::remove_file(dir.join("second")).unwrap();
        let (t, dir2) = peek_dir();
        let real = t.path().join("applied.json");
        put(&real, &bytes, 0o600);
        std::os::unix::fs::symlink(&real, dir2.join(APPLIED_NAME)).unwrap();
        assert_eq!(peek_registry_applied(&dir2), None, "a symbolic link");
        put(&dir.join(APPLIED_NAME), &[b' '; 4097], 0o600);
        assert_eq!(peek_registry_applied(&dir), None, "larger than 4096 bytes");
    }

    #[test]
    fn interrupted_atomic_writes_do_not_lock_the_state_directory() {
        assert!(allowed_child(".health.json.tmp-12-345"));
        assert!(allowed_child(".consumer-ack.json.tmp-1-2"));
        assert!(!allowed_child(".health.json.tmp-12"));
        assert!(!allowed_child(".other.tmp-1-2"));
        assert!(!allowed_child(".health.json.tmp-1-2-3"));
    }
}
