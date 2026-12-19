//! Explicitly configured single-pass collector; never discovers host sources.
use crate::error::{AgentError, reject};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(skip)]
    pub config_sha256: String,
    #[serde(default)]
    pub uplink: Option<UplinkConfig>,
    pub state_dir: PathBuf,
    pub source: PathBuf,
    pub collector_id: String,
    pub expected_uid: u32,
    pub device: String,
    pub epoch: i64,
    pub policy_digest: String,
    #[serde(default = "default_poll")]
    pub max_records: usize,
    #[serde(default = "default_cpu")]
    pub cpu_budget_percent: u8,
    #[serde(default = "default_ram")]
    pub memory_budget_mib: u16,
}
fn default_poll() -> usize {
    100
}
fn default_cpu() -> u8 {
    2
}
fn default_ram() -> u16 {
    64
}
impl Config {
    pub fn load(path: &Path) -> Result<Self, AgentError> {
        let (bytes, sha256) = spud_store::fs::read_trusted_config(path, 65536)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| reject("agent_config"))?;
        let mut config: Self = toml::from_str(text).map_err(|_| reject("agent_config"))?;
        config.config_sha256 = sha256;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<(), AgentError> {
        if !self.state_dir.is_absolute()
            || !self.source.is_absolute()
            || !(1..=1000).contains(&self.max_records)
            || !(1..=10).contains(&self.cpu_budget_percent)
            || !(16..=128).contains(&self.memory_budget_mib)
            || self.epoch < 1
        {
            return Err(reject("agent_config"));
        }
        crate::tail::TailSource::new(&self.collector_id, &self.source, self.expected_uid)?;
        spud_wire::ids::DeviceId::parse(&self.device).map_err(|_| reject("agent_config"))?;
        spud_proto::Sha256Hex::parse(&self.policy_digest).map_err(|_| reject("agent_config"))?;
        if let Some(uplink) = &self.uplink {
            uplink.validate()?;
        }
        Ok(())
    }
}
/// Budgets in config are operator ceilings, not measured or kernel-enforced limits.
/// The single-pass API bounds work; service cgroup limits remain a deployment gate.
pub fn collect_once(config: &Config, now_ms: i64) -> Result<(), AgentError> {
    config.validate()?;
    crate::blackbox::require_ordinary_store(&config.state_dir)?;
    let mut db = crate::state::open_admitted_state(&config.state_dir, now_ms)?;
    let spool_db = crate::state::open_admitted_state(&config.state_dir, now_ms)?;
    let device = spud_wire::ids::DeviceId::parse(&config.device).map_err(|_| reject("agent_config"))?;
    let policy = spud_proto::Sha256Hex::parse(&config.policy_digest).map_err(|_| reject("agent_config"))?;
    let mut sink = crate::spool::SpoolSink::new(&spool_db, device, config.epoch, policy, Default::default())?;
    let source = crate::tail::TailSource::new(&config.collector_id, &config.source, config.expected_uid)?;
    let mut consumer = ConfiguredLines { sha256: &config.config_sha256 };
    let outcome = crate::tail::poll(&mut db, &source, &mut consumer, &mut sink, now_ms, config.max_records)?;
    if outcome.status != "ok" {
        return Err(reject("collector_incomplete"));
    }
    Ok(())
}

struct ConfiguredLines<'a> {
    sha256: &'a str,
}
impl crate::tail::LineConsumer for ConfiguredLines<'_> {
    fn follows_rotation(&self) -> bool {
        true
    }
    fn consume(
        &mut self,
        ctx: &crate::tail::LineContext<'_>,
        line: &[u8],
    ) -> Result<Vec<crate::event::AgentEvent>, spud_proto::Rejected> {
        let mut lines = crate::tail::LinesConsumer::new(crate::event::Route::RetainOnly);
        let mut out = Vec::new();
        for event in lines.consume(ctx, line)? {
            let value = event.to_value().map_err(|_| spud_proto::Rejected::new("event_encoding"))?;
            let mut data = value
                .get("data")
                .and_then(spud_proto::Value::as_object)
                .cloned()
                .ok_or(spud_proto::Rejected::new("event_encoding"))?;
            data.insert("config_sha256".into(), spud_proto::Value::from(self.sha256));
            out.push(
                crate::event::AgentEvent::build(event.source(), event.route(), event.observed_ms(), data)
                    .map_err(|_| spud_proto::Rejected::new("event_encoding"))?,
            );
        }
        Ok(out)
    }
}

/// Explicit telemetry-only uplink. Destination is a literal address and is never
/// selected by source records. Identity/config files are loaded once per attempt.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UplinkConfig {
    pub address: std::net::SocketAddr,
    pub server_name: String,
    pub ca_file: PathBuf,
    pub certificate_file: PathBuf,
    pub private_key_file: PathBuf,
    pub manager_spki_pin: String,
    pub pin_generation: i64,
    pub boot_id: String,
    /// How long records may wait in the spool before the agent connects to send fewer than a
    /// full batch (0..=60000 ms, default 5000). A full batch (64 records) goes at once; an
    /// empty spool never causes a connection.
    #[serde(default = "default_batch_wait")]
    pub batch_wait_ms: u64,
}
fn default_batch_wait() -> u64 {
    5000
}
impl UplinkConfig {
    pub fn validate(&self) -> Result<(), AgentError> {
        if self.address.port() == 0
            || self.batch_wait_ms > 60_000
            || self.server_name.len() > 253
            || self.pin_generation < 1
            || [&self.ca_file, &self.certificate_file, &self.private_key_file].iter().any(|p| !p.is_absolute())
        {
            return Err(reject("uplink_config"));
        }
        spud_wire::ids::is_label(&self.boot_id, 64).then_some(()).ok_or_else(|| reject("uplink_config"))?;
        spud_wire::tls::SpkiPin::parse(&self.manager_spki_pin).map_err(|_| reject("uplink_config"))?;
        rustls::pki_types::ServerName::try_from(self.server_name.clone()).map_err(|_| reject("uplink_config"))?;
        Ok(())
    }
}
/// Whether a one-shot upload received the pinned manager's busy refusal.
pub fn is_upload_deferred(error: &AgentError) -> bool {
    error.code() == crate::uplink::MANAGER_BUSY
}

/// Run on a dedicated worker thread. No collector source or live service is
/// accessed by configuration checks or by the hermetic executable tests.
pub fn upload_once(config: &Config, now_ms: i64) -> Result<usize, AgentError> {
    config.validate()?;
    let uplink = config.uplink.as_ref().ok_or_else(|| reject("uplink_not_configured"))?;
    uplink.validate()?;
    upload_configured(
        &UploadSettings {
            state_dir: config.state_dir.clone(),
            device: config.device.clone(),
            epoch: config.epoch,
            policy_digest: config.policy_digest.clone(),
            uplink: uplink.clone(),
            offer_pull: false,
            cache: UplinkCache::default(),
        },
        now_ms,
        tokio_util::sync::CancellationToken::new(),
    )
}
#[derive(Clone)]
pub struct UploadSettings {
    pub state_dir: PathBuf,
    pub device: String,
    pub epoch: i64,
    pub policy_digest: String,
    pub uplink: UplinkConfig,
    /// Whether this sensor advertises `PULL_VERSION` (v3) in `HELLO` and accepts bounded pulls.
    pub offer_pull: bool,
    /// What attempts keep between them (see [`UplinkCache`]). A clone starts empty.
    pub cache: UplinkCache,
}
/// The connector (identity files read, TLS configuration built), the state connection and the
/// runtime, kept from one upload attempt to the next instead of being built for each. Rebuilt
/// after any failed attempt (so a renewed certificate or key is read at the next one) and at
/// least every [`UPLINK_REBUILD_MS`].
#[derive(Default)]
pub struct UplinkCache {
    cached: Option<Box<Cached>>,
    supervised: Option<(crate::spool::BoxSpool, PathBuf)>,
}
impl Clone for UplinkCache {
    fn clone(&self) -> Self {
        Self { cached: None, supervised: self.supervised.clone() }
    }
}

impl UplinkCache {
    pub(crate) fn with_box_spool(box_spool: crate::spool::BoxSpool, state_dir: PathBuf) -> Self {
        Self { cached: None, supervised: Some((box_spool, state_dir)) }
    }

    fn box_spool_for(&self, state_dir: &Path) -> Option<&crate::spool::BoxSpool> {
        self.supervised.as_ref().filter(|(_, dir)| dir == state_dir).map(|(spool, _)| spool)
    }
}
/// Longest time a built connector is kept.
pub const UPLINK_REBUILD_MS: i64 = 15 * 60 * 1000;
pub struct Cached {
    connector: crate::uplink::PinnedUplink,
    db: spud_store::Db,
    runtime: tokio::runtime::Runtime,
    built_ms: i64,
    box_spool: crate::spool::BoxSpool,
    state_dir: PathBuf,
}
/// `e`, named `code` when it is a bare `io_error` (a read or write that failed with no
/// more specific code); any other code is kept.
fn io_named(code: &'static str) -> impl Fn(AgentError) -> AgentError {
    move |e| if e.code() == "io_error" { reject(code) } else { e }
}
/// Read the identity files and build what an attempt needs. A failed read of the CA,
/// certificate or key file is `uplink_identity_io`, of the state database `uplink_state_io`,
/// and a runtime that cannot be built `uplink_runtime_failed` (each was `io_error`).
fn build_uplink(config: &UploadSettings, now_ms: i64) -> Result<Cached, AgentError> {
    let uplink = &config.uplink;
    uplink.validate()?;
    let identity = io_named("uplink_identity_io");
    let (roots, _) = spud_store::fs::read_trusted_config(&uplink.ca_file, 64 * 1024).map_err(|e| identity(e.into()))?;
    let (chain, _) =
        spud_store::fs::read_trusted_config(&uplink.certificate_file, 64 * 1024).map_err(|e| identity(e.into()))?;
    let key = zeroize::Zeroizing::new(
        spud_store::fs::read_private_file_bounded(&uplink.private_key_file, 64 * 1024, spud_store::fs::ModeRule::OwnerOnly)
            .map_err(|e| identity(e.into()))?,
    );
    let wire = |e: spud_wire::error::WireError| reject(e.code());
    let certs = spud_wire::tls::certs_from_pem(&chain).map_err(wire)?;
    let roots = spud_wire::tls::certs_from_pem(&roots).map_err(wire)?;
    let pin = spud_wire::tls::SpkiPin::parse(&uplink.manager_spki_pin).map_err(wire)?;
    let pins = spud_wire::tls::ManagerPins::new(
        uplink.pin_generation as u64,
        vec![spud_wire::tls::PinEntry { pin, not_after_unix: None }],
    )
    .map_err(wire)?;
    let name =
        rustls::pki_types::ServerName::try_from(uplink.server_name.clone()).map_err(|_| reject("uplink_config"))?;
    let connector = crate::uplink::PinnedUplink::new(
        &roots,
        pins,
        certs,
        spud_wire::tls::private_key_from_pem(&key).map_err(wire)?,
        name,
    )
    .map_err(wire)?;
    let db = crate::state::open_admitted_state(&config.state_dir, now_ms).map_err(io_named("uplink_state_io"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .map_err(|_| reject("uplink_runtime_failed"))?;
    let box_spool = match config.cache.box_spool_for(&config.state_dir) {
        Some(shared) => shared.clone(),
        None => crate::spool::BoxSpool::load(&db, Some(config.offer_pull))?,
    };
    Ok(Cached { connector, db, runtime, built_ms: now_ms, box_spool, state_dir: config.state_dir.clone() })
}
/// [`upload_configured`] with the connector, connection and runtime kept between attempts.
pub fn upload_cached(
    config: &mut UploadSettings,
    now_ms: i64,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<usize, AgentError> {
    if config.cache.box_spool_for(&config.state_dir).is_none() {
        crate::blackbox::require_ordinary_store(&config.state_dir).map_err(io_named("uplink_state_io"))?;
    }
    let stale = config.cache.cached.as_ref().is_none_or(|c| {
        c.state_dir != config.state_dir || now_ms.saturating_sub(c.built_ms).abs() >= UPLINK_REBUILD_MS
    });
    if stale {
        config.cache.cached = None;
        config.cache.cached = Some(Box::new(build_uplink(config, now_ms)?));
    }
    let cached = config.cache.cached.take().ok_or_else(|| reject("uplink_config"))?;
    let result = attempt(config, &cached, cancel);
    if result.is_ok() {
        config.cache.cached = Some(cached);
    }
    result
}
/// One absolute attempt deadline and cancellation cover connect/TLS/ACK. Failed
/// or cancelled futures leave all unacknowledged rows intact.
pub fn upload_configured(
    config: &UploadSettings,
    now_ms: i64,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<usize, AgentError> {
    crate::blackbox::require_ordinary_store(&config.state_dir).map_err(io_named("uplink_state_io"))?;
    let cached = build_uplink(config, now_ms)?;
    attempt(config, &cached, cancel)
}
fn attempt(
    config: &UploadSettings,
    cached: &Cached,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<usize, AgentError> {
    let uplink = &config.uplink;
    let wire = |e: spud_wire::error::WireError| reject(e.code());
    let device = spud_wire::ids::DeviceId::parse(&config.device).map_err(wire)?;
    let policy = spud_proto::Sha256Hex::parse(&config.policy_digest).map_err(|_| reject("agent_config"))?;
    let state = io_named("uplink_state_io");
    let spool =
        crate::spool::SpoolSink::with_box_spool(&cached.db, device, config.epoch, policy, Default::default(), cached.box_spool.clone()).map_err(&state)?;
    let hello = spool
        .hello_with_versions(&uplink.boot_id, uplink.pin_generation, Default::default(), config.offer_pull)
        .map_err(&state)?;
    cached.runtime.block_on(async {
        tokio::select! { biased;
        _ = cancel.cancelled() => Err(reject("uplink_cancelled")),
        result = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let io =
            tokio::time::timeout(std::time::Duration::from_secs(10), tokio::net::TcpStream::connect(uplink.address))
                .await
                .map_err(|_| reject("connect_timeout"))?
                .map_err(connect_error)?;
        cached
            .connector
            .deliver_with_pull(
                io,
                &spool,
                hello,
                MAX_SESSION_BATCHES,
                config.offer_pull.then_some(config.state_dir.as_path()),
            )
            .await
            .map_err(wire)
        }) => result.map_err(|_|reject("uplink_attempt_timeout"))?,
        }
    })
}
/// Why the TCP connection to the gateway could not be made: `connect_refused` (nothing
/// listens: the gateway is stopped or restarting), `connect_unreachable` (no route yet: the
/// network is not up, as right after boot), `connect_failed` (anything else). Before these
/// codes every one of them was `io_error`.
fn connect_error(e: std::io::Error) -> AgentError {
    use nix::errno::Errno;
    let unreachable = [Errno::ENETUNREACH, Errno::EHOSTUNREACH, Errno::ENETDOWN, Errno::EADDRNOTAVAIL];
    if e.kind() == std::io::ErrorKind::ConnectionRefused {
        reject("connect_refused")
    } else if e.raw_os_error().is_some_and(|n| unreachable.iter().any(|u| *u as i32 == n)) {
        reject("connect_unreachable")
    } else {
        reject("connect_failed")
    }
}
/// Batches one attempt may send: a version-2 session ends earlier, at the manager's budget
/// (a version-1 connection still sends at most four).
pub const MAX_SESSION_BATCHES: usize = 256;

#[cfg(test)]
mod io_name_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A bare `io_error` is given the name of what was being read; any other code is kept.
    #[test]
    fn a_bare_io_error_is_named_and_other_codes_are_kept() {
        let named = io_named("uplink_state_io");
        assert_eq!(named(AgentError::Io(std::io::Error::other("x"))).code(), "uplink_state_io");
        assert_eq!(named(reject("spool_identity_conflict")).code(), "spool_identity_conflict");
        assert_eq!(named(AgentError::Store(spud_store::StoreError::Missing)).code(), spud_store::StoreError::Missing.code());
    }

    /// An identity file the sensor cannot read is `uplink_identity_io`, not `io_error`.
    #[test]
    fn an_unreadable_identity_file_is_named() {
        let dir = crate::state::testutil::tmpdir();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, b"").unwrap();
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&ca).is_ok() {
            // Running with the power to read any file (root): nothing to show here.
            return;
        }
        let settings = UploadSettings {
            state_dir: dir.path().into(),
            device: "01".repeat(32),
            epoch: 1,
            policy_digest: "02".repeat(32),
            uplink: UplinkConfig {
                address: "127.0.0.1:9".parse().unwrap(),
                server_name: "gateway.example.test".into(),
                ca_file: ca.clone(),
                certificate_file: dir.path().join("cert.pem"),
                private_key_file: dir.path().join("key.pem"),
                manager_spki_pin: "ab".repeat(32),
                pin_generation: 1,
                boot_id: "boot-1".into(),
                batch_wait_ms: 0,
            },
            offer_pull: false,
            cache: UplinkCache::default(),
        };
        let err = build_uplink(&settings, 1).err().unwrap();
        assert_eq!(err.code(), "uplink_identity_io");
    }
}

/// `rust/sensor.example.toml`, held to the parsers and checks the sensor starts with.
#[cfg(test)]
mod example_tests {
    use crate::supervisor::{Config, ConfigFile, Kind, SpoolConfig, TurnBudget};
    use std::os::unix::fs::PermissionsExt;

    const EXAMPLE: &str = include_str!("../../../sensor.example.toml");
    /// The commented blocks that belong to the file above them.
    const BLOCKS: [&str; 9] =
        ["journal", "tail", "audit", "files", "inventory", "connections", "black box", "keep local", "canary"];

    /// The example, with the `# BEGIN <name> example` blocks that `wanted` picks uncommented.
    fn example(wanted: impl Fn(&str) -> bool) -> String {
        let (mut out, mut on) = (String::new(), false);
        for line in EXAMPLE.lines() {
            let begin = line.strip_prefix("# BEGIN ").and_then(|l| l.strip_suffix(" example"));
            if line.starts_with("# END ") {
                on = false;
            }
            out.push_str(if on { line.strip_prefix("# ").or(line.strip_prefix('#')).unwrap() } else { line });
            out.push('\n');
            if let Some(name) = begin {
                on = wanted(name);
            }
        }
        out
    }

    /// `text` as the sensor reads its file, every source checked.
    fn load(text: &str) -> Result<ConfigFile, crate::AgentError> {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("agent.toml");
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        Config::load(&path)?;
        ConfigFile::parse(&path)
    }

    #[test]
    fn the_example_is_one_the_sensor_starts_with() {
        let ConfigFile { config, canary, arp_watch, posture_export, proc_watch, persistence_watch } =
            load(&example(|_| false)).unwrap();
        assert!(arp_watch.is_none() && posture_export.is_none() && proc_watch.is_none() && persistence_watch.is_none());
        // What its comments call the defaults are.
        assert_eq!((config.turn, config.spool), (TurnBudget::default(), SpoolConfig::default()));
        assert_eq!((config.tick_ms, config.max_records, config.max_bytes), (1000, 16, 256 * 1024));
        assert!(config.uplink.is_some() && config.blackbox.is_none() && config.keep_local.is_empty());
        assert!(config.sources.iter().all(|s| !s.detect && !s.line_text && s.message_text.is_empty()));
        // The canary section is there, and off.
        let canary = canary.unwrap();
        assert!(!canary.enabled && !canary.active());
        // The strict parser read it.
        assert_eq!(load(&format!("surprise = 1\n{EXAMPLE}")).unwrap_err().code(), "supervisor_config");
    }

    #[test]
    fn each_commented_section_is_one_the_sensor_starts_with() {
        let begun: Vec<&str> =
            EXAMPLE.lines().filter_map(|l| l.strip_prefix("# BEGIN ")?.strip_suffix(" example")).collect();
        assert_eq!(begun, [&BLOCKS[..], &["one pass"]].concat());
        for block in BLOCKS {
            load(&example(|name| name == block)).unwrap_or_else(|e| panic!("{block}: {}", e.code()));
        }
        let all = example(|name| name != "one pass");
        let ConfigFile { config, canary, .. } = load(&all).unwrap();
        let audit = config.sources.iter().find(|s| s.kind == Kind::AuditExec).unwrap();
        assert!(audit.secret_watch.is_some() && config.sources.iter().any(|s| s.kind == Kind::NetConn));
        assert_eq!(config.blackbox, Some(Default::default()));
        assert_eq!(config.keep_local.len(), 1);
        // The canaries stay off until they are switched on, and then they are.
        assert!(!canary.unwrap().active());
        let on = all.replacen("[canary]\nenabled = false\n", "[canary]\nenabled = true\n", 1);
        let canary = load(&on).unwrap().canary.unwrap();
        assert!(canary.active() && canary.honeyfiles.len() == 1 && canary.decoys.len() == 1);
    }

    #[test]
    fn the_one_pass_example_is_one_the_sensor_takes() {
        let section = |text: &str, begin: &str, end: &str| {
            let from = text.find(begin).unwrap();
            let to = text[from..].find(end).unwrap();
            text[from..from + to].to_owned()
        };
        let one = section(&example(|name| name == "one pass"), "# BEGIN one pass example", "# END one pass");
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("once.toml");
        // On its own, and with the [uplink] section of the file above it.
        for uplink in ["", &section(EXAMPLE, "[uplink]\n", "\n\n")] {
            std::fs::write(&path, format!("{one}\n{uplink}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let config = super::Config::load(&path).unwrap();
            assert_eq!(config.uplink.is_some(), !uplink.is_empty());
            // Inside the sensor's budget: 32,000,000 bytes and half a core.
            assert!(u64::from(config.memory_budget_mib) * 1024 * 1024 <= 32_000_000);
            assert!(config.cpu_budget_percent <= 50);
        }
    }
}
