//! The DNS fetcher: the producer side of the DNS-server summary that [`crate::dns`] receives.
//!
//! A port of the earlier Python fetcher (`dns_sync.transport` and `cycle`, `dns_store.Store`),
//! without its failure mode. It runs once per call (from a timer), and each run:
//!
//! 1. asks the DNS server's restricted export for the query-log rows after its saved place
//!    ([`SshExporter`]: `ssh … USER@HOST metadata-v2`, the request JSON on standard input, the
//!    page JSON on standard output, both bounded, with a deadline). A reset answer
//!    (`cursor_reset`, `anchor_missing`, `anchor_changed`, `source_epoch_changed`) starts a new
//!    epoch and a new baseline, as the old code did. While the server reports more rows than one
//!    page holds, up to `max_pages` pages are fetched per run (the old job fetched one);
//! 2. checks each page exactly as `dns_store.Store.admit` did ([`Store::admit`]: the page keys and
//!    flags, the source file identity, the anchored place, row order, reported gaps, each row as
//!    the export's own `_row` checks it and its time as `event_time` reads it). One bad page is
//!    refused whole and changes nothing;
//! 3. keeps the admitted rows in its own bounded store ([`Store`], one private JSON file written
//!    whole and atomically): only the address, the response code, whether a question was present,
//!    the source time, the row id and the receive time. No domain name and no answer is ever
//!    asked for or kept;
//! 4. builds the summary exactly as `dns_store.Store.summary` did (per-address query counts for
//!    the last fifteen minutes) and writes `{"summary": …, "cases": []}` as one recorded line
//!    (`{"received_at": …, "document": …}`, see [`crate::record`]) to the configured output
//!    file, after checking it with [`crate::dns::publish`], the receiver's own validator.
//!
//! **Ageing never wedges.** The old store was a SQLite file with a 64 MiB page cap; its rows were
//! larger than the cap allowed for its 100,000-row limit, so once the file was full every insert
//! failed before the row limit ever expired anything, and every run since failed. Here, before
//! rows are added, rows older than `retention_secs` (by receive time) are dropped, then the oldest
//! rows until the new page fits under `max_records`, all counted in
//! `metadata_retention_expired`. A page holds at most 200 rows and `max_records` is at least
//! 200, so admission can never fail for lack of room, and the store file is bounded by
//! `max_records` short rows (about 11 MB at the largest setting). A store file that cannot be
//! read back (damaged, foreign format) is replaced by a fresh one with a new epoch and counted
//! as a continuity gap, never retried forever; a store file that is unsafe (a link, another
//! owner, group or other access) is refused, because that is not damage but tampering.
//!
//! **Retention window.** The summary reads the last 900 seconds; the old case context read up
//! to 300 seconds before an event of the last 900. The default keeps 1,200 seconds; the old
//! seven days and 100,000 rows remain the upper limits.
//!
//! **Device claims (optional).** With a `controller` block in the configuration, each run first
//! reads the network controller's client inventory ([`crate::controller`], pinned TLS, GET only)
//! and keeps it as a snapshot ([`crate::inventory`]), as the old `cycle` did; then each admitted
//! row gets a claim of which device (MAC) held its address when two kept snapshots bracket its
//! time and agree (the old `associate` rules), or a counted reason why not. The claim is kept
//! with the row, and the summary groups rows by address and claim (`mac_claim`, `asset_id`,
//! `identity_assurance` `controller_time_bracketed_claim`), with `inventory_status` `current`
//! while the newest snapshot is at most 150 seconds old. A controller failure is counted
//! (`inventory_failed`, `controller.last_error` in `status.json`) and never stops the DNS rows or
//! the document. Without a `controller` block nothing of this runs and every output is exactly as
//! before: `inventory_status` `unavailable`, `inventory_last_success` `null`, every device
//! `unresolved`, `inventory_failed` not counted.
//!
//! Case context needs the gateway's retained events, so `cases` is always empty.
//!
//! **Gateway settings (optional).** With a `gateway_settings` block (which needs the
//! `controller` block), each run also reads the gateway's settings when a read is due (by
//! default once a day) and writes them to their own file ([`crate::gateway_settings`]). A failure
//! there is reported in `status.json` (`gateway_settings`) and never stops the DNS rows or the
//! document; without the block nothing of this runs and the status line is as before.
//!
//! **DNS counters (optional).** With a `counters` block, each run asks the export's
//! [`COUNTERS_COMMAND`] for each finished hour not yet fetched (at most `max_hours_per_run`),
//! checks each document with [`crate::dns_counters::check_document`] (which admits no name of
//! any kind) and appends it to its own file. The counting happens on the DNS machine
//! (`spud-dns-counters`); no query name is asked for or received. A failure is reported in
//! `status.json` (`counters`) and never stops the rest.

use crate::controller::{Controller, ControllerConfig};
use crate::dns;
use crate::inventory::{self, Inventory, Tally};
use crate::output::Appender;
use serde::{Deserialize, Serialize};
use spud_ingest::{isotime, py};
use spud_proto::{Map, Number, Value, canonical, digest::sha256_hex, strict};
use crate::paths::{Owner, Paths};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The export's command name.
pub const COMMAND: &str = "metadata-v2";
/// The export's command for one hour's counters ([`crate::dns_counters`]).
pub const COUNTERS_COMMAND: &str = "counters-v1";
/// The counters fetcher's place, in the state directory.
pub const COUNTERS_STATE_FILE: &str = "counters.json";
/// The record wrapping each counters document in the counters output.
pub const COUNTERS_RECORD_SCHEMA: &str = "spudguard.dns-counters-record.v1";
/// Rows asked for per page (the export's maximum).
pub const PAGE_LIMIT: usize = 200;
/// Largest row id and source number (the DNS-side export's `MAX_ID`).
pub const MAX_ID: i64 = i64::MAX;
/// Largest request, in bytes (the export reads at most 4,096).
pub const MAX_REQUEST_BYTES: usize = 4096;
/// Largest answer, in bytes (`network_context.MAX_BYTES`; the export itself stops at 65,536).
pub const MAX_RESPONSE_BYTES: usize = dns::MAX_DOCUMENT_BYTES;
/// The summary's window, seconds.
pub const WINDOW_SECS: f64 = 900.0;
/// Most rows read for one summary.
pub const WINDOW_LIMIT: usize = 10_000;
/// The old store's age limit, seconds: the largest `retention_secs`.
pub const MAX_RETENTION_SECS: u64 = 7 * 86_400;
/// Default age limit: the summary window plus the old case context's five minutes.
pub const DEFAULT_RETENTION_SECS: u64 = 1200;
/// The old store's row limit: the largest `max_records`.
pub const MAX_RECORDS_LIMIT: usize = 100_000;
pub const DEFAULT_MAX_RECORDS: usize = 20_000;
/// Recorded gaps kept in the store (all are counted).
pub const KEPT_GAPS: usize = 16;
/// Largest store file read back.
pub const MAX_STORE_BYTES: u64 = 32 * 1024 * 1024;
pub const STORE_FORMAT: &str = "spudguard.dns-fetch-store";
pub const STORE_VERSION: u32 = 1;
pub const STORE_FILE: &str = "store.json";
pub const STATUS_FILE: &str = "status.json";
pub const LOCK_FILE: &str = "fetch.lock";
pub const MAX_CONFIG_BYTES: u64 = 16 * 1024;
/// Reasons the export gives for a place it can no longer continue from (`dns_store.RESET_REASONS`).
pub const RESET_REASONS: [&str; 4] = ["cursor_reset", "anchor_missing", "anchor_changed", "source_epoch_changed"];
const PAGE_KEYS: [&str; 12] = [
    "schema_version",
    "source",
    "earliest_id",
    "latest_id",
    "initial_baseline",
    "unobserved_history",
    "gap",
    "records",
    "next_anchor",
    "continuity",
    "exported_at",
    "timestamp_basis",
];
const ROW_KEYS: [&str; 8] = ["dlid", "timestamp", "client_ip", "protocol", "response_type", "response_rtt", "rcode", "qtype"];
const FAILURE_KINDS: [&str; 3] = ["dns_export_failed", "inventory_failed", "publication_failed"];

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

fn default_program() -> PathBuf {
    PathBuf::from("/usr/bin/ssh")
}
fn default_connect_timeout() -> u64 {
    5
}
fn default_timeout() -> u64 {
    20
}
fn default_max_pages() -> usize {
    10
}
fn default_retention() -> u64 {
    DEFAULT_RETENTION_SECS
}
fn default_max_records() -> usize {
    DEFAULT_MAX_RECORDS
}
fn default_max_output() -> u64 {
    8 * 1024 * 1024
}
fn default_keep() -> usize {
    2
}

/// How to reach the export. Every value is site configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    /// The OpenSSH client (`/usr/bin/ssh`). Tests point this at a fake.
    #[serde(default = "default_program")]
    pub program: PathBuf,
    /// The DNS server: an address (preferred: no name lookup) or a host name.
    pub host: String,
    /// The export account on the DNS server.
    pub user: String,
    /// The private key file. This program passes the path to `ssh` and never opens the file.
    pub identity: PathBuf,
    /// The pinned host key file (`UserKnownHostsFile`); host keys are checked strictly.
    pub known_hosts: PathBuf,
    /// Optional local address to connect from (`ssh -b`).
    #[serde(default)]
    pub bind_address: Option<IpAddr>,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// Deadline for one whole call, seconds.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchConfig {
    /// Private directory (`0700`) for the store, the status file and the lock.
    pub state_dir: PathBuf,
    /// The recorded-document file the receiver (`dns.files` of `spud-feedsd`) follows.
    pub output: PathBuf,
    #[serde(default = "default_max_output")]
    pub max_output_file_bytes: u64,
    #[serde(default = "default_keep")]
    pub keep_rotated_files: usize,
    /// Must equal the receiver's `dns.site_id`.
    pub site_id: String,
    /// Must equal the receiver's `dns.source_label`.
    pub source_label: String,
    pub ssh: SshConfig,
    #[serde(default = "default_max_pages")]
    pub max_pages: usize,
    #[serde(default = "default_retention")]
    pub retention_secs: u64,
    #[serde(default = "default_max_records")]
    pub max_records: usize,
    /// The network controller for device claims; none by default (no claims, no connection).
    #[serde(default)]
    pub controller: Option<ControllerConfig>,
    /// The daily gateway settings read (needs `controller`); none by default.
    #[serde(default)]
    pub gateway_settings: Option<crate::gateway_settings::GatewaySettingsConfig>,
    /// The hourly DNS counters made on the DNS machine; none by default.
    #[serde(default)]
    pub counters: Option<CountersFetchConfig>,
    #[serde(skip)]
    config_path: Option<PathBuf>,
    #[serde(skip)]
    claims_directory_identity: Option<crate::claims::DirIdentity>,
}

fn default_hours_per_run() -> u32 {
    3
}

/// `counters` in the fetcher's configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountersFetchConfig {
    /// The counters records file (group-readable, like the document file).
    pub output: PathBuf,
    /// Most finished hours fetched in one run (1 to 24).
    #[serde(default = "default_hours_per_run")]
    pub max_hours_per_run: u32,
}

fn plain_absolute(p: &Path) -> bool {
    let bytes = p.as_os_str().as_encoded_bytes();
    p.is_absolute() && !bytes.iter().any(|b| *b == 0 || *b == b'\n') && p.file_name().is_some()
}

fn is_host(s: &str) -> bool {
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn is_user(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.first(), Some(c) if c.is_ascii_lowercase() || *c == b'_')
        && b.len() <= 32
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

impl FetchConfig {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        Self::parse_at(bytes, None)
    }

    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let mut cfg = Self::load_for_start(path)?;
        cfg.qualify()?;
        Ok(cfg)
    }

    pub fn load_for_start(path: &Path) -> Result<Self, &'static str> {
        let (bytes, _) =
            spud_store::fs::read_trusted_config(path, MAX_CONFIG_BYTES).map_err(|_| "config_unreadable")?;
        Self::read_fields(&bytes, Some(path.to_owned()))
    }

    fn parse_at(bytes: &[u8], config_path: Option<PathBuf>) -> Result<Self, &'static str> {
        let mut cfg = Self::read_fields(bytes, config_path)?;
        cfg.qualify()?;
        Ok(cfg)
    }

    fn read_fields(bytes: &[u8], config_path: Option<PathBuf>) -> Result<Self, &'static str> {
        let mut cfg: FetchConfig = serde_json::from_slice(bytes).map_err(|_| "config_invalid")?;
        cfg.config_path = config_path;
        cfg.validate_fields()?;
        Ok(cfg)
    }

    fn qualify(&mut self) -> Result<(), &'static str> {
        self.claims_directory_identity = self.validate_paths()?;
        Ok(())
    }

    fn claims_directory(&self) -> Result<crate::claims::ClaimsDirectory, &'static str> {
        let paths = self.paths();
        if paths.conflicts_with(Owner::Claims) {
            return Err("device_claims_path_conflict");
        }
        let other = paths.paths_except(Owner::Claims).map(Path::to_owned).collect::<Vec<_>>();
        crate::claims::ClaimsDirectory::open(&self.state_dir, &other, self.claims_directory_identity)
    }

    fn check_claims_directory(&self) -> Result<crate::claims::ClaimsDirectory, &'static str> {
        self.claims_directory().map_err(|code| match code {
            "device_claims_path_conflict" => "config_device_claims_path_conflict",
            _ => "config_device_claims_directory_unsafe",
        })
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        self.validate_fields()?;
        self.validate_paths().map(|_| ())
    }

    fn validate_paths(&self) -> Result<Option<crate::claims::DirIdentity>, &'static str> {
        let Some(d) = self.controller.as_ref().and_then(|c| c.device_claims.as_ref()) else {
            return Ok(None);
        };
        d.validate()?;
        let identity = self.check_claims_directory()?.identity()?;
        let lock_path = self.state_dir.join(LOCK_FILE);
        match spud_store::fs::read_private_file_bounded(
            &lock_path, CLAIMS_WITNESS.len() as u64, spud_store::fs::ModeRule::ExactlyOwnerRw,
        ) {
            Ok(bytes) if CLAIMS_WITNESS.starts_with(&bytes) => {}
            Err(spud_store::error::StoreError::Missing) => {}
            _ => return Err("config_device_claims_witness_unsafe"),
        }
        Ok(Some(identity))
    }

    fn validate_fields(&self) -> Result<(), &'static str> {
        let s = &self.ssh;
        for p in [&self.state_dir, &self.output, &s.program, &s.identity, &s.known_hosts] {
            if !plain_absolute(p) {
                return Err("config_path_not_absolute");
            }
        }
        if !crate::service::is_label(&self.site_id) {
            return Err("config_site_id_invalid");
        }
        if !crate::service::is_label(&self.source_label) {
            return Err("config_source_label_invalid");
        }
        if !is_host(&s.host) {
            return Err("config_host_invalid");
        }
        if !is_user(&s.user) {
            return Err("config_user_invalid");
        }
        if !(1..=30).contains(&s.connect_timeout_secs) || !(1..=120).contains(&s.timeout_secs) {
            return Err("config_timeout_out_of_range");
        }
        if !(1..=50).contains(&self.max_pages) {
            return Err("config_max_pages_out_of_range");
        }
        if !(DEFAULT_RETENTION_SECS..=MAX_RETENTION_SECS).contains(&self.retention_secs) {
            return Err("config_retention_out_of_range");
        }
        if !(PAGE_LIMIT..=MAX_RECORDS_LIMIT).contains(&self.max_records) {
            return Err("config_max_records_out_of_range");
        }
        if !(crate::output::MIN_MAX_FILE_BYTES..=crate::output::MAX_MAX_FILE_BYTES).contains(&self.max_output_file_bytes)
            || !(1..=crate::output::MAX_KEEP).contains(&self.keep_rotated_files)
        {
            return Err("config_output_limit_out_of_range");
        }
        if let Some(c) = &self.controller {
            c.validate_base()?;
        }
        if let Some(g) = &self.gateway_settings {
            if self.controller.is_none() {
                return Err("config_gateway_needs_controller");
            }
            g.validate()?;
            if g.output == self.output {
                return Err("config_output_repeated");
            }
        }
        if let Some(c) = &self.counters {
            if !plain_absolute(&c.output) {
                return Err("config_path_not_absolute");
            }
            if !(1..=24).contains(&c.max_hours_per_run) {
                return Err("config_counters_out_of_range");
            }
            if c.output == self.output || self.gateway_settings.as_ref().is_some_and(|g| g.output == c.output) {
                return Err("config_output_repeated");
            }
        }
        Ok(())
    }

    /// Every input, output and generated name outside the claims directory.
    pub fn claims_other_paths(&self) -> Vec<PathBuf> {
        self.paths().paths_except(Owner::Claims).map(Path::to_owned).collect()
    }

    fn paths(&self) -> Paths {
        let mut paths = Paths::default();
        for input in [&self.ssh.program, &self.ssh.identity, &self.ssh.known_hosts].into_iter()
            .chain(self.config_path.iter())
            .chain(self.controller.iter().map(|c| &c.key_file))
        {
            paths.file(Owner::Input, input);
        }
        for (index, output) in [
            Some(self.output.as_path()),
            self.gateway_settings.as_ref().map(|g| g.output.as_path()),
            self.counters.as_ref().map(|c| c.output.as_path()),
        ].into_iter().enumerate() {
            if let Some(output) = output {
                paths.rotations(Owner::Required(index), output);
            }
        }
        for (index, name) in [
            STORE_FILE, STATUS_FILE, COUNTERS_STATE_FILE, inventory::FILE, crate::gateway_settings::STATE_FILE,
        ].into_iter().enumerate() {
            paths.private_atomic(Owner::Required(index + 3), &self.state_dir.join(name));
        }
        paths.file(Owner::Required(8), &self.state_dir.join(LOCK_FILE));
        if self.controller.as_ref().is_some_and(|c| c.device_claims.is_some()) {
            paths.directory(Owner::Claims, &self.state_dir.join(crate::claims::DIRECTORY));
        }
        paths
    }

    pub fn limits(&self) -> Limits {
        Limits { retention_secs: self.retention_secs as f64, max_records: self.max_records }
    }
}

// ---------------------------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------------------------

/// Why a call to the export did not give a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError {
    /// The export refused to continue from the given place (one of [`RESET_REASONS`]).
    Reset(&'static str),
    /// Anything else: a fixed code.
    Failed(&'static str),
}

/// One call to the export: the request in, the page out.
pub trait Exporter {
    fn call(&mut self, request: &Value) -> Result<Value, CallError>;
}

/// The export over pinned SSH, as `dns_sync.transport('metadata-v2', …)`.
pub struct SshExporter {
    cfg: SshConfig,
    command: &'static str,
}

impl SshExporter {
    pub fn new(cfg: SshConfig) -> Self {
        SshExporter { cfg, command: COMMAND }
    }

    /// The same transport for the counters command ([`COUNTERS_COMMAND`]).
    pub fn counters(cfg: SshConfig) -> Self {
        SshExporter { cfg, command: COUNTERS_COMMAND }
    }

    /// The `ssh` arguments: the old job's options exactly, with the configured places.
    pub fn args(&self) -> Vec<String> {
        let c = &self.cfg;
        let mut a: Vec<String> = Vec::with_capacity(32);
        let mut o = |s: &str| {
            a.push("-o".into());
            a.push(s.into());
        };
        o("BatchMode=yes");
        o("IdentitiesOnly=yes");
        o("StrictHostKeyChecking=yes");
        o(&format!("UserKnownHostsFile={}", c.known_hosts.display()));
        o(&format!("ConnectTimeout={}", c.connect_timeout_secs));
        o("ConnectionAttempts=1");
        o("ServerAliveInterval=5");
        o("ServerAliveCountMax=2");
        o("ClearAllForwardings=yes");
        let mut head = vec!["-F".to_owned(), "/dev/null".to_owned()];
        head.append(&mut a);
        if let Some(bind) = c.bind_address {
            head.push("-b".into());
            head.push(bind.to_string());
        }
        head.push("-i".into());
        head.push(c.identity.display().to_string());
        head.push(format!("{}@{}", c.user, c.host));
        head.push(self.command.into());
        head
    }
}

fn read_bounded(mut r: impl Read, max: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(buf.get(..n).unwrap_or_default());
        if out.len() > max {
            return Ok(out);
        }
    }
}

impl Exporter for SshExporter {
    fn call(&mut self, request: &Value) -> Result<Value, CallError> {
        let raw = canonical::to_vec(request);
        if raw.len() > MAX_REQUEST_BYTES {
            return Err(CallError::Failed("request_limit"));
        }
        let deadline = Instant::now() + Duration::from_secs(self.cfg.timeout_secs);
        let mut child = Command::new(&self.cfg.program)
            .args(self.args())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| CallError::Failed("transport_spawn_failed"))?;
        // The request is far smaller than a pipe's buffer; a failed write (the program already
        // gone) shows up as its exit status, as `subprocess.run` ignores a broken pipe.
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&raw);
        }
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CallError::Failed("transport_spawn_failed"));
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_bounded(stdout, MAX_RESPONSE_BYTES));
        });
        let stop = |child: &mut std::process::Child, code: &'static str| {
            let _ = child.kill();
            let _ = child.wait();
            Err(CallError::Failed(code))
        };
        let out = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Ok(out)) => out,
            Ok(Err(_)) => return stop(&mut child, "transport_read_failed"),
            Err(_) => return stop(&mut child, "transport_timeout"),
        };
        if out.len() > MAX_RESPONSE_BYTES {
            return stop(&mut child, "response_limit");
        }
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                Ok(None) => return stop(&mut child, "transport_timeout"),
                Err(_) => return stop(&mut child, "transport_wait_failed"),
            }
        };
        let limits = strict::Limits::with_max_bytes(MAX_RESPONSE_BYTES).max_depth(16);
        let reply = strict::parse(&out, &limits).map_err(|_| CallError::Failed("response_not_json"))?;
        if !status.success() {
            if let Some(m) = reply.as_object()
                && m.len() == 2
                && m.get("status").and_then(Value::as_str) == Some("failed")
                && let Some(reason) = m.get("reason").and_then(Value::as_str)
                && let Some(r) = RESET_REASONS.iter().find(|r| **r == reason)
            {
                return Err(CallError::Reset(r));
            }
            return Err(CallError::Failed("restricted_transport_failed"));
        }
        Ok(reply)
    }
}

// ---------------------------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------------------------

/// The export's place: the last row admitted and the identity of the file it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub source_dev: i64,
    pub source_ino: i64,
    pub id: i64,
    pub sha256: String,
}

impl Anchor {
    fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("source_dev".into(), Value::from(self.source_dev));
        m.insert("source_ino".into(), Value::from(self.source_ino));
        m.insert("id".into(), Value::from(self.id));
        m.insert("sha256".into(), self.sha256.as_str().into());
        Value::Object(m)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub dev: i64,
    pub ino: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Gap {
    observed: f64,
    reason: String,
    previous_anchor: Option<Anchor>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastError {
    pub reason: String,
    pub at: f64,
}

/// One kept row: `[id, source time, address, response code, question type or null, receive
/// time]`, and, only when the controller claimed a device for it, its MAC as a seventh element (so
/// a store without claims is written exactly as before).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(from = "KeptRepr", into = "KeptRepr")]
struct Kept(i64, f64, String, u8, Option<u16>, f64, Option<String>);

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum KeptRepr {
    Claimed(i64, f64, String, u8, Option<u16>, f64, String),
    Plain(i64, f64, String, u8, Option<u16>, f64),
}

impl From<KeptRepr> for Kept {
    fn from(r: KeptRepr) -> Self {
        match r {
            KeptRepr::Claimed(a, b, c, d, e, f, g) => Kept(a, b, c, d, e, f, Some(g)),
            KeptRepr::Plain(a, b, c, d, e, f) => Kept(a, b, c, d, e, f, None),
        }
    }
}

impl From<Kept> for KeptRepr {
    fn from(k: Kept) -> Self {
        match k {
            Kept(a, b, c, d, e, f, Some(g)) => KeptRepr::Claimed(a, b, c, d, e, f, g),
            Kept(a, b, c, d, e, f, None) => KeptRepr::Plain(a, b, c, d, e, f),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    format: String,
    version: u32,
    epoch: String,
    anchor: Option<Anchor>,
    source: Option<Source>,
    counters: BTreeMap<String, u64>,
    last_success: Option<f64>,
    last_exported_at: Option<f64>,
    clock_ok: Option<bool>,
    backlog: Option<bool>,
    last_error: Option<LastError>,
    gaps: Vec<Gap>,
    records: Vec<Kept>,
}

/// Age and size limits of the store.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub retention_secs: f64,
    pub max_records: usize,
}

/// What [`Store::admit`] returns (`dns_store.Store.admit`'s result).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Admitted {
    pub accepted: u64,
    pub clock_ok: bool,
    pub gap: bool,
    pub latest_id: Option<i64>,
    pub cursor_id: Option<i64>,
    /// Rows dropped by age or by the row limit while making room.
    pub dropped: u64,
    /// The export holds rows after this page.
    pub backlog: bool,
}

/// How a store was opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    New,
    Loaded,
    /// The file could not be read back and was replaced (counted as a continuity gap).
    Replaced,
}

/// The fetcher's bounded store. See the module notes.
#[derive(Clone, Debug, PartialEq)]
pub struct Store {
    disk: Disk,
}

fn epoch_id() -> String {
    let mut bytes = [0u8; 16];
    let read = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes));
    if read.is_err() {
        // Only a label for the place; uniqueness against a previous epoch is all it needs.
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        bytes = (t ^ (u128::from(std::process::id()) << 64)).to_le_bytes();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn num(x: f64) -> Value {
    Number::from_f64(x).map_or(Value::Null, Value::Number)
}

fn opt_num(x: Option<f64>) -> Value {
    x.map_or(Value::Null, num)
}

/// `dns_store.event_time`: a source time without an offset, read as UTC.
pub fn event_time(text: &str) -> Result<f64, &'static str> {
    match isotime::fromisoformat(text) {
        None => return Err("source_timestamp_invalid"),
        Some(isotime::IsoDateTime::Aware(_)) => return Err("unexpected_source_timezone"),
        Some(isotime::IsoDateTime::Naive) => {}
    }
    // Python: dt.replace(tzinfo=utc).timestamp(). A date without a time is the one naive form
    // this does not accept (the export never writes one): a refusal, never a different value.
    let stamp = isotime::fromisoformat(&format!("{text}+00:00"))
        .and_then(isotime::IsoDateTime::timestamp)
        .ok_or("source_timestamp_invalid")?;
    if !(0.0..=4_102_444_800.0).contains(&stamp) {
        return Err("source_timestamp_range");
    }
    Ok(stamp)
}

/// The export's `_row` check, returning what is kept: (id, address, rcode, qtype).
fn check_row(row: &Map) -> Result<(i64, String, u8, Option<u16>), &'static str> {
    const BAD: &str = "invalid_row";
    let id = py::int_in(row.get("dlid"), 1, MAX_ID).ok_or(BAD)?;
    let ts = row.get("timestamp").and_then(Value::as_str).ok_or(BAD)?;
    let n = ts.chars().count();
    if !(1..=64).contains(&n) || ts.chars().any(|c| (c as u32) < 32 || c as u32 == 127) {
        return Err(BAD);
    }
    let ip = row.get("client_ip").and_then(Value::as_str).ok_or(BAD)?;
    dns::address(row.get("client_ip")).map_err(|_| BAD)?;
    let mut small = [0u8; 3];
    for (slot, key) in small.iter_mut().zip(["protocol", "response_type", "rcode"]) {
        *slot = py::int_in(row.get(key), 0, 255).and_then(|v| u8::try_from(v).ok()).ok_or(BAD)?;
    }
    let qtype = match row.get("qtype") {
        Some(Value::Null) => None,
        v => Some(py::int_in(v, 0, 65535).and_then(|v| u16::try_from(v).ok()).ok_or(BAD)?),
    };
    match row.get("response_rtt") {
        Some(Value::Null) => {}
        Some(v @ Value::Number(_)) => {
            let x = py::num_f64(v).ok_or(BAD)?;
            if !(x.is_finite() && (0.0..=3_600_000.0).contains(&x)) {
                return Err(BAD);
            }
        }
        _ => return Err(BAD),
    }
    let [_, _, rcode] = small;
    Ok((id, ip.to_owned(), rcode, qtype))
}

fn source_of(v: Option<&Value>) -> Result<Source, &'static str> {
    let m = v.and_then(Value::as_object).filter(|m| m.len() == 2).ok_or("source_identity")?;
    let dev = py::int_in(m.get("dev"), 0, MAX_ID).ok_or("source_identity")?;
    let ino = py::int_in(m.get("ino"), 0, MAX_ID).ok_or("source_identity")?;
    Ok(Source { dev, ino })
}

fn exact(m: &Map, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

impl Store {
    /// An empty store with a new epoch.
    pub fn new() -> Self {
        Store {
            disk: Disk {
                format: STORE_FORMAT.into(),
                version: STORE_VERSION,
                epoch: epoch_id(),
                anchor: None,
                source: None,
                counters: dns::COUNTERS.iter().map(|k| ((*k).to_owned(), 0)).collect(),
                last_success: None,
                last_exported_at: None,
                clock_ok: None,
                backlog: None,
                last_error: None,
                gaps: Vec::new(),
                records: Vec::new(),
            },
        }
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let disk: Disk = serde_json::from_slice(bytes).ok()?;
        let sound = disk.format == STORE_FORMAT
            && disk.version == STORE_VERSION
            && is_hex(&disk.epoch, 32)
            && disk.anchor.as_ref().is_none_or(|a| is_hex(&a.sha256, 64) && a.id >= 1)
            && disk.counters.len() == dns::COUNTERS.len()
            && dns::COUNTERS.iter().all(|k| disk.counters.contains_key(*k))
            && disk.gaps.len() <= KEPT_GAPS
            && disk.records.len() <= MAX_RECORDS_LIMIT
            && disk.records.iter().all(|r| {
                r.2.len() <= 50
                    && r.1.is_finite()
                    && r.5.is_finite()
                    && r.6.as_deref().is_none_or(|m| inventory::mac(m).as_deref() == Some(m))
            });
        sound.then_some(Store { disk })
    }

    /// Open the store file in the private state directory. A missing file gives a new store; a
    /// damaged one is replaced (see the module notes); an unsafe one is refused.
    pub fn open(path: &Path, now: f64) -> Result<(Self, Opened), &'static str> {
        use spud_store::error::StoreError;
        match spud_store::fs::read_private_file_bounded(path, MAX_STORE_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
            Ok(bytes) => match Self::from_bytes(&bytes) {
                Some(store) => Ok((store, Opened::Loaded)),
                None => Ok((Self::replaced(now), Opened::Replaced)),
            },
            Err(StoreError::Missing) => Ok((Self::new(), Opened::New)),
            Err(StoreError::TooLarge) => Ok((Self::replaced(now), Opened::Replaced)),
            Err(_) => Err("store_file_unsafe"),
        }
    }

    fn replaced(now: f64) -> Self {
        let mut s = Self::new();
        s.gap("store_unreadable", None, now);
        s
    }

    /// Write the store whole and atomically (`0600`).
    pub fn save(&self, path: &Path) -> Result<u64, &'static str> {
        let bytes = serde_json::to_vec(&self.disk).map_err(|_| "store_save_failed")?;
        spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| "store_save_failed")?;
        Ok(bytes.len() as u64)
    }

    fn count(&mut self, key: &str, amount: u64) {
        if let Some(v) = self.disk.counters.get_mut(key) {
            *v = v.saturating_add(amount);
        }
    }

    pub fn counter(&self, key: &str) -> u64 {
        self.disk.counters.get(key).copied().unwrap_or(0)
    }

    pub fn retained(&self) -> usize {
        self.disk.records.len()
    }

    pub fn last_success(&self) -> Option<f64> {
        self.disk.last_success
    }

    pub fn last_error(&self) -> Option<&LastError> {
        self.disk.last_error.as_ref()
    }

    pub fn epoch(&self) -> &str {
        &self.disk.epoch
    }

    /// `Store.request`: the next request to the export.
    pub fn request(&self) -> Value {
        let mut m = Map::new();
        let anchor = self.disk.anchor.as_ref();
        m.insert("after_id".into(), anchor.map_or(Value::Null, |a| Value::from(a.id)));
        m.insert("anchor".into(), anchor.map_or(Value::Null, Anchor::to_value));
        m.insert("limit".into(), Value::from(PAGE_LIMIT as i64));
        Value::Object(m)
    }

    fn gap(&mut self, reason: &str, previous: Option<Anchor>, now: f64) {
        self.disk.gaps.push(Gap { observed: now, reason: reason.into(), previous_anchor: previous });
        let extra = self.disk.gaps.len().saturating_sub(KEPT_GAPS);
        self.disk.gaps.drain(..extra);
        self.count("continuity_gaps", 1);
    }

    /// `Store.failure`.
    pub fn failure(&mut self, kind: &'static str, now: f64) {
        if FAILURE_KINDS.contains(&kind) {
            self.count(kind, 1);
            self.disk.last_error = Some(LastError { reason: kind.into(), at: now });
        }
    }

    /// `Store.reset`: a new epoch and a new baseline after the export refused the place.
    pub fn reset(&mut self, reason: &str, now: f64) -> Result<(), &'static str> {
        if !RESET_REASONS.contains(&reason) {
            return Err("reset_not_allowed");
        }
        let previous = self.disk.anchor.take();
        self.gap(reason, previous, now);
        self.disk.epoch = epoch_id();
        self.disk.source = None;
        Ok(())
    }

    /// `Store.admit`: check one page whole, then make room and keep its rows. A refused page
    /// changes nothing. No device claims (see [`Store::admit_with`]).
    pub fn admit(&mut self, page: &Value, now: f64, limits: Limits) -> Result<Admitted, &'static str> {
        self.admit_with(page, now, limits, None, &mut Tally::new())
    }

    /// [`Store::admit`], with each row's device claim decided from `inventory` (when given) as
    /// `dns_store._associate` did, and each row's result counted in `tally` once the page is
    /// accepted.
    pub fn admit_with(
        &mut self,
        page: &Value,
        now: f64,
        limits: Limits,
        inventory: Option<&Inventory>,
        tally: &mut Tally,
    ) -> Result<Admitted, &'static str> {
        if !now.is_finite() {
            return Err("invalid_clock");
        }
        let old = self.disk.anchor.clone();
        let p = page
            .as_object()
            .filter(|m| exact(m, &PAGE_KEYS) && py::int_in(m.get("schema_version"), 2, 2).is_some())
            .ok_or("page_schema")?;
        let continuity = p.get("continuity").and_then(Value::as_str);
        if p.get("timestamp_basis").and_then(Value::as_str) != Some("producer_utc_claim")
            || !matches!(continuity, Some("initial_unobserved_history" | "anchor_matched" | "sequence_gap"))
        {
            return Err("page_contract");
        }
        let flag = |k: &str| p.get(k).and_then(Value::as_bool).ok_or("page_flags");
        let (initial, unobserved, page_gap) = (flag("initial_baseline")?, flag("unobserved_history")?, flag("gap")?);
        if initial != old.is_none() || unobserved != old.is_none() {
            return Err("baseline_mismatch");
        }
        if old.is_none() != (continuity == Some("initial_unobserved_history")) {
            return Err("continuity_mismatch");
        }
        let source = source_of(p.get("source"))?;
        if self.disk.source.is_some_and(|s| s != source) {
            return Err("source_epoch_mismatch");
        }
        if old.as_ref().is_some_and(|a| (a.source_dev, a.source_ino) != (source.dev, source.ino)) {
            return Err("source_anchor_mismatch");
        }
        let records = p.get("records").and_then(Value::as_array).filter(|r| r.len() <= PAGE_LIMIT).ok_or("page_limit")?;
        let (earliest, latest) = match (p.get("earliest_id"), p.get("latest_id")) {
            (Some(Value::Null), Some(Value::Null)) => (None, None),
            (Some(Value::Null), _) | (_, Some(Value::Null)) => return Err("bounds_mismatch"),
            (e, l) => {
                let e = py::int_in(e, 1, MAX_ID).ok_or("invalid_bounds")?;
                let l = py::int_in(l, e, MAX_ID).ok_or("invalid_bounds")?;
                (Some(e), Some(l))
            }
        };
        let exported = p.get("exported_at").and_then(py::num_f64).filter(|x| x.is_finite()).ok_or("source_clock")?;
        let clock_ok = (exported - now).abs() <= 5.0;
        let mut prepared: Vec<(Kept, &Value, Option<&'static str>)> = Vec::with_capacity(records.len());
        let mut previous = old.as_ref().map(|a| a.id);
        let mut gap = false;
        for row in records {
            let m = row.as_object().filter(|m| exact(m, &ROW_KEYS)).ok_or("record_schema")?;
            let (id, ip, rcode, qtype) = check_row(m)?;
            let stamp = event_time(m.get("timestamp").and_then(Value::as_str).unwrap_or_default())?;
            let in_bounds = matches!((earliest, latest), (Some(e), Some(l)) if e <= id && id <= l);
            if !in_bounds || previous.is_some_and(|prev| id <= prev) {
                return Err("row_order");
            }
            if previous.is_some_and(|prev| id != prev + 1) {
                gap = true;
            }
            previous = Some(id);
            let (claim, result) = match inventory.map(|inv| inv.claim(&ip, stamp, now, clock_ok)) {
                None => (None, None),
                Some(Ok(mac)) => (Some(mac), Some(inventory::ASSOCIATED)),
                Some(Err(reason)) => (None, Some(reason)),
            };
            prepared.push((Kept(id, stamp, ip, rcode, qtype, now, claim), row, result));
        }
        if gap && !page_gap {
            return Err("unreported_sequence_gap");
        }
        let expected = match prepared.last() {
            Some((kept, row, _)) => Some(Anchor {
                source_dev: source.dev,
                source_ino: source.ino,
                id: kept.0,
                sha256: sha256_hex(&canonical::to_vec(row)).to_string(),
            }),
            None => old.clone(),
        };
        let expected_value = expected.as_ref().map_or(Value::Null, Anchor::to_value);
        if !p.get("next_anchor").is_some_and(|v| py::py_eq(v, &expected_value)) {
            return Err("next_anchor_mismatch");
        }
        if old.is_none() && prepared.last().is_some_and(|(k, _, _)| Some(k.0) != latest) {
            return Err("initial_tail_mismatch");
        }
        if prepared.is_empty() && latest.is_some() && old.as_ref().is_none_or(|a| Some(a.id) != latest) {
            return Err("unreturned_rows");
        }
        if prepared.len() > limits.max_records {
            return Err("batch_exceeds_retention_limit");
        }
        // Accepted: from here nothing can fail.
        if old.is_none() && !prepared.is_empty() {
            self.count("initial_baselines", 1);
        }
        if page_gap {
            self.gap("sequence_gap", old.clone(), now);
        }
        let dropped = self.make_room(prepared.len(), now, limits);
        if dropped > 0 {
            self.count("metadata_retention_expired", dropped);
        }
        let added = prepared.len() as u64;
        let associated = prepared.iter().filter(|(k, _, _)| k.6.is_some()).count() as u64;
        for result in prepared.iter().filter_map(|(_, _, r)| *r) {
            *tally.entry(result).or_insert(0) += 1;
        }
        self.disk.records.extend(prepared.into_iter().map(|(k, _, _)| k));
        if associated > 0 {
            self.count("associated_events", associated);
        }
        self.count("unresolved_events", added - associated);
        self.count("received_events", added);
        let backlog = latest.is_some() && expected.as_ref().is_none_or(|a| Some(a.id) < latest);
        self.disk.backlog = Some(backlog);
        if backlog {
            self.count("backlogged_polls", 1);
        }
        if !clock_ok {
            self.count("clock_uncertain_polls", 1);
        }
        let cursor_id = expected.as_ref().map(|a| a.id);
        self.disk.anchor = expected;
        self.disk.source = Some(source);
        self.disk.last_success = Some(now);
        self.disk.last_exported_at = Some(exported);
        self.disk.clock_ok = Some(clock_ok);
        Ok(Admitted { accepted: added, clock_ok, gap: page_gap, latest_id: latest, cursor_id, dropped, backlog })
    }

    /// Drop rows past the age limit, then the oldest (by receive time, then arrival) until
    /// `incoming` more fit under the row limit. Returns how many were dropped.
    fn make_room(&mut self, incoming: usize, now: f64, limits: Limits) -> u64 {
        let before = self.disk.records.len();
        let cutoff = now - limits.retention_secs;
        self.disk.records.retain(|r| r.5 >= cutoff);
        let extra = (self.disk.records.len() + incoming).saturating_sub(limits.max_records);
        if extra > 0 {
            let mut order: Vec<usize> = (0..self.disk.records.len()).collect();
            order.sort_by(|a, b| {
                let ra = self.disk.records.get(*a).map_or(0.0, |r| r.5);
                let rb = self.disk.records.get(*b).map_or(0.0, |r| r.5);
                ra.total_cmp(&rb).then(a.cmp(b))
            });
            let mut drop = vec![false; self.disk.records.len()];
            for i in order.into_iter().take(extra) {
                if let Some(d) = drop.get_mut(i) {
                    *d = true;
                }
            }
            let mut flags = drop.into_iter();
            self.disk.records.retain(|_| !flags.next().unwrap_or(false));
        }
        (before - self.disk.records.len()) as u64
    }

    /// `Store.summary` with no controller snapshots. `database_bytes` is the store file's size.
    pub fn summary(&self, now: f64, source_label: &str, database_bytes: u64) -> Value {
        self.summary_with(now, source_label, database_bytes, "", None)
    }

    /// `Store.summary`: rows are grouped by address and device claim; a claimed device's
    /// `asset_id` is [`dns::asset_for`] of `site_id` (the receiver's) and its MAC.
    /// `inventory_last_success` is the newest kept snapshot's time, if any.
    pub fn summary_with(
        &self,
        now: f64,
        source_label: &str,
        database_bytes: u64,
        site_id: &str,
        inventory_last_success: Option<f64>,
    ) -> Value {
        // A snapshot time ahead of this summary (the clock stepped back) is not reported: the
        // receiver refuses one more than five seconds ahead.
        let inventory_last_success = inventory_last_success.filter(|l| *l <= now + 5.0);
        let last_success = self.disk.last_success.filter(|l| *l <= now + 5.0);
        let mut window: Vec<&Kept> =
            self.disk.records.iter().filter(|r| now - WINDOW_SECS <= r.1 && r.1 <= now + 5.0).collect();
        window.sort_by(|a, b| b.1.total_cmp(&a.1));
        window.truncate(WINDOW_LIMIT);
        struct Count {
            queries: u64,
            nxdomain: u64,
            servfail: u64,
            missing: u64,
            first: f64,
            last: f64,
        }
        let mut counts: HashMap<(&str, Option<&str>), Count> = HashMap::new();
        for r in &window {
            let c = counts.entry((r.2.as_str(), r.6.as_deref())).or_insert(Count {
                queries: 0,
                nxdomain: 0,
                servfail: 0,
                missing: 0,
                first: r.1,
                last: r.1,
            });
            c.queries += 1;
            c.nxdomain += u64::from(r.3 == 3);
            c.servfail += u64::from(r.3 == 2);
            c.missing += u64::from(r.4.is_none());
            c.first = c.first.min(r.1);
            c.last = c.last.max(r.1);
        }
        let device_count = counts.len();
        let mut devices: Vec<(&str, Option<&str>, Option<String>, Count)> = counts
            .into_iter()
            .map(|((ip, mac), c)| (ip, mac, mac.map(|m| dns::asset_for(site_id, m)), c))
            .collect();
        // The old order: most queries first, then address, then asset id (none first).
        devices.sort_by(|a, b| {
            b.3.queries.cmp(&a.3.queries).then(a.0.cmp(b.0)).then(a.2.as_deref().unwrap_or("").cmp(b.2.as_deref().unwrap_or("")))
        });
        devices.truncate(dns::MAX_DEVICES);
        let devices: Vec<Value> = devices
            .into_iter()
            .map(|(ip, mac, asset, c)| {
                let mut m = Map::new();
                m.insert("ip".into(), ip.into());
                m.insert("asset_id".into(), asset.map_or(Value::Null, Value::from));
                m.insert("mac_claim".into(), mac.map_or(Value::Null, Value::from));
                let assurance = if mac.is_some() { "controller_time_bracketed_claim" } else { "unresolved" };
                m.insert("identity_assurance".into(), assurance.into());
                m.insert("endpoint_authenticated".into(), Value::Bool(false));
                m.insert("containment_eligible".into(), Value::Bool(false));
                m.insert("queries".into(), Value::from(c.queries as i64));
                m.insert("nxdomain".into(), Value::from(c.nxdomain as i64));
                m.insert("servfail".into(), Value::from(c.servfail as i64));
                m.insert("missing_question".into(), Value::from(c.missing as i64));
                m.insert("first_at".into(), num(c.first));
                m.insert("last_at".into(), num(c.last));
                Value::Object(m)
            })
            .collect();
        let d = &self.disk;
        let healthy = last_success.is_some_and(|last| (-5.0..=150.0).contains(&(now - last)))
            && d.clock_ok == Some(true)
            && d.backlog == Some(false);
        let mut counters = Map::new();
        for (k, v) in &d.counters {
            counters.insert(k.clone(), Value::from(i64::try_from(*v).unwrap_or(i64::MAX)));
        }
        let mut m = Map::new();
        m.insert("schema_version".into(), Value::from(1));
        m.insert("generated_at".into(), num(now));
        m.insert("status".into(), if healthy { "current" } else { "unavailable" }.into());
        m.insert("last_success".into(), opt_num(last_success));
        m.insert("inventory_status".into(), inventory_status(inventory_last_success, now).into());
        m.insert("inventory_last_success".into(), opt_num(inventory_last_success));
        m.insert("source".into(), source_label.into());
        m.insert("source_transport".into(), "pinned_ssh".into());
        m.insert("timestamp_basis".into(), "producer_utc_claim".into());
        m.insert("endpoint_authenticated".into(), Value::Bool(false));
        m.insert("response_enabled".into(), Value::Bool(false));
        m.insert("domains_collected".into(), Value::Bool(false));
        m.insert("answers_collected".into(), Value::Bool(false));
        m.insert("retained_records".into(), Value::from(d.records.len() as i64));
        m.insert("database_bytes".into(), Value::from(i64::try_from(database_bytes).unwrap_or(i64::MAX)));
        m.insert("counters".into(), Value::Object(counters));
        m.insert("window_seconds".into(), Value::from(900));
        m.insert("window_records".into(), Value::from(window.len() as i64));
        m.insert("window_limit".into(), Value::from(WINDOW_LIMIT as i64));
        m.insert("window_truncated".into(), Value::Bool(window.len() == WINDOW_LIMIT));
        m.insert("devices".into(), Value::Array(devices));
        m.insert("devices_truncated".into(), Value::Bool(device_count > dns::MAX_DEVICES));
        m.insert("identity_meaning".into(), dns::MEANING.into());
        Value::Object(m)
    }
}

/// `current` while the newest snapshot is at most 150 seconds old (and at most 5 ahead).
pub fn inventory_status(last: Option<f64>, now: f64) -> &'static str {
    if last.is_some_and(|l| (-5.0..=150.0).contains(&(now - l))) { "current" } else { "unavailable" }
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------------------------
// One run
// ---------------------------------------------------------------------------------------------

/// The result of fetching (`dns_sync.cycle` before publication).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fetched {
    pub accepted: u64,
    pub pages: u64,
    pub resets: u64,
    pub dropped: u64,
    /// The fixed code of the failure that ended fetching, if any.
    pub error: Option<&'static str>,
}

/// Fetch and admit up to `max_pages` pages. A reset answer starts a new baseline once per run;
/// any other failure is counted as `dns_export_failed` and ends fetching for this run.
pub fn fetch(
    store: &mut Store,
    exporter: &mut dyn Exporter,
    limits: Limits,
    max_pages: usize,
    now: &mut dyn FnMut() -> f64,
) -> Fetched {
    fetch_with(store, exporter, limits, max_pages, now, None, &mut Tally::new())
}

/// [`fetch`], deciding device claims from `inventory` ([`Store::admit_with`]).
pub fn fetch_with(
    store: &mut Store,
    exporter: &mut dyn Exporter,
    limits: Limits,
    max_pages: usize,
    now: &mut dyn FnMut() -> f64,
    inventory: Option<&Inventory>,
    tally: &mut Tally,
) -> Fetched {
    let mut out = Fetched::default();
    let mut reset_used = false;
    for _ in 0..max_pages {
        let mut reply = exporter.call(&store.request());
        if let Err(CallError::Reset(reason)) = reply
            && !reset_used
        {
            reset_used = true;
            out.resets += 1;
            // `reason` is one of RESET_REASONS, so this cannot fail.
            let _ = store.reset(reason, now());
            reply = exporter.call(&store.request());
        }
        let result = match reply {
            Ok(page) => store.admit_with(&page, now(), limits, inventory, tally),
            Err(CallError::Reset(reason)) => Err(reason),
            Err(CallError::Failed(code)) => Err(code),
        };
        match result {
            Ok(a) => {
                out.pages += 1;
                out.accepted += a.accepted;
                out.dropped += a.dropped;
                if !a.backlog {
                    break;
                }
            }
            Err(code) => {
                store.failure("dns_export_failed", now());
                out.error = Some(code);
                break;
            }
        }
    }
    out
}

/// The document line for the receiver, checked with the receiver's own validator and parser.
pub fn document_line(summary: Value, site_id: &str, source_label: &str, now: f64) -> Result<Vec<u8>, &'static str> {
    let mut doc = Map::new();
    doc.insert("summary".into(), summary);
    doc.insert("cases".into(), Value::Array(Vec::new()));
    let mut line = Map::new();
    let micros = (now * 1e6).round();
    if !(0.0..9.0e15).contains(&micros) {
        return Err("invalid_clock");
    }
    line.insert("received_at".into(), crate::unifi::format_received_at(micros as i64).into());
    line.insert("document".into(), Value::Object(doc));
    let mut bytes = canonical::to_vec(&Value::Object(line));
    // What the receiver will do with this line, done here first.
    let (received, document) = crate::record::document(&bytes, crate::record::MAX_DNS_LINE).map_err(|_| "document_invalid")?;
    dns::publish(&document, site_id, source_label, received).map_err(|_| "document_invalid")?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// The one status line of a run (also written to `status.json`).
#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub status: &'static str,
    pub at: f64,
    pub accepted: u64,
    pub pages: u64,
    pub resets: u64,
    pub context_cases: u64,
    pub failures: Vec<&'static str>,
    pub last_error: Option<&'static str>,
    pub last_success: Option<f64>,
    pub retained_records: usize,
    pub dropped: u64,
    pub dropped_total: u64,
    pub store: &'static str,
    pub inventory_status: &'static str,
    pub response_enabled: bool,
    /// Only with a `controller` block (absent otherwise, so the line is as before).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller: Option<ControllerStatus>,
    /// Only with a `gateway_settings` block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_settings: Option<crate::gateway_settings::GatewayStatus>,
    /// Only with a `counters` block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counters: Option<CountersStatus>,
}

/// The counters part of a run's status.
#[derive(Clone, Debug, Default, Serialize)]
pub struct CountersStatus {
    /// Hours fetched and written this run.
    pub hours: u64,
    /// The last hour written (its start, Unix seconds).
    pub last_hour: Option<i64>,
    pub failures_total: u64,
    pub last_error: Option<&'static str>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CountersState {
    last_hour: Option<i64>,
    failures: u64,
}

/// The counters part of one run: each finished hour after the last one written, in order, at most
/// `max_hours_per_run`; a failure stops this part only (the hour is asked again next run).
pub fn counters_part(
    cfg: &FetchConfig,
    counters: &CountersFetchConfig,
    exporter: &mut dyn Exporter,
    now: f64,
) -> CountersStatus {
    let path = cfg.state_dir.join(COUNTERS_STATE_FILE);
    let mut status = CountersStatus::default();
    let mut state: CountersState =
        match spud_store::fs::read_private_file_bounded(&path, 4096, spud_store::fs::ModeRule::OwnerOnly) {
            Ok(b) => match serde_json::from_slice(&b) {
                Ok(s) => s,
                Err(_) => {
                    status.last_error = Some("counters_state_invalid");
                    return status;
                }
            },
            Err(spud_store::StoreError::Missing) => CountersState::default(),
            Err(_) => {
                status.last_error = Some("counters_state_invalid");
                return status;
            }
        };
    // An hour is finished two minutes after its end (the DNS server writes its log late).
    let newest = ((now - 120.0) / 3600.0).floor() as i64 * 3600 - 3600;
    let mut hour = match state.last_hour {
        Some(h) if h < newest => h + 3600,
        // Two hours or more ahead: the clock was ahead when it was written. Start again rather
        // than fetch nothing until real time gets there.
        Some(h) if h > newest + 3600 => newest,
        Some(_) => newest + 3600,
        None => newest,
    };
    // Never more than a day behind: older hours are skipped, not fetched.
    hour = hour.max(newest - 23 * 3600);
    let mut result = Ok(());
    while hour <= newest && status.hours < u64::from(counters.max_hours_per_run) {
        let mut request = Map::new();
        request.insert("hour_start".into(), Value::from(hour));
        let answer = match exporter.call(&Value::Object(request)) {
            Ok(v) => v,
            Err(CallError::Reset(_)) => {
                result = Err("counters_export_failed");
                break;
            }
            Err(CallError::Failed(code)) => {
                result = Err(code);
                break;
            }
        };
        match crate::dns_counters::check_document(&answer) {
            Ok(h) if h == hour => {}
            Ok(_) => {
                result = Err("counters_hour_mismatch");
                break;
            }
            Err(code) => {
                result = Err(code);
                break;
            }
        }
        let mut record = Map::new();
        record.insert("schema".into(), COUNTERS_RECORD_SCHEMA.into());
        record.insert("received_at".into(), num(now));
        record.insert("site_id".into(), cfg.site_id.as_str().into());
        record.insert("counters".into(), answer);
        let mut line = canonical::to_vec(&Value::Object(record));
        line.push(b'\n');
        let written = Appender::open(&counters.output, cfg.max_output_file_bytes, cfg.keep_rotated_files)
            .and_then(|mut out| out.append(&line).and_then(|()| out.sync()));
        if let Err(code) = written {
            result = Err(code);
            break;
        }
        state.last_hour = Some(hour);
        status.hours += 1;
        hour += 3600;
    }
    if let Err(code) = result {
        // Saved across runs and checked for overflow in every build: it saturates, so a state file
        // at the limit can never stop every later run (Wave 6V F3).
        state.failures = state.failures.saturating_add(1);
        status.last_error = Some(code);
    }
    status.last_hour = state.last_hour;
    status.failures_total = state.failures;
    let saved = serde_json::to_vec(&state)
        .map_err(|_| "counters_state_save_failed")
        .and_then(|b| spud_store::fs::write_private_file_atomic(&path, &b).map_err(|_| "counters_state_save_failed"));
    if let Err(code) = saved {
        status.last_error.get_or_insert(code);
    }
    status
}

/// The controller part of a run's status.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ControllerStatus {
    /// This run read a complete inventory and kept it.
    pub fetched: bool,
    /// Pages and clients read this run, and the clients of the kept snapshot with all three of
    /// address, MAC and connection time (`claims`) or without (`omitted`).
    pub pages: u64,
    pub clients: u64,
    pub claims: u64,
    pub omitted: u64,
    /// Snapshots kept for brackets after this run.
    pub snapshots: usize,
    /// The newest kept snapshot's time.
    pub last_success: Option<f64>,
    /// Why the controller part of this run failed (a fixed code), if it did.
    pub last_error: Option<&'static str>,
    /// Failed inventory reads over the inventory file's life.
    pub failures_total: u64,
    /// Rows admitted this run that got a claim.
    pub associated: u64,
    /// Rows admitted this run without a claim, by reason.
    pub unresolved: BTreeMap<&'static str, u64>,
    /// Row results over the inventory file's life (`time_bracketed` and each reason).
    pub results_total: BTreeMap<String, u64>,
    /// How `inventory.json` was opened: `new`, `loaded`, `replaced_unreadable`, or `unsafe`.
    pub inventory_file: &'static str,
    /// The device claims file (`controller.device_claims`), when that setting is present; absent
    /// otherwise, so the status is as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_claims: Option<crate::claims::DeviceClaimsStatus>,
}

fn unix_now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// One whole run: lock, open the store, fetch, save, summarise, write the line, report.
/// Returns the status (whose `status` is `ok` or `degraded`), or a fixed code when the run could
/// not even start (lock, state directory, store file).
pub fn run(cfg: &FetchConfig, exporter: &mut dyn Exporter, now: &mut dyn FnMut() -> f64) -> Result<Status, &'static str> {
    run_with_counters(cfg, exporter, None, now)
}

/// [`run`], with the exporter of the counters command when a `counters` block is configured.
pub fn run_with_counters(
    cfg: &FetchConfig,
    exporter: &mut dyn Exporter,
    counters_exporter: Option<&mut dyn Exporter>,
    now: &mut dyn FnMut() -> f64,
) -> Result<Status, &'static str> {
    spud_store::fs::check_private_dir(&cfg.state_dir).map_err(|_| "state_dir_unsafe")?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(cfg.state_dir.join(LOCK_FILE))
        .map_err(|_| "lock_open_failed")?;
    lock.try_lock().map_err(|_| "already_running")?;
    let store_path = cfg.state_dir.join(STORE_FILE);
    let (mut store, opened) = Store::open(&store_path, now())?;
    let limits = cfg.limits();
    let mut failures = Vec::new();
    // The controller first, as the old cycle: a failure here is counted and never stops the rest.
    let wants_claims = cfg.controller.as_ref().is_some_and(|c| c.device_claims.is_some());
    let witness = if wants_claims { take_claims_witness(&lock) } else { Ok(false) };
    let mut claims = cfg.controller.as_ref().map(|c| controller_part(c, cfg, &mut store, now, witness));
    let gateway = cfg.gateway_settings.as_ref().zip(cfg.controller.as_ref()).map(|(g, c)| {
        crate::gateway_settings::run_part(g, c, &cfg.state_dir, now(), cfg.max_output_file_bytes, cfg.keep_rotated_files)
    });
    let mut tally = Tally::new();
    let inventory = claims.as_ref().and_then(|c| c.inventory.as_ref());
    let fetched = fetch_with(&mut store, exporter, limits, cfg.max_pages, now, inventory, &mut tally);
    let mut last_error = fetched.error;
    if fetched.error.is_some() {
        failures.push("dns_export_failed");
    }
    let size = store.save(&store_path)?;
    if let Some(c) = claims.as_mut() {
        c.finish(&cfg.state_dir, &tally);
        if c.status.last_error.is_some() {
            failures.insert(0, "inventory_failed");
        }
    }
    let inventory_last = claims.as_ref().and_then(|c| c.inventory.as_ref()).and_then(Inventory::last_success);
    let at = now();
    let summary = store.summary_with(at, &cfg.source_label, size, &cfg.site_id, inventory_last);
    let written = document_line(summary, &cfg.site_id, &cfg.source_label, at).and_then(|line| {
        let mut out = Appender::open(&cfg.output, cfg.max_output_file_bytes, cfg.keep_rotated_files)?;
        out.append(&line)?;
        out.sync()
    });
    if let Err(code) = written {
        store.failure("publication_failed", now());
        failures.push("publication_failed");
        last_error = Some(code);
        store.save(&store_path)?;
    }
    let mut status = Status {
        status: if failures.is_empty() { "ok" } else { "degraded" },
        at,
        accepted: fetched.accepted,
        pages: fetched.pages,
        resets: fetched.resets,
        context_cases: 0,
        failures,
        last_error,
        last_success: store.last_success(),
        retained_records: store.retained(),
        dropped: fetched.dropped,
        dropped_total: store.counter("metadata_retention_expired"),
        store: match opened {
            Opened::New => "new",
            Opened::Loaded => "loaded",
            Opened::Replaced => "replaced_unreadable",
        },
        inventory_status: if cfg.controller.is_some() { inventory_status(inventory_last, at) } else { "unavailable" },
        response_enabled: false,
        // With claims unset the controller part is consumed here, as before the claims work: its decoded
        // inventory is dropped before the counters request, the status write and the lock release.
        controller: if wants_claims {
            claims.as_mut().map(|c| std::mem::take(&mut c.status))
        } else {
            claims.take().map(|c| c.status)
        },
        gateway_settings: gateway,
        counters: match (cfg.counters.as_ref(), counters_exporter) {
            (Some(c), Some(e)) => Some(counters_part(cfg, c, e, now())),
            (Some(_), None) => Some(CountersStatus { last_error: Some("counters_export_failed"), ..Default::default() }),
            _ => None,
        },
    };
    save_status(&cfg.state_dir, &status)?;
    if let Some((part, controller)) = claims.as_mut().zip(status.controller.as_mut())
        && let Some(settings) = cfg.controller.as_ref().and_then(|c| c.device_claims.as_ref())
        && let Some((read, support)) = part.pending.take()
    {
        let mut result = crate::claims::run_part(settings, cfg.claims_directory(), &read.snapshot,
            &read.labels, &read.incomplete_addresses, support, now());
        if result.publication == crate::claims::Publication::Published {
            let checkpoint = part.confirm_claims(&cfg.state_dir, &lock);
            if let Err(code) = checkpoint {
                result.state = "off";
                result.last_error = Some(code);
            }
        }
        controller.device_claims = Some(result);
        // All required writes, including the base health record, completed first.
        let _ = save_status(&cfg.state_dir, &status);
    }
    drop(lock);
    Ok(status)
}

fn save_status(state_dir: &Path, status: &Status) -> Result<(), &'static str> {
    let bytes = serde_json::to_vec(status).map_err(|_| "status_write_failed")?;
    spud_store::fs::write_private_file_atomic(&state_dir.join(STATUS_FILE), &bytes)
        .map_err(|_| "status_write_failed")
}

// A finished poll leaves a single-use witness on the already locked descriptor.
// Renaming/removing the lock file would permit a second concurrent fetcher.
const CLAIMS_WITNESS: &[u8] = b"spudguard-claims-witness-v1";

fn claims_lock_is_private(meta: &std::fs::Metadata) -> bool {
    meta.is_file() && meta.nlink() == 1
        && meta.uid() == spud_store::fs::current_uid() && meta.mode() & 0o7777 == 0o600
}

fn take_claims_witness(lock: &std::fs::File) -> Result<bool, &'static str> {
    let code = "device_claims_checkpoint_failed";
    let meta = lock.metadata().map_err(|_| code)?;
    let len = meta.len();
    if !claims_lock_is_private(&meta) {
        return Err("device_claims_witness_unsafe");
    }
    if len == 0 {
        return Ok(false);
    }
    let len = usize::try_from(len).map_err(|_| "device_claims_witness_unsafe")?;
    let expected = CLAIMS_WITNESS.get(..len).ok_or("device_claims_witness_unsafe")?;
    let mut buf = [0; CLAIMS_WITNESS.len()];
    let bytes = buf.get_mut(..len).ok_or("device_claims_witness_unsafe")?;
    lock.read_exact_at(bytes, 0).map_err(|_| code)?;
    if bytes != expected {
        return Err("device_claims_witness_unsafe");
    }
    // An enabled poll consumes the witness before the GET. Truncating the
    // existing inode needs no new data blocks or directory entries.
    lock.set_len(0).and_then(|()| lock.sync_all()).map_err(|_| code)?;
    Ok(len == CLAIMS_WITNESS.len())
}

/// The controller part of one run: the kept snapshots and what to report.
struct ClaimsPart {
    inventory: Option<Inventory>,
    status: ControllerStatus,
    pending: Option<(crate::controller::InventoryRead, crate::claims::Support)>,
}

/// Open `inventory.json`, read the controller's inventory and keep it. Every failure is counted
/// (`inventory_failed` in the store, `failures_total` in the file) and only reported.
fn controller_part(
    cfg: &ControllerConfig,
    fetch: &FetchConfig,
    store: &mut Store,
    now: &mut dyn FnMut() -> f64,
    witness: Result<bool, &'static str>,
) -> ClaimsPart {
    let mut status = ControllerStatus::default();
    let mut pending = None;
    let inventory_path = fetch.state_dir.join(inventory::FILE);
    let (mut inv, opened) = match Inventory::open(&inventory_path) {
        Ok(x) => x,
        Err(code) => {
            store.failure("inventory_failed", now());
            status.last_error = Some(code);
            status.inventory_file = "unsafe";
            status.device_claims = cfg.device_claims.as_ref().map(|d| crate::claims::DeviceClaimsStatus::off(d.max_entries, code));
            return ClaimsPart { inventory: None, status, pending };
        }
    };
    status.inventory_file = opened.label();
    let settings = cfg.device_claims.as_ref();
    if settings.is_none() {
        inv.reset_claims_poll();
    }
    let read = Controller::new(cfg)
        .and_then(|client| client.inventory_with(now, settings.is_some() && witness.is_ok()));
    match read {
        Ok(read) => {
            status.fetched = true;
            status.pages = read.pages;
            status.clients = read.clients;
            status.claims = read.snapshot.claims.len() as u64;
            status.omitted = read.snapshot.omitted_count;
            let support = settings.map(|d| {
                let support = witness.and_then(|prior| inv.begin_claims_poll(prior));
                let code = support.as_ref().err().copied().unwrap_or("device_claims_pending");
                status.device_claims = Some(crate::claims::DeviceClaimsStatus::off(d.max_entries, code));
                support
            });
            if let Some(Ok(support)) = support {
                inv.add(read.snapshot.clone(), cfg.keep_snapshots);
                pending = Some((read, support));
            } else {
                inv.reset_claims_poll();
                inv.add(read.snapshot, cfg.keep_snapshots);
            }
        }
        Err(code) => {
            let t = now();
            store.failure("inventory_failed", t);
            inv.failure(code, t);
            if let Some(d) = settings {
                status.device_claims = Some(crate::claims::DeviceClaimsStatus::off(d.max_entries, code));
            }
            status.last_error = Some(code);
        }
    }
    ClaimsPart { inventory: Some(inv), status, pending }
}

impl ClaimsPart {
    fn confirm_claims(&mut self, state_dir: &Path, lock: &std::fs::File) -> Result<(), &'static str> {
        let code = "device_claims_checkpoint_failed";
        let inv = self.inventory.as_mut().ok_or(code)?;
        if !lock.metadata().is_ok_and(|meta| claims_lock_is_private(&meta) && meta.len() == 0) {
            return Err("device_claims_witness_unsafe");
        }
        inv.confirm_claims_poll();
        inv.save(&state_dir.join(inventory::FILE)).map_err(|_| code)?;
        lock.write_all_at(CLAIMS_WITNESS, 0).and_then(|()| lock.sync_all()).map_err(|_| code)
    }

    /// Count this run's row results and save the file (a failure to save is reported only).
    fn finish(&mut self, state_dir: &Path, tally: &Tally) {
        let Some(inv) = self.inventory.as_mut() else { return };
        inv.record(tally);
        if let Err(code) = inv.save(&state_dir.join(inventory::FILE)) {
            self.status.last_error.get_or_insert(code);
        }
        let s = &mut self.status;
        s.associated = tally.get(inventory::ASSOCIATED).copied().unwrap_or(0);
        s.unresolved = tally.iter().filter(|(k, _)| **k != inventory::ASSOCIATED).map(|(k, v)| (*k, *v)).collect();
        s.snapshots = inv.snapshots().len();
        s.last_success = inv.last_success();
        s.failures_total = inv.failures();
        s.results_total = inv.results().clone();
    }
}

/// [`run`] with the real clock and the SSH exporter.
pub fn run_configured(cfg: &FetchConfig) -> Result<Status, &'static str> {
    let mut exporter = SshExporter::new(cfg.ssh.clone());
    let mut counters = SshExporter::counters(cfg.ssh.clone());
    let counters: Option<&mut dyn Exporter> = cfg.counters.as_ref().map(|_| &mut counters as &mut dyn Exporter);
    run_with_counters(cfg, &mut exporter, counters, &mut unix_now)
}

/// Every fixed code this module can report.
pub const CODES: &[&str] = &[
    "config_invalid",
    "config_unreadable",
    "config_path_not_absolute",
    "config_site_id_invalid",
    "config_source_label_invalid",
    "config_host_invalid",
    "config_user_invalid",
    "config_timeout_out_of_range",
    "config_max_pages_out_of_range",
    "config_retention_out_of_range",
    "config_max_records_out_of_range",
    "config_output_limit_out_of_range",
    "config_controller_port_invalid",
    "config_controller_tls_name_invalid",
    "config_controller_pin_invalid",
    "config_controller_site_invalid",
    "config_keep_snapshots_out_of_range",
    "config_device_claims_file_invalid",
    "config_device_claims_path_conflict",
    "config_device_claims_directory_unsafe",
    "config_device_claims_witness_unsafe",
    "config_output_name_overlaps",
    "device_claims_witness_unsafe",
    "device_claims_pending",
    "device_claims_directory_unsafe",
    "device_claims_checkpoint_failed",
    "device_claims_poll_ignored",
    "device_claims_durability_unconfirmed",
    "device_claims_path_conflict",
    "device_claims_too_large",
    "config_device_claims_entries_out_of_range",
    "device_claims_file_unsafe",
    "device_claims_save_failed",
    "request_limit",
    "transport_spawn_failed",
    "transport_read_failed",
    "transport_timeout",
    "transport_wait_failed",
    "response_limit",
    "response_not_json",
    "restricted_transport_failed",
    "invalid_clock",
    "page_schema",
    "page_contract",
    "page_flags",
    "baseline_mismatch",
    "continuity_mismatch",
    "source_identity",
    "source_epoch_mismatch",
    "source_anchor_mismatch",
    "page_limit",
    "bounds_mismatch",
    "invalid_bounds",
    "source_clock",
    "record_schema",
    "invalid_row",
    "source_timestamp_invalid",
    "unexpected_source_timezone",
    "source_timestamp_range",
    "row_order",
    "unreported_sequence_gap",
    "next_anchor_mismatch",
    "initial_tail_mismatch",
    "unreturned_rows",
    "batch_exceeds_retention_limit",
    "reset_not_allowed",
    "store_file_unsafe",
    "store_save_failed",
    "document_invalid",
    "state_dir_unsafe",
    "lock_open_failed",
    "already_running",
    "status_write_failed",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn page(records: Vec<Value>, latest: i64) -> Value {
        let last = records.last().cloned();
        let mut m = Map::new();
        m.insert("schema_version".into(), Value::from(2));
        let mut s = Map::new();
        s.insert("dev".into(), Value::from(7));
        s.insert("ino".into(), Value::from(9));
        m.insert("source".into(), Value::Object(s));
        m.insert("earliest_id".into(), Value::from(1));
        m.insert("latest_id".into(), Value::from(latest));
        m.insert("initial_baseline".into(), Value::Bool(true));
        m.insert("unobserved_history".into(), Value::Bool(true));
        m.insert("gap".into(), Value::Bool(false));
        m.insert("continuity".into(), "initial_unobserved_history".into());
        m.insert("exported_at".into(), num(1000.0));
        m.insert("timestamp_basis".into(), "producer_utc_claim".into());
        let anchor = last.map(|r| {
            Anchor {
                source_dev: 7,
                source_ino: 9,
                id: r.get("dlid").and_then(|v| py::int_in(Some(v), 1, MAX_ID)).unwrap(),
                sha256: sha256_hex(&canonical::to_vec(&r)).to_string(),
            }
            .to_value()
        });
        m.insert("next_anchor".into(), anchor.unwrap_or(Value::Null));
        m.insert("records".into(), Value::Array(records));
        Value::Object(m)
    }

    fn row(id: i64, ip: &str) -> Value {
        let text = format!(
            r#"{{"dlid":{id},"timestamp":"1970-01-01 00:16:30.5","client_ip":"{ip}","protocol":0,"response_type":1,"response_rtt":null,"rcode":3,"qtype":null}}"#
        );
        strict::parse(text.as_bytes(), &strict::Limits::with_max_bytes(4096)).unwrap()
    }

    #[test]
    fn event_time_reads_naive_utc_and_refuses_offsets() {
        assert_eq!(event_time("1970-01-01 00:00:01.5"), Ok(1.5));
        assert_eq!(event_time("1970-01-01T00:01:00"), Ok(60.0));
        assert_eq!(event_time("1970-01-01T00:01:00Z"), Err("unexpected_source_timezone"));
        assert_eq!(event_time("1970-01-01T00:01:00+01:00"), Err("unexpected_source_timezone"));
        assert_eq!(event_time("soon"), Err("source_timestamp_invalid"));
        assert_eq!(event_time("2100-01-01 00:00:01"), Err("source_timestamp_range"));
    }

    #[test]
    fn a_full_store_drops_its_oldest_and_never_refuses_a_page() {
        // The old store's failure: full, and every admission refused. Here a store at its row
        // limit takes every further page and drops (and counts) the oldest rows instead.
        let limits = Limits { retention_secs: 1e9, max_records: PAGE_LIMIT };
        let mut store = Store::new();
        let records: Vec<Value> = (1..=200).map(|i| row(i, "192.0.2.1")).collect();
        let a = store.admit(&page(records, 200), 1000.0, limits).unwrap();
        assert_eq!((a.accepted, a.dropped, store.retained()), (200, 0, 200));
        for round in 0..5 {
            let start = 201 + round * 200;
            let records: Vec<Value> = (start..start + 200).map(|i| row(i, "192.0.2.2")).collect();
            let mut p = page(records, start + 199);
            let m = match &mut p {
                Value::Object(m) => m,
                _ => unreachable!(),
            };
            m.insert("initial_baseline".into(), Value::Bool(false));
            m.insert("unobserved_history".into(), Value::Bool(false));
            m.insert("continuity".into(), "anchor_matched".into());
            let a = store.admit(&p, 1000.0 + f64::from(round as i32), limits).unwrap();
            assert_eq!((a.accepted, a.dropped, store.retained()), (200, 200, 200));
        }
        assert_eq!(store.counter("metadata_retention_expired"), 1000);
        assert_eq!(store.counter("received_events"), 1200);
        // The kept rows are the newest.
        assert!(store.disk.records.iter().all(|r| r.0 > 1000));
    }

    #[test]
    fn rows_past_the_age_limit_are_dropped_first() {
        let limits = Limits { retention_secs: 1200.0, max_records: 1000 };
        let mut store = Store::new();
        store.admit(&page(vec![row(1, "192.0.2.1"), row(2, "192.0.2.1")], 2), 1000.0, limits).unwrap();
        let mut p = page(vec![], 2);
        if let Value::Object(m) = &mut p {
            m.insert("initial_baseline".into(), Value::Bool(false));
            m.insert("unobserved_history".into(), Value::Bool(false));
            m.insert("continuity".into(), "anchor_matched".into());
            m.insert("exported_at".into(), num(3000.0));
            m.insert("next_anchor".into(), store.disk.anchor.as_ref().unwrap().to_value());
        }
        let a = store.admit(&p, 3000.0, limits).unwrap();
        assert_eq!((a.accepted, a.dropped, store.retained()), (0, 2, 0));
    }

    #[test]
    fn a_damaged_store_file_is_replaced_and_counted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let path = dir.path().join(STORE_FILE);
        std::fs::write(&path, b"{\"format\":").unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let (store, opened) = Store::open(&path, 5.0).unwrap();
        assert_eq!(opened, Opened::Replaced);
        assert_eq!(store.counter("continuity_gaps"), 1);
        store.save(&path).unwrap();
        let (again, opened) = Store::open(&path, 6.0).unwrap();
        assert_eq!((opened, again), (Opened::Loaded, store));
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        assert_eq!(Store::open(&path, 7.0).unwrap_err(), "store_file_unsafe");
    }

    #[test]
    fn devices_are_capped_and_marked_truncated() {
        let limits = Limits { retention_secs: 1e9, max_records: 1000 };
        let mut store = Store::new();
        let records: Vec<Value> = (1..=70).map(|i| row(i, &format!("2001:db8::{i:x}"))).collect();
        store.admit(&page(records, 70), 1000.0, limits).unwrap();
        let s = store.summary(1000.0, "dns-server-readonly-metadata", 1);
        assert_eq!(s.get("devices").and_then(Value::as_array).map(Vec::len), Some(64));
        assert_eq!(s.get("devices_truncated"), Some(&Value::Bool(true)));
        dns::validate_summary(&s, "site", "dns-server-readonly-metadata").unwrap();
    }

    #[test]
    fn configuration_values_are_checked() {
        assert!(is_host("192.0.2.53") && is_host("2001:db8::53") && is_host("dns.example.test"));
        assert!(!is_host("-oProxyCommand=x") && !is_host("a b") && !is_host(""));
        assert!(is_user("dns-export") && !is_user("-x") && !is_user("Root") && !is_user(""));
    }

    /// Gives the queued answers in order, then fails.
    struct Scripted(std::collections::VecDeque<Result<Value, CallError>>);
    impl Exporter for Scripted {
        fn call(&mut self, _request: &Value) -> Result<Value, CallError> {
            self.0.pop_front().unwrap_or(Err(CallError::Failed("transport_timeout")))
        }
    }

    fn following(mut p: Value) -> Value {
        if let Value::Object(m) = &mut p {
            m.insert("initial_baseline".into(), Value::Bool(false));
            m.insert("unobserved_history".into(), Value::Bool(false));
            m.insert("continuity".into(), "anchor_matched".into());
        }
        p
    }

    /// Wave 6V: a page that is refused, and a call that fails, never move the place: the next
    /// request asks again from the last admitted row, nothing of the bad page is kept, and the
    /// failure is counted.
    #[test]
    fn wave6v_a_refused_or_failed_page_never_moves_the_place() {
        let limits = Limits { retention_secs: 1e9, max_records: 1000 };
        let good = page(vec![row(1, "192.0.2.1"), row(2, "192.0.2.1")], 2);
        // The next page claims rows 3 and 4, but row 4 carries a control character in its time.
        let mut bad_row = row(4, "192.0.2.2");
        if let Value::Object(m) = &mut bad_row {
            m.insert("timestamp".into(), "1970-01-01 00:16:30\u{1b}[2J".into());
        }
        let bad = following(page(vec![row(3, "192.0.2.2"), bad_row], 4));
        let mut store = Store::new();
        let mut exporter = Scripted([Ok(good)].into_iter().collect());
        let fetched = fetch(&mut store, &mut exporter, limits, 10, &mut || 1000.0);
        assert_eq!((fetched.pages, fetched.accepted, fetched.error), (1, 2, None));
        let mut exporter = Scripted([Ok(bad)].into_iter().collect());
        let fetched = fetch(&mut store, &mut exporter, limits, 10, &mut || 1000.5);
        assert_eq!((fetched.pages, fetched.accepted, fetched.error), (0, 0, Some("invalid_row")));
        let place = store.request();
        assert_eq!(place.get("after_id"), Some(&Value::from(2)));
        assert_eq!(store.retained(), 2);
        assert_eq!(store.counter("dns_export_failed"), 1);
        assert_eq!(store.counter("received_events"), 2);
        // A failed call: the place and the rows stay, the failure is counted.
        let mut exporter = Scripted(std::collections::VecDeque::new());
        let fetched = fetch(&mut store, &mut exporter, limits, 10, &mut || 1001.0);
        assert_eq!((fetched.pages, fetched.error), (0, Some("transport_timeout")));
        assert_eq!(store.request(), place);
        assert_eq!(store.retained(), 2);
        assert_eq!(store.counter("dns_export_failed"), 2);
        assert_eq!(store.last_error().map(|e| e.reason.as_str()), Some("dns_export_failed"));
    }

    /// Wave 6V: rows with hostile bytes (a name where an address belongs, control characters,
    /// an overlong time, numbers out of range, an extra member) are refused whole; nothing of
    /// them is kept or reported.
    #[test]
    fn wave6v_hostile_rows_are_refused_whole() {
        let limits = Limits { retention_secs: 1e9, max_records: 1000 };
        let set = |key: &str, v: Value| {
            let mut r = row(1, "192.0.2.1");
            if let Value::Object(m) = &mut r {
                m.insert(key.into(), v);
            }
            r
        };
        let cases = [
            set("client_ip", "host-a.example.test".into()),
            set("client_ip", "192.0.2.1\n".into()),
            set("client_ip", "192.0.2.1%eth0".into()),
            set("timestamp", "\u{0}".into()),
            set("timestamp", "1".repeat(65).into()),
            set("rcode", Value::from(256)),
            set("qtype", Value::from(-1)),
            set("response_rtt", Value::from_f64(-1.0).unwrap()),
            set("qname", "a.example.test".into()),
        ];
        for bad in cases {
            let mut store = Store::new();
            let before = store.clone();
            let text = String::from_utf8(canonical::to_vec(&bad)).unwrap();
            let refused = store.admit(&page(vec![bad], 1), 1000.0, limits);
            assert!(refused.is_err(), "{text}");
            assert_eq!(store, before, "a refused page changes nothing: {text}");
        }
    }

    /// Wave 6V F3: the counters part's saved failure count saturates; a state file at the limit
    /// used to stop every later run with an overflow panic (overflow checks are on in release).
    #[test]
    fn wave6v_counters_failures_saturate() {
        let state = tempfile::tempdir().unwrap();
        std::fs::set_permissions(state.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let out = tempfile::tempdir().unwrap();
        let cfg = FetchConfig::parse(
            format!(
                r#"{{"state_dir":"{}","output":"{}/dns.jsonl","site_id":"s","source_label":"l",
                    "ssh":{{"host":"192.0.2.53","user":"export","identity":"/run/k","known_hosts":"/etc/k"}},
                    "counters":{{"output":"{}/counters.jsonl"}}}}"#,
                state.path().display(),
                out.path().display(),
                out.path().display()
            )
            .as_bytes(),
        )
        .unwrap();
        let path = state.path().join(COUNTERS_STATE_FILE);
        std::fs::write(&path, format!(r#"{{"last_hour":null,"failures":{}}}"#, u64::MAX)).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let counters = cfg.counters.clone().unwrap();
        let mut exporter = Scripted(std::collections::VecDeque::new());
        let status = counters_part(&cfg, &counters, &mut exporter, 1_767_240_000.0);
        assert_eq!((status.hours, status.failures_total, status.last_error), (0, u64::MAX, Some("transport_timeout")));
        assert!(!out.path().join("counters.jsonl").exists());
    }

    /// Wave 15E: after the clock is set back the summary must still be one the receiver accepts
    /// (and say `unavailable`), not be refused whole for a last success in the future.
    #[test]
    fn wave15e_a_last_success_in_the_future_never_stops_the_summary() {
        let limits = Limits { retention_secs: 1e9, max_records: 1000 };
        let mut store = Store::new();
        store.admit(&page(vec![row(1, "192.0.2.1")], 1), 1000.0, limits).unwrap();
        store.failure("dns_export_failed", 900.0);
        let s = store.summary(900.0, "dns-server-readonly-metadata", 1);
        dns::validate_summary(&s, "site", "dns-server-readonly-metadata").unwrap();
        assert_eq!((s.get("status"), s.get("last_success")), (Some(&"unavailable".into()), Some(&Value::Null)));
    }

    /// Wave 15E: an hour written while the clock was ahead must not stop the counters until then.
    #[test]
    fn wave15e_a_last_hour_in_the_future_does_not_stop_the_counters() {
        let state = tempfile::tempdir().unwrap();
        std::fs::set_permissions(state.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let out = tempfile::tempdir().unwrap();
        let cfg = FetchConfig::parse(
            format!(
                r#"{{"state_dir":"{}","output":"{}/dns.jsonl","site_id":"s","source_label":"l",
                    "ssh":{{"host":"192.0.2.53","user":"export","identity":"/run/k","known_hosts":"/etc/k"}},
                    "counters":{{"output":"{}/counters.jsonl"}}}}"#,
                state.path().display(),
                out.path().display(),
                out.path().display()
            )
            .as_bytes(),
        )
        .unwrap();
        let now = 1_767_240_000.0;
        let newest = 1_767_232_800;
        let path = state.path().join(COUNTERS_STATE_FILE);
        std::fs::write(&path, format!(r#"{{"last_hour":{},"failures":0}}"#, newest + 400 * 86_400)).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let list = crate::dns_counters::CountersConfig::parse(br#"{"lists":[]}"#).unwrap();
        let doc = crate::dns_counters::Counter::new(newest, &list, Default::default()).unwrap().document();
        let mut exporter = Scripted([Ok(doc)].into_iter().collect());
        let status = counters_part(&cfg, &cfg.counters.clone().unwrap(), &mut exporter, now);
        assert_eq!((status.hours, status.last_hour, status.last_error), (1, Some(newest), None));
        // One finished hour ahead (a small step back over the hour) is not asked for twice.
        std::fs::write(&path, format!(r#"{{"last_hour":{},"failures":0}}"#, newest + 3600)).unwrap();
        let mut exporter = Scripted(std::collections::VecDeque::new());
        let status = counters_part(&cfg, &cfg.counters.clone().unwrap(), &mut exporter, now);
        assert_eq!((status.hours, status.last_error), (0, None));
    }
}
