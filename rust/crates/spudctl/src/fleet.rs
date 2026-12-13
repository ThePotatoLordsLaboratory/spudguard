//! `spudctl fleet plan|add|enrol|status|upgrade|renew|remove|accept-address`: the hand
//! procedure for putting an agent on a machine, as one command per machine.
//!
//! `add` runs, for one machine, the steps the first installs ran by hand, in the
//! order they found safest: a read-only probe of the machine (what it is, its clock,
//! its C library, the address it reaches the gateway from, what is installed), the
//! gateway's side (read-only checks, its address list, its host firewall), the
//! announcement of the files about to change, the program, the account, the
//! directories, the key (made there, never sent), the certificate (signed here,
//! checked there), the configuration (checked by the agent itself before it replaces
//! anything) and its enrolment request, the device named in the site file (manager
//! restarted and checked), the enrolment (the two lines compared here, not typed),
//! the unit and drop-ins, the start (or a restart only when needed), and a check of
//! resources and delivery. Every step is safe to repeat: what is already right is
//! left as it is. The first failure stops the run and the result says what was done,
//! what is left, and whether anything ran on the far side at all.
use crate::error::{Result, ensure, rej};
use crate::fleet_checks as checks;
use crate::fleet_list::{self as fl, Announce, FleetList, Layout, Machine, Reach};
use crate::fleet_remote::{self as fr, Reply, Script, Transport};
use crate::pki::{self, Authority, Kind, obj};
use crate::receipts::{Draft, ReceiptStore};
use crate::site_edit;
use spud_proto::Value;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The steps of `add`, in order.
pub const ADD_STEPS: [&str; 16] = [
    "probe", "preflight", "gateway", "firewall", "announce", "program", "account", "dirs", "key", "certificate", "config", "site", "enrol", "unit", "start", "verify",
];
/// The steps of `upgrade`, in order.
pub const UPGRADE_STEPS: [&str; 7] = ["probe", "gateway_check", "check", "announce", "replace", "restart", "delivery"];
/// Largest program pushed (a release agent is about 8 MB stripped; a debug build is far larger).
pub const MAX_PROGRAM_BYTES: u64 = 512 * 1024 * 1024;
/// Steps that need root on the far side; a rehearsal reports them as planned.
pub const ROOT_STEPS: [&str; 5] = ["gateway", "firewall", "account", "unit", "start"];
/// How long an announcement holds (the manager's own limit).
pub const ANNOUNCE_VALID_SECONDS: u64 = 900;
/// A device heard from within this many seconds before a gateway restart must be heard again after it.
pub const RECENT_DEVICE_SECONDS: i64 = 300;

/// Chooses how a machine is reached (tests put a scripted machine here).
pub trait Reacher {
    fn reach<'s>(&'s self, m: &Machine) -> Box<dyn Transport + 's>;
}

/// The transports the fleet list names.
pub struct ByList;

impl Reacher for ByList {
    fn reach<'s>(&'s self, m: &Machine) -> Box<dyn Transport + 's> {
        match m.reach {
            Reach::Local => Box::new(fr::Local),
            Reach::Command => Box::new(fr::CommandTransport { argv: m.command.clone() }),
        }
    }
}

/// One run of a fleet command.
pub struct Fleet<'a> {
    pub list: &'a FleetList,
    pub layout: Layout,
    pub reacher: &'a dyn Reacher,
    /// Root on the far side (false in a rehearsal).
    pub root: bool,
    pub poll: Duration,
    pub delivery_wait: Duration,
    /// The operator ran the printed announcements (`--announced`).
    pub announced: bool,
    /// Add the printed firewall rule (`--apply-firewall`).
    pub apply_firewall: bool,
    /// Tests: no step waits longer than this.
    pub timeout_cap: Option<Duration>,
    /// How long `restart_manager` waits for two fresh manager health records.
    pub manager_wait: Duration,
    log: Vec<Value>,
    extra: Vec<(&'static str, Value)>,
    ran_any: Cell<bool>,
}

/// A step's failure, with the far side's own code when it gave one.
struct StepError {
    code: String,
    detail: String,
    /// Whether the failing step ran on the far side: `no` (nothing of it ran), `yes`,
    /// `unknown` (its reply could not be read), or `local` (it failed here).
    ran: &'static str,
    /// The agent's own code, when its check refused a configuration.
    agent_code: Option<String>,
}

impl From<std::io::Error> for StepError {
    fn from(_: std::io::Error) -> Self {
        step_err("io_error", "")
    }
}

impl From<crate::error::CtlError> for StepError {
    fn from(e: crate::error::CtlError) -> Self {
        step_err(e.code(), "")
    }
}

type Step<T> = std::result::Result<T, StepError>;

fn step_err(code: &str, detail: impl Into<String>) -> StepError {
    StepError { code: code.to_owned(), detail: detail.into(), ran: "local", agent_code: None }
}

fn check(r: &Reply, step: &str) -> Step<()> {
    if r.ok(step) {
        return Ok(());
    }
    let code = r.failed.as_deref().unwrap_or(if r.timed_out { "remote_step_timed_out" } else { "remote_step_failed" }).to_owned();
    let mut e = StepError { code, detail: format!("exit {:?}; {}", r.status, r.stderr_tail), ran: "yes", agent_code: None };
    if let Ok(t) = r.text("check_stderr_b64", 4096) {
        let (agent, sources) = checks::agent_refusal(&t);
        let listed: Vec<String> = sources.iter().map(|(s, c)| format!("{s}={c}")).collect();
        e.detail = format!(
            "the agent's own check refused the new configuration (exit {}, code {}, sources [{}]); the configuration in place was not touched and nothing was restarted",
            r.get("check_rc").unwrap_or("?"),
            agent.as_deref().unwrap_or("?"),
            listed.join(" ")
        );
        e.agent_code = agent;
    }
    Err(e)
}

/// `Some(v)` for a probe value that names something, `None` for `none` or absent.
fn some(r: &Reply, k: &str) -> Option<String> {
    r.get(k).filter(|v| !v.is_empty() && *v != "none").map(str::to_owned)
}

fn values<I: IntoIterator<Item = S>, S: Into<String>>(items: I) -> Value {
    Value::from(items.into_iter().map(|s| Value::from(s.into())).collect::<Vec<_>>())
}

/// `k=v` fields of one gateway or agent enrolment line, in their fixed order.
pub fn enrol_line(line: &str) -> Result<BTreeMap<String, String>> {
    const KEYS: [&str; 6] = ["device", "asset", "epoch", "generation", "policy", "fingerprint"];
    let parts: Vec<&str> = line.trim().split(' ').collect();
    ensure(parts.len() == KEYS.len(), "enrol_line_shape")?;
    let mut out = BTreeMap::new();
    for (p, k) in parts.iter().zip(KEYS) {
        let (pk, v) = p.split_once('=').ok_or(rej("enrol_line_shape"))?;
        ensure(pk == k && !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_graphic()), "enrol_line_shape")?;
        out.insert(k.to_owned(), v.to_owned());
    }
    let hex64 = |k: &str| out.get(k).is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    ensure(hex64("device") && hex64("policy") && hex64("fingerprint"), "enrol_line_shape")?;
    ensure(out.get("epoch").is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit())), "enrol_line_shape")?;
    ensure(out.get("generation").is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit())), "enrol_line_shape")?;
    Ok(out)
}

/// One line of `spudd gateway-devices`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRow {
    pub status: String,
    pub device: String,
    pub last_contact: Option<i64>,
    pub records: Option<u64>,
}

pub fn device_rows(text: &str) -> Result<Vec<DeviceRow>> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()).take(128) {
        let f: Vec<&str> = line.split(' ').collect();
        let get = |i: usize, k: &str| -> Result<&str> {
            let (kk, v) = f.get(i).and_then(|p| p.split_once('=')).ok_or(rej("gateway_devices_shape"))?;
            ensure(kk == k, "gateway_devices_shape")?;
            Ok(v)
        };
        ensure(f.len() == 4, "gateway_devices_shape")?;
        let status = get(0, "status")?;
        ensure(matches!(status, "active" | "revoked"), "gateway_devices_shape")?;
        out.push(DeviceRow {
            status: status.to_owned(),
            device: get(1, "device")?.to_owned(),
            last_contact: get(2, "last_contact")?.parse().ok(),
            records: get(3, "records")?.parse().ok(),
        });
    }
    Ok(out)
}

/// Largest health record of the manager read.
const MAX_HEALTH_BYTES: u64 = 4 * 1024 * 1024;

/// The manager's health record, which the manager's own account writes: a regular file under
/// [`MAX_HEALTH_BYTES`], never through a link and never waited for (a pipe in its place would
/// otherwise stop this command for good, its own time limits with it).
fn manager_health(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() >= MAX_HEALTH_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_HEALTH_BYTES).read_to_end(&mut bytes).ok()?;
    ((bytes.len() as u64) < MAX_HEALTH_BYTES).then_some(bytes)
}

fn json(bytes: &[u8]) -> Option<serde_json::Value> {
    serde_json::from_slice(bytes).ok()
}

fn num(v: &serde_json::Value, k: &str) -> Option<f64> {
    v.get(k).and_then(serde_json::Value::as_f64)
}

/// Shipped-unit limits read from the unit text (`MemoryMax=`, `CPUQuota=`).
fn unit_limit(unit: &str, key: &str) -> Option<String> {
    unit.lines().find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')).map(|v| v.trim().to_owned()))
}

fn quota_usec(percent: &str) -> Option<String> {
    let p: u64 = percent.trim_end_matches('%').parse().ok()?;
    Some(format!("{}ms", p * 10))
}

fn show_props(text: &str) -> BTreeMap<String, String> {
    text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_owned(), v.to_owned())).take(64).collect()
}

/// The addresses of `IPAddressAllow=` (drop-in text or `systemctl show` value), without /32 or /128.
pub fn allow_addresses(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let value = if let Some(v) = line.strip_prefix("IPAddressAllow=") {
            if v.trim().is_empty() {
                out.clear();
            }
            v
        } else if line.contains('=') || line.starts_with('[') {
            continue;
        } else {
            line
        };
        for t in value.split_whitespace() {
            let t = t.strip_suffix("/32").or_else(|| t.strip_suffix("/128")).unwrap_or(t).to_owned();
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

/// The local per-machine state: ids, policy label, request, line.
struct MachineState {
    dir: PathBuf,
}

impl MachineState {
    fn open(list: &FleetList, name: &str) -> Result<Self> {
        spud_store::fs::ensure_private_dir(&list.fleet.state_dir)?;
        let machines = list.fleet.state_dir.join("machines");
        spud_store::fs::ensure_private_dir(&machines)?;
        let dir = machines.join(name);
        spud_store::fs::ensure_private_dir(&dir)?;
        Ok(MachineState { dir })
    }

    fn read(&self, f: &str) -> Result<Option<String>> {
        let p = self.dir.join(f);
        if std::fs::symlink_metadata(&p).is_err() {
            return Ok(None);
        }
        let b = spud_store::fs::read_private_file_bounded(&p, 128 * 1024, spud_store::fs::ModeRule::OwnerOnly)?;
        Ok(Some(String::from_utf8(b).map_err(|_| rej("fleet_state_encoding"))?))
    }

    fn write(&self, f: &str, text: &str) -> Result<()> {
        spud_store::fs::write_private_file_atomic(&self.dir.join(f), text.as_bytes())?;
        Ok(())
    }

    /// Five random 32-hex ids for the request, made once and kept so reruns agree.
    fn ids(&self) -> Result<BTreeMap<String, String>> {
        if let Some(t) = self.read("ids.json")? {
            let m: BTreeMap<String, String> = serde_json::from_str(&t).map_err(|_| rej("fleet_state_ids"))?;
            ensure(m.len() == 5 && m.values().all(|v| v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit())), "fleet_state_ids")?;
            return Ok(m);
        }
        let mut m = BTreeMap::new();
        for k in ["boot", "detector_device", "enrollment", "target", "vantage"] {
            let mut b = [0u8; 16];
            getrandom::getrandom(&mut b).map_err(|_| rej("pki_random"))?;
            m.insert(k.to_owned(), hex::encode(b));
        }
        self.write("ids.json", &serde_json::to_string(&m).map_err(|_| rej("fleet_state_ids"))?)?;
        Ok(m)
    }

    /// The policy label: derived once from the name and sources, then kept as
    /// enrolled even if the sources change later.
    fn policy(&self, m: &Machine, create: bool) -> Result<String> {
        if let Some(t) = self.read("policy.txt")? {
            let v = t.trim().to_owned();
            ensure(v.len() == 64 && v.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "fleet_state_policy")?;
            return Ok(v);
        }
        let mut input = b"spudguard-agent-policy-v1\n".to_vec();
        input.extend_from_slice(m.name.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(m.sources_toml().as_bytes());
        let v = spud_proto::digest::sha256_hex(&input).to_string();
        if create {
            self.write("policy.txt", &format!("{v}\n"))?;
        }
        Ok(v)
    }
}


/// What the read-only probe found on a machine.
#[derive(Clone, Debug, Default)]
struct Probe {
    installed_sha: Option<String>,
    config_sha: Option<String>,
    include_audit: bool,
}

impl<'a> Fleet<'a> {
    pub fn new(list: &'a FleetList, reacher: &'a dyn Reacher) -> Self {
        let layout = Layout::new(list.fleet.rehearsal_root.as_deref());
        Fleet {
            list,
            layout,
            reacher,
            root: !list.rehearsal(),
            poll: Duration::from_secs(2),
            delivery_wait: Duration::from_secs(list.fleet.delivery_wait_seconds),
            announced: false,
            apply_firewall: false,
            timeout_cap: None,
            manager_wait: Duration::from_secs(170),
            log: Vec::new(),
            extra: Vec::new(),
            ran_any: Cell::new(false),
        }
    }

    fn shared(&self, m: &Machine) -> bool {
        m.name == self.list.gateway.host && self.root
    }

    fn base_script(&self, step: &'static str, bodies: &[&'static str]) -> Result<Script> {
        let l = &self.layout;
        Script::joined(step, bodies)
            .var("P_ROOT", if self.root { "1" } else { "0" })?
            .var("P_ACCOUNT", l.account.as_str())?
            .var("P_UNITNAME", l.unit_name.as_str())?
            .var("P_TOOL", l.tool.as_str())?
            .var("P_KEEP", l.keep.as_str())?
            .var("P_PIDFILE", l.pidfile.as_deref().unwrap_or("none"))
    }

    fn agent_script(&self, m: &Machine, step: &'static str, body: &'static str) -> Result<Script> {
        self.agent_joined(m, step, &[body])
    }

    fn agent_joined(&self, m: &Machine, step: &'static str, bodies: &[&'static str]) -> Result<Script> {
        let l = &self.layout;
        self.base_script(step, bodies)?
            .var("P_PROGRAM", l.program.as_str())?
            .var("P_ETC", l.etc.as_str())?
            .var("P_PKI", l.pki.as_str())?
            .var("P_CONFIG", l.config.as_str())?
            .var("P_KEY", l.key.as_str())?
            .var("P_CERT", l.cert.as_str())?
            .var("P_CA", l.ca.as_str())?
            .var("P_STATE", l.state.as_str())?
            .var("P_UNIT", l.unit.as_str())?
            .var("P_DROPINS", l.dropins.as_str())?
            .var("P_REQTMP", l.request_tmp.as_str())?
            .var("P_SHARED", if self.shared(m) { "1" } else { "0" })
    }

    fn gateway_script(&self, step: &'static str, body: &'static str) -> Result<Script> {
        let g = &self.list.gateway;
        let s = |p: &Path| p.to_string_lossy().into_owned();
        self.base_script(step, &[body])?
            .var("P_GW_PROGRAM", s(&g.program))?
            .var("P_GW_CONFIG", s(&g.config))?
            .var("P_GW_UNIT", g.unit.as_str())?
            .var("P_GW_HEALTH", s(&g.health))?
            .var("P_ALLOW_DROPIN", s(&g.allow_dropin))?
            .var("P_ENROL_DIR", s(&g.enrol_dir))
    }

    /// Run one step there. A reply without the far side's start marker means nothing
    /// of the step ran: that is reported with its cause, apart from a step that ran and failed.
    fn on(&self, m: &Machine, s: Script, timeout: u64) -> Step<Reply> {
        let t = self.reacher.reach(m);
        let limit = self.timeout_cap.map_or(Duration::from_secs(timeout), |c| c.min(Duration::from_secs(timeout)));
        let r = match s.run(t.as_ref(), limit) {
            Ok(r) => r,
            Err(e) if e.code() == "transport_cannot_start" => {
                return Err(StepError {
                    code: "cannot_connect".to_owned(),
                    detail: format!("nothing was sent or run: the command that reaches {} could not be started", m.name),
                    ran: "no",
                    agent_code: None,
                });
            }
            Err(e) => return Err(StepError { code: e.code().to_owned(), detail: "the far side's reply could not be read".to_owned(), ran: "unknown", agent_code: None }),
        };
        if let Some(cause) = r.not_started_cause() {
            let why = match cause {
                "cannot_become_root" => "the far side does not run the steps as root".to_owned(),
                "timed_out" => format!("no answer within {} s", limit.as_secs()),
                "cannot_connect" => "the command could not connect (exit 255)".to_owned(),
                _ => format!("the command ended with exit {:?} before the step began", r.status),
            };
            return Err(StepError { code: cause.to_owned(), detail: format!("nothing was sent or run: {why}; {}", r.stderr_tail), ran: "no", agent_code: None });
        }
        self.ran_any.set(true);
        check(&r, s.step)?;
        Ok(r)
    }

    fn on_gateway(&self, s: Script, timeout: u64) -> Step<Reply> {
        let gm = self.list.machine(&self.list.gateway.host)?;
        self.on(gm, s, timeout)
    }

    fn note(&mut self, step: &str, outcome: &str, detail: Value) {
        self.log.push(obj([("step", Value::from(step)), ("outcome", Value::from(outcome)), ("detail", detail)]));
    }

    fn authority(&self) -> Result<Authority> {
        Authority::open(&self.list.fleet.pki_dir)
    }

    fn gateway_pin(&self, a: &Authority) -> Result<String> {
        let (rec, _) = a.issued("gateway")?.ok_or(rej("pki_gateway_not_issued"))?;
        ensure(rec.kind == "gateway" && rec.server_name.as_deref() == Some(self.list.gateway.server_name.as_str()), "pki_gateway_name_differs")?;
        Ok(rec.key_sha256)
    }

    fn program(&self) -> Result<Vec<u8>> {
        let p = &self.list.fleet.agent_program;
        let m = std::fs::symlink_metadata(p).map_err(|_| rej("fleet_program_missing"))?;
        ensure(m.is_file(), "fleet_program_missing")?;
        ensure(m.len() <= MAX_PROGRAM_BYTES, "fleet_program_too_large")?;
        Ok(std::fs::read(p)?)
    }

    fn unit_text(&self) -> Result<String> {
        let (b, _) = spud_store::fs::read_trusted_config(&self.list.fleet.agent_unit, 128 * 1024).map_err(|_| rej("fleet_unit_unreadable"))?;
        String::from_utf8(b).map_err(|_| rej("fleet_unit_unreadable"))
    }

    fn gateway_addr(&self) -> (String, u16) {
        let a: std::net::SocketAddr = self.list.gateway.connect.parse().unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 1)));
        (a.ip().to_string(), a.port())
    }

    fn gateway_status(&self) -> Step<(Reply, Vec<DeviceRow>, Option<serde_json::Value>)> {
        let r = self.on_gateway(self.gateway_script("gateway_status", fr::GATEWAY_STATUS)?, 60)?;
        if r.get("devices_rc") != Some("0") {
            return Err(step_err("gateway_devices_refused", r.text("devices_err_b64", 1024).unwrap_or_default()));
        }
        let rows = device_rows(&r.text("devices_b64", 32 * 1024)?)?;
        let health = r.blob("health_b64", 64 * 1024).ok().and_then(|b| json(&b));
        Ok((r, rows, health))
    }

    fn row<'r>(rows: &'r [DeviceRow], device: &str) -> Option<&'r DeviceRow> {
        rows.iter().find(|r| r.device == device)
    }

    /// Wait until the gateway has heard from `device` at or after `since`.
    fn wait_delivery(&self, device: &str, since: i64) -> Step<DeviceRow> {
        let end = Instant::now() + self.delivery_wait;
        loop {
            let (_, rows, _) = self.gateway_status()?;
            if let Some(r) = Self::row(&rows, device)
                && r.status == "active"
                && r.last_contact.is_some_and(|t| t >= since)
            {
                return Ok(r.clone());
            }
            if Instant::now() >= end {
                return Err(step_err("delivery_not_seen", format!("no contact from the device since {since} within {} s", self.delivery_wait.as_secs())));
            }
            std::thread::sleep(self.poll);
        }
    }

    /// The configuration this machine gets now (`audit`: with its audit source).
    fn config_text(&self, m: &Machine, device: &str, audit: bool) -> Step<String> {
        let a = self.authority()?;
        let st = MachineState::open(self.list, &m.name)?;
        let policy = st.policy(m, false)?;
        let text = fl::agent_config(self.list, m, &self.layout, device, &policy, &self.gateway_pin(&a)?, audit);
        fl::check_agent_config(&text)?;
        Ok(text)
    }

    /// The far-side verdict on a run, in words.
    fn far_side(&self, failed: Option<(&str, &StepError)>) -> String {
        match failed {
            _ if !self.ran_any.get() => match failed {
                Some((step, e)) if e.ran == "no" => format!("nothing was sent or run: step {step} could not start ({}: {})", e.code, e.detail),
                Some((step, e)) => format!("nothing ran on the far side: step {step} failed here ({})", e.code),
                None => "nothing ran on the far side".to_owned(),
            },
            Some((step, e)) if e.ran == "no" => format!("earlier steps ran; step {step} did not start ({})", e.code),
            Some((step, e)) if e.ran == "local" => format!("earlier steps ran; step {step} failed on this machine ({})", e.code),
            Some((step, e)) => format!("ran; failed at step {step} ({})", e.code),
            None => "ran".to_owned(),
        }
    }

    fn failure_value(step: &str, e: &StepError) -> Value {
        obj([
            ("step", Value::from(step)),
            ("code", Value::from(e.code.as_str())),
            ("detail", Value::from(e.detail.as_str())),
            ("ran", Value::from(e.ran)),
            ("agent_code", e.agent_code.clone().map_or(Value::Null, Value::from)),
        ])
    }

    fn insert_extra(&mut self, out: &mut Value) {
        if let Value::Object(o) = out {
            for (k, v) in std::mem::take(&mut self.extra) {
                o.insert(k.into(), v);
            }
        }
    }

    // ---- probe ---------------------------------------------------------------------------

    /// The read-only first step of `add` and `upgrade`. Stops on: not root, a clock more
    /// than 300 s off, tools missing, another processor, an older C library than the
    /// program needs, too little disk or memory, an unknown route to the gateway, a route
    /// address other than the list's or the one recorded for this machine, and an audit
    /// log the agent's account could not read.
    fn probe(&mut self, m: &Machine) -> Step<Probe> {
        let (gw_ip, gw_port) = self.gateway_addr();
        let audit_path = m.audit.as_ref().map_or_else(|| "/var/log/audit/audit.log".to_owned(), |a| a.path.clone());
        let s = self.agent_script(m, "probe", fr::PROBE)?.var("P_GW_IP", gw_ip.as_str())?.num("P_GW_PORT", u64::from(gw_port))?.var("P_AUDIT_LOG", audit_path.as_str())?;
        let t0 = pki::now_unix();
        let r = self.on(m, s, 60)?;
        let t1 = pki::now_unix();
        let theirs: i64 = r.need("now")?.parse().map_err(|_| step_err("remote_reply_shape", "now"))?;
        let skew = theirs - (t0 + t1) / 2;
        if skew.abs() > fl::MAX_CLOCK_SKEW_SECONDS {
            return Err(StepError { ran: "yes", ..step_err("clock_difference_too_large", format!("{skew} s (limit {} s); set the machine's clock, nothing was changed", fl::MAX_CLOCK_SKEW_SECONDS)) });
        }
        let stop = |code: &str, detail: String| StepError { ran: "yes", ..step_err(code, format!("{detail}; nothing was changed")) };
        let mut tools = vec!["openssl", "base64", "sha256sum", "stat", "cmp", "awk", "getconf"];
        if self.root {
            tools.extend(["setpriv", "systemctl"]);
        }
        let reported: Vec<&str> = r.get("tools_missing").unwrap_or_default().split_whitespace().collect();
        let missing: Vec<&str> = tools.into_iter().filter(|t| reported.contains(t)).collect();
        if !missing.is_empty() {
            return Err(stop("tools_missing", missing.join(" ")));
        }
        let program = self.program()?;
        let want_arch = checks::elf_arch(&program);
        let arch = r.get("arch").unwrap_or("?");
        if arch != want_arch {
            return Err(stop("architecture_differs", format!("program is {want_arch}, machine is {arch}")));
        }
        let needed = checks::glibc_needed(&program);
        let have = checks::glibc_of(r.get("libc").unwrap_or_default());
        if let Some((n, p)) = needed {
            match have {
                None => return Err(stop("libc_missing", format!("the program needs glibc 2.{n}.{p}; the machine says {:?}", r.get("libc").unwrap_or_default()))),
                Some(h) if h < (n, p) => return Err(stop("libc_too_old", format!("the program needs glibc 2.{n}.{p}, the machine has 2.{}.{}", h.0, h.1))),
                Some(_) => {}
            }
        }
        let free_kb: u64 = r.need("free_kb")?.parse().unwrap_or(0);
        let need_kb = (program.len() as u64 * 3) / 1024 + 64 * 1024;
        if free_kb < need_kb {
            return Err(stop("not_enough_space", format!("{free_kb} KiB free, {need_kb} KiB needed (the program, a staged copy and a kept copy)")));
        }
        let (ceiling, _) = m.limits();
        let mem_kb: u64 = r.get("mem_available_kb").and_then(|v| v.parse().ok()).unwrap_or(0);
        if mem_kb * 1024 < ceiling * 2 {
            return Err(stop("not_enough_memory", format!("{mem_kb} KiB available, the agent may use up to {ceiling} bytes; at least twice that must be free")));
        }
        // The address it reaches the gateway from: recorded on the first probe, and a move stops the run.
        let route = r.get("route_address").unwrap_or("unknown").to_owned();
        if route == "unknown" {
            return Err(stop("route_address_unknown", "the machine could not say which address it reaches the gateway from (no `ip`, no python3)".to_owned()));
        }
        let st = MachineState::open(self.list, &m.name)?;
        let recorded = st.read("address.txt")?.map(|t| t.trim().to_owned());
        if let Some(rec) = &recorded
            && *rec != route
        {
            return Err(stop(
                "machine_address_moved",
                format!(
                    "recorded {rec}, now {route}; if the machine moved on purpose, set address = \"{route}\" for it in the fleet list and run `spudctl fleet accept-address --list LIST --machine {} --address {route}`",
                    m.name
                ),
            ));
        }
        if route != m.address {
            return Err(stop("machine_address_differs_from_list", format!("the gateway will see {route}, the fleet list says {}; correct the list", m.address)));
        }
        if recorded.is_none() {
            st.write("address.txt", &format!("{route}\n"))?;
        }
        // Sources in order of proof: the audit log only after a live dry run there,
        // unless the agent there already reads it.
        let has_audit = r.get("config_has_audit") == Some("yes");
        let mut warnings: Vec<String> = Vec::new();
        let mut include_audit = false;
        if let Some(a) = &m.audit {
            include_audit = a.has_dry_run_note() || has_audit;
            if include_audit {
                let user = if self.root { self.layout.account.clone() } else { r.get("user").unwrap_or_default().to_owned() };
                if !checks::audit_readable(r.get("audit_log_meta").unwrap_or("absent"), r.get("audit_dir_meta").unwrap_or("absent"), &user, &m.unit_groups()) {
                    return Err(stop(
                        "audit_log_not_readable_by_agent",
                        format!(
                            "{} is {} in {} ({}); give the log a read group (auditd.conf log_group, now {:?}) and name it in `groups`",
                            a.path,
                            r.get("audit_log_meta").unwrap_or("?"),
                            a.path.rsplit_once('/').map_or("/", |(d, _)| d),
                            r.get("audit_dir_meta").unwrap_or("?"),
                            r.get("audit_log_group").unwrap_or_default()
                        ),
                    ));
                }
                if r.get("auditd") != Some("running") {
                    warnings.push("the audit daemon does not run: the audit source will see nothing until it does".to_owned());
                }
            } else {
                warnings.push(format!("audit source held: no live dry run is noted for this machine; run there `{}`, then set live_dry_run = \"YYYY-MM-DD: what it showed\"", a.dry_run_command()));
            }
        }
        let p = Probe { installed_sha: some(&r, "program_sha256"), config_sha: some(&r, "config_sha256"), include_audit };
        let fleet_sha = spud_proto::digest::sha256_hex(&program).to_string();
        self.note(
            "probe",
            "done",
            obj([
                ("os", Value::from(format!("{} {}", r.get("os").unwrap_or_default(), r.get("os_version").unwrap_or_default()))),
                ("kernel", Value::from(r.get("kernel").unwrap_or_default())),
                ("arch", Value::from(arch)),
                ("libc", Value::from(r.get("libc").unwrap_or_default())),
                ("libc_needed", needed.map_or(Value::from("none (static)"), |(n, p)| Value::from(format!("glibc 2.{n}.{p}")))),
                ("clock_difference_seconds", Value::from(skew)),
                ("free_kb", Value::from(free_kb)),
                ("mem_available_kb", Value::from(mem_kb)),
                ("route_address", Value::from(route.as_str())),
                ("address_recorded", Value::from(recorded.is_none())),
                ("agent_installed", p.installed_sha.clone().map_or(Value::from("none"), Value::from)),
                ("agent_is_fleet_program", Value::from(p.installed_sha.as_deref() == Some(fleet_sha.as_str()))),
                ("agent_running", Value::from(r.get("pid").is_some_and(|p| p != "0"))),
                ("agent_running_sha256", r.get("running_sha256").map_or(Value::Null, Value::from)),
                ("auditd", Value::from(r.get("auditd").unwrap_or_default())),
                ("audit_log", Value::from(format!("{} in {}", r.get("audit_log_meta").unwrap_or_default(), r.get("audit_dir_meta").unwrap_or_default()))),
                ("audit_log_group", Value::from(r.get("audit_log_group").unwrap_or_default())),
                ("audit_source", Value::from(match (&m.audit, include_audit) {
                    (None, _) => "not configured",
                    (Some(_), true) => "included",
                    (Some(_), false) => "held",
                })),
                ("warnings", values(warnings)),
            ]),
        );
        Ok(p)
    }

    /// What `accept_address` would record, with the same checks. Writes nothing.
    pub fn accept_address_plan(&self, name: &str, address: &str) -> Result<Value> {
        let m = self.list.machine(name)?;
        ensure(address.parse::<std::net::IpAddr>().is_ok_and(|a| a.to_string() == address), "fleet_machine_address")?;
        ensure(m.address == address, "fleet_list_says_another_address")?;
        let path = self.list.fleet.state_dir.join("machines").join(&m.name).join("address.txt");
        let before = if std::fs::symlink_metadata(&path).is_err() {
            None
        } else {
            let b = spud_store::fs::read_private_file_bounded(&path, 128 * 1024, spud_store::fs::ModeRule::OwnerOnly)?;
            Some(String::from_utf8(b).map_err(|_| rej("fleet_state_encoding"))?.trim().to_owned())
        };
        Ok(obj([
            ("status", Value::from("plan")),
            ("execution", Value::from("none")),
            ("machine", Value::from(name)),
            ("previous", before.map_or(Value::Null, Value::from)),
            ("address", Value::from(address)),
        ]))
    }

    /// Accept a machine's new address on purpose (the fleet list must already say it).
    pub fn accept_address(&mut self, name: &str, address: &str) -> Result<Value> {
        let m = self.list.machine(name)?.clone();
        ensure(address.parse::<std::net::IpAddr>().is_ok_and(|a| a.to_string() == address), "fleet_machine_address")?;
        ensure(m.address == address, "fleet_list_says_another_address")?;
        let st = MachineState::open(self.list, &m.name)?;
        let before = st.read("address.txt")?.map(|t| t.trim().to_owned());
        st.write("address.txt", &format!("{address}\n"))?;
        let out = obj([
            ("status", Value::from("accepted")),
            ("machine", Value::from(name)),
            ("previous", before.map_or(Value::Null, Value::from)),
            ("address", Value::from(address)),
            ("note", Value::from("the gateway's address list still holds the old address; `fleet add` adds the new one")),
        ]);
        self.receipt("fleet_accept_address", name, &out, true)?;
        Ok(out)
    }

    // ---- announcements -------------------------------------------------------------------

    fn announce_commands(&self, m: &Machine, files: &[(String, String)], why: &str) -> Vec<String> {
        let mg = &self.list.manager;
        let state = mg.state.as_ref().map_or_else(|| "<manager state directory>".to_owned(), |p| p.to_string_lossy().into_owned());
        files
            .iter()
            .map(|(p, h)| {
                format!(
                    "sudo -u {} {} announce-change --state {state} --asset {} --path {p} --sha256 {h} --valid-seconds {ANNOUNCE_VALID_SECONDS} --reason \"spudctl {why} {}\"",
                    mg.account,
                    mg.program.display(),
                    m.site_id,
                    m.name
                )
            })
            .collect()
    }

    /// Tell the manager which watched files on this machine are about to be replaced,
    /// with the hash of their new content.
    fn announce(&mut self, m: &Machine, files: &[(String, String)], why: &str) -> Step<()> {
        if files.is_empty() {
            self.note("announce", "nothing_to_announce", Value::from("no file the agent watches is about to change"));
            return Ok(());
        }
        let cmds = self.announce_commands(m, files, why);
        let mg = &self.list.manager;
        let Some(state) = mg.state.clone() else {
            self.note("announce", "not_configured", obj([("would_run", values(cmds)), ("note", Value::from("no [manager] state: nothing is announced, and the file watch reports these changes as unannounced"))]));
            return Ok(());
        };
        if mg.announce == Announce::Print {
            if self.announced {
                self.note("announce", "announced_by_operator", values(cmds));
                return Ok(());
            }
            self.extra.push(("announce_commands", values(cmds)));
            return Err(step_err(
                "announce_first",
                format!("run the announce_commands on the manager's host, then repeat this command with --announced within {ANNOUNCE_VALID_SECONDS} s; nothing was replaced"),
            ));
        }
        let reason = format!("spudctl {why} {}", m.name);
        for (path, sha) in files {
            let s = self
                .base_script("announce", &[fr::ANNOUNCE])?
                .var("P_MGR_ACCOUNT", mg.account.as_str())?
                .var("P_MGR_PROGRAM", mg.program.to_string_lossy())?
                .var("P_MGR_STATE", state.to_string_lossy())?
                .var("P_ASSET", m.site_id.as_str())?
                .var("P_PATH", path.as_str())?
                .var("P_SHA", sha.as_str())?
                .num("P_VALID", ANNOUNCE_VALID_SECONDS)?
                .var("P_REASON", reason.as_str())?;
            let r = self.on_gateway(s, 60)?;
            if r.get("rc") != Some("0") {
                return Err(StepError { ran: "yes", ..step_err("announce_refused", format!("{path}: {}", r.text("err_b64", 1024).unwrap_or_default().trim())) });
            }
        }
        self.note("announce", "announced", values(cmds));
        Ok(())
    }

    // ---- add -----------------------------------------------------------------------------

    /// Run `add` for one machine.
    pub fn add(&mut self, name: &str) -> Result<Value> {
        let m = self.list.machine(name)?.clone();
        self.add_steps(&m, &ADD_STEPS, &mut AddCtx::default())
    }

    /// Run the given steps of `add` in order, the first failure ending the run, and
    /// write its receipt. `done` lists only the steps that completed; a step that failed
    /// after recording what it did (the enrolment) shows that in `steps`.
    fn add_steps(&mut self, m: &Machine, steps: &[&'static str], ctx: &mut AddCtx) -> Result<Value> {
        let name = m.name.as_str();
        let mut done: Vec<&str> = Vec::new();
        let mut failure = None;
        for &step in steps {
            if !self.root && ROOT_STEPS.contains(&step) {
                self.note(step, "planned_needs_root", Value::from(self.describe_step(m, step)));
                continue;
            }
            match self.add_step(m, step, ctx) {
                Ok(()) => done.push(step),
                Err(e) => {
                    failure = Some((step, e));
                    break;
                }
            }
        }
        let enrolled = self.log.iter().any(|n| n.get("step").and_then(Value::as_str) == Some("enrol"));
        let remaining: Vec<Value> = steps
            .iter()
            .skip_while(|s| failure.as_ref().is_none_or(|(f, _)| f != *s))
            .map(|s| Value::from(*s))
            .collect();
        let status = if failure.is_some() { "failed" } else if self.root { "added" } else { "rehearsed" };
        let far = self.far_side(failure.as_ref().map(|(s, e)| (*s, e)));
        let mut out = obj([
            ("status", Value::from(status)),
            ("machine", Value::from(name)),
            ("reached_with", Value::from(self.reacher.reach(m).describe())),
            ("device", ctx.device.clone().map_or(Value::Null, Value::from)),
            ("far_side", Value::from(far)),
            ("anything_ran", Value::from(self.ran_any.get())),
            ("steps", Value::from(std::mem::take(&mut self.log))),
            ("done", Value::from(done.iter().map(|s| Value::from(*s)).collect::<Vec<_>>())),
        ]);
        self.insert_extra(&mut out);
        if let Value::Object(o) = &mut out {
            if let Some((step, e)) = &failure {
                o.insert("failed".into(), Self::failure_value(step, e));
                o.insert("remaining".into(), Value::from(remaining));
                let undo = if enrolled {
                    format!("spudctl fleet remove --list LIST --machine {name} --revoke (the device was enrolled at the gateway: see steps)")
                } else {
                    format!("spudctl fleet remove --list LIST --machine {name} (add --revoke if the enrolment step was done)")
                };
                o.insert("undo".into(), Value::from(undo));
            }
            if !self.root {
                o.insert("needs_root".into(), Value::from(ROOT_STEPS.iter().map(|s| Value::from(*s)).collect::<Vec<_>>()));
            }
        }
        self.receipt("fleet_add", name, &out, failure.is_none())?;
        Ok(out)
    }

    fn receipt(&self, kind: &'static str, machine: &str, out: &Value, ok: bool) -> Result<()> {
        let store = ReceiptStore::open_or_create(&self.list.fleet.state_dir.join("receipts"))?;
        let bytes = spud_proto::canonical::to_string(out);
        let mut d = Draft::new(kind, spud_proto::digest::sha256_hex(bytes.as_bytes()));
        d.set("machine", Value::from(machine));
        d.set("status", out.get("status").cloned().unwrap_or(Value::Null));
        if let Some(f) = out.get("failed") {
            d.set("failed", f.clone());
        }
        if let Some(dv) = out.get("device") {
            d.set("device", dv.clone());
        }
        if !ok {
            d.result = spud_proto::types::ReceiptResult::Failed;
            d.reason = Some("fleet_step_failed");
        }
        #[allow(clippy::cast_precision_loss)]
        store.append(&d, pki::now_unix() as f64)?;
        Ok(())
    }

    fn add_step(&mut self, m: &Machine, step: &str, c: &mut AddCtx) -> Step<()> {
        match step {
            "probe" => {
                c.probe = self.probe(m)?;
                Ok(())
            }
            "preflight" => self.s_preflight(m, c),
            "gateway" => self.s_gateway_allow(m),
            "firewall" => self.s_firewall(m),
            "announce" => self.s_announce_add(m, c),
            "program" => self.s_program(m, c),
            "account" => {
                let r = self.on(m, self.agent_script(m, "account", fr::ACCOUNT)?, 60)?;
                self.note("account", r.need("account")?, Value::Null);
                Ok(())
            }
            "dirs" => {
                let r = self.on(m, self.agent_script(m, "dirs", fr::DIRS)?, 60)?;
                self.note("dirs", "done", obj([("etc", Value::from(r.need("etc")?)), ("pki", Value::from(r.need("pki")?)), ("state", Value::from(r.need("state")?))]));
                Ok(())
            }
            "key" => {
                let r = self.on(m, self.agent_script(m, "key", fr::KEY)?, 60)?;
                c.request_pem = Some(r.text("request_b64", 16 * 1024)?);
                self.note("key", r.need("key")?, obj([("key_meta", Value::from(r.need("key_meta")?)), ("left_the_machine", Value::from(false))]));
                Ok(())
            }
            "certificate" => self.s_certificate(m, c),
            "config" => self.s_config(m, c),
            "site" => self.s_site(m, c),
            "enrol" => self.s_enrol(m, c),
            "unit" => self.s_unit(m),
            "start" => self.s_start(m, c),
            "verify" => self.s_verify(m, c),
            _ => Err(step_err("fleet_step_unknown", step)),
        }
    }

    /// The gateway's side, read-only: its configuration is accepted, the running gateway
    /// is the installed program, and on the gateway's own machine a baseline of the shared folder.
    fn s_preflight(&mut self, m: &Machine, c: &mut AddCtx) -> Step<()> {
        let (g, rows, health) = self.gateway_status()?;
        if let (Some(run), Some(inst)) = (g.get("running_sha256"), g.get("program_sha256"))
            && run != inst
        {
            return Err(step_err(
                "gateway_runs_replaced_program",
                "the gateway still runs the program that was replaced on disk: restart spudguard-gateway.service first",
            ));
        }
        c.health_before = health;
        if self.shared(m) {
            let b = self.on(m, self.agent_script(m, "baseline", fr::BASELINE)?, 60)?;
            c.baseline = Some(b.need("baseline_sha256")?.to_owned());
        }
        self.note("preflight", "done", obj([("enrolled_devices", Value::from(rows.len())), ("gateway_runs_installed_program", Value::from(g.get("running_sha256").is_none_or(|r| Some(r) == g.get("program_sha256"))))]));
        Ok(())
    }

    /// The gateway unit's address list gains this machine's address; the gateway is
    /// restarted, and every device heard from in the last five minutes must be heard
    /// again, or the previous list goes back and the gateway is restarted on it.
    fn s_gateway_allow(&mut self, m: &Machine) -> Step<()> {
        let (g, rows, _) = self.gateway_status()?;
        let effective = allow_addresses(g.get("allow_effective").unwrap_or_default());
        if effective.contains(&m.address) {
            self.note("gateway", "unchanged", obj([("allowed", Value::from(effective.join(" ")))]));
            return Ok(());
        }
        let gw_now: i64 = g.get("now").and_then(|v| v.parse().ok()).unwrap_or_else(pki::now_unix);
        let recent: Vec<String> = rows.iter().filter(|r| r.status == "active" && r.last_contact.is_some_and(|t| t >= gw_now - RECENT_DEVICE_SECONDS)).map(|r| r.device.clone()).collect();
        let old = g.text("allow_b64", 8192).ok();
        let mut new = old.clone().unwrap_or_else(|| "[Service]\n".to_owned());
        if !new.ends_with('\n') {
            new.push('\n');
        }
        new.push_str(&format!("IPAddressAllow={}\n", m.address));
        let w = self.on_gateway(self.gateway_script("allow_write", fr::ALLOW_WRITE)?.blob("P_ALLOW_B64", new.as_bytes())?, 60)?;
        let kept = w.kept();
        let now_allowed = allow_addresses(w.get("allow_effective").unwrap_or_default());
        let restore = |f: &Self| -> Step<()> {
            let text = old.clone().unwrap_or_else(|| "[Service]\n".to_owned());
            f.on_gateway(f.gateway_script("allow_write", fr::ALLOW_WRITE)?.blob("P_ALLOW_B64", text.as_bytes())?, 60)?;
            f.on_gateway(f.gateway_restart_script()?, 120).map(|_| ())
        };
        if !(effective.iter().all(|a| now_allowed.contains(a)) && now_allowed.contains(&m.address)) {
            restore(self)?;
            return Err(step_err("gateway_allow_not_effective", now_allowed.join(" ")));
        }
        let rs = self.on_gateway(self.gateway_restart_script()?, 120)?;
        let asked: i64 = rs.need("asked_at")?.parse().unwrap_or(0);
        let end = Instant::now() + self.delivery_wait;
        loop {
            let (_, after, h) = self.gateway_status()?;
            let fresh = h.as_ref().and_then(|h| num(h, "generated_at")).is_some_and(|t| t >= asked as f64 - 1.0);
            let missing: Vec<&String> = recent.iter().filter(|d| Self::row(&after, d).is_none_or(|r| r.last_contact.is_none_or(|t| t < asked))).collect();
            if fresh && missing.is_empty() {
                break;
            }
            if Instant::now() >= end {
                let back = restore(self).is_ok();
                let what = if fresh { format!("{} enrolled device(s) were not accepted again", missing.len()) } else { "no fresh gateway health".to_owned() };
                return Err(step_err("gateway_devices_not_back", format!("{what}; the previous address list was put back and the gateway restarted on it: {back}")));
            }
            std::thread::sleep(self.poll);
        }
        self.note(
            "gateway",
            "done",
            obj([
                ("allowed", Value::from(now_allowed.join(" "))),
                ("restarted", Value::from(self.list.gateway.unit.as_str())),
                ("devices_accepted_again", Value::from(recent.len())),
                ("kept", values(kept)),
            ]),
        );
        Ok(())
    }

    fn gateway_restart_script(&self) -> Result<Script> {
        Script::new("restart", fr::RESTART).var("P_ROOT", if self.root { "1" } else { "0" })?.var("P_UNITNAME", self.list.gateway.unit.as_str())
    }

    fn firewall_vars(&self, s: Script, fw: &fl::Firewall, m: &Machine) -> Result<Script> {
        let (_, port) = self.gateway_addr();
        let v6 = m.address.contains(':');
        s.var("P_FW_KIND", match fw.kind {
            fl::FirewallKind::Nftables => "nftables",
            fl::FirewallKind::Iptables => "iptables",
        })?
        .var("P_FW_FAMILY", fw.family.as_str())?
        .var("P_FW_TABLE", fw.table.as_str())?
        .var("P_FW_CHAIN", fw.chain.as_str())?
        .var("P_FW_IPT", if v6 { "ip6tables" } else { "iptables" })?
        .var("P_FW_ADDRKW", if v6 { "ip6" } else { "ip" })?
        .var("P_FW_ADDR", m.address.as_str())?
        .num("P_FW_PORT", u64::from(port))
    }

    /// The gateway host's firewall: the one rule for this machine's address and the
    /// gateway's port, printed, and added only with `--apply-firewall`, the chain compared
    /// before and after (exactly that rule more, nothing else changed, or it is taken out).
    fn s_firewall(&mut self, m: &Machine) -> Step<()> {
        let (_, port) = self.gateway_addr();
        let Some(fw) = self.list.gateway.firewall.clone() else {
            let s = self.gateway_script("firewall_list", fr::FIREWALL_LIST)?.var("P_FW_KIND", "detect")?;
            let r = self.on_gateway(s, 60)?;
            let seen = r.get("nft_lines").is_some_and(|n| n != "0") || r.get("iptables_rules").is_some_and(|n| n != "0");
            if seen {
                self.note("firewall", "seen_not_named", Value::from(format!("the gateway's host has firewall rules: name its chain in [gateway] firewall so the rule for {} and port {port} is printed (and added with --apply-firewall)", m.address)));
            } else {
                self.note("firewall", "none", Value::from("no host firewall named and no rules loaded"));
            }
            return Ok(());
        };
        let command = checks::fw_rule_command(&fw, &m.address, port);
        let list = |f: &Self| -> Step<String> {
            let r = f.on_gateway(f.firewall_vars(f.gateway_script("firewall_list", fr::FIREWALL_LIST)?, &fw, m)?, 60)?;
            Ok(r.text("list_b64", 64 * 1024)?)
        };
        let before = list(self)?;
        if checks::fw_rule_present(&fw, &before, &m.address, port) {
            self.note("firewall", "unchanged", obj([("rule", Value::from(command))]));
            return Ok(());
        }
        if !self.apply_firewall {
            self.note("firewall", "printed_not_applied", obj([("rule", Value::from(command)), ("apply", Value::from("run it on the gateway's host, or repeat with --apply-firewall"))]));
            return Ok(());
        }
        let r = self.on_gateway(self.firewall_vars(self.gateway_script("firewall_add", fr::FIREWALL_ADD)?, &fw, m)?, 60)?;
        let after = r.text("list_b64", 64 * 1024)?;
        match checks::fw_diff(&fw, &before, &after, &m.address, port) {
            Ok(handle) => {
                self.note("firewall", "added", obj([("rule", Value::from(command)), ("handle", handle.map_or(Value::Null, Value::from)), ("chain_compared", Value::from(true))]));
                Ok(())
            }
            Err(diff) => {
                let handle = after.lines().filter(|l| checks::fw_rule_present(&fw, l, &m.address, port)).find_map(|l| l.split(" # handle ").nth(1)).map(|h| h.trim().to_owned());
                let undo = self.firewall_vars(self.gateway_script("firewall_undo", fr::FIREWALL_UNDO)?, &fw, m)?.var("P_FW_HANDLE", handle.unwrap_or_else(|| "none".to_owned()))?;
                let undone = self.on_gateway(undo, 60).is_ok();
                Err(StepError { ran: "yes", ..step_err("firewall_change_not_exact", format!("{diff}; the added rule was taken out again: {undone}")) })
            }
        }
    }

    /// Before `add` replaces the program or the configuration of an agent already there.
    fn s_announce_add(&mut self, m: &Machine, c: &mut AddCtx) -> Step<()> {
        let mut files = Vec::new();
        let sha = spud_proto::digest::sha256_hex(&self.program()?).to_string();
        if c.probe.installed_sha.as_deref().is_some_and(|x| x != sha) {
            files.push((self.layout.program.clone(), sha));
        }
        if let Some(old) = c.probe.config_sha.clone()
            && let Some((rec, _)) = self.authority()?.issued(&m.name)?
        {
            let new = spud_proto::digest::sha256_hex(self.config_text(m, &rec.key_sha256, c.probe.include_audit)?.as_bytes()).to_string();
            if new != old {
                files.push((self.layout.config.clone(), new));
            }
        }
        self.announce(m, &files, "fleet add")
    }

    fn s_program(&mut self, m: &Machine, c: &mut AddCtx) -> Step<()> {
        let program = self.program()?;
        let sha = spud_proto::digest::sha256_hex(&program).to_string();
        if c.probe.installed_sha.as_deref() == Some(sha.as_str()) {
            self.note("program", "unchanged", obj([("sha256", Value::from(sha))]));
            return Ok(());
        }
        let pieces = self.push(m, &program)?;
        let r = self.on(m, self.agent_script(m, "install_program", fr::INSTALL_PROGRAM)?.var("P_SHA", sha.as_str())?, 120)?;
        if r.get("program_sha256") != Some(sha.as_str()) {
            return Err(StepError { ran: "yes", ..step_err("program_hash_differs", "after install") });
        }
        self.note(
            "program",
            r.need("program")?,
            obj([("sha256", Value::from(sha)), ("pieces", Value::from(pieces)), ("previous_kept", r.get("previous").map_or(Value::Null, Value::from))]),
        );
        Ok(())
    }

    /// Push the program in pieces of `chunk_bytes`, each with its offset and hash.
    fn push(&self, m: &Machine, program: &[u8]) -> Step<usize> {
        let mut offset = 0usize;
        let mut n = 0;
        for piece in program.chunks(m.chunk_bytes) {
            let sha = spud_proto::digest::sha256_hex(piece).to_string();
            let s = self.agent_script(m, "push", fr::PUSH)?.num("P_OFFSET", offset as u64)?.blob("P_BLOB", piece)?.var("P_PIECE_SHA", sha)?;
            let r = self.on(m, s, 120)?;
            offset += piece.len();
            n += 1;
            if r.get("size") != Some(offset.to_string().as_str()) {
                return Err(StepError { ran: "yes", ..step_err("part_size_differs", format!("at {offset}")) });
            }
        }
        Ok(n)
    }

    fn s_certificate(&mut self, m: &Machine, c: &mut AddCtx) -> Step<()> {
        let a = self.authority()?;
        let req = c.request_pem.clone().ok_or(step_err("request_missing", "key step"))?;
        let issued = a.issue(&m.name, Kind::Device, None, &req, pki::now_unix(), true)?;
        let device = issued.record.key_sha256.clone();
        let s = self
            .agent_script(m, "certs", fr::CERTS)?
            .blob("P_CA_B64", a.ca_pem.as_bytes())?
            .blob("P_CERT_B64", issued.pem.as_bytes())?
            .var("P_DEVICE", device.as_str())?;
        let r = self.on(m, s, 60)?;
        self.note(
            "certificate",
            issued.action,
            obj([("device", Value::from(device.as_str())), ("cert", Value::from(r.need("cert")?)), ("not_after", Value::from(issued.record.not_after)), ("kept", values(r.kept()))]),
        );
        c.device = Some(device);
        c.fingerprint = Some(issued.record.fingerprint);
        Ok(())
    }

    /// The configuration: checked here by the agent's parser, then on the machine by the
    /// agent itself (as its account) before it replaces the one there.
    fn s_config(&mut self, m: &Machine, c: &mut AddCtx) -> Step<()> {
        let device = c.device.clone().ok_or(step_err("device_missing", "certificate step"))?;
        let st = MachineState::open(self.list, &m.name)?;
        st.policy(m, true)?;
        let ids = st.ids()?;
        let text = self.config_text(m, &device, c.probe.include_audit)?;
        let id = |k: &str| ids.get(k).cloned().unwrap_or_default();
        let s = self
            .agent_joined(m, "config", &[fr::CONFIG_GATE, fr::CONFIG])?
            .var("P_CHECK_WITH", self.layout.program.as_str())?
            .blob("P_CONFIG_B64", text.as_bytes())?
            .var("P_ASSET", m.asset.as_str())?
            .var("P_ID_DETECTOR", id("detector_device"))?
            .var("P_ID_ENROLLMENT", id("enrollment"))?
            .var("P_ID_BOOT", id("boot"))?
            .var("P_ID_TARGET", id("target"))?
            .var("P_ID_VANTAGE", id("vantage"))?;
        let r = self.on(m, s, 120)?;
        let line = r.text("line_b64", 1024)?;
        let request = r.text("request_json_b64", 64 * 1024)?;
        let fields = enrol_line(&line)?;
        if fields.get("device") != Some(&device) {
            return Err(StepError { ran: "yes", ..step_err("request_device_differs", "the request's device is not the certificate's key") });
        }
        st.write("request.json", &request)?;
        st.write("agent-line.txt", &format!("{}\n", line.trim()))?;
        c.request_json = Some(request);
        self.note(
            "config",
            r.need("config")?,
            obj([
                ("check", Value::from(r.need("config_check")?)),
                ("agent_line", Value::from(line.trim())),
                ("audit_source", Value::from(m.audit.is_some() && c.probe.include_audit)),
                ("kept", values(r.kept())),
            ]),
        );
        Ok(())
    }

    /// Name the device in the site file; with root, restart the manager and confirm.
    fn s_site(&mut self, m: &Machine, c: &mut AddCtx) -> Step<()> {
        let device = c.device.clone().ok_or(step_err("device_missing", "certificate step"))?;
        let site = site_edit::read_site(&self.list.manager.site)?;
        let named = site_edit::device_list(&site.text)?;
        if let Some((_, aid, nm)) = named.iter().find(|(d, _, _)| *d == device) {
            if *aid == m.site_id && *nm == m.site_name {
                self.note("site", "unchanged", obj([("device", Value::from(device.as_str()))]));
                return Ok(());
            }
            return Err(step_err("site_names_device_otherwise", format!("agent_id {aid}, name {nm}")));
        }
        let change = site_edit::device_add(&site.text, &device, &m.site_id, &m.site_name)?;
        let candidate = change.apply(&site.text)?;
        if let Err(e) = site_edit::validate(&candidate) {
            return Err(step_err(e.code(), site_edit::validation_detail(&candidate).unwrap_or_default()));
        }
        let copy = site_edit::replace_keeping_copy(&site, &candidate, &format!("add-device-{}", m.name), pki::now_unix())?;
        let mut expect: Vec<String> = site_edit::device_list(&candidate)?.into_iter().map(|(_, a, _)| a).collect();
        expect.sort();
        if !self.root {
            self.note("site", "done", obj([("change", Value::from(change.render())), ("dated_copy", Value::from(copy.to_string_lossy().into_owned())), ("manager_restart", Value::from("planned_needs_root"))]));
            return Ok(());
        }
        if let Err(e) = self.restart_manager(&expect) {
            let _ = site_edit::restore(&self.list.manager.site, &site.text, pki::now_unix());
            let back = self.restart_manager(&[]).is_ok();
            return Err(step_err(&e.code, format!("{}; previous site file put back, manager settled again: {back}", e.detail)));
        }
        self.note("site", "done", obj([("change", Value::from(change.render())), ("dated_copy", Value::from(copy.to_string_lossy().into_owned())), ("manager_named", Value::from(expect.join(" ")))]));
        Ok(())
    }

    /// Restart the manager (local) and wait for two fresh health records with every
    /// input following and, when `expect` is not empty, exactly those devices named.
    fn restart_manager(&self, expect: &[String]) -> Step<()> {
        let gm = self.list.machine(&self.list.gateway.host)?;
        let r = self.on(gm, Script::new("restart", fr::RESTART).var("P_ROOT", "1")?.var("P_UNITNAME", self.list.manager.unit.as_str())?, 120)?;
        let asked: f64 = r.need("asked_at")?.parse().unwrap_or(0.0);
        let end = Instant::now() + self.manager_wait;
        let mut seen: Vec<f64> = Vec::new();
        while Instant::now() < end {
            if let Some(b) = manager_health(&self.list.manager.health)
                && let Some(h) = json(&b)
                && let Some(t) = num(&h, "generated_at")
                && t > asked + 3.0
            {
                let feeds_ok = h.get("feeds").and_then(serde_json::Value::as_object).is_some_and(|f| {
                    // The DNS summary is context only: stale or missing, it never means the manager did not settle.
                    f.contains_key("agents")
                        && f.iter()
                            .filter(|(k, _)| k.as_str() != "dns")
                            .all(|(_, v)| v.get("state").and_then(serde_json::Value::as_str) == Some("following"))
                });
                let mut named: Vec<String> = h
                    .pointer("/agent_devices/named")
                    .and_then(serde_json::Value::as_array)
                    .map(|a| a.iter().filter_map(|n| n.get("agent_id").map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_owned))).collect())
                    .unwrap_or_default();
                named.sort();
                if feeds_ok && (expect.is_empty() || named == expect) && seen.last().is_none_or(|l| t > *l) {
                    seen.push(t);
                    if seen.len() >= 2 {
                        return Ok(());
                    }
                }
            }
            std::thread::sleep(self.poll.min(Duration::from_secs(4)));
        }
        Err(step_err("manager_did_not_settle", "two fresh health records with every input following and the devices named were not seen in time"))
    }

    /// Enrol at the gateway: the gateway's line and the agent's line are compared here,
    /// field by field, and against what the fleet list says this machine is.
    fn enrol(&mut self, m: &Machine, request_json: Option<&str>) -> Step<Value> {
        let st = MachineState::open(self.list, &m.name)?;
        let request = match request_json {
            Some(r) => r.to_owned(),
            None => st.read("request.json")?.ok_or(step_err("request_missing", "run `fleet add` through the config step first"))?,
        };
        let req: serde_json::Value = serde_json::from_str(&request).map_err(|_| step_err("request_shape", ""))?;
        let device = req.get("device").and_then(serde_json::Value::as_str).ok_or(step_err("request_shape", "device"))?.to_owned();
        let agent_line = st.read("agent-line.txt")?.ok_or(step_err("request_missing", "agent line"))?;
        let a = self.authority()?;
        let (rec, _) = a.issued(&m.name)?.ok_or(step_err("pki_not_issued", m.name.as_str()))?;
        let mut expected = BTreeMap::new();
        expected.insert("device".to_owned(), rec.key_sha256.clone());
        expected.insert("asset".to_owned(), m.asset.clone());
        expected.insert("epoch".to_owned(), fl::EPOCH.to_string());
        expected.insert("generation".to_owned(), fl::PIN_GENERATION.to_string());
        expected.insert("policy".to_owned(), st.policy(m, false)?);
        expected.insert("fingerprint".to_owned(), rec.fingerprint.clone());
        let (_, rows, _) = self.gateway_status()?;
        if let Some(row) = Self::row(&rows, &device) {
            if row.status == "active" {
                return Ok(obj([("outcome", Value::from("unchanged")), ("note", Value::from("already enrolled and active"))]));
            }
            return Err(step_err("device_revoked_at_gateway", "a revoked id cannot be enrolled again: `fleet remove --purge`, then `fleet add` makes a new key"));
        }
        let ens = |confirm: &str| -> Result<Script> {
            self.gateway_script("enrol", fr::ENROL)?.var("P_DEVICE", device.as_str())?.blob("P_REQUEST_B64", request.as_bytes())?.var("P_CONFIRM", confirm)
        };
        let first = self.on_gateway(ens("none")?, 120)?;
        let out = first.text("out_b64", 4096)?;
        let err = first.text("err_b64", 1024)?;
        if first.get("rc") == Some("0") || !err.contains("confirm_required") {
            return Err(step_err("gateway_refused_request", err.trim().chars().take(200).collect::<String>()));
        }
        let gw_line = out.lines().next().unwrap_or_default().to_owned();
        let (ga, aa) = (enrol_line(&gw_line)?, enrol_line(&agent_line)?);
        let side_by_side = obj([("agent", Value::from(agent_line.trim())), ("gateway", Value::from(gw_line.as_str()))]);
        if ga != aa {
            let diff: Vec<Value> = ga
                .iter()
                .filter(|(k, v)| aa.get(*k) != Some(*v))
                .map(|(k, v)| Value::from(format!("{k}: gateway {v}, agent {}", aa.get(k).map_or("-", String::as_str))))
                .collect();
            return Err(step_err("enrol_lines_differ", spud_proto::canonical::to_string(&Value::from(diff))));
        }
        if ga != expected {
            let diff: Vec<String> =
                expected.iter().filter(|(k, v)| ga.get(*k) != Some(*v)).map(|(k, v)| format!("{k}: line {}, fleet list {v}", ga.get(k).map_or("-", String::as_str))).collect();
            return Err(step_err("enrol_line_not_this_machine", diff.join("; ")));
        }
        let second = self.on_gateway(ens(&device)?, 120)?;
        let out2 = second.text("out_b64", 4096)?;
        let want = format!("enrolled device={device} applied=yes");
        if second.get("rc") != Some("0") || !out2.lines().any(|l| l.trim() == want) {
            return Err(step_err("enrol_not_applied", out2.trim().chars().take(200).collect::<String>()));
        }
        Ok(obj([("outcome", Value::from("enrolled")), ("compared", side_by_side), ("fields_equal", Value::from(6)), ("applied", Value::from(true))]))
    }

    /// Enrol at the gateway. On the gateway's own machine the shared folder is checked
    /// against the preflight baseline first (the steps before touched nothing there but
    /// the agent's own files), and a new baseline is taken right after: enrolment itself
    /// writes the gateway's registry there, and `start` must still find nothing else changed.
    fn s_enrol(&mut self, m: &Machine, c: &mut AddCtx) -> Step<()> {
        let shared = self.shared(m);
        if shared && let Some(before) = &c.baseline {
            let b = self.on(m, self.agent_script(m, "baseline", fr::BASELINE)?, 60)?;
            if b.need("baseline_sha256")? != before {
                return Err(step_err(
                    "shared_directory_changed",
                    "the steps before enrolment changed owner, mode or content under the gateway's configuration directory; nothing was enrolled",
                ));
            }
        }
        let v = self.enrol(m, c.request_json.as_deref())?;
        // The gateway has the device now: the receipt says so before anything else can fail.
        let outcome = v.get("outcome").and_then(Value::as_str).unwrap_or("done").to_owned();
        self.note("enrol", &outcome, v);
        if shared && c.baseline.is_some() {
            let after = self.on(m, self.agent_script(m, "baseline", fr::BASELINE)?, 60).and_then(|b| Ok(b.need("baseline_sha256")?.to_owned()));
            match after {
                Ok(sha) => c.baseline = Some(sha),
                Err(e) => {
                    // The preflight baseline no longer holds after enrolment: `start` must not use it.
                    c.baseline = None;
                    let detail = format!("the device was enrolled at the gateway, but the shared folder could not be baselined again ({}: {}); nothing was started", e.code, e.detail);
                    return Err(StepError { ran: "yes", detail, ..e });
                }
            }
        }
        Ok(())
    }

    fn s_unit(&mut self, m: &Machine) -> Step<()> {
        let unit = self.unit_text()?;
        let drop = m.dropins();
        let b64 = |n: &str| -> String {
            use base64::Engine;
            drop.get(n).map_or_else(|| "none".to_owned(), |t| base64::engine::general_purpose::STANDARD.encode(t))
        };
        let s = self.agent_script(m, "unit", fr::UNIT)?.blob("P_UNIT_B64", unit.as_bytes())?.var("P_D10_B64", b64("10-groups.conf"))?.var("P_D20_B64", b64("20-limits.conf"))?;
        let r = self.on(m, s, 120)?;
        let show = show_props(&r.text("show_b64", 8192)?);
        let (ceiling, limits) = m.limits();
        let want_max = limits.map_or_else(|| unit_limit(&unit, "MemoryMax").unwrap_or_default(), |(_, mx, _)| mx.to_string());
        let want_cpu = limits.map_or_else(|| unit_limit(&unit, "CPUQuota").and_then(|q| quota_usec(&q)).unwrap_or_default(), |(_, _, c)| format!("{}ms", c * 10));
        let mut bad = Vec::new();
        if show.get("User").map(String::as_str) != Some(self.layout.account.as_str()) {
            bad.push("User");
        }
        if show.get("MemoryMax") != Some(&want_max) {
            bad.push("MemoryMax");
        }
        if show.get("CPUQuotaPerSecUSec") != Some(&want_cpu) {
            bad.push("CPUQuotaPerSecUSec");
        }
        let groups: Vec<&str> = show.get("SupplementaryGroups").map(|g| g.split_whitespace().collect()).unwrap_or_default();
        if !m.unit_groups().iter().all(|g| groups.contains(&g.as_str())) {
            bad.push("SupplementaryGroups");
        }
        let mut paths: Vec<String> = show.get("DropInPaths").map(|p| p.split_whitespace().map(str::to_owned).collect()).unwrap_or_default();
        paths.sort();
        let mut want_paths: Vec<String> = drop.keys().map(|n| format!("{}/{n}", self.layout.dropins)).collect();
        want_paths.sort();
        if paths != want_paths {
            bad.push("DropInPaths");
        }
        if !bad.is_empty() {
            return Err(step_err("unit_settings_differ", format!("{} (nothing started)", bad.join(" "))));
        }
        self.note("unit", r.need("unit")?, obj([("memory_max", Value::from(want_max)), ("memory_ceiling", Value::from(ceiling)), ("cpu_quota", Value::from(want_cpu))]));
        Ok(())
    }


    /// Start the agent; when it already runs, restart it only when it needs it.
    fn s_start(&mut self, m: &Machine, c: &mut AddCtx) -> Step<()> {
        c.started_at = Some(pki::now_unix());
        let d = self.on(m, self.agent_script(m, "restart_decide", fr::RESTART_DECIDE)?, 60)?;
        let reasons = d.get("reasons").unwrap_or_default().trim().to_owned();
        let outcome = if d.get("pid") == Some("0") {
            let r = self.on(m, self.agent_script(m, "start", fr::START)?, 150)?;
            if r.get("active") != Some("active") {
                return Err(StepError { ran: "yes", ..step_err("agent_not_active", r.get("active").unwrap_or("?")) });
            }
            r.need("start")?.to_owned()
        } else if d.get("needed") == Some("yes") {
            let r = self.on(m, self.agent_script(m, "restart", fr::RESTART)?, 120)?;
            if r.get("active") != Some("active") {
                return Err(StepError { ran: "yes", ..step_err("agent_not_active", r.get("active").unwrap_or("?")) });
            }
            "restarted".to_owned()
        } else {
            "running_current_left_alone".to_owned()
        };
        if let Some(before) = &c.baseline {
            let b = self.on(m, self.agent_script(m, "baseline", fr::BASELINE)?, 60)?;
            if b.need("baseline_sha256")? != before {
                let _ = self.on(m, self.agent_script(m, "stop", fr::STOP)?, 90);
                return Err(StepError { ran: "yes", ..step_err("shared_directory_changed", "starting the agent changed owner, mode or content under the gateway's configuration directory; the agent was stopped") });
            }
        }
        self.note("start", &outcome, obj([("reasons", Value::from(reasons))]));
        Ok(())
    }

    fn s_verify(&mut self, m: &Machine, c: &mut AddCtx) -> Step<()> {
        let device = c.device.clone().ok_or(step_err("device_missing", ""))?;
        if !self.root {
            self.note("verify", "planned_needs_running_agent", Value::from("resources need the unit (root); delivery: run `fleet status` once the agent runs"));
            return Ok(());
        }
        let s = self.agent_script(m, "verify", fr::VERIFY)?.var("P_SETTLE", self.list.fleet.settle_seconds.to_string())?;
        let r = self.on(m, s, self.list.fleet.settle_seconds + 90)?;
        let show = show_props(&r.text("show_b64", 4096)?);
        let (ceiling, _) = m.limits();
        let mem: Option<u64> = show.get("MemoryCurrent").and_then(|v| v.parse().ok());
        let unit_sha = spud_proto::digest::sha256_hex(self.unit_text()?.as_bytes()).to_string();
        let a = &self.layout.account;
        let mut bad = Vec::new();
        let mut want = |ok: bool, what: &'static str| {
            if !ok {
                bad.push(what);
            }
        };
        want(show.get("ActiveState").map(String::as_str) == Some("active"), "active");
        want(show.get("NRestarts").map(String::as_str) == Some("0"), "no restarts");
        want(mem.is_some_and(|v| v < ceiling), "memory under the ceiling");
        want(r.get("listeners") == Some("0"), "no listener");
        want(r.get("key_meta") == Some(format!("{a}:{a} 600").as_str()), "key owner and mode");
        want(r.get("config_meta") == Some("root:root 644"), "config owner and mode");
        want(r.get("state_meta") == Some(format!("{a}:{a} 700").as_str()), "state owner and mode");
        want(r.get("unit_sha256") == Some(unit_sha.as_str()), "unit file is the shipped one");
        if m.journal.is_some() {
            want(r.get("unit_processes").is_some_and(|p| p.split_whitespace().any(|x| x == "journalctl")), "journal helper inside the unit");
        }
        let row = self.wait_delivery(&device, c.started_at.unwrap_or(0));
        if !bad.is_empty() {
            return Err(step_err("verification_failed", bad.join(", ")));
        }
        let row = row?;
        self.note(
            "verify",
            "done",
            obj([
                ("memory_current", mem.map_or(Value::Null, Value::from)),
                ("memory_peak", show.get("MemoryPeak").map_or(Value::Null, |v| Value::from(v.as_str()))),
                ("memory_ceiling", Value::from(ceiling)),
                ("cpu_usage_nsec", show.get("CPUUsageNSec").map_or(Value::Null, |v| Value::from(v.as_str()))),
                ("last_contact", row.last_contact.map_or(Value::Null, Value::from)),
            ]),
        );
        Ok(())
    }


    fn describe_step(&self, m: &Machine, step: &str) -> String {
        let l = &self.layout;
        let (_, port) = self.gateway_addr();
        match step {
            "probe" => format!(
                "read-only on the machine: operating system and version, processor against the program, C library against what the program needs, free disk and memory, its clock against this one (stop beyond {} s), the address it reaches the gateway from (asked of the kernel, nothing sent; recorded on the first run, and another one later stops the run until `fleet accept-address`), the agent there and its running build, the audit daemon and who may read its log",
                fl::MAX_CLOCK_SKEW_SECONDS
            ),
            "preflight" => "read-only at the gateway: its configuration accepted by `gateway-devices`, the running gateway is the installed program; on the gateway's machine a baseline of the shared configuration folder".to_owned(),
            "gateway" => format!(
                "gateway address drop-in {} gains IPAddressAllow={} (old copy kept in {}), daemon-reload, restart {}, every device heard from in the last {RECENT_DEVICE_SECONDS} s must be heard again, else the old list goes back and the gateway restarts on it",
                self.list.gateway.allow_dropin.display(),
                m.address,
                l.keep,
                self.list.gateway.unit
            ),
            "firewall" => match &self.list.gateway.firewall {
                Some(fw) => format!(
                    "host firewall of the gateway's machine: `{}` (this address and port {port} only, never a range, no other rule touched); printed, added only with --apply-firewall, the chain listed before and after and the rule taken out again unless exactly it was added",
                    checks::fw_rule_command(fw, &m.address, port)
                ),
                None => format!("no host firewall named in [gateway] firewall: the gateway's host is checked for loaded rules, and if it has some the run says to name the chain (the rule would be for {} and port {port})", m.address),
            },
            "announce" => match (&self.list.manager.state, &self.list.manager.announce) {
                (None, _) => "nothing announced: no [manager] state (the file watch reports the changes unannounced)".to_owned(),
                (Some(_), Announce::Print) => format!(
                    "when an agent is already there: the program and configuration about to be replaced, each with its new hash, printed as `spudd announce-change` commands for the manager's host; the run stops until it is repeated with --announced (within {ANNOUNCE_VALID_SECONDS} s)"
                ),
                (Some(_), Announce::Run) => "when an agent is already there: `spudd announce-change` for the program and configuration about to be replaced, each with its new hash, run here as the manager's account".to_owned(),
            },
            "program" => format!(
                "push {} in {} byte pieces (offset and SHA-256 of each checked there) to {}/spud-agent.part, check the whole SHA-256, check it runs, install {} 0755 root (old one kept in {})",
                self.list.fleet.agent_program.display(),
                m.chunk_bytes,
                l.tool,
                l.program,
                l.keep
            ),
            "account" => format!("system account {} (no home, no login)", l.account),
            "dirs" => format!("{} and {} root 0755 ({}), {} {} 0700", l.etc, l.pki, if self.shared(m) { "checked only: shared with the gateway" } else { "created or corrected" }, l.state, l.account),
            "key" => format!("Ed25519 key {} ({} 0600) made on the machine, never sent; certificate request returned", l.key, l.account),
            "certificate" => format!("device certificate signed here (client use, {} days), {} and {} root 0644, chain and key checked there", pki::LEAF_VALIDITY_DAYS, l.cert, l.ca),
            "config" => format!(
                "the new configuration staged in {}/check, checked there by the agent (`--supervise --check` as {}); only if it accepts does it replace {} (root 0644, old one kept in {}); then the enrolment request for every source kind",
                l.tool, l.account, l.config, l.keep
            ),
            "site" => format!("site file {} names the device (agent_id {}, name {}), dated copy, manager restarted and checked; put back on failure", self.list.manager.site.display(), m.site_id, m.site_name),
            "enrol" => "the gateway's line and the agent's line compared here (six fields, and against the fleet list), then enrolled; nothing is typed; on the gateway's machine the shared configuration folder is checked against the preflight baseline before, and its baseline taken again after (enrolment writes the gateway's registry there)".to_owned(),
            "unit" => format!("{} (the shipped unit, unchanged) and drop-ins {:?}; effective settings checked before any start", l.unit, m.dropins().keys().collect::<Vec<_>>()),
            "start" => format!("systemctl start {} (not enabled at boot); when it already runs, restarted only if its program or a settings file changed since it started", l.unit_name),
            "verify" => format!("after {} s: active, no restarts, memory under {} bytes, no listener, owners and modes, delivery seen at the gateway", self.list.fleet.settle_seconds, m.limits().0),
            _ => String::new(),
        }
    }

    fn describe_upgrade_step(&self, m: &Machine, step: &str) -> String {
        let l = &self.layout;
        match step {
            "probe" => self.describe_step(m, "probe"),
            "gateway_check" => "read-only at the gateway: the device is enrolled and active".to_owned(),
            "check" => format!(
                "when the program or the configuration changes: the program pushed in pieces to {}/spud-agent.part (hash and `--help` checked), the configuration staged in {}/check, and `--supervise --check` of that configuration by the program that will run it, as {}; a refusal stops here with the agent's code, nothing replaced, nothing restarted",
                l.tool, l.tool, l.account
            ),
            "announce" => self.describe_step(m, "announce"),
            "replace" => format!("the program and configuration that change are put in place; the old ones are kept in {} (never next to them)", l.keep),
            "restart" => "restart only when needed: the running program is not the installed one, or a settings file (configuration, certificate, authority copy, key, unit, drop-in) is newer than the process; a current agent is left alone and the run says so (needs root; planned in a rehearsal)".to_owned(),
            "delivery" => format!("the gateway must hear from the device within {} s of the restart, or the kept program and configuration go back and the agent restarts again (`rolled_back`)", self.delivery_wait.as_secs()),
            _ => String::new(),
        }
    }

    fn source_lines(m: &Machine) -> Vec<Value> {
        let mut out = Vec::new();
        if m.journal.is_some() {
            out.push(Value::from("journal: native_journal (no dry-run note needed)"));
        }
        if m.files.is_some() {
            out.push(Value::from("files: fim_extended (no dry-run note needed)"));
        }
        for t in &m.tails {
            out.push(Value::from(format!("{}: tail {}", t.id, t.path)));
        }
        if let Some(a) = &m.audit {
            out.push(Value::from(match &a.live_dry_run {
                Some(n) if a.has_dry_run_note() => format!("audit: {} {} (live dry run noted: {n})", a.kind, a.path),
                _ => format!("audit: {} {} HELD until a live dry run there is noted (live_dry_run = \"YYYY-MM-DD: ...\"), unless the agent there already reads it; dry run: `{}`", a.kind, a.path, a.dry_run_command()),
            }));
        }
        out
    }

    // ---- plan ----------------------------------------------------------------------------

    /// Everything `add` and `upgrade` would do on each machine. Contacts nothing, changes nothing.
    pub fn plan(&self, only: Option<&str>) -> Result<Value> {
        let a = self.authority().ok();
        let site = site_edit::read_site(&self.list.manager.site).ok();
        let mut rows = Vec::new();
        for m in self.list.machines.iter().filter(|m| only.is_none_or(|o| o == m.name)) {
            let issued = a.as_ref().and_then(|a| a.issued(&m.name).ok().flatten());
            let site_change = match (&issued, &site) {
                (Some((rec, _)), Some(s)) => match site_edit::device_add(&s.text, &rec.key_sha256, &m.site_id, &m.site_name) {
                    Ok(c) => Value::from(c.render()),
                    Err(e) => Value::from(format!("no change: {}", e.code())),
                },
                _ => Value::from(format!("[feeds.agents.devices.\"<device id, known once the certificate is issued>\"] agent_id = \"{}\" name = \"{}\"", m.site_id, m.site_name)),
            };
            let steps: Vec<Value> = ADD_STEPS
                .iter()
                .map(|s| obj([("step", Value::from(*s)), ("needs_root", Value::from(ROOT_STEPS.contains(s) || *s == "verify")), ("does", Value::from(self.describe_step(m, s)))]))
                .collect();
            let upgrade: Vec<Value> = UPGRADE_STEPS
                .iter()
                .map(|s| obj([("step", Value::from(*s)), ("needs_root", Value::from(matches!(*s, "restart" | "delivery"))), ("does", Value::from(self.describe_upgrade_step(m, s)))]))
                .collect();
            let device = issued.as_ref().map(|(r, _)| r.key_sha256.clone()).unwrap_or_else(|| "<device id>".to_owned());
            let audit_noted = m.audit.as_ref().is_some_and(fl::AuditSource::has_dry_run_note);
            let config = fl::agent_config(self.list, m, &self.layout, &device, "<policy label>", "<gateway pin>", audit_noted);
            let (_, port) = self.gateway_addr();
            let files = [(self.layout.program.clone(), "<sha256 of the fleet's program>".to_owned()), (self.layout.config.clone(), "<sha256 of the new configuration>".to_owned())];
            rows.push(obj([
                ("machine", Value::from(m.name.as_str())),
                ("reached_with", Value::from(self.reacher.reach(m).describe())),
                ("role", Value::from(format!("{:?}", m.role).to_lowercase())),
                ("steps", Value::from(steps)),
                ("upgrade_steps", Value::from(upgrade)),
                ("sources", Value::from(Self::source_lines(m))),
                ("agent_config", Value::from(config)),
                ("dropins", Value::from(m.dropins().into_iter().map(|(k, v)| Value::from(format!("{k}: {v}"))).collect::<Vec<_>>())),
                ("site_change", site_change),
                ("gateway_allow", Value::from(format!("IPAddressAllow={}", m.address))),
                ("firewall_rule", self.list.gateway.firewall.as_ref().map_or(Value::from("no host firewall named"), |fw| Value::from(checks::fw_rule_command(fw, &m.address, port)))),
                ("announce_commands", values(self.announce_commands(m, &files, "fleet upgrade"))),
                ("enrol_sources", Value::from(fl::ENROL_SOURCES.iter().map(|(k, v)| Value::from(format!("{k}={v}"))).collect::<Vec<_>>())),
                ("tool_folder", Value::from(format!("{} (staging), {} (old copies)", self.layout.tool, self.layout.keep))),
                ("files_remove_deletes", Value::from(self.layout.own_files().into_iter().map(Value::from).collect::<Vec<_>>())),
            ]));
        }
        Ok(obj([("status", Value::from("plan")), ("execution", Value::from("none")), ("machines", Value::from(rows))]))
    }

    // ---- status --------------------------------------------------------------------------

    /// What an operator needs after a change, per machine: the installed and the running
    /// build, whether it delivered since its last start, its failing sources (as the
    /// manager last heard them), how long since its last delivery, and its certificate.
    pub fn status(&self, only: Option<&str>) -> Result<Value> {
        let a = self.authority().ok();
        let want_sha = self.program().ok().map(|p| spud_proto::digest::sha256_hex(&p).to_string());
        let gw = self.gateway_status();
        let manager = manager_health(&self.list.manager.health).and_then(|b| json(&b));
        let now = pki::now_unix();
        let mut rows = Vec::new();
        for m in self.list.machines.iter().filter(|m| only.is_none_or(|o| o == m.name)) {
            let rec = a.as_ref().and_then(|a| a.issued(&m.name).ok().flatten()).map(|(r, _)| r);
            let row = match (&gw, &rec) {
                (Ok((_, rows, _)), Some(r)) => Self::row(rows, &r.key_sha256).cloned(),
                _ => None,
            };
            let agent = self.agent_script(m, "agent_status", fr::AGENT_STATUS).ok().and_then(|s| s.run(self.reacher.reach(m).as_ref(), Duration::from_secs(60)).ok());
            let show = agent.as_ref().and_then(|r| r.text("show_b64", 4096).ok()).map(|t| show_props(&t)).unwrap_or_default();
            let sha = agent.as_ref().and_then(|r| some(r, "program_sha256"));
            let running = agent.as_ref().and_then(|r| some(r, "running_sha256"));
            // The process start by this machine's clock: the far side's start, less its clock's lead.
            let start = agent.as_ref().and_then(|r| {
                let s: i64 = r.get("process_start")?.parse().ok()?;
                let far_now: i64 = r.get("now")?.parse().ok()?;
                Some(s - (far_now - now))
            });
            let last = row.as_ref().and_then(|r| r.last_contact).filter(|t| *t > 0);
            let failing = manager.as_ref().and_then(|h| {
                h.pointer("/agent_devices/named")?.as_array()?.iter().find(|n| n.get("agent_id").and_then(serde_json::Value::as_str) == Some(m.site_id.as_str())).cloned()
            });
            let failing_sources = match &failing {
                None => Value::from("unknown: the manager's health record is not readable here or does not name this machine"),
                Some(n) if n.pointer("/health/seen") != Some(&serde_json::Value::Bool(true)) => Value::from("unknown: no health record from the agent yet"),
                Some(n) => Value::from(
                    n.pointer("/health/failing_sources")
                        .and_then(serde_json::Value::as_array)
                        .map(|a| a.iter().filter_map(|p| Some(format!("{}={}", p.get(0)?.as_str()?, p.get(1)?.as_str()?))).map(Value::from).collect::<Vec<_>>())
                        .unwrap_or_default(),
                ),
            };
            let days_left = rec.as_ref().map(|r| (r.not_after - now).div_euclid(86_400));
            rows.push(obj([
                ("machine", Value::from(m.name.as_str())),
                ("reachable", Value::from(agent.as_ref().is_some_and(|r| r.ok("agent_status")))),
                ("running", show.get("ActiveState").map_or_else(|| Value::from(if start.is_some() { "running" } else { "unknown" }), |v| Value::from(v.as_str()))),
                ("restarts", show.get("NRestarts").map_or(Value::Null, |v| Value::from(v.as_str()))),
                ("memory_current", show.get("MemoryCurrent").map_or(Value::Null, |v| Value::from(v.as_str()))),
                ("installed_build", sha.clone().map_or(Value::Null, Value::from)),
                ("running_build", running.clone().map_or(Value::Null, Value::from)),
                ("running_is_installed", match (&running, &sha) {
                    (Some(r), Some(s)) => Value::from(r == s),
                    _ => Value::Null,
                }),
                ("program_sha256", sha.clone().map_or(Value::Null, Value::from)),
                ("program_current", Value::from(sha.is_some() && sha == want_sha)),
                ("started_at", start.map_or(Value::Null, Value::from)),
                ("delivered_since_start", match (start, last) {
                    (Some(s), Some(l)) => Value::from(l >= s),
                    (Some(_), None) => Value::from(false),
                    _ => Value::Null,
                }),
                ("enrolled", row.as_ref().map_or(Value::from("no"), |r| Value::from(r.status.as_str()))),
                ("delivering", Value::from(last.is_some_and(|t| now - t <= 300))),
                ("last_contact", last.map_or(Value::Null, Value::from)),
                ("last_contact_age_seconds", last.map_or(Value::Null, |t| Value::from(now - t))),
                ("waiting_records", row.as_ref().and_then(|r| r.records).map_or(Value::Null, Value::from)),
                ("failing_sources", failing_sources),
                ("certificate_not_after", rec.as_ref().map_or(Value::Null, |r| Value::from(r.not_after))),
                ("certificate_days_left", days_left.map_or(Value::Null, Value::from)),
                ("certificate_renew_due", rec.as_ref().map_or(Value::Null, |r| Value::from(r.not_after - now < pki::RENEW_BEFORE_DAYS * 86_400))),
            ]));
        }
        let gateway = match &gw {
            Ok((r, devices, h)) => obj([
                ("devices", Value::from(devices.len())),
                ("devices_failing", h.as_ref().and_then(|h| h.get("devices_failing")).and_then(serde_json::Value::as_i64).map_or(Value::Null, Value::from)),
                ("runs_installed_program", match (r.get("running_sha256"), r.get("program_sha256")) {
                    (Some(a), Some(b)) => Value::from(a == b),
                    _ => Value::from("unknown"),
                }),
            ]),
            Err(e) => obj([("error", Value::from(e.code.as_str()))]),
        };
        Ok(obj([("status", Value::from("ok")), ("execution", Value::from("none")), ("gateway", gateway), ("machines", Value::from(rows))]))
    }

    // ---- upgrade -------------------------------------------------------------------------

    /// Bring one machine's agent to the fleet's program and configuration: probe, check
    /// the new configuration with the program that will run it, announce, replace,
    /// restart only when needed, require delivery again, and put the old program and
    /// configuration back by itself if delivery does not resume.
    pub fn upgrade(&mut self, name: &str) -> Result<Value> {
        let m = self.list.machine(name)?.clone();
        let mut at = "probe";
        let r = self.upgrade_inner(&m, &mut at);
        let far = self.far_side(r.as_ref().err().map(|e| (at, e)));
        let mut out = match r {
            Ok(v) => v,
            Err(e) => obj([("status", Value::from("failed")), ("machine", Value::from(name)), ("failed", Self::failure_value(at, &e)), ("code", Value::from(e.code.as_str())), ("detail", Value::from(e.detail.as_str()))]),
        };
        if let Value::Object(o) = &mut out {
            o.insert("far_side".into(), Value::from(far));
            o.insert("anything_ran".into(), Value::from(self.ran_any.get()));
            o.insert("steps".into(), Value::from(std::mem::take(&mut self.log)));
        }
        self.insert_extra(&mut out);
        let ok = matches!(out.get("status").and_then(Value::as_str), Some("upgraded" | "current" | "restarted" | "rehearsed"));
        self.receipt("fleet_upgrade", name, &out, ok)?;
        Ok(out)
    }

    fn upgrade_inner(&mut self, m: &Machine, at: &mut &'static str) -> Step<Value> {
        let name = Value::from(m.name.as_str());
        let p = self.probe(m)?;
        *at = "gateway_check";
        let a = self.authority()?;
        let (rec, _) = a.issued(&m.name)?.ok_or(step_err("pki_not_issued", m.name.as_str()))?;
        let device = rec.key_sha256;
        let (_, rows, _) = self.gateway_status()?;
        if Self::row(&rows, &device).is_none_or(|r| r.status != "active") {
            return Err(step_err("device_not_enrolled", "upgrade needs an enrolled, active device to compare against"));
        }
        self.note("gateway_check", "done", obj([("device", Value::from(device.as_str()))]));
        let program = self.program()?;
        let sha = spud_proto::digest::sha256_hex(&program).to_string();
        let text = self.config_text(m, &device, p.include_audit)?;
        let cfg_sha = spud_proto::digest::sha256_hex(text.as_bytes()).to_string();
        let new_program = p.installed_sha.as_deref() != Some(sha.as_str());
        let new_config = p.config_sha.as_deref() != Some(cfg_sha.as_str());
        *at = "check";
        if new_program || new_config {
            let pieces = if new_program { self.push(m, &program)? } else { 0 };
            let checker = if new_program { format!("{}/spud-agent.part", self.layout.tool) } else { self.layout.program.clone() };
            let s = self
                .agent_joined(m, "upgrade_check", &[fr::UPGRADE_PROGRAM_CHECK, fr::CONFIG_GATE])?
                .var("P_NEW_PROGRAM", if new_program { "1" } else { "0" })?
                .var("P_SHA", sha.as_str())?
                .var("P_CHECK_WITH", checker.as_str())?
                .blob("P_CONFIG_B64", text.as_bytes())?;
            let r = self.on(m, s, 120)?;
            self.note(
                "check",
                r.need("config_check")?,
                obj([("new_program", Value::from(new_program)), ("new_config", Value::from(new_config)), ("pieces", Value::from(pieces)), ("checked_with", Value::from(checker))]),
            );
        } else {
            self.note("check", "nothing_to_check", Value::from("the program and the configuration there are the fleet's"));
        }
        *at = "announce";
        let mut files = Vec::new();
        if new_program {
            files.push((self.layout.program.clone(), sha.clone()));
        }
        if new_config {
            files.push((self.layout.config.clone(), cfg_sha.clone()));
        }
        self.announce(m, &files, "fleet upgrade")?;
        *at = "replace";
        let (mut kept_program, mut kept_config) = (None, None);
        if !files.is_empty() {
            let s = self
                .agent_script(m, "upgrade_replace", fr::UPGRADE_REPLACE)?
                .var("P_NEW_PROGRAM", if new_program { "1" } else { "0" })?
                .var("P_NEW_CONFIG", if new_config { "1" } else { "0" })?
                .var("P_SHA", sha.as_str())?
                .var("P_CONFIG_SHA", cfg_sha.as_str())?;
            let r = self.on(m, s, 120)?;
            kept_program = r.get("kept_program").map(str::to_owned);
            kept_config = r.get("kept_config").map(str::to_owned);
            self.note("replace", "done", obj([("kept", values(r.kept())), ("written_in_place", r.get("written_in_place").map_or(Value::Null, Value::from))]));
        } else {
            self.note("replace", "nothing_replaced", Value::Null);
        }
        let replaced = values(files.iter().map(|(p, _)| p.clone()));
        *at = "restart";
        let d = self.on(m, self.agent_script(m, "restart_decide", fr::RESTART_DECIDE)?, 60)?;
        let reasons = d.get("reasons").unwrap_or_default().trim().to_owned();
        if d.get("needed") != Some("yes") {
            self.note("restart", "left_alone", Value::from("current: the running program is the installed one and no settings file is newer than the process"));
            return Ok(obj([("status", Value::from("current")), ("machine", name), ("agent", Value::from("left_alone: current")), ("replaced", replaced), ("sha256", Value::from(sha))]));
        }
        if !self.root {
            self.note("restart", "planned_needs_root", Value::from(reasons.as_str()));
            return Ok(obj([
                ("status", Value::from("rehearsed")),
                ("machine", name),
                ("agent", Value::from(format!("restart needed ({reasons}); planned_needs_root"))),
                ("replaced", replaced),
                ("kept", values([kept_program, kept_config].into_iter().flatten())),
                ("sha256", Value::from(sha)),
            ]));
        }
        // Times are this machine's (the gateway's host), so the far side's clock does not matter.
        let since = pki::now_unix();
        self.on(m, self.agent_script(m, "restart", fr::RESTART)?, 120)?;
        self.note("restart", "restarted", Value::from(reasons.as_str()));
        *at = "delivery";
        match self.wait_delivery(&device, since) {
            Ok(row) => {
                self.note("delivery", "seen", row.last_contact.map_or(Value::Null, Value::from));
                Ok(obj([
                    ("status", Value::from(if files.is_empty() { "restarted" } else { "upgraded" })),
                    ("machine", name),
                    ("agent", Value::from(format!("restarted ({reasons})"))),
                    ("replaced", replaced),
                    ("sha256", Value::from(sha)),
                    ("kept", values([kept_program, kept_config].into_iter().flatten())),
                    ("delivery_resumed_at", row.last_contact.map_or(Value::Null, Value::from)),
                ]))
            }
            Err(e) if !files.is_empty() => {
                let back_at = pki::now_unix();
                let s = self
                    .agent_script(m, "upgrade_rollback", fr::UPGRADE_ROLLBACK)?
                    .var("P_KEPT_PROGRAM", kept_program.clone().unwrap_or_else(|| "none".to_owned()))?
                    .var("P_KEPT_CONFIG", kept_config.clone().unwrap_or_else(|| "none".to_owned()))?;
                self.on(m, s, 150)?;
                let resumed = self.wait_delivery(&device, back_at).is_ok();
                self.note("delivery", "rolled_back", Value::from(e.code.as_str()));
                Ok(obj([
                    ("status", Value::from("rolled_back")),
                    ("machine", name),
                    ("reason", Value::from(e.code.as_str())),
                    ("restored", values([kept_program, kept_config].into_iter().flatten())),
                    ("delivery_after_rollback", Value::from(resumed)),
                ]))
            }
            Err(e) => Err(e),
        }
    }

    // ---- renew ---------------------------------------------------------------------------

    /// Renew one machine's certificate (same key), install it there and, with root, restart and confirm delivery.
    pub fn renew(&mut self, name: &str) -> Result<Value> {
        let m = self.list.machine(name)?.clone();
        let a = self.authority()?;
        let (issued, reload) = a.renew(&m.name, pki::now_unix(), true)?;
        let s = self.agent_script(&m, "cert_only", fr::CERT_ONLY)?.blob("P_CERT_B64", issued.pem.as_bytes())?.var("P_DEVICE", issued.record.key_sha256.as_str())?;
        let step = (|| -> Step<Value> {
            self.on(&m, s, 60)?;
            if !self.root {
                return Ok(Value::from("restart planned (needs root)"));
            }
            let at = pki::now_unix();
            self.on(&m, self.agent_script(&m, "restart", fr::RESTART)?, 120)?;
            let row = self.wait_delivery(&issued.record.key_sha256, at)?;
            Ok(Value::from(format!("restarted; delivery seen at {}", row.last_contact.unwrap_or(0))))
        })();
        let out = match step {
            Ok(v) => obj([("status", Value::from("renewed")), ("machine", Value::from(name)), ("certificate", pki::describe(&issued)), ("reload", v), ("reload_steps", Value::from(reload.into_iter().map(Value::from).collect::<Vec<_>>()))]),
            Err(e) => obj([("status", Value::from("failed")), ("machine", Value::from(name)), ("code", Value::from(e.code.as_str())), ("detail", Value::from(e.detail.as_str())), ("certificate", pki::describe(&issued))]),
        };
        let ok = out.get("status").and_then(Value::as_str) == Some("renewed");
        self.receipt("fleet_renew", name, &out, ok)?;
        Ok(out)
    }

    // ---- remove --------------------------------------------------------------------------

    /// Undo `add`: stop and remove the agent's files, take the device out of the site
    /// file (manager restarted with root), optionally revoke it, and retire its certificate.
    pub fn remove(&mut self, name: &str, revoke: bool, purge: bool) -> Result<Value> {
        let m = self.list.machine(name)?.clone();
        let a = self.authority()?;
        let device = a.issued(&m.name)?.map(|(r, _)| r.key_sha256);
        let mut failure: Option<StepError> = None;
        let mut run = |f: &mut Self, step: &str| -> bool {
            let r: Step<()> = match step {
                "agent" => (|| {
                    let s = f.agent_script(&m, "remove", fr::REMOVE)?.var("P_PURGE", if purge { "1" } else { "0" })?;
                    let r = f.on(&m, s, 120)?;
                    f.note("agent", "removed", Value::from(r.get("removed").unwrap_or_default().trim()));
                    Ok(())
                })(),
                "site" => (|| {
                    let Some(d) = &device else { return Ok(()) };
                    let site = site_edit::read_site(&f.list.manager.site)?;
                    if !site_edit::device_list(&site.text)?.iter().any(|(x, _, _)| x == d) {
                        f.note("site", "unchanged", Value::Null);
                        return Ok(());
                    }
                    let c = site_edit::device_remove(&site.text, d)?;
                    let cand = c.apply(&site.text)?;
                    site_edit::validate(&cand)?;
                    site_edit::replace_keeping_copy(&site, &cand, &format!("remove-device-{}", m.name), pki::now_unix())?;
                    if f.root {
                        let mut expect: Vec<String> = site_edit::device_list(&cand)?.into_iter().map(|(_, a, _)| a).collect();
                        expect.sort();
                        f.restart_manager(&expect)?;
                    }
                    f.note("site", "removed", Value::from(c.render()));
                    Ok(())
                })(),
                "revoke" => (|| {
                    let Some(d) = &device else { return Ok(()) };
                    let (_, rows, _) = f.gateway_status()?;
                    match Self::row(&rows, d) {
                        None => f.note("revoke", "not_enrolled", Value::Null),
                        Some(r) if r.status == "revoked" => f.note("revoke", "already_revoked", Value::Null),
                        Some(_) => {
                            let r = f.on_gateway(f.gateway_script("revoke", fr::REVOKE)?.var("P_DEVICE", d.as_str())?, 60)?;
                            let out = r.text("out_b64", 1024)?;
                            if r.get("rc") != Some("0") || !out.contains(&format!("revoked device={d}")) {
                                return Err(step_err("revoke_failed", out.trim().chars().take(200).collect::<String>()));
                            }
                            f.note("revoke", "revoked", Value::from(out.trim()));
                        }
                    }
                    Ok(())
                })(),
                "certificate" => (|| {
                    // The key is gone with the agent's files: its certificate can never be used again.
                    let retired = a.retire(&m.name, pki::now_unix())?;
                    f.note("certificate", if retired { "retired" } else { "none" }, Value::Null);
                    if purge {
                        let st = f.list.fleet.state_dir.join("machines").join(&m.name);
                        if st.exists() {
                            std::fs::rename(&st, f.list.fleet.state_dir.join("machines").join(format!(".{}.removed-{}", m.name, pki::stamp(pki::now_unix()))))?;
                        }
                    }
                    Ok(())
                })(),
                _ => Ok(()),
            };
            match r {
                Ok(()) => true,
                Err(e) => {
                    failure = Some(e);
                    false
                }
            }
        };
        let mut steps = vec!["agent", "site"];
        if revoke {
            steps.push("revoke");
        }
        steps.push("certificate");
        for s in &steps {
            if !run(self, s) {
                break;
            }
        }
        let mut out = obj([
            ("status", Value::from(if failure.is_some() { "failed" } else { "removed" })),
            ("machine", Value::from(name)),
            ("device", device.clone().map_or(Value::Null, Value::from)),
            ("steps", Value::from(std::mem::take(&mut self.log))),
            ("kept", Value::from(format!(
                "dated copies (*.before-*), {}{}; the gateway still allows {} (shrink its address drop-in by hand if wanted){}",
                if purge { "" } else { "the state directory and the account" },
                if purge { "nothing else on the machine" } else { "" },
                m.address,
                if revoke { "" } else { "; the device is still enrolled: `--revoke` revokes it" }
            ))),
        ]);
        if let (Value::Object(o), Some(e)) = (&mut out, &failure) {
            o.insert("failed".into(), obj([("code", Value::from(e.code.as_str())), ("detail", Value::from(e.detail.as_str()))]));
        }
        self.receipt("fleet_remove", name, &out, failure.is_none())?;
        Ok(out)
    }

    /// `fleet enrol` on its own: the saved request of a machine.
    pub fn enrol_saved(&mut self, name: &str) -> Result<Value> {
        let m = self.list.machine(name)?.clone();
        let out = match self.enrol(&m, None) {
            Ok(v) => obj([("status", Value::from("ok")), ("machine", Value::from(name)), ("enrol", v)]),
            Err(e) => obj([("status", Value::from("failed")), ("machine", Value::from(name)), ("code", Value::from(e.code.as_str())), ("detail", Value::from(e.detail.as_str()))]),
        };
        let ok = out.get("status").and_then(Value::as_str) == Some("ok");
        self.receipt("fleet_enrol", name, &out, ok)?;
        Ok(out)
    }
}

#[derive(Default)]
struct AddCtx {
    probe: Probe,
    request_pem: Option<String>,
    request_json: Option<String>,
    device: Option<String>,
    fingerprint: Option<String>,
    health_before: Option<serde_json::Value>,
    baseline: Option<String>,
    started_at: Option<i64>,
}

#[cfg(test)]
#[path = "fleet_tests.rs"]
mod tests;
