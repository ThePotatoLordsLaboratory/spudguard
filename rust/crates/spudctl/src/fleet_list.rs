//! The fleet list: one small declarative file naming every machine that runs an
//! agent, how it is reached, its role, its sources and its names in the site file.
//! Parsing is strict (unknown keys refused) and every value is checked before any
//! command uses it, so nothing from this file reaches a far side unchecked.
use crate::error::{Result, ensure, rej};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "spudguard.fleet.v1";
/// Largest fleet list accepted.
pub const MAX_LIST_BYTES: u64 = 256 * 1024;
/// At most this many machines (the gateway enrols at most 64 devices).
pub const MAX_MACHINES: usize = 64;
/// Every source kind the gateway knows, each with its severity floor. A device is
/// enrolled for all of them: its sources cannot be widened after enrolment, and the
/// agent sends `health`, `gap`, `quarantine`, `policy` and `canary` records on its own.
pub const ENROL_SOURCES: [(&str, &str); 9] = [
    ("audit", "medium"),
    ("canary", "low"),
    ("fim", "medium"),
    ("gap", "medium"),
    ("health", "low"),
    ("journal", "medium"),
    ("policy", "low"),
    ("quarantine", "low"),
    ("tail", "medium"),
];
/// Epoch and pin generation of a first enrolment.
pub const EPOCH: i64 = 1;
pub const PIN_GENERATION: i64 = 1;
/// The largest clock difference `fleet add` accepts (certificates start one hour back).
pub const MAX_CLOCK_SKEW_SECONDS: i64 = 300;
/// The shipped unit's memory ceiling, used when a machine has no limits of its own.
pub const ENDPOINT_MEMORY_MAX: u64 = 32_000_000;
/// The main machine's agent (it shares the board with the manager and the gateway).
pub const MAIN_MEMORY_HIGH: u64 = 40 * 1024 * 1024;
pub const MAIN_MEMORY_MAX: u64 = 48 * 1024 * 1024;
pub const MAIN_CPU_QUOTA_PERCENT: u32 = 50;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetList {
    pub schema: String,
    pub fleet: FleetSection,
    pub gateway: GatewaySection,
    pub manager: ManagerSection,
    #[serde(default, rename = "machine")]
    pub machines: Vec<Machine>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetSection {
    /// Private (0700) directory of the operator: receipts, ids, policy labels, requests.
    pub state_dir: PathBuf,
    /// The certificate authority directory (`spudctl pki`).
    pub pki_dir: PathBuf,
    /// The agent program pushed to machines, and the shipped unit file installed with it.
    pub agent_program: PathBuf,
    pub agent_unit: PathBuf,
    /// Seconds after a start before resources are measured (the hand procedure used 60).
    #[serde(default = "d_settle")]
    pub settle_seconds: u64,
    /// Seconds `upgrade` and `verify` wait for delivery to resume.
    #[serde(default = "d_delivery_wait")]
    pub delivery_wait_seconds: u64,
    /// Rehearsal only (tests): every agent path lives under this directory, nothing
    /// runs as root, and the steps that need root are reported as planned.
    #[serde(default)]
    pub rehearsal_root: Option<PathBuf>,
}

fn d_settle() -> u64 {
    60
}
fn d_delivery_wait() -> u64 {
    180
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewaySection {
    /// The `[[machine]]` (by name) on which the gateway runs.
    pub host: String,
    /// What agents connect to (`address:port`).
    pub connect: String,
    /// The name in the gateway certificate (the agents' `server_name`).
    pub server_name: String,
    #[serde(default = "d_gw_config")]
    pub config: PathBuf,
    #[serde(default = "d_gw_program")]
    pub program: PathBuf,
    #[serde(default = "d_gw_unit")]
    pub unit: String,
    /// Where requests are put on the gateway host for `gateway-enroll` (root, 0700).
    #[serde(default = "d_gw_enrol")]
    pub enrol_dir: PathBuf,
    /// The gateway unit's address drop-in (`IPAddressAllow=` lines).
    #[serde(default = "d_gw_allow")]
    pub allow_dropin: PathBuf,
    #[serde(default = "d_gw_health")]
    pub health: PathBuf,
    /// The host firewall of the gateway's machine, when it has one: the one rule for
    /// each machine's address and the gateway's port is printed, and added only with
    /// `--apply-firewall`.
    #[serde(default)]
    pub firewall: Option<Firewall>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallKind {
    Nftables,
    Iptables,
}

/// The gateway host's firewall chain that accepts the gateway's port.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Firewall {
    pub kind: FirewallKind,
    /// nftables: the family and table (`inet`, `filter`); unused for iptables.
    #[serde(default = "d_fw_family")]
    pub family: String,
    #[serde(default = "d_fw_table")]
    pub table: String,
    /// nftables `input`, iptables `INPUT` (or the operator's own chain).
    pub chain: String,
}

fn d_fw_family() -> String {
    "inet".into()
}
fn d_fw_table() -> String {
    "filter".into()
}

fn d_gw_config() -> PathBuf {
    "/etc/spudguard/gateway.toml".into()
}
fn d_gw_program() -> PathBuf {
    "/usr/local/libexec/spudguard/spudd".into()
}
fn d_gw_unit() -> String {
    "spudguard-gateway.service".into()
}
fn d_gw_enrol() -> PathBuf {
    "/root/spudguard-enroll".into()
}
fn d_gw_allow() -> PathBuf {
    "/etc/systemd/system/spudguard-gateway.service.d/10-address.conf".into()
}
fn d_gw_health() -> PathBuf {
    "/var/lib/spudguard-gateway/health.json".into()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagerSection {
    /// The site file. Edited on this machine only: `spudctl fleet` runs on the manager host.
    pub site: PathBuf,
    #[serde(default = "d_mgr_unit")]
    pub unit: String,
    /// The manager's health record (read to confirm a restart took the new site).
    pub health: PathBuf,
    /// The manager's state directory (`.../shadow-manager-N`), for `spudd announce-change`.
    /// Without it nothing is announced and the plan says so.
    #[serde(default)]
    pub state: Option<PathBuf>,
    /// The manager's account and program, which run `announce-change`.
    #[serde(default = "d_mgr_account")]
    pub account: String,
    #[serde(default = "d_gw_program")]
    pub program: PathBuf,
    /// `print`: the announcements are printed and the run stops until it is repeated
    /// with `--announced` (the operator ran them on the manager's host). `run`: this
    /// tool runs them itself (it runs on the manager's host).
    #[serde(default)]
    pub announce: Announce,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Announce {
    #[default]
    Print,
    Run,
}

fn d_mgr_unit() -> String {
    "spudguard-shadow.service".into()
}
fn d_mgr_account() -> String {
    "spudguard-shadow".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// This machine (the manager's own host).
    Local,
    /// A command the operator supplies (`ssh host`, a hypervisor guest-exec
    /// wrapper, ...). It is run without a shell; scripts go to its standard input.
    Command,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// A sensor: the shipped unit's 32 MB / half-core budget.
    Endpoint,
    /// The main machine (manager and gateway): its own limits (MAIN_* above, or `limits`).
    Main,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    pub name: String,
    pub reach: Reach,
    /// For `reach = "command"`: absolute program and fixed arguments; the far side
    /// must run `/bin/sh -s` on what arrives on standard input.
    #[serde(default)]
    pub command: Vec<String>,
    /// The source address the gateway sees (its `IPAddressAllow=`).
    pub address: String,
    pub role: Role,
    /// Asset label at enrolment.
    pub asset: String,
    /// The site file's `agent_id` and `name` for this device.
    pub site_id: String,
    pub site_name: String,
    #[serde(default)]
    pub journal: Option<JournalSource>,
    #[serde(default)]
    pub files: Option<FileSource>,
    #[serde(default)]
    pub tails: Vec<TailSource>,
    /// The audit log (`audit_exec` or `audit`). Added to the agent's configuration only
    /// when `live_dry_run` holds a dated note of a live dry run on this machine, or the
    /// agent there already reads an audit source.
    #[serde(default)]
    pub audit: Option<AuditSource>,
    /// Further groups the agent unit gets (for tails and folders that need them).
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub limits: Option<Limits>,
    /// Bytes per pushed piece of the program (a guest agent may limit its input).
    #[serde(default = "d_chunk")]
    pub chunk_bytes: usize,
}

fn d_chunk() -> usize {
    256 * 1024
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalSource {
    #[serde(default)]
    pub message_text: Vec<String>,
    #[serde(default)]
    pub detect: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSource {
    #[serde(default)]
    pub detect: bool,
    #[serde(default)]
    pub extra: Vec<ExtraFolder>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraFolder {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub max_depth: Option<u8>,
    #[serde(default)]
    pub hash: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailSource {
    pub id: String,
    pub path: String,
    pub expected_uid: u32,
    #[serde(default)]
    pub line_text: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSource {
    /// `audit_exec` (assembled commands) or `audit` (the raw records).
    #[serde(default = "d_audit_kind")]
    pub kind: String,
    #[serde(default = "d_audit_path")]
    pub path: String,
    #[serde(default)]
    pub detect: bool,
    /// `audit_exec` only: `strict` (the agent's default) or `pattern`.
    #[serde(default)]
    pub argv: Option<String>,
    /// `audit_exec` only: 0 (off), or 60 to 3600.
    #[serde(default)]
    pub coalesce_seconds: Option<u32>,
    /// `YYYY-MM-DD: what was run and what it showed`, written by the operator after a
    /// live dry run (`audit_live`) on this machine.
    #[serde(default)]
    pub live_dry_run: Option<String>,
}

fn d_audit_kind() -> String {
    "audit_exec".into()
}
fn d_audit_path() -> String {
    "/var/log/audit/audit.log".into()
}

impl AuditSource {
    /// The command that does the live dry run on the machine (as an account that can
    /// read the log; numbers and status names only come out).
    pub fn dry_run_command(&self) -> String {
        format!(
            "TMPDIR=/some/private/disk/dir audit_live 30 {}{}   # built with: cargo build --release -p spud-agent --example audit_live --locked; see spud-agent MEASUREMENTS.md",
            self.path,
            self.coalesce_seconds.filter(|c| *c > 0).map(|c| format!(" {c}")).unwrap_or_default()
        )
    }

    /// The dry-run note is a date (`YYYY-MM-DD`) and words.
    pub fn has_dry_run_note(&self) -> bool {
        self.live_dry_run.as_deref().is_some_and(dry_run_note_ok)
    }
}

/// `YYYY-MM-DD` and at least a few words, printable, at most 200 characters.
pub fn dry_run_note_ok(n: &str) -> bool {
    let b = n.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.get(r).is_some_and(|x| x.iter().all(u8::is_ascii_digit));
    let month: u32 = n.get(5..7).and_then(|m| m.parse().ok()).unwrap_or(0);
    let day: u32 = n.get(8..10).and_then(|d| d.parse().ok()).unwrap_or(0);
    n.len() <= 200
        && digits(0..4)
        && b.get(4) == Some(&b'-')
        && digits(5..7)
        && b.get(7) == Some(&b'-')
        && digits(8..10)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && n.get(10..).is_some_and(|rest| rest.trim_start_matches([':', ' ']).len() >= 8)
        && plain_words(n)
}

fn plain_words(s: &str) -> bool {
    s.bytes().all(|b| (0x20..0x7f).contains(&b) && !matches!(b, b'"' | b'\\' | b'`' | b'$'))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub memory_high: u64,
    pub memory_max: u64,
    pub cpu_quota_percent: u32,
}

/// Journal profiles the agent knows for `message_text`.
const PROFILES: [&str; 10] = ["sshd", "sudo", "su", "cron", "logind", "account", "passwd", "polkit", "pkexec", "login_chkpwd"];

fn plain(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x21..0x7f).contains(&b) && !matches!(b, b'"' | b'\\' | b'\'' | b'`' | b'$'))
}

/// An absolute path made of `[A-Za-z0-9._/@+-]`, no `..`, no empty part.
pub fn safe_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 1024
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-' | b'@' | b'+'))
        && !s.split('/').skip(1).any(|p| p.is_empty() || p == "." || p == "..")
}

pub fn safe_path_buf(p: &Path) -> bool {
    p.to_str().is_some_and(safe_path)
}

fn account_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn unit_name(s: &str) -> bool {
    s.ends_with(".service") && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

impl FleetList {
    /// Read and check a fleet list (a regular file, not writable by group or others).
    pub fn load(path: &Path) -> Result<Self> {
        ensure(path.is_absolute(), "absolute_path_required")?;
        let (bytes, _) = spud_store::fs::read_trusted_config(path, MAX_LIST_BYTES).map_err(|_| rej("fleet_list_unreadable"))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| rej("fleet_list_encoding"))?;
        Self::parse(text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let l: FleetList = toml::from_str(text).map_err(|e| {
            tracing::warn!(error = %e.message(), "fleet list");
            rej("fleet_list_parse")
        })?;
        l.validate()?;
        Ok(l)
    }

    pub fn validate(&self) -> Result<()> {
        ensure(self.schema == SCHEMA, "fleet_list_schema")?;
        let f = &self.fleet;
        for p in [&f.state_dir, &f.pki_dir, &f.agent_program, &f.agent_unit] {
            ensure(safe_path_buf(p), "fleet_list_path")?;
        }
        if let Some(r) = &f.rehearsal_root {
            ensure(safe_path_buf(r) && r != Path::new("/"), "fleet_list_path")?;
        }
        ensure((5..=600).contains(&f.settle_seconds) && (10..=3600).contains(&f.delivery_wait_seconds), "fleet_list_timing")?;
        let g = &self.gateway;
        ensure(g.connect.parse::<std::net::SocketAddr>().is_ok_and(|a| a.port() != 0), "fleet_list_gateway_connect")?;
        ensure(crate::pki::valid_server_name(&g.server_name), "fleet_list_server_name")?;
        for p in [&g.config, &g.program, &g.enrol_dir, &g.allow_dropin, &g.health] {
            ensure(safe_path_buf(p), "fleet_list_path")?;
        }
        ensure(unit_name(&g.unit) && unit_name(&self.manager.unit), "fleet_list_unit")?;
        if let Some(fw) = &g.firewall {
            let word = |s: &str| !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            ensure(word(&fw.chain) && word(&fw.table) && ["inet", "ip", "ip6"].contains(&fw.family.as_str()), "fleet_list_firewall")?;
        }
        let mg = &self.manager;
        ensure(safe_path_buf(&mg.site) && safe_path_buf(&mg.health) && safe_path_buf(&mg.program), "fleet_list_path")?;
        ensure(mg.state.as_deref().is_none_or(safe_path_buf), "fleet_list_path")?;
        ensure(account_name(&mg.account), "fleet_list_manager_account")?;
        ensure(self.machines.len() <= MAX_MACHINES, "fleet_list_too_many_machines")?;
        let mut seen = BTreeMap::new();
        for m in &self.machines {
            m.validate()?;
            for key in [format!("name:{}", m.name), format!("asset:{}", m.asset), format!("site_id:{}", m.site_id), format!("site_name:{}", m.site_name)] {
                ensure(seen.insert(key, ()).is_none(), "fleet_list_duplicate")?;
            }
        }
        let gw = self.machine(&g.host)?;
        ensure(gw.reach == Reach::Local, "fleet_gateway_must_be_local")?;
        Ok(())
    }

    pub fn machine(&self, name: &str) -> Result<&Machine> {
        self.machines.iter().find(|m| m.name == name).ok_or(rej("fleet_machine_unknown"))
    }

    pub fn rehearsal(&self) -> bool {
        self.fleet.rehearsal_root.is_some()
    }
}

impl Machine {
    pub fn validate(&self) -> Result<()> {
        ensure(crate::pki::valid_name(&self.name) && self.name != "gateway" && self.name != "authority", "fleet_machine_name")?;
        match self.reach {
            Reach::Local => ensure(self.command.is_empty(), "fleet_reach_command_for_local")?,
            Reach::Command => {
                let first = self.command.first().ok_or(rej("fleet_reach_command_missing"))?;
                ensure(first.starts_with('/') && self.command.len() <= 32, "fleet_reach_command")?;
                ensure(self.command.iter().all(|a| !a.is_empty() && a.len() <= 256 && !a.contains(['\0', '\n', '\r'])), "fleet_reach_command")?;
            }
        }
        ensure(self.address.parse::<std::net::IpAddr>().is_ok_and(|a| a.to_string() == self.address), "fleet_machine_address")?;
        ensure(spud_wire::ids::is_label(&self.asset, 64) && self.asset.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')), "fleet_machine_asset")?;
        ensure(
            (3..=8).contains(&self.site_id.len()) && self.site_id.bytes().all(|b| b.is_ascii_digit()) && !(self.site_id.len() == 8 && self.site_id.starts_with('9')),
            "fleet_machine_site_id",
        )?;
        ensure(plain(&self.site_name, 120), "fleet_machine_site_name")?;
        ensure(self.journal.is_some() || self.files.is_some() || !self.tails.is_empty() || self.audit.is_some(), "fleet_machine_no_sources")?;
        if let Some(j) = &self.journal {
            ensure(j.message_text.iter().all(|p| PROFILES.contains(&p.as_str())) && j.message_text.len() <= PROFILES.len(), "fleet_journal_profile")?;
        }
        if let Some(f) = &self.files {
            ensure(f.extra.len() <= 8, "fleet_files_too_many")?;
            let fixed: Vec<PathBuf> = spud_agent::fim_watch::standard_roots(&[]).into_iter().map(|r| r.path).collect();
            let mut seen = Vec::new();
            for e in &f.extra {
                ensure(safe_path(&e.path) && e.path != "/", "fleet_files_path")?;
                // The agent refuses to start when a folder of its fixed table is named again.
                ensure(!fixed.iter().any(|p| p == Path::new(&e.path)), "fleet_files_path_in_fixed_table")?;
                ensure(!seen.contains(&e.path), "fleet_files_path_repeated")?;
                seen.push(e.path.clone());
                match e.kind.as_str() {
                    "tree" => ensure(e.max_depth.is_none_or(|d| (1..=4).contains(&d)), "fleet_files_depth")?,
                    "file" => ensure(e.max_depth.is_none(), "fleet_files_depth")?,
                    _ => return Err(rej("fleet_files_kind")),
                }
            }
        }
        ensure(self.tails.len() <= 8, "fleet_tails_too_many")?;
        for t in &self.tails {
            ensure(t.id.len() <= 48 && account_name(&t.id) && !["journal", "files", "audit"].contains(&t.id.as_str()), "fleet_tail_id")?;
            ensure(safe_path(&t.path), "fleet_tail_path")?;
        }
        if let Some(a) = &self.audit {
            ensure(matches!(a.kind.as_str(), "audit" | "audit_exec"), "fleet_audit_kind")?;
            ensure(safe_path(&a.path), "fleet_audit_path")?;
            ensure(a.argv.as_deref().is_none_or(|v| a.kind == "audit_exec" && matches!(v, "strict" | "pattern")), "fleet_audit_argv")?;
            ensure(a.coalesce_seconds.is_none_or(|c| a.kind == "audit_exec" && (c == 0 || (60..=3600).contains(&c))), "fleet_audit_coalesce")?;
            ensure(!a.detect || a.kind == "audit_exec", "fleet_audit_detect")?;
            ensure(a.live_dry_run.as_deref().is_none_or(dry_run_note_ok), "fleet_audit_dry_run_note")?;
        }
        ensure(self.groups.len() <= 8 && self.groups.iter().all(|g| account_name(g)), "fleet_machine_groups")?;
        if let Some(l) = &self.limits {
            ensure(
                l.memory_high >= 8 * 1024 * 1024 && l.memory_high < l.memory_max && l.memory_max <= 512 * 1024 * 1024 && (5..=200).contains(&l.cpu_quota_percent),
                "fleet_machine_limits",
            )?;
        }
        ensure((16 * 1024..=4 * 1024 * 1024).contains(&self.chunk_bytes), "fleet_machine_chunk")?;
        Ok(())
    }

    /// The `[[sources]]` text of this machine's agent configuration, without an audit source.
    pub fn sources_toml(&self) -> String {
        self.sources_toml_with(false)
    }

    /// The `[[sources]]` text, with the audit source when `audit` is true (see
    /// [`AuditSource`] for when it may be).
    pub fn sources_toml_with(&self, audit: bool) -> String {
        let mut out = String::new();
        if let Some(j) = &self.journal {
            let items: Vec<String> = j.message_text.iter().map(|p| format!("\"{p}\"")).collect();
            out.push_str("[[sources]]\nid = \"journal\"\nkind = \"native_journal\"\n");
            if !items.is_empty() {
                out.push_str(&format!("message_text = [{}]\n", items.join(", ")));
            }
            if j.detect {
                out.push_str("detect = true\n");
            }
        }
        if let Some(f) = &self.files {
            out.push_str("\n[[sources]]\nid = \"files\"\nkind = \"fim_extended\"\n");
            if f.detect {
                out.push_str("detect = true\n");
            }
            for e in &f.extra {
                out.push_str(&format!("[[sources.extra_roots]]\npath = \"{}\"\ngroup = \"custom\"\nkind = \"{}\"\n", e.path, e.kind));
                if let Some(d) = e.max_depth {
                    out.push_str(&format!("max_depth = {d}\n"));
                }
                if let Some(h) = e.hash {
                    out.push_str(&format!("hash = {h}\n"));
                }
            }
        }
        for t in &self.tails {
            out.push_str(&format!("\n[[sources]]\nid = \"{}\"\nkind = \"tail\"\npath = \"{}\"\nexpected_uid = {}\n", t.id, t.path, t.expected_uid));
            if t.line_text {
                out.push_str("line_text = true\n");
            }
        }
        if let (true, Some(a)) = (audit, &self.audit) {
            out.push_str(&format!("\n[[sources]]\nid = \"audit\"\nkind = \"{}\"\npath = \"{}\"\nexpected_uid = 0\n", a.kind, a.path));
            if let Some(v) = &a.argv {
                out.push_str(&format!("argv = \"{v}\"\n"));
            }
            if let Some(c) = a.coalesce_seconds.filter(|c| *c > 0) {
                out.push_str(&format!("coalesce_seconds = {c}\n"));
            }
            if a.detect {
                out.push_str("detect = true\n");
            }
        }
        out.trim_start_matches('\n').to_owned()
    }

    /// Groups the agent unit needs: the journal group for a journal source, plus the listed ones.
    pub fn unit_groups(&self) -> Vec<String> {
        let mut g = Vec::new();
        if self.journal.is_some() {
            g.push("systemd-journal".to_owned());
        }
        for x in &self.groups {
            if !g.contains(x) {
                g.push(x.clone());
            }
        }
        g
    }

    /// The memory ceiling the agent must stay under, and the drop-in limits if any.
    pub fn limits(&self) -> (u64, Option<(u64, u64, u32)>) {
        match (&self.limits, &self.role) {
            (Some(l), _) => (l.memory_max, Some((l.memory_high, l.memory_max, l.cpu_quota_percent))),
            (None, Role::Main) => (MAIN_MEMORY_MAX, Some((MAIN_MEMORY_HIGH, MAIN_MEMORY_MAX, MAIN_CPU_QUOTA_PERCENT))),
            (None, Role::Endpoint) => (ENDPOINT_MEMORY_MAX, None),
        }
    }

    /// The agent unit's drop-ins, by file name.
    pub fn dropins(&self) -> BTreeMap<String, String> {
        let mut d = BTreeMap::new();
        let groups = self.unit_groups();
        if !groups.is_empty() {
            d.insert("10-groups.conf".to_owned(), format!("[Service]\nSupplementaryGroups={}\n", groups.join(" ")));
        }
        if let (_, Some((high, max, cpu))) = self.limits() {
            d.insert("20-limits.conf".to_owned(), format!("[Service]\nMemoryHigh={high}\nMemoryMax={max}\nCPUQuota={cpu}%\n"));
        }
        d
    }
}

/// Paths of the agent on a machine (the product layout), under a rehearsal root in tests.
#[derive(Clone, Debug)]
pub struct Layout {
    pub root: Option<PathBuf>,
    pub program: String,
    pub etc: String,
    pub pki: String,
    pub config: String,
    pub key: String,
    pub cert: String,
    pub ca: String,
    pub state: String,
    pub unit: String,
    pub dropins: String,
    pub request_tmp: String,
    pub account: String,
    pub unit_name: String,
    /// The tool's own folder on the machine (root, 0711), outside every folder the agent
    /// watches: staged files, program pieces, the candidate configuration (`check/`).
    pub tool: String,
    /// Old copies of every file the tool replaced (root, 0700).
    pub keep: String,
    /// Rehearsal only: where the test that runs the agent writes its process id
    /// (with root the unit's main process is asked of systemd).
    pub pidfile: Option<String>,
}

impl Layout {
    pub fn new(root: Option<&Path>) -> Self {
        let r = |p: &str| root.map_or_else(|| p.to_owned(), |r| format!("{}{p}", r.to_string_lossy()));
        Layout {
            root: root.map(Path::to_path_buf),
            program: r("/usr/local/bin/spud-agent"),
            etc: r("/etc/spudguard"),
            pki: r("/etc/spudguard/pki"),
            config: r("/etc/spudguard/agent.toml"),
            key: r("/etc/spudguard/pki/device.key"),
            cert: r("/etc/spudguard/pki/device.pem"),
            // The agent's own copy of the authority: on the gateway's machine the gateway's
            // ca.pem is never read as the agent's or deleted with it.
            ca: r("/etc/spudguard/pki/agent-ca.pem"),
            state: r("/var/lib/spudguard-agent"),
            unit: r("/etc/systemd/system/spud-agent.service"),
            dropins: r("/etc/systemd/system/spud-agent.service.d"),
            request_tmp: r("/run/spudguard-enroll-request"),
            account: "spudguard-agent".to_owned(),
            unit_name: "spud-agent.service".to_owned(),
            tool: r("/var/lib/spudctl-remote"),
            keep: r("/var/lib/spudctl-remote/kept"),
            pidfile: root.map(|_| r("/run/spud-agent.pid")),
        }
    }

    /// Every file `remove` deletes, in order. Nothing else is ever deleted.
    pub fn own_files(&self) -> Vec<String> {
        vec![
            self.unit.clone(),
            self.config.clone(),
            self.ca.clone(),
            self.cert.clone(),
            self.key.clone(),
            self.program.clone(),
            format!("{}.part", self.program),
            format!("{}/spud-agent.part", self.tool),
            format!("{}/check/agent.toml", self.tool),
        ]
    }
}

/// The agent configuration for a machine (`audit`: with its audit source).
pub fn agent_config(l: &FleetList, m: &Machine, layout: &Layout, device: &str, policy: &str, gateway_pin: &str, audit: bool) -> String {
    let boot = format!("{}-1", m.name);
    format!(
        "# SpudGuard endpoint agent. Written by spudctl fleet. No secrets: paths and public pins only.\n\
state_dir = \"{state}\"\ndevice = \"{device}\"\nepoch = {EPOCH}\npolicy_digest = \"{policy}\"\n\n\
[uplink]\naddress = \"{addr}\"\nserver_name = \"{sn}\"\nca_file = \"{ca}\"\ncertificate_file = \"{cert}\"\nprivate_key_file = \"{key}\"\n\
manager_spki_pin = \"{pin}\"\npin_generation = {PIN_GENERATION}\nboot_id = \"{boot}\"\n\n{sources}",
        state = layout.state,
        addr = l.gateway.connect,
        sn = l.gateway.server_name,
        ca = layout.ca,
        cert = layout.cert,
        key = layout.key,
        pin = gateway_pin,
        sources = m.sources_toml_with(audit),
    )
}

/// Check a generated configuration with the agent's own parser and validation.
pub fn check_agent_config(text: &str) -> Result<()> {
    let c: spud_agent::supervisor::Config = toml::from_str(text).map_err(|_| rej("agent_config_refused"))?;
    c.validate().map_err(|_| rej("agent_config_refused"))?;
    c.uplink.as_ref().ok_or(rej("agent_config_refused"))?.validate().map_err(|_| rej("agent_config_refused"))?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn example(rehearsal: Option<&str>) -> String {
        format!(
            "schema = \"spudguard.fleet.v1\"\n[fleet]\nstate_dir = \"/var/lib/spudctl-fleet\"\npki_dir = \"/var/lib/spudctl-pki\"\n\
agent_program = \"/opt/spudguard/build/spud-agent\"\nagent_unit = \"/opt/spudguard/build/spud-agent.service\"\n{}\
[gateway]\nhost = \"main\"\nconnect = \"192.0.2.10:8443\"\nserver_name = \"gateway.example.test\"\n\
[manager]\nsite = \"/etc/spudguard-shadow/site.toml\"\nhealth = \"/var/lib/spudguard-shadow/shadow-manager-1/health.json\"\n\
[[machine]]\nname = \"main\"\nreach = \"local\"\naddress = \"192.0.2.10\"\nrole = \"main\"\nasset = \"main\"\nsite_id = \"001\"\nsite_name = \"main.example.test\"\n\
journal = {{ message_text = [\"sshd\", \"sudo\"], detect = true }}\n\
[[machine]]\nname = \"host1\"\nreach = \"command\"\ncommand = [\"/usr/bin/ssh\", \"-T\", \"host1\", \"/bin/sh\", \"-s\"]\naddress = \"192.0.2.11\"\nrole = \"endpoint\"\n\
asset = \"host1\"\nsite_id = \"002\"\nsite_name = \"host1.example.test\"\njournal = {{ message_text = [\"sshd\"], detect = true }}\n\
files = {{ detect = true, extra = [{{ path = \"/srv/app/conf\", kind = \"tree\", max_depth = 2 }}] }}\n",
            rehearsal.map(|r| format!("rehearsal_root = \"{r}\"\n")).unwrap_or_default()
        )
    }

    #[test]
    fn the_example_parses_and_generates_a_configuration_the_agent_accepts() {
        let l = FleetList::parse(&example(None)).unwrap();
        let m = l.machine("host1").unwrap();
        let text = agent_config(&l, m, &Layout::new(None), &"a".repeat(64), &"b".repeat(64), &"c".repeat(64), false);
        check_agent_config(&text).unwrap();
        assert!(text.contains("message_text = [\"sshd\"]") && text.contains("max_depth = 2"));
        assert_eq!(m.dropins().keys().collect::<Vec<_>>(), ["10-groups.conf"]);
        let main = l.machine("main").unwrap();
        assert!(main.dropins().get("20-limits.conf").unwrap().contains(&format!("MemoryMax={MAIN_MEMORY_MAX}")));
    }

    #[test]
    fn refusals() {
        let base = example(None);
        let cases = [
            (base.replace("site_id = \"002\"", "site_id = \"001\""), "fleet_list_duplicate"),
            (base.replace("path = \"/srv/app/conf\"", "path = \"/etc/ssh\""), "fleet_files_path_in_fixed_table"),
            (base.replace("path = \"/srv/app/conf\"", "path = \"/srv/../etc\""), "fleet_files_path"),
            (base.replace("\"/usr/bin/ssh\"", "\"ssh\""), "fleet_reach_command"),
            (base.replace("address = \"192.0.2.11\"", "address = \"192.0.2.011\""), "fleet_machine_address"),
            (base.replace("message_text = [\"sshd\"]", "message_text = [\"bash\"]"), "fleet_journal_profile"),
            (base.replace("host = \"main\"", "host = \"host1\""), "fleet_gateway_must_be_local"),
            (base.replace("schema = \"spudguard.fleet.v1\"", "schema = \"x\""), "fleet_list_schema"),
            (format!("{base}surprise = 1\n"), "fleet_list_parse"),
        ];
        for (text, code) in cases {
            assert_eq!(FleetList::parse(&text).unwrap_err().code(), code, "{code}");
        }
    }

    #[test]
    fn an_audit_source_needs_a_dated_dry_run_note_and_the_agent_accepts_it() {
        let base = example(None);
        let with = |extra: &str| base.replace("[[machine]]\nname = \"host1\"", &format!("[[machine]]\nname = \"host1\"\n{extra}"));
        let l = FleetList::parse(&with("audit = { kind = \"audit_exec\", detect = true, argv = \"strict\" }")).unwrap();
        let m = l.machine("host1").unwrap();
        let a = m.audit.as_ref().unwrap();
        assert!(!a.has_dry_run_note());
        assert!(a.dry_run_command().contains("audit_live 30 /var/log/audit/audit.log"));
        // It names the tool the operator has.
        let built = "# built with: cargo build --release -p spud-agent --example audit_live --locked;";
        assert!(a.dry_run_command().contains(built), "{}", a.dry_run_command());
        assert!(!m.sources_toml().contains("audit"), "held without the note");
        let text = agent_config(&l, m, &Layout::new(None), &"a".repeat(64), &"b".repeat(64), &"c".repeat(64), true);
        assert!(text.contains("kind = \"audit_exec\"") && text.contains("expected_uid = 0"));
        check_agent_config(&text).unwrap();
        let noted = FleetList::parse(&with("audit = { live_dry_run = \"2026-11-10: audit_live 30 min, verdict clean\" }")).unwrap();
        assert!(noted.machine("host1").unwrap().audit.as_ref().unwrap().has_dry_run_note());
        for (extra, code) in [
            ("audit = { live_dry_run = \"yesterday it was fine\" }", "fleet_audit_dry_run_note"),
            ("audit = { live_dry_run = \"2026-13-01: a run\" }", "fleet_audit_dry_run_note"),
            ("audit = { live_dry_run = \"2026-11-10\" }", "fleet_audit_dry_run_note"),
            ("audit = { kind = \"audit\", argv = \"pattern\" }", "fleet_audit_argv"),
            ("audit = { coalesce_seconds = 5 }", "fleet_audit_coalesce"),
            ("audit = { path = \"relative.log\" }", "fleet_audit_path"),
            ("audit = { kind = \"tail\" }", "fleet_audit_kind"),
        ] {
            assert_eq!(FleetList::parse(&with(extra)).unwrap_err().code(), code, "{extra}");
        }
    }

    #[test]
    fn the_firewall_and_announce_settings_are_checked() {
        let base = example(None);
        let fw = |chain: &str| base.replace("server_name = \"gateway.example.test\"\n", &format!("server_name = \"gateway.example.test\"\nfirewall = {{ kind = \"nftables\", chain = \"{chain}\" }}\n"));
        let l = FleetList::parse(&fw("input")).unwrap();
        assert_eq!(l.gateway.firewall.as_ref().unwrap().table, "filter");
        assert_eq!(FleetList::parse(&fw("input; flush ruleset")).unwrap_err().code(), "fleet_list_firewall");
        let mg = base.replace("[manager]\n", "[manager]\nstate = \"/var/lib/spudguard-shadow/shadow-manager-1\"\nannounce = \"run\"\n");
        let l = FleetList::parse(&mg).unwrap();
        assert_eq!(l.manager.announce, Announce::Run);
        assert_eq!(l.manager.account, "spudguard-shadow");
    }

    #[test]
    fn every_enrolled_source_kind_is_one_the_agent_can_request() {
        // The agent's enroll-request accepts exactly these nine names; the gateway knows the same nine.
        let names: Vec<&str> = ENROL_SOURCES.iter().map(|(n, _)| *n).collect();
        for n in ["journal", "tail", "audit", "fim", "health", "canary", "gap", "quarantine", "policy"] {
            assert!(names.contains(&n));
        }
        assert_eq!(names.len(), 9);
    }
}
