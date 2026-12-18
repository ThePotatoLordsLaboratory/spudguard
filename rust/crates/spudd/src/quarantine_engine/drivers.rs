//! The universal network-host quarantine dispatcher: it carries out the requests that
//! `spud_execd::quarantine_host` plans, on every [`NetworkHostKind`].
//!
//! | Kind | Route | Release needs |
//! |---|---|---|
//! | UniFi | HTTPS `X-API-KEY` / bearer: `block-sta` / `unblock-sta` | the MAC |
//! | OPNsense | HTTPS basic: alias add / delete | the address |
//! | pfSense | HTTPS `X-API-Key` / bearer: alias lookup, then `PATCH` append / remove | the alias id (`provider_ref`) |
//! | MikroTik | HTTPS basic: address-list add (router-side timeout) / delete | the entry id (`provider_ref`) |
//! | OpenWrt | HTTPS ubus, with a session login when the host has basic credentials | the address |
//! | Signed webhook | HMAC-SHA256 signed JSON | the lease |
//! | Linux nftables | `nft -f -` locally (argv, stdin), a forced-command SSH key, or a signed webhook | the address |
//! | Proxmox VE | the API with a `PVEAPIToken` (guest firewall options and tagged rules), or a forced-command SSH helper with the planned argv steps | the original options, rules, `.fw` backup or NIC value (`provider_ref`) |
//!
//! Nothing is believed without an answer that says so: every quarantine and release reports
//! `confirmed` only when its network host affirmatively confirmed that exact change for that
//! exact target (a parsed success, a lease id that matches, an address found in or gone from
//! the set). An empty `200 OK`, a non-JSON answer or a bare exit status 0 confirms nothing.
//! A Proxmox VE guest's original firewall state is read, validated and handed back by
//! [`NetworkHostBackend::prepare_quarantine`] for the ledger *before* anything is changed (over
//! the SSH helper: the NIC value, or a `snapshot` of the guest's firewall file whose backup
//! reference must be named), and its release restores and verifies that state first; without
//! that journal it refuses.
//!
//! Secrets are never in configuration: a host names the SHA-256 of its key file, and the file
//! `<keys_dir>/<sha256>.key` must be owner-only and hash to exactly that digest before a byte of
//! it is used. Nothing is run through a shell: local programs and `ssh` get an argv, request
//! bodies go on stdin, and the SSH destination's own forced command decides what runs there.

use serde_json::json;
use spud_ai::quarantine_http::{
    DEFAULT_NETWORK_HOST_TIMEOUT_SECS, NetworkHttpAuth, NetworkHttpRequest, NetworkHttpResponse,
    probe_network_host_http, send_network_host_http,
};
use spud_execd::quarantine_host::{
    DriverAction, NetworkDriverHttpSpec, NftPlacement, OPENWRT_UBUS_OBJECT, PveIsolationPlan, QuarantineTarget,
    UBUS_SESSION_PLACEHOLDER, build_mikrotik_release_spec, build_mikrotik_spec, build_nft_quarantine_script,
    build_nft_release_script, build_openwrt_spec, build_opnsense_spec, build_pfsense_change_spec, build_pfsense_spec,
    build_pve_quarantine_plan_with_nic, build_unifi_spec, build_webhook_spec, pve_guest_firewall_path,
};
use spud_proto::digest::sha256_hex;
use spud_response::network_host::{NetworkHostAuth, NetworkHostConfig, NetworkHostKind};
use spud_store::fs::{ModeRule, check_private_dir, check_private_file, read_private_file_bounded};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// Largest key file read.
const MAX_KEY_FILE_BYTES: u64 = 16 * 1024;
/// Most bytes of a helper program's output read.
const MAX_PROGRAM_OUTPUT_BYTES: usize = 64 * 1024;
/// Longest kept provider reference.
const MAX_PROVIDER_REF_CHARS: usize = 2048;
/// Default timeout of a local program or SSH helper.
const DEFAULT_PROGRAM_TIMEOUT_SECS: u64 = 20;
/// Default OPNsense / pfSense alias.
pub const DEFAULT_FIREWALL_ALIAS: &str = "SpudGuardQuarantine";
/// Default MikroTik address list.
pub const DEFAULT_MIKROTIK_LIST: &str = "spudguard_quarantine";
/// Default UniFi site.
pub const DEFAULT_UNIFI_SITE: &str = "default";
/// The Proxmox guest NIC a VLAN quarantine retags.
pub const DEFAULT_PVE_NIC: &str = "net0";
/// `quarantine_vlan_or_group` value that puts an `nftables` quarantine on the host itself
/// (input/output) rather than on a gateway's forward path.
pub const NFT_HOST_LOCAL_GROUP: &str = "host_local";
/// The command word every SSH forced-command helper receives first.
pub const SSH_HELPER_COMMAND: &str = "spudguard-network-host";
/// Default local `nft`.
pub const DEFAULT_NFT_PROGRAM: &str = "/usr/sbin/nft";
/// Default `ssh`.
pub const DEFAULT_SSH_PROGRAM: &str = "/usr/bin/ssh";
/// `known_hosts` (pinned host keys) inside the keys directory.
pub const SSH_KNOWN_HOSTS_FILE: &str = "known_hosts";
/// Schema of the JSON a forced-command SSH helper receives on stdin.
pub const SSH_HELPER_SCHEMA: &str = "spudguard.network-host-ssh.v1";

/// What a network host did.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct QuarantineDispatchOutcome {
    /// Whether the quarantine is (believed) in force after this call: for a quarantine, true
    /// only when confirmed; for a release, false only when confirmed; for a status, present.
    pub applied: bool,
    /// Whether the network host affirmatively confirmed the requested change for this target
    /// (quarantine in force, or release done). `false` is never success: the coordinator keeps
    /// such a lease in `pending_reconciliation` / `pending_release`.
    pub confirmed: bool,
    /// What the release needs (entry id, alias id, backup path, original options…).
    pub provider_ref: Option<String>,
    /// Short, secret-free description.
    pub detail: String,
}

/// What a kind of network host can promise, shown to the operator beside each host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ProviderSafetyCapabilities {
    /// The network host itself ends the quarantine at the lease's end (a router-side or kernel
    /// timeout), even if the manager is gone.
    pub native_expiry: bool,
    /// SpudGuard itself puts (and, where it can, checks) the manager's escape hatch into the
    /// same change; otherwise it depends on the network host's own configuration.
    pub verified_manager_escape_hatch: bool,
}

/// The capabilities of a configured network host, from its kind and route.
pub fn provider_safety_capabilities(host: &NetworkHostConfig) -> ProviderSafetyCapabilities {
    let route = route_of(&host.endpoint).ok();
    let http = matches!(route, Some(Route::Http(_)));
    let ssh = matches!(route, Some(Route::Ssh(_)));
    let (native_expiry, hatch) = match host.kind {
        // `address-list` entries carry the lease as their router-side timeout.
        NetworkHostKind::Mikrotik => (http, false),
        // One atomic `nft -f` script: the timed set element and the manager's accept rules.
        NetworkHostKind::LinuxNftables => (!http, !http),
        // OpenWrt over SSH runs the same kernel-timed `nft -f` script (`fw4`); HTTP `ubus`
        // depends on the site's rpcd plugin.
        NetworkHostKind::Openwrt => (ssh, ssh),
        // The API route adds the manager's rules, then checks them and the policy.
        NetworkHostKind::Proxmox => (false, http),
        NetworkHostKind::Unifi | NetworkHostKind::Opnsense | NetworkHostKind::Pfsense | NetworkHostKind::Webhook => {
            (false, false)
        }
    };
    ProviderSafetyCapabilities { native_expiry, verified_manager_escape_hatch: hatch }
}

/// A boxed future, so the backend stays object-safe without `async_trait`.
pub type BackendFuture<'a> = Pin<Box<dyn Future<Output = Result<QuarantineDispatchOutcome, String>> + Send + 'a>>;

/// Where a quarantine is applied. [`UniversalNetworkHostDriver`] is the real one; tests inject
/// their own.
pub trait NetworkHostBackend: Send + Sync {
    /// Read (never change) and validate what an exact release will need, before anything is
    /// changed: its `provider_ref` is journaled in the ledger and handed to
    /// [`Self::quarantine`]. The default journals nothing.
    fn prepare_quarantine<'a>(
        &'a self,
        host: &'a NetworkHostConfig,
        target: &'a QuarantineTarget,
        now: i64,
    ) -> BackendFuture<'a> {
        let _ = (host, target, now);
        Box::pin(async { Ok(outcome(false, false, None, "nothing to journal before the change")) })
    }
    /// Quarantine `target` on `host`. `prepared` is the journal [`Self::prepare_quarantine`]
    /// returned (a Proxmox VE quarantine refuses to start without it).
    fn quarantine<'a>(
        &'a self,
        host: &'a NetworkHostConfig,
        target: &'a QuarantineTarget,
        prepared: Option<&'a str>,
        now: i64,
    ) -> BackendFuture<'a>;
    /// Release it, with what the quarantine returned.
    fn release<'a>(
        &'a self,
        host: &'a NetworkHostConfig,
        target: &'a QuarantineTarget,
        provider_ref: Option<&'a str>,
        now: i64,
    ) -> BackendFuture<'a>;
    /// Whether it is in force.
    fn status<'a>(
        &'a self,
        host: &'a NetworkHostConfig,
        target: &'a QuarantineTarget,
        provider_ref: Option<&'a str>,
        now: i64,
    ) -> BackendFuture<'a>;
    /// Reach the host without changing anything.
    fn test_connection<'a>(&'a self, host: &'a NetworkHostConfig, now: i64) -> BackendFuture<'a>;
    /// What this kind of network host can promise.
    fn capabilities(&self, host: &NetworkHostConfig) -> ProviderSafetyCapabilities {
        provider_safety_capabilities(host)
    }
}

/// An SSH destination parsed from `ssh://[user@]host[:port]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshDestination {
    /// Login name.
    pub user: Option<String>,
    /// Host name or address (an IPv6 address without brackets).
    pub host: String,
    /// Port.
    pub port: Option<u16>,
}

/// How an endpoint is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Route {
    Local,
    Ssh(SshDestination),
    Http(String),
}

fn route_of(endpoint: &str) -> Result<Route, String> {
    if endpoint == "local" {
        return Ok(Route::Local);
    }
    if let Some(rest) = endpoint.strip_prefix("ssh://") {
        return parse_ssh_destination(rest).map(Route::Ssh);
    }
    if endpoint.starts_with("https://") || endpoint.starts_with("http://") {
        return Ok(Route::Http(endpoint.to_owned()));
    }
    Err("endpoint_invalid".to_owned())
}

/// Parse the part of an `ssh://` endpoint after the scheme.
pub fn parse_ssh_destination(rest: &str) -> Result<SshDestination, String> {
    let bad = || "ssh_endpoint_invalid".to_owned();
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains('/') {
        return Err(bad());
    }
    let (user, host_port) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    if let Some(u) = user {
        let ok = !u.is_empty()
            && u.len() <= 32
            && !u.starts_with('-')
            && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if !ok {
            return Err(bad());
        }
    }
    let (host, port) = if let Some(after) = host_port.strip_prefix('[') {
        let (inner, tail) = after.split_once(']').ok_or_else(bad)?;
        inner.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
        let port = match tail {
            "" => None,
            t => Some(t.strip_prefix(':').ok_or_else(bad)?),
        };
        (inner.to_owned(), port)
    } else {
        match host_port.split_once(':') {
            Some((h, p)) => (h.to_owned(), Some(p)),
            None => (host_port.to_owned(), None),
        }
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['-', '.'])
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    if !host_ok {
        return Err(bad());
    }
    let port = match port {
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n != 0 && !p.starts_with('+') => Some(n),
            _ => return Err(bad()),
        },
        None => None,
    };
    Ok(SshDestination { user: user.map(str::to_owned), host, port })
}

/// The argv given to `ssh` for one forced-command call: no user configuration (`-F
/// /dev/null`), no agent, no forwarding, batch mode, pinned host keys, one identity.
pub fn ssh_argv(
    dest: &SshDestination,
    key_path: &Path,
    known_hosts: &Path,
    words: &[&str],
) -> Result<Vec<String>, String> {
    let path_ok = |p: &Path| {
        p.to_str()
            .is_some_and(|s| s.starts_with('/') && !s.chars().any(|c| c.is_control() || c.is_whitespace() || c == '"'))
    };
    if !path_ok(key_path) || !path_ok(known_hosts) {
        return Err("ssh_key_path_invalid".to_owned());
    }
    let word_ok = |w: &str| {
        !w.is_empty() && !w.starts_with('-') && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    };
    if !words.iter().all(|w| word_ok(w)) {
        return Err("ssh_command_word_invalid".to_owned());
    }
    let mut argv: Vec<String> = [
        "-F",
        "/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ConnectTimeout=10",
        "-T",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    argv.push("-o".to_owned());
    argv.push(format!("UserKnownHostsFile={}", known_hosts.display()));
    argv.push("-i".to_owned());
    argv.push(key_path.display().to_string());
    if let Some(port) = dest.port {
        argv.push("-p".to_owned());
        argv.push(port.to_string());
    }
    if let Some(user) = &dest.user {
        argv.push("-l".to_owned());
        argv.push(user.clone());
    }
    argv.push("--".to_owned());
    argv.push(dest.host.clone());
    argv.push(SSH_HELPER_COMMAND.to_owned());
    argv.extend(words.iter().map(|w| (*w).to_owned()));
    Ok(argv)
}

/// Run `program` with `args` (no shell), `stdin` written to it, and at most
/// [`MAX_PROGRAM_OUTPUT_BYTES`] of its standard output kept. Returns `(exited_zero, exit_code, stdout)`.
async fn run_program_with_status(
    program: &Path,
    args: &[String],
    stdin: &[u8],
    timeout: Duration,
) -> Result<(bool, i32, Vec<u8>), String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|_| "program_spawn_failed".to_owned())?;
    let run = async {
        if let Some(mut input) = child.stdin.take() {
            input.write_all(stdin).await.map_err(|_| "program_stdin_failed".to_owned())?;
            input.shutdown().await.map_err(|_| "program_stdin_failed".to_owned())?;
        }
        let mut out = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let cap = u64::try_from(MAX_PROGRAM_OUTPUT_BYTES).unwrap_or(u64::MAX).saturating_add(1);
            stdout.take(cap).read_to_end(&mut out).await.map_err(|_| "program_output_failed".to_owned())?;
        }
        let status = child.wait().await.map_err(|_| "program_wait_failed".to_owned())?;
        Ok::<_, String>((status, out))
    };
    let (status, out) = tokio::time::timeout(timeout, run).await.map_err(|_| "program_timeout".to_owned())??;
    if out.len() > MAX_PROGRAM_OUTPUT_BYTES {
        return Err("program_output_too_large".to_owned());
    }
    Ok((status.success(), status.code().unwrap_or(-1), out))
}

/// Run `program` with `args` (no shell), `stdin` written to it, and at most
/// [`MAX_PROGRAM_OUTPUT_BYTES`] of its standard output kept. Fails on timeout or a non-zero exit.
pub(crate) async fn run_program(
    program: &Path,
    args: &[String],
    stdin: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let (ok, code, out) = run_program_with_status(program, args, stdin, timeout).await?;
    if !ok {
        return Err(format!("program_exit_{code}"));
    }
    Ok(out)
}

fn bounded_ref(text: &str) -> Option<String> {
    let clean: String = text.chars().filter(|c| !c.is_control()).take(MAX_PROVIDER_REF_CHARS).collect();
    (!clean.is_empty()).then_some(clean)
}

fn json_of(body: &str) -> Option<serde_json::Value> {
    serde_json::from_str(body).ok()
}

fn outcome(
    applied: bool,
    confirmed: bool,
    provider_ref: Option<String>,
    detail: impl Into<String>,
) -> QuarantineDispatchOutcome {
    QuarantineDispatchOutcome { applied, confirmed, provider_ref, detail: detail.into() }
}

/// The outcome of a quarantine (`in force` only when confirmed) or a release (`removed` only
/// when confirmed).
fn changed(
    action: DriverAction,
    confirmed: bool,
    provider_ref: Option<String>,
    detail: impl Into<String>,
) -> QuarantineDispatchOutcome {
    let applied = match action {
        DriverAction::Release => !confirmed,
        DriverAction::Quarantine | DriverAction::Status => confirmed,
    };
    outcome(applied, confirmed, provider_ref, detail)
}

/// Whether `a` states, explicitly, that `action` is done: `status` is `"quarantined"` (a
/// quarantine) or `"released"` (a release), or `applied: true` with `action` naming the same
/// action. A member that contradicts it (`ok: false`, `quarantined: false` or `applied: false`
/// after a quarantine, `quarantined: true` or `released: false` after a release, an `action`
/// naming another action) or any other `status` states nothing. A bare `ok: true` states nothing.
fn affirms_state(a: &serde_json::Map<String, serde_json::Value>, action: DriverAction) -> bool {
    let flag = |k: &str| a.get(k).and_then(serde_json::Value::as_bool);
    if flag("ok") == Some(false) || flag("applied") == Some(false) {
        return false;
    }
    let (state, contradicted) = match action {
        DriverAction::Quarantine => {
            ("quarantined", flag("quarantined") == Some(false) || flag("released") == Some(true))
        }
        DriverAction::Release => ("released", flag("quarantined") == Some(true) || flag("released") == Some(false)),
        DriverAction::Status => return false,
    };
    if contradicted {
        return false;
    }
    if let Some(named) = a.get("action")
        && named.as_str() != Some(action_word(action))
    {
        return false;
    }
    match a.get("status") {
        Some(status) => status.as_str() == Some(state),
        None => flag("applied") == Some(true) && a.get("action").is_some(),
    }
}

/// Whether an answer (a webhook's body, an SSH helper's output) affirmatively confirms `action`
/// for this lease: a JSON object naming this exact `lease_id`, and an explicit state for the
/// action ([`affirms_state`]: `status: "quarantined"` / `"released"`, or `applied: true` with
/// `action: "quarantine"` / `"release"`). A bare `{"ok": true}`, a missing or other `lease_id`,
/// a non-JSON or empty answer confirms nothing: the lease waits in `pending_reconciliation` /
/// `pending_release`.
pub(crate) fn confirm_answer(answer: Option<&serde_json::Value>, action: DriverAction, lease_id: &str) -> bool {
    let Some(a) = answer.and_then(serde_json::Value::as_object) else { return false };
    if lease_id.is_empty() || a.get("lease_id").and_then(serde_json::Value::as_str) != Some(lease_id) {
        return false;
    }
    affirms_state(a, action)
}

/// Whether an OpenWrt ubus result payload affirmatively confirms `action` for this target: an
/// object naming exactly the target's address as `ip`, a `lease_id` (if any) that matches, and an
/// explicit state for the action ([`affirms_state`]). An empty result confirms nothing.
pub(crate) fn confirm_ubus_result(data: &serde_json::Value, action: DriverAction, target: &QuarantineTarget) -> bool {
    let Some(a) = data.as_object() else { return false };
    let Some(want) = target.target_ip.map(|ip| ip.to_canonical()) else { return false };
    let named =
        a.get("ip").and_then(serde_json::Value::as_str).and_then(|ip| ip.trim().parse::<std::net::IpAddr>().ok());
    if named.map(|ip| ip.to_canonical()) != Some(want) {
        return false;
    }
    if let Some(id) = a.get("lease_id")
        && id.as_str() != Some(target.lease_id.as_str())
    {
        return false;
    }
    affirms_state(a, action)
}

/// Whether a listing (an `nft list set` or firewall alias body) names exactly `ip`, token by
/// token — never a substring like `"192.0.2.1"` matching `"192.0.2.10"`.
pub(crate) fn lists_address(out: &[u8], ip: std::net::IpAddr) -> bool {
    let text = String::from_utf8_lossy(out);
    let want = ip.to_canonical();
    text.split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | '{' | '}' | ';' | '"' | '[' | ']'))
        .filter(|t| !t.is_empty())
        .any(|t| t.parse::<std::net::IpAddr>().is_ok_and(|a| a.to_canonical() == want))
}

/// Fail closed when a firewall alias already holds `target.manager_ip` or any `protected_ips`.
pub(crate) fn check_alias_excludes_protected(body: &str, target: &QuarantineTarget) -> Result<(), String> {
    let bytes = body.as_bytes();
    if lists_address(bytes, target.manager_ip) {
        return Err("alias_contains_manager_ip".to_owned());
    }
    if target.protected_ips.iter().any(|ip| lists_address(bytes, *ip)) {
        return Err("alias_contains_protected_ip".to_owned());
    }
    Ok(())
}

/// Fail closed when a UniFi station reply reports that the target MAC currently holds the
/// manager IP or any protected infrastructure IP.
pub(crate) fn check_unifi_station_not_protected(
    answer: &serde_json::Value,
    target: &QuarantineTarget,
) -> Result<(), String> {
    let Some(entry) = answer.get("data").and_then(|d| d.get(0)).and_then(serde_json::Value::as_object) else {
        return Ok(());
    };
    let manager = target.manager_ip.to_canonical();
    for field in ["ip", "last_ip", "fixed_ip"] {
        if let Some(ip) =
            entry.get(field).and_then(serde_json::Value::as_str).and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
        {
            let ip = ip.to_canonical();
            if ip == manager || target.protected_ips.iter().any(|p| p.to_canonical() == ip) {
                return Err("unifi_target_mac_holds_protected_ip".to_owned());
            }
        }
    }
    Ok(())
}

/// Fail closed when a remote webhook or OpenWrt `ubus` handler explicitly reports that the
/// required manager escape hatch was NOT applied.
pub(crate) fn check_reply_escape_hatch(
    answer: Option<&serde_json::Value>,
    keep_manager_access: bool,
) -> Result<(), String> {
    if !keep_manager_access {
        return Ok(());
    }
    let Some(obj) = answer.and_then(serde_json::Value::as_object) else {
        return Ok(());
    };
    for key in ["escape_hatch_applied", "escape_hatch_verified", "keep_manager_access"] {
        if obj.get(key).and_then(serde_json::Value::as_bool) == Some(false) {
            return Err("escape_hatch_not_applied".to_owned());
        }
    }
    Ok(())
}

fn action_word(action: DriverAction) -> &'static str {
    match action {
        DriverAction::Quarantine => "quarantine",
        DriverAction::Release => "release",
        DriverAction::Status => "status",
    }
}

/// The real dispatcher.
#[derive(Clone, Debug)]
pub struct UniversalNetworkHostDriver {
    keys_dir: PathBuf,
    nft_program: PathBuf,
    ssh_program: PathBuf,
    http_timeout_secs: u64,
    program_timeout: Duration,
}

impl UniversalNetworkHostDriver {
    /// A driver loading key files from the owner-only `keys_dir`.
    pub fn new(keys_dir: PathBuf) -> Self {
        UniversalNetworkHostDriver {
            keys_dir,
            nft_program: PathBuf::from(DEFAULT_NFT_PROGRAM),
            ssh_program: PathBuf::from(DEFAULT_SSH_PROGRAM),
            http_timeout_secs: DEFAULT_NETWORK_HOST_TIMEOUT_SECS,
            program_timeout: Duration::from_secs(DEFAULT_PROGRAM_TIMEOUT_SECS),
        }
    }

    /// Use another `nft` (a drill or test stand-in).
    pub fn with_nft_program(mut self, program: PathBuf) -> Self {
        self.nft_program = program;
        self
    }

    /// Use another `ssh`.
    pub fn with_ssh_program(mut self, program: PathBuf) -> Self {
        self.ssh_program = program;
        self
    }

    /// HTTP timeout (clamped by the transport to 2..=30 s).
    pub fn with_http_timeout_secs(mut self, secs: u64) -> Self {
        self.http_timeout_secs = secs;
        self
    }

    /// The keys directory.
    pub fn keys_dir(&self) -> &Path {
        &self.keys_dir
    }

    /// The key file a host names, checked: owner-only, and hashing to its `secret_sha256`.
    fn key_path(&self, host: &NetworkHostConfig) -> Result<Option<PathBuf>, String> {
        let Some(digest) = host.secret_sha256.as_deref() else { return Ok(None) };
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err("secret_sha256_invalid".to_owned());
        }
        check_private_dir(&self.keys_dir).map_err(|e| format!("keys_dir_{}", e.code()))?;
        Ok(Some(self.keys_dir.join(format!("{digest}.key"))))
    }

    /// The secret bytes of a host's key file, only when they hash to its `secret_sha256`. A
    /// trailing newline is part of the digest but not of the secret.
    fn load_secret(&self, host: &NetworkHostConfig) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let Some(path) = self.key_path(host)? else { return Ok(None) };
        let bytes = Zeroizing::new(
            read_private_file_bounded(&path, MAX_KEY_FILE_BYTES, ModeRule::OwnerOnly)
                .map_err(|e| format!("key_file_{}", e.code()))?,
        );
        let want = host.secret_sha256.as_deref().unwrap_or_default();
        if sha256_hex(&bytes).as_str() != want {
            return Err("secret_digest_mismatch".to_owned());
        }
        let mut end = bytes.len();
        while end > 0 && matches!(bytes.get(end - 1), Some(b'\n' | b'\r')) {
            end -= 1;
        }
        let secret = Zeroizing::new(bytes.get(..end).unwrap_or_default().to_vec());
        if secret.is_empty() {
            return Err("secret_empty".to_owned());
        }
        Ok(Some(secret))
    }

    fn secret_text(secret: &[u8]) -> Result<Zeroizing<String>, String> {
        let text = std::str::from_utf8(secret).map_err(|_| "secret_not_text".to_owned())?;
        if text.chars().any(char::is_control) {
            return Err("secret_not_text".to_owned());
        }
        Ok(Zeroizing::new(text.to_owned()))
    }

    /// The HTTP authentication a host's configuration names.
    fn http_auth(&self, host: &NetworkHostConfig, now: i64) -> Result<NetworkHttpAuth, String> {
        let secret = self.load_secret(host)?;
        let need = || secret.as_deref().map(|s| s.to_vec()).ok_or_else(|| "secret_sha256_required".to_owned());
        Ok(match host.auth {
            NetworkHostAuth::None => NetworkHttpAuth::None,
            NetworkHostAuth::ApiKeyHeader => {
                let header = match host.kind {
                    NetworkHostKind::Unifi => "X-API-KEY",
                    _ => "X-API-Key",
                };
                NetworkHttpAuth::ApiKeyHeader {
                    header: header.to_owned(),
                    value: Self::secret_text(&Zeroizing::new(need()?))?,
                }
            }
            NetworkHostAuth::Bearer => NetworkHttpAuth::Bearer(Self::secret_text(&Zeroizing::new(need()?))?),
            NetworkHostAuth::Basic => {
                NetworkHttpAuth::Basic { user_and_pass: Self::secret_text(&Zeroizing::new(need()?))? }
            }
            NetworkHostAuth::ProxmoxToken => {
                NetworkHttpAuth::ProxmoxToken(Self::secret_text(&Zeroizing::new(need()?))?)
            }
            NetworkHostAuth::HmacSha256 => {
                NetworkHttpAuth::HmacSha256 { secret: Zeroizing::new(need()?), timestamp: now }
            }
            NetworkHostAuth::SshForcedCommand => return Err("auth_not_http".to_owned()),
        })
    }

    async fn send(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        method: &str,
        path: &str,
        body: Option<String>,
        auth: &NetworkHttpAuth,
    ) -> Result<NetworkHttpResponse, String> {
        let req = NetworkHttpRequest {
            method: method.to_owned(),
            base_url: base.to_owned(),
            path: path.to_owned(),
            content_type: body.as_ref().map(|_| "application/json".to_owned()),
            body,
            auth: auth.clone(),
            timeout_secs: self.http_timeout_secs,
            tls_pin_sha256: host.tls_pin_sha256.clone(),
        };
        let resp = send_network_host_http(&req).await?;
        if !resp.is_success() {
            return Err(format!("network_host_http_{}", resp.status));
        }
        Ok(resp)
    }

    async fn send_spec(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        spec: &NetworkDriverHttpSpec,
        auth: &NetworkHttpAuth,
    ) -> Result<NetworkHttpResponse, String> {
        let body = (!spec.body_json.is_empty()).then(|| spec.body_json.clone());
        self.send(host, base, spec.method, &spec.path, body, auth).await
    }

    async fn run_ssh_with_status(
        &self,
        host: &NetworkHostConfig,
        dest: &SshDestination,
        words: &[&str],
        stdin: &[u8],
    ) -> Result<(bool, i32, Vec<u8>), String> {
        let key = self.key_path(host)?.ok_or_else(|| "secret_sha256_required".to_owned())?;
        // The key must exist, be owner-only and match its digest before ssh is handed its path.
        self.load_secret(host)?;
        let known_hosts = self.keys_dir.join(SSH_KNOWN_HOSTS_FILE);
        check_private_file(&known_hosts, ModeRule::OwnerOnly).map_err(|e| format!("known_hosts_{}", e.code()))?;
        let argv = ssh_argv(dest, &key, &known_hosts, words)?;
        run_program_with_status(&self.ssh_program, &argv, stdin, self.program_timeout).await
    }

    async fn run_ssh(
        &self,
        host: &NetworkHostConfig,
        dest: &SshDestination,
        words: &[&str],
        stdin: &[u8],
    ) -> Result<Vec<u8>, String> {
        let (ok, code, out) = self.run_ssh_with_status(host, dest, words, stdin).await?;
        if !ok {
            return Err(format!("program_exit_{code}"));
        }
        Ok(out)
    }

    /// One forced-command SSH call with discrete `words`, whose answer may be
    /// `{"ok":bool,"provider_ref":…,"detail":…}` (even on a non-zero refusal exit).
    async fn ssh_json_words(
        &self,
        host: &NetworkHostConfig,
        dest: &SshDestination,
        words: &[&str],
        request: &serde_json::Value,
    ) -> Result<(Option<String>, Option<serde_json::Value>), String> {
        let body = serde_json::to_vec(request).map_err(|_| "ssh_request_invalid".to_owned())?;
        let (ok, code, out) = self.run_ssh_with_status(host, dest, words, &body).await?;
        let text = String::from_utf8_lossy(&out);
        let answer = json_of(text.trim());
        if let Some(a) = &answer
            && a.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
        {
            return Err("ssh_helper_refused".to_owned());
        }
        if !ok {
            return Err(format!("program_exit_{code}"));
        }
        let provider_ref =
            answer.as_ref().and_then(|a| a.get("provider_ref")).and_then(|v| v.as_str()).and_then(bounded_ref);
        Ok((provider_ref, answer))
    }

    /// One forced-command SSH call whose answer may be `{"ok":bool,"provider_ref":…,"detail":…}`.
    async fn ssh_json(
        &self,
        host: &NetworkHostConfig,
        dest: &SshDestination,
        action: &str,
        request: &serde_json::Value,
    ) -> Result<(Option<String>, Option<serde_json::Value>), String> {
        self.ssh_json_words(host, dest, &[action], request).await
    }

    fn ssh_request(
        host: &NetworkHostConfig,
        target: &QuarantineTarget,
        action: DriverAction,
        provider_ref: Option<&str>,
        now: i64,
    ) -> Result<serde_json::Value, String> {
        let spec = build_webhook_spec(target, action).map_err(str::to_owned)?;
        let target_json: serde_json::Value =
            serde_json::from_str(&spec.body_json).map_err(|_| "ssh_request_invalid".to_owned())?;
        Ok(json!({
            "schema": SSH_HELPER_SCHEMA,
            "kind": host.kind.code(),
            "action": action_word(action),
            "group": host.quarantine_vlan_or_group,
            "site_or_node": host.site_or_node,
            "provider_ref": provider_ref,
            "keep_manager_access": host.keep_manager_access,
            "expires_at_unix": now.saturating_add(i64::from(target.lease_secs)),
            "target": target_json,
        }))
    }

    /// Check what every action checks first.
    fn admit(host: &NetworkHostConfig, target: &QuarantineTarget, action: DriverAction) -> Result<Route, String> {
        host.validate().map_err(str::to_owned)?;
        target.validate().map_err(str::to_owned)?;
        if action == DriverAction::Quarantine && !host.enabled {
            return Err("network_host_disabled".to_owned());
        }
        if action == DriverAction::Quarantine && !host.keep_manager_access {
            return Err("manager_escape_hatch_required".to_owned());
        }
        route_of(&host.endpoint)
    }

    /// The one entry point every action goes through. `prepared` is a quarantine's journal.
    async fn dispatch(
        &self,
        host: &NetworkHostConfig,
        target: &QuarantineTarget,
        action: DriverAction,
        prepared: Option<&str>,
        provider_ref: Option<&str>,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let route = Self::admit(host, target, action)?;
        match host.kind {
            NetworkHostKind::LinuxNftables => self.nftables(host, &route, target, action, provider_ref, now).await,
            NetworkHostKind::Openwrt if matches!(route, Route::Ssh(_)) => {
                self.nftables(host, &route, target, action, provider_ref, now).await
            }
            NetworkHostKind::Proxmox => self.proxmox(host, &route, target, action, prepared, provider_ref, now).await,
            kind => match route {
                Route::Ssh(dest) => {
                    let request = Self::ssh_request(host, target, action, provider_ref, now)?;
                    let (reference, answer) = self.ssh_json(host, &dest, action_word(action), &request).await?;
                    if action == DriverAction::Quarantine {
                        check_reply_escape_hatch(answer.as_ref(), host.keep_manager_access)?;
                    }
                    let confirmed = confirm_answer(answer.as_ref(), action, &target.lease_id);
                    let reference = reference.or_else(|| provider_ref.map(str::to_owned));
                    let detail =
                        format!("{} helper over SSH: {} (confirmed={confirmed})", kind.label(), action_word(action));
                    Ok(match action {
                        DriverAction::Status => {
                            let on = answer
                                .as_ref()
                                .and_then(|a| a.get("quarantined"))
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            outcome(on, answer.is_some(), reference, detail)
                        }
                        _ => changed(action, confirmed, reference, detail),
                    })
                }
                Route::Local => Err("endpoint_local_not_allowed".to_owned()),
                Route::Http(base) => {
                    let auth = self.http_auth(host, now)?;
                    match kind {
                        NetworkHostKind::Unifi => self.unifi(host, &base, target, action, &auth).await,
                        NetworkHostKind::Opnsense => self.opnsense(host, &base, target, action, &auth).await,
                        NetworkHostKind::Pfsense => {
                            self.pfsense(host, &base, target, action, provider_ref, &auth).await
                        }
                        NetworkHostKind::Mikrotik => {
                            self.mikrotik(host, &base, target, action, provider_ref, &auth).await
                        }
                        NetworkHostKind::Openwrt => self.openwrt(host, &base, target, action, &auth).await,
                        NetworkHostKind::Webhook => {
                            self.webhook(host, &base, target, action, provider_ref, &auth).await
                        }
                        NetworkHostKind::LinuxNftables | NetworkHostKind::Proxmox => Err("unreachable_kind".to_owned()),
                    }
                }
            },
        }
    }

    // ---- UniFi ---------------------------------------------------------------------------

    async fn unifi(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        target: &QuarantineTarget,
        action: DriverAction,
        auth: &NetworkHttpAuth,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let site = host.site_or_node.as_deref().unwrap_or(DEFAULT_UNIFI_SITE);
        let spec = build_unifi_spec(site, target, action).map_err(str::to_owned)?;
        let resp = self.send_spec(host, base, &spec, auth).await?;
        let answer = json_of(&resp.body);
        // `{"meta":{"rc":"ok"}}` is the controller's own success; anything else confirms nothing.
        let rc_ok = answer.as_ref().and_then(|v| v.get("meta")).and_then(|m| m.get("rc")).and_then(|r| r.as_str())
            == Some("ok");
        Ok(match action {
            DriverAction::Quarantine => {
                changed(action, rc_ok, None, format!("UniFi site {site}: client block confirmed={rc_ok}"))
            }
            DriverAction::Release => {
                changed(action, rc_ok, None, format!("UniFi site {site}: client unblock confirmed={rc_ok}"))
            }
            DriverAction::Status => {
                if let Some(a) = &answer {
                    check_unifi_station_not_protected(a, target)?;
                }
                let blocked = answer
                    .as_ref()
                    .and_then(|v| {
                        v.get("data")
                            .and_then(|d| d.get(0))
                            .and_then(|c| c.get("blocked"))
                            .and_then(serde_json::Value::as_bool)
                    })
                    .unwrap_or(false);
                outcome(blocked, rc_ok, None, format!("UniFi site {site}: client blocked={blocked}"))
            }
        })
    }

    // ---- OPNsense ------------------------------------------------------------------------

    async fn opnsense(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        target: &QuarantineTarget,
        action: DriverAction,
        auth: &NetworkHttpAuth,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let alias = host.quarantine_vlan_or_group.as_deref().unwrap_or(DEFAULT_FIREWALL_ALIAS);
        let spec = build_opnsense_spec(alias, target, action).map_err(str::to_owned)?;
        let resp = self.send_spec(host, base, &spec, auth).await?;
        // `alias_util/add|delete` answer `{"status":"done"}`.
        let done = json_of(&resp.body)
            .and_then(|v| {
                v.get("status")
                    .and_then(|s| s.as_str())
                    .map(|s| s.eq_ignore_ascii_case("done") || s.eq_ignore_ascii_case("ok"))
            })
            .unwrap_or(false);
        Ok(match action {
            DriverAction::Quarantine => {
                changed(action, done, None, format!("OPNsense alias {alias}: address add confirmed={done}"))
            }
            DriverAction::Release => {
                changed(action, done, None, format!("OPNsense alias {alias}: address removal confirmed={done}"))
            }
            DriverAction::Status => {
                let present = target.target_ip.is_some_and(|ip| lists_address(resp.body.as_bytes(), ip));
                outcome(present, true, None, format!("OPNsense alias {alias}: present={present}"))
            }
        })
    }

    // ---- pfSense -------------------------------------------------------------------------

    async fn pfsense_alias_id(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        alias: &str,
        target: &QuarantineTarget,
        auth: &NetworkHttpAuth,
    ) -> Result<(u32, String), String> {
        let spec = build_pfsense_spec(alias, target, DriverAction::Status).map_err(str::to_owned)?;
        let resp = self.send_spec(host, base, &spec, auth).await?;
        let value = json_of(&resp.body).ok_or_else(|| "pfsense_reply_invalid".to_owned())?;
        let data = value.get("data").ok_or_else(|| "pfsense_reply_invalid".to_owned())?;
        let entries: Vec<&serde_json::Value> = match data {
            serde_json::Value::Array(a) => a.iter().collect(),
            other => vec![other],
        };
        let entry = entries
            .into_iter()
            .find(|e| e.get("name").and_then(|n| n.as_str()).is_none_or(|n| n == alias))
            .ok_or_else(|| "pfsense_alias_not_found".to_owned())?;
        let id = entry
            .get("id")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| "pfsense_alias_id_invalid".to_owned())?;
        Ok((id, resp.body))
    }

    async fn pfsense(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        target: &QuarantineTarget,
        action: DriverAction,
        provider_ref: Option<&str>,
        auth: &NetworkHttpAuth,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let alias = host.quarantine_vlan_or_group.as_deref().unwrap_or(DEFAULT_FIREWALL_ALIAS);
        match action {
            DriverAction::Status => {
                let (id, body) = self.pfsense_alias_id(host, base, alias, target, auth).await?;
                let present = target.target_ip.is_some_and(|ip| lists_address(body.as_bytes(), ip));
                Ok(outcome(
                    present,
                    true,
                    Some(id.to_string()),
                    format!("pfSense alias {alias} (id {id}): present={present}"),
                ))
            }
            DriverAction::Quarantine | DriverAction::Release => {
                let known =
                    provider_ref.and_then(|r| r.parse::<u32>().ok()).filter(|_| action == DriverAction::Release);
                let id = match known {
                    Some(id) => id,
                    None => {
                        let (id, body) = self.pfsense_alias_id(host, base, alias, target, auth).await?;
                        if action == DriverAction::Quarantine {
                            check_alias_excludes_protected(&body, target)?;
                        }
                        id
                    }
                };
                let spec = build_pfsense_change_spec(id, target, action).map_err(str::to_owned)?;
                let resp = self.send_spec(host, base, &spec, auth).await?;
                // The v2 API answers `{"code":200,"status":"ok",…}`.
                let done = json_of(&resp.body)
                    .map(|v| {
                        v.get("code").and_then(serde_json::Value::as_u64) == Some(200)
                            || v.get("status").and_then(|s| s.as_str()) == Some("ok")
                    })
                    .unwrap_or(false);
                let what = if action == DriverAction::Quarantine { "append" } else { "removal" };
                Ok(changed(
                    action,
                    done,
                    Some(id.to_string()),
                    format!("pfSense alias {alias} (id {id}): {what} confirmed={done}"),
                ))
            }
        }
    }

    // ---- MikroTik ------------------------------------------------------------------------

    fn mikrotik_entry_id(text: &str) -> Option<String> {
        let ok = text
            .strip_prefix('*')
            .is_some_and(|hex| (1..=16).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        ok.then(|| text.to_owned())
    }

    async fn mikrotik_lookup(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        list: &str,
        target: &QuarantineTarget,
        auth: &NetworkHttpAuth,
    ) -> Result<Option<String>, String> {
        let spec = build_mikrotik_spec(list, target, DriverAction::Status).map_err(str::to_owned)?;
        let resp = self.send_spec(host, base, &spec, auth).await?;
        let value = json_of(&resp.body).ok_or_else(|| "mikrotik_reply_invalid".to_owned())?;
        let entries = value.as_array().ok_or_else(|| "mikrotik_reply_invalid".to_owned())?;
        Ok(entries.iter().find_map(|e| e.get(".id").and_then(|v| v.as_str()).and_then(Self::mikrotik_entry_id)))
    }

    async fn mikrotik(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        target: &QuarantineTarget,
        action: DriverAction,
        provider_ref: Option<&str>,
        auth: &NetworkHttpAuth,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let list = host.quarantine_vlan_or_group.as_deref().unwrap_or(DEFAULT_MIKROTIK_LIST);
        match action {
            DriverAction::Quarantine => {
                let spec = build_mikrotik_spec(list, target, action).map_err(str::to_owned)?;
                let resp = self.send_spec(host, base, &spec, auth).await?;
                let answered = json_of(&resp.body).and_then(|v| {
                    ["ret", ".id"]
                        .iter()
                        .find_map(|k| v.get(*k).and_then(|x| x.as_str()).and_then(Self::mikrotik_entry_id))
                });
                let id = match answered {
                    Some(id) => Some(id),
                    None => self.mikrotik_lookup(host, base, list, target, auth).await?,
                };
                // Confirmed only by the entry the router names (in its answer or its list).
                let confirmed = id.is_some();
                Ok(changed(
                    action,
                    confirmed,
                    id,
                    format!(
                        "MikroTik list {list}: address added with a {} s router timeout (confirmed={confirmed})",
                        target.lease_secs
                    ),
                ))
            }
            DriverAction::Release => {
                let id = match provider_ref.and_then(Self::mikrotik_entry_id) {
                    Some(id) => Some(id),
                    None => self.mikrotik_lookup(host, base, list, target, auth).await?,
                };
                if let Some(id) = &id {
                    let spec = build_mikrotik_release_spec(target, id).map_err(str::to_owned)?;
                    self.send_spec(host, base, &spec, auth).await?;
                }
                // Confirmed only when the router's own list no longer holds the address.
                let left = self.mikrotik_lookup(host, base, list, target, auth).await?;
                let confirmed = left.is_none();
                Ok(changed(action, confirmed, id.or(left), format!("MikroTik list {list}: entry gone={confirmed}")))
            }
            DriverAction::Status => {
                let id = self.mikrotik_lookup(host, base, list, target, auth).await?;
                let present = id.is_some();
                Ok(outcome(present, true, id, format!("MikroTik list {list}: present={present}")))
            }
        }
    }

    // ---- OpenWrt -------------------------------------------------------------------------

    fn openwrt_base(endpoint: &str) -> String {
        let trimmed = endpoint.trim_end_matches('/');
        trimmed.strip_suffix("/ubus").unwrap_or(trimmed).to_owned()
    }

    fn is_ubus_session(s: &str) -> bool {
        s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn ubus_result(body: &str) -> Result<serde_json::Value, String> {
        let value = json_of(body).ok_or_else(|| "ubus_reply_invalid".to_owned())?;
        if value.get("error").is_some() {
            return Err("ubus_rpc_error".to_owned());
        }
        let result = value.get("result").and_then(|r| r.as_array()).ok_or_else(|| "ubus_reply_invalid".to_owned())?;
        match result.first().and_then(serde_json::Value::as_i64) {
            Some(0) => Ok(result.get(1).cloned().unwrap_or(serde_json::Value::Null)),
            Some(code) => Err(format!("ubus_error_{code}")),
            None => Err("ubus_reply_invalid".to_owned()),
        }
    }

    async fn openwrt_session(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        auth: &NetworkHttpAuth,
    ) -> Result<(Zeroizing<String>, NetworkHttpAuth), String> {
        match auth {
            NetworkHttpAuth::Basic { user_and_pass } => {
                let (user, pass) = user_and_pass.split_once(':').ok_or_else(|| "auth_value_invalid".to_owned())?;
                let login = Zeroizing::new(
                    serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "call",
                        "params": [UBUS_SESSION_PLACEHOLDER, "session", "login", {"username": user, "password": pass}],
                    }))
                    .map_err(|_| "ubus_login_invalid".to_owned())?,
                );
                let resp =
                    self.send(host, base, "POST", "/ubus", Some(login.to_string()), &NetworkHttpAuth::None).await?;
                let data = Self::ubus_result(&resp.body)?;
                let session = data
                    .get("ubus_rpc_session")
                    .and_then(|s| s.as_str())
                    .filter(|s| Self::is_ubus_session(s))
                    .ok_or_else(|| "ubus_login_failed".to_owned())?;
                Ok((Zeroizing::new(session.to_owned()), NetworkHttpAuth::None))
            }
            NetworkHttpAuth::Bearer(token) if Self::is_ubus_session(token) => {
                Ok((token.clone(), NetworkHttpAuth::None))
            }
            other => Ok((Zeroizing::new(UBUS_SESSION_PLACEHOLDER.to_owned()), other.clone())),
        }
    }

    async fn openwrt(
        &self,
        host: &NetworkHostConfig,
        endpoint: &str,
        target: &QuarantineTarget,
        action: DriverAction,
        auth: &NetworkHttpAuth,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let base = Self::openwrt_base(endpoint);
        let spec = build_openwrt_spec(target, action).map_err(str::to_owned)?;
        let (session, call_auth) = self.openwrt_session(host, &base, auth).await?;
        let body = Zeroizing::new(spec.body_json.replace(UBUS_SESSION_PLACEHOLDER, &session));
        let resp = self.send(host, &base, spec.method, &spec.path, Some(body.to_string()), &call_auth).await?;
        // A ubus status 0 is the object's own success; any other status is already an error.
        let data = Self::ubus_result(&resp.body)?;
        // Status 0 alone confirms nothing: the payload must name this target's address and the
        // requested state.
        Ok(match action {
            DriverAction::Quarantine | DriverAction::Release => {
                if action == DriverAction::Quarantine {
                    check_reply_escape_hatch(Some(&data), host.keep_manager_access)?;
                }
                let confirmed = confirm_ubus_result(&data, action, target);
                changed(
                    action,
                    confirmed,
                    None,
                    format!("OpenWrt ubus {OPENWRT_UBUS_OBJECT}: {} confirmed={confirmed}", action_word(action)),
                )
            }
            DriverAction::Status => {
                let present = data.get("quarantined").and_then(serde_json::Value::as_bool).unwrap_or(false);
                outcome(present, true, None, format!("OpenWrt ubus {OPENWRT_UBUS_OBJECT}: quarantined={present}"))
            }
        })
    }

    // ---- Signed webhook ------------------------------------------------------------------

    async fn webhook(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        target: &QuarantineTarget,
        action: DriverAction,
        provider_ref: Option<&str>,
        auth: &NetworkHttpAuth,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let spec = build_webhook_spec(target, action).map_err(str::to_owned)?;
        let resp = self.send_spec(host, base, &spec, auth).await?;
        let answer = json_of(&resp.body);
        if answer.as_ref().and_then(|a| a.get("ok")).and_then(serde_json::Value::as_bool) == Some(false) {
            return Err("webhook_refused".to_owned());
        }
        if action == DriverAction::Quarantine {
            check_reply_escape_hatch(answer.as_ref(), host.keep_manager_access)?;
        }
        let reference =
            answer.as_ref().and_then(|a| a.get("provider_ref")).and_then(|v| v.as_str()).and_then(bounded_ref);
        let reference = reference.or_else(|| provider_ref.map(str::to_owned));
        let confirmed = confirm_answer(answer.as_ref(), action, &target.lease_id);
        let detail = format!("{}: {} (confirmed={confirmed})", host.kind.label(), action_word(action));
        Ok(match action {
            DriverAction::Status => {
                let on = answer
                    .as_ref()
                    .and_then(|a| a.get("quarantined"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                outcome(on, answer.is_some(), reference, detail)
            }
            _ => changed(action, confirmed, reference, detail),
        })
    }

    // ---- Linux nftables ------------------------------------------------------------------

    fn nft_placement_code(placement: NftPlacement) -> &'static str {
        match placement {
            NftPlacement::GatewayForward => "gateway_forward",
            NftPlacement::HostLocal => "host_local",
        }
    }

    fn nft_ssh_request(
        target: &QuarantineTarget,
        action: DriverAction,
        placement: NftPlacement,
        script: Option<&str>,
        provider_ref: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let ip = target.target_ip.map(|i| i.to_canonical()).ok_or_else(|| "target_ip_missing".to_owned())?;
        let protected_ips: Vec<String> = target.protected_ips.iter().map(|p| p.to_canonical().to_string()).collect();
        Ok(json!({
            "schema": SSH_HELPER_SCHEMA,
            "kind": NetworkHostKind::LinuxNftables.code(),
            "action": action_word(action),
            "placement": Self::nft_placement_code(placement),
            "lease_id": target.lease_id,
            "host_id": target.host_id,
            "target_ip": ip.to_string(),
            "lease_secs": target.lease_secs,
            "manager_ip": target.manager_ip.to_canonical().to_string(),
            "manager_allowed_ports": target.manager_allowed_ports,
            "protected_ips": protected_ips,
            "reason_code": target.reason_code,
            "script": script,
            "provider_ref": provider_ref,
        }))
    }

    /// `nft list set` of the quarantine set holding `ip`, run locally.
    async fn nft_local_lists(&self, ip: std::net::IpAddr) -> Result<bool, String> {
        let set = if ip.is_ipv4() {
            spud_execd::quarantine_host::NFT_SET_V4
        } else {
            spud_execd::quarantine_host::NFT_SET_V6
        };
        let args: Vec<String> = ["list", "set", "inet", spud_execd::quarantine_host::NFT_QUARANTINE_TABLE, set]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let out = run_program(&self.nft_program, &args, b"", self.program_timeout).await?;
        Ok(lists_address(&out, ip))
    }

    async fn nftables(
        &self,
        host: &NetworkHostConfig,
        route: &Route,
        target: &QuarantineTarget,
        action: DriverAction,
        provider_ref: Option<&str>,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let placement = if host.quarantine_vlan_or_group.as_deref() == Some(NFT_HOST_LOCAL_GROUP) {
            NftPlacement::HostLocal
        } else {
            NftPlacement::GatewayForward
        };
        let script = match action {
            DriverAction::Quarantine => Some(build_nft_quarantine_script(target, placement).map_err(str::to_owned)?),
            DriverAction::Release => Some(build_nft_release_script(target).map_err(str::to_owned)?),
            DriverAction::Status => None,
        };
        let ip = target.target_ip.map(|i| i.to_canonical()).ok_or_else(|| "target_ip_missing".to_owned())?;
        // After a change, the set itself is read back: exit status 0 alone confirms nothing.
        let expect_present = action == DriverAction::Quarantine;
        match route {
            Route::Local => match script {
                Some(script) => {
                    run_program(
                        &self.nft_program,
                        &["-f".to_owned(), "-".to_owned()],
                        script.as_bytes(),
                        self.program_timeout,
                    )
                    .await?;
                    let confirmed = matches!(self.nft_local_lists(ip).await, Ok(present) if present == expect_present);
                    Ok(changed(
                        action,
                        confirmed,
                        None,
                        format!(
                            "local nftables: {} ({} s kernel timeout, confirmed={confirmed})",
                            action_word(action),
                            target.lease_secs
                        ),
                    ))
                }
                None => {
                    let listed = self.nft_local_lists(ip).await;
                    let present = matches!(listed, Ok(true));
                    Ok(outcome(present, listed.is_ok(), None, format!("local nftables: present={present}")))
                }
            },
            Route::Ssh(dest) => {
                let request = Self::nft_ssh_request(target, action, placement, script.as_deref(), provider_ref)?;
                let (reference, answer) =
                    self.ssh_json_words(host, dest, &["nft", action_word(action)], &request).await?;
                let reference = reference.or_else(|| provider_ref.map(str::to_owned));
                let map = answer.as_ref().and_then(serde_json::Value::as_object);
                let same_ip = map
                    .and_then(|a| a.get("target_ip"))
                    .and_then(serde_json::Value::as_str)
                    .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                    .is_some_and(|a| a.to_canonical() == ip);
                if action == DriverAction::Status {
                    let same_action =
                        map.and_then(|a| a.get("action")).and_then(serde_json::Value::as_str) == Some("status");
                    let same_lease = map.and_then(|a| a.get("lease_id")).and_then(serde_json::Value::as_str)
                        == Some(target.lease_id.as_str());
                    let helper_confirmed =
                        map.and_then(|a| a.get("confirmed")).and_then(serde_json::Value::as_bool) == Some(true);
                    let present_opt = map.and_then(|a| a.get("quarantined")).and_then(serde_json::Value::as_bool);
                    let confirmed = same_action && same_lease && same_ip && helper_confirmed && present_opt.is_some();
                    let present = if confirmed { present_opt.unwrap_or(false) } else { false };
                    return Ok(outcome(present, confirmed, reference, format!("nftables over SSH: present={present}")));
                }
                let helper_confirmed =
                    map.and_then(|a| a.get("confirmed")).and_then(serde_json::Value::as_bool) == Some(true);
                let confirmed =
                    same_ip && helper_confirmed && confirm_answer(answer.as_ref(), action, &target.lease_id);
                Ok(changed(
                    action,
                    confirmed,
                    reference,
                    format!("nftables over SSH: {} (confirmed={confirmed})", action_word(action)),
                ))
            }
            Route::Http(base) => {
                let auth = self.http_auth(host, now)?;
                self.webhook(host, base, target, action, provider_ref, &auth).await
            }
        }
    }

    // ---- Proxmox VE ----------------------------------------------------------------------

    fn pve_paths(base: &str, host: &NetworkHostConfig, target: &QuarantineTarget) -> Result<(String, String), String> {
        let vmid = target.proxmox_vmid.ok_or_else(|| "proxmox_vmid_missing".to_owned())?;
        let node = target
            .proxmox_node
            .as_deref()
            .or(host.site_or_node.as_deref())
            .ok_or_else(|| "proxmox_node_missing".to_owned())?;
        if !node.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')) {
            return Err("proxmox_node_invalid".to_owned());
        }
        let prefix = if base.trim_end_matches('/').ends_with("/api2/json") { "" } else { "/api2/json" };
        let fw = format!("{prefix}/nodes/{node}/qemu/{vmid}/firewall");
        Ok((format!("{fw}/options"), format!("{fw}/rules")))
    }

    fn lease_comment(target: &QuarantineTarget) -> String {
        format!("spudguard:{}", target.lease_id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxmox(
        &self,
        host: &NetworkHostConfig,
        route: &Route,
        target: &QuarantineTarget,
        action: DriverAction,
        prepared: Option<&str>,
        provider_ref: Option<&str>,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        match route {
            Route::Http(base) => self.proxmox_api(host, base, target, action, prepared, provider_ref, now).await,
            Route::Ssh(dest) => self.proxmox_ssh(host, dest, target, action, prepared, provider_ref).await,
            Route::Local => Err("endpoint_local_not_allowed".to_owned()),
        }
    }

    /// The guest's firewall options, read and validated.
    async fn pve_options(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        options: &str,
        auth: &NetworkHttpAuth,
    ) -> Result<PveOptions, String> {
        let current = self.send(host, base, "GET", options, None, auth).await?;
        let data = json_of(&current.body)
            .and_then(|v| v.get("data").cloned())
            .ok_or_else(|| "proxmox_options_unreadable".to_owned())?;
        PveOptions::from_data(&data)
    }

    /// The positions of this lease's rules, and how many rules there are.
    async fn pve_lease_rules(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        rules: &str,
        comment: &str,
        auth: &NetworkHttpAuth,
    ) -> Result<(Vec<u64>, usize), String> {
        let listed = self.send(host, base, "GET", rules, None, auth).await?;
        let all = json_of(&listed.body)
            .and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned())
            .ok_or_else(|| "proxmox_rules_unreadable".to_owned())?;
        let mut ours = Vec::new();
        for r in &all {
            if r.get("comment").and_then(|c| c.as_str()) == Some(comment) {
                ours.push(
                    r.get("pos")
                        .and_then(serde_json::Value::as_u64)
                        .ok_or_else(|| "proxmox_rules_unreadable".to_owned())?,
                );
            }
        }
        Ok((ours, all.len()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxmox_api(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        target: &QuarantineTarget,
        action: DriverAction,
        prepared: Option<&str>,
        provider_ref: Option<&str>,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let auth = self.http_auth(host, now)?;
        let (options, rules) = Self::pve_paths(base, host, target)?;
        let comment = Self::lease_comment(target);
        let manager = target.manager_ip.to_canonical().to_string();
        match action {
            DriverAction::Quarantine => {
                // Nothing is changed without the validated pre-state on record.
                let journal = prepared
                    .and_then(|r| PveApiJournal::parse(r, target))
                    .ok_or_else(|| "proxmox_original_state_missing".to_owned())?;
                let mut ports = target.manager_allowed_ports.clone();
                ports.sort_unstable();
                // `pos: 0` inserts at the top: add in reverse so the final order is in, then
                // the outbound ports in ascending order, all before any drop.
                for port in ports.iter().rev() {
                    let rule = json!({"type": "out", "action": "ACCEPT", "dest": manager, "proto": "tcp", "dport": port.to_string(), "enable": 1, "comment": comment, "pos": 0});
                    self.send(host, base, "POST", &rules, Some(rule.to_string()), &auth).await?;
                }
                let inbound = json!({"type": "in", "action": "ACCEPT", "source": manager, "proto": "tcp", "enable": 1, "comment": comment, "pos": 0});
                self.send(host, base, "POST", &rules, Some(inbound.to_string()), &auth).await?;
                let isolate = json!({"enable": 1, "policy_in": "DROP", "policy_out": "DROP"});
                self.send(host, base, "PUT", &options, Some(isolate.to_string()), &auth).await?;
                // Read back: the policy is the isolation's, and every escape-hatch rule is there.
                let now_opts = self.pve_options(host, base, &options, &auth).await?;
                let (ours, _) = self.pve_lease_rules(host, base, &rules, &comment, &auth).await?;
                let isolated = now_opts.enable == Some(1)
                    && now_opts.policy_in.as_deref() == Some("DROP")
                    && now_opts.policy_out.as_deref() == Some("DROP");
                let confirmed = isolated && ours.len() == ports.len().saturating_add(1);
                Ok(changed(
                    action,
                    confirmed,
                    Some(journal.text),
                    format!("Proxmox VE API: guest firewall isolated, manager ports kept open (confirmed={confirmed})"),
                ))
            }
            DriverAction::Release => {
                // Never a blind reset: without the journaled original state, refuse.
                let journal = provider_ref
                    .and_then(|r| PveApiJournal::parse(r, target))
                    .ok_or_else(|| "proxmox_original_state_missing".to_owned())?;
                // 1. The original options, restored and checked first.
                let mut restore = serde_json::Map::new();
                let mut reset: Vec<&str> = Vec::new();
                match journal.original.enable {
                    Some(v) => {
                        restore.insert("enable".to_owned(), serde_json::Value::from(v));
                    }
                    None => reset.push("enable"),
                }
                for (key, value) in
                    [("policy_in", &journal.original.policy_in), ("policy_out", &journal.original.policy_out)]
                {
                    match value {
                        Some(v) => {
                            restore.insert(key.to_owned(), serde_json::Value::from(v.as_str()));
                        }
                        None => reset.push(key),
                    }
                }
                if !reset.is_empty() {
                    restore.insert("delete".to_owned(), serde_json::Value::from(reset.join(",")));
                }
                self.send(host, base, "PUT", &options, Some(serde_json::Value::Object(restore).to_string()), &auth)
                    .await?;
                let restored = self.pve_options(host, base, &options, &auth).await?;
                if restored != journal.original {
                    return Err("proxmox_options_restore_unverified".to_owned());
                }
                // 2. Only then the escape-hatch rules go, highest position first.
                let (mut positions, _) = self.pve_lease_rules(host, base, &rules, &comment, &auth).await?;
                positions.sort_unstable_by(|a, b| b.cmp(a));
                for pos in &positions {
                    self.send(host, base, "DELETE", &format!("{rules}/{pos}"), None, &auth).await?;
                }
                let (left, _) = self.pve_lease_rules(host, base, &rules, &comment, &auth).await?;
                let confirmed = left.is_empty();
                Ok(changed(
                    action,
                    confirmed,
                    provider_ref.map(str::to_owned),
                    format!(
                        "Proxmox VE API: options restored and verified, {} quarantine rules removed (confirmed={confirmed})",
                        positions.len()
                    ),
                ))
            }
            DriverAction::Status => {
                let now_opts = self.pve_options(host, base, &options, &auth).await?;
                let on = now_opts.enable == Some(1) && now_opts.policy_in.as_deref() == Some("DROP");
                Ok(outcome(on, true, provider_ref.map(str::to_owned), format!("Proxmox VE API: isolated={on}")))
            }
        }
    }

    /// Read and validate the guest's original firewall options and rules; change nothing.
    async fn proxmox_api_prepare(
        &self,
        host: &NetworkHostConfig,
        base: &str,
        target: &QuarantineTarget,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let auth = self.http_auth(host, now)?;
        let (options, rules) = Self::pve_paths(base, host, target)?;
        let original = self.pve_options(host, base, &options, &auth).await?;
        let (ours, rules_before) =
            self.pve_lease_rules(host, base, &rules, &Self::lease_comment(target), &auth).await?;
        if !ours.is_empty() {
            return Err("proxmox_lease_rules_already_present".to_owned());
        }
        let journal = PveApiJournal::new(target, original, rules_before)?;
        Ok(outcome(
            false,
            false,
            Some(journal.text),
            "Proxmox VE API: original firewall options and rules read and validated",
        ))
    }

    fn pve_vlan(host: &NetworkHostConfig) -> Option<u16> {
        host.quarantine_vlan_or_group.as_deref().and_then(|g| g.parse::<u16>().ok())
    }

    fn argv_json(plan_steps: &[spud_execd::quarantine_host::SafeArgv]) -> serde_json::Value {
        serde_json::Value::Array(plan_steps.iter().map(|s| json!({"program": s.program, "args": s.args})).collect())
    }

    fn pve_ssh_request(
        target: &QuarantineTarget,
        kind: &str,
        plan: Option<&PveIsolationPlan>,
        apply: bool,
        provider_ref: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let vmid = target.proxmox_vmid.ok_or_else(|| "proxmox_vmid_missing".to_owned())?;
        Ok(json!({
            "schema": SSH_HELPER_SCHEMA,
            "kind": "proxmox",
            "action": kind,
            "lease_id": target.lease_id,
            "vmid": vmid,
            "nic": DEFAULT_PVE_NIC,
            "firewall_path": pve_guest_firewall_path(vmid),
            "firewall_rules_content": plan.and_then(|p| p.firewall_rules_content.clone()),
            "steps": plan.map(|p| Self::argv_json(if apply { &p.apply_steps } else { &p.release_steps })),
            "provider_ref": provider_ref,
        }))
    }

    /// Capture, before anything is changed on the guest, what an exact release over the SSH
    /// helper needs: the NIC value of a VLAN quarantine (`status`, read-only), or a snapshot of
    /// the guest's firewall file (`snapshot`: the helper keeps a copy of the file as it is, or
    /// records that there is none, and names that backup). The answer must name this lease and a
    /// valid, non-empty backup reference; otherwise this fails and the guest is never touched.
    async fn proxmox_ssh_prepare(
        &self,
        host: &NetworkHostConfig,
        dest: &SshDestination,
        target: &QuarantineTarget,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let vmid = target.proxmox_vmid.ok_or_else(|| "proxmox_vmid_missing".to_owned())?;
        match Self::pve_vlan(host) {
            Some(tag) => {
                let (_, answer) = self
                    .ssh_json(host, dest, "status", &Self::pve_ssh_request(target, "status", None, false, None)?)
                    .await?;
                let answer = answer.ok_or_else(|| "pve_status_unreadable".to_owned())?;
                let nic = answer
                    .get("nic_value")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "pve_nic_value_unknown".to_owned())?;
                // The NIC value has to make a valid plan, both ways, before it is journaled.
                build_pve_quarantine_plan_with_nic(target, Some(tag), DEFAULT_PVE_NIC, Some(nic))
                    .map_err(str::to_owned)?;
                let text = bounded_ref(&format!("nic:{nic}"))
                    .filter(|t| t.len() == nic.len() + 4)
                    .ok_or_else(|| "pve_nic_value_invalid".to_owned())?;
                Ok(outcome(false, false, Some(text), "Proxmox VE helper: original NIC value read and validated"))
            }
            None => {
                let (_reference, answer) = self
                    .ssh_json(host, dest, "snapshot", &Self::pve_ssh_request(target, "snapshot", None, false, None)?)
                    .await?;
                let answer = answer.ok_or_else(|| "pve_snapshot_unreadable".to_owned())?;
                let journal = Self::pve_fw_snapshot_journal(&answer, target, vmid)?;
                Ok(outcome(
                    false,
                    false,
                    Some(journal),
                    "Proxmox VE helper: original firewall file captured and validated",
                ))
            }
        }
    }

    /// The journal of a firewall-file snapshot the helper answered, or why it is not one: it must
    /// name this lease and this exact guest VMID, say whether the file was there (and its SHA-256
    /// when it was), and name a non-empty, validated `backup_ref` (never falling back to
    /// `provider_ref`).
    fn pve_fw_snapshot_journal(
        answer: &serde_json::Value,
        target: &QuarantineTarget,
        vmid: u32,
    ) -> Result<String, String> {
        let invalid = || "pve_snapshot_invalid".to_owned();
        let a = answer.as_object().ok_or_else(invalid)?;
        if a.get("lease_id").and_then(serde_json::Value::as_str) != Some(target.lease_id.as_str()) {
            return Err(invalid());
        }
        if a.get("vmid").and_then(serde_json::Value::as_u64) != Some(u64::from(vmid)) {
            return Err(invalid());
        }
        let present = a.get("firewall_present").and_then(serde_json::Value::as_bool).ok_or_else(invalid)?;
        let sha = a
            .get("firewall_sha256")
            .and_then(serde_json::Value::as_str)
            .filter(|s| spud_ai::quarantine_http::is_sha256_pin(s));
        if present && sha.is_none() {
            return Err(invalid());
        }
        let backup = a
            .get("backup_ref")
            .and_then(serde_json::Value::as_str)
            .map(|r| r.strip_prefix("fw:").unwrap_or(r))
            .filter(|r| Self::is_backup_ref(r))
            .ok_or_else(|| "pve_backup_ref_missing".to_owned())?;
        let journal = json!({
            "mode": "ssh_fw",
            "lease_id": target.lease_id,
            "vmid": vmid,
            "firewall_present": present,
            "firewall_sha256": sha,
            "backup_ref": backup,
        })
        .to_string();
        bounded_ref(&journal).filter(|t| t.len() == journal.len()).ok_or_else(|| "pve_backup_ref_too_long".to_owned())
    }

    /// A backup reference as the helper may name it: 1–256 plain characters, no `..`.
    fn is_backup_ref(r: &str) -> bool {
        (1..=256).contains(&r.len())
            && !r.contains("..")
            && r.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/' | '@' | '+' | '='))
    }

    /// The backup reference of a firewall-file journal; `None` when it has none (a journal from
    /// before the snapshot, which an exact release cannot use).
    fn pve_fw_backup(journal: &serde_json::Map<String, serde_json::Value>) -> Option<&str> {
        journal.get("backup_ref").and_then(serde_json::Value::as_str).filter(|r| Self::is_backup_ref(r))
    }

    /// The journal of a firewall-file quarantine over the SSH helper, for this lease.
    fn pve_fw_journal(text: &str, target: &QuarantineTarget) -> Option<serde_json::Map<String, serde_json::Value>> {
        let value = json_of(text)?;
        let map = value.as_object()?;
        let vmid_ok = target
            .proxmox_vmid
            .is_some_and(|id| map.get("vmid").and_then(serde_json::Value::as_u64) == Some(u64::from(id)));
        (map.get("mode").and_then(|m| m.as_str()) == Some("ssh_fw")
            && map.get("lease_id").and_then(|m| m.as_str()) == Some(target.lease_id.as_str())
            && vmid_ok)
            .then(|| map.clone())
    }

    async fn proxmox_ssh(
        &self,
        host: &NetworkHostConfig,
        dest: &SshDestination,
        target: &QuarantineTarget,
        action: DriverAction,
        prepared: Option<&str>,
        provider_ref: Option<&str>,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let vlan = Self::pve_vlan(host);
        let missing = || "proxmox_original_state_missing".to_owned();
        match action {
            DriverAction::Status => {
                let (reference, answer) = self
                    .ssh_json(
                        host,
                        dest,
                        "status",
                        &Self::pve_ssh_request(target, "status", None, false, provider_ref)?,
                    )
                    .await?;
                let on = answer
                    .as_ref()
                    .and_then(|a| a.get("quarantined"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                Ok(outcome(
                    on,
                    answer.is_some(),
                    reference.or_else(|| provider_ref.map(str::to_owned)),
                    format!("Proxmox VE helper: isolated={on}"),
                ))
            }
            DriverAction::Quarantine => match vlan {
                Some(tag) => {
                    let original = prepared.and_then(|r| r.strip_prefix("nic:")).ok_or_else(missing)?;
                    let plan = build_pve_quarantine_plan_with_nic(target, Some(tag), DEFAULT_PVE_NIC, Some(original))
                        .map_err(str::to_owned)?;
                    let request = Self::pve_ssh_request(target, "quarantine", Some(&plan), true, None)?;
                    let (_, answer) = self.ssh_json(host, dest, "quarantine", &request).await?;
                    let confirmed = confirm_answer(answer.as_ref(), action, &target.lease_id);
                    Ok(changed(
                        action,
                        confirmed,
                        prepared.map(str::to_owned),
                        format!("Proxmox VE helper: guest moved to the quarantine VLAN (confirmed={confirmed})"),
                    ))
                }
                None => {
                    // The snapshot taken before the change is journaled already; without it
                    // nothing is changed.
                    let journal_text = prepared.ok_or_else(missing)?;
                    let journal = Self::pve_fw_journal(journal_text, target).ok_or_else(missing)?;
                    let backup = Self::pve_fw_backup(&journal).ok_or_else(missing)?.to_owned();
                    let plan = build_pve_quarantine_plan_with_nic(target, None, DEFAULT_PVE_NIC, None)
                        .map_err(str::to_owned)?;
                    let request =
                        Self::pve_ssh_request(target, "quarantine", Some(&plan), true, Some(&format!("fw:{backup}")))?;
                    let (reference, answer) = self.ssh_json(host, dest, "quarantine", &request).await?;
                    // A helper that names another backup than the journaled one confirms nothing.
                    let same_backup = reference.as_deref().is_none_or(|r| r.strip_prefix("fw:").unwrap_or(r) == backup);
                    let confirmed = confirm_answer(answer.as_ref(), action, &target.lease_id) && same_backup;
                    Ok(changed(
                        action,
                        confirmed,
                        Some(journal_text.to_owned()),
                        format!("Proxmox VE helper: guest firewall isolated (confirmed={confirmed})"),
                    ))
                }
            },
            DriverAction::Release => {
                let (plan, helper_ref) = match vlan {
                    Some(tag) => {
                        let original = provider_ref.and_then(|r| r.strip_prefix("nic:")).ok_or_else(missing)?;
                        let plan =
                            build_pve_quarantine_plan_with_nic(target, Some(tag), DEFAULT_PVE_NIC, Some(original))
                                .map_err(str::to_owned)?;
                        (plan, provider_ref.map(str::to_owned))
                    }
                    None => {
                        // The journal with the helper's backup, or a reference from before it.
                        let backup = match provider_ref {
                            Some(r) if r.starts_with("fw:") => {
                                r.strip_prefix("fw:").filter(|b| Self::is_backup_ref(b)).map(|b| format!("fw:{b}"))
                            }
                            Some(r) => Self::pve_fw_journal(r, target)
                                .and_then(|j| Self::pve_fw_backup(&j).map(|b| format!("fw:{b}"))),
                            None => None,
                        };
                        let backup = backup.ok_or_else(missing)?;
                        (
                            build_pve_quarantine_plan_with_nic(target, None, DEFAULT_PVE_NIC, None)
                                .map_err(str::to_owned)?,
                            Some(backup),
                        )
                    }
                };
                let request = Self::pve_ssh_request(target, "release", Some(&plan), false, helper_ref.as_deref())?;
                let (_, answer) = self.ssh_json(host, dest, "release", &request).await?;
                let confirmed = confirm_answer(answer.as_ref(), action, &target.lease_id);
                Ok(changed(
                    action,
                    confirmed,
                    provider_ref.map(str::to_owned),
                    format!("Proxmox VE helper: original restored (confirmed={confirmed})"),
                ))
            }
        }
    }

    /// Read and validate what an exact release will need, before anything changes. Proxmox VE
    /// reads the guest's firewall state; every other kind journals nothing.
    pub async fn prepare_quarantine(
        &self,
        host_cfg: &NetworkHostConfig,
        target: &QuarantineTarget,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        let route = Self::admit(host_cfg, target, DriverAction::Quarantine)?;
        match (host_cfg.kind, route) {
            (NetworkHostKind::Proxmox, Route::Http(base)) => {
                self.proxmox_api_prepare(host_cfg, &base, target, now).await
            }
            (NetworkHostKind::Proxmox, Route::Ssh(dest)) => self.proxmox_ssh_prepare(host_cfg, &dest, target).await,
            (NetworkHostKind::Proxmox, Route::Local) => Err("endpoint_local_not_allowed".to_owned()),
            _ => Ok(outcome(false, false, None, "nothing to journal before the change")),
        }
    }

    /// Quarantine `target` on `host`, with what [`Self::prepare_quarantine`] journaled.
    pub async fn quarantine(
        &self,
        host_cfg: &NetworkHostConfig,
        target: &QuarantineTarget,
        prepared: Option<&str>,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        self.dispatch(host_cfg, target, DriverAction::Quarantine, prepared, None, now).await
    }

    /// Release `target` on `host`, with the quarantine's `provider_ref`.
    pub async fn release(
        &self,
        host_cfg: &NetworkHostConfig,
        target: &QuarantineTarget,
        provider_ref: Option<&str>,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        self.dispatch(host_cfg, target, DriverAction::Release, None, provider_ref, now).await
    }

    /// Whether the quarantine is in force.
    pub async fn status(
        &self,
        host_cfg: &NetworkHostConfig,
        target: &QuarantineTarget,
        provider_ref: Option<&str>,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        self.dispatch(host_cfg, target, DriverAction::Status, None, provider_ref, now).await
    }

    /// Reach the host without changing anything: an HTTP `GET` of its base, `nft --version`, or
    /// the SSH helper's `probe`.
    pub async fn test_connection(
        &self,
        host_cfg: &NetworkHostConfig,
        now: i64,
    ) -> Result<QuarantineDispatchOutcome, String> {
        host_cfg.validate().map_err(str::to_owned)?;
        match route_of(&host_cfg.endpoint)? {
            Route::Local => {
                let out = run_program(&self.nft_program, &["--version".to_owned()], b"", self.program_timeout).await?;
                let version = String::from_utf8_lossy(&out)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .chars()
                    .take(80)
                    .collect::<String>();
                Ok(outcome(false, false, None, format!("local nft answered: {version}")))
            }
            Route::Ssh(dest) => {
                let out = self.run_ssh(host_cfg, &dest, &["probe"], b"").await?;
                let trimmed = String::from_utf8_lossy(&out);
                if let Some(obj) = json_of(trimmed.trim()).and_then(|v| v.as_object().cloned()) {
                    if obj.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
                        return Err("ssh_probe_refused".to_owned());
                    }
                    if matches!(host_cfg.kind, NetworkHostKind::LinuxNftables | NetworkHostKind::Openwrt)
                        && obj.get("allow_nft").and_then(serde_json::Value::as_bool) == Some(false)
                    {
                        return Err("ssh_nft_mode_disabled".to_owned());
                    }
                }
                Ok(outcome(false, false, None, "SSH helper answered"))
            }
            Route::Http(base) => {
                let base = if host_cfg.kind == NetworkHostKind::Openwrt { Self::openwrt_base(&base) } else { base };
                let auth = self.http_auth(host_cfg, now)?;
                let status =
                    probe_network_host_http(&base, &auth, host_cfg.tls_pin_sha256.as_deref(), self.http_timeout_secs)
                        .await?;
                Ok(outcome(false, false, None, format!("{} answered HTTP {status}", host_cfg.kind.label())))
            }
        }
    }
}

/// A Proxmox VE guest's firewall options that SpudGuard changes, as read and validated.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PveOptions {
    enable: Option<i64>,
    policy_in: Option<String>,
    policy_out: Option<String>,
}

impl PveOptions {
    /// From the API's `data` object. An unknown value is refused, never guessed at.
    fn from_data(data: &serde_json::Value) -> Result<Self, String> {
        let bad = || "proxmox_options_invalid".to_owned();
        let map = data.as_object().ok_or_else(bad)?;
        let enable = match map.get("enable") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => {
                let n = v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok())).ok_or_else(bad)?;
                if !(0..=1).contains(&n) {
                    return Err(bad());
                }
                Some(n)
            }
        };
        let policy = |key: &str| -> Result<Option<String>, String> {
            match map.get(key) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(v) => match v.as_str() {
                    Some(p @ ("ACCEPT" | "DROP" | "REJECT")) => Ok(Some(p.to_owned())),
                    _ => Err(bad()),
                },
            }
        };
        Ok(PveOptions { enable, policy_in: policy("policy_in")?, policy_out: policy("policy_out")? })
    }
}

/// The journal of a Proxmox VE API quarantine: the lease, the guest and its original options.
struct PveApiJournal {
    original: PveOptions,
    text: String,
}

impl PveApiJournal {
    fn new(target: &QuarantineTarget, original: PveOptions, rules_before: usize) -> Result<Self, String> {
        let text = json!({
            "mode": "api",
            "lease_id": target.lease_id,
            "vmid": target.proxmox_vmid,
            "enable": original.enable,
            "policy_in": original.policy_in,
            "policy_out": original.policy_out,
            "rules_before": rules_before,
        })
        .to_string();
        if text.len() > MAX_PROVIDER_REF_CHARS {
            return Err("proxmox_journal_too_long".to_owned());
        }
        Ok(PveApiJournal { original, text })
    }

    /// The journal of this lease and guest, or nothing (then the caller refuses).
    fn parse(text: &str, target: &QuarantineTarget) -> Option<Self> {
        let value = json_of(text)?;
        let map = value.as_object()?;
        if map.get("mode").and_then(|m| m.as_str()) != Some("api")
            || map.get("lease_id").and_then(|m| m.as_str()) != Some(target.lease_id.as_str())
            || map.get("vmid").and_then(serde_json::Value::as_u64) != target.proxmox_vmid.map(u64::from)
        {
            return None;
        }
        let original = PveOptions::from_data(&value).ok()?;
        Some(PveApiJournal { original, text: text.to_owned() })
    }
}

impl NetworkHostBackend for UniversalNetworkHostDriver {
    fn prepare_quarantine<'a>(
        &'a self,
        host: &'a NetworkHostConfig,
        target: &'a QuarantineTarget,
        now: i64,
    ) -> BackendFuture<'a> {
        Box::pin(UniversalNetworkHostDriver::prepare_quarantine(self, host, target, now))
    }

    fn quarantine<'a>(
        &'a self,
        host: &'a NetworkHostConfig,
        target: &'a QuarantineTarget,
        prepared: Option<&'a str>,
        now: i64,
    ) -> BackendFuture<'a> {
        Box::pin(UniversalNetworkHostDriver::quarantine(self, host, target, prepared, now))
    }

    fn release<'a>(
        &'a self,
        host: &'a NetworkHostConfig,
        target: &'a QuarantineTarget,
        provider_ref: Option<&'a str>,
        now: i64,
    ) -> BackendFuture<'a> {
        Box::pin(UniversalNetworkHostDriver::release(self, host, target, provider_ref, now))
    }

    fn status<'a>(
        &'a self,
        host: &'a NetworkHostConfig,
        target: &'a QuarantineTarget,
        provider_ref: Option<&'a str>,
        now: i64,
    ) -> BackendFuture<'a> {
        Box::pin(UniversalNetworkHostDriver::status(self, host, target, provider_ref, now))
    }

    fn test_connection<'a>(&'a self, host: &'a NetworkHostConfig, now: i64) -> BackendFuture<'a> {
        Box::pin(UniversalNetworkHostDriver::test_connection(self, host, now))
    }
}
