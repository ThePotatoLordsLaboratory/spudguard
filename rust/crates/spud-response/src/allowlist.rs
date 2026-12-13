//! Site operating modes, the per-host action allowlist, the hard infrastructure denylist and the
//! quarantine circuit breaker.
//!
//! - [`SiteOperatingMode`]: `Trial` (default) never acts, `Learning` only simulates, `Live` may act.
//! - [`HostActionAllowlist`] (`spudguard.action-allowlist.v1`) is **empty by default**: no machine
//!   can be acted on until the owner names it, its network host and the actions allowed there.
//!   Its `emergency_stop` blocks every live action at once.
//! - [`ProtectedInfrastructure`] is checked before and after the allowlist and wins over it:
//!   SpudGuard's own machines, gateways, DNS and controllers are never acted on, whatever the
//!   allowlist says.
//! - [`ActionCircuitBreaker`] caps quarantines per sliding hour.
//!
//! **Nothing here acts.** These are pure data and checks; see
//! [`crate::action_playbooks::evaluate_action_playbook`] for how they combine.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::network_host::{
    MAX_QUARANTINE_LEASE_SECS, MIN_QUARANTINE_LEASE_SECS, NetworkHostsConfig, is_bounded_name, is_display_text,
    is_id_slug,
};

/// Schema tag of [`HostActionAllowlist`].
pub const ACTION_ALLOWLIST_SCHEMA: &str = "spudguard.action-allowlist.v1";
/// Most machines one allowlist may name.
pub const MAX_ALLOWLIST_HOSTS: usize = 256;
/// Default cap on quarantines opened per sliding hour.
pub const DEFAULT_MAX_QUARANTINES_PER_HOUR: u32 = 3;
/// Highest cap the owner may configure.
pub const MAX_ALLOWED_QUARANTINES_PER_HOUR: u32 = 10;

/// Sliding window of the circuit breaker, in seconds.
pub const CIRCUIT_BREAKER_WINDOW_SECS: i64 = 3600;
/// Longest opt-in reason, in characters.
const MAX_OPT_IN_REASON_CHARS: usize = 160;
/// Lowest Proxmox guest id.
const MIN_PROXMOX_VMID: u32 = 100;
/// Highest Proxmox guest id.
const MAX_PROXMOX_VMID: u32 = 999_999_999;

/// Host names that are always SpudGuard's own or the machine itself. Compared against the first
/// DNS label of a host id, case-insensitively.
const INFRASTRUCTURE_NAMES: [&str; 4] = ["spudguard", "spudguard-manager", "spudguard-gateway", "localhost"];

/// How far a site lets SpudGuard go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteOperatingMode {
    /// Watch only, test alerts, no actions and no simulations.
    #[default]
    Trial,
    /// Live sensors and cases, baselines, and dry-run "would act" playbook simulations. Never
    /// changes a host or the network.
    Learning,
    /// Runs approved playbooks, only on allowlisted hosts, only on positive attack evidence, behind
    /// the denylist, the circuit breaker and the emergency stop.
    Live,
}

impl SiteOperatingMode {
    /// Every mode, from least to most permissive.
    pub const ALL: [SiteOperatingMode; 3] = [SiteOperatingMode::Trial, SiteOperatingMode::Learning, SiteOperatingMode::Live];

    /// Stable snake_case code.
    pub fn code(self) -> &'static str {
        match self {
            SiteOperatingMode::Trial => "trial",
            SiteOperatingMode::Learning => "learning",
            SiteOperatingMode::Live => "live",
        }
    }

    /// Human label.
    pub fn label(self) -> &'static str {
        match self {
            SiteOperatingMode::Trial => "Trial",
            SiteOperatingMode::Learning => "Learning",
            SiteOperatingMode::Live => "Live",
        }
    }

    /// One-line explanation for the console.
    pub fn summary(self) -> &'static str {
        match self {
            SiteOperatingMode::Trial => "Watch only with test alerts; SpudGuard takes no action.",
            SiteOperatingMode::Learning => {
                "Live cases and baselines; playbooks are simulated as \"would act\" and nothing is changed."
            }
            SiteOperatingMode::Live => {
                "Approved playbooks may act on allowlisted hosts when attack evidence meets the threshold."
            }
        }
    }

    /// Parse a [`code`](Self::code). Exact match only.
    pub fn parse(code: &str) -> Option<SiteOperatingMode> {
        SiteOperatingMode::ALL.into_iter().find(|m| m.code() == code)
    }

    /// Only `Live` may execute.
    pub fn allows_live_execution(self) -> bool {
        self == SiteOperatingMode::Live
    }

    /// `Learning` and `Live` may produce dry-run simulations.
    pub fn allows_dry_run_simulation(self) -> bool {
        matches!(self, SiteOperatingMode::Learning | SiteOperatingMode::Live)
    }
}

/// One action the owner allows on one machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostActionPermission {
    /// Isolate the machine through its bound network host, under a lease.
    Quarantine,
    /// Pull a bounded black-box forensic snapshot.
    CollectEvidence,
    /// Let Line 3 use read-only inspection tools while quarantined.
    Line3QuarantineInspect,
    /// Let Line 3 use bounded reversible repair verbs while quarantined, exact-undo snapshot first.
    Line3QuarantineRepair,
    /// Block a confirmed malicious external address.
    BlockRemoteIp,
}

impl HostActionPermission {
    /// Every permission, in declaration order.
    pub const ALL: [HostActionPermission; 5] = [
        HostActionPermission::Quarantine,
        HostActionPermission::CollectEvidence,
        HostActionPermission::Line3QuarantineInspect,
        HostActionPermission::Line3QuarantineRepair,
        HostActionPermission::BlockRemoteIp,
    ];

    /// Stable snake_case code.
    pub fn code(self) -> &'static str {
        match self {
            HostActionPermission::Quarantine => "quarantine",
            HostActionPermission::CollectEvidence => "collect_evidence",
            HostActionPermission::Line3QuarantineInspect => "line3_quarantine_inspect",
            HostActionPermission::Line3QuarantineRepair => "line3_quarantine_repair",
            HostActionPermission::BlockRemoteIp => "block_remote_ip",
        }
    }

    /// Human label.
    pub fn label(self) -> &'static str {
        match self {
            HostActionPermission::Quarantine => "Quarantine",
            HostActionPermission::CollectEvidence => "Collect evidence",
            HostActionPermission::Line3QuarantineInspect => "Line 3 inspect while quarantined",
            HostActionPermission::Line3QuarantineRepair => "Line 3 repair while quarantined",
            HostActionPermission::BlockRemoteIp => "Block remote address",
        }
    }

    /// Parse a [`code`](Self::code). Exact match only.
    pub fn parse(code: &str) -> Option<HostActionPermission> {
        HostActionPermission::ALL.into_iter().find(|p| p.code() == code)
    }
}

/// One machine the owner has opted in to automatic action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedActionHost {
    /// Canonical lowercase sensor host name, `[a-z0-9][a-z0-9._-]{0,63}`.
    pub host_id: String,
    /// The [`crate::network_host::NetworkHostConfig::id`] that isolates this machine.
    pub network_host_id: String,
    /// The machine's address; never loopback, unspecified, multicast or broadcast.
    #[serde(default)]
    pub target_ip: Option<String>,
    /// Canonical lowercase `aa:bb:cc:dd:ee:ff`.
    #[serde(default)]
    pub target_mac: Option<String>,
    /// Proxmox guest id, `100..=999_999_999`.
    #[serde(default)]
    pub proxmox_vmid: Option<u32>,
    /// Proxmox node name.
    #[serde(default)]
    pub proxmox_node: Option<String>,
    /// Non-empty when enabled, no duplicates.
    pub allowed_permissions: Vec<HostActionPermission>,
    /// Longest lease for this machine, `MIN_QUARANTINE_LEASE_SECS..=MAX_QUARANTINE_LEASE_SECS`.
    pub max_lease_secs: u32,
    /// `false` (the default) lets the lease expire and release on its own.
    #[serde(default)]
    pub require_owner_release: bool,
    /// Why the owner opted this machine in, 0..=160 characters.
    #[serde(default)]
    pub opt_in_reason: String,
    /// Whether this entry counts at all.
    pub enabled: bool,
}

impl AllowedActionHost {
    /// Check every field. Returns a stable reason code on failure.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !is_host_id(&self.host_id) {
            return Err("host_id_invalid");
        }
        if !is_id_slug(&self.network_host_id) {
            return Err("network_host_id_invalid");
        }
        if let Some(ip) = &self.target_ip {
            let ip: IpAddr = ip.parse().map_err(|_| "target_ip_invalid")?;
            if is_special_ip(ip) {
                return Err("target_ip_invalid");
            }
        }
        if let Some(mac) = &self.target_mac
            && !is_canonical_mac(mac)
        {
            return Err("target_mac_invalid");
        }
        if let Some(vmid) = self.proxmox_vmid
            && !(MIN_PROXMOX_VMID..=MAX_PROXMOX_VMID).contains(&vmid)
        {
            return Err("proxmox_vmid_invalid");
        }
        if let Some(node) = &self.proxmox_node
            && !is_bounded_name(node)
        {
            return Err("proxmox_node_invalid");
        }
        let mut seen = std::collections::BTreeSet::new();
        if !self.allowed_permissions.iter().all(|p| seen.insert(*p)) {
            return Err("duplicate_permission");
        }
        if self.enabled && self.allowed_permissions.is_empty() {
            return Err("permissions_required");
        }
        if self.allows(HostActionPermission::Quarantine)
            && self.target_ip.is_none()
            && self.target_mac.is_none()
            && self.proxmox_vmid.is_none()
        {
            return Err("quarantine_target_missing");
        }
        if !(MIN_QUARANTINE_LEASE_SECS..=MAX_QUARANTINE_LEASE_SECS).contains(&self.max_lease_secs) {
            return Err("lease_out_of_range");
        }
        if !is_display_text(&self.opt_in_reason, 0, MAX_OPT_IN_REASON_CHARS) {
            return Err("opt_in_reason_invalid");
        }
        Ok(())
    }

    /// Whether this entry grants `permission`.
    pub fn allows(&self, permission: HostActionPermission) -> bool {
        self.allowed_permissions.contains(&permission)
    }

    /// The parsed [`target_ip`](Self::target_ip), if present and valid.
    pub fn parsed_ip(&self) -> Option<IpAddr> {
        self.target_ip.as_deref().and_then(|s| s.parse().ok())
    }
}

/// The site's action allowlist (`spudguard.action-allowlist.v1`). Empty by default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostActionAllowlist {
    /// Must be [`ACTION_ALLOWLIST_SCHEMA`].
    pub schema: String,
    /// When `true`, no live action runs and every quarantine should be released.
    #[serde(default)]
    pub emergency_stop: bool,
    /// `1..=MAX_ALLOWED_QUARANTINES_PER_HOUR`.
    pub max_quarantines_per_hour: u32,
    /// The opted-in machines. Empty by default.
    #[serde(default)]
    pub hosts: Vec<AllowedActionHost>,
}

impl Default for HostActionAllowlist {
    fn default() -> Self {
        HostActionAllowlist {
            schema: ACTION_ALLOWLIST_SCHEMA.to_owned(),
            emergency_stop: false,
            max_quarantines_per_hour: DEFAULT_MAX_QUARANTINES_PER_HOUR,
            hosts: Vec::new(),
        }
    }
}

impl HostActionAllowlist {
    /// Check the schema, the hourly cap, the count, host id uniqueness and every entry.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema != ACTION_ALLOWLIST_SCHEMA {
            return Err("allowlist_schema_invalid");
        }
        if !(1..=MAX_ALLOWED_QUARANTINES_PER_HOUR).contains(&self.max_quarantines_per_hour) {
            return Err("max_quarantines_per_hour_invalid");
        }
        if self.hosts.len() > MAX_ALLOWLIST_HOSTS {
            return Err("too_many_allowlist_hosts");
        }
        let mut seen = std::collections::BTreeSet::new();
        for host in &self.hosts {
            host.validate()?;
            if !seen.insert(host.host_id.as_str()) {
                return Err("duplicate_host_id");
            }
        }
        Ok(())
    }

    /// Check that every enabled entry with [`HostActionPermission::Quarantine`] names a configured
    /// network host.
    pub fn validate_bindings(&self, network_hosts: &NetworkHostsConfig) -> Result<(), &'static str> {
        for host in self.hosts.iter().filter(|h| h.enabled && h.allows(HostActionPermission::Quarantine)) {
            if network_hosts.find(&host.network_host_id).is_none() {
                return Err("network_host_missing");
            }
        }
        Ok(())
    }

    /// The enabled entry for `host_id` (compared case-insensitively).
    pub fn find_enabled(&self, host_id: &str) -> Option<&AllowedActionHost> {
        self.hosts.iter().find(|h| h.enabled && h.host_id.eq_ignore_ascii_case(host_id))
    }

    /// How many entries are enabled.
    pub fn enabled_count(&self) -> usize {
        self.hosts.iter().filter(|h| h.enabled).count()
    }
}

/// Machines, addresses and guests that are never acted on, whatever the allowlist says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectedInfrastructure {
    /// Lowercase host ids: the manager, gateways, hypervisors, controllers.
    pub protected_hosts: Vec<String>,
    /// The manager's address, gateways, DNS servers, controller and router addresses.
    pub protected_ips: Vec<IpAddr>,
    /// Protected guest ids, such as the manager's.
    pub protected_vmids: Vec<u32>,
}

impl ProtectedInfrastructure {
    /// `Some(reason)` when any of the given identities is protected. Checked whatever the
    /// allowlist says.
    pub fn is_protected(&self, host_id: &str, ip: Option<IpAddr>, vmid: Option<u32>) -> Option<&'static str> {
        let host = host_id.trim().to_ascii_lowercase();
        let first_label = host.split('.').next().unwrap_or_default();
        if INFRASTRUCTURE_NAMES.contains(&first_label) {
            return Some("spudguard_infrastructure_name");
        }
        if !host.is_empty() && self.protected_hosts.iter().any(|p| p.trim().eq_ignore_ascii_case(&host)) {
            return Some("protected_host");
        }
        if let Some(ip) = ip {
            let ip = ip.to_canonical();
            if is_special_ip(ip) {
                return Some("loopback_or_special_ip");
            }
            if self.protected_ips.iter().any(|p| p.to_canonical() == ip) {
                return Some("protected_ip");
            }
        }
        if let Some(vmid) = vmid
            && self.protected_vmids.contains(&vmid)
        {
            return Some("protected_vmid");
        }
        None
    }
}

/// Sliding-hour count of quarantines opened. Pure: the caller supplies the clock.
#[derive(Clone, Debug, Default)]
pub struct ActionCircuitBreaker {
    recent: Vec<i64>,
}

impl ActionCircuitBreaker {
    /// Restore from recorded quarantine-open times (seconds).
    pub fn from_history(recent: Vec<i64>) -> Self {
        ActionCircuitBreaker { recent }
    }

    /// Recorded open times still kept.
    pub fn recent(&self) -> &[i64] {
        &self.recent
    }

    /// How many opens count against the window ending at `now_secs`. Times in the future (clock
    /// skew) count too.
    pub fn in_window(&self, now_secs: i64) -> usize {
        let start = now_secs.saturating_sub(CIRCUIT_BREAKER_WINDOW_SECS);
        self.recent.iter().filter(|&&t| t > start).count()
    }

    /// Whether another quarantine may open now under `max_per_hour`.
    pub fn can_open(&self, now_secs: i64, max_per_hour: u32) -> bool {
        u32::try_from(self.in_window(now_secs)).is_ok_and(|n| n < max_per_hour)
    }

    /// Record an open at `now_secs` if [`can_open`](Self::can_open); returns whether it did.
    /// Drops times that have left the window.
    pub fn check_and_record(&mut self, now_secs: i64, max_per_hour: u32) -> bool {
        let start = now_secs.saturating_sub(CIRCUIT_BREAKER_WINDOW_SECS);
        self.recent.retain(|&t| t > start);
        if !self.can_open(now_secs, max_per_hour) {
            return false;
        }
        self.recent.push(now_secs);
        true
    }
}

/// `[a-z0-9][a-z0-9._-]{0,63}`.
pub(crate) fn is_host_id(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    s.len() <= 64 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Canonical lowercase `aa:bb:cc:dd:ee:ff`.
pub(crate) fn is_canonical_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Loopback, unspecified, multicast or (IPv4) broadcast, after unmapping IPv4-in-IPv6.
pub(crate) fn is_special_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(host_id: &str) -> AllowedActionHost {
        AllowedActionHost {
            host_id: host_id.to_owned(),
            network_host_id: "edge-fw".to_owned(),
            target_ip: Some("192.0.2.20".to_owned()),
            target_mac: Some("02:00:5e:00:53:20".to_owned()),
            proxmox_vmid: Some(120),
            proxmox_node: Some("node-a".to_owned()),
            allowed_permissions: vec![HostActionPermission::Quarantine, HostActionPermission::CollectEvidence],
            max_lease_secs: 1800,
            require_owner_release: false,
            opt_in_reason: "test web host".to_owned(),
            enabled: true,
        }
    }

    #[test]
    fn modes_default_to_trial_and_gate_correctly() {
        assert_eq!(SiteOperatingMode::default(), SiteOperatingMode::Trial);
        for m in SiteOperatingMode::ALL {
            assert_eq!(SiteOperatingMode::parse(m.code()), Some(m));
            assert!(!m.label().is_empty() && !m.summary().is_empty());
        }
        assert!(!SiteOperatingMode::Trial.allows_live_execution());
        assert!(!SiteOperatingMode::Trial.allows_dry_run_simulation());
        assert!(!SiteOperatingMode::Learning.allows_live_execution());
        assert!(SiteOperatingMode::Learning.allows_dry_run_simulation());
        assert!(SiteOperatingMode::Live.allows_live_execution());
        assert!(SiteOperatingMode::Live.allows_dry_run_simulation());
        assert_eq!(SiteOperatingMode::parse("LIVE"), None);
    }

    #[test]
    fn permissions_round_trip() {
        for p in HostActionPermission::ALL {
            assert_eq!(HostActionPermission::parse(p.code()), Some(p));
            assert_eq!(serde_json::to_string(&p).unwrap(), format!("\"{}\"", p.code()));
            assert!(!p.label().is_empty());
        }
    }

    #[test]
    fn default_allowlist_is_empty_and_valid() {
        let a = HostActionAllowlist::default();
        assert_eq!(a.schema, ACTION_ALLOWLIST_SCHEMA);
        assert!(a.hosts.is_empty());
        assert!(!a.emergency_stop);
        assert_eq!(a.max_quarantines_per_hour, DEFAULT_MAX_QUARANTINES_PER_HOUR);
        assert_eq!(a.enabled_count(), 0);
        assert_eq!(a.validate(), Ok(()));
        assert!(a.find_enabled("web01").is_none());
    }

    #[test]
    fn entry_validation() {
        assert_eq!(entry("web01").validate(), Ok(()));
        type Case = (fn(&mut AllowedActionHost), &'static str);
        let cases: Vec<Case> = vec![
            (|e| e.host_id = "Web01".into(), "host_id_invalid"),
            (|e| e.host_id = String::new(), "host_id_invalid"),
            (|e| e.host_id = "a".repeat(65), "host_id_invalid"),
            (|e| e.network_host_id = "Edge FW".into(), "network_host_id_invalid"),
            (|e| e.target_ip = Some("127.0.0.1".into()), "target_ip_invalid"),
            (|e| e.target_ip = Some("::".into()), "target_ip_invalid"),
            (|e| e.target_ip = Some("224.0.0.1".into()), "target_ip_invalid"),
            (|e| e.target_ip = Some("::ffff:127.0.0.1".into()), "target_ip_invalid"),
            (|e| e.target_ip = Some("192.0.2.300".into()), "target_ip_invalid"),
            (|e| e.target_mac = Some("02:00:5E:00:53:20".into()), "target_mac_invalid"),
            (|e| e.target_mac = Some("02-00-5e-00-53-20".into()), "target_mac_invalid"),
            (|e| e.proxmox_vmid = Some(99), "proxmox_vmid_invalid"),
            (|e| e.proxmox_vmid = Some(1_000_000_000), "proxmox_vmid_invalid"),
            (|e| e.proxmox_node = Some("node a".into()), "proxmox_node_invalid"),
            (|e| e.allowed_permissions.push(HostActionPermission::Quarantine), "duplicate_permission"),
            (|e| e.allowed_permissions.clear(), "permissions_required"),
            (
                |e| {
                    e.target_ip = None;
                    e.target_mac = None;
                    e.proxmox_vmid = None;
                },
                "quarantine_target_missing",
            ),
            (|e| e.max_lease_secs = 59, "lease_out_of_range"),
            (|e| e.max_lease_secs = 3601, "lease_out_of_range"),
            (|e| e.opt_in_reason = "x".repeat(161), "opt_in_reason_invalid"),
            (|e| e.opt_in_reason = "bad\nreason".into(), "opt_in_reason_invalid"),
        ];
        for (mutate, reason) in cases {
            let mut e = entry("web01");
            mutate(&mut e);
            assert_eq!(e.validate(), Err(reason));
        }
        let mut disabled = entry("web01");
        disabled.enabled = false;
        disabled.allowed_permissions.clear();
        assert_eq!(disabled.validate(), Ok(()));
    }

    #[test]
    fn allowlist_validation_and_lookup() {
        let mut a = HostActionAllowlist::default();
        a.hosts.push(entry("web01"));
        let mut off = entry("db01");
        off.enabled = false;
        a.hosts.push(off);
        assert_eq!(a.validate(), Ok(()));
        assert_eq!(a.enabled_count(), 1);
        assert!(a.find_enabled("web01").is_some());
        assert!(a.find_enabled("WEB01").is_some());
        assert!(a.find_enabled("db01").is_none());
        a.hosts.push(entry("web01"));
        assert_eq!(a.validate(), Err("duplicate_host_id"));
        a.hosts.pop();
        for cap in [0, MAX_ALLOWED_QUARANTINES_PER_HOUR + 1] {
            a.max_quarantines_per_hour = cap;
            assert_eq!(a.validate(), Err("max_quarantines_per_hour_invalid"));
        }
        a.max_quarantines_per_hour = MAX_ALLOWED_QUARANTINES_PER_HOUR;
        a.schema = "x".into();
        assert_eq!(a.validate(), Err("allowlist_schema_invalid"));
        a.schema = ACTION_ALLOWLIST_SCHEMA.into();
        a.hosts = (0..=MAX_ALLOWLIST_HOSTS).map(|i| entry(&format!("h{i}"))).collect();
        assert_eq!(a.validate(), Err("too_many_allowlist_hosts"));

        let mut b = HostActionAllowlist::default();
        b.hosts.push(entry("web01"));
        assert_eq!(b.validate_bindings(&NetworkHostsConfig::default()), Err("network_host_missing"));
    }

    #[test]
    fn allowlist_json_rejects_unknown_fields() {
        let json = r#"{"schema":"spudguard.action-allowlist.v1","max_quarantines_per_hour":3}"#;
        let a: HostActionAllowlist = serde_json::from_str(json).unwrap();
        assert_eq!(a, HostActionAllowlist::default());
        let extra = r#"{"schema":"spudguard.action-allowlist.v1","max_quarantines_per_hour":3,"allow_all":true}"#;
        assert!(serde_json::from_str::<HostActionAllowlist>(extra).is_err());
    }

    #[test]
    fn protected_infrastructure_always_wins() {
        let p = ProtectedInfrastructure {
            protected_hosts: vec!["hv01".into(), "ctl.example.test".into()],
            protected_ips: vec!["192.0.2.1".parse().unwrap(), "2001:db8::53".parse().unwrap()],
            protected_vmids: vec![210],
        };
        assert_eq!(p.is_protected("web01", Some("192.0.2.20".parse().unwrap()), Some(120)), None);
        for name in ["spudguard", "spudguard-manager", "SpudGuard-Gateway", "localhost", "localhost.localdomain"] {
            assert_eq!(p.is_protected(name, None, None), Some("spudguard_infrastructure_name"), "{name}");
        }
        assert_eq!(p.is_protected("HV01", None, None), Some("protected_host"));
        assert_eq!(p.is_protected("ctl.example.test", None, None), Some("protected_host"));
        assert_eq!(p.is_protected("web01", Some("192.0.2.1".parse().unwrap()), None), Some("protected_ip"));
        assert_eq!(p.is_protected("web01", Some("::ffff:192.0.2.1".parse().unwrap()), None), Some("protected_ip"));
        assert_eq!(p.is_protected("web01", Some("2001:db8::53".parse().unwrap()), None), Some("protected_ip"));
        for special in ["127.0.0.1", "::1", "0.0.0.0", "255.255.255.255", "ff02::1", "::ffff:127.0.0.1"] {
            assert_eq!(
                p.is_protected("web01", Some(special.parse().unwrap()), None),
                Some("loopback_or_special_ip"),
                "{special}"
            );
        }
        assert_eq!(p.is_protected("web01", None, Some(210)), Some("protected_vmid"));
        assert_eq!(ProtectedInfrastructure::default().is_protected("spudguard", None, None), Some("spudguard_infrastructure_name"));
    }

    #[test]
    fn breaker_trips_and_recovers_after_an_hour() {
        let mut b = ActionCircuitBreaker::default();
        let t0 = 1_000_000;
        assert!(b.can_open(t0, 3));
        assert!(b.check_and_record(t0, 3));
        assert!(b.check_and_record(t0 + 10, 3));
        assert!(b.check_and_record(t0 + 20, 3));
        assert!(!b.can_open(t0 + 30, 3));
        assert!(!b.check_and_record(t0 + 30, 3));
        assert_eq!(b.recent().len(), 3);
        assert!(!b.can_open(t0 + 3599, 3));
        assert!(b.can_open(t0 + 3600, 3));
        assert!(b.check_and_record(t0 + 3600, 3));
        assert_eq!(b.recent().len(), 3);
        assert!(!b.can_open(t0 + 3600, 0));
        let skewed = ActionCircuitBreaker::from_history(vec![t0 + 10_000]);
        assert!(!skewed.can_open(t0, 1));
    }
}
