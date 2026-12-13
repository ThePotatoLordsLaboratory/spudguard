//! Network hosts that can quarantine a machine: the site's routers, firewalls, hypervisors and
//! controllers, as validated configuration (`spudguard.network-hosts.v1`).
//!
//! **Nothing here acts.** This module only describes and validates where a quarantine would be
//! applied and how SpudGuard would authenticate there. Adapters that talk to a network host live
//! outside this crate. A configuration never carries a secret: [`NetworkHostConfig::secret_sha256`]
//! is the digest of the key file the adapter loads, so a leaked configuration leaks no key.
//!
//! Every quarantine must keep SpudGuard's manager reachable from the quarantined machine
//! ([`NetworkHostConfig::keep_manager_access`]): the sensor's telemetry and the confined Line 3
//! repair door stay open, and validation refuses a host that would cut them.

use serde::{Deserialize, Serialize};

/// Schema tag of [`NetworkHostsConfig`].
pub const NETWORK_HOSTS_SCHEMA: &str = "spudguard.network-hosts.v1";
/// Shortest quarantine lease a network host may be configured with, in seconds.
pub const MIN_QUARANTINE_LEASE_SECS: u32 = 60;
/// Default quarantine lease (30 minutes).
pub const DEFAULT_QUARANTINE_LEASE_SECS: u32 = 1800;
/// Longest quarantine lease (60 minutes). A longer hold needs the owner to renew it.
pub const MAX_QUARANTINE_LEASE_SECS: u32 = 3600;
/// Most network hosts one site may configure.
pub const MAX_NETWORK_HOSTS: usize = 32;

/// Longest endpoint string accepted.
const MAX_ENDPOINT_LEN: usize = 256;
/// Longest display label, in characters.
const MAX_LABEL_CHARS: usize = 64;
/// Longest site/node/group name.
const MAX_NAME_LEN: usize = 64;

/// The kind of network host, and so the adapter that would apply a quarantine there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkHostKind {
    /// UniFi Network controller, UDM or Cloud Gateway: client block, quarantine VLAN or firewall group.
    Unifi,
    /// Proxmox VE hypervisor: guest firewall isolation, quarantine VLAN or bridge.
    Proxmox,
    /// OPNsense firewall: quarantine alias and state kill.
    Opnsense,
    /// pfSense firewall: quarantine alias or rule and state kill.
    Pfsense,
    /// MikroTik RouterOS: firewall address-list quarantine.
    Mikrotik,
    /// OpenWrt router: ubus / nftables quarantine.
    Openwrt,
    /// A Linux router, gateway or the host itself, with an `nftables` quarantine table.
    LinuxNftables,
    /// Generic signed (HMAC-SHA256) webhook adapter with `quarantine`, `release` and `status`,
    /// so any other firewall, switch, cloud or script can plug in.
    Webhook,
}

impl NetworkHostKind {
    /// Every kind, in declaration order.
    pub const ALL: [NetworkHostKind; 8] = [
        NetworkHostKind::Unifi,
        NetworkHostKind::Proxmox,
        NetworkHostKind::Opnsense,
        NetworkHostKind::Pfsense,
        NetworkHostKind::Mikrotik,
        NetworkHostKind::Openwrt,
        NetworkHostKind::LinuxNftables,
        NetworkHostKind::Webhook,
    ];

    /// Stable snake_case code (the serde form).
    pub fn code(self) -> &'static str {
        match self {
            NetworkHostKind::Unifi => "unifi",
            NetworkHostKind::Proxmox => "proxmox",
            NetworkHostKind::Opnsense => "opnsense",
            NetworkHostKind::Pfsense => "pfsense",
            NetworkHostKind::Mikrotik => "mikrotik",
            NetworkHostKind::Openwrt => "openwrt",
            NetworkHostKind::LinuxNftables => "linux_nftables",
            NetworkHostKind::Webhook => "webhook",
        }
    }

    /// Human label.
    pub fn label(self) -> &'static str {
        match self {
            NetworkHostKind::Unifi => "UniFi Network",
            NetworkHostKind::Proxmox => "Proxmox VE",
            NetworkHostKind::Opnsense => "OPNsense",
            NetworkHostKind::Pfsense => "pfSense",
            NetworkHostKind::Mikrotik => "MikroTik RouterOS",
            NetworkHostKind::Openwrt => "OpenWrt",
            NetworkHostKind::LinuxNftables => "Linux nftables",
            NetworkHostKind::Webhook => "Signed webhook",
        }
    }

    /// Parse a [`code`](Self::code). Exact match only.
    pub fn parse(code: &str) -> Option<NetworkHostKind> {
        NetworkHostKind::ALL.into_iter().find(|k| k.code() == code)
    }

    /// Whether this kind is reached over an HTTP(S) API (every kind except a local or SSH
    /// `nftables` host, which may also be reached that way).
    fn is_api(self) -> bool {
        !matches!(self, NetworkHostKind::LinuxNftables)
    }
}

/// How SpudGuard authenticates to a network host. The secret itself is never in configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkHostAuth {
    /// No authentication (only a host-local `nftables` table, endpoint `local`).
    None,
    /// An API key sent in a header.
    ApiKeyHeader,
    /// A bearer token.
    Bearer,
    /// HTTP basic authentication (username and password from the key file).
    Basic,
    /// Every request signed with HMAC-SHA256 (required for [`NetworkHostKind::Webhook`]).
    HmacSha256,
    /// A Proxmox VE API token (only for [`NetworkHostKind::Proxmox`]).
    ProxmoxToken,
    /// An SSH key restricted to a forced command on the network host.
    SshForcedCommand,
}

/// One network host that can quarantine machines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkHostConfig {
    /// Slug `[a-z0-9][a-z0-9_-]{0,47}`.
    pub id: String,
    /// Display name, 1..=64 characters, no control characters.
    pub label: String,
    /// Which adapter applies the quarantine.
    pub kind: NetworkHostKind,
    /// `https://…`, loopback `http://127.0.0.1…` / `http://[::1]…`, or, where the kind allows it,
    /// `local` or `ssh://[user@]host[:port]`. Never embedded passwords, whitespace or controls.
    pub endpoint: String,
    /// How to authenticate.
    pub auth: NetworkHostAuth,
    /// Lowercase hex SHA-256 of the key file the adapter loads. Never the secret itself.
    #[serde(default)]
    pub secret_sha256: Option<String>,
    /// UniFi site, Proxmox node, RouterOS address-list or OPNsense alias name.
    #[serde(default)]
    pub site_or_node: Option<String>,
    /// Quarantine VLAN id, bridge, firewall group or alias.
    #[serde(default)]
    pub quarantine_vlan_or_group: Option<String>,
    /// Lease for a quarantine applied here, `MIN_QUARANTINE_LEASE_SECS..=MAX_QUARANTINE_LEASE_SECS`.
    pub default_lease_secs: u32,
    /// Must be `true`: the quarantine keeps the manager's telemetry and repair door reachable.
    pub keep_manager_access: bool,
    /// Optional lowercase hex SHA-256 certificate / SPKI pin for a self-signed local controller.
    #[serde(default)]
    pub tls_pin_sha256: Option<String>,
    /// Whether this host may be used at all.
    pub enabled: bool,
}

impl NetworkHostConfig {
    /// Check every field and their coherence. Returns a stable reason code on failure.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !is_id_slug(&self.id) {
            return Err("network_host_id_invalid");
        }
        if !is_display_text(&self.label, 1, MAX_LABEL_CHARS) {
            return Err("network_host_label_invalid");
        }
        let endpoint = classify_endpoint(&self.endpoint)?;
        match endpoint {
            Endpoint::Local => {
                if self.kind != NetworkHostKind::LinuxNftables {
                    return Err("endpoint_local_not_allowed");
                }
                if self.auth != NetworkHostAuth::None {
                    return Err("auth_not_valid_for_endpoint");
                }
            }
            Endpoint::Ssh => {
                if self.kind == NetworkHostKind::Webhook {
                    return Err("endpoint_ssh_not_allowed");
                }
                if self.auth != NetworkHostAuth::SshForcedCommand {
                    return Err("auth_not_valid_for_endpoint");
                }
            }
            Endpoint::Https | Endpoint::LoopbackHttp => {
                if matches!(self.auth, NetworkHostAuth::None | NetworkHostAuth::SshForcedCommand) {
                    return Err("auth_not_valid_for_endpoint");
                }
            }
        }
        if self.kind.is_api() && endpoint == Endpoint::Local {
            return Err("endpoint_local_not_allowed");
        }
        if self.kind == NetworkHostKind::Webhook && self.auth != NetworkHostAuth::HmacSha256 {
            return Err("webhook_requires_hmac_sha256");
        }
        if self.auth == NetworkHostAuth::ProxmoxToken && self.kind != NetworkHostKind::Proxmox {
            return Err("proxmox_token_requires_proxmox");
        }
        match (&self.secret_sha256, self.auth) {
            (Some(_), NetworkHostAuth::None) => return Err("secret_without_auth"),
            (None, NetworkHostAuth::None) => {}
            (None, _) => return Err("secret_sha256_required"),
            (Some(d), _) => {
                if !is_hex_sha256(d) {
                    return Err("secret_sha256_invalid");
                }
            }
        }
        if let Some(name) = &self.site_or_node
            && !is_bounded_name(name)
        {
            return Err("site_or_node_invalid");
        }
        if let Some(name) = &self.quarantine_vlan_or_group
            && !is_bounded_name(name)
        {
            return Err("quarantine_vlan_or_group_invalid");
        }
        if !(MIN_QUARANTINE_LEASE_SECS..=MAX_QUARANTINE_LEASE_SECS).contains(&self.default_lease_secs) {
            return Err("lease_out_of_range");
        }
        if !self.keep_manager_access {
            return Err("manager_escape_hatch_required");
        }
        if let Some(pin) = &self.tls_pin_sha256 {
            if !is_hex_sha256(pin) {
                return Err("tls_pin_invalid");
            }
            if endpoint != Endpoint::Https {
                return Err("tls_pin_requires_https");
            }
        }
        Ok(())
    }
}

/// The site's network hosts (`spudguard.network-hosts.v1`). Empty by default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkHostsConfig {
    /// Must be [`NETWORK_HOSTS_SCHEMA`].
    pub schema: String,
    /// At most [`MAX_NETWORK_HOSTS`], unique ids.
    #[serde(default)]
    pub hosts: Vec<NetworkHostConfig>,
}

impl Default for NetworkHostsConfig {
    fn default() -> Self {
        NetworkHostsConfig { schema: NETWORK_HOSTS_SCHEMA.to_owned(), hosts: Vec::new() }
    }
}

impl NetworkHostsConfig {
    /// Check the schema, the count, id uniqueness and every host.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema != NETWORK_HOSTS_SCHEMA {
            return Err("network_hosts_schema_invalid");
        }
        if self.hosts.len() > MAX_NETWORK_HOSTS {
            return Err("too_many_network_hosts");
        }
        let mut seen = std::collections::BTreeSet::new();
        for host in &self.hosts {
            host.validate()?;
            if !seen.insert(host.id.as_str()) {
                return Err("duplicate_network_host_id");
            }
        }
        Ok(())
    }

    /// The host with this exact id, enabled or not.
    pub fn find(&self, id: &str) -> Option<&NetworkHostConfig> {
        self.hosts.iter().find(|h| h.id == id)
    }
}

/// What an endpoint string turned out to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endpoint {
    Local,
    Ssh,
    Https,
    LoopbackHttp,
}

fn classify_endpoint(endpoint: &str) -> Result<Endpoint, &'static str> {
    if endpoint.is_empty() || endpoint.len() > MAX_ENDPOINT_LEN {
        return Err("endpoint_invalid");
    }
    if endpoint.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("endpoint_invalid");
    }
    if endpoint == "local" {
        return Ok(Endpoint::Local);
    }
    let (scheme, rest) = endpoint.split_once("://").ok_or("endpoint_invalid")?;
    let (authority, _path) = match rest.find(['/', '?', '#']) {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    match scheme {
        "https" => {
            if authority.contains('@') {
                return Err("endpoint_embedded_credentials");
            }
            check_host_port(authority)?;
            Ok(Endpoint::Https)
        }
        "http" => {
            if authority.contains('@') {
                return Err("endpoint_embedded_credentials");
            }
            let host = check_host_port(authority)?;
            if host == "127.0.0.1" || host == "[::1]" {
                Ok(Endpoint::LoopbackHttp)
            } else {
                Err("plaintext_http_not_loopback")
            }
        }
        "ssh" => {
            let path = rest.get(authority.len()..).unwrap_or_default();
            if !(path.is_empty() || path == "/") {
                return Err("endpoint_invalid");
            }
            let host_port = match authority.rsplit_once('@') {
                Some((user, host_port)) => {
                    if user.contains(':') {
                        return Err("endpoint_embedded_credentials");
                    }
                    if !is_ssh_user(user) {
                        return Err("endpoint_invalid");
                    }
                    host_port
                }
                None => authority,
            };
            check_host_port(host_port)?;
            Ok(Endpoint::Ssh)
        }
        _ => Err("endpoint_scheme_invalid"),
    }
}

/// Validate `host[:port]` (host a DNS name, IPv4 or `[IPv6]`) and return the host part.
fn check_host_port(authority: &str) -> Result<&str, &'static str> {
    if authority.is_empty() {
        return Err("endpoint_invalid");
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let close = after.find(']').ok_or("endpoint_invalid")?;
        let inner = after.get(..close).ok_or("endpoint_invalid")?;
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("endpoint_invalid");
        }
        let host = authority.get(..close + 2).ok_or("endpoint_invalid")?;
        let tail = after.get(close + 1..).ok_or("endpoint_invalid")?;
        let port = match tail {
            "" => None,
            t => Some(t.strip_prefix(':').ok_or("endpoint_invalid")?),
        };
        (host, port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if let Some(port) = port {
        match port.parse::<u16>() {
            Ok(p) if p != 0 && !port.starts_with('+') => {}
            _ => return Err("endpoint_invalid"),
        }
    }
    if !host.starts_with('[') {
        let ok = !host.is_empty()
            && host.len() <= 253
            && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            && !host.starts_with(['.', '-'])
            && !host.ends_with('-');
        if !ok {
            return Err("endpoint_invalid");
        }
    }
    Ok(host)
}

fn is_ssh_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 32
        && !user.starts_with('-')
        && user.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// `[a-z0-9][a-z0-9_-]{0,47}`.
pub(crate) fn is_id_slug(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    s.len() <= 48 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// A bounded name for a site, node, VLAN, bridge, group or alias: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.
pub(crate) fn is_bounded_name(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    s.len() <= MAX_NAME_LEN && chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

/// Lowercase 64-character hex.
pub(crate) fn is_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `min..=max` characters, no control characters, not blank.
pub(crate) fn is_display_text(s: &str, min: usize, max: usize) -> bool {
    let n = s.chars().count();
    n >= min && n <= max && !s.chars().any(char::is_control) && (min == 0 || !s.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn host(kind: NetworkHostKind) -> NetworkHostConfig {
        let (endpoint, auth) = match kind {
            NetworkHostKind::Unifi => ("https://unifi.example.test:8443", NetworkHostAuth::ApiKeyHeader),
            NetworkHostKind::Proxmox => ("https://192.0.2.10:8006/api2/json", NetworkHostAuth::ProxmoxToken),
            NetworkHostKind::Opnsense => ("https://fw.example.test", NetworkHostAuth::Basic),
            NetworkHostKind::Pfsense => ("https://198.51.100.1", NetworkHostAuth::Bearer),
            NetworkHostKind::Mikrotik => ("ssh://spudq@203.0.113.1:22", NetworkHostAuth::SshForcedCommand),
            NetworkHostKind::Openwrt => ("https://router.example.test/ubus", NetworkHostAuth::Bearer),
            NetworkHostKind::LinuxNftables => ("local", NetworkHostAuth::None),
            NetworkHostKind::Webhook => ("http://127.0.0.1:9911/hook", NetworkHostAuth::HmacSha256),
        };
        NetworkHostConfig {
            id: format!("nh-{}", kind.code().replace('_', "-")),
            label: format!("{} test", kind.label()),
            kind,
            endpoint: endpoint.to_owned(),
            auth,
            secret_sha256: (auth != NetworkHostAuth::None).then(|| DIGEST.to_owned()),
            site_or_node: Some("default".to_owned()),
            quarantine_vlan_or_group: Some("quarantine-40".to_owned()),
            default_lease_secs: DEFAULT_QUARANTINE_LEASE_SECS,
            keep_manager_access: true,
            tls_pin_sha256: None,
            enabled: true,
        }
    }

    #[test]
    fn every_kind_has_a_valid_example_and_round_trips() {
        assert_eq!(NetworkHostKind::ALL.len(), 8);
        for kind in NetworkHostKind::ALL {
            assert_eq!(NetworkHostKind::parse(kind.code()), Some(kind));
            assert!(!kind.label().is_empty());
            let h = host(kind);
            assert_eq!(h.validate(), Ok(()), "{kind:?}");
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{}\"", kind.code()));
        }
        assert_eq!(NetworkHostKind::parse("Unifi"), None);
        assert_eq!(NetworkHostKind::parse(""), None);
    }

    #[test]
    fn plaintext_http_only_on_loopback() {
        let mut h = host(NetworkHostKind::Webhook);
        for ok in ["http://127.0.0.1:9911/hook", "http://[::1]:9911/hook", "http://127.0.0.1"] {
            h.endpoint = ok.to_owned();
            assert_eq!(h.validate(), Ok(()), "{ok}");
        }
        for bad in [
            "http://192.0.2.5:9911/hook",
            "http://hook.example.test/",
            "http://localhost:9911/",
            "http://127.0.0.2/",
            "http://127.0.0.1.example.test/",
        ] {
            h.endpoint = bad.to_owned();
            assert_eq!(h.validate(), Err("plaintext_http_not_loopback"), "{bad}");
        }
    }

    #[test]
    fn embedded_credentials_whitespace_and_controls_rejected() {
        let mut h = host(NetworkHostKind::Unifi);
        h.endpoint = ["https://admin", ":pw@unifi.example.test"].concat();
        assert_eq!(h.validate(), Err("endpoint_embedded_credentials"));
        h.endpoint = "https://token@unifi.example.test".to_owned();
        assert_eq!(h.validate(), Err("endpoint_embedded_credentials"));
        for bad in ["https://unifi.example.test /x", "https://unifi.example.test\n", "https://a\u{7}b", "", "ftp://x"] {
            h.endpoint = bad.to_owned();
            assert!(h.validate().is_err(), "{bad:?}");
        }
        let mut m = host(NetworkHostKind::Mikrotik);
        m.endpoint = "ssh://user:pw@203.0.113.1".to_owned();
        assert_eq!(m.validate(), Err("endpoint_embedded_credentials"));
        m.endpoint = "ssh://-oProxyCommand@203.0.113.1".to_owned();
        assert_eq!(m.validate(), Err("endpoint_invalid"));
        m.endpoint = "ssh://203.0.113.1:0".to_owned();
        assert_eq!(m.validate(), Err("endpoint_invalid"));
        m.endpoint = "ssh://203.0.113.1".to_owned();
        assert_eq!(m.validate(), Ok(()));
    }

    #[test]
    fn endpoint_and_auth_must_agree() {
        let mut h = host(NetworkHostKind::Unifi);
        h.endpoint = "local".to_owned();
        assert_eq!(h.validate(), Err("endpoint_local_not_allowed"));
        let mut w = host(NetworkHostKind::Webhook);
        w.auth = NetworkHostAuth::Bearer;
        assert_eq!(w.validate(), Err("webhook_requires_hmac_sha256"));
        let mut u = host(NetworkHostKind::Unifi);
        u.auth = NetworkHostAuth::ProxmoxToken;
        assert_eq!(u.validate(), Err("proxmox_token_requires_proxmox"));
        u.auth = NetworkHostAuth::None;
        u.secret_sha256 = None;
        assert_eq!(u.validate(), Err("auth_not_valid_for_endpoint"));
        let mut n = host(NetworkHostKind::LinuxNftables);
        n.endpoint = "ssh://spudq@gw.example.test".to_owned();
        assert_eq!(n.validate(), Err("auth_not_valid_for_endpoint"));
        n.auth = NetworkHostAuth::SshForcedCommand;
        n.secret_sha256 = Some(DIGEST.to_owned());
        assert_eq!(n.validate(), Ok(()));
        let mut ws = host(NetworkHostKind::Webhook);
        ws.endpoint = "ssh://203.0.113.9".to_owned();
        assert_eq!(ws.validate(), Err("endpoint_ssh_not_allowed"));
    }

    #[test]
    fn manager_escape_hatch_is_required() {
        for kind in NetworkHostKind::ALL {
            let mut h = host(kind);
            h.keep_manager_access = false;
            assert_eq!(h.validate(), Err("manager_escape_hatch_required"), "{kind:?}");
        }
    }

    #[test]
    fn secret_digest_and_pin_rules() {
        let mut h = host(NetworkHostKind::Proxmox);
        h.secret_sha256 = None;
        assert_eq!(h.validate(), Err("secret_sha256_required"));
        for bad in ["abc", &DIGEST.to_uppercase(), &format!("{DIGEST}0"), &"g".repeat(64)] {
            h.secret_sha256 = Some(bad.to_owned());
            assert_eq!(h.validate(), Err("secret_sha256_invalid"), "{bad}");
        }
        h.secret_sha256 = Some(DIGEST.to_owned());
        h.tls_pin_sha256 = Some(DIGEST.to_owned());
        assert_eq!(h.validate(), Ok(()));
        h.tls_pin_sha256 = Some("zz".to_owned());
        assert_eq!(h.validate(), Err("tls_pin_invalid"));
        let mut w = host(NetworkHostKind::Webhook);
        w.tls_pin_sha256 = Some(DIGEST.to_owned());
        assert_eq!(w.validate(), Err("tls_pin_requires_https"));
        let mut l = host(NetworkHostKind::LinuxNftables);
        l.secret_sha256 = Some(DIGEST.to_owned());
        assert_eq!(l.validate(), Err("secret_without_auth"));
    }

    #[test]
    fn fields_are_bounded() {
        let mut h = host(NetworkHostKind::Opnsense);
        for bad in ["", "Upper", "-lead", &"a".repeat(49), "a b"] {
            h.id = bad.to_owned();
            assert_eq!(h.validate(), Err("network_host_id_invalid"), "{bad:?}");
        }
        h.id = "a".repeat(48);
        assert_eq!(h.validate(), Ok(()));
        h.label = "   ".to_owned();
        assert_eq!(h.validate(), Err("network_host_label_invalid"));
        h.label = "x\u{1b}[31m".to_owned();
        assert_eq!(h.validate(), Err("network_host_label_invalid"));
        h.label = "x".repeat(65);
        assert_eq!(h.validate(), Err("network_host_label_invalid"));
        h.label = "Firewall".to_owned();
        h.site_or_node = Some("bad;name".to_owned());
        assert_eq!(h.validate(), Err("site_or_node_invalid"));
        h.site_or_node = None;
        h.quarantine_vlan_or_group = Some(String::new());
        assert_eq!(h.validate(), Err("quarantine_vlan_or_group_invalid"));
        h.quarantine_vlan_or_group = Some("SpudQuarantine".to_owned());
        for lease in [0, MIN_QUARANTINE_LEASE_SECS - 1, MAX_QUARANTINE_LEASE_SECS + 1] {
            h.default_lease_secs = lease;
            assert_eq!(h.validate(), Err("lease_out_of_range"));
        }
        h.default_lease_secs = MAX_QUARANTINE_LEASE_SECS;
        assert_eq!(h.validate(), Ok(()));
    }

    #[test]
    fn config_validation_and_lookup() {
        let empty = NetworkHostsConfig::default();
        assert_eq!(empty.schema, NETWORK_HOSTS_SCHEMA);
        assert!(empty.hosts.is_empty());
        assert_eq!(empty.validate(), Ok(()));

        let mut cfg = NetworkHostsConfig {
            schema: NETWORK_HOSTS_SCHEMA.to_owned(),
            hosts: NetworkHostKind::ALL.into_iter().map(host).collect(),
        };
        assert_eq!(cfg.validate(), Ok(()));
        assert!(cfg.find("nh-proxmox").is_some());
        assert!(cfg.find("nh-nope").is_none());

        cfg.hosts.push(host(NetworkHostKind::Unifi));
        assert_eq!(cfg.validate(), Err("duplicate_network_host_id"));
        cfg.hosts.pop();
        cfg.schema = "spudguard.network-hosts.v0".to_owned();
        assert_eq!(cfg.validate(), Err("network_hosts_schema_invalid"));
        cfg.schema = NETWORK_HOSTS_SCHEMA.to_owned();
        cfg.hosts = (0..=MAX_NETWORK_HOSTS)
            .map(|i| NetworkHostConfig { id: format!("h{i}"), ..host(NetworkHostKind::Unifi) })
            .collect();
        assert_eq!(cfg.validate(), Err("too_many_network_hosts"));
    }

    #[test]
    fn json_rejects_unknown_fields_and_raw_secrets() {
        let json = r#"{"schema":"spudguard.network-hosts.v1","hosts":[{"id":"fw","label":"Firewall",
            "kind":"opnsense","endpoint":"https://fw.example.test","auth":"basic",
            "secret_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "default_lease_secs":1800,"keep_manager_access":true,"enabled":true}]}"#;
        let cfg: NetworkHostsConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.validate(), Ok(()));
        let with_secret = json.replace("\"enabled\":true", "\"enabled\":true,\"password\":\"hunter2\"");
        assert!(serde_json::from_str::<NetworkHostsConfig>(&with_secret).is_err());
    }
}
