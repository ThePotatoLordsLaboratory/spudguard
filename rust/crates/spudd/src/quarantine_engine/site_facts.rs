//! What the quarantine engine knows about the site it protects (Wave 35H-Wire): the
//! infrastructure it must never quarantine, where the manager is, and, from one optional
//! owner-only file in the state directory, the repair doors and Line 3's own model.
//!
//! **Protected infrastructure** ([`QuarantineSiteFacts::protected`]) is built from the site file
//! alone and checked whatever the allowlist says:
//!
//! - host names: the collector's id and the manager's name claim, SpudGuard's own names
//!   (`spudguard`, `spudguard-manager`, `spudguard-gateway`, `localhost`), the host name of every
//!   configured network host's endpoint, and any the owner lists in [`QUARANTINE_SITE_FILE`];
//! - addresses: every address of `[actions]` `gateways`, `name_servers`, `owner_addresses`,
//!   `time_sources` and `notification_route`, the manager's own address, `127.0.0.1` and `::1`,
//!   every address literal of a network host's endpoint, and any listed in the file;
//! - guests: the manager's VMID and any listed in the file.
//!
//! **The manager's address** (kept reachable by every quarantine) is the file's `manager_ip`, else
//! an address literal the console names for the sensor gateway, else the address this machine
//! routes from toward the site's first gateway (a UDP socket is connected, which sends nothing).
//! When none is known, [`QuarantineSiteFacts::manager_known`] is `false` and no live quarantine
//! is opened: a quarantine that could cut the manager off is never risked.
//!
//! [`QUARANTINE_SITE_FILE`] is optional. Missing, every list above is the site's alone, no repair
//! door is configured (Line 3 cannot touch a quarantined machine) and Line 3's model is the
//! console's external agent only. Present, it must be owner-only, of its schema and valid, or
//! nothing is read from it.

use super::QuarantineSiteSettings;
use super::drivers::parse_ssh_destination;
use serde::{Deserialize, Serialize};
use spud_ai::quarantine_repair::HttpModelAdvisorConfig;
use spud_response::allowlist::ProtectedInfrastructure;
use spud_response::network_host::NetworkHostsConfig;
use spud_store::StoreError;
use spud_store::fs::{ModeRule, read_private_file_bounded};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// The optional site file of the quarantine engine, in the manager's state directory.
pub const QUARANTINE_SITE_FILE: &str = "quarantine-site.json";
/// Its schema tag.
pub const QUARANTINE_SITE_SCHEMA: &str = "spudguard.quarantine-site.v1";
/// The undo vault of repairs made through a local executor, in the state directory.
pub const UNDO_VAULT_DIR: &str = "quarantine-undo-vault";
/// The manager's ports a quarantined machine may still reach when the file names none: SSH (the
/// repair door) and HTTPS (the sensor gateway and the console).
pub const DEFAULT_MANAGER_PORTS: [u16; 2] = [22, 443];
/// SpudGuard's own names, always protected.
pub const BUILTIN_PROTECTED_HOSTS: [&str; 4] = ["spudguard", "spudguard-manager", "spudguard-gateway", "localhost"];
/// Largest site file read.
const MAX_SITE_FILE_BYTES: u64 = 64 * 1024;
/// Most entries of one list of the file.
const MAX_LIST: usize = 256;

/// One quarantined machine's repair door: its own forced-command helper over SSH.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairDoor {
    /// The allowlisted machine (`AllowedActionHost::host_id`).
    pub host_id: String,
    /// `ssh://[user@]host[:port]`; the helper's forced command decides what runs there.
    pub endpoint: String,
    /// SHA-256 of the owner-only key file `<model_keys_dir>/<sha256>.key`; the pinned
    /// `known_hosts` is `<model_keys_dir>/known_hosts`.
    pub key_sha256: String,
}

/// [`QUARANTINE_SITE_FILE`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineSiteFile {
    /// [`QUARANTINE_SITE_SCHEMA`].
    pub schema: String,
    /// The manager's address as quarantined machines reach it.
    #[serde(default)]
    pub manager_ip: Option<String>,
    /// TCP ports of the manager a quarantined machine may still reach (1 to 8).
    #[serde(default)]
    pub manager_allowed_ports: Vec<u16>,
    /// The manager's guest id, when it is a Proxmox guest.
    #[serde(default)]
    pub manager_vmid: Option<u32>,
    /// More host names that are never quarantined.
    #[serde(default)]
    pub protected_hosts: Vec<String>,
    /// More addresses that are never quarantined.
    #[serde(default)]
    pub protected_ips: Vec<String>,
    /// More guests that are never quarantined.
    #[serde(default)]
    pub protected_vmids: Vec<u32>,
    /// How Line 3 reaches each quarantined machine.
    #[serde(default)]
    pub repair_doors: Vec<RepairDoor>,
    /// Line 3 as a model of the site's (OpenAI-compatible), used when the console names no
    /// external agent.
    #[serde(default)]
    pub line3_model: Option<HttpModelAdvisorConfig>,
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn host_name_ok(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !name.starts_with(['.', '-'])
}

impl QuarantineSiteFile {
    /// Check every member. Reads no file.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema != QUARANTINE_SITE_SCHEMA {
            return Err("quarantine_site_schema_invalid");
        }
        if self.manager_ip.as_deref().is_some_and(|ip| ip.parse::<IpAddr>().is_err()) {
            return Err("quarantine_site_manager_ip_invalid");
        }
        let ports = &self.manager_allowed_ports;
        if ports.len() > 8 || ports.contains(&0) {
            return Err("quarantine_site_ports_invalid");
        }
        let lists = [self.protected_hosts.len(), self.protected_ips.len(), self.protected_vmids.len(), self.repair_doors.len()];
        if lists.iter().any(|n| *n > MAX_LIST) {
            return Err("quarantine_site_too_many");
        }
        if !self.protected_hosts.iter().all(|h| host_name_ok(h)) {
            return Err("quarantine_site_host_invalid");
        }
        if self.protected_ips.iter().any(|ip| ip.parse::<IpAddr>().is_err()) {
            return Err("quarantine_site_ip_invalid");
        }
        for door in &self.repair_doors {
            let ssh = door.endpoint.strip_prefix("ssh://").map(parse_ssh_destination);
            if !host_name_ok(&door.host_id) || !matches!(ssh, Some(Ok(_))) || !is_sha256(&door.key_sha256) {
                return Err("quarantine_site_repair_door_invalid");
            }
        }
        if let Some(model) = &self.line3_model {
            model.validate().map_err(|_| "quarantine_site_line3_model_invalid")?;
        }
        Ok(())
    }

    /// The repair door of `host_id`, if one is configured.
    pub fn door(&self, host_id: &str) -> Option<&RepairDoor> {
        self.repair_doors.iter().find(|d| d.host_id.eq_ignore_ascii_case(host_id))
    }
}

/// [`QUARANTINE_SITE_FILE`] of `state`: `None` when it is missing, an error when it is present
/// but not owner-only, too large, of another schema or invalid.
pub fn load_site_file(state: &Path) -> Result<Option<QuarantineSiteFile>, String> {
    let path = state.join(QUARANTINE_SITE_FILE);
    let bytes = match read_private_file_bounded(&path, MAX_SITE_FILE_BYTES, ModeRule::OwnerOnly) {
        Ok(bytes) => bytes,
        Err(StoreError::Missing) => return Ok(None),
        Err(e) => return Err(format!("quarantine_site_{}", e.code())),
    };
    let file: QuarantineSiteFile = serde_json::from_slice(&bytes).map_err(|_| "quarantine_site_invalid_json".to_owned())?;
    file.validate().map_err(str::to_owned)?;
    Ok(Some(file))
}

/// The host part of a network host's endpoint (`http(s)://`, `ssh://`), lower case, without
/// user, port or path. `None` for `local` or what cannot be read.
pub fn endpoint_host(endpoint: &str) -> Option<String> {
    let rest = ["https://", "http://", "ssh://"].iter().find_map(|s| endpoint.strip_prefix(s))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim().to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// What the engine knows about the site. Built once from the site file, then completed with
/// [`QUARANTINE_SITE_FILE`] and the manager's address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuarantineSiteFacts {
    /// Lower-case host names never quarantined (besides SpudGuard's own).
    pub protected_hosts: Vec<String>,
    /// Addresses never quarantined.
    pub protected_ips: Vec<IpAddr>,
    /// Guests never quarantined.
    pub protected_vmids: Vec<u32>,
    /// The site's gateways, in order (where the manager's address is looked for).
    pub gateways: Vec<Ipv4Addr>,
    /// The manager's address, when known.
    pub manager_ip: Option<IpAddr>,
    /// The manager's ports kept reachable.
    pub manager_ports: Vec<u16>,
    /// The names the site enrols (the machines' labels): never shown in a community bundle.
    pub site_names: Vec<String>,
    /// The agent numbers the site enrols (`[[host]]` and the agents feed's devices), apart from
    /// the names: a sensor's number is 3 to 8 digits, which no text scrub can strip without
    /// stripping ordinary figures, so a community bundle treats it as a number, not a name.
    pub agent_ids: Vec<String>,
}

fn push_unique<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

impl QuarantineSiteFacts {
    /// From the site file: `[collector]`, `[actions]` and the enrolled machines.
    pub fn from_site(site: &crate::site::SiteConfig) -> Self {
        let mut facts = QuarantineSiteFacts { manager_ports: DEFAULT_MANAGER_PORTS.to_vec(), ..Self::default() };
        for name in [site.collector_id(), site.manager_name()] {
            let name = name.trim().to_ascii_lowercase();
            if !name.is_empty() && name != "unspecified" {
                push_unique(&mut facts.protected_hosts, name);
            }
        }
        let (gateways, others) = site.actions().protected_addresses();
        for ip in gateways.iter().chain(&others) {
            push_unique(&mut facts.protected_ips, IpAddr::V4(*ip));
        }
        facts.gateways = gateways;
        for id in site.host_ids() {
            push_unique(&mut facts.agent_ids, id.clone());
        }
        if let Some(agents) = site.feeds().agents.as_ref() {
            for device in agents.devices.values() {
                push_unique(&mut facts.site_names, device.name.clone());
                push_unique(&mut facts.agent_ids, device.agent_id.clone());
            }
        }
        facts
    }

    /// Completed with what the owner's [`QuarantineSiteFile`] adds. The file's `manager_ip` and
    /// ports win over anything found otherwise.
    pub fn with_file(mut self, file: Option<&QuarantineSiteFile>) -> Self {
        let Some(file) = file else { return self };
        if let Some(ip) = file.manager_ip.as_deref().and_then(|ip| ip.parse::<IpAddr>().ok()) {
            self.manager_ip = Some(ip);
        }
        if !file.manager_allowed_ports.is_empty() {
            self.manager_ports.clone_from(&file.manager_allowed_ports);
        }
        for host in &file.protected_hosts {
            push_unique(&mut self.protected_hosts, host.to_ascii_lowercase());
        }
        for ip in file.protected_ips.iter().filter_map(|ip| ip.parse::<IpAddr>().ok()) {
            push_unique(&mut self.protected_ips, ip);
        }
        for vmid in file.manager_vmid.iter().chain(&file.protected_vmids) {
            push_unique(&mut self.protected_vmids, *vmid);
        }
        self
    }

    /// With `ip` as the manager's address when none is known yet (an address literal the
    /// console names for the sensor gateway). Unspecified, loopback and multicast are ignored.
    pub fn with_manager_hint(mut self, ip: Option<IpAddr>) -> Self {
        if self.manager_ip.is_none() {
            self.manager_ip = ip.filter(|ip| !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()));
        }
        self
    }

    /// With the address this machine routes from toward the site's first gateway, when none is
    /// known yet. Connecting a UDP socket only chooses a route: nothing is sent.
    pub fn discover_manager_ip(self) -> Self {
        if self.manager_ip.is_some() {
            return self;
        }
        let found = self.gateways.first().and_then(|gw| {
            let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
            socket.connect((*gw, 9)).ok()?;
            Some(socket.local_addr().ok()?.ip())
        });
        self.with_manager_hint(found)
    }

    /// Whether the manager's address is known: a live quarantine needs it.
    pub fn manager_known(&self) -> bool {
        self.manager_ip.is_some()
    }

    /// The coordinator's settings. Without a known address the loopback stands in: the
    /// coordinator then only records, releases and expires; [`Self::manager_known`] keeps every
    /// new live quarantine from being opened.
    pub fn settings(&self) -> QuarantineSiteSettings {
        let ports = if self.manager_ports.is_empty() { DEFAULT_MANAGER_PORTS.to_vec() } else { self.manager_ports.clone() };
        QuarantineSiteSettings { manager_ip: self.manager_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)), manager_allowed_ports: ports }
    }

    /// Everything that is never quarantined, with the configured network hosts' own endpoints.
    pub fn protected(&self, network_hosts: &NetworkHostsConfig) -> ProtectedInfrastructure {
        let mut hosts: Vec<String> = BUILTIN_PROTECTED_HOSTS.iter().map(|h| (*h).to_owned()).collect();
        let mut ips: Vec<IpAddr> = vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];
        for host in &self.protected_hosts {
            push_unique(&mut hosts, host.clone());
        }
        for ip in self.manager_ip.iter().chain(&self.protected_ips) {
            push_unique(&mut ips, *ip);
        }
        for nh in &network_hosts.hosts {
            if let Some(h) = endpoint_host(&nh.endpoint) {
                match h.parse::<IpAddr>() {
                    Ok(ip) => push_unique(&mut ips, ip),
                    Err(_) => push_unique(&mut hosts, h),
                }
            }
        }
        ips.truncate(spud_execd::quarantine_host::MAX_PROTECTED_IPS);
        let mut vmids = self.protected_vmids.clone();
        vmids.truncate(spud_execd::quarantine_host::MAX_PROTECTED_VMIDS);
        ProtectedInfrastructure { protected_hosts: hosts, protected_ips: ips, protected_vmids: vmids }
    }
}
