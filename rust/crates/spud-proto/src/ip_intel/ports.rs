//! Port and service intelligence: what a transport port usually carries and how much an
//! unexpected listener or connection on it matters.
//!
//! The service names follow the IANA Service Name and Transport Protocol Port Number Registry
//! where one exists, and the well-known defaults of the tools named otherwise. A port says what
//! is *usually* there; it proves nothing about the traffic itself.

use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// How much an unexpected connection on a port matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortRisk {
    /// An ordinary service (web, mail, DNS, time, VPN, …).
    Common,
    /// A login or remote-administration surface (SSH, RDP, SMB, WinRM, VNC, …).
    Admin,
    /// A data store (SQL, Redis, MongoDB, Elasticsearch, …).
    Database,
    /// An infrastructure control interface (container/cluster APIs, routing, SNMP, directory, …).
    ControlPlane,
    /// A default of offensive tooling, a classic backdoor, an anonymity network or an open proxy.
    Suspicious,
    /// The dynamic/private range `49152..=65535` with no known service.
    Ephemeral,
    /// A port below 49152 with no service in the table.
    Unregistered,
}

impl PortRisk {
    /// Stable snake_case code (the serde name).
    pub fn code(&self) -> &'static str {
        match self {
            PortRisk::Common => "common",
            PortRisk::Admin => "admin",
            PortRisk::Database => "database",
            PortRisk::ControlPlane => "control_plane",
            PortRisk::Suspicious => "suspicious",
            PortRisk::Ephemeral => "ephemeral",
            PortRisk::Unregistered => "unregistered",
        }
    }

    /// Whether an operator should look twice at an unexpected flow on this port.
    pub fn is_sensitive(&self) -> bool {
        matches!(self, PortRisk::Admin | PortRisk::Database | PortRisk::ControlPlane | PortRisk::Suspicious)
    }
}

impl fmt::Display for PortRisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// What a port usually carries.
///
/// Deserializing reads only `proto` and `port` and recomputes the rest with [`classify_port`],
/// so a stored value can never carry text that is not in the built-in table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct PortIntel {
    /// Canonical transport: `tcp`, `udp`, `sctp` or `other`.
    pub proto: &'static str,
    /// Port number.
    pub port: u16,
    /// Usual service name (`ssh`, `https`, `metasploit-default`, `ephemeral`, `unknown`, …).
    pub service: &'static str,
    /// Broad category (`remote-admin`, `web`, `database`, `c2-backdoor`, …).
    pub category: &'static str,
    /// How much an unexpected flow here matters.
    pub risk: PortRisk,
}

impl PortIntel {
    /// `"22/tcp (ssh, admin)"`.
    pub fn summary_label(&self) -> String {
        format!("{}/{} ({}, {})", self.port, self.proto, self.service, self.risk.code())
    }
}

impl fmt::Display for PortIntel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary_label())
    }
}

impl<'de> Deserialize<'de> for PortIntel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            proto: String,
            port: u16,
        }
        let w = Wire::deserialize(deserializer)?;
        Ok(classify_port(&w.proto, w.port))
    }
}

/// Which transports a table row applies to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum On {
    Tcp,
    Udp,
    Both,
}

use On::{Both, Tcp, Udp};
use PortRisk::{Admin, Common, ControlPlane, Database, Suspicious};

/// (port, transports, service, category, risk). First match wins; the list is sorted by port.
#[rustfmt::skip]
const PORTS: &[(u16, On, &str, &str, PortRisk)] = &[
    (0,     Both, "reserved-port-0",     "invalid",        Suspicious),
    (20,    Tcp,  "ftp-data",            "file-transfer",  Admin),
    (21,    Tcp,  "ftp",                 "file-transfer",  Admin),
    (22,    Tcp,  "ssh",                 "remote-admin",   Admin),
    (23,    Tcp,  "telnet",              "remote-admin",   Admin),
    (25,    Tcp,  "smtp",                "mail",           Common),
    (53,    Both, "dns",                 "name-service",   Common),
    (67,    Udp,  "dhcp-server",         "network-infra",  ControlPlane),
    (68,    Udp,  "dhcp-client",         "network-infra",  Common),
    (69,    Udp,  "tftp",                "file-transfer",  ControlPlane),
    (80,    Tcp,  "http",                "web",            Common),
    (88,    Both, "kerberos",            "auth",           ControlPlane),
    (110,   Tcp,  "pop3",                "mail",           Common),
    (111,   Both, "rpcbind",             "rpc",            Admin),
    (123,   Udp,  "ntp",                 "time",           Common),
    (135,   Tcp,  "msrpc",               "rpc",            Admin),
    (137,   Udp,  "netbios-ns",          "file-sharing",   Common),
    (138,   Udp,  "netbios-dgm",         "file-sharing",   Common),
    (139,   Tcp,  "netbios-ssn",         "file-sharing",   Admin),
    (143,   Tcp,  "imap",                "mail",           Common),
    (161,   Udp,  "snmp",                "monitoring",     ControlPlane),
    (162,   Udp,  "snmp-trap",           "monitoring",     ControlPlane),
    (179,   Tcp,  "bgp",                 "routing",        ControlPlane),
    (389,   Both, "ldap",                "directory",      ControlPlane),
    (443,   Both, "https",               "web",            Common),
    (445,   Tcp,  "smb",                 "file-sharing",   Admin),
    (465,   Tcp,  "smtps",               "mail",           Common),
    (500,   Udp,  "ike",                 "vpn",            Common),
    (514,   Udp,  "syslog",              "logging",        Common),
    (514,   Tcp,  "rsh",                 "remote-admin",   Admin),
    (548,   Tcp,  "afp",                 "file-sharing",   Admin),
    (587,   Tcp,  "submission",          "mail",           Common),
    (631,   Tcp,  "ipp",                 "printing",       Common),
    (636,   Tcp,  "ldaps",               "directory",      ControlPlane),
    (853,   Both, "dns-over-tls",        "name-service",   Common),
    (873,   Tcp,  "rsync",               "file-transfer",  Admin),
    (993,   Tcp,  "imaps",               "mail",           Common),
    (995,   Tcp,  "pop3s",               "mail",           Common),
    (1080,  Tcp,  "socks",               "proxy",          Suspicious),
    (1194,  Both, "openvpn",             "vpn",            Common),
    (1337,  Tcp,  "leet-backdoor",       "c2-backdoor",    Suspicious),
    (1433,  Tcp,  "mssql",               "database",       Database),
    (1514,  Tcp,  "wazuh-agent",         "security",       ControlPlane),
    (1515,  Tcp,  "wazuh-enroll",        "security",       ControlPlane),
    (1521,  Tcp,  "oracle-db",           "database",       Database),
    (1812,  Udp,  "radius",              "auth",           ControlPlane),
    (1813,  Udp,  "radius-acct",         "auth",           ControlPlane),
    (1883,  Tcp,  "mqtt",                "iot",            Common),
    (1900,  Udp,  "ssdp",                "discovery",      Common),
    (2049,  Both, "nfs",                 "file-sharing",   Admin),
    (2375,  Tcp,  "docker-api",          "container",      ControlPlane),
    (2376,  Tcp,  "docker-api-tls",      "container",      ControlPlane),
    (2379,  Tcp,  "etcd-client",         "container",      ControlPlane),
    (2380,  Tcp,  "etcd-peer",           "container",      ControlPlane),
    (3128,  Tcp,  "http-proxy",          "proxy",          Suspicious),
    (3306,  Tcp,  "mysql",               "database",       Database),
    (3333,  Tcp,  "stratum-mining",      "cryptomining",   Suspicious),
    (3389,  Both, "rdp",                 "remote-desktop", Admin),
    (3478,  Udp,  "stun",                "voip",           Common),
    (4444,  Tcp,  "metasploit-default",  "c2-backdoor",    Suspicious),
    (4500,  Udp,  "ipsec-nat-t",         "vpn",            Common),
    (5060,  Both, "sip",                 "voip",           Common),
    (5061,  Tcp,  "sips",                "voip",           Common),
    (5353,  Udp,  "mdns",                "discovery",      Common),
    (5355,  Udp,  "llmnr",               "name-service",   Common),
    (5432,  Tcp,  "postgresql",          "database",       Database),
    (5555,  Tcp,  "android-adb",         "mobile-debug",   Suspicious),
    (5601,  Tcp,  "kibana",              "monitoring",     Admin),
    (5672,  Tcp,  "amqp",                "messaging",      Database),
    (5900,  Tcp,  "vnc",                 "remote-desktop", Admin),
    (5984,  Tcp,  "couchdb",             "database",       Database),
    (5985,  Tcp,  "winrm-http",          "remote-admin",   Admin),
    (5986,  Tcp,  "winrm-https",         "remote-admin",   Admin),
    (6379,  Tcp,  "redis",               "database",       Database),
    (6443,  Tcp,  "kubernetes-api",      "container",      ControlPlane),
    (6514,  Tcp,  "syslog-tls",          "logging",        Common),
    (6666,  Tcp,  "irc-alt",             "c2-backdoor",    Suspicious),
    (6667,  Tcp,  "irc",                 "chat",           Suspicious),
    (6697,  Tcp,  "ircs",                "chat",           Common),
    (8000,  Tcp,  "http-alt",            "web",            Common),
    (8006,  Tcp,  "proxmox-ve",          "virtualization", ControlPlane),
    (8080,  Tcp,  "http-proxy-alt",      "web",            Common),
    (8086,  Tcp,  "influxdb",            "database",       Database),
    (8200,  Tcp,  "vault",               "secrets",        ControlPlane),
    (8443,  Tcp,  "https-alt",           "web",            Common),
    (8500,  Tcp,  "consul",              "container",      ControlPlane),
    (8883,  Tcp,  "mqtts",               "iot",            Common),
    (9001,  Tcp,  "tor-orport",          "anonymity",      Suspicious),
    (9030,  Tcp,  "tor-dirport",         "anonymity",      Suspicious),
    (9042,  Tcp,  "cassandra",           "database",       Database),
    (9050,  Tcp,  "tor-socks",           "anonymity",      Suspicious),
    (9090,  Tcp,  "prometheus",          "monitoring",     Common),
    (9092,  Tcp,  "kafka",               "messaging",      Database),
    (9100,  Tcp,  "jetdirect",           "printing",       Common),
    (9200,  Tcp,  "elasticsearch",       "database",       Database),
    (9300,  Tcp,  "elasticsearch-node",  "database",       Database),
    (10250, Tcp,  "kubelet",             "container",      ControlPlane),
    (10255, Tcp,  "kubelet-readonly",    "container",      ControlPlane),
    (11211, Both, "memcached",           "database",       Database),
    (12345, Tcp,  "netbus",              "c2-backdoor",    Suspicious),
    (27017, Tcp,  "mongodb",             "database",       Database),
    (27374, Tcp,  "subseven",            "c2-backdoor",    Suspicious),
    (31337, Both, "back-orifice",        "c2-backdoor",    Suspicious),
    (41641, Udp,  "tailscale",           "vpn",            Common),
    (50050, Tcp,  "cobalt-strike",       "c2-backdoor",    Suspicious),
    (51820, Udp,  "wireguard",           "vpn",            Common),
    (55000, Tcp,  "wazuh-api",           "security",       ControlPlane),
];

/// First port of the IANA dynamic/private range.
pub const EPHEMERAL_START: u16 = 49_152;

/// Number of rows in the built-in port table.
pub fn table_len() -> usize {
    PORTS.len()
}

fn canonical_proto(proto: &str) -> &'static str {
    let p = proto.trim();
    if p.eq_ignore_ascii_case("tcp") || p == "6" {
        "tcp"
    } else if p.eq_ignore_ascii_case("udp") || p == "17" {
        "udp"
    } else if p.eq_ignore_ascii_case("sctp") || p == "132" {
        "sctp"
    } else {
        "other"
    }
}

/// Classify a port. `proto` is matched case-insensitively (`tcp`/`6`, `udp`/`17`, `sctp`/`132`);
/// SCTP is looked up like TCP. Any other transport has no ports: it is `unknown`/`unregistered`.
pub fn classify_port(proto: &str, port: u16) -> PortIntel {
    let proto = canonical_proto(proto);
    let wanted = match proto {
        "udp" => Some(Udp),
        "tcp" | "sctp" => Some(Tcp),
        _ => None,
    };
    let hit = wanted.and_then(|w| PORTS.iter().find(|(p, on, ..)| *p == port && (*on == Both || *on == w)));
    match hit {
        Some((_, _, service, category, risk)) => PortIntel { proto, port, service, category, risk: *risk },
        None if wanted.is_some() && port >= EPHEMERAL_START => {
            PortIntel { proto, port, service: "ephemeral", category: "ephemeral", risk: PortRisk::Ephemeral }
        }
        None => PortIntel { proto, port, service: "unknown", category: "unregistered", risk: PortRisk::Unregistered },
    }
}
