//! Per-device behaviour profiles ("personality cards") and deviations, for every inside device:
//! the hosts with a sensor and every unmanaged device the gateway sees (cameras, televisions,
//! printers, phones, consoles, smart-home devices), keyed by inside address.
//!
//! Fed by the daily network summary from the checked conversation-summary blocks of its period
//! (and, optionally, hourly DNS rows from [`dns`]); kept between runs in a private state file
//! ([`state`]). Six dimensions are learned per device:
//!
//! | Dimension | Learned | Deviation reason codes |
//! |---|---|---|
//! | D1 rhythm | active hours in 24 weekday and 24 weekend buckets (local time) | `off_hours_activity` |
//! | D2 outside peers | remote `/24` (IPv4) and `/48` (IPv6) prefixes in a rotating 4,096-bit filter, countries, ASNs | `new_country`, `new_asn`, `novel_destinations_burst` |
//! | D3 inside peers | inside addresses and inside networks reached | `new_internal_peer`, `cross_subnet_lateral`, `internal_peer_fanout` |
//! | D4 ports | `(protocol, port)` the device opens connections to | `new_sensitive_port`, `new_service_port`, `management_port_sweep` |
//! | D5 shape | connections, bytes out and in, and the upload ratio per active hour (96-hour window, rolling averages) | `conn_rate_spike`, `bytes_out_spike`, `upload_ratio_exfil` |
//! | D6 DNS | hourly DNS rows: volume, NXDOMAIN share, long and high-entropy labels, TXT/NULL share, DoH endpoints | `dns_nxdomain_dga`, `dns_tunnel_entropy`, `dns_volume_spike`, `dns_doh_bypass` |
//!
//! Rules:
//!
//! - **Learning first.** A device is `learning` until it has been active on
//!   [`ProfileConfig::min_active_days`] distinct days and in [`ProfileConfig::min_active_slots`]
//!   slots; while learning it is profiled and shown, and raises nothing (DNS has its own,
//!   equal maturity). Everything seen is learned, also after a deviation is raised.
//! - **One evaluation per device and hour.** All signals of a device-hour are scored together:
//!   each reason has a weight that depends on the device's character (a new CDN network on a
//!   workstation weighs nothing; a new country on a quiet camera weighs more); a sum under 3 is
//!   recorded as information only, 3 to 5 is `low`, 6 and more, or a listed correlation, is
//!   `medium`. Nothing is ever higher, and nothing here takes an action (`authority: none`).
//! - **Folding.** A deviation of the same group on the same device within
//!   [`ProfileConfig::cooldown_secs`] (and not more severe) is folded into the earlier one as a
//!   repeat.
//! - **Bounded.** At most [`MAX_DEVICES`] devices; every per-device table has a cap and says
//!   when it was full. When the table is full a device not seen for
//!   [`ProfileConfig::stale_device_secs`] makes room first, then the least-seen learning device;
//!   established devices are never pushed out by new addresses (a flood of new addresses only
//!   churns learning entries, and is counted).
//! - **Sweeps are told apart.** Device-hours with an inside fan-out or a management-port sweep are
//!   also gathered per device ([`sweeps`]), folded or not, for the document's `lateral_sweeps`.
//! - **Each slot once.** The state remembers the end of the last slot learned; a rerun over the
//!   same period learns and raises nothing twice.
//! - **Sanitised.** Every text in a card or a deviation is a fixed code, a canonical address, a
//!   site network name, a country code, a scrubbed organisation or a registrable domain.
//!
//! Lines seen by the gateway only: two devices on the same subnet talk through the switch, so
//! their traffic is not in these profiles (see [`crate::vantage`]).
#![forbid(unsafe_code)]

pub mod dns;
pub mod dns_ingest;
pub mod lateral;
pub mod state;
pub mod sweeps;

use crate::doors::has_ports;
use crate::geoip::{CountryCode, Geo, LocalKind, Lookup, MAX_ORG_BYTES, Scope, ScopeRules, scrub_label};
use crate::model::normalize_ip;
use crate::site::FlowSite;
use dns::DnsHour;
use ipnet::IpNet;
use lateral::{HourBase, LateralHour};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use sweeps::{HourFigures, LateralSweeps, Pattern, SweepHour, SweepNotes};

/// Most devices profiled.
pub const MAX_DEVICES: usize = 512;
/// Activity buckets: 24 weekday hours, then 24 weekend hours.
pub const HEAT_BUCKETS: usize = 48;
/// Words of one remote-prefix filter generation (4,096 bits).
pub const BLOOM_WORDS: usize = 64;
const BLOOM_BITS: u64 = (BLOOM_WORDS as u64) * 64;
const BLOOM_HASHES: u64 = 3;
/// Inserts after which the prefix filter starts a new generation (the old one is still asked).
pub const BLOOM_ROTATE_AT: u32 = 600;
/// Countries learned per device.
pub const MAX_COUNTRIES: usize = 256;
/// ASNs learned per device.
pub const MAX_ASNS: usize = 128;
/// Inside peers learned per device.
pub const MAX_INSIDE_PEERS: usize = 64;
/// Inside networks learned per device.
pub const MAX_INSIDE_NETWORKS: usize = 64;
/// Ports learned per device.
pub const MAX_PORTS: usize = 64;
/// Active hours kept for the volume baselines.
pub const RING: usize = 96;
/// Recent deviations kept per device.
pub const MAX_RECENT: usize = 8;
/// Cooldown entries per device (one per reason group).
pub const MAX_COOLDOWNS: usize = 8;
/// Distinct reasons kept per device-hour.
pub const MAX_SIGNALS_PER_HOUR: usize = 32;
/// Evidence items per reason in one deviation.
pub const MAX_EVIDENCE_PER_REASON: usize = 3;
/// Deviations listed in one run (the rest are counted in `deviations_omitted`). Sized with
/// [`MAX_EVIDENCE_PER_ALERT`] and [`MAX_LISTED_CARDS`] so that a saturated document stays inside the
/// console's strict-parse and page budgets (see `spud-console` `network::JSON_LIMITS`).
pub const MAX_RUN_DEVIATIONS: usize = 256;
/// Evidence items kept in one deviation, over all its reasons (the rest are counted in
/// `evidence_omitted`).
pub const MAX_EVIDENCE_PER_ALERT: usize = 8;
/// Longest `observed` or `baseline` text of one evidence item, bytes (longer text is cut at a
/// character boundary and ends in `…`).
pub const MAX_EVIDENCE_TEXT_BYTES: usize = 256;
/// Personality cards listed in one document.
pub const MAX_LISTED_CARDS: usize = 256;
/// Entries in a device-labels file.
pub const MAX_LABELS: usize = 1_024;
/// DNS rows held for one run.
pub const MAX_DNS_ROWS: usize = 32_768;
/// Organisation names remembered in one run.
pub const MAX_AS_ORGS: usize = 4_096;
/// New site-wide countries listed in one run.
pub const MAX_NEW_SITE_COUNTRIES: usize = 64;
/// Ports from here up are treated as ephemeral (a reply, not a service). A line to such a port is
/// never learned as a service the device opened: the summary keeps one direction per line and a
/// reply looks the same, so outbound connections to services on ports `>= 32768` are a stated
/// blind spot of D1–D4 (they still count in the device's volume).
pub const EPHEMERAL_FROM: u16 = 32_768;
/// The `schema` of a deviation.
pub const DEVIATION_SCHEMA: &str = "spudguard.device_deviation/v1";
const DAY: i64 = 86_400;
const HOUR: u64 = 3_600;

/// High-interest destination ports: a first connection to one of these is `new_sensitive_port`.
pub const SENSITIVE_PORTS: &[(u16, &str)] = &[
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (135, "msrpc"),
    (139, "netbios"),
    (445, "smb"),
    (853, "dns_over_tls"),
    (1080, "socks"),
    (1433, "mssql"),
    (1723, "pptp"),
    (2323, "telnet_alt"),
    (2375, "docker"),
    (2376, "docker_tls"),
    (3306, "mysql"),
    (3389, "rdp"),
    (4444, "shell_listener"),
    (5432, "postgres"),
    (5555, "adb"),
    (5900, "vnc"),
    (5985, "winrm"),
    (5986, "winrm_tls"),
    (6379, "redis"),
    (6443, "kubernetes"),
    (6667, "irc"),
    (8006, "proxmox"),
    (9001, "tor"),
    (9050, "tor_socks"),
    (9200, "elasticsearch"),
    (10250, "kubelet"),
    (11211, "memcached"),
    (27017, "mongodb"),
];

/// The name of a sensitive port.
pub fn sensitive_port(port: u16) -> Option<&'static str> {
    SENSITIVE_PORTS.iter().find(|(p, _)| *p == port).map(|(_, n)| *n)
}

/// Settings. The defaults are the production values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileConfig {
    /// Distinct active days before a device is established.
    pub min_active_days: u32,
    /// Active slots before a device is established.
    pub min_active_slots: u64,
    /// DNS hours before a device's DNS profile is established (with `min_active_days` DNS days).
    pub min_dns_hours: u64,
    /// Folding window per device and reason group.
    pub cooldown_secs: u64,
    /// Local time offset from UTC for the rhythm buckets, seconds.
    pub utc_offset_secs: i32,
    /// A device unseen this long may be replaced when the table is full.
    pub stale_device_secs: u64,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        ProfileConfig {
            min_active_days: 7,
            min_active_slots: 48,
            min_dns_hours: 24,
            cooldown_secs: 6 * 3_600,
            utc_offset_secs: 0,
            stale_device_secs: 14 * 86_400,
        }
    }
}

impl ProfileConfig {
    /// Check every value.
    pub fn check(&self) -> Result<(), &'static str> {
        if !(1..=90).contains(&self.min_active_days)
            || !(1..=1_000_000).contains(&self.min_active_slots)
            || !(1..=100_000).contains(&self.min_dns_hours)
            || self.cooldown_secs > 7 * 86_400
            || !(-14 * 3_600..=14 * 3_600).contains(&self.utc_offset_secs)
            || !(86_400..=365 * 86_400).contains(&self.stale_device_secs)
        {
            return Err("device_profiles_config_invalid");
        }
        Ok(())
    }
}

/// Deviation reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reason {
    /// D1.
    OffHoursActivity,
    /// D2.
    NewCountry,
    /// D2.
    NewAsn,
    /// D2.
    NovelDestinationsBurst,
    /// D3.
    NewInternalPeer,
    /// D3.
    CrossSubnetLateral,
    /// D3: see [`lateral`].
    InternalPeerFanout,
    /// D4.
    NewSensitivePort,
    /// D4.
    NewServicePort,
    /// D4: see [`lateral`].
    ManagementPortSweep,
    /// D5.
    ConnRateSpike,
    /// D5.
    BytesOutSpike,
    /// D5.
    UploadRatioExfil,
    /// D6.
    DnsNxdomainDga,
    /// D6.
    DnsTunnelEntropy,
    /// D6.
    DnsVolumeSpike,
    /// D6.
    DnsDohBypass,
}

impl Reason {
    /// Every reason.
    pub const ALL: [Reason; 17] = [
        Reason::OffHoursActivity,
        Reason::NewCountry,
        Reason::NewAsn,
        Reason::NovelDestinationsBurst,
        Reason::NewInternalPeer,
        Reason::CrossSubnetLateral,
        Reason::InternalPeerFanout,
        Reason::NewSensitivePort,
        Reason::NewServicePort,
        Reason::ManagementPortSweep,
        Reason::ConnRateSpike,
        Reason::BytesOutSpike,
        Reason::UploadRatioExfil,
        Reason::DnsNxdomainDga,
        Reason::DnsTunnelEntropy,
        Reason::DnsVolumeSpike,
        Reason::DnsDohBypass,
    ];

    /// Stable code.
    pub fn label(self) -> &'static str {
        match self {
            Reason::OffHoursActivity => "off_hours_activity",
            Reason::NewCountry => "new_country",
            Reason::NewAsn => "new_asn",
            Reason::NovelDestinationsBurst => "novel_destinations_burst",
            Reason::NewInternalPeer => "new_internal_peer",
            Reason::CrossSubnetLateral => "cross_subnet_lateral",
            Reason::InternalPeerFanout => "internal_peer_fanout",
            Reason::NewSensitivePort => "new_sensitive_port",
            Reason::NewServicePort => "new_service_port",
            Reason::ManagementPortSweep => "management_port_sweep",
            Reason::ConnRateSpike => "conn_rate_spike",
            Reason::BytesOutSpike => "bytes_out_spike",
            Reason::UploadRatioExfil => "upload_ratio_exfil",
            Reason::DnsNxdomainDga => "dns_nxdomain_dga",
            Reason::DnsTunnelEntropy => "dns_tunnel_entropy",
            Reason::DnsVolumeSpike => "dns_volume_spike",
            Reason::DnsDohBypass => "dns_doh_bypass",
        }
    }

    /// The reason group (the folding key with the device).
    pub fn group(self) -> &'static str {
        match self {
            Reason::OffHoursActivity => "rhythm",
            Reason::NewCountry | Reason::NewAsn | Reason::NovelDestinationsBurst => "outside_peers",
            Reason::NewInternalPeer | Reason::CrossSubnetLateral | Reason::InternalPeerFanout => "lateral",
            Reason::NewSensitivePort | Reason::NewServicePort | Reason::ManagementPortSweep => "ports",
            Reason::ConnRateSpike | Reason::BytesOutSpike | Reason::UploadRatioExfil => "volume",
            Reason::DnsNxdomainDga | Reason::DnsTunnelEntropy | Reason::DnsVolumeSpike | Reason::DnsDohBypass => "dns",
        }
    }

    /// Its weight for a device of `character`.
    pub fn weight(self, c: Character) -> u32 {
        use Character as C;
        let interactive = matches!(c, C::WorkstationInteractive | C::ChattyMultiPeer);
        let quiet = matches!(c, C::QuietIot | C::PeriodicBeacon);
        match self {
            Reason::OffHoursActivity => {
                if c == C::WorkstationInteractive {
                    1
                } else {
                    2
                }
            }
            Reason::NewCountry => {
                if interactive {
                    1
                } else if quiet {
                    3
                } else {
                    2
                }
            }
            Reason::NewAsn => u32::from(!interactive),
            Reason::NovelDestinationsBurst => {
                if c == C::ChattyMultiPeer {
                    1
                } else {
                    2
                }
            }
            Reason::NewInternalPeer => u32::from(c != C::ServerInfrastructure),
            // A device of few peers has no business with a dozen new ones.
            Reason::InternalPeerFanout => {
                if quiet {
                    5
                } else {
                    3
                }
            }
            Reason::CrossSubnetLateral | Reason::NewSensitivePort | Reason::ManagementPortSweep | Reason::UploadRatioExfil => 3,
            Reason::NewServicePort => 1,
            Reason::ConnRateSpike | Reason::BytesOutSpike | Reason::DnsVolumeSpike => 2,
            Reason::DnsNxdomainDga | Reason::DnsTunnelEntropy => 4,
            Reason::DnsDohBypass => {
                if interactive {
                    0
                } else if quiet || c == C::MediaConsumer {
                    2
                } else {
                    1
                }
            }
        }
    }
}

/// A device's observed character.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Character {
    /// Not yet established.
    Learning,
    /// Few peers, little traffic, not always on.
    QuietIot,
    /// Always on, little traffic, few peers.
    PeriodicBeacon,
    /// Active in part of the day with many peers.
    WorkstationInteractive,
    /// Mostly serves others, almost always on.
    ServerInfrastructure,
    /// Large downloads, little upload.
    MediaConsumer,
    /// Very many peers.
    ChattyMultiPeer,
}

impl Character {
    /// Stable code.
    pub fn label(self) -> &'static str {
        match self {
            Character::Learning => "learning",
            Character::QuietIot => "quiet_iot",
            Character::PeriodicBeacon => "periodic_beacon",
            Character::WorkstationInteractive => "workstation_interactive",
            Character::ServerInfrastructure => "server_infrastructure",
            Character::MediaConsumer => "media_consumer",
            Character::ChattyMultiPeer => "chatty_multi_peer",
        }
    }
}

/// Severity of a deviation. Never higher than `medium`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Low.
    Low,
    /// Medium.
    Medium,
}

impl Severity {
    /// Stable code.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
        }
    }

    fn parse(s: &str) -> Option<Severity> {
        match s {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------------------------

/// A learned country.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountrySeen {
    /// Two letters.
    pub code: String,
    /// Device-hours seen.
    pub hits: u64,
}

/// A learned ASN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsnSeen {
    /// Number.
    pub asn: u32,
    /// Lines seen.
    pub hits: u64,
}

/// A learned inside peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSeen {
    /// Address.
    pub address: IpAddr,
    /// Lines seen.
    pub hits: u64,
}

/// A learned destination port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortSeen {
    /// IP protocol.
    pub proto: u8,
    /// Port.
    pub port: u16,
    /// Lines seen.
    pub hits: u64,
}

/// For fields added to the state later: absent means 0, and 0 is written as absent.
fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// One active hour's totals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HourSample {
    /// Flow records.
    #[serde(rename = "f")]
    pub flows: u64,
    /// Bytes to outside addresses.
    #[serde(rename = "o")]
    pub bytes_out: u64,
    /// Bytes from outside addresses.
    #[serde(rename = "i")]
    pub bytes_in: u64,
    /// Remote prefixes first seen in the hour.
    #[serde(rename = "n")]
    pub novel: u32,
    /// New inside peers the device reached out to in the hour (at most
    /// [`lateral::MAX_HOUR_NEW_PEERS`]). Left out when 0, so a state saved before this field
    /// existed keeps its digest.
    #[serde(rename = "p", default, skip_serializing_if = "is_zero")]
    pub inside_new: u32,
}

/// One DNS hour's totals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSample {
    /// Queries.
    #[serde(rename = "q")]
    pub queries: u64,
    /// NXDOMAIN answers.
    #[serde(rename = "x")]
    pub nxdomain: u64,
}

/// The folding state of one reason group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cooldown {
    /// Reason group.
    pub group: String,
    /// Hour of the deviation that opened the window.
    pub last_hour_unix: u64,
    /// Its severity.
    pub severity: String,
    /// Repeats folded into it.
    pub repeats: u64,
}

/// A recent deviation, for the card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecentDeviation {
    /// UTC hour start.
    pub hour_start_unix: u64,
    /// Severity.
    pub severity: String,
    /// Reason codes.
    pub reasons: Vec<String>,
}

/// Everything kept about one device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProfile {
    /// Inside address (canonical).
    pub address: IpAddr,
    /// First and last slot seen.
    pub first_seen_unix: u64,
    /// Last slot seen.
    pub last_seen_unix: u64,
    /// Highest slot counted.
    pub last_slot_unix: u64,
    /// Distinct active slots.
    pub active_slots: u64,
    /// Distinct active local days.
    pub active_days: u32,
    /// Last active local day (days since the epoch).
    pub last_active_day: i64,
    /// Distinct active hours (hours in which the device sent a line or an inside device reached
    /// it; never an hour in which only outside addresses reached it).
    pub active_hours: u64,
    /// Last active UTC hour.
    pub last_active_hour_unix: u64,
    /// Weekdays the collector saw anything since this device first appeared.
    pub seen_days_weekday: u32,
    /// Weekend days likewise.
    pub seen_days_weekend: u32,
    /// When it became established.
    pub established_at_unix: Option<u64>,
    /// D1: per local-hour bucket (24 weekday, 24 weekend), the hours in which the device itself
    /// opened a connection (a service port below [`EPHEMERAL_FROM`], or a tunnel or echo request).
    pub heat: Vec<u32>,
    /// D2: current prefix filter generation (hex).
    pub bloom_current: String,
    /// D2: previous generation (hex).
    pub bloom_previous: String,
    /// Inserts into the current generation.
    pub bloom_current_inserts: u32,
    /// Remote prefixes learned in all.
    pub prefixes_learned: u64,
    /// D2: countries.
    pub countries: Vec<CountrySeen>,
    /// D2: ASNs.
    pub asns: Vec<AsnSeen>,
    /// The ASN table was full at least once.
    pub asn_table_full: bool,
    /// D3: inside peers.
    pub inside_peers: Vec<PeerSeen>,
    /// The peer table was full at least once.
    pub inside_peer_table_full: bool,
    /// Active hours recorded since the peer table filled, at most [`RING`]. Left out when 0 (see
    /// [`HourSample::inside_new`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub inside_peer_full_hours: u32,
    /// D3: inside networks reached (site names).
    pub inside_networks: Vec<String>,
    /// D4: ports.
    pub ports: Vec<PortSeen>,
    /// The port table was full at least once.
    pub port_table_full: bool,
    /// Lines this device opened.
    pub client_lines: u64,
    /// Lines to a service port of this device.
    pub served_lines: u64,
    /// D5: recent active hours, oldest first.
    pub hours: Vec<HourSample>,
    /// Rolling average of flows per active hour, times 1,000.
    pub ewma_flows_milli: u64,
    /// Rolling average of bytes out per active hour.
    pub ewma_bytes_out: u64,
    /// D6: recent DNS hours, oldest first.
    pub dns_hours: Vec<DnsSample>,
    /// DNS hours seen.
    pub dns_hours_total: u64,
    /// Distinct DNS days.
    pub dns_days: u32,
    /// Last DNS day.
    pub dns_last_day: i64,
    /// A DoH endpoint was asked before.
    pub dns_doh_seen: bool,
    /// The latest first-seen registrable domains (at most three).
    pub dns_first_seen_recent: Vec<String>,
    /// Folding state.
    pub cooldowns: Vec<Cooldown>,
    /// Recent deviations.
    pub recent: Vec<RecentDeviation>,
}

/// The whole persisted state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileState {
    /// Hash seed for the prefix filters (hex, 16 characters).
    pub salt: String,
    /// When the state was made.
    pub created_unix: u64,
    /// Slots starting before this were learned by an earlier run.
    pub high_water_slot_unix: u64,
    /// DNS hours starting before this were learned by an earlier run.
    pub dns_high_water_hour_unix: u64,
    /// Local weekdays seen.
    pub global_weekdays: u32,
    /// Local weekend days seen.
    pub global_weekend_days: u32,
    /// The last local day seen.
    pub last_global_day: i64,
    /// Countries any device reached.
    pub site_countries: Vec<String>,
    /// Devices pushed out as stale, in all.
    pub evicted_stale: u64,
    /// Learning devices pushed out to make room, in all.
    pub evicted_learning: u64,
    /// Lines refused because the table was full of established devices, in all.
    pub refused_full_lines: u64,
    /// The devices.
    pub devices: Vec<DeviceProfile>,
}

fn random_salt() -> String {
    use std::hash::{BuildHasher, RandomState};
    let a = RandomState::new().hash_one(0x5eed_u64);
    format!("{a:016x}")
}

impl ProfileState {
    /// A new, empty state.
    pub fn new(now_unix: u64) -> Self {
        ProfileState {
            salt: random_salt(),
            created_unix: now_unix,
            high_water_slot_unix: 0,
            dns_high_water_hour_unix: 0,
            global_weekdays: 0,
            global_weekend_days: 0,
            last_global_day: i64::MIN,
            site_countries: Vec::new(),
            evicted_stale: 0,
            evicted_learning: 0,
            refused_full_lines: 0,
            devices: Vec::new(),
        }
    }

    fn seed(&self) -> u64 {
        u64::from_str_radix(&self.salt, 16).unwrap_or(0)
    }

    /// Bring every mark that lies after `latest_unix` (the present, or the end of the period about to
    /// be read when that is later) back to `resume_unix`, the start of that period. No run can have
    /// learned an hour that has not happened: such marks come from a run made while the clock was
    /// ahead, and, kept, they would make every line "already learned" until that time. Returns
    /// whether anything was moved. What was learned stays.
    pub fn discard_future_marks(&mut self, latest_unix: u64, resume_unix: u64, utc_offset_secs: i32) -> bool {
        let resume = resume_unix.min(latest_unix);
        let (latest_day, resume_day) = (local(latest_unix, utc_offset_secs).0, local(resume, utc_offset_secs).0);
        let mut moved = false;
        let mut second = |mark: &mut u64| {
            if *mark > latest_unix {
                *mark = resume;
                moved = true;
            }
        };
        second(&mut self.high_water_slot_unix);
        second(&mut self.dns_high_water_hour_unix);
        for d in &mut self.devices {
            second(&mut d.first_seen_unix);
            second(&mut d.last_seen_unix);
            second(&mut d.last_slot_unix);
            second(&mut d.last_active_hour_unix);
        }
        let mut day = |mark: &mut i64| {
            if *mark > latest_day {
                *mark = resume_day;
                moved = true;
            }
        };
        day(&mut self.last_global_day);
        for d in &mut self.devices {
            day(&mut d.last_active_day);
            day(&mut d.dns_last_day);
        }
        moved
    }
}

fn hex_ok(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn net_name_ok(s: &str) -> bool {
    (1..=48).contains(&s.len()) && s.bytes().all(|b| (0x20..0x7f).contains(&b)) && s.trim() == s
}

/// Refuse a state that breaks any bound or holds a value no writer makes.
pub fn state_accepts(st: &ProfileState) -> Result<(), &'static str> {
    let bad = Err("state_invalid");
    if !hex_ok(&st.salt, 16) || st.devices.len() > MAX_DEVICES || st.site_countries.len() > 676 {
        return bad;
    }
    if st.site_countries.iter().any(|c| CountryCode::parse(c).is_none_or(|p| p.as_str() != c)) {
        return bad;
    }
    let mut seen = std::collections::HashSet::new();
    for d in &st.devices {
        if normalize_ip(d.address) != d.address || !seen.insert(d.address) {
            return bad;
        }
        let groups_ok = d.cooldowns.iter().all(|c| {
            Reason::ALL.iter().any(|r| r.group() == c.group) && Severity::parse(&c.severity).is_some()
        });
        let recent_ok = d.recent.iter().all(|r| {
            Severity::parse(&r.severity).is_some()
                && r.reasons.len() <= Reason::ALL.len()
                && r.reasons.iter().all(|x| Reason::ALL.iter().any(|y| y.label() == x))
        });
        if d.heat.len() != HEAT_BUCKETS
            || !hex_ok(&d.bloom_current, BLOOM_WORDS * 16)
            || !hex_ok(&d.bloom_previous, BLOOM_WORDS * 16)
            || d.countries.len() > MAX_COUNTRIES
            || d.countries.iter().any(|c| CountryCode::parse(&c.code).is_none_or(|p| p.as_str() != c.code))
            || d.asns.len() > MAX_ASNS
            || d.inside_peers.len() > MAX_INSIDE_PEERS
            || d.inside_peers.iter().any(|p| normalize_ip(p.address) != p.address)
            || d.inside_networks.len() > MAX_INSIDE_NETWORKS
            || !d.inside_networks.iter().all(|n| net_name_ok(n))
            || d.ports.len() > MAX_PORTS
            || d.inside_peer_full_hours as usize > RING
            || d.hours.len() > RING
            || d.hours.iter().any(|h| h.inside_new as usize > lateral::MAX_HOUR_NEW_PEERS)
            || d.dns_hours.len() > RING
            || d.dns_first_seen_recent.len() > dns::MAX_FIRST_SEEN_TOP
            || d.dns_first_seen_recent.iter().any(|x| dns::registrable_domain(x).as_deref() != Some(x.as_str()))
            || d.cooldowns.len() > MAX_COOLDOWNS
            || !groups_ok
            || d.recent.len() > MAX_RECENT
            || !recent_ok
        {
            return bad;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Bloom filter
// ---------------------------------------------------------------------------------------------

fn bloom_decode(s: &str) -> [u64; BLOOM_WORDS] {
    let mut out = [0u64; BLOOM_WORDS];
    for (i, w) in out.iter_mut().enumerate() {
        *w = s.get(i * 16..i * 16 + 16).and_then(|h| u64::from_str_radix(h, 16).ok()).unwrap_or(0);
    }
    out
}

fn bloom_encode(words: &[u64; BLOOM_WORDS]) -> String {
    words.iter().map(|w| format!("{w:016x}")).collect()
}

fn fnv1a(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The remote prefix of an address: `/24` for IPv4, `/48` for IPv6, as bytes with a family tag.
fn prefix_key(ip: IpAddr) -> [u8; 7] {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [4, o[0], o[1], o[2], 0, 0, 0]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            [6, o[0], o[1], o[2], o[3], o[4], o[5]]
        }
    }
}

fn bloom_bits(seed: u64, key: &[u8]) -> [usize; BLOOM_HASHES as usize] {
    let h1 = fnv1a(seed, key);
    let h2 = mix(h1) | 1;
    [0u64, 1, 2].map(|i| (h1.wrapping_add(i.wrapping_mul(h2)) % BLOOM_BITS) as usize)
}

fn bloom_has(words: &[u64; BLOOM_WORDS], bits: &[usize]) -> bool {
    bits.iter().all(|b| words.get(b / 64).is_some_and(|w| w & (1 << (b % 64)) != 0))
}

// ---------------------------------------------------------------------------------------------
// Labels
// ---------------------------------------------------------------------------------------------

/// One entry of a device-labels file.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceLabel {
    /// Canonical inside address.
    pub address: String,
    /// The sensor's asset id, for hosts with a sensor.
    #[serde(default)]
    pub asset_id: Option<String>,
    /// A friendly name.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelsFile {
    devices: Vec<DeviceLabel>,
}

/// Read a device-labels file (`{"devices":[{"address":..,"asset_id":..,"label":..}]}`): at most
/// [`MAX_LABELS`] entries, canonical unique addresses, asset ids of `[A-Za-z0-9._:-]` (1–64), and
/// labels of printable ASCII (1–48) with no leading or trailing space.
pub fn parse_labels(bytes: &[u8]) -> Result<HashMap<IpAddr, DeviceLabel>, &'static str> {
    let f: LabelsFile = spud_proto::from_slice(bytes, &spud_proto::strict::Limits::with_max_bytes(256 * 1024))
        .map_err(|_| "device_labels_invalid")?;
    if f.devices.len() > MAX_LABELS {
        return Err("device_labels_too_many");
    }
    let mut out = HashMap::new();
    for d in f.devices {
        let ip: IpAddr = d.address.parse().map_err(|_| "device_labels_address")?;
        if ip.to_string() != d.address || normalize_ip(ip) != ip {
            return Err("device_labels_address");
        }
        if let Some(a) = &d.asset_id
            && !((1..=64).contains(&a.len()) && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)))
        {
            return Err("device_labels_asset_id");
        }
        if let Some(l) = &d.label
            && !net_name_ok(l)
        {
            return Err("device_labels_label");
        }
        if out.insert(ip, d).is_some() {
            return Err("device_labels_duplicate");
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------------------------

/// One piece of evidence: what was observed against what was learned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Evidence {
    /// The reason it supports.
    pub reason: &'static str,
    /// What is measured.
    pub key: &'static str,
    /// Observed value.
    pub observed: String,
    /// Learned value, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<String>,
}

/// One deviation. Context for a person or a reviewer; it grants no action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeviationAlert {
    /// [`DEVIATION_SCHEMA`].
    pub schema: &'static str,
    /// Inside address.
    pub device: String,
    /// Its site network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// `sensor_host` or `unmanaged_lan`.
    pub device_kind: &'static str,
    /// Sensor asset id, when labelled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    /// Friendly label, when labelled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The device's character when scored.
    pub character: &'static str,
    /// UTC hour start of the first occurrence.
    pub hour_start_unix: u64,
    /// UTC hour start of the latest repeat.
    pub last_hour_start_unix: u64,
    /// Repeats folded in.
    pub repeat_count: u64,
    /// `low` or `medium`.
    pub severity: &'static str,
    /// Sum of reason weights.
    pub score: u32,
    /// The group of the heaviest reason.
    pub reason_group: &'static str,
    /// Reason codes, in a fixed order.
    pub reasons: Vec<&'static str>,
    /// A correlation that set the severity to medium, when one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation: Option<&'static str>,
    /// Observed against learned, at most [`MAX_EVIDENCE_PER_ALERT`].
    pub evidence: Vec<Evidence>,
    /// Evidence items left out at [`MAX_EVIDENCE_PER_ALERT`].
    pub evidence_omitted: u64,
    /// Always `none`.
    pub authority: &'static str,
}

/// A count of something with a key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Counted<K: Serialize> {
    /// Key.
    pub key: K,
    /// Count.
    pub count: u64,
}

/// A port in a card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CardPort {
    /// Protocol number.
    pub proto: u8,
    /// Port.
    pub port: u16,
    /// Name of a sensitive port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitive: Option<&'static str>,
    /// Lines seen.
    pub count: u64,
}

/// An ASN in a card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CardAsn {
    /// Number.
    pub asn: u32,
    /// Organisation, when the ASN database named it this run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    /// Lines seen.
    pub count: u64,
}

/// Typical hour figures (from the recent active hours).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TypicalHour {
    /// Active hours the figures come from.
    pub hours_sampled: u64,
    /// Median flows.
    pub flows_p50: u64,
    /// Median bytes out.
    pub bytes_out_p50: u64,
    /// 95th percentile bytes out.
    pub bytes_out_p95: u64,
    /// Median bytes in.
    pub bytes_in_p50: u64,
    /// Median upload ratio (out over in), times 1,000.
    pub upload_ratio_milli_p50: u64,
    /// Estimated typical bytes out per active day (median hour times active hours per day).
    pub bytes_out_per_day_estimate: u64,
}

/// The DNS part of a card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CardDns {
    /// `learning` or `established`.
    pub maturity: &'static str,
    /// DNS hours seen.
    pub hours: u64,
    /// Median queries per hour.
    pub queries_p50: u64,
    /// Median NXDOMAIN share, times 1,000.
    pub nxdomain_milli_p50: u64,
    /// A DoH endpoint has been asked.
    pub doh_seen: bool,
    /// Latest first-seen registrable domains.
    pub first_seen_recent: Vec<String>,
}

/// One device's personality card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PersonalityCard {
    /// Inside address.
    pub address: String,
    /// Site network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// `sensor_host` or `unmanaged_lan`.
    pub device_kind: &'static str,
    /// Sensor asset id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    /// Friendly label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `learning` or `established`.
    pub maturity: &'static str,
    /// Character code.
    pub character: &'static str,
    /// Distinct active days.
    pub active_days: u32,
    /// Distinct active slots.
    pub active_slots: u64,
    /// Days still needed to be established (0 when established).
    pub learning_days_needed: u32,
    /// Slots still needed (0 when established).
    pub learning_slots_needed: u64,
    /// First slot seen.
    pub first_seen_unix: u64,
    /// Last slot seen.
    pub last_seen_unix: u64,
    /// Seen in the document's period.
    pub active_in_period: bool,
    /// Local hours (0–23) active on at least a fifth of the days, weekdays.
    pub active_hours_weekday: Vec<u8>,
    /// Same for weekends.
    pub active_hours_weekend: Vec<u8>,
    /// Countries, most first (at most 5).
    pub top_countries: Vec<Counted<String>>,
    /// Countries learned.
    pub countries_learned: u64,
    /// ASNs, most first (at most 5).
    pub top_asns: Vec<CardAsn>,
    /// ASNs learned.
    pub asns_learned: u64,
    /// The ASN table was full at least once.
    pub asn_table_full: bool,
    /// Remote prefixes learned.
    pub remote_prefixes_learned: u64,
    /// Ports, most first (at most 8).
    pub top_ports: Vec<CardPort>,
    /// Inside peers learned.
    pub inside_peers_learned: u64,
    /// Inside networks reached (at most 8).
    pub inside_networks_reached: Vec<String>,
    /// Typical hour.
    pub typical_hour: TypicalHour,
    /// In this period: flows, bytes out, bytes in.
    pub period_flows: u64,
    /// Bytes to outside addresses in the period.
    pub period_bytes_out: u64,
    /// Bytes from outside addresses in the period.
    pub period_bytes_in: u64,
    /// DNS, when any DNS hour was seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<CardDns>,
    /// Latest deviations.
    pub recent_deviations: Vec<RecentDeviationView>,
}

/// A recent deviation in a card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RecentDeviationView {
    /// UTC hour.
    pub hour_start_unix: u64,
    /// Severity.
    pub severity: String,
    /// Reasons.
    pub reasons: Vec<String>,
}

/// A country first reached by any device (once the site has learned a week).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NewSiteCountry {
    /// Two letters.
    pub country: String,
    /// The first device to reach it.
    pub first_device: String,
    /// UTC hour.
    pub hour_start_unix: u64,
}

/// What the DNS rows added.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DnsRunFacts {
    /// Rows read.
    pub rows_read: u64,
    /// Rows refused, by code.
    pub rows_refused: BTreeMap<&'static str, u64>,
    /// Rows outside the period.
    pub rows_outside_period: u64,
    /// Rows for hours an earlier run learned.
    pub rows_already_learned: u64,
    /// Rows for addresses in no inside network.
    pub rows_not_inside: u64,
    /// Rows repeating a device-hour (the first is kept).
    pub rows_repeated: u64,
    /// Rows left out at the row cap.
    pub rows_over_cap: u64,
    /// Rows used.
    pub rows_used: u64,
    /// The rows file shrank while it was read: fewer bytes than pinned were read.
    pub partial: bool,
}

/// The `device_profiles` part of the document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeviceProfilesFacts {
    /// What the state file was: `none`, `loaded` or `rejected`.
    pub state_loaded: &'static str,
    /// Why it was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_reject_reason: Option<&'static str>,
    /// Devices in the table after the run.
    pub devices_tracked: u64,
    /// The table's cap.
    pub devices_cap: u64,
    /// Established devices.
    pub established: u64,
    /// Learning devices.
    pub learning: u64,
    /// Devices seen in the period.
    pub active_in_period: u64,
    /// Devices by character.
    pub by_character: BTreeMap<&'static str, u64>,
    /// Cards, deviations first, then the busiest.
    pub cards: Vec<PersonalityCard>,
    /// Cards left out at [`MAX_LISTED_CARDS`].
    pub cards_omitted: u64,
    /// Summary lines considered.
    pub lines_considered: u64,
    /// Lines of slots an earlier run learned (not learned again).
    pub lines_already_learned: u64,
    /// Lines arriving after a later hour of the same device was closed (not learned).
    pub lines_late: u64,
    /// Learning devices pushed out to make room, this run.
    pub evicted_learning: u64,
    /// Stale devices pushed out, this run.
    pub evicted_stale: u64,
    /// Lines refused because the table was full of established devices, this run.
    pub refused_full_lines: u64,
    /// Signals not raised because the device was still learning, by reason.
    pub suppressed_learning: BTreeMap<&'static str, u64>,
    /// Signals recorded as information only (weight 0 or a sum under 3), by reason.
    pub information_only: BTreeMap<&'static str, u64>,
    /// Repeats folded into earlier deviations.
    pub folded_repeats: u64,
    /// Deviations left out at [`MAX_RUN_DEVIATIONS`].
    pub deviations_omitted: u64,
    /// Remote addresses that were local space, by kind (never given a country).
    pub remote_local_space: BTreeMap<&'static str, u64>,
    /// Countries first reached by any device.
    pub new_site_countries: Vec<NewSiteCountry>,
    /// DNS rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsRunFacts>,
    /// Settings used.
    pub settings: SettingsView,
    /// What a card and a deviation mean.
    pub means: &'static str,
}

/// The settings, for the document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SettingsView {
    /// See [`ProfileConfig`].
    pub min_active_days: u32,
    /// See [`ProfileConfig`].
    pub min_active_slots: u64,
    /// See [`ProfileConfig`].
    pub cooldown_secs: u64,
    /// See [`ProfileConfig`].
    pub utc_offset_secs: i32,
}

const MEANS: &str = "A card is what the gateway's flow records (and DNS rows, when given) showed of one inside address over time. A deviation is a change against that device's own learned behaviour: context for review, never proof of compromise, and it grants no action. Traffic between devices on one subnet does not cross the gateway and is not in these profiles. Learning devices raise nothing. Only traffic a device sent (or got from an inside device) makes it active; traffic from outside to it adds only to its inbound bytes. A connection it opened to a port of 32768 or above looks like a reply and is not learned as a service, a peer or a destination.";

// ---------------------------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------------------------

/// One summary pair line, as the engine needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairObs {
    /// Slot start.
    pub slot_start_unix: u64,
    /// Source.
    pub src: IpAddr,
    /// Destination.
    pub dst: IpAddr,
    /// IP protocol.
    pub proto: u8,
    /// Destination port.
    pub dst_port: u16,
    /// Flow records.
    pub flows: u64,
    /// Bytes (as exported, never scaled).
    pub bytes: u64,
}

#[derive(Clone, Debug)]
struct Signal {
    reason: Reason,
    count: u64,
    evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, Default)]
struct Pending {
    hour_start: Option<u64>,
    flows: u64,
    bytes_out: u64,
    bytes_in: u64,
    novel: u32,
    initiated: u64,
    /// The device itself sent a line in the hour (or an inside device reached it).
    active: bool,
    /// What was learned before the hour.
    base: HourBase,
    /// New inside peers and management ports, once there is one.
    lateral: Option<Box<LateralHour>>,
    /// The figures of those, once the hour is closed.
    figures: HourFigures,
    signals: Vec<Signal>,
}

#[derive(Clone, Debug)]
struct Runtime {
    pending: Pending,
    /// The device's prefix filters, decoded once per run (current, previous); written back as hex
    /// by [`ProfileEngine::finish`].
    bloom: Option<Box<([u64; BLOOM_WORDS], [u64; BLOOM_WORDS])>>,
    character: Character,
    flows: u64,
    bytes_out: u64,
    bytes_in: u64,
    active: bool,
    deviated: bool,
}

impl Runtime {
    fn new(character: Character) -> Self {
        Runtime { pending: Pending::default(), bloom: None, character, flows: 0, bytes_out: 0, bytes_in: 0, active: false, deviated: false }
    }
}

#[derive(Default)]
struct RunAcc {
    lines: u64,
    already: u64,
    late: u64,
    evicted_learning: u64,
    evicted_stale: u64,
    refused: u64,
    suppressed: BTreeMap<&'static str, u64>,
    info: BTreeMap<&'static str, u64>,
    folded: u64,
    deviations: Vec<DeviationAlert>,
    omitted: u64,
    sweeps: SweepNotes,
    local_space: BTreeMap<&'static str, u64>,
    new_countries: Vec<NewSiteCountry>,
    dns: Option<DnsRunFacts>,
}

fn bump(m: &mut BTreeMap<&'static str, u64>, k: &'static str) {
    let v = m.entry(k).or_insert(0);
    *v = v.saturating_add(1);
}

fn pct(values: &mut [u64], p: u64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let n = values.len() as u64;
    let rank = (p * n).div_ceil(100).clamp(1, n);
    values.get(usize::try_from(rank - 1).unwrap_or(0)).copied().unwrap_or(0)
}

fn ratio_milli(out: u64, inb: u64) -> u64 {
    u64::try_from(u128::from(out) * 1_000 / (u128::from(inb) + 1)).unwrap_or(u64::MAX)
}

/// `s` cut to at most `max` bytes at a character boundary, ending in `…` when cut.
fn clip(s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut end = max.saturating_sub('…'.len_utf8());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s;
    out.truncate(end);
    out.push('…');
    out
}

fn mb(bytes: u64) -> String {
    format!("{:.1}MB", bytes as f64 / 1_000_000.0)
}

/// Local day and bucket (`0..48`) of a UTC time.
fn local(t: u64, offset: i32) -> (i64, usize) {
    let l = i64::try_from(t).unwrap_or(i64::MAX).saturating_add(i64::from(offset));
    let day = l.div_euclid(DAY);
    let hour = usize::try_from(l.rem_euclid(DAY) / 3_600).unwrap_or(0);
    // 1970-01-01 was a Thursday: (day + 3) mod 7 is 0 for Monday.
    let weekend = (day + 3).rem_euclid(7) >= 5;
    (day, hour + if weekend { 24 } else { 0 })
}

/// Whether a line of a protocol without ports, to a unicast address, was opened by its sender.
/// ICMP and ICMPv6 count only for an echo request whose type the exporter put in the destination
/// port (`type << 8 | code`): replies and errors (and a port of 0, which may be an echo reply)
/// never do. The tunnel protocols IP-in-IP (4), IPv6-in-IPv4 (41), GRE (47), ESP (50) and AH (51)
/// are sent by both ends and count. Others (IGMP, routing protocols, …) do not.
fn portless_opened(proto: u8, dst_port: u16, dst: IpAddr) -> bool {
    let unicast = match dst {
        IpAddr::V4(v) => !v.is_multicast() && !v.is_broadcast() && !v.is_unspecified(),
        IpAddr::V6(v) => !v.is_multicast() && !v.is_unspecified(),
    };
    unicast
        && match proto {
            1 => dst_port >> 8 == 8,
            58 => dst_port >> 8 == 128,
            4 | 41 | 47 | 50 | 51 => true,
            _ => false,
        }
}

/// The profile engine for one run.
pub struct ProfileEngine {
    cfg: ProfileConfig,
    state: ProfileState,
    seed: u64,
    index: HashMap<IpAddr, usize>,
    rt: Vec<Runtime>,
    start_hw: u64,
    start_dns_hw: u64,
    max_slot_end: u64,
    max_dns_end: u64,
    nets: Vec<(IpNet, String)>,
    scope: ScopeRules,
    labels: HashMap<IpAddr, DeviceLabel>,
    dns_rows: BTreeMap<(IpAddr, u64), DnsHour>,
    as_orgs: HashMap<u32, String>,
    run: RunAcc,
    state_loaded: &'static str,
    state_reject_reason: Option<&'static str>,
    period: Option<(u64, u64)>,
}

impl ProfileEngine {
    /// An engine over `state` (a fresh one when `None`) for `site`'s inside networks.
    pub fn new(cfg: ProfileConfig, site: &FlowSite, state: Option<ProfileState>, now_unix: u64) -> Result<Self, &'static str> {
        cfg.check()?;
        site.validate().map_err(|e| e.reason)?;
        let nets: Vec<(IpNet, String)> =
            site.network.iter().filter_map(|n| n.cidr.parse::<IpNet>().ok().map(|c| (c.trunc(), n.name.clone()))).collect();
        let state = match state {
            Some(s) => {
                state_accepts(&s)?;
                s
            }
            None => ProfileState::new(now_unix),
        };
        let seed = state.seed();
        let mut e = ProfileEngine {
            start_hw: state.high_water_slot_unix,
            start_dns_hw: state.dns_high_water_hour_unix,
            max_slot_end: state.high_water_slot_unix,
            max_dns_end: state.dns_high_water_hour_unix,
            index: HashMap::new(),
            rt: Vec::new(),
            seed,
            scope: ScopeRules::default(),
            nets,
            labels: HashMap::new(),
            dns_rows: BTreeMap::new(),
            as_orgs: HashMap::new(),
            run: RunAcc::default(),
            state_loaded: "none",
            state_reject_reason: None,
            period: None,
            cfg,
            state,
        };
        for (i, d) in e.state.devices.iter().enumerate() {
            e.index.insert(d.address, i);
        }
        e.rt = (0..e.state.devices.len()).map(|i| Runtime::new(e.character_of(i))).collect();
        Ok(e)
    }

    /// Record how the state file was found (for the document).
    pub fn note_state(&mut self, loaded: &'static str, reject_reason: Option<&'static str>) {
        self.state_loaded = loaded;
        self.state_reject_reason = reject_reason;
    }

    /// Device labels (from [`parse_labels`]).
    pub fn set_labels(&mut self, labels: HashMap<IpAddr, DeviceLabel>) {
        self.labels = labels;
    }

    /// The period of the run, `[from, to)`: DNS rows outside it are counted and left out.
    pub fn set_period(&mut self, from_unix: u64, to_unix: u64) {
        self.period = Some((from_unix, to_unix));
    }

    /// The state as it stands. The prefix filters' hex strings are brought up to date only by
    /// [`ProfileEngine::finish`] (the run works on decoded copies).
    pub fn state(&self) -> &ProfileState {
        &self.state
    }

    fn inside_net(&self, ip: IpAddr) -> Option<usize> {
        self.nets.iter().position(|(n, _)| n.contains(&ip))
    }

    /// A unicast address in an inside network, not the network's own or broadcast address.
    fn eligible(&self, ip: IpAddr) -> Option<usize> {
        let ip = normalize_ip(ip);
        let i = self.inside_net(ip)?;
        if let Scope::Local(
            LocalKind::Multicast | LocalKind::Broadcast | LocalKind::Unspecified | LocalKind::LinkLocal | LocalKind::Loopback,
        ) = self.scope.classify(ip)
        {
            return None;
        }
        if let Some((IpNet::V4(n), _)) = self.nets.get(i)
            && n.prefix_len() < 31
            && (IpAddr::V4(n.network()) == ip || IpAddr::V4(n.broadcast()) == ip)
        {
            return None;
        }
        Some(i)
    }

    fn established(&self, i: usize) -> bool {
        self.state.devices.get(i).is_some_and(|d| d.established_at_unix.is_some())
    }

    fn dns_established(&self, i: usize) -> bool {
        self.state
            .devices
            .get(i)
            .is_some_and(|d| d.dns_days >= self.cfg.min_active_days && d.dns_hours_total >= self.cfg.min_dns_hours)
    }

    /// The character of device `i` from what it has learned.
    fn character_of(&self, i: usize) -> Character {
        let Some(d) = self.state.devices.get(i) else { return Character::Learning };
        if d.established_at_unix.is_none() {
            return Character::Learning;
        }
        // Active hours per day over the hours since first seen (a first, partial day does not
        // make an always-on device look part-time).
        let first_hour = d.first_seen_unix - d.first_seen_unix % HOUR;
        let span_hours = d.last_active_hour_unix.saturating_sub(first_hour) / HOUR + 1;
        let hours_per_day = d.active_hours.saturating_mul(24) / span_hours.max(1);
        let mut out: Vec<u64> = d.hours.iter().map(|h| h.bytes_out).collect();
        let mut inb: Vec<u64> = d.hours.iter().map(|h| h.bytes_in).collect();
        let mut flows: Vec<u64> = d.hours.iter().map(|h| h.flows).collect();
        let mut ratios: Vec<u64> = d.hours.iter().map(|h| ratio_milli(h.bytes_out, h.bytes_in)).collect();
        let (out50, in50, flows50, ratio50) = (pct(&mut out, 50), pct(&mut inb, 50), pct(&mut flows, 50), pct(&mut ratios, 50));
        let served_share = d.served_lines.saturating_mul(100) / d.served_lines.saturating_add(d.client_lines).max(1);
        let asns = d.asns.len();
        if served_share >= 50 && hours_per_day >= 20 {
            Character::ServerInfrastructure
        } else if in50 >= 100_000_000 && ratio50 < 100 {
            Character::MediaConsumer
        } else if flows50 <= 30 && asns <= 8 && d.prefixes_learned <= 40 && out50 <= 2_000_000 {
            if hours_per_day >= 20 { Character::PeriodicBeacon } else { Character::QuietIot }
        } else if asns >= 64 || d.prefixes_learned >= 600 {
            Character::ChattyMultiPeer
        } else if hours_per_day < 20 {
            Character::WorkstationInteractive
        } else {
            Character::ChattyMultiPeer
        }
    }

    fn new_device(&self, ip: IpAddr, t: u64) -> DeviceProfile {
        let (_, bucket) = local(t, self.cfg.utc_offset_secs);
        let weekend = bucket >= 24;
        let empty = "0".repeat(BLOOM_WORDS * 16);
        DeviceProfile {
            address: ip,
            first_seen_unix: t,
            last_seen_unix: t,
            last_slot_unix: 0,
            active_slots: 0,
            active_days: 0,
            last_active_day: i64::MIN,
            active_hours: 0,
            last_active_hour_unix: 0,
            seen_days_weekday: u32::from(!weekend),
            seen_days_weekend: u32::from(weekend),
            established_at_unix: None,
            heat: vec![0; HEAT_BUCKETS],
            bloom_current: empty.clone(),
            bloom_previous: empty,
            bloom_current_inserts: 0,
            prefixes_learned: 0,
            countries: Vec::new(),
            asns: Vec::new(),
            asn_table_full: false,
            inside_peers: Vec::new(),
            inside_peer_table_full: false,
            inside_peer_full_hours: 0,
            inside_networks: Vec::new(),
            ports: Vec::new(),
            port_table_full: false,
            client_lines: 0,
            served_lines: 0,
            hours: Vec::new(),
            ewma_flows_milli: 0,
            ewma_bytes_out: 0,
            dns_hours: Vec::new(),
            dns_hours_total: 0,
            dns_days: 0,
            dns_last_day: i64::MIN,
            dns_doh_seen: false,
            dns_first_seen_recent: Vec::new(),
            cooldowns: Vec::new(),
            recent: Vec::new(),
        }
    }

    fn remove(&mut self, i: usize) {
        if i >= self.state.devices.len() {
            return;
        }
        let gone = self.state.devices.swap_remove(i).address;
        self.rt.swap_remove(i);
        self.index.remove(&gone);
        if let Some(moved) = self.state.devices.get(i) {
            self.index.insert(moved.address, i);
        }
    }

    /// The index of `ip`'s profile, making one (and room for it) when needed. `None` when the
    /// table is full of established, recently seen devices.
    fn device(&mut self, ip: IpAddr, t: u64) -> Option<usize> {
        if let Some(i) = self.index.get(&ip) {
            return Some(*i);
        }
        if self.state.devices.len() >= MAX_DEVICES {
            let stale_before = t.saturating_sub(self.cfg.stale_device_secs);
            let stale = self
                .state
                .devices
                .iter()
                .enumerate()
                .filter(|(_, d)| d.last_seen_unix < stale_before)
                .min_by_key(|(_, d)| (d.last_seen_unix, d.address))
                .map(|(i, _)| i);
            let victim = match stale {
                Some(i) => {
                    self.run.evicted_stale += 1;
                    self.state.evicted_stale = self.state.evicted_stale.saturating_add(1);
                    Some(i)
                }
                None => {
                    let learning = self
                        .state
                        .devices
                        .iter()
                        .enumerate()
                        .filter(|(_, d)| d.established_at_unix.is_none())
                        .min_by_key(|(_, d)| (d.active_slots, d.last_seen_unix, d.address))
                        .map(|(i, _)| i);
                    if learning.is_some() {
                        self.run.evicted_learning += 1;
                        self.state.evicted_learning = self.state.evicted_learning.saturating_add(1);
                    }
                    learning
                }
            };
            match victim {
                Some(v) => self.remove(v),
                None => {
                    self.run.refused += 1;
                    self.state.refused_full_lines = self.state.refused_full_lines.saturating_add(1);
                    return None;
                }
            }
        }
        let d = self.new_device(ip, t);
        self.state.devices.push(d);
        self.rt.push(Runtime::new(Character::Learning));
        let i = self.state.devices.len() - 1;
        self.index.insert(ip, i);
        Some(i)
    }

    fn note_global_day(&mut self, t: u64) {
        let (day, bucket) = local(t, self.cfg.utc_offset_secs);
        if day <= self.state.last_global_day {
            return;
        }
        self.state.last_global_day = day;
        let weekend = bucket >= 24;
        if weekend {
            self.state.global_weekend_days = self.state.global_weekend_days.saturating_add(1);
        } else {
            self.state.global_weekdays = self.state.global_weekdays.saturating_add(1);
        }
        for d in &mut self.state.devices {
            if weekend {
                d.seen_days_weekend = d.seen_days_weekend.saturating_add(1);
            } else {
                d.seen_days_weekday = d.seen_days_weekday.saturating_add(1);
            }
        }
    }

    /// Open (or keep) device `i`'s hour for slot `t`; `false` when `t` is before its open hour.
    /// Before a new hour opens, the device's DNS rows of earlier hours without flows are scored,
    /// oldest first. Only an `active` line (the device sent it, or an inside device reached it)
    /// moves the device's activity marks: last seen, active slots, days and hours, and the hour's
    /// place in the volume ring. A line from outside to the device only adds its inbound bytes.
    fn touch(&mut self, i: usize, t: u64, active: bool) -> bool {
        let hour = t - t % HOUR;
        let open = self.rt.get(i).and_then(|r| r.pending.hour_start);
        match open {
            Some(h) if hour < h => {
                self.run.late += 1;
                return false;
            }
            Some(h) if hour == h => {}
            Some(_) => {
                self.close_hour(i);
                self.drain_dns_before(i, hour);
                self.open_hour(i, hour);
            }
            None => {
                self.drain_dns_before(i, hour);
                self.open_hour(i, hour);
            }
        }
        if !active {
            return true;
        }
        let offset = self.cfg.utc_offset_secs;
        let Some(d) = self.state.devices.get_mut(i) else { return false };
        d.last_seen_unix = d.last_seen_unix.max(t);
        if d.active_slots == 0 || t > d.last_slot_unix {
            d.active_slots = d.active_slots.saturating_add(1);
            d.last_slot_unix = t;
        }
        let (day, _) = local(t, offset);
        if d.active_days == 0 || day > d.last_active_day {
            d.active_days = d.active_days.saturating_add(1);
            d.last_active_day = day;
        }
        if d.active_hours == 0 || hour > d.last_active_hour_unix {
            d.active_hours = d.active_hours.saturating_add(1);
            d.last_active_hour_unix = hour;
        }
        if let Some(r) = self.rt.get_mut(i) {
            r.active = true;
            r.pending.active = true;
        }
        true
    }

    fn open_hour(&mut self, i: usize, hour: u64) {
        let base = self.state.devices.get(i).map_or_else(HourBase::default, |d| HourBase {
            known_peers: d.inside_peers.len(),
            peers_full: d.inside_peer_table_full,
            ports_full: d.port_table_full,
            known_ports: d.ports.len(),
        });
        if let Some(r) = self.rt.get_mut(i) {
            r.pending = Pending { hour_start: Some(hour), base, ..Pending::default() };
        }
    }

    /// Score device `i`'s waiting DNS rows of hours before `before`, oldest first, each as an hour
    /// of its own (no flow hour of the device is open while this runs).
    fn drain_dns_before(&mut self, i: usize, before: u64) {
        let Some(a) = self.state.devices.get(i).map(|d| d.address) else { return };
        let keys: Vec<(IpAddr, u64)> = self.dns_rows.range((a, 0)..(a, before)).map(|(k, _)| *k).collect();
        for k in keys {
            if let Some(row) = self.dns_rows.remove(&k) {
                self.dns_only_hour(i, &row);
            }
        }
    }

    /// One DNS row of an hour in which device `i` had no flow lines.
    fn dns_only_hour(&mut self, i: usize, row: &DnsHour) {
        if let Some(r) = self.rt.get_mut(i) {
            r.pending = Pending { hour_start: Some(row.hour_start_unix), ..Pending::default() };
            r.active = true;
        }
        self.dns_hour(i, row);
        self.score(i, row.hour_start_unix);
        if let Some(r) = self.rt.get_mut(i) {
            r.pending = Pending::default();
        }
    }

    fn signal(&mut self, i: usize, reason: Reason, established: bool, ev: Evidence) {
        if !established {
            bump(&mut self.run.suppressed, reason.label());
            return;
        }
        let Some(p) = self.rt.get_mut(i).map(|r| &mut r.pending) else { return };
        if let Some(s) = p.signals.iter_mut().find(|s| s.reason == reason) {
            s.count = s.count.saturating_add(1);
            if s.evidence.len() < MAX_EVIDENCE_PER_REASON {
                s.evidence.push(ev);
            }
        } else if p.signals.len() < MAX_SIGNALS_PER_HOUR {
            p.signals.push(Signal { reason, count: 1, evidence: vec![ev] });
        }
    }

    /// One pair line of a checked block in the period.
    pub fn observe(&mut self, o: &PairObs, geo: Option<&mut Geo>) {
        self.run.lines += 1;
        if o.slot_start_unix < self.start_hw {
            self.run.already += 1;
            return;
        }
        self.max_slot_end = self.max_slot_end.max(o.slot_start_unix.saturating_add(1));
        self.note_global_day(o.slot_start_unix);
        let (src, dst) = (normalize_ip(o.src), normalize_ip(o.dst));
        if src == dst {
            return;
        }
        let (sn, dn) = (self.inside_net(src), self.inside_net(dst));
        let service = has_ports(o.proto) && o.dst_port != 0 && o.dst_port < EPHEMERAL_FROM;
        let opened = service || (!has_ports(o.proto) && portless_opened(o.proto, o.dst_port, dst));
        let t = o.slot_start_unix;
        if sn.is_some()
            && self.eligible(src).is_some()
            && let Some(i) = self.device(src, t)
            && self.touch(i, t, true)
        {
            self.add_volume(i, o.flows, if dn.is_none() { o.bytes } else { 0 }, 0);
            if opened {
                if let Some(d) = self.state.devices.get_mut(i) {
                    d.client_lines = d.client_lines.saturating_add(1);
                }
                if let Some(r) = self.rt.get_mut(i) {
                    r.pending.initiated += 1;
                }
                // A protocol without ports has no service to learn (D4); peers and rhythm still are.
                let port = service.then_some(o.dst_port);
                match dn {
                    None => self.learn_outside(i, dst, o.proto, port, geo, t),
                    Some(peer_net) => self.learn_inside(i, dst, peer_net, o.proto, port),
                }
            }
        }
        if dn.is_some() && self.eligible(dst).is_some() {
            // Make no room for a device that only receives from outside (a scan reaches every
            // address); only an existing profile, or one reached from inside, counts it.
            let known = self.index.get(&dst).copied();
            let slot = if known.is_none() && sn.is_none() { None } else { known.or_else(|| self.device(dst, t)) };
            if let Some(i) = slot
                && self.touch(i, t, sn.is_some())
            {
                self.add_volume(i, o.flows, 0, if sn.is_none() { o.bytes } else { 0 });
                if service && let Some(d) = self.state.devices.get_mut(i) {
                    d.served_lines = d.served_lines.saturating_add(1);
                }
            }
        }
    }

    fn add_volume(&mut self, i: usize, flows: u64, out: u64, inb: u64) {
        if let Some(r) = self.rt.get_mut(i) {
            let p = &mut r.pending;
            p.flows = p.flows.saturating_add(flows);
            p.bytes_out = p.bytes_out.saturating_add(out);
            p.bytes_in = p.bytes_in.saturating_add(inb);
            r.flows = r.flows.saturating_add(flows);
            r.bytes_out = r.bytes_out.saturating_add(out);
            r.bytes_in = r.bytes_in.saturating_add(inb);
        }
    }

    fn learn_outside(&mut self, i: usize, remote: IpAddr, proto: u8, port: Option<u16>, geo: Option<&mut Geo>, t: u64) {
        let est = self.established(i);
        // Prefix filter, on the run's decoded copy (hex only at the start and in `finish`).
        let bits = bloom_bits(self.seed, &prefix_key(remote));
        let mut novel = false;
        if let (Some(d), Some(r)) = (self.state.devices.get_mut(i), self.rt.get_mut(i)) {
            let filters = r.bloom.get_or_insert_with(|| Box::new((bloom_decode(&d.bloom_current), bloom_decode(&d.bloom_previous))));
            let (cur, prev) = &mut **filters;
            if !bloom_has(cur, &bits) && !bloom_has(prev, &bits) {
                novel = true;
                if d.bloom_current_inserts >= BLOOM_ROTATE_AT {
                    *prev = std::mem::replace(cur, [0; BLOOM_WORDS]);
                    d.bloom_current_inserts = 0;
                }
                for b in bits {
                    if let Some(w) = cur.get_mut(b / 64) {
                        *w |= 1 << (b % 64);
                    }
                }
                d.bloom_current_inserts += 1;
                d.prefixes_learned = d.prefixes_learned.saturating_add(1);
            }
        }
        if novel && let Some(r) = self.rt.get_mut(i) {
            r.pending.novel = r.pending.novel.saturating_add(1);
        }
        // Country and ASN.
        if let Some(g) = geo {
            match g.lookup(remote) {
                Lookup::Local(kind) => bump(&mut self.run.local_space, kind.label()),
                Lookup::Public(info) => {
                    if let Some(c) = info.country_iso {
                        self.learn_country(i, c, remote, est, t);
                    }
                    if let Some(asn) = info.asn {
                        if let Some(org) = info.as_org
                            && (self.as_orgs.len() < MAX_AS_ORGS || self.as_orgs.contains_key(&asn))
                        {
                            self.as_orgs.insert(asn, org);
                        }
                        self.learn_asn(i, asn, remote, est);
                    }
                }
            }
        }
        if let Some(port) = port {
            self.learn_port(i, proto, port, remote, est);
        }
    }

    fn learn_country(&mut self, i: usize, c: CountryCode, remote: IpAddr, est: bool, t: u64) {
        let code = c.as_str().to_owned();
        let Some(d) = self.state.devices.get_mut(i) else { return };
        if let Some(seen) = d.countries.iter_mut().find(|x| x.code == code) {
            seen.hits = seen.hits.saturating_add(1);
            return;
        }
        let known = d.countries.len();
        if d.countries.len() < MAX_COUNTRIES {
            d.countries.push(CountrySeen { code: code.clone(), hits: 1 });
        }
        let device = d.address.to_string();
        if !self.state.site_countries.contains(&code) {
            let site_learned =
                self.state.global_weekdays.saturating_add(self.state.global_weekend_days) >= self.cfg.min_active_days;
            if site_learned && self.run.new_countries.len() < MAX_NEW_SITE_COUNTRIES {
                self.run.new_countries.push(NewSiteCountry { country: code.clone(), first_device: device, hour_start_unix: t - t % HOUR });
            }
            self.state.site_countries.push(code.clone());
            self.state.site_countries.sort();
        }
        self.signal(
            i,
            Reason::NewCountry,
            est,
            Evidence { reason: "new_country", key: "country", observed: format!("{code} via {remote}"), baseline: Some(format!("{known} countries learned")) },
        );
    }

    fn learn_asn(&mut self, i: usize, asn: u32, remote: IpAddr, est: bool) {
        let org = self.as_orgs.get(&asn).cloned();
        let Some(d) = self.state.devices.get_mut(i) else { return };
        if let Some(seen) = d.asns.iter_mut().find(|x| x.asn == asn) {
            seen.hits = seen.hits.saturating_add(1);
            return;
        }
        let known = d.asns.len();
        let was_full = d.asn_table_full;
        if d.asns.len() >= MAX_ASNS {
            d.asn_table_full = true;
            if let Some(min) = d.asns.iter().enumerate().min_by_key(|(_, a)| (a.hits, a.asn)).map(|(k, _)| k) {
                d.asns.swap_remove(min);
            }
        }
        d.asns.push(AsnSeen { asn, hits: 1 });
        if was_full {
            // A table that already overflowed cannot tell new from forgotten.
            if est {
                bump(&mut self.run.info, "new_asn");
            }
            return;
        }
        let observed = match org {
            Some(o) => format!("AS{asn} {o} via {remote}"),
            None => format!("AS{asn} via {remote}"),
        };
        self.signal(i, Reason::NewAsn, est, Evidence { reason: "new_asn", key: "asn", observed, baseline: Some(format!("{known} ASNs learned")) });
    }

    fn learn_inside(&mut self, i: usize, peer: IpAddr, peer_net: usize, proto: u8, port: Option<u16>) {
        let est = self.established(i);
        let own_net = self.state.devices.get(i).and_then(|d| self.inside_net(d.address));
        let peer_name = self.nets.get(peer_net).map(|(_, n)| n.clone()).unwrap_or_default();
        let own_name = own_net.and_then(|k| self.nets.get(k)).map(|(_, n)| n.clone()).unwrap_or_default();
        // An inside network's own or broadcast address is nobody's.
        let a_device = self.eligible(peer).is_some();
        let Some(d) = self.state.devices.get_mut(i) else { return };
        if a_device {
            let known = d.inside_peers.iter().any(|p| p.address == peer);
            let mgmt = port.and_then(|port| {
                let index = lateral::management_index(proto, port)?;
                Some((index, d.ports.iter().any(|p| p.proto == proto && p.port == port)))
            });
            // An hour with nothing new makes no table.
            if let Some(p) = self.rt.get_mut(i).map(|r| &mut r.pending)
                && (p.lateral.is_some() || !known || mgmt.is_some_and(|(_, known)| !known))
            {
                let hour = p.lateral.get_or_insert_default();
                hour.note_peer(peer, known, lateral::reaches_out(proto, port));
                if let Some((index, known)) = mgmt {
                    hour.note_port(index, known, peer);
                }
            }
        }
        let mut new_peer = false;
        let mut peer_known = d.inside_peers.len();
        if let Some(p) = d.inside_peers.iter_mut().find(|p| p.address == peer) {
            p.hits = p.hits.saturating_add(1);
        } else {
            let was_full = d.inside_peer_table_full;
            if d.inside_peers.len() >= MAX_INSIDE_PEERS {
                d.inside_peer_table_full = true;
                if let Some(min) = d.inside_peers.iter().enumerate().min_by_key(|(_, p)| (p.hits, p.address)).map(|(k, _)| k) {
                    d.inside_peers.swap_remove(min);
                }
                peer_known = MAX_INSIDE_PEERS;
            }
            d.inside_peers.push(PeerSeen { address: peer, hits: 1 });
            new_peer = !was_full;
            if was_full && est {
                bump(&mut self.run.info, "new_internal_peer");
            }
        }
        let mut crossed = false;
        if Some(peer_net) != own_net && !d.inside_networks.contains(&peer_name) {
            if d.inside_networks.len() < MAX_INSIDE_NETWORKS {
                d.inside_networks.push(peer_name.clone());
            }
            crossed = true;
        }
        if new_peer {
            self.signal(
                i,
                Reason::NewInternalPeer,
                est,
                Evidence {
                    reason: "new_internal_peer",
                    key: "inside_peer",
                    observed: match port {
                        Some(port) => format!("{peer} {}/{port}", crate::model::ip_protocol_name(proto).unwrap_or("proto")),
                        None => format!("{peer} {}", crate::model::ip_protocol_name(proto).unwrap_or("proto")),
                    },
                    baseline: Some(format!("{peer_known} inside peers learned")),
                },
            );
        }
        if crossed {
            self.signal(
                i,
                Reason::CrossSubnetLateral,
                est,
                Evidence { reason: "cross_subnet_lateral", key: "network", observed: format!("{own_name} -> {peer_name} ({peer})"), baseline: None },
            );
        }
        if let Some(port) = port {
            self.learn_port(i, proto, port, peer, est);
        }
    }

    fn learn_port(&mut self, i: usize, proto: u8, port: u16, peer: IpAddr, est: bool) {
        let Some(d) = self.state.devices.get_mut(i) else { return };
        if let Some(p) = d.ports.iter_mut().find(|p| p.proto == proto && p.port == port) {
            p.hits = p.hits.saturating_add(1);
            return;
        }
        let was_full = d.port_table_full;
        let known = d.ports.len();
        if d.ports.len() >= MAX_PORTS {
            d.port_table_full = true;
            if let Some(min) = d.ports.iter().enumerate().min_by_key(|(_, p)| (p.hits, p.proto, p.port)).map(|(k, _)| k) {
                d.ports.swap_remove(min);
            }
        }
        d.ports.push(PortSeen { proto, port, hits: 1 });
        let pname = crate::model::ip_protocol_name(proto).unwrap_or("proto");
        if let Some(name) = sensitive_port(port) {
            self.signal(
                i,
                Reason::NewSensitivePort,
                est,
                Evidence { reason: "new_sensitive_port", key: "port", observed: format!("{pname}/{port} {name} to {peer}"), baseline: Some(format!("{known} ports learned")) },
            );
        } else if port < 1_024 && !was_full {
            self.signal(
                i,
                Reason::NewServicePort,
                est,
                Evidence { reason: "new_service_port", key: "port", observed: format!("{pname}/{port} to {peer}"), baseline: Some(format!("{known} ports learned")) },
            );
        } else if est {
            bump(&mut self.run.info, "new_high_port");
        }
    }

    /// Close device `i`'s open hour: volume and rhythm checks, the DNS row of that hour, scoring.
    fn close_hour(&mut self, i: usize) {
        let Some(p) = self.rt.get_mut(i).map(|r| std::mem::take(&mut r.pending)) else { return };
        let Some(hour) = p.hour_start else { return };
        if let Some(r) = self.rt.get_mut(i) {
            let figures = p.lateral.as_deref().map(HourFigures::of).unwrap_or_default();
            r.pending = Pending { hour_start: Some(hour), signals: p.signals.clone(), figures, ..Pending::default() };
        }
        let est = self.established(i);
        if est && p.active {
            self.check_volume(i, &p);
            self.check_rhythm(i, hour, &p);
        }
        if p.active {
            self.check_lateral(i, &p, est);
        }
        let address = self.state.devices.get(i).map(|d| d.address);
        if let Some(a) = address
            && let Some(row) = self.dns_rows.remove(&(a, hour))
        {
            self.dns_hour(i, &row);
        }
        let offset = self.cfg.utc_offset_secs;
        // An hour in which only outside addresses reached the device is not one of its hours: it
        // takes no place in the ring and no rhythm bucket.
        let inside_new = p.lateral.as_ref().map_or(0, |l| u32::try_from(l.reached()).unwrap_or(0));
        if p.active
            && let Some(d) = self.state.devices.get_mut(i)
        {
            if p.initiated > 0 {
                let (_, b) = local(hour, offset);
                if let Some(h) = d.heat.get_mut(b) {
                    *h = h.saturating_add(1);
                }
            }
            if d.hours.len() >= RING {
                d.hours.remove(0);
            }
            d.hours.push(HourSample { flows: p.flows, bytes_out: p.bytes_out, bytes_in: p.bytes_in, novel: p.novel, inside_new });
            if d.inside_peer_table_full {
                d.inside_peer_full_hours = (d.inside_peer_full_hours + 1).min(RING as u32);
            }
            let ewma = |old: u64, x: u64| -> u64 {
                let (o, x) = (i128::from(old), i128::from(x));
                u64::try_from(o + (x - o) / 16).unwrap_or(0)
            };
            d.ewma_flows_milli = ewma(d.ewma_flows_milli, p.flows.saturating_mul(1_000));
            d.ewma_bytes_out = ewma(d.ewma_bytes_out, p.bytes_out);
        }
        self.score(i, hour);
        if let Some(r) = self.rt.get_mut(i) {
            r.pending = Pending::default();
        }
        // Maturity after the hour is scored: the hour that completes learning raises nothing.
        let (days, slots) = (self.cfg.min_active_days, self.cfg.min_active_slots);
        let mut flipped = false;
        if let Some(d) = self.state.devices.get_mut(i)
            && d.established_at_unix.is_none()
            && d.active_days >= days
            && d.active_slots >= slots
        {
            d.established_at_unix = Some(hour + HOUR);
            flipped = true;
        }
        if flipped {
            let c = self.character_of(i);
            if let Some(r) = self.rt.get_mut(i) {
                r.character = c;
            }
        }
    }

    fn check_volume(&mut self, i: usize, p: &Pending) {
        let Some(d) = self.state.devices.get(i) else { return };
        if d.hours.len() < 24 {
            return;
        }
        let mut flows: Vec<u64> = d.hours.iter().map(|h| h.flows).collect();
        let mut out: Vec<u64> = d.hours.iter().map(|h| h.bytes_out).collect();
        let mut ratios: Vec<u64> = d.hours.iter().map(|h| ratio_milli(h.bytes_out, h.bytes_in)).collect();
        let mut novel: Vec<u64> = d.hours.iter().map(|h| u64::from(h.novel)).collect();
        let flows_p50 = pct(&mut flows, 50);
        let flows_p95 = pct(&mut flows, 95);
        let mut dev: Vec<u64> = flows.iter().map(|f| f.abs_diff(flows_p50)).collect();
        let mad = pct(&mut dev, 50);
        let out_p95 = pct(&mut out, 95);
        let ratio_p50 = pct(&mut ratios, 50);
        let ratio_p95 = pct(&mut ratios, 95);
        let novel_p95 = pct(&mut novel, 95);
        let ewma_flows = d.ewma_flows_milli / 1_000;
        let mut found: Vec<(Reason, Evidence)> = Vec::new();
        if p.flows >= 300 && p.flows >= flows_p95.saturating_mul(10) && p.flows >= flows_p50.saturating_add(mad.saturating_mul(8)) {
            found.push((
                Reason::ConnRateSpike,
                Evidence {
                    reason: "conn_rate_spike",
                    key: "flows_per_hour",
                    observed: p.flows.to_string(),
                    baseline: Some(format!("p95={flows_p95} median={flows_p50} mad={mad} ewma={ewma_flows}")),
                },
            ));
        }
        if p.bytes_out >= 50_000_000 && p.bytes_out >= out_p95.saturating_mul(10) {
            found.push((
                Reason::BytesOutSpike,
                Evidence { reason: "bytes_out_spike", key: "bytes_out_per_hour", observed: mb(p.bytes_out), baseline: Some(format!("p95={} ewma={}", mb(out_p95), mb(d.ewma_bytes_out))) },
            ));
        }
        let ratio = ratio_milli(p.bytes_out, p.bytes_in);
        if p.bytes_out >= 20_000_000 && ratio >= 1_500 && ratio_p50 < 500 && ratio >= ratio_p95.saturating_mul(5) && p.bytes_out >= out_p95.saturating_mul(5) {
            found.push((
                Reason::UploadRatioExfil,
                Evidence {
                    reason: "upload_ratio_exfil",
                    key: "upload_ratio",
                    observed: format!("{:.2} ({} out / {} in)", ratio as f64 / 1_000.0, mb(p.bytes_out), mb(p.bytes_in)),
                    baseline: Some(format!("median={:.2} p95={:.2}", ratio_p50 as f64 / 1_000.0, ratio_p95 as f64 / 1_000.0)),
                },
            ));
        }
        if p.novel >= 25 && u64::from(p.novel) > novel_p95.saturating_mul(5) {
            found.push((
                Reason::NovelDestinationsBurst,
                Evidence { reason: "novel_destinations_burst", key: "new_remote_prefixes", observed: p.novel.to_string(), baseline: Some(format!("p95={novel_p95}")) },
            ));
        }
        for (r, ev) in found {
            self.signal(i, r, true, ev);
        }
    }

    /// The hour's new inside peers and management ports (see [`lateral`]). A learning device's are
    /// counted in `suppressed_learning`.
    fn check_lateral(&mut self, i: usize, p: &Pending, est: bool) {
        let Some(l) = p.lateral.as_ref() else { return };
        let Some(d) = self.state.devices.get(i) else { return };
        let reached = l.reached();
        // Of a full table, only the hours since it filled say what its usual misses are.
        let full = p.base.peers_full;
        let skip = if full { d.hours.len().saturating_sub(d.inside_peer_full_hours as usize) } else { 0 };
        let mut usual: Vec<u64> = d.hours.iter().skip(skip).map(|h| u64::from(h.inside_new)).collect();
        let p95 = usize::try_from(pct(&mut usual, 95)).unwrap_or(usize::MAX);
        let unsure = full && d.inside_peer_full_hours < lateral::FANOUT_FULL_TABLE_HOURS;
        let known = p.base.known_peers;
        let threshold = lateral::fanout_threshold(known, p95);
        if reached >= threshold {
            if est && unsure {
                bump(&mut self.run.info, Reason::InternalPeerFanout.label());
            } else {
                let more = if reached >= lateral::MAX_HOUR_NEW_PEERS { " or more" } else { "" };
                let ev = Evidence {
                    reason: "internal_peer_fanout",
                    key: "new_inside_peers_per_hour",
                    observed: format!("{reached}{more}"),
                    baseline: Some(format!("p95={p95}, {known} inside peers learned, threshold {threshold}")),
                };
                self.signal(i, Reason::InternalPeerFanout, est, ev);
            }
        }
        let (services, ports) = l.services();
        let targets = l.targets();
        if lateral::is_sweep(services, targets, p.base.ports_full) {
            let more = if targets >= lateral::MAX_HOUR_TARGETS { " or more" } else { "" };
            let ev = Evidence {
                reason: "management_port_sweep",
                key: "new_management_services_per_hour",
                observed: format!("{services} services (TCP {ports}) on {targets}{more} inside addresses"),
                baseline: Some(format!("none of them among the {} ports learned", p.base.known_ports)),
            };
            self.signal(i, Reason::ManagementPortSweep, est, ev);
        }
    }

    fn check_rhythm(&mut self, i: usize, hour: u64, p: &Pending) {
        if p.initiated == 0 {
            return;
        }
        let (_, b) = local(hour, self.cfg.utc_offset_secs);
        let Some(d) = self.state.devices.get(i) else { return };
        let weekend = b >= 24;
        let days = if weekend { d.seen_days_weekend } else { d.seen_days_weekday };
        if days < 4 {
            return;
        }
        let base = if weekend { 24 } else { 0 };
        let rate = |k: usize, minus: u32| -> u64 {
            let h = d.heat.get(k).copied().unwrap_or(0).saturating_sub(minus);
            u64::from(h) * 1_000 / u64::from(days)
        };
        // The heat of this hour is added after this check: it holds only earlier hours.
        let here = rate(b, 0);
        let before = rate(base + (b - base + 23) % 24, 0);
        let after = rate(base + (b - base + 1) % 24, 0);
        if here <= 50 && before <= 100 && after <= 100 {
            let ev = Evidence {
                reason: "off_hours_activity",
                key: "local_hour",
                observed: format!("{:02}:00 {} ({} lines opened)", b - base, if weekend { "weekend" } else { "weekday" }, p.initiated),
                baseline: Some(format!("active on {:.1}% of {days} such days", here as f64 / 10.0)),
            };
            self.signal(i, Reason::OffHoursActivity, true, ev);
        }
    }

    fn dns_hour(&mut self, i: usize, row: &DnsHour) {
        let est = self.dns_established(i);
        let Some(d) = self.state.devices.get(i) else { return };
        let mut q: Vec<u64> = d.dns_hours.iter().map(|h| h.queries).collect();
        let q50 = pct(&mut q, 50);
        let enough = d.dns_hours.len() >= 24;
        let doh_before = d.dns_doh_seen;
        let mut found: Vec<(Reason, Evidence)> = Vec::new();
        if row.queries > 200 && row.nxdomain.saturating_mul(2) > row.queries {
            found.push((
                Reason::DnsNxdomainDga,
                Evidence { reason: "dns_nxdomain_dga", key: "nxdomain_share", observed: format!("{}/{} queries", row.nxdomain, row.queries), baseline: Some("rule: over half, over 200 an hour".into()) },
            ));
        }
        if row.high_entropy_labels > 20 || row.long_labels > 20 {
            found.push((
                Reason::DnsTunnelEntropy,
                Evidence {
                    reason: "dns_tunnel_entropy",
                    key: "long_or_high_entropy_labels",
                    observed: format!("{} high-entropy, {} long labels", row.high_entropy_labels, row.long_labels),
                    baseline: Some("rule: over 20 an hour".into()),
                },
            ));
        }
        if row.queries > 100 && row.txt_null.saturating_mul(10) > row.queries.saturating_mul(3) {
            found.push((
                Reason::DnsTunnelEntropy,
                Evidence { reason: "dns_tunnel_entropy", key: "txt_null_share", observed: format!("{}/{} queries", row.txt_null, row.queries), baseline: Some("rule: over 30%, over 100 an hour".into()) },
            ));
        }
        if enough && row.queries >= 500 && row.queries >= q50.saturating_mul(10) {
            found.push((
                Reason::DnsVolumeSpike,
                Evidence { reason: "dns_volume_spike", key: "queries_per_hour", observed: row.queries.to_string(), baseline: Some(format!("median={q50}")) },
            ));
        }
        if row.doh_queries > 0 && !doh_before {
            found.push((
                Reason::DnsDohBypass,
                Evidence { reason: "dns_doh_bypass", key: "doh_endpoint_queries", observed: row.doh_queries.to_string(), baseline: Some("none before".into()) },
            ));
        }
        for (r, mut ev) in found {
            if !row.first_seen_top.is_empty() && matches!(r, Reason::DnsNxdomainDga | Reason::DnsTunnelEntropy) {
                ev.observed = format!("{}; first seen: {}", ev.observed, row.first_seen_top.join(", "));
            }
            self.signal(i, r, est, ev);
        }
        let Some(d) = self.state.devices.get_mut(i) else { return };
        if d.dns_hours.len() >= RING {
            d.dns_hours.remove(0);
        }
        d.dns_hours.push(DnsSample { queries: row.queries, nxdomain: row.nxdomain });
        d.dns_hours_total = d.dns_hours_total.saturating_add(1);
        let (day, _) = local(row.hour_start_unix, self.cfg.utc_offset_secs);
        if d.dns_days == 0 || day > d.dns_last_day {
            d.dns_days = d.dns_days.saturating_add(1);
            d.dns_last_day = day;
        }
        d.dns_doh_seen |= row.doh_queries > 0;
        if !row.first_seen_top.is_empty() {
            d.dns_first_seen_recent = row.first_seen_top.clone();
        }
        d.last_seen_unix = d.last_seen_unix.max(row.hour_start_unix);
    }

    /// Score the open hour's signals of device `i` and raise, fold or record them.
    fn score(&mut self, i: usize, hour: u64) {
        let signals = self.rt.get_mut(i).map(|r| std::mem::take(&mut r.pending.signals)).unwrap_or_default();
        if signals.is_empty() {
            return;
        }
        let character = self.rt.get(i).map_or(Character::Learning, |r| r.character);
        let mut weighted: Vec<(Reason, u32, &Signal)> = Vec::new();
        for s in &signals {
            let w = s.reason.weight(character);
            if w == 0 {
                bump(&mut self.run.info, s.reason.label());
            } else {
                weighted.push((s.reason, w, s));
            }
        }
        if weighted.is_empty() {
            return;
        }
        weighted.sort_by_key(|(r, _, _)| *r);
        let score: u32 = weighted.iter().map(|(_, w, _)| *w).sum();
        let has = |r: Reason| weighted.iter().any(|(x, _, _)| *x == r);
        let quiet = matches!(character, Character::QuietIot | Character::PeriodicBeacon);
        let correlation = if quiet
            && has(Reason::OffHoursActivity)
            && (has(Reason::NewCountry) || has(Reason::NewAsn) || has(Reason::NovelDestinationsBurst))
        {
            Some("quiet_device_off_hours_new_destination")
        } else if has(Reason::NewSensitivePort) && has(Reason::CrossSubnetLateral) {
            Some("sensitive_port_across_networks")
        } else if has(Reason::UploadRatioExfil) && (has(Reason::NewAsn) || has(Reason::NewCountry)) {
            Some("upload_to_new_network")
        } else if has(Reason::DnsNxdomainDga) && (has(Reason::DnsVolumeSpike) || has(Reason::DnsTunnelEntropy)) {
            Some("dns_generated_names")
        } else if has(Reason::DnsTunnelEntropy) && (has(Reason::UploadRatioExfil) || has(Reason::BytesOutSpike)) {
            Some("dns_tunnel_with_upload")
        } else if has(Reason::InternalPeerFanout) && has(Reason::ManagementPortSweep) {
            Some("internal_sweep_on_management_ports")
        } else {
            None
        };
        if score < 3 && correlation.is_none() {
            for (r, _, _) in &weighted {
                bump(&mut self.run.info, r.label());
            }
            return;
        }
        let severity = if correlation.is_some() || score >= 6 { Severity::Medium } else { Severity::Low };
        let primary = weighted.iter().max_by_key(|(r, w, _)| (*w, std::cmp::Reverse(*r))).map_or(Reason::NewServicePort, |(r, _, _)| *r);
        let group = primary.group();
        let cooldown = self.cfg.cooldown_secs;
        let Some(ip) = self.state.devices.get(i).map(|d| d.address) else { return };
        let net = self.inside_net(ip).and_then(|k| self.nets.get(k)).map(|(_, n)| n.clone());
        let label = self.labels.get(&ip).cloned();
        let address = ip.to_string();
        let pattern = Pattern::of_reasons(weighted.iter().map(|(r, _, _)| r.label()));
        let figures = self.rt.get(i).map(|r| r.pending.figures).unwrap_or_default();
        let sweep = pattern.map(|pattern| SweepHour { device: ip, pattern, character, severity, hour, figures, folded: false });
        let Some(d) = self.state.devices.get_mut(i) else { return };
        if let Some(c) = d.cooldowns.iter_mut().find(|c| c.group == group)
            && hour >= c.last_hour_unix
            && hour < c.last_hour_unix.saturating_add(cooldown)
            && Severity::parse(&c.severity).is_some_and(|s| severity <= s)
        {
            c.repeats = c.repeats.saturating_add(1);
            self.run.folded += 1;
            if let Some(sweep) = sweep {
                self.run.sweeps.add(SweepHour { folded: true, ..sweep });
            }
            if let Some(a) = self.run.deviations.iter_mut().rev().find(|a| a.device == address && a.reason_group == group) {
                a.repeat_count = a.repeat_count.saturating_add(1);
                a.last_hour_start_unix = a.last_hour_start_unix.max(hour);
            }
            return;
        }
        if let Some(sweep) = sweep {
            self.run.sweeps.add(sweep);
        }
        let entry = Cooldown { group: group.to_owned(), last_hour_unix: hour, severity: severity.label().to_owned(), repeats: 0 };
        match d.cooldowns.iter_mut().find(|c| c.group == group) {
            Some(c) => *c = entry,
            None => {
                if d.cooldowns.len() >= MAX_COOLDOWNS {
                    d.cooldowns.remove(0);
                }
                d.cooldowns.push(entry);
            }
        }
        let reasons: Vec<&'static str> = weighted.iter().map(|(r, _, _)| r.label()).collect();
        if d.recent.len() >= MAX_RECENT {
            d.recent.remove(0);
        }
        d.recent.push(RecentDeviation {
            hour_start_unix: hour,
            severity: severity.label().to_owned(),
            reasons: reasons.iter().map(|r| (*r).to_owned()).collect(),
        });
        let mut evidence: Vec<Evidence> = Vec::new();
        let mut evidence_omitted = 0u64;
        let mut keep = |mut ev: Evidence| {
            if evidence.len() < MAX_EVIDENCE_PER_ALERT {
                ev.observed = clip(ev.observed, MAX_EVIDENCE_TEXT_BYTES);
                ev.baseline = ev.baseline.map(|b| clip(b, MAX_EVIDENCE_TEXT_BYTES));
                evidence.push(ev);
            } else {
                evidence_omitted += 1;
            }
        };
        // The first item of every reason before any second one, so each reason shows.
        for (_, _, s) in &weighted {
            if let Some(ev) = s.evidence.first() {
                keep(ev.clone());
            }
        }
        for (_, _, s) in &weighted {
            for ev in s.evidence.iter().skip(1) {
                keep(ev.clone());
            }
            if s.count > s.evidence.len() as u64 {
                keep(Evidence { reason: s.reason.label(), key: "occurrences_in_hour", observed: s.count.to_string(), baseline: None });
            }
        }
        let alert = DeviationAlert {
            schema: DEVIATION_SCHEMA,
            device: address,
            network: net,
            device_kind: if label.as_ref().is_some_and(|l| l.asset_id.is_some()) { "sensor_host" } else { "unmanaged_lan" },
            asset_id: label.as_ref().and_then(|l| l.asset_id.clone()),
            label: label.and_then(|l| l.label),
            character: character.label(),
            hour_start_unix: hour,
            last_hour_start_unix: hour,
            repeat_count: 0,
            severity: severity.label(),
            score,
            reason_group: group,
            reasons,
            correlation,
            evidence,
            evidence_omitted,
            authority: "none",
        };
        if let Some(r) = self.rt.get_mut(i) {
            r.deviated = true;
        }
        if self.run.deviations.len() < MAX_RUN_DEVIATIONS {
            self.run.deviations.push(alert);
        } else {
            self.run.omitted += 1;
        }
    }

    /// One DNS row (already parsed): kept until its device's hour closes, so that DNS and flow
    /// signals of one hour are scored together.
    pub fn add_dns_row(&mut self, row: DnsHour) {
        let device = normalize_ip(row.device);
        let inside = self.eligible(device).is_some();
        let facts = self.run.dns.get_or_insert_with(DnsRunFacts::default);
        facts.rows_read += 1;
        if let Some((from, to)) = self.period
            && !(from..to).contains(&row.hour_start_unix)
        {
            facts.rows_outside_period += 1;
            return;
        }
        if row.hour_start_unix < self.start_dns_hw {
            facts.rows_already_learned += 1;
            return;
        }
        if !inside {
            facts.rows_not_inside += 1;
            return;
        }
        let key = (device, row.hour_start_unix);
        if self.dns_rows.contains_key(&key) {
            facts.rows_repeated += 1;
            return;
        }
        if self.dns_rows.len() >= MAX_DNS_ROWS {
            facts.rows_over_cap += 1;
            return;
        }
        facts.rows_used += 1;
        self.max_dns_end = self.max_dns_end.max(row.hour_start_unix + HOUR);
        self.dns_rows.insert(key, DnsHour { device, ..row });
    }

    /// The DNS rows file gave fewer bytes than were pinned when it was opened (it shrank while
    /// read): the rows counted are a lower bound.
    pub fn note_dns_short_read(&mut self) {
        self.run.dns.get_or_insert_with(DnsRunFacts::default).partial = true;
    }

    /// One refused DNS row line.
    pub fn refuse_dns_row(&mut self, code: &'static str) {
        let facts = self.run.dns.get_or_insert_with(DnsRunFacts::default);
        facts.rows_read += 1;
        bump(&mut facts.rows_refused, code);
    }

    fn card(&self, i: usize) -> Option<PersonalityCard> {
        let d = self.state.devices.get(i)?;
        let r = self.rt.get(i)?;
        let label = self.labels.get(&d.address);
        let established = d.established_at_unix.is_some();
        let active_hours = |base: usize| -> Vec<u8> {
            let days = u64::from(if base == 0 { d.seen_days_weekday } else { d.seen_days_weekend }).max(1);
            (0..24u8).filter(|h| d.heat.get(base + usize::from(*h)).is_some_and(|c| u64::from(*c) * 5 >= days)).collect()
        };
        let mut countries: Vec<&CountrySeen> = d.countries.iter().collect();
        countries.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.code.cmp(&b.code)));
        let mut asns: Vec<&AsnSeen> = d.asns.iter().collect();
        asns.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.asn.cmp(&b.asn)));
        let mut ports: Vec<&PortSeen> = d.ports.iter().collect();
        ports.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| (a.proto, a.port).cmp(&(b.proto, b.port))));
        let mut out: Vec<u64> = d.hours.iter().map(|h| h.bytes_out).collect();
        let mut inb: Vec<u64> = d.hours.iter().map(|h| h.bytes_in).collect();
        let mut flows: Vec<u64> = d.hours.iter().map(|h| h.flows).collect();
        let mut ratios: Vec<u64> = d.hours.iter().map(|h| ratio_milli(h.bytes_out, h.bytes_in)).collect();
        let out50 = pct(&mut out, 50);
        let typical = TypicalHour {
            hours_sampled: d.hours.len() as u64,
            flows_p50: pct(&mut flows, 50),
            bytes_out_p50: out50,
            bytes_out_p95: pct(&mut out, 95),
            bytes_in_p50: pct(&mut inb, 50),
            upload_ratio_milli_p50: pct(&mut ratios, 50),
            bytes_out_per_day_estimate: out50.saturating_mul(d.active_hours / u64::from(d.active_days.max(1))),
        };
        let dns = (d.dns_hours_total > 0).then(|| {
            let mut q: Vec<u64> = d.dns_hours.iter().map(|h| h.queries).collect();
            let mut nx: Vec<u64> = d.dns_hours.iter().map(|h| h.nxdomain.saturating_mul(1_000) / h.queries.max(1)).collect();
            CardDns {
                maturity: if self.dns_established(i) { "established" } else { "learning" },
                hours: d.dns_hours_total,
                queries_p50: pct(&mut q, 50),
                nxdomain_milli_p50: pct(&mut nx, 50),
                doh_seen: d.dns_doh_seen,
                first_seen_recent: d.dns_first_seen_recent.clone(),
            }
        });
        Some(PersonalityCard {
            address: d.address.to_string(),
            network: self.inside_net(d.address).and_then(|k| self.nets.get(k)).map(|(_, n)| n.clone()),
            device_kind: if label.is_some_and(|l| l.asset_id.is_some()) { "sensor_host" } else { "unmanaged_lan" },
            asset_id: label.and_then(|l| l.asset_id.clone()),
            label: label.and_then(|l| l.label.clone()),
            maturity: if established { "established" } else { "learning" },
            character: self.character_of(i).label(),
            active_days: d.active_days,
            active_slots: d.active_slots,
            learning_days_needed: if established { 0 } else { self.cfg.min_active_days.saturating_sub(d.active_days) },
            learning_slots_needed: if established { 0 } else { self.cfg.min_active_slots.saturating_sub(d.active_slots) },
            first_seen_unix: d.first_seen_unix,
            last_seen_unix: d.last_seen_unix,
            active_in_period: r.active,
            active_hours_weekday: active_hours(0),
            active_hours_weekend: active_hours(24),
            top_countries: countries.iter().take(5).map(|c| Counted { key: c.code.clone(), count: c.hits }).collect(),
            countries_learned: d.countries.len() as u64,
            top_asns: asns.iter().take(5).map(|a| CardAsn { asn: a.asn, org: self.as_orgs.get(&a.asn).cloned(), count: a.hits }).collect(),
            asns_learned: d.asns.len() as u64,
            asn_table_full: d.asn_table_full,
            remote_prefixes_learned: d.prefixes_learned,
            top_ports: ports.iter().take(8).map(|p| CardPort { proto: p.proto, port: p.port, sensitive: sensitive_port(p.port), count: p.hits }).collect(),
            inside_peers_learned: d.inside_peers.len() as u64,
            inside_networks_reached: d.inside_networks.iter().take(8).cloned().collect(),
            typical_hour: typical,
            period_flows: r.flows,
            period_bytes_out: r.bytes_out,
            period_bytes_in: r.bytes_in,
            dns,
            recent_deviations: d
                .recent
                .iter()
                .rev()
                .map(|x| RecentDeviationView { hour_start_unix: x.hour_start_unix, severity: x.severity.clone(), reasons: x.reasons.clone() })
                .collect(),
        })
    }

    /// Close every open hour, score the DNS rows of hours without flows, and return the facts,
    /// the deviations and the state to save.
    pub fn finish(self) -> (DeviceProfilesFacts, Vec<DeviationAlert>, ProfileState) {
        let (facts, deviations, _, state) = self.finish_with_sweeps();
        (facts, deviations, state)
    }

    /// [`ProfileEngine::finish`], and the inside sweeps, when there were any.
    pub fn finish_with_sweeps(mut self) -> (DeviceProfilesFacts, Vec<DeviationAlert>, Option<LateralSweeps>, ProfileState) {
        for i in 0..self.state.devices.len() {
            self.close_hour(i);
        }
        // Rows left are later than every flow hour of their device (earlier ones were scored
        // before the next flow hour opened); per device they come oldest first.
        let rows: Vec<DnsHour> = std::mem::take(&mut self.dns_rows).into_values().collect();
        for row in rows {
            let Some(i) = self.device(row.device, row.hour_start_unix) else { continue };
            self.dns_only_hour(i, &row);
        }
        // The decoded prefix filters go back into the state as hex.
        for (d, r) in self.state.devices.iter_mut().zip(self.rt.iter_mut()) {
            if let Some(filters) = r.bloom.take() {
                d.bloom_current = bloom_encode(&filters.0);
                d.bloom_previous = bloom_encode(&filters.1);
            }
        }
        self.state.high_water_slot_unix = self.state.high_water_slot_unix.max(self.max_slot_end);
        self.state.dns_high_water_hour_unix = self.state.dns_high_water_hour_unix.max(self.max_dns_end);
        let mut order: Vec<usize> = (0..self.state.devices.len()).collect();
        order.sort_by(|a, b| {
            let key = |i: &usize| {
                let r = self.rt.get(*i);
                (
                    std::cmp::Reverse(r.is_some_and(|r| r.deviated)),
                    std::cmp::Reverse(r.is_some_and(|r| r.active)),
                    std::cmp::Reverse(r.map_or(0, |r| r.flows)),
                    self.state.devices.get(*i).map(|d| d.address),
                )
            };
            key(a).cmp(&key(b))
        });
        let mut by_character: BTreeMap<&'static str, u64> = BTreeMap::new();
        for i in 0..self.state.devices.len() {
            bump(&mut by_character, self.character_of(i).label());
        }
        let cards: Vec<PersonalityCard> = order.iter().take(MAX_LISTED_CARDS).filter_map(|i| self.card(*i)).collect();
        let established = self.state.devices.iter().filter(|d| d.established_at_unix.is_some()).count() as u64;
        let total = self.state.devices.len() as u64;
        let facts = DeviceProfilesFacts {
            state_loaded: self.state_loaded,
            state_reject_reason: self.state_reject_reason,
            devices_tracked: total,
            devices_cap: MAX_DEVICES as u64,
            established,
            learning: total - established,
            active_in_period: self.rt.iter().filter(|r| r.active).count() as u64,
            by_character,
            cards_omitted: (order.len() as u64).saturating_sub(cards.len() as u64),
            cards,
            lines_considered: self.run.lines,
            lines_already_learned: self.run.already,
            lines_late: self.run.late,
            evicted_learning: self.run.evicted_learning,
            evicted_stale: self.run.evicted_stale,
            refused_full_lines: self.run.refused,
            suppressed_learning: std::mem::take(&mut self.run.suppressed),
            information_only: std::mem::take(&mut self.run.info),
            folded_repeats: self.run.folded,
            deviations_omitted: self.run.omitted,
            remote_local_space: std::mem::take(&mut self.run.local_space),
            new_site_countries: std::mem::take(&mut self.run.new_countries),
            dns: self.run.dns.take(),
            settings: SettingsView {
                min_active_days: self.cfg.min_active_days,
                min_active_slots: self.cfg.min_active_slots,
                cooldown_secs: self.cfg.cooldown_secs,
                utc_offset_secs: self.cfg.utc_offset_secs,
            },
            means: MEANS,
        };
        let sweeps = std::mem::take(&mut self.run.sweeps).view(|ip| {
            let network = self.inside_net(ip).and_then(|k| self.nets.get(k)).map(|(_, n)| n.clone());
            (network, self.labels.get(&ip).cloned())
        });
        (facts, std::mem::take(&mut self.run.deviations), sweeps, self.state)
    }
}

/// Scrub an organisation name for display (re-exported for callers that hold raw names).
pub fn scrub_org(raw: &str) -> Option<String> {
    scrub_label(raw, MAX_ORG_BYTES)
}

#[cfg(test)]
mod tests;
