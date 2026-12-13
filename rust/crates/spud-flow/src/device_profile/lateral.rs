//! D3 and D4 over a whole hour: a burst of new inside peers (`internal_peer_fanout`) and several
//! new management services at once (`management_port_sweep`).
//!
//! Both describe one device-hour against that device's own learned peers and ports, are raised
//! only for an established device, and are context like every other deviation (`authority: none`):
//! flow records are unauthenticated and never support an action by themselves.
//!
//! What is *not* seen: devices of one subnet reach each other through the switch, so only a
//! sweep that crosses the gateway shows here. A slow sweep (a few peers or one service an hour)
//! stays under the floors by design.
//!
//! Memory: [`LateralHour`] is made only in an hour that has something to note, is dropped when
//! the hour closes, and holds at most [`MAX_HOUR_NEW_PEERS`] and [`MAX_HOUR_TARGETS`] addresses
//! and one 32-bit set (under 1.6 KiB a device, under 0.8 MiB with every device sweeping at once).
#![forbid(unsafe_code)]

use std::net::IpAddr;

/// Fewest new inside peers in an hour that can be a fan-out.
pub const FANOUT_MIN_NEW_PEERS: usize = 12;
/// A fan-out is at least this many times the 95th percentile of new peers in the device's hours.
pub const FANOUT_P95_FACTOR: usize = 3;
/// Hours recorded with a full peer table before a fan-out of such a device is judged (a full
/// table cannot tell a new peer from a forgotten one until its usual misses are known).
pub const FANOUT_FULL_TABLE_HOURS: u32 = 24;
/// New inside peers remembered in one device-hour; a count at this cap means "or more".
pub const MAX_HOUR_NEW_PEERS: usize = 64;
/// Fewest new management services in an hour that are a sweep, whatever the number of targets.
pub const SWEEP_MIN_SERVICES: usize = 4;
/// Fewest when they were tried on at least [`SWEEP_WIDE_TARGETS`] inside addresses.
pub const SWEEP_MIN_SERVICES_WIDE: usize = 3;
/// See [`SWEEP_MIN_SERVICES_WIDE`].
pub const SWEEP_WIDE_TARGETS: usize = 3;
/// Fewest when the port table had already overflowed (a "new" port may be a forgotten one).
pub const SWEEP_MIN_SERVICES_FULL_TABLE: usize = 6;
/// Targets of management ports remembered in one device-hour.
pub const MAX_HOUR_TARGETS: usize = 16;

/// TCP ports that administer a machine or hold its data, with the service each belongs to. Ports
/// of one service (135, 139 and 445, say) count once, so one ordinary client of it is one service.
/// At most 32 entries (a set of them is a `u32`).
pub const MANAGEMENT_PORTS: &[(u16, &str)] = &[
    (22, "ssh"),
    (23, "telnet"),
    (135, "windows"),
    (139, "windows"),
    (445, "windows"),
    (1433, "mssql"),
    (2375, "docker"),
    (2376, "docker"),
    (3306, "mysql"),
    (3389, "rdp"),
    (5432, "postgres"),
    (5900, "vnc"),
    (5985, "winrm"),
    (5986, "winrm"),
    (6379, "redis"),
    (6443, "kubernetes"),
    (8006, "proxmox"),
    (8443, "admin_8443"),
    (8787, "admin_8787"),
    (9090, "admin_9090"),
    (9200, "elasticsearch"),
    (10250, "kubelet"),
    (27017, "mongodb"),
];
const _: () = assert!(MANAGEMENT_PORTS.len() <= 32);

/// UDP services whose answers go to a low port of the asking machine (both ends use it, or the
/// client's port is fixed), so a server answering its clients looks like one opening to them.
const UDP_ANSWER_PORTS: &[u16] = &[53, 67, 68, 123, 137, 138, 500, 546, 547];

/// The place of a TCP management port in [`MANAGEMENT_PORTS`].
pub(super) fn management_index(proto: u8, port: u16) -> Option<usize> {
    if proto != 6 {
        return None;
    }
    MANAGEMENT_PORTS.iter().position(|(p, _)| *p == port)
}

/// Whether a line its sender opened (see `portless_opened` for those without ports) counts as
/// reaching out to a peer. UDP counts only for a service below 1024 that is not in
/// [`UDP_ANSWER_PORTS`]: above, an answer to a client's random port and discovery chatter (mDNS,
/// SSDP, LLMNR) look the same. Tunnels never do.
pub(super) fn reaches_out(proto: u8, port: Option<u16>) -> bool {
    match (proto, port) {
        (17, Some(p)) => p < 1_024 && !UDP_ANSWER_PORTS.contains(&p),
        (_, Some(_)) => true,
        (1 | 58, None) => true,
        _ => false,
    }
}

/// What the device knew when the hour opened.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct HourBase {
    /// Inside peers learned.
    pub known_peers: usize,
    /// The peer table had overflowed before.
    pub peers_full: bool,
    /// The port table had overflowed before.
    pub ports_full: bool,
    /// Ports learned.
    pub known_ports: usize,
}

/// One device-hour's new inside peers and new management ports.
#[derive(Clone, Debug, Default)]
pub(super) struct LateralHour {
    /// Peers not known before, and whether a line that reaches out was seen to each.
    new_peers: Vec<(IpAddr, bool)>,
    /// New management ports, by place in [`MANAGEMENT_PORTS`].
    ports: u32,
    /// Where they were tried.
    targets: Vec<IpAddr>,
}

impl LateralHour {
    /// A line to `peer`, which the device's table did (`known`) or did not hold. A peer first met
    /// in this hour by chatter still counts once a line reaches out to it.
    pub fn note_peer(&mut self, peer: IpAddr, known: bool, reaches: bool) {
        if let Some(p) = self.new_peers.iter_mut().find(|p| p.0 == peer) {
            p.1 |= reaches;
        } else if !known && self.new_peers.len() < MAX_HOUR_NEW_PEERS {
            self.new_peers.push((peer, reaches));
        }
    }

    /// A line to management port `index` of `peer`, which the device's port table did (`known`) or
    /// did not hold. A port new in this hour stays new to its end.
    pub fn note_port(&mut self, index: usize, known: bool, peer: IpAddr) {
        let bit = 1u32 << (index % 32);
        if known && self.ports & bit == 0 {
            return;
        }
        self.ports |= bit;
        if self.targets.len() < MAX_HOUR_TARGETS && !self.targets.contains(&peer) {
            self.targets.push(peer);
        }
    }

    /// New inside peers the device reached out to, at most [`MAX_HOUR_NEW_PEERS`].
    pub fn reached(&self) -> usize {
        self.new_peers.iter().filter(|p| p.1).count()
    }

    /// The set of new management ports, by place in [`MANAGEMENT_PORTS`].
    pub fn ports(&self) -> u32 {
        self.ports
    }

    /// Distinct new management services, and their ports as text.
    pub fn services(&self) -> (usize, String) {
        let (services, ports) = services_of(self.ports);
        (services, ports.iter().map(u16::to_string).collect::<Vec<_>>().join(","))
    }

    /// Distinct targets of them, at most [`MAX_HOUR_TARGETS`].
    pub fn targets(&self) -> usize {
        self.targets.len()
    }
}

/// Distinct services of a set of management ports, and the ports in order.
pub(super) fn services_of(set: u32) -> (usize, Vec<u16>) {
    let mut names: Vec<&str> = Vec::new();
    let mut ports: Vec<u16> = Vec::new();
    for (k, (port, name)) in MANAGEMENT_PORTS.iter().enumerate() {
        if set & (1 << k) != 0 {
            ports.push(*port);
            if !names.contains(name) {
                names.push(name);
            }
        }
    }
    (names.len(), ports)
}

/// New peers that make a fan-out, for a device that knew `known` and usually meets at most `p95`
/// new ones an hour.
pub(super) fn fanout_threshold(known: usize, p95: usize) -> usize {
    FANOUT_MIN_NEW_PEERS.max(known.div_ceil(2)).max(p95.saturating_mul(FANOUT_P95_FACTOR))
}

/// Whether `services` new management services on `targets` inside addresses are a sweep.
pub(super) fn is_sweep(services: usize, targets: usize, ports_full: bool) -> bool {
    if ports_full {
        return services >= SWEEP_MIN_SERVICES_FULL_TABLE;
    }
    services >= SWEEP_MIN_SERVICES || (services >= SWEEP_MIN_SERVICES_WIDE && targets >= SWEEP_WIDE_TARGETS)
}
