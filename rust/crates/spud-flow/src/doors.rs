//! Doors: inside services that outside addresses reach, found by a **stable-port observation**.
//!
//! A flow record is one direction. A record from an outside address to an inside address is, most
//! of the time, the **reply** to a connection the inside machine opened, so byte direction alone is
//! never read as "inbound". The rule here is a stable-port observation:
//!
//! > The same inside address, IP protocol and inside port, used with at least
//! > `min_outside_addresses` distinct outside addresses within `window_secs`.
//!
//! The inside port is the destination port of an outside-to-inside record and the source port of an
//! inside-to-outside record; both directions count. A client's reply port usually changes with each
//! connection it opens, so a reply key sees one outside address and never qualifies; a service port
//! is reached by many. There is one threshold and no port range: a real service on a high port
//! qualifies like one on a low port, and a client that reuses one source port for several outside
//! addresses qualifies too (a known look-alike, see below).
//!
//! **What a door is not.** The table says what was seen: "this inside port was used with N distinct
//! outside addresses". It never claims a port forward, a listening socket or who opened the
//! connection. Known look-alikes: a client that reuses its source port (NTP, some DNS and game
//! clients), a hole-punching VPN or a peer-to-peer program (one fixed UDP port used with many peers
//! after the inside machine called out), a tunnel client with a fixed source port, voice and video
//! calls, and a client so busy that its reply ports are reused within the window. Several outside
//! addresses can also qualify a key without any successful connection when the exporter records the
//! attempts. Things that hide a real service: a quiet service with one peer, NAT that merges peers
//! or hides the inside tuple, sampling and missing records. An address range the site does not name
//! (a VPN overlay, a second private range) counts as outside.
//!
//! **Bounded.** At most `max_doors` doors and `max_candidates` candidate keys; a candidate holds at
//! most `min_outside_addresses` outside addresses and a door at most [`PEER_CAP`] (then the count
//! says `at_least`). The worst case of both tables is checked against [`MAX_DOOR_TABLE_MEMORY_BYTES`]
//! when the settings are read, and the largest table fits [`MAX_DOOR_FILE_BYTES`]. Every eviction,
//! expiry and overflow has its own counter. Nothing grows with traffic volume.
//!
//! **Where it runs.** Never on the receive thread: the collector hands each record to the optional
//! outputs' writer thread ([`crate::optional`]), which owns this table, its file and its alert file.
//!
//! **Learning and the alert.** Doors seen during the learning period are learned silently. After it,
//! a door that was not in the table is added and, only when `alert_file` is set, one
//! `new_inbound_service` line is written to **that** file (never to the detector's alert file). The
//! alert's `srcip` is one outside address seen with the door, a representative peer, never a
//! confirmed initiator. The whole section is absent by default: then no door work happens at all.
//!
//! **Persistence.** The table is kept in its own owner-only file (not in the detector's state file,
//! so that file stays byte-for-byte as before and an older build can still read it). The file has
//! the same envelope and rules as the detector state: format and version, a digest of the body, an
//! age limit, set-aside of a refused file and a bounded silent relearning after a refusal.

use crate::error::FlowError;
use crate::model::{FlowRecord, ip_protocol_name, normalize_ip};
use crate::state_file::StateLoaded;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use spud_proto::digest::sha256_hex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// The alert kind a new door raises (only with `alert_file` set).
pub const NEW_INBOUND_SERVICE: &str = "new_inbound_service";
/// The rule's name, carried in each alert.
pub const STABLE_PORT_OBSERVATION: &str = "stable_port_observation";
/// What the alert's `srcip` is.
pub const SRCIP_ROLE: &str = "representative_outside_peer_not_initiator";
/// Distinct outside addresses kept exactly per door; beyond this the count says `at_least`.
pub const PEER_CAP: usize = 16;
/// Outside addresses listed in one alert.
pub const MAX_ALERT_PEERS: usize = 5;
/// Default distinct outside addresses that make a door.
pub const DEFAULT_MIN_OUTSIDE_ADDRESSES: usize = 3;
/// Default window for those addresses, seconds.
pub const DEFAULT_DOOR_WINDOW_SECS: u64 = 3_600;
/// Default door learning period, seconds (seven days: some services are used weekly).
pub const DEFAULT_DOOR_LEARN_SECS: u64 = 7 * 86_400;
/// Default cap on doors.
pub const DEFAULT_MAX_DOORS: usize = 1_024;
/// Default cap on candidate keys.
pub const DEFAULT_MAX_DOOR_CANDIDATES: usize = 4_096;
/// Largest accepted door cap. The largest table with [`PEER_CAP`] of the longest addresses each
/// fits [`MAX_DOOR_FILE_BYTES`] (checked by a test). Reading the largest file costs about twenty
/// times its size for a moment (the strict reader's value tree, the typed table and the digest
/// copy), so the cap keeps that within a small host.
pub const MAX_MAX_DOORS: usize = 4_096;
/// Largest accepted candidate cap (the memory bound may refuse it together with a large door cap).
pub const MAX_MAX_DOOR_CANDIDATES: usize = 65_536;
/// Shortest accepted window, seconds.
pub const MIN_DOOR_WINDOW_SECS: u64 = 60;
/// Longest accepted window, seconds.
pub const MAX_DOOR_WINDOW_SECS: u64 = 86_400;
/// Longest accepted learning period, seconds (ninety days).
pub const MAX_DOOR_LEARN_SECS: u64 = 90 * 86_400;
/// Door-table file format name.
pub const DOOR_FORMAT: &str = "spudguard.flow-door-table";
/// Door-table file version.
pub const DOOR_VERSION: u32 = 1;
/// Largest door-table file read or written.
pub const MAX_DOOR_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Cap on the door alert file in bytes; one rotated `.1` file is kept beside it.
pub const DOOR_ALERT_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Upper bound on the memory both tables may need at their caps (see
/// [`DoorSettings::memory_bound_bytes`]); settings above it are refused.
pub const MAX_DOOR_TABLE_MEMORY_BYTES: u64 = 24 * 1024 * 1024;
/// Allowance for a hash-map entry beyond key and value: the entry is counted twice (control bytes,
/// spare capacity after the table doubles).
const HASH_ENTRY_FACTOR: u64 = 2;
/// Allowance for one heap allocation's bookkeeping.
const ALLOCATION_ALLOWANCE: u64 = 16;

fn default_min_outside() -> usize {
    DEFAULT_MIN_OUTSIDE_ADDRESSES
}
fn default_window() -> u64 {
    DEFAULT_DOOR_WINDOW_SECS
}
fn default_learn() -> u64 {
    DEFAULT_DOOR_LEARN_SECS
}
fn default_max_doors() -> usize {
    DEFAULT_MAX_DOORS
}
fn default_max_candidates() -> usize {
    DEFAULT_MAX_DOOR_CANDIDATES
}

/// The optional `doors` section of the service configuration. Absent: no door work at all.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoorSettings {
    /// Absolute path of the door alert file (owner-only, appended, rotated to one `.1` file at
    /// [`DOOR_ALERT_FILE_BYTES`]). Absent (the default): the table learns and reports in health and
    /// no alert line is ever written anywhere.
    #[serde(default)]
    pub alert_file: Option<PathBuf>,
    /// Absolute path of the door-table file (owner-only, replaced atomically on the detector-state
    /// interval). Absent: the table lives in memory only and learns again at each start.
    #[serde(default)]
    pub state: Option<PathBuf>,
    /// Distinct outside addresses within the window that make a door (`2..=16`, default 3).
    #[serde(default = "default_min_outside")]
    pub min_outside_addresses: usize,
    /// The window, seconds (`60..=86400`, default 3600).
    #[serde(default = "default_window")]
    pub window_secs: u64,
    /// Learning period, seconds (`0..=7776000`, default 604800, seven days).
    #[serde(default = "default_learn")]
    pub learn_secs: u64,
    /// Cap on doors (`1..=4096`, default 1024). A full table gives up its least recently seen door.
    #[serde(default = "default_max_doors")]
    pub max_doors: usize,
    /// Cap on candidate keys (`1..=65536`, default 4096). Stale candidates go first, then the least
    /// recently seen ones, so that an eighth of the table is free again.
    #[serde(default = "default_max_candidates")]
    pub max_candidates: usize,
}

impl Default for DoorSettings {
    fn default() -> Self {
        DoorSettings {
            alert_file: None,
            state: None,
            min_outside_addresses: DEFAULT_MIN_OUTSIDE_ADDRESSES,
            window_secs: DEFAULT_DOOR_WINDOW_SECS,
            learn_secs: DEFAULT_DOOR_LEARN_SECS,
            max_doors: DEFAULT_MAX_DOORS,
            max_candidates: DEFAULT_MAX_DOOR_CANDIDATES,
        }
    }
}

impl DoorSettings {
    /// Refuse values the table cannot honour.
    pub fn validate(&self) -> Result<(), FlowError> {
        if !(2..=PEER_CAP).contains(&self.min_outside_addresses) {
            return Err(FlowError::Config("doors_min_outside_out_of_range"));
        }
        if !(MIN_DOOR_WINDOW_SECS..=MAX_DOOR_WINDOW_SECS).contains(&self.window_secs) {
            return Err(FlowError::Config("doors_window_out_of_range"));
        }
        if self.learn_secs > MAX_DOOR_LEARN_SECS {
            return Err(FlowError::Config("doors_learn_out_of_range"));
        }
        if !(1..=MAX_MAX_DOORS).contains(&self.max_doors) {
            return Err(FlowError::Config("doors_cap_out_of_range"));
        }
        if !(1..=MAX_MAX_DOOR_CANDIDATES).contains(&self.max_candidates) {
            return Err(FlowError::Config("doors_candidate_cap_out_of_range"));
        }
        if self.memory_bound_bytes() > MAX_DOOR_TABLE_MEMORY_BYTES {
            return Err(FlowError::Config("doors_memory_bound_exceeded"));
        }
        for path in [&self.state, &self.alert_file].into_iter().flatten() {
            if !crate::intel_feed::plain_absolute_file(path) {
                return Err(FlowError::Config("doors_path_invalid"));
            }
        }
        Ok(())
    }

    /// True when `new_inbound_service` lines are written.
    pub fn alert_enabled(&self) -> bool {
        self.alert_file.is_some()
    }

    /// An upper bound, in bytes, on what both tables hold at their caps: each door with
    /// [`PEER_CAP`] peers, each candidate with `min_outside_addresses` peers, each hash entry
    /// counted twice over for spare capacity, each peer list with an allocation allowance. Address
    /// text exists only while the file is written (on the writer thread, bounded by the file cap).
    pub fn memory_bound_bytes(&self) -> u64 {
        let size = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let key = size(std::mem::size_of::<DoorKey>());
        let door = key
            .saturating_add(size(std::mem::size_of::<Door>()))
            .saturating_mul(HASH_ENTRY_FACTOR)
            .saturating_add(size(PEER_CAP.saturating_mul(std::mem::size_of::<IpAddr>())))
            .saturating_add(ALLOCATION_ALLOWANCE);
        let candidate = key
            .saturating_add(size(std::mem::size_of::<Candidate>()))
            .saturating_mul(HASH_ENTRY_FACTOR)
            .saturating_add(size(self.min_outside_addresses.saturating_mul(std::mem::size_of::<(IpAddr, f64)>())))
            .saturating_add(ALLOCATION_ALLOWANCE);
        door.saturating_mul(size(self.max_doors)).saturating_add(candidate.saturating_mul(size(self.max_candidates)))
    }

    /// The door alert file's rotated name (`<alert_file>.1`).
    pub fn alert_file_rotated(&self) -> Option<PathBuf> {
        let path = self.alert_file.as_ref()?;
        let mut name = path.file_name()?.to_os_string();
        name.push(".1");
        Some(path.with_file_name(name))
    }
}

/// IP protocols whose records carry ports.
pub fn has_ports(proto: u8) -> bool {
    matches!(proto, 6 | 17 | 33 | 132 | 136)
}

/// An address that can be one end of a door: not unspecified, loopback, multicast, broadcast or
/// link-local (such traffic is never a service reached across the gateway).
pub fn door_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_unspecified() || v.is_loopback() || v.is_multicast() || v.is_broadcast() || v.is_link_local())
        }
        IpAddr::V6(v) => {
            let link_local = v.segments().first().is_some_and(|s| (s & 0xffc0) == 0xfe80);
            !(v.is_unspecified() || v.is_loopback() || v.is_multicast() || link_local)
        }
    }
}

/// The site's named networks, for "inside or outside". Built once, off the receive thread; a lookup
/// scans at most the site's network list (at most 256 entries) and allocates nothing.
#[derive(Clone, Debug, Default)]
pub struct InsideNets {
    nets: Vec<(IpNet, usize)>,
    names: Vec<String>,
}

impl InsideNets {
    /// From `(prefix, name)` pairs, as [`crate::detector::DetectorConfig::networks`] has them.
    pub fn new(networks: &[(IpNet, String)]) -> Self {
        let mut out = InsideNets::default();
        for (net, name) in networks {
            let id = match out.names.iter().position(|n| n == name) {
                Some(id) => id,
                None => {
                    out.names.push(name.clone());
                    out.names.len().saturating_sub(1)
                }
            };
            out.nets.push((*net, id));
        }
        out
    }

    /// The network an address is in (first match), or `None`: outside.
    pub fn find(&self, ip: IpAddr) -> Option<usize> {
        self.nets.iter().find(|(n, _)| n.contains(&ip)).map(|(_, id)| *id)
    }

    /// A network's name.
    pub fn name(&self, id: usize) -> &str {
        self.names.get(id).map_or("", String::as_str)
    }
}

/// The values the door rule reads from one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DoorFlow {
    /// Source address (normalised).
    pub src: IpAddr,
    /// Destination address (normalised).
    pub dst: IpAddr,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// IP protocol number.
    pub proto: u8,
    /// Byte count when the record carried one; never scaled.
    pub bytes: Option<u64>,
}

impl From<&FlowRecord> for DoorFlow {
    fn from(r: &FlowRecord) -> Self {
        DoorFlow {
            src: normalize_ip(r.src_addr),
            dst: normalize_ip(r.dst_addr),
            src_port: r.src_port,
            dst_port: r.dst_port,
            proto: r.proto,
            bytes: r.byte_count.value(),
        }
    }
}

/// Which way a record went across the door.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoorDirection {
    /// Outside address to the inside service.
    FromOutside,
    /// The inside service to an outside address.
    ToOutside,
}

/// One door's key: inside address, protocol and inside port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DoorKey {
    /// The inside address.
    pub inside: IpAddr,
    /// IP protocol number.
    pub proto: u8,
    /// The inside port.
    pub port: u16,
}

/// The `new_inbound_service` alert line, written only to the door alert file. Keys are written
/// sorted, compact. `dstip`/`dst_network`/`dstport` name the inside service. `srcip` is one outside
/// address seen with it (the first one): a representative peer, which may have been either end of
/// the connection, never a confirmed initiator (`srcip_role` says so on every line). Counts and byte
/// sums run from `first_seen` (the first record of the key, possibly before the window) to
/// `last_seen`; `outside_count_in_window` is the number of distinct outside addresses within
/// `window_secs` that qualified the key.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DoorAlert {
    /// Bytes from outside addresses to the service since `first_seen`, when any record carried a count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_from_outside_since_first_seen: Option<u64>,
    /// Bytes from the service to outside addresses since `first_seen`, when any record carried a count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_to_outside_since_first_seen: Option<u64>,
    /// Always [`NEW_INBOUND_SERVICE`].
    pub defense_flow_type: &'static str,
    /// The inside address's network name.
    pub dst_network: String,
    /// The inside address.
    pub dstip: String,
    /// The inside port.
    pub dstport: u16,
    /// First record of this key, receipt time (Unix seconds, millisecond precision).
    pub first_seen: f64,
    /// Records of this key without a byte count since `first_seen`.
    pub flows_without_bytes: u64,
    /// Latest record of this key, receipt time.
    pub last_seen: f64,
    /// Always [`STABLE_PORT_OBSERVATION`].
    pub observation: &'static str,
    /// Receipt time of the record that qualified the key.
    pub observed_at: f64,
    /// Up to five of the qualifying outside addresses, in the order first seen.
    pub outside_addresses: Vec<String>,
    /// Distinct outside addresses within the window that qualified the key.
    pub outside_count_in_window: usize,
    /// IP protocol number.
    pub proto: u8,
    /// Standard protocol name, absent for an unnamed number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto_name: Option<&'static str>,
    /// Always `external`.
    pub src_network: &'static str,
    /// The first qualifying outside address: a representative peer.
    pub srcip: String,
    /// Always [`SRCIP_ROLE`].
    pub srcip_role: &'static str,
    /// The window, seconds.
    pub window_secs: u64,
}

impl DoorAlert {
    /// One compact JSON line with a trailing newline.
    pub fn to_json_line(&self) -> Result<Vec<u8>, FlowError> {
        let mut v = serde_json::to_vec(self).map_err(|_| FlowError::Encode("alert_encode_failed"))?;
        v.push(b'\n');
        Ok(v)
    }
}

#[derive(Clone, Debug)]
struct Door {
    first_seen: f64,
    last_seen: f64,
    peers: Vec<IpAddr>,
    peers_at_least: bool,
    bytes_from_outside: Option<u64>,
    bytes_to_outside: Option<u64>,
    flows_without_bytes: u64,
    learned: bool,
}

#[derive(Clone, Debug, Default)]
struct Candidate {
    first_seen: f64,
    last_seen: f64,
    peers: Vec<(IpAddr, f64)>,
    bytes_from_outside: Option<u64>,
    bytes_to_outside: Option<u64>,
    flows_without_bytes: u64,
}

fn add_bytes(slot: &mut Option<u64>, bytes: Option<u64>, missing: &mut u64) {
    match bytes {
        Some(b) => *slot = Some(slot.unwrap_or(0).saturating_add(b)),
        None => *missing = missing.saturating_add(1),
    }
}

fn ms(t: f64) -> f64 {
    (t * 1000.0).round() / 1000.0
}

/// No record arrives this many seconds late. A mark further ahead of `now` than this (and than the
/// window) was made while the clock was ahead, and the clock has since been set back.
const CLOCK_STEP_BACK_SECS: f64 = 10_800.0;

/// Whether `mark` was made by a clock that was ahead.
fn ahead(mark: f64, now: f64, window: f64) -> bool {
    mark - now > window.max(CLOCK_STEP_BACK_SECS)
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// What the health file says about the door table (counts and flags only, no address).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DoorTableFacts {
    /// True when `alert_file` is set.
    pub alert_enabled: bool,
    /// `new_inbound_service` alerts the table produced since start (written or not; see the writer's
    /// `alerts_written` and `alerts_dropped`).
    pub alerts_generated: u64,
    /// Doors in the table.
    pub doors_known: usize,
    /// Of those, doors learned during a learning period.
    pub doors_learned: usize,
    /// Doors whose outside-address list reached [`PEER_CAP`] (`at_least`).
    pub doors_count_capped: usize,
    /// Candidate keys held.
    pub candidates: usize,
    /// Doors given up because the table was full.
    pub door_evictions: u64,
    /// Doors in a restored file beyond `max_doors` (a lowered cap), not restored.
    pub doors_not_restored: u64,
    /// Candidates given up, while still within the window, because the candidate table was full.
    pub candidate_evictions: u64,
    /// Candidates removed because nothing was seen within the window (they could not qualify).
    pub candidates_expired: u64,
    /// Outside addresses dropped from a candidate because they fell out of the window, and records
    /// too old for a candidate's window.
    pub candidate_peers_expired: u64,
    /// Records of a door whose outside address was not among the [`PEER_CAP`] kept (the count
    /// says `at_least` from then on; such addresses are not remembered).
    pub flows_with_unretained_peer: u64,
    /// Records the rule looked at (one inside and one outside door address, a protocol with ports).
    pub flows_considered: u64,
    /// True while the learning period runs (no alert can fire).
    pub learning: bool,
    /// Unix time the learning period ends.
    pub learning_until_unix: u64,
}

/// The bounded door table.
#[derive(Clone, Debug)]
pub struct DoorTable {
    settings: DoorSettings,
    started: f64,
    doors: HashMap<DoorKey, Door>,
    candidates: HashMap<DoorKey, Candidate>,
    alerts: u64,
    door_evictions: u64,
    doors_not_restored: u64,
    candidate_evictions: u64,
    candidates_expired: u64,
    candidate_peers_expired: u64,
    flows_with_unretained_peer: u64,
    flows_considered: u64,
}

impl DoorTable {
    /// An empty table whose learning period starts at `now`, or a restored one. `state` is used as
    /// it is (the caller has validated it); its doors beyond `max_doors` (a lowered cap) are not
    /// restored and are counted in `doors_not_restored`.
    pub fn new(settings: DoorSettings, now: f64, state: Option<DoorState>) -> DoorTable {
        let now = if now.is_finite() { now } else { 0.0 };
        let mut t = DoorTable {
            started: now,
            doors: HashMap::new(),
            candidates: HashMap::new(),
            alerts: 0,
            door_evictions: 0,
            doors_not_restored: 0,
            candidate_evictions: 0,
            candidates_expired: 0,
            candidate_peers_expired: 0,
            flows_with_unretained_peer: 0,
            flows_considered: 0,
            settings,
        };
        if let Some(st) = state {
            if st.started.is_finite() {
                // A start ahead of `now` was saved while the clock was ahead; kept, it would hold
                // learning open (and the alerts silent) until that time.
                t.started = st.started.min(now);
            }
            for d in st.doors {
                if t.doors.len() >= t.settings.max_doors {
                    t.doors_not_restored = t.doors_not_restored.saturating_add(1);
                    continue;
                }
                if let Some((k, door)) = d.into_door() {
                    t.doors.insert(k, door);
                }
            }
        }
        t
    }

    /// The settings in force.
    pub fn settings(&self) -> &DoorSettings {
        &self.settings
    }

    fn learning(&self, now: f64) -> bool {
        now - self.started < self.settings.learn_secs as f64
    }

    /// Look at one record at receipt time `now`. Returns an alert only when a new door was added
    /// after learning and `alert_file` is set.
    pub fn observe(&mut self, flow: &DoorFlow, now: f64, nets: &InsideNets) -> Option<DoorAlert> {
        if !now.is_finite() || !has_ports(flow.proto) || !door_address(flow.src) || !door_address(flow.dst) {
            return None;
        }
        // A start ahead of `now` was read from a clock that has since been set back. Kept, it would
        // hold learning open (and the alerts silent) until the clock reached it again.
        self.started = self.started.min(now);
        let (key, peer, dir, net) = match (nets.find(flow.src), nets.find(flow.dst)) {
            (None, Some(net)) if flow.dst_port != 0 => (
                DoorKey { inside: flow.dst, proto: flow.proto, port: flow.dst_port },
                flow.src,
                DoorDirection::FromOutside,
                net,
            ),
            (Some(net), None) if flow.src_port != 0 => (
                DoorKey { inside: flow.src, proto: flow.proto, port: flow.src_port },
                flow.dst,
                DoorDirection::ToOutside,
                net,
            ),
            _ => return None,
        };
        self.flows_considered = self.flows_considered.saturating_add(1);
        self.observe_key(key, peer, dir, flow.bytes, now, nets.name(net))
    }

    fn observe_key(
        &mut self,
        key: DoorKey,
        peer: IpAddr,
        dir: DoorDirection,
        bytes: Option<u64>,
        now: f64,
        net: &str,
    ) -> Option<DoorAlert> {
        let window = self.settings.window_secs as f64;
        if let Some(door) = self.doors.get_mut(&key) {
            if ahead(door.last_seen, now, window) {
                door.last_seen = now;
                // A door first seen by the clock that was ahead, too: a record whose first time is
                // after its last is one that no reader of the state file accepts.
                door.first_seen = door.first_seen.min(now);
            } else {
                door.last_seen = door.last_seen.max(now);
            }
            if !door.peers.contains(&peer) {
                if door.peers.len() < PEER_CAP {
                    door.peers.push(peer);
                } else {
                    door.peers_at_least = true;
                    self.flows_with_unretained_peer = self.flows_with_unretained_peer.saturating_add(1);
                }
            }
            match dir {
                DoorDirection::FromOutside => add_bytes(&mut door.bytes_from_outside, bytes, &mut door.flows_without_bytes),
                DoorDirection::ToOutside => add_bytes(&mut door.bytes_to_outside, bytes, &mut door.flows_without_bytes),
            }
            return None;
        }
        let min_outside = self.settings.min_outside_addresses;
        if !self.candidates.contains_key(&key) && self.candidates.len() >= self.settings.max_candidates {
            self.make_candidate_room(now);
        }
        // A candidate marked by a clock that was ahead starts over: judged against that mark, every
        // record would be too old for the window, and the key could never qualify.
        if self.candidates.get(&key).is_some_and(|c| ahead(c.last_seen, now, window)) {
            self.candidates.remove(&key);
            self.candidates_expired = self.candidates_expired.saturating_add(1);
        }
        let c = self.candidates.entry(key).or_insert_with(|| Candidate {
            first_seen: now,
            last_seen: now,
            peers: Vec::with_capacity(min_outside),
            ..Candidate::default()
        });
        c.first_seen = c.first_seen.min(now);
        c.last_seen = c.last_seen.max(now);
        match dir {
            DoorDirection::FromOutside => add_bytes(&mut c.bytes_from_outside, bytes, &mut c.flows_without_bytes),
            DoorDirection::ToOutside => add_bytes(&mut c.bytes_to_outside, bytes, &mut c.flows_without_bytes),
        }
        // Peers are judged against the newest receipt time of the key, so a record that arrives
        // late can neither widen the window nor count toward a later one.
        let newest = c.last_seen;
        if let Some(p) = c.peers.iter_mut().find(|(a, _)| *a == peer) {
            p.1 = p.1.max(now);
            return None;
        }
        let before = c.peers.len();
        c.peers.retain(|(_, t)| newest - *t <= window);
        let mut expired = count(before.saturating_sub(c.peers.len()));
        let in_window = newest - now <= window;
        if in_window {
            c.peers.push((peer, now));
        } else {
            expired = expired.saturating_add(1);
        }
        let qualified = c.peers.len() >= min_outside;
        self.candidate_peers_expired = self.candidate_peers_expired.saturating_add(expired);
        if !qualified {
            return None;
        }
        let c = self.candidates.remove(&key)?;
        let learned = self.learning(now);
        let door = Door {
            first_seen: c.first_seen,
            last_seen: c.last_seen,
            peers: c.peers.iter().map(|(a, _)| *a).collect(),
            peers_at_least: false,
            bytes_from_outside: c.bytes_from_outside,
            bytes_to_outside: c.bytes_to_outside,
            flows_without_bytes: c.flows_without_bytes,
            learned,
        };
        let alert = (!learned && self.settings.alert_enabled()).then(|| self.alert_for(key, &door, now, net));
        if self.doors.len() >= self.settings.max_doors {
            self.evict_door();
        }
        self.doors.insert(key, door);
        if alert.is_some() {
            self.alerts = self.alerts.saturating_add(1);
        }
        alert
    }

    fn alert_for(&self, key: DoorKey, door: &Door, now: f64, net: &str) -> DoorAlert {
        DoorAlert {
            bytes_from_outside_since_first_seen: door.bytes_from_outside,
            bytes_to_outside_since_first_seen: door.bytes_to_outside,
            defense_flow_type: NEW_INBOUND_SERVICE,
            dst_network: net.to_owned(),
            dstip: key.inside.to_string(),
            dstport: key.port,
            first_seen: ms(door.first_seen),
            flows_without_bytes: door.flows_without_bytes,
            last_seen: ms(door.last_seen),
            observation: STABLE_PORT_OBSERVATION,
            observed_at: ms(now),
            outside_addresses: door.peers.iter().take(MAX_ALERT_PEERS).map(IpAddr::to_string).collect(),
            outside_count_in_window: door.peers.len(),
            proto: key.proto,
            proto_name: ip_protocol_name(key.proto),
            src_network: "external",
            srcip: door.peers.first().map(IpAddr::to_string).unwrap_or_default(),
            srcip_role: SRCIP_ROLE,
            window_secs: self.settings.window_secs,
        }
    }

    /// The door seen least recently goes. Work is linear in the door cap (at most
    /// [`MAX_MAX_DOORS`]) and happens only when a key qualifies into a full table; one door goes,
    /// so the learned baseline loses as little as possible.
    fn evict_door(&mut self) {
        let oldest = self
            .doors
            .iter()
            .min_by(|a, b| a.1.last_seen.total_cmp(&b.1.last_seen).then_with(|| a.0.cmp(b.0)))
            .map(|(k, _)| *k);
        if let Some(k) = oldest
            && self.doors.remove(&k).is_some()
        {
            self.door_evictions = self.door_evictions.saturating_add(1);
        }
    }

    /// Stale candidates (nothing within the window) go first, counted as expired. If less than an
    /// eighth of the table is then free, the least recently seen candidates go, counted as evicted,
    /// until an eighth is free: the next eighth of new keys need no such pass (amortised work).
    fn make_candidate_room(&mut self, now: f64) {
        let window = self.settings.window_secs as f64;
        let before = self.candidates.len();
        self.candidates.retain(|_, c| now - c.last_seen <= window && !ahead(c.last_seen, now, window));
        self.candidates_expired = self.candidates_expired.saturating_add(count(before.saturating_sub(self.candidates.len())));
        let cap = self.settings.max_candidates;
        let target = cap.saturating_sub((cap / 8).max(1));
        if self.candidates.len() <= target {
            return;
        }
        let n = self.candidates.len().saturating_sub(target);
        let mut keys: Vec<(f64, DoorKey)> = self.candidates.iter().map(|(k, c)| (c.last_seen, *k)).collect();
        keys.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, k) in keys.into_iter().take(n) {
            if self.candidates.remove(&k).is_some() {
                self.candidate_evictions = self.candidate_evictions.saturating_add(1);
            }
        }
    }

    /// Health facts at receipt time `now`.
    pub fn facts(&self, now: f64) -> DoorTableFacts {
        let until = self.started + self.settings.learn_secs as f64;
        DoorTableFacts {
            alert_enabled: self.settings.alert_enabled(),
            alerts_generated: self.alerts,
            doors_known: self.doors.len(),
            doors_learned: self.doors.values().filter(|d| d.learned).count(),
            doors_count_capped: self.doors.values().filter(|d| d.peers_at_least).count(),
            candidates: self.candidates.len(),
            door_evictions: self.door_evictions,
            doors_not_restored: self.doors_not_restored,
            candidate_evictions: self.candidate_evictions,
            candidates_expired: self.candidates_expired,
            candidate_peers_expired: self.candidate_peers_expired,
            flows_with_unretained_peer: self.flows_with_unretained_peer,
            flows_considered: self.flows_considered,
            learning: self.learning(now),
            learning_until_unix: if until.is_finite() && until > 0.0 { until as u64 } else { 0 },
        }
    }

    /// The table for its file: the learning start and every door, sorted by key.
    pub fn snapshot(&self) -> DoorState {
        let mut doors: Vec<(&DoorKey, &Door)> = self.doors.iter().collect();
        doors.sort_by(|a, b| a.0.cmp(b.0));
        DoorState { started: self.started, doors: doors.into_iter().map(|(k, d)| DoorRecord::of(k, d)).collect() }
    }

    /// Candidate keys held (for bound checks).
    pub fn candidates_held(&self) -> usize {
        self.candidates.len()
    }
}

/// One door in the door-table file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoorRecord {
    /// The inside address, canonical text.
    pub inside: String,
    /// IP protocol number.
    pub proto: u8,
    /// The inside port.
    pub port: u16,
    /// First record of the key, receipt time.
    pub first_seen: f64,
    /// Latest record, receipt time.
    pub last_seen: f64,
    /// Distinct outside addresses, in the order first seen (at most [`PEER_CAP`]).
    pub outside: Vec<String>,
    /// The outside list reached [`PEER_CAP`] and stopped.
    pub outside_at_least: bool,
    /// Bytes from outside addresses since `first_seen`, when any record carried a count.
    pub bytes_from_outside: Option<u64>,
    /// Bytes to outside addresses since `first_seen`, when any record carried a count.
    pub bytes_to_outside: Option<u64>,
    /// Records of this door that carried no byte count.
    pub flows_without_bytes: u64,
    /// Added during a learning period.
    pub learned: bool,
}

impl DoorRecord {
    fn of(k: &DoorKey, d: &Door) -> Self {
        DoorRecord {
            inside: k.inside.to_string(),
            proto: k.proto,
            port: k.port,
            first_seen: d.first_seen,
            last_seen: d.last_seen,
            outside: d.peers.iter().map(IpAddr::to_string).collect(),
            outside_at_least: d.peers_at_least,
            bytes_from_outside: d.bytes_from_outside,
            bytes_to_outside: d.bytes_to_outside,
            flows_without_bytes: d.flows_without_bytes,
            learned: d.learned,
        }
    }

    /// The record's key, when its values are usable.
    pub fn key(&self) -> Option<DoorKey> {
        let inside: IpAddr = self.inside.parse().ok()?;
        (inside.to_string() == self.inside && has_ports(self.proto) && self.port != 0)
            .then_some(DoorKey { inside, proto: self.proto, port: self.port })
    }

    fn valid(&self) -> bool {
        self.key().is_some()
            && self.first_seen.is_finite()
            && self.last_seen.is_finite()
            && self.first_seen <= self.last_seen
            && !self.outside.is_empty()
            && self.outside.len() <= PEER_CAP
            && self.outside.iter().all(|a| a.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == *a))
    }

    fn into_door(self) -> Option<(DoorKey, Door)> {
        let key = self.key()?;
        let peers = self.outside.iter().filter_map(|a| a.parse().ok()).collect();
        Some((
            key,
            Door {
                first_seen: self.first_seen,
                last_seen: self.last_seen,
                peers,
                peers_at_least: self.outside_at_least,
                bytes_from_outside: self.bytes_from_outside,
                bytes_to_outside: self.bytes_to_outside,
                flows_without_bytes: self.flows_without_bytes,
                learned: self.learned,
            },
        ))
    }
}

/// The door table as persisted.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoorState {
    /// Start of door learning, receipt time.
    pub started: f64,
    /// Doors, sorted by key.
    pub doors: Vec<DoorRecord>,
}

impl DoorState {
    /// Bounds and values a reader accepts: a finite start, at most [`MAX_MAX_DOORS`] doors, each
    /// usable, no key twice.
    pub fn accepts(&self) -> bool {
        if !self.started.is_finite() || self.doors.len() > MAX_MAX_DOORS || !self.doors.iter().all(DoorRecord::valid) {
            return false;
        }
        let mut keys: Vec<DoorKey> = self.doors.iter().filter_map(DoorRecord::key).collect();
        keys.sort_unstable();
        keys.windows(2).all(|w| w.first() != w.get(1))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DoorFileV1 {
    format: String,
    version: u32,
    saved_at_unix: u64,
    digest: String,
    table: DoorState,
}

/// The reader limits for a door-table file: enough for [`MAX_MAX_DOORS`] doors of [`PEER_CAP`]
/// addresses each, nothing more.
pub(crate) fn checkpoint_read_cap(max_doors: usize) -> u64 {
    MAX_DOOR_FILE_BYTES.min((max_doors as u64).saturating_add(1).saturating_mul(1_024))
}

fn door_file_limits(max_doors: usize, max_bytes: u64) -> spud_proto::strict::Limits {
    // A record is one object, its 11 member values and up to PEER_CAP list items (keys are not
    // counted as values); the envelope adds a few.
    let per_door = 12usize.saturating_add(PEER_CAP);
    spud_proto::strict::Limits {
        max_container_items: max_doors.max(PEER_CAP),
        max_total_values: max_doors.saturating_mul(per_door).saturating_add(16),
        max_string_bytes: 128,
        ..spud_proto::strict::Limits::with_max_bytes(max_bytes as usize)
    }
}

/// Read a door-table file's bytes: envelope, version, digest and values. Returns the save time and
/// the table. Pure: nothing is renamed or written (the summary tool uses this too).
pub fn parse_door_file(bytes: &[u8]) -> Result<(u64, DoorState), &'static str> {
    parse_door_file_with_cap(bytes, MAX_MAX_DOORS, MAX_DOOR_FILE_BYTES)
}

fn parse_door_file_with_cap(bytes: &[u8], max_doors: usize, max_bytes: u64) -> Result<(u64, DoorState), &'static str> {
    if bytes.is_empty() {
        return Err("doors_state_damaged");
    }
    let file: DoorFileV1 = spud_proto::from_slice(bytes, &door_file_limits(max_doors, max_bytes)).map_err(|_| "doors_state_damaged")?;
    if file.format != DOOR_FORMAT {
        return Err("doors_state_damaged");
    }
    if file.version != DOOR_VERSION {
        return Err("doors_state_unknown_version");
    }
    if file.table.doors.len() > max_doors {
        return Err("doors_state_beyond_configured_cap");
    }
    let body = spud_proto::canonical::to_vec_serialize(&file.table).map_err(|_| "doors_state_damaged")?;
    if sha256_hex(&body).as_str() != file.digest {
        return Err("doors_state_digest_mismatch");
    }
    if !file.table.accepts() {
        return Err("doors_state_invalid");
    }
    Ok((file.saved_at_unix, file.table))
}

/// Encode a door-table file. The table is moved in, so no second copy is held while encoding.
pub fn encode_door_file(table: DoorState, saved_at_unix: u64) -> Result<Vec<u8>, FlowError> {
    if table.doors.len() > MAX_MAX_DOORS {
        return Err(FlowError::Output("doors_state_too_large"));
    }
    let body = spud_proto::canonical::to_vec_serialize(&table).map_err(|_| FlowError::Encode("doors_state_encode_failed"))?;
    let digest = sha256_hex(&body).as_str().to_owned();
    drop(body);
    let file = DoorFileV1 { format: DOOR_FORMAT.to_owned(), version: DOOR_VERSION, saved_at_unix, digest, table };
    let bytes = serde_json::to_vec(&file).map_err(|_| FlowError::Encode("doors_state_encode_failed"))?;
    if bytes.len() as u64 > MAX_DOOR_FILE_BYTES {
        return Err(FlowError::Output("doors_state_too_large"));
    }
    Ok(bytes)
}

/// Write the door-table file atomically (`0600`). Returns its size. Runs on the optional outputs'
/// writer thread, never on the receive thread.
pub fn save_door_state(path: &Path, table: DoorState, saved_at_unix: u64) -> Result<u64, FlowError> {
    let bytes = encode_door_file(table, saved_at_unix)?;
    crate::paths::write_optional_atomic(path, &bytes).map_err(|_| FlowError::Output("doors_state_write_failed"))?;
    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

/// What loading the door-table file gave.
#[derive(Clone, Debug)]
pub struct DoorLoad {
    /// `none`, `loaded` or `rejected`, as for the detector state.
    pub loaded: StateLoaded,
    /// Fixed reason when refused.
    pub reject_reason: Option<&'static str>,
    /// A refused file could not be set aside (it stays under its name; saves to it will fail and
    /// be counted).
    pub quarantine_failed: bool,
    /// The table when loaded; when refused only as too old, its doors (the learning start is not
    /// used). Taken by [`start_state`], so no copy stays in memory after start.
    pub table: Option<DoorState>,
    /// The file's save time, when read.
    pub saved_at_unix: Option<u64>,
    /// The file's size, when read.
    pub bytes: Option<u64>,
}

impl DoorLoad {
    /// Nothing configured or no file present.
    pub fn fresh() -> Self {
        DoorLoad {
            loaded: StateLoaded::None,
            reject_reason: None,
            quarantine_failed: false,
            table: None,
            saved_at_unix: None,
            bytes: None,
        }
    }
}

/// Load the door-table file with the detector-state rules: owner-only, bounded, envelope and digest
/// checked, refused files set aside (`<name>.rejected.<secs>`), a file older than `max_age_secs`
/// refused but its doors kept. Anything present under the name (a dangling symbolic link included)
/// that cannot be read is refused, never taken as "no file".
pub fn load_door_state(path: &Path, max_age_secs: u64, now_unix: u64) -> DoorLoad {
    load_door_state_with_cap(path, max_age_secs, now_unix, MAX_MAX_DOORS, &|| true)
}

pub(crate) fn load_door_state_with_cap(path: &Path, max_age_secs: u64, now_unix: u64, max_doors: usize, allowed: &dyn Fn() -> bool) -> DoorLoad {
    let max_bytes = checkpoint_read_cap(max_doors);
    let rejected = |reason: &'static str, bytes: Option<u64>, saved: Option<u64>, table: Option<DoorState>| DoorLoad {
        loaded: StateLoaded::Rejected,
        reject_reason: Some(reason),
        quarantine_failed: !allowed() || crate::paths::quarantine_optional(path, now_unix).is_err(),
        table,
        saved_at_unix: saved,
        bytes,
    };
    use std::io::Read;
    let read = || {
        let file = crate::paths::open_optional_file(path, false)?;
        if file.metadata()?.len() > max_bytes {
            return Err(std::io::Error::other("door state exceeds configured cap"));
        }
        let mut bytes = Vec::new();
        file.take(max_bytes + 1).read_to_end(&mut bytes)?;
        Ok::<_, std::io::Error>(bytes)
    };
    let bytes = match read() {
        Ok(b) => b,
        Err(_) => {
            return match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => DoorLoad::fresh(),
                Ok(meta) if meta.len() > max_bytes => rejected("doors_state_beyond_configured_cap", Some(meta.len()), None, None),
                _ => rejected("doors_state_read_failed", None, None, None),
            };
        }
    };
    let size = Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    match parse_door_file_with_cap(&bytes, max_doors, max_bytes) {
        Err(reason) => rejected(reason, size, None, None),
        Ok((saved, table)) if now_unix.saturating_sub(saved) > max_age_secs => {
            rejected("doors_state_too_old", size, Some(saved), Some(table))
        }
        Ok((saved, table)) => DoorLoad {
            loaded: StateLoaded::Loaded,
            reject_reason: None,
            quarantine_failed: false,
            table: Some(table),
            saved_at_unix: Some(saved),
            bytes: size,
        },
    }
}

/// The table to start with after a load (the loaded table is taken out of `load`): a loaded file as
/// it is; after a refusal, a learning start that ends `bound_secs` after `now` (never later than the
/// normal period), keeping the doors of a file refused only for its age; otherwise `None` (a fresh
/// table with the normal period).
pub fn start_state(load: &mut DoorLoad, settings: &DoorSettings, now: f64, bound_secs: u64) -> Option<DoorState> {
    match load.loaded {
        StateLoaded::Loaded => load.table.take(),
        StateLoaded::None => None,
        StateLoaded::Rejected => {
            let learn = settings.learn_secs as f64;
            let bound = (bound_secs as f64).min(learn);
            let doors = load.table.take().map(|t| t.doors).unwrap_or_default();
            Some(DoorState { started: now - learn + bound, doors })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: f64 = 1_800_000_000.0;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Inside: 192.0.2.0/24 ("LAN") and 198.51.100.0/24 ("Servers"); everything else is outside.
    fn inside() -> InsideNets {
        InsideNets::new(&[("192.0.2.0/24".parse().unwrap(), "LAN".into()), ("198.51.100.0/24".parse().unwrap(), "Servers".into())])
    }

    fn settings(alert: bool) -> DoorSettings {
        DoorSettings { alert_file: alert.then(|| PathBuf::from("/doc/doors.jsonl")), learn_secs: 600, ..DoorSettings::default() }
    }

    fn rec(src: &str, sport: u16, dst: &str, dport: u16, proto: u8) -> DoorFlow {
        DoorFlow { src: ip(src), dst: ip(dst), src_port: sport, dst_port: dport, proto, bytes: Some(100) }
    }

    /// A table whose learning ended before `T0`.
    fn learned_table(alert: bool) -> DoorTable {
        DoorTable::new(settings(alert), T0 - 1_000.0, None)
    }

    #[test]
    fn replies_to_outbound_connections_never_make_a_door() {
        let mut t = learned_table(true);
        let n = inside();
        // One inside client opens 500 connections to 50 servers; each from a new reply port. Both
        // the request (inside to outside) and the reply (outside to inside) are recorded.
        for i in 0..500u16 {
            let server = format!("203.0.113.{}", i % 50 + 1);
            let port = 40_000 + i;
            assert!(t.observe(&rec("192.0.2.10", port, &server, 443, 6), T0 + f64::from(i), &n).is_none());
            assert!(t.observe(&rec(&server, 443, "192.0.2.10", port, 6), T0 + f64::from(i), &n).is_none());
        }
        let f = t.facts(T0 + 600.0);
        assert_eq!(f.doors_known, 0, "a reply port sees one outside address");
        assert_eq!(f.alerts_generated, 0);
        assert_eq!(f.flows_considered, 1_000);
    }

    /// A table saved while the clock was ahead: learning starts over now instead of staying silent
    /// until that time.
    #[test]
    fn a_learning_start_in_the_future_becomes_now() {
        let state = DoorState { started: T0 + 365.0 * 86_400.0, doors: Vec::new() };
        let t = DoorTable::new(settings(true), T0, Some(state));
        assert!(t.facts(T0 + 599.0).learning);
        let after = t.facts(T0 + 601.0);
        assert!(!after.learning, "{after:?}");
        assert_eq!(after.learning_until_unix, T0 as u64 + 600);
    }

    /// The clock ran a year ahead, then was set right. What was seen meanwhile must not keep a
    /// service opened now from being reported for that year.
    #[test]
    fn a_clock_step_back_does_not_hide_new_doors_until_the_clock_catches_up() {
        let n = inside();
        let ahead = T0 + 365.0 * 86_400.0;
        // Started while the clock was ahead: learning ends at its normal length from the right time.
        let mut t = DoorTable::new(settings(true), ahead, None);
        assert!(t.observe(&rec("203.0.113.1", 1_000, "192.0.2.30", 51_820, 17), ahead, &n).is_none());
        assert!(t.observe(&rec("203.0.113.1", 1_000, "192.0.2.30", 51_820, 17), T0, &n).is_none());
        let late = T0 + 700.0;
        let alerts: Vec<_> = (1..=3)
            .filter_map(|i| {
                let flow = rec(&format!("203.0.113.{i}"), 1_000, "192.0.2.30", 51_820, 17);
                t.observe(&flow, late + f64::from(i), &n)
            })
            .collect();
        assert_eq!(alerts.len(), 1, "{:?}", t.facts(late));
        assert_eq!((alerts[0].first_seen, alerts[0].outside_count_in_window), (T0, 3));

        // A known door is seen now, not in a year: it is not the last one a full table gives up.
        let mut t = learned_table(true);
        for i in 1..=3 {
            t.observe(&rec(&format!("203.0.113.{i}"), 1_000, "192.0.2.30", 51_820, 17), ahead, &n);
        }
        t.observe(&rec("203.0.113.1", 1_000, "192.0.2.30", 51_820, 17), T0, &n);
        let saved = t.snapshot();
        // Nor does it spoil the state file, which would lose every door at the next start.
        let file = encode_door_file(saved.clone(), T0 as u64).unwrap();
        assert_eq!(parse_door_file(&file), Ok((T0 as u64, saved.clone())));
        assert!(saved.accepts());
        assert_eq!((saved.doors[0].first_seen, saved.doors[0].last_seen), (T0, T0));

        // A full candidate table gives up the marks of the clock that was ahead, not the present.
        let mut t = learned_table(true);
        let cap = t.settings.max_candidates as u16;
        for p in 0..cap {
            t.observe(&rec("203.0.113.1", 1_000, "192.0.2.30", 1_000 + p, 17), ahead, &n);
        }
        for p in 0..2 {
            t.observe(&rec("203.0.113.1", 1_000, "192.0.2.31", 1_000 + p, 17), T0, &n);
        }
        assert_eq!((t.candidates_held(), t.candidate_evictions), (2, 0));
    }

    /// The two synthetic comparisons the single threshold is judged by: a real service on a high
    /// port qualifies; an ordinary client that reuses one source port for several servers qualifies
    /// too (a known look-alike, documented, not hidden by a port range); the same client with
    /// changing source ports does not.
    #[test]
    fn a_high_port_service_and_a_reused_client_port_are_both_stable_port_observations() {
        let n = inside();
        let mut service = learned_table(true);
        let mut alerts = Vec::new();
        for (i, peer) in ["203.0.113.21", "203.0.113.22", "2001:db8::23"].iter().enumerate() {
            // UDP to a high inside port, each peer from its own changing port, and the replies
            let now = T0 + 30.0 * i as f64;
            alerts.extend(service.observe(&rec(peer, 33_000 + i as u16, "192.0.2.30", 51_820, 17), now, &n));
            alerts.extend(service.observe(&rec("192.0.2.30", 51_820, peer, 33_000 + i as u16, 17), now + 0.5, &n));
        }
        assert_eq!(alerts.len(), 1, "a real high-port service qualifies");
        assert_eq!((alerts[0].dstport, alerts[0].proto_name), (51_820, Some("UDP")));

        let mut client = learned_table(true);
        let mut lookalike = Vec::new();
        for (i, server) in ["203.0.113.31", "203.0.113.32", "203.0.113.33"].iter().enumerate() {
            // an inside client that always uses source port 123 toward three outside servers
            let now = T0 + 60.0 * i as f64;
            lookalike.extend(client.observe(&rec("192.0.2.31", 123, server, 123, 17), now, &n));
            lookalike.extend(client.observe(&rec(server, 123, "192.0.2.31", 123, 17), now + 0.1, &n));
        }
        assert_eq!(lookalike.len(), 1, "a reused client port is indistinguishable here: a look-alike");
        assert_eq!(lookalike[0].observation, STABLE_PORT_OBSERVATION);
        assert_eq!(lookalike[0].srcip_role, SRCIP_ROLE);

        let mut changing = learned_table(true);
        for (i, server) in ["203.0.113.31", "203.0.113.32", "203.0.113.33"].iter().enumerate() {
            let now = T0 + 60.0 * i as f64;
            let port = 41_000 + i as u16;
            assert!(changing.observe(&rec("192.0.2.31", port, server, 123, 17), now, &n).is_none());
            assert!(changing.observe(&rec(server, 123, "192.0.2.31", port, 17), now + 0.1, &n).is_none());
        }
        assert_eq!(changing.facts(T0).doors_known, 0);
    }

    #[test]
    fn a_stable_port_reached_by_several_outside_addresses_is_a_door_and_alerts_once() {
        let mut t = learned_table(true);
        let n = inside();
        let mut alerts = Vec::new();
        for (i, peer) in ["203.0.113.5", "203.0.113.6", "2001:db8::7", "203.0.113.8"].iter().enumerate() {
            let now = T0 + 10.0 * i as f64;
            alerts.extend(t.observe(&rec(peer, 50_000 + i as u16, "192.0.2.20", 25_565, 6), now, &n));
            // the service's replies count too (inside port = source port)
            alerts.extend(t.observe(&rec("192.0.2.20", 25_565, peer, 50_000 + i as u16, 6), now + 1.0, &n));
        }
        assert_eq!(alerts.len(), 1, "one alert, at the third distinct outside address");
        let a = &alerts[0];
        assert_eq!(a.defense_flow_type, NEW_INBOUND_SERVICE);
        assert_eq!((a.dstip.as_str(), a.dstport, a.proto, a.proto_name), ("192.0.2.20", 25_565, 6, Some("TCP")));
        assert_eq!(a.dst_network, "LAN");
        assert_eq!((a.outside_count_in_window, a.window_secs), (3, 3_600));
        assert_eq!(a.outside_addresses, ["203.0.113.5", "203.0.113.6", "2001:db8::7"]);
        assert_eq!((a.srcip.as_str(), a.srcip_role), ("203.0.113.5", SRCIP_ROLE));
        assert_eq!(a.src_network, "external");
        assert_eq!(a.bytes_from_outside_since_first_seen, Some(300));
        assert_eq!(a.bytes_to_outside_since_first_seen, Some(200));
        assert_eq!((a.first_seen, a.observed_at), (T0, T0 + 20.0));
        let line = String::from_utf8(a.to_json_line().unwrap()).unwrap();
        assert!(line.starts_with(
            "{\"bytes_from_outside_since_first_seen\":300,\"bytes_to_outside_since_first_seen\":200,\"defense_flow_type\":\"new_inbound_service\""
        ));
        assert!(line.contains("\"proto\":6,\"proto_name\":\"TCP\""), "the protocol name is in the written line");
        assert!(line.ends_with(
            "\"srcip\":\"203.0.113.5\",\"srcip_role\":\"representative_outside_peer_not_initiator\",\"window_secs\":3600}\n"
        ));
        let f = t.facts(T0 + 100.0);
        assert_eq!((f.doors_known, f.doors_learned, f.alerts_generated, f.candidates), (1, 0, 1, 0));
        // a protocol without a standard name in the table carries none in the line
        let mut odd = learned_table(true);
        let mut lines = Vec::new();
        for peer in ["203.0.113.5", "203.0.113.6", "203.0.113.7"] {
            lines.extend(odd.observe(&rec(peer, 9, "192.0.2.20", 4_000, 33), T0, &n));
        }
        let text = String::from_utf8(lines[0].to_json_line().unwrap()).unwrap();
        assert!(text.contains("\"proto\":33,\"proto_name\":\"DCCP\""));
        assert_eq!(ip_protocol_name(136), Some("UDPLite"));
        assert_eq!(ip_protocol_name(253), None);
    }

    #[test]
    fn addresses_spread_wider_than_the_window_do_not_make_a_door_in_either_order() {
        let n = inside();
        let mut t = learned_table(true);
        for i in 0..5 {
            let now = T0 + 4_000.0 * f64::from(i); // further apart than the one-hour window
            let peer = format!("203.0.113.{}", i + 1);
            assert!(t.observe(&rec(&peer, 1_000, "192.0.2.30", 51_820, 17), now, &n).is_none());
        }
        assert_eq!(t.facts(T0).doors_known, 0);
        assert_eq!(t.facts(T0).candidate_peers_expired, 4, "each dropped address is counted");
        // reordered: the newest record first, then two records older than its window
        let mut r = learned_table(true);
        assert!(r.observe(&rec("203.0.113.1", 1_000, "192.0.2.30", 51_820, 17), T0 + 10_000.0, &n).is_none());
        assert!(r.observe(&rec("203.0.113.2", 1_000, "192.0.2.30", 51_820, 17), T0, &n).is_none());
        assert!(r.observe(&rec("203.0.113.3", 1_000, "192.0.2.30", 51_820, 17), T0 + 1.0, &n).is_none());
        assert_eq!(r.facts(T0).doors_known, 0, "old records never join a newer window");
        assert_eq!(r.facts(T0).candidate_peers_expired, 2);
    }

    #[test]
    fn doors_seen_while_learning_are_learned_silently_and_the_alert_setting_is_honoured() {
        let n = inside();
        let mut t = DoorTable::new(settings(true), T0, None);
        for (i, peer) in ["203.0.113.1", "203.0.113.2", "203.0.113.3"].iter().enumerate() {
            assert!(t.observe(&rec(peer, 9, "192.0.2.40", 443, 6), T0 + i as f64, &n).is_none());
        }
        let f = t.facts(T0 + 10.0);
        assert!(f.learning);
        assert_eq!((f.doors_known, f.doors_learned, f.alerts_generated), (1, 1, 0));
        // after learning, a known door stays quiet
        assert!(t.observe(&rec("203.0.113.9", 9, "192.0.2.40", 443, 6), T0 + 700.0, &n).is_none());
        // the same new door with the alert off: added, counted, no alert
        let mut quiet = learned_table(false);
        for (i, peer) in ["203.0.113.1", "203.0.113.2", "203.0.113.3"].iter().enumerate() {
            assert!(quiet.observe(&rec(peer, 9, "192.0.2.41", 443, 6), T0 + i as f64, &n).is_none());
        }
        assert_eq!((quiet.facts(T0).doors_known, quiet.facts(T0).alerts_generated), (1, 0));
    }

    #[test]
    fn inside_to_inside_outside_to_outside_multicast_and_portless_records_are_ignored() {
        let n = inside();
        let mut t = learned_table(true);
        // The multicast and link-local addresses are built from their protocol-defined blocks
        // (RFC 5771 and RFC 3927), not taken from any site.
        let multicast = std::net::Ipv4Addr::from(0xE000_0000u32 | 0xFB);
        let link_local = std::net::Ipv4Addr::from(0xA9FE_0000u32 | 0x0101);
        for i in 1..=5u8 {
            let now = T0 + f64::from(i);
            let peer = format!("203.0.113.{i}");
            assert!(t.observe(&rec(&format!("192.0.2.{i}"), 1, "198.51.100.9", 22, 6), now, &n).is_none());
            assert!(t.observe(&rec(&peer, 1, "203.0.113.200", 22, 6), now, &n).is_none());
            assert!(t.observe(&rec("192.0.2.9", 5_353, &multicast.to_string(), 5_353, 17), now, &n).is_none());
            assert!(t.observe(&rec(&link_local.to_string(), 7, "192.0.2.9", 80, 6), now, &n).is_none());
            assert!(t.observe(&rec(&peer, 0, "192.0.2.9", 0, 47), now, &n).is_none());
        }
        let f = t.facts(T0);
        assert_eq!((f.doors_known, f.candidates, f.flows_considered), (0, 0, 0));
    }

    #[test]
    fn caps_hold_and_every_overflow_is_counted() {
        let n = inside();
        let s = DoorSettings { learn_secs: 0, max_doors: 2, max_candidates: 16, ..settings(true) };
        let mut t = DoorTable::new(s, T0, None);
        // 40 reply-like keys, one outside address each, all within the window: the candidate table
        // stays at its cap; each pass frees two (an eighth), the least recently seen, counted.
        for i in 0..40u16 {
            t.observe(&rec("203.0.113.1", 443, "192.0.2.50", 30_000 + i, 6), T0 + f64::from(i), &n);
            assert!(t.candidates_held() <= 16);
        }
        let f = t.facts(T0);
        assert_eq!((f.candidate_evictions, f.candidates_expired, f.candidates), (24, 0, 16));
        // stale candidates are expired, counted separately from evictions
        t.observe(&rec("203.0.113.1", 443, "192.0.2.50", 31_000, 6), T0 + 10_000.0, &n);
        let f = t.facts(T0);
        assert_eq!((f.candidate_evictions, f.candidates_expired, f.candidates), (24, 16, 1));
        // three doors into a table of two: the least recently seen door goes, counted
        for port in [1_001u16, 1_002, 1_003] {
            for (i, peer) in ["203.0.113.11", "203.0.113.12", "203.0.113.13"].iter().enumerate() {
                t.observe(&rec(peer, 7, "192.0.2.60", port, 6), T0 + 10_100.0 + f64::from(port) + i as f64, &n);
            }
        }
        let f = t.facts(T0 + 12_000.0);
        assert_eq!((f.doors_known, f.door_evictions, f.alerts_generated), (2, 1, 3));
        // a door's outside-address list saturates at the cap and says so; each later record of an
        // address not kept is counted
        for i in 0..40u8 {
            t.observe(&rec(&format!("203.0.113.{}", 100 + i), 7, "192.0.2.60", 1_003, 6), T0 + 13_000.0, &n);
        }
        let snap = t.snapshot();
        let d = snap.doors.iter().find(|d| d.port == 1_003).unwrap();
        assert_eq!((d.outside.len(), d.outside_at_least), (PEER_CAP, true));
        let f = t.facts(T0 + 13_000.0);
        assert_eq!(f.doors_count_capped, 1);
        assert_eq!(f.flows_with_unretained_peer, 40 + 3 - PEER_CAP as u64);
    }

    #[test]
    fn the_file_round_trips_and_a_refused_file_gives_bounded_silent_relearning() {
        let n = inside();
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let path = dir.path().join("doors.json");
        let mut t = learned_table(true);
        for (i, peer) in ["203.0.113.1", "203.0.113.2", "203.0.113.3"].iter().enumerate() {
            t.observe(&rec(peer, 9, "192.0.2.70", 8_443, 6), T0 + i as f64, &n);
        }
        let snap = t.snapshot();
        save_door_state(&path, snap.clone(), 1_800_000_100).unwrap();
        let mut load = load_door_state(&path, 3_600, 1_800_000_200);
        assert_eq!((load.loaded, load.reject_reason), (StateLoaded::Loaded, None));
        assert_eq!(load.table.as_ref(), Some(&snap));
        // the restored table knows the door: no alert for it again; the load keeps no copy
        let start = start_state(&mut load, &settings(true), T0 + 50.0, 300);
        assert!(load.table.is_none(), "the loaded table is moved, not copied");
        let mut back = DoorTable::new(settings(true), T0 + 50.0, start);
        assert!(back.observe(&rec("203.0.113.4", 9, "192.0.2.70", 8_443, 6), T0 + 60.0, &n).is_none());
        assert_eq!(back.facts(T0 + 60.0).doors_known, 1);
        // a lowered cap restores what fits and counts the rest
        let small = DoorSettings { max_doors: 1, ..settings(true) };
        let two = DoorState { started: T0, doors: vec![snap.doors[0].clone(), DoorRecord { port: 9_000, ..snap.doors[0].clone() }] };
        let f = DoorTable::new(small, T0, Some(two)).facts(T0);
        assert_eq!((f.doors_known, f.doors_not_restored, f.door_evictions), (1, 1, 0));

        // a damaged file is set aside; learning restarts silently for at most the bound
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"port\":8443"));
        // the port in the body no longer matches the digest
        std::fs::write(&path, text.replace("\"port\":8443", "\"port\":9443")).unwrap();
        let mut load = load_door_state(&path, 3_600, 1_800_000_200);
        assert_eq!(load.loaded, StateLoaded::Rejected);
        assert!(load.reject_reason.is_some());
        assert!(!load.quarantine_failed);
        assert!(!path.exists(), "set aside");
        let now = T0 + 5_000.0;
        let start = start_state(&mut load, &settings(true), now, 300).unwrap();
        assert!(start.doors.is_empty());
        let mut fresh = DoorTable::new(settings(true), now, Some(start));
        assert!(fresh.facts(now).learning);
        assert!(!fresh.facts(now + 301.0).learning, "the relearning is bounded");
        for (i, peer) in ["203.0.113.1", "203.0.113.2", "203.0.113.3"].iter().enumerate() {
            assert!(fresh.observe(&rec(peer, 9, "192.0.2.80", 443, 6), now + i as f64, &n).is_none(), "silent");
        }
        assert_eq!(fresh.facts(now).doors_learned, 1);

        // an old file is refused but keeps its doors
        save_door_state(&path, snap.clone(), 1_800_000_000).unwrap();
        let mut load = load_door_state(&path, 3_600, 1_800_000_000 + 7_200);
        assert_eq!((load.loaded, load.reject_reason), (StateLoaded::Rejected, Some("doors_state_too_old")));
        assert_eq!(start_state(&mut load, &settings(true), now, 300).unwrap().doors, snap.doors);

        assert!(std::fs::symlink_metadata(&path).is_err(), "the refused file was set aside");

        // a dangling symbolic link under the name is refused (never "no file") and set aside
        std::os::unix::fs::symlink(dir.path().join("missing-target"), &path).unwrap();
        let load = load_door_state(&path, 3_600, 1_800_000_300);
        assert_eq!((load.loaded, load.reject_reason), (StateLoaded::Rejected, Some("doors_state_read_failed")));
        assert!(std::fs::symlink_metadata(&path).is_err(), "the link was moved aside");
        // a missing file is a fresh start
        assert_eq!(load_door_state(&path, 3_600, 1_800_000_300).loaded, StateLoaded::None);
    }

    /// The largest table the settings allow, with the longest address text and the largest numbers,
    /// is written within the file limit and read back under the reader's own limits.
    #[test]
    fn the_largest_table_fits_the_file_and_the_reader() {
        let peer = |i: usize, j: usize| format!("2001:db8:ffff:ffff:ffff:ffff:{:x}:{:x}", 0x1000 + i % 0xefff, 0x1000 + j);
        let doors: Vec<DoorRecord> = (0..MAX_MAX_DOORS)
            .map(|i| DoorRecord {
                inside: format!("2001:db8:eeee:eeee:eeee:eeee:{:x}:{:x}", 0x1000 + i / 0x1000, 0x1000 + i % 0x1000),
                proto: 132,
                port: 65_535,
                first_seen: 1_799_999_999.123_456_7,
                last_seen: 1_899_999_999.987_654_3,
                outside: (0..PEER_CAP).map(|j| peer(i, j)).collect(),
                outside_at_least: true,
                bytes_from_outside: Some(u64::MAX),
                bytes_to_outside: Some(u64::MAX),
                flows_without_bytes: u64::MAX,
                learned: false,
            })
            .collect();
        let mut state = DoorState { started: 1_799_999_999.123_456_7, doors };
        state.doors.sort_by_key(DoorRecord::key);
        assert!(state.accepts());
        let bytes = encode_door_file(state, u64::MAX).unwrap();
        assert!(bytes.len() as u64 <= MAX_DOOR_FILE_BYTES, "{} bytes", bytes.len());
        let (_, back) = parse_door_file(&bytes).unwrap();
        assert_eq!(back.doors.len(), MAX_MAX_DOORS);
        // the memory bound: the defaults are small, the largest door cap fits with default
        // candidates, and the largest of everything together is refused
        assert!(DoorSettings::default().memory_bound_bytes() < 2 * 1024 * 1024, "{}", DoorSettings::default().memory_bound_bytes());
        let doors_max = DoorSettings { max_doors: MAX_MAX_DOORS, ..DoorSettings::default() };
        assert!(doors_max.validate().is_ok(), "{}", doors_max.memory_bound_bytes());
        let all_max = DoorSettings {
            max_doors: MAX_MAX_DOORS,
            max_candidates: MAX_MAX_DOOR_CANDIDATES,
            min_outside_addresses: PEER_CAP,
            ..DoorSettings::default()
        };
        assert_eq!(all_max.validate().unwrap_err().code(), "doors_memory_bound_exceeded");
    }

    #[test]
    fn settings_are_checked() {
        assert!(DoorSettings::default().validate().is_ok());
        assert!(!DoorSettings::default().alert_enabled(), "the alert is off by default");
        let bad = |f: &dyn Fn(&mut DoorSettings)| {
            let mut s = DoorSettings::default();
            f(&mut s);
            s.validate().unwrap_err().code()
        };
        assert_eq!(bad(&|s| s.min_outside_addresses = 1), "doors_min_outside_out_of_range");
        assert_eq!(bad(&|s| s.min_outside_addresses = PEER_CAP + 1), "doors_min_outside_out_of_range");
        assert_eq!(bad(&|s| s.window_secs = 59), "doors_window_out_of_range");
        assert_eq!(bad(&|s| s.learn_secs = MAX_DOOR_LEARN_SECS + 1), "doors_learn_out_of_range");
        assert_eq!(bad(&|s| s.max_doors = 0), "doors_cap_out_of_range");
        assert_eq!(bad(&|s| s.max_doors = MAX_MAX_DOORS + 1), "doors_cap_out_of_range");
        assert_eq!(bad(&|s| s.max_candidates = 0), "doors_candidate_cap_out_of_range");
        assert_eq!(bad(&|s| s.state = Some("doors.json".into())), "doors_path_invalid");
        assert_eq!(bad(&|s| s.alert_file = Some("alerts.jsonl".into())), "doors_path_invalid");
    }
}
