//! The daily network summary: one JSON document for a stated period, built file-only from the
//! conversation summary ([`crate::conversation`]) and, optionally, the collector's alert file, the
//! door table ([`crate::doors`]) and a file of gateway events.
//!
//! Rules:
//! - **Only checked blocks count.** The summary file holds one block per slot: pair lines, an
//!   optional overflow line and a trailer. A block counts only when its trailer closes it and agrees
//!   with what was read (pair lines, flows, folded flows, key cap) and no unreadable line was inside
//!   it. A block cut short (by a start line, another slot's line or the end of the file), one that
//!   disagrees with its trailer, one with an unreadable line, and one repeating a slot its writer
//!   already closed are counted by kind and add nothing else.
//! - **Coverage first.** A complete slot has one identified, checked block without gaps or folded
//!   keys and a later witness from the same version 3 writer. Replays add no traffic. Historical
//!   version 2 trailers retain their checked counts as partial coverage. A slot with no checked block has
//!   **no verified coverage**: the collector was not running, its file rotated past the slot, a
//!   write failed or was cut, or a clock step moved the slot. It never means quiet. A slot written
//!   by two writers (a restart inside the slot) is counted from both blocks, each holding what its
//!   writer saw, and is partial.
//! - **The configured slot length.** The collector's slot length is given; blocks of another
//!   length are counted and left out.
//! - **Inside to inside.** Pairs between two inside networks are reported, and every pair not seen is
//!   named `not_covered` (the gateway cannot see it), `no_retained_pair_evidence` (it could, and
//!   the checked blocks contained no pair record), `no_verified_coverage` (no slot of the period
//!   has verified coverage) or `unknown_coverage` (no gateway topology is configured), from
//!   [`crate::vantage`].
//! - **Exact, never scaled.** Byte sums are exact unsigned integers as exported. Lines that state
//!   sampling, lines that state none and lines with mixed facts are summed apart; folded flows carry
//!   no sampling facts and are summed in their own place. A sum that would pass the largest value
//!   stops there and says so.
//! - **Bounded.** The caller pins each file's length; lines are streamed; every table has a cap,
//!   and every cap that was reached is named in the document.
//! - **Addresses only.** No name or address is looked up. With local MaxMind DB files configured
//!   ([`Builder::enable_geo`]), outside addresses are given a country and an ASN from those files
//!   only (`geo_summary`); special-purpose and inside addresses are never given one.
//! - **Device profiles, optional.** With a profile engine ([`Builder::enable_profiles`]), every
//!   inside device's personality card and the day's deviations are added
//!   (`device_profiles`, `device_deviations`; see [`crate::device_profile`]). Without either
//!   option the document is unchanged, byte for byte.
//! - **Inside sweeps, when there were any.** Established devices that reached many new inside
//!   addresses or management services in an hour are told in plain words under `lateral_sweeps`
//!   (a short, capped list; see [`crate::device_profile::sweeps`]). A day without one has no such
//!   member, and nothing else of the document changes.
//! - **Doors from the files.** Summary lines carry the destination port only. A door here is an
//!   inside address, protocol and port reached from at least `door_min_outside` distinct outside
//!   addresses whose slots lie within `door_window_secs` of each other (outside-to-inside lines
//!   only; the reply direction carries no inside port). See [`crate::doors`] for what a door does
//!   and does not mean.
//!
//! Nothing here opens a socket, reads a clock or takes an action; the binary
//! `spud-network-summary` reads the files and writes the document.

use crate::conversation::{
    BlockIdentity, Gaps, MAX_MAX_KEYS_PER_SLOT, MAX_SLOT_SECS, MIN_SLOT_SECS, PairLine, SamplingFact, SlotCounts, SlotFinality, SlotLine, StartLine,
    SummaryLine, parse_summary_line,
};
use spud_proto::digest::{Sha256Hasher, Sha256Hex};
use crate::device_profile::sweeps::{LateralSweeps, MAX_LISTED_SWEEPS};
use crate::device_profile::{DeviceProfilesFacts, DeviationAlert, NewSiteCountry, PairObs, ProfileEngine, ProfileState};
use crate::doors::{DoorKey, DoorState, PEER_CAP, has_ports};
use crate::geoip::{CountryCode, Geo, GeoInfo, GeoStatus, Lookup};
use crate::model::{ScopedRate, ip_protocol_name, normalize_ip};
use crate::site::FlowSite;
use crate::vantage::{Coverage, GatewayVantage};
use ipnet::IpNet;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead};
use std::net::IpAddr;

/// The `schema` value of the document.
pub const NETWORK_SUMMARY_SCHEMA: &str = "spudguard.network_summary/v1";
/// Default length of every top list.
pub const DEFAULT_TOP: usize = 20;
/// Longest accepted top list.
pub const MAX_TOP: usize = 1_000;
/// Longest accepted period, seconds (31 days).
pub const MAX_PERIOD_SECS: u64 = 31 * 86_400;
/// Largest input file read, bytes (the largest summary file the collector can be set to keep).
pub const MAX_INPUT_FILE_BYTES: u64 = crate::output::MAX_MAX_RECORD_FILE_BYTES;
/// Largest encoded document, including the newline. Shared with the case reader
/// and equal to the console's limit for a daily summary.
pub const MAX_SUMMARY_BYTES: usize = 8 * 1024 * 1024;
/// Inside devices tracked.
pub const MAX_DEVICES: usize = 65_536;
/// Candidate door keys tracked.
pub const MAX_DOOR_KEYS: usize = 65_536;
/// Doors listed (and summed in the second pass).
pub const MAX_LISTED_DOORS: usize = 500;
/// Doors of the door-table file listed.
pub const MAX_TABLE_DOORS_LISTED: usize = 500;
/// Inside-to-outside address pairs tracked for the upload list.
pub const MAX_UPLOAD_PAIRS: usize = 131_072;
/// Ranges without verified coverage listed.
pub const MAX_MISSING_RANGES: usize = 200;
/// Inside network pairs listed (seen, and not seen).
pub const MAX_NETWORK_PAIRS: usize = 1_024;
/// Longest alert line read (the detector's own line limit).
pub const MAX_ALERT_LINE_BYTES: usize = 65_536;
/// Longest gateway-event line read.
pub const MAX_GATEWAY_LINE_BYTES: usize = 8_192;
/// Alert groups (kind and network) kept.
pub const MAX_ALERT_GROUPS: usize = 1_024;
/// Gateway categories kept.
pub const MAX_CATEGORIES: usize = 256;
/// Intrusion signatures kept.
pub const MAX_SIGNATURES: usize = 1_024;
/// Block groups kept.
pub const MAX_BLOCK_GROUPS: usize = 4_096;
/// Sign-in sources kept.
pub const MAX_SIGNIN_SOURCES: usize = 1_024;
/// Longest text value taken from an alert or gateway-event line, in bytes.
pub const MAX_TEXT_BYTES: usize = 200;
/// Addresses listed per signature.
pub const MAX_LISTED_ADDRESSES: usize = 5;

const DAY_SECS: u64 = 86_400;

fn bump(n: &mut u64) {
    *n = n.saturating_add(1);
}

/// The period a document covers, `[from_unix, to_unix)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Period {
    /// First second, inclusive.
    pub from_unix: u64,
    /// End, exclusive.
    pub to_unix: u64,
}

impl Period {
    /// The last whole day (UTC) before `now_unix`.
    pub fn last_whole_day(now_unix: u64) -> Period {
        let to = now_unix - now_unix % DAY_SECS;
        Period { from_unix: to.saturating_sub(DAY_SECS), to_unix: to }
    }

    /// A stated period: non-empty, at most [`MAX_PERIOD_SECS`], both ends whole minutes (each must
    /// also be a whole slot of the summary, which the builder checks against the slot length).
    pub fn new(from_unix: u64, to_unix: u64) -> Result<Period, &'static str> {
        if to_unix <= from_unix || to_unix - from_unix > MAX_PERIOD_SECS {
            return Err("network_summary_period_invalid");
        }
        if !from_unix.is_multiple_of(60) || !to_unix.is_multiple_of(60) {
            return Err("network_summary_period_not_whole_slots");
        }
        Ok(Period { from_unix, to_unix })
    }

    fn contains(&self, t: u64) -> bool {
        (self.from_unix..self.to_unix).contains(&t)
    }

    fn contains_f(&self, t: f64) -> bool {
        t.is_finite() && t >= self.from_unix as f64 && t < self.to_unix as f64
    }
}

/// What the builder is asked for.
#[derive(Clone, Debug)]
pub struct Options {
    /// The period.
    pub period: Period,
    /// Length of every top list (`1..=1000`).
    pub top: usize,
    /// Distinct outside addresses that make a door (`2..=16`).
    pub door_min_outside: usize,
    /// Window for those addresses, seconds.
    pub door_window_secs: u64,
    /// The collector's slot length (its configuration). Blocks of another length are counted and
    /// left out.
    pub slot_secs: u64,
}

impl Options {
    /// Defaults for a period: top 20, the door defaults of [`crate::doors`], five-minute slots.
    pub fn new(period: Period) -> Self {
        Options {
            period,
            top: DEFAULT_TOP,
            door_min_outside: crate::doors::DEFAULT_MIN_OUTSIDE_ADDRESSES,
            door_window_secs: crate::doors::DEFAULT_DOOR_WINDOW_SECS,
            slot_secs: crate::conversation::DEFAULT_SLOT_SECS,
        }
    }

    fn check(&self) -> Result<(), &'static str> {
        if !(1..=MAX_TOP).contains(&self.top) {
            return Err("network_summary_top_out_of_range");
        }
        if !(2..=PEER_CAP).contains(&self.door_min_outside) {
            return Err("network_summary_door_rule_out_of_range");
        }
        if !(crate::doors::MIN_DOOR_WINDOW_SECS..=crate::doors::MAX_DOOR_WINDOW_SECS).contains(&self.door_window_secs) {
            return Err("network_summary_door_rule_out_of_range");
        }
        let s = self.slot_secs;
        if !(MIN_SLOT_SECS..=MAX_SLOT_SECS).contains(&s) || !DAY_SECS.is_multiple_of(s) {
            return Err("network_summary_slot_secs_invalid");
        }
        // Period has public fields. Validate the span before counting or walking slots,
        // including when the clock has not yet seen one complete UTC day.
        Period::new(self.period.from_unix, self.period.to_unix)?;
        if !self.period.from_unix.is_multiple_of(s) || !self.period.to_unix.is_multiple_of(s) {
            return Err("network_summary_period_not_whole_slots");
        }
        Ok(())
    }
}

/// Byte and flow sums of pair lines, never scaled. `bytes_no_sampling_stated` comes from lines whose
/// flows stated no sampling (the exporter may still sample without saying so), `bytes_sampled` from
/// lines that stated a 1-in-N rate (or conflicting rates), `bytes_sampling_mixed` from lines whose
/// flows disagreed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Traffic {
    /// Flow records.
    pub flows: u64,
    /// Bytes from lines that stated no sampling.
    pub bytes_no_sampling_stated: u64,
    /// Bytes from lines that stated sampling.
    pub bytes_sampled: u64,
    /// Bytes from lines with mixed sampling facts.
    pub bytes_sampling_mixed: u64,
    /// Flows that carried no byte count (they add nothing above).
    pub flows_without_bytes: u64,
    /// A sum here reached the largest value and stopped there (or a line said its own sum did):
    /// every field of this object is then a lower bound.
    pub saturated: bool,
}

/// Sums of folded flows (the key cap of their slot was reached). They carry no key and no sampling
/// facts, so they are in no per-network figure and their bytes are of unknown sampling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Folded {
    /// Flow records.
    pub flows: u64,
    /// Bytes; whether the exporter sampled them is unknown.
    pub bytes_sampling_unknown: u64,
    /// Flows that carried no byte count.
    pub flows_without_bytes: u64,
    /// A sum reached the largest value and stopped there.
    pub saturated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sampling {
    None,
    Sampled,
    Mixed,
}

fn sampling_class(f: &SamplingFact) -> Sampling {
    match f {
        SamplingFact::Mixed => Sampling::Mixed,
        SamplingFact::Uniform(m) => {
            let scoped = matches!(m.scoped, ScopedRate::OneIn(n) if n >= 2) || m.scoped == ScopedRate::Ambiguous;
            if scoped || m.compat_rate >= 2 { Sampling::Sampled } else { Sampling::None }
        }
    }
}

fn sat(a: &mut u64, b: u64, flag: &mut bool) {
    match a.checked_add(b) {
        Some(v) => *a = v,
        None => {
            *a = u64::MAX;
            *flag = true;
        }
    }
}

impl Traffic {
    fn add(&mut self, c: &SlotCounts, s: Sampling) {
        let mut flag = c.counter_saturated;
        sat(&mut self.flows, c.flows, &mut flag);
        sat(&mut self.flows_without_bytes, c.flows_without_bytes, &mut flag);
        let slot = match s {
            Sampling::None => &mut self.bytes_no_sampling_stated,
            Sampling::Sampled => &mut self.bytes_sampled,
            Sampling::Mixed => &mut self.bytes_sampling_mixed,
        };
        sat(slot, c.bytes, &mut flag);
        self.saturated |= flag;
    }

    /// All bytes, for ranking only (the parts stay apart in the document).
    fn rank(&self) -> u128 {
        u128::from(self.bytes_no_sampling_stated) + u128::from(self.bytes_sampled) + u128::from(self.bytes_sampling_mixed)
    }
}

impl Folded {
    fn add(&mut self, c: &SlotCounts) {
        let mut flag = c.counter_saturated;
        sat(&mut self.flows, c.flows, &mut flag);
        sat(&mut self.flows_without_bytes, c.flows_without_bytes, &mut flag);
        sat(&mut self.bytes_sampling_unknown, c.bytes, &mut flag);
        self.saturated |= flag;
    }
}

/// One line from [`for_each_line_end`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line<'a> {
    /// A whole line, without its newline.
    Whole(&'a [u8]),
    /// A line longer than the cap (skipped whole).
    TooLong,
    /// The last bytes of the input with no newline after them: a line cut short or still being
    /// written when the input was pinned.
    Unterminated(&'a [u8]),
}

/// Read `r` line by line with a cap, telling a whole line from a long one and from an unterminated
/// end. Memory is bounded by `max`.
pub fn for_each_line_end<R: BufRead>(r: &mut R, max: usize, f: &mut dyn FnMut(Line<'_>)) -> io::Result<()> {
    let mut buf: Vec<u8> = Vec::with_capacity(max.min(4_096));
    let mut too_long = false;
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            if too_long {
                f(Line::TooLong);
            } else if !buf.is_empty() {
                f(Line::Unterminated(&buf));
            }
            return Ok(());
        }
        let (chunk, used, end) = match avail.iter().position(|b| *b == b'\n') {
            Some(i) => (avail.get(..i).unwrap_or_default(), i.saturating_add(1), true),
            None => (avail, avail.len(), false),
        };
        if !too_long {
            if buf.len().saturating_add(chunk.len()) > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        r.consume(used);
        if end {
            if too_long {
                f(Line::TooLong);
            } else {
                f(Line::Whole(&buf));
            }
            buf.clear();
            too_long = false;
        }
    }
}

/// [`for_each_line_end`] for inputs read line by line without blocks: `f(Some(line))` for a whole
/// or unterminated line, `f(None)` for a line longer than `max` bytes.
pub fn for_each_line<R: BufRead>(r: &mut R, max: usize, f: &mut dyn FnMut(Option<&[u8]>)) -> io::Result<()> {
    for_each_line_end(r, max, &mut |l| match l {
        Line::Whole(b) | Line::Unterminated(b) => f(Some(b)),
        Line::TooLong => f(None),
    })
}

/// The site's networks as the summary names them.
#[derive(Default)]
struct Nets {
    nets: Vec<(IpNet, usize)>,
    names: Vec<String>,
    cidrs: Vec<IpNet>,
    vantage: GatewayVantage,
}

impl Nets {
    fn of(site: &FlowSite) -> Result<Nets, &'static str> {
        let cfg = site.detector_config().map_err(|e| e.reason)?;
        let vantage = site.gateway_vantage().map_err(|e| e.reason)?;
        let mut names: Vec<String> = Vec::new();
        let mut cidrs = Vec::new();
        let mut nets = Vec::new();
        for (net, name) in cfg.networks {
            let id = match names.iter().position(|n| *n == name) {
                Some(i) => i,
                None => {
                    names.push(name);
                    cidrs.push(net);
                    names.len() - 1
                }
            };
            nets.push((net, id));
        }
        Ok(Nets { nets, names, cidrs, vantage })
    }

    fn of_ip(&self, ip: IpAddr) -> Option<usize> {
        self.nets.iter().find(|(n, _)| n.contains(&ip)).map(|(_, id)| *id)
    }

    fn name(&self, id: Option<usize>) -> String {
        id.and_then(|i| self.names.get(i)).cloned().unwrap_or_else(|| "internet".to_owned())
    }
}

/// The `k`-th address of `net` (clamped to the network), for a representative host.
fn nth_host(net: &IpNet, k: u128) -> IpAddr {
    match net {
        IpNet::V4(n) => {
            let base = u128::from(u32::from(n.network()));
            let last = u128::from(u32::from(n.broadcast()));
            IpAddr::V4(std::net::Ipv4Addr::from(u32::try_from(base.saturating_add(k).min(last)).unwrap_or(0)))
        }
        IpNet::V6(n) => {
            let base = u128::from(n.network());
            let last = u128::from(n.broadcast());
            IpAddr::V6(std::net::Ipv6Addr::from(base.saturating_add(k).min(last)))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Blocks.

/// Why a block did not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unverified {
    /// Cut short: a start line, another slot's line or the end of a file came before its trailer.
    Unclosed,
    /// Its trailer disagrees with the lines read (pair lines, flows, folded flows, key cap).
    Mismatched,
    /// An unreadable line, a second overflow line or a pair line after the overflow line was inside.
    Damaged,
    /// Its writer had already closed this slot or a later one (no start line in between).
    Repeated,
    Replay,
    Conflict,
    IdentityLimit,
}

impl Unverified {
    fn label(self) -> &'static str {
        match self {
            Unverified::Unclosed => "unclosed",
            Unverified::Mismatched => "mismatched",
            Unverified::Damaged => "damaged",
            Unverified::Repeated => "repeated",
            Unverified::Replay => "replayed_identity",
            Unverified::Conflict => "conflicting_identity",
            Unverified::IdentityLimit => "identity_limit",
        }
    }
}

/// A block whose trailer closed it and agreed with it.
struct Verified {
    trailer: SlotLine,
    flows_saturated: bool,
    pairs: Vec<PairLine>,
    overflow: Option<SlotCounts>,
}

enum BlockEnd {
    UnknownUnclosed,
    Verified(Verified),
    Unverified { slot: u64, slot_secs: u64, why: Unverified },
}

struct Pending {
    slot: u64,
    slot_secs: u64,
    pairs: Vec<PairLine>,
    overflow: Option<(u64, SlotCounts)>,
    damaged: bool,
    bytes: Sha256Hasher,
}

impl Pending {
    fn new(slot: u64, slot_secs: u64) -> Self {
        Pending { slot, slot_secs, pairs: Vec::new(), overflow: None, damaged: false, bytes: Sha256Hasher::new() }
    }
}

struct CheckedIdentity {
    digest: [u8; 32],
    witness: Option<(u64, u64)>, // Previous slot and slot length, certified by this trailer.
}

/// Puts lines back together into blocks. Holds at most one open block of at most
/// [`MAX_MAX_KEYS_PER_SLOT`] pair lines. The same input gives the same blocks in both passes.
#[derive(Default)]
struct Assembler {
    pending: Option<Pending>,
    /// The latest slot the current writer closed (reset by a start line).
    segment_last: Option<u64>,
    segment: Option<crate::conversation::Segment>,
    // None permanently excludes an identity with two structurally checked, different bodies.
    identities: HashMap<BlockIdentity, Option<CheckedIdentity>>,
    new_conflict: bool,
    unreadable: bool,
    legacy_start: Option<Vec<u8>>,
    legacy_ids: std::collections::HashSet<Sha256Hex>,
    legacy_bodies: HashMap<Sha256Hex, bool>,
}

impl Assembler {
    fn unclosed(&mut self) -> Option<BlockEnd> {
        let unreadable = std::mem::take(&mut self.unreadable);
        self.pending.take().map(|p| BlockEnd::Unverified { slot: p.slot, slot_secs: p.slot_secs, why: Unverified::Unclosed })
            .or(unreadable.then_some(BlockEnd::UnknownUnclosed))
    }

    /// The open block for `(slot, slot_secs)`; a different open block is closed first, unclosed.
    fn open(&mut self, slot: u64, slot_secs: u64) -> (Option<BlockEnd>, &mut Pending) {
        let cut = match &self.pending {
            Some(p) if (p.slot, p.slot_secs) != (slot, slot_secs) => self.unclosed(),
            _ => None,
        };
        let p = self.pending.get_or_insert_with(|| Pending::new(slot, slot_secs));
        p.damaged |= std::mem::take(&mut self.unreadable);
        (cut, p)
    }

    fn line(&mut self, parsed: Result<SummaryLine, &'static str>, bytes: &[u8]) -> [Option<BlockEnd>; 2] {
        match parsed {
            Err(_) => {
                if let Some(p) = &mut self.pending {
                    p.damaged = true;
                } else {
                    self.unreadable = true;
                }
                [None, None]
            }
            Ok(SummaryLine::Start(start)) => {
                let cut = self.unclosed();
                self.segment_last = None;
                self.segment = start.segment;
                self.legacy_start = start.segment.is_none().then(|| bytes.to_vec());
                [cut, None]
            }
            Ok(SummaryLine::Pair(line)) => {
                let (cut, p) = self.open(line.slot_start_unix, line.slot_secs);
                hash_line(&mut p.bytes, bytes);
                if p.overflow.is_some() || p.pairs.len() >= MAX_MAX_KEYS_PER_SLOT
                    || p.pairs.last().is_some_and(|last| last.key >= line.key)
                {
                    p.damaged = true;
                } else {
                    p.pairs.push(line);
                }
                [cut, None]
            }
            Ok(SummaryLine::Overflow(line)) => {
                let (cut, p) = self.open(line.slot_start_unix, line.slot_secs);
                hash_line(&mut p.bytes, bytes);
                if p.overflow.is_some() {
                    p.damaged = true;
                } else {
                    p.overflow = Some((line.keys_cap, line.counts));
                }
                [cut, None]
            }
            Ok(SummaryLine::ClockGap { .. } | SummaryLine::UpstreamGap { .. }) => [self.unclosed(), None],
            Ok(SummaryLine::Slot(trailer)) => {
                let cut = match &self.pending {
                    Some(p) if (p.slot, p.slot_secs) != (trailer.slot_start_unix, trailer.slot_secs) => self.unclosed(),
                    _ => None,
                };
                let mut p = self.pending.take().unwrap_or_else(|| Pending::new(trailer.slot_start_unix, trailer.slot_secs));
                p.damaged |= std::mem::take(&mut self.unreadable);
                hash_line(&mut p.bytes, bytes);
                [cut, Some(self.close(p, trailer))]
            }
        }
    }

    fn close(&mut self, p: Pending, t: SlotLine) -> BlockEnd {
        let (slot, slot_secs) = (t.slot_start_unix, t.slot_secs);
        let folded = p.overflow.map_or(0, |(_, c)| c.flows);
        let mut flows = folded;
        let mut flows_saturated = p.overflow.is_some_and(|(_, c)| c.flows == u64::MAX && c.counter_saturated);
        for pair in &p.pairs {
            flows_saturated |= pair.counts.flows == u64::MAX && pair.counts.counter_saturated;
            sat(&mut flows, pair.counts.flows, &mut flows_saturated);
        }
        let pair_lines = u64::try_from(p.pairs.len()).unwrap_or(u64::MAX);
        let agrees = pair_lines == t.pair_lines
            && flows == t.flows
            && folded == t.flows_folded
            && p.overflow.is_none_or(|(cap, c)| cap == t.keys_cap && cap == pair_lines && c.flows > 0)
            && self.segment.is_none_or(|segment| t.block.is_some_and(|b| b.segment == segment));
        let repeated = self.segment_last.is_some_and(|l| slot <= l);
        self.segment_last = Some(self.segment_last.map_or(slot, |l| l.max(slot)));
        let admission = if p.damaged {
            Err(Unverified::Damaged)
        } else if !agrees {
            Err(Unverified::Mismatched)
        } else if let Some(identity) = t.block {
            let digest = p.bytes.finish().to_bytes();
            if let Some(known) = self.identities.get_mut(&identity) {
                match known {
                    Some(prior) if prior.digest == digest => Err(Unverified::Replay),
                    Some(_) => {
                        *known = None;
                        self.new_conflict = true;
                        Err(Unverified::Conflict)
                    }
                    None => Err(Unverified::Conflict),
                }
            } else if self.identities.len() >= 131_072 {
                Err(Unverified::IdentityLimit)
            } else {
                let witness = match t.finality {
                    SlotFinality::FinalizesPrevious(previous)
                        if t.kernel_poll_bounds.is_some_and(|bounds| bounds.from_ns >= identity.segment.started_unix_ns && bounds.covers(previous, slot_secs))
                        => Some((previous, slot_secs)),
                    _ => None,
                };
                self.identities.insert(identity, Some(CheckedIdentity { digest, witness }));
                Ok(())
            }
        } else if repeated {
            Err(Unverified::Repeated)
        } else {
            self.admit_legacy(p.bytes.finish())
        };
        match admission {
            Ok(()) => BlockEnd::Verified(Verified { trailer: t, flows_saturated, pairs: p.pairs, overflow: p.overflow.map(|(_, c)| c) }),
            Err(why) => BlockEnd::Unverified { slot, slot_secs, why },
        }
    }

    fn admit_legacy(&mut self, body: Sha256Hex) -> Result<(), Unverified> {
        // A rotated file can start after the legacy header has been lost. If
        // either copy lacks a header, identical bodies are ambiguous evidence.
        let no_start = self.legacy_start.is_none();
        let mut hash = Sha256Hasher::new();
        if let Some(start) = &self.legacy_start {
            hash_line(&mut hash, start);
        }
        hash.update(body.as_str().as_bytes());
        let identity = hash.finish();
        if self.legacy_ids.contains(&identity)
            || self.legacy_bodies.get(&body).is_some_and(|prior_no_start| no_start || *prior_no_start)
        {
            return Err(Unverified::Replay);
        }
        if self.legacy_ids.len() >= 131_072 {
            return Err(Unverified::IdentityLimit);
        }
        self.legacy_bodies.insert(body, no_start);
        self.legacy_ids.insert(identity);
        Ok(())
    }

    fn end_of_file(&mut self) -> Option<BlockEnd> {
        self.segment = None;
        self.legacy_start = None;
        self.segment_last = None;
        self.unclosed()
    }
}

fn hash_line(hash: &mut Sha256Hasher, bytes: &[u8]) {
    hash.update(bytes);
    hash.update(b"\n");
}

#[derive(Default)]
struct SlotSeen {
    identity: Option<BlockIdentity>,
    finality_witnessed: bool,
    verified: u32,
    unverified: u32,
    gaps: Gaps,
    overflow: bool,
    unidentified: bool,
}

#[derive(Default)]
struct Device {
    sent: Traffic,
    received: Traffic,
}

/// A candidate door key in the first pass: the outside addresses kept, each with its latest slot.
struct DoorAcc {
    peers: Vec<(IpAddr, u64)>,
    distinct: usize,
    at_least: bool,
    qualified_at: Option<u64>,
}

impl DoorAcc {
    fn new() -> Self {
        DoorAcc { peers: Vec::with_capacity(1), distinct: 0, at_least: false, qualified_at: None }
    }

    /// One outside address at slot `t`. Up to [`PEER_CAP`] addresses are kept; past that, the one
    /// seen longest ago gives way to a newer one, so a later cluster can still qualify. Presence in a
    /// window is the distance between slot starts in either direction, using each kept address's
    /// latest slot: reordered input can miss a window, never make one.
    fn see(&mut self, peer: IpAddr, t: u64, min: usize, window: u64) {
        if let Some(p) = self.peers.iter_mut().find(|(a, _)| *a == peer) {
            p.1 = p.1.max(t);
        } else if self.peers.len() < PEER_CAP {
            self.peers.push((peer, t));
            self.distinct = self.distinct.saturating_add(1);
        } else {
            self.at_least = true;
            if let Some(oldest) = self.peers.iter_mut().min_by_key(|(_, l)| *l)
                && oldest.1 < t
            {
                *oldest = (peer, t);
            }
        }
        if self.qualified_at.is_none() {
            let mut times = [0u64; PEER_CAP + 1];
            let n = self.peers.len();
            for (time, (_, last)) in times.iter_mut().zip(&self.peers) {
                *time = *last;
            }
            let mut count = n;
            if !self.peers.iter().any(|(address, _)| *address == peer)
                && let Some(time) = times.get_mut(n)
            {
                *time = t;
                count += 1;
            }
            let Some(times) = times.get_mut(..count) else { return };
            times.sort_unstable();
            if times.windows(min.max(1)).any(|span| {
                span.first().zip(span.last()).is_some_and(|(first, last)| last - first <= window)
            }) {
                self.qualified_at = Some(t);
            }
        }
    }
}

/// One cap that was reached, and what it left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapHit {
    /// Which list or table.
    pub list: &'static str,
    /// The cap.
    pub cap: usize,
    /// What was left out (flows, lines, keys or events, as the list says).
    pub omitted: u64,
}

/// How much of an ancillary snapshot was read.
#[derive(Clone, Debug, Serialize)]
pub struct AncillaryShortRead {
    /// Length observed on open.
    pub pinned_bytes: u64,
    /// Actual bytes consumed.
    pub read_bytes: u64,
}

/// Facts about the files read.
#[derive(Clone, Debug, Default, Serialize)]
pub struct InputFacts {
    /// Summary lines read (both files, first pass).
    pub summary_lines: u64,
    /// Lines the strict reader refused, by fixed code. A refused line inside a block makes that
    /// block count as damaged.
    pub summary_lines_refused: BTreeMap<&'static str, u64>,
    /// Blocks whose trailer closed and agreed with them (any slot, any length).
    pub blocks_checked: u64,
    /// Checked historical blocks without deduplication identities.
    pub blocks_unidentified: u64,
    /// Ancillary input names whose totals cover only a prefix of their pinned length.
    pub ancillary_short_reads: BTreeMap<&'static str, AncillaryShortRead>,
    /// Blocks that did not count, by kind: `unclosed`, `mismatched`, `damaged`, `repeated`.
    pub blocks_not_counted: BTreeMap<&'static str, u64>,
    /// Checked blocks of another slot length than the collector's (left out).
    pub blocks_other_slot_length: u64,
    /// Start lines: a writer opened the file (a collector start, or the summary turned on).
    pub writer_starts: u64,
    /// What those writers found at the end of the file, by label (`torn_line` and `unclosed_block`
    /// mean an earlier writer was cut off).
    pub writer_starts_found: BTreeMap<&'static str, u64>,
    /// The rotated file was present and read.
    pub rotated_file_read: bool,
    /// Earliest slot start of a checked block of the collector's slot length, Unix seconds.
    pub earliest_checked_slot: Option<u64>,
    /// Latest such slot start.
    pub latest_checked_slot: Option<u64>,
}

/// One range of slots without verified coverage, `[from_unix, to_unix)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MissingRange {
    /// First slot start.
    pub from_unix: u64,
    /// End of the last slot.
    pub to_unix: u64,
    /// Slots in the range.
    pub slots: u64,
    /// `before_earliest_checked_slot` (rotated away, or not yet running), `after_latest_checked_slot`
    /// (stopped, or not yet written), `between_checked_slots` or `no_checked_slot`.
    pub place: &'static str,
}

/// A pair of inside networks seen in the period.
#[derive(Clone, Debug, Serialize)]
pub struct NetworkPairSeen {
    /// Source network.
    pub src_network: String,
    /// Destination network.
    pub dst_network: String,
    /// Sums.
    pub traffic: Traffic,
}

/// A pair of inside networks not seen in the period.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NetworkPairNotSeen {
    /// Source network.
    pub src_network: String,
    /// Destination network.
    pub dst_network: String,
    /// `not_covered`, `no_retained_pair_evidence`, `no_verified_coverage` or `unknown_coverage`.
    pub word: &'static str,
    /// The vantage label behind the word.
    pub vantage: &'static str,
}

/// Records between two inside networks.
#[derive(Clone, Debug, Serialize)]
pub struct InsideToInside {
    /// Any such record in the period.
    pub seen: bool,
    /// One plain sentence.
    pub statement: String,
    /// Slots with at least one checked block, including partial slots.
    pub slots_checked: u64,
    /// Slots with a single identified block and full retained coverage.
    pub slots_complete: u64,
    /// What an absent pair in the retained evidence means.
    pub no_retained_pair_evidence_means: &'static str,
    /// Sums over all such records.
    pub traffic: Traffic,
    /// Pairs seen, busiest first.
    pub pairs_seen: Vec<NetworkPairSeen>,
    /// Pairs not seen, with their coverage word (pairs of different address families are left out).
    pub pairs_not_seen: Vec<NetworkPairNotSeen>,
}

/// Coverage: what the document can and cannot speak for.
#[derive(Clone, Debug, Serialize)]
pub struct CoverageFacts {
    /// Slot length, seconds (the collector's setting).
    pub slot_secs: u64,
    /// Slots in the period.
    pub slots_expected: u64,
    /// Slots with one identified, checked, witnessed block and no gaps, folded keys or additional blocks.
    pub slots_complete: u64,
    /// Slots with verified coverage that is not known to be complete.
    pub slots_partial: u64,
    /// Slots with no checked block.
    pub slots_without_verified_coverage: u64,
    /// Slots for which a block was found that did not count (with or without a checked one).
    pub slots_with_blocks_not_counted: u64,
    /// Slots covered by blocks of two or more writers (a restart inside the slot).
    pub slots_with_restart_segments: u64,
    /// Partial slots by reason: the trailer's gap labels, `restart_segments`, `block_not_counted`.
    pub partial_reasons: BTreeMap<&'static str, u64>,
    /// Slots where the key cap folded flows into an overflow line.
    pub slots_with_overflow: u64,
    /// Sums of every pair line in the counted blocks of the period.
    pub keyed: Traffic,
    /// Sums of the folded flows (no key: not in any per-network figure).
    pub folded: Folded,
    /// The counted trailers' own flow total (keyed plus folded, as the collector counted them).
    pub trailer_flows: u64,
    /// That total reached the largest value.
    pub trailer_flows_saturated: bool,
    /// Ranges without verified coverage, oldest first.
    pub no_verified_coverage_ranges: Vec<MissingRange>,
    /// The fixed meaning of a slot without verified coverage.
    pub no_verified_coverage_means: &'static str,
    /// True when the site names gateway subnets.
    pub gateway_topology_configured: bool,
    /// Flows by vantage label.
    pub flows_by_vantage: BTreeMap<&'static str, u64>,
    /// A vantage count reached the largest value and stopped there.
    pub flows_by_vantage_saturated: bool,
    /// Records between inside networks.
    pub inside_to_inside: InsideToInside,
}

/// One inside network.
#[derive(Clone, Debug, Serialize)]
pub struct NetworkFacts {
    /// Name.
    pub name: String,
    /// Its CIDR.
    pub cidr: String,
    /// To addresses in no named network.
    pub to_internet: Traffic,
    /// From addresses in no named network.
    pub from_internet: Traffic,
    /// To other inside networks (or itself).
    pub to_inside: Traffic,
    /// From other inside networks (or itself).
    pub from_inside: Traffic,
    /// Distinct inside addresses seen.
    pub devices_seen: u64,
    /// The device table was full: there may be more.
    pub devices_seen_at_least: bool,
}

/// One busy inside device.
#[derive(Clone, Debug, Serialize)]
pub struct DeviceFacts {
    /// Address.
    pub address: String,
    /// Network name.
    pub network: String,
    /// As the source of a line.
    pub sent: Traffic,
    /// As the destination of a line.
    pub received: Traffic,
}

/// What the door table file says about a door.
#[derive(Clone, Debug, Serialize)]
pub struct DoorTableView {
    /// First seen by the collector since the door entered its table, receipt time.
    pub first_seen: f64,
    /// Latest, receipt time.
    pub last_seen: f64,
    /// Learned during a learning period.
    pub learned: bool,
    /// Distinct outside addresses the collector kept (both directions).
    pub outside_count: usize,
    /// That count reached the cap.
    pub outside_count_at_least: bool,
    /// The collector's bytes from outside (since the door entered its table).
    pub bytes_from_outside: Option<u64>,
    /// The collector's bytes to outside (since the door entered its table).
    pub bytes_to_outside: Option<u64>,
}

/// One door in the period.
#[derive(Clone, Debug, Serialize)]
pub struct DoorFacts {
    /// Inside address.
    pub inside: String,
    /// Its network.
    pub network: String,
    /// IP protocol number.
    pub proto: u8,
    /// Standard name, when there is one.
    pub proto_name: Option<&'static str>,
    /// The inside port.
    pub port: u16,
    /// Distinct outside addresses in the period: exact up to 16, then at least 16.
    pub outside_count: usize,
    /// The count reached its cap.
    pub outside_count_at_least: bool,
    /// The outside addresses kept (at most 16): exactly the addresses summed in
    /// `inside_to_listed_addresses_any_port`.
    pub outside_addresses: Vec<String>,
    /// First slot with a line to this door in the period.
    pub first_slot_unix: Option<u64>,
    /// Latest such slot.
    pub last_slot_unix: Option<u64>,
    /// The slot of the line that first met the rule (later than the first slot when the first
    /// addresses came alone).
    pub met_rule_slot_unix: Option<u64>,
    /// All outside-to-inside lines for this door.
    pub from_outside: Traffic,
    /// The inside address to the listed outside addresses, same protocol, any port (the summary
    /// carries no source port): it includes the address's other work with those addresses, and
    /// another door of the same address and protocol can count the same bytes.
    pub inside_to_listed_addresses_any_port: Traffic,
    /// Checked lines for this door before the period, in the files.
    pub seen_before_period_in_files: bool,
    /// False: seen before the period (files or door table). True: the door table first saw it in
    /// the period and the files show no earlier line. Null: cannot be told (no table entry, or the
    /// entry's first sighting is after the period). A door that left the table and came back counts
    /// from its return.
    pub new_in_period: Option<bool>,
    /// The door table's entry, when the table was given and holds the door.
    pub door_table: Option<DoorTableView>,
}

/// One door of the door-table file.
#[derive(Clone, Debug, Serialize)]
pub struct TableDoor {
    /// Inside address.
    pub inside: String,
    /// Its network.
    pub network: String,
    /// IP protocol number.
    pub proto: u8,
    /// Standard name, when there is one.
    pub proto_name: Option<&'static str>,
    /// The inside port.
    pub port: u16,
    /// Learned silently during a learning period (no alert was ever written for it).
    pub learned: bool,
    /// The table's view.
    pub door_table: DoorTableView,
    /// The files show it meeting the rule in the period (it is also under `items`).
    pub met_rule_in_period: bool,
}

/// The door-table file's doors, learned ones first, for an operator to confirm.
#[derive(Clone, Debug, Serialize)]
pub struct TableInventory {
    /// What the list is and is not.
    pub means: &'static str,
    /// Doors in the file.
    pub doors: u64,
    /// Of those, learned silently.
    pub learned: u64,
    /// Number of entries listed.
    pub listed: usize,
    /// Maximum entries in the list.
    pub list_cap: usize,
    /// Learned first, then latest sighting first.
    pub items: Vec<TableDoor>,
}

/// Doors in the period.
#[derive(Clone, Debug, Serialize)]
pub struct DoorsFacts {
    /// The rule in words.
    pub rule: String,
    /// Distinct outside addresses that make a door.
    pub min_outside_addresses: usize,
    /// Their window, seconds.
    pub window_secs: u64,
    /// Doors found (all, before the list cap).
    pub found: u64,
    /// The doors, most outside addresses first.
    pub items: Vec<DoorFacts>,
    /// Whether a door table file was read.
    pub door_table_read: bool,
    /// The door table's doors, when it was read.
    pub table_inventory: Option<TableInventory>,
}

/// One inside-to-outside address pair.
#[derive(Clone, Debug, Serialize)]
pub struct UploadFacts {
    /// Inside address.
    pub inside: String,
    /// Its network.
    pub inside_network: String,
    /// Outside address (not looked up).
    pub outside: String,
    /// Inside to outside sums.
    pub traffic: Traffic,
    /// Country and ASN from the local databases, when configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo: Option<GeoInfo>,
}

/// One IP protocol.
#[derive(Clone, Debug, Serialize)]
pub struct ProtocolFacts {
    /// Number.
    pub number: u8,
    /// Standard name, `null` for a number without one.
    pub name: Option<&'static str>,
    /// Sums.
    pub traffic: Traffic,
}

/// Alerts from the collector's alert file.
#[derive(Clone, Debug, Default, Serialize)]
pub struct AlertFacts {
    /// A pinned alert file ended early.
    pub partial: bool,
    /// Lines read.
    pub lines: u64,
    /// Lines refused (not JSON, too long, no usable kind or time).
    pub lines_refused: u64,
    /// Alerts in the period.
    pub in_period: u64,
    /// `(kind, network, count)`, most first.
    pub by_kind_and_network: Vec<(String, String, u64)>,
}

/// One intrusion signature.
#[derive(Clone, Debug, Serialize)]
pub struct SignatureFacts {
    /// `signature`.
    pub signature: String,
    /// `signature_id`.
    pub signature_id: String,
    /// Events.
    pub count: u64,
    /// First, Unix seconds.
    pub first: f64,
    /// Last, Unix seconds.
    pub last: f64,
    /// Inside addresses involved (up to five).
    pub inside_addresses: Vec<String>,
    /// There were more.
    pub inside_addresses_at_least: bool,
}

/// One block group: the event's own source, destination and destination port, kept together.
#[derive(Clone, Debug, Serialize)]
pub struct BlockFacts {
    /// `src_ip`, when it was an address.
    pub src: Option<String>,
    /// `dst_ip`, when it was an address.
    pub dst: Option<String>,
    /// `dst_port`: the port on `dst`.
    pub dst_port: Option<u16>,
    /// Transport text.
    pub transport: Option<String>,
    /// `inbound` (outside to inside), `outbound`, `inside` (both inside), `outside` (neither) or
    /// `unknown` (an end missing).
    pub direction: &'static str,
    /// Events.
    pub count: u64,
    /// First, Unix seconds.
    pub first: f64,
    /// Last, Unix seconds.
    pub last: f64,
}

/// Sign-ins from one source address.
#[derive(Clone, Debug, Serialize)]
pub struct SigninFacts {
    /// Source address.
    pub source: String,
    /// Its network, `internet` when in none.
    pub network: String,
    /// Events.
    pub count: u64,
    /// First, Unix seconds.
    pub first: f64,
    /// Last, Unix seconds.
    pub last: f64,
}

/// Gateway events.
#[derive(Clone, Debug, Default, Serialize)]
pub struct GatewayFacts {
    /// The pinned gateway file ended early.
    pub partial: bool,
    /// Lines read.
    pub lines: u64,
    /// Lines refused (not a JSON object, too long).
    pub lines_refused: u64,
    /// Events without a usable `observed_at` (not placed in any period).
    pub without_time: u64,
    /// Events in the period.
    pub in_period: u64,
    /// `(category, count)`, most first.
    pub by_category: Vec<(String, u64)>,
    /// Intrusion signatures (`category` `ips_detection`), most first.
    pub signatures: Vec<SignatureFacts>,
    /// Blocks (`action` `blocked`), by source, destination and port, most first.
    pub blocks: Vec<BlockFacts>,
    /// Block groups before the list cap.
    pub block_groups: u64,
    /// Administrator sign-ins (`category` `admin_access`) by source address, most first.
    pub admin_signins: Vec<SigninFacts>,
    /// Administrator sign-ins whose `src_ip` was missing or not an address.
    pub admin_signins_without_address: u64,
}

/// The whole document.
#[derive(Clone, Debug, Serialize)]
pub struct NetworkSummary {
    /// [`NETWORK_SUMMARY_SCHEMA`].
    pub schema: &'static str,
    /// When the document was made, Unix seconds.
    pub generated_at_unix: u64,
    /// The period.
    pub period: Period,
    /// Coverage, first.
    pub coverage: CoverageFacts,
    /// What was read.
    pub inputs: InputFacts,
    /// Per inside network.
    pub networks: Vec<NetworkFacts>,
    /// Lines where neither address is in a named network.
    pub outside_to_outside: Traffic,
    /// Busiest inside devices, both directions.
    pub devices_top: Vec<DeviceFacts>,
    /// Inside devices seen.
    pub devices_seen: u64,
    /// Doors.
    pub doors: DoorsFacts,
    /// Outside addresses that took the most bytes from one inside device.
    pub upload_destinations_top: Vec<UploadFacts>,
    /// Every IP protocol seen.
    pub protocols: Vec<ProtocolFacts>,
    /// From the alert file, when given.
    pub alerts: Option<AlertFacts>,
    /// From the gateway events file, when given.
    pub gateway_events: Option<GatewayFacts>,
    /// Every cap that was reached.
    pub caps_hit: Vec<CapHit>,
    /// What the document cannot say.
    pub limits: Vec<&'static str>,
    /// Countries and ASNs of outside peers, when local databases were configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo_summary: Option<GeoSummary>,
    /// Per-device personality cards, when a profile state was configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_profiles: Option<DeviceProfilesFacts>,
    /// The period's device deviations, when a profile state was configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_deviations: Option<Vec<DeviationAlert>>,
    /// The period's inside sweeps, when a profile state was configured and there were any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lateral_sweeps: Option<LateralSweeps>,
}

/// Traffic to and from outside peers of one country or ASN. Bytes are as exported, all sampling
/// classes together (for ranking; the per-network sums above keep them apart).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct GeoTraffic {
    /// Flow records.
    pub flows: u64,
    /// Bytes from inside devices to these peers.
    pub bytes_to: u64,
    /// Bytes from these peers to inside devices.
    pub bytes_from: u64,
    /// A sum reached the largest value and stopped there.
    pub saturated: bool,
}

impl GeoTraffic {
    fn add(&mut self, c: &SlotCounts, outbound: bool) {
        let mut flag = c.counter_saturated;
        sat(&mut self.flows, c.flows, &mut flag);
        sat(if outbound { &mut self.bytes_to } else { &mut self.bytes_from }, c.bytes, &mut flag);
        self.saturated |= flag;
    }

    fn rank(&self) -> u128 {
        u128::from(self.bytes_to) + u128::from(self.bytes_from)
    }
}

/// One country.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GeoCountryFacts {
    /// Two letters.
    pub country: String,
    /// Traffic.
    pub traffic: GeoTraffic,
}

/// One ASN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GeoAsnFacts {
    /// Number.
    pub asn: u32,
    /// Organisation (scrubbed), when named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    /// Traffic.
    pub traffic: GeoTraffic,
}

/// The `geo_summary` part of the document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GeoSummary {
    /// Both databases' states (`not_configured`, `loaded` or `unavailable` with a reason).
    pub geo_status: GeoStatus,
    /// Pair lines with exactly one inside side.
    pub lines_with_outside_peer: u64,
    /// Countries seen.
    pub countries_seen: u64,
    /// Busiest countries.
    pub top_countries: Vec<GeoCountryFacts>,
    /// ASNs seen (at least, when the table was full).
    pub asns_seen: u64,
    /// The ASN table was full.
    pub asns_seen_at_least: bool,
    /// Busiest ASNs.
    pub top_asns: Vec<GeoAsnFacts>,
    /// Public peers with no country in the database.
    pub no_country: GeoTraffic,
    /// Outside peers in special-purpose space, by kind (never given a country).
    pub local_space_flows: BTreeMap<&'static str, u64>,
    /// Countries no device had reached before (only with a profile state that has learned a week).
    pub new_countries_seen: Vec<NewSiteCountry>,
    /// Whether `new_countries_seen` could be said (a profile state was configured).
    pub new_countries_known: bool,
    /// What these figures mean.
    pub means: &'static str,
}

/// Most ASNs summed in one document.
pub const MAX_GEO_ASNS: usize = 16_384;

const GEO_MEANS: &str = "Countries and ASNs come only from the local database files named in geo_status; nothing was looked up over the network. A database maps address blocks, not hosts: a country is where the block is registered or routed, often a CDN or cloud region, not where a person is. Bytes are as exported, all sampling classes together.";

#[derive(Default)]
struct GeoAcc {
    lines: u64,
    countries: BTreeMap<CountryCode, GeoTraffic>,
    no_country: GeoTraffic,
    asns: HashMap<u32, GeoTraffic>,
    asns_omitted_flows: u64,
    orgs: HashMap<u32, String>,
    local: BTreeMap<&'static str, u64>,
}

impl GeoAcc {
    fn add(&mut self, found: Lookup, outbound: bool, c: &SlotCounts) {
        bump(&mut self.lines);
        match found {
            Lookup::Local(kind) => {
                let n = self.local.entry(kind.label()).or_insert(0);
                *n = n.saturating_add(c.flows);
            }
            Lookup::Public(info) => {
                match info.country_iso {
                    Some(code) => self.countries.entry(code).or_default().add(c, outbound),
                    None => self.no_country.add(c, outbound),
                }
                if let Some(asn) = info.asn {
                    if self.asns.len() < MAX_GEO_ASNS || self.asns.contains_key(&asn) {
                        self.asns.entry(asn).or_default().add(c, outbound);
                        if let Some(org) = info.as_org
                            && self.orgs.len() < MAX_GEO_ASNS
                        {
                            self.orgs.entry(asn).or_insert(org);
                        }
                    } else {
                        self.asns_omitted_flows = self.asns_omitted_flows.saturating_add(c.flows);
                    }
                }
            }
        }
    }
}

const NO_VERIFIED_COVERAGE_MEANS: &str = "no whole, checked block for these slots was in the files read: the collector was not running, its file rotated past them, a write failed or was cut, or a clock step moved the slot; never quiet";

const NO_RETAINED_PAIR_EVIDENCE_MEANS: &str =
    "the gateway would see the pair, and no retained record identifies it in the checked blocks";

const TABLE_INVENTORY_MEANS: &str = "The capped list shows learned doors first. A learned door was seen during learning and produced no alert. Learning confers no trust. Counts and bytes start at the first candidate observation retained by the table and can restart after eviction or state loss.";

const LIMITS: &[&str] = &[
    "A slot without verified coverage means no whole, checked block for it was read. It never means the network was quiet.",
    "Only blocks whose trailer agrees with their lines are counted. Blocks cut short, damaged, disagreeing or repeated are counted by kind and add nothing.",
    "A slot restarted inside (two writers) is summed from both writers' blocks and is partial.",
    "Unsaturated byte sums are exact sums of exported bytes. Saturated sums are lower bounds. Sampling is never scaled. Lines that state sampling, state none, or disagree are summed apart; folded flows are of unknown sampling; an exporter may sample without saying so.",
    "A pair the gateway cannot see is reported as not covered, never as nothing seen. Covered means the pair would cross the gateway, not that the exporter exports it.",
    "A door is an inside port used with several outside addresses within a window. It is not proof of a port forward or of a listening service: hole-punching VPNs, peer-to-peer programs, calls, games and very busy clients can look the same.",
    "Summary lines carry no source port. Doors here are found from outside-to-inside lines only. Slot starts stand for observation times, so a window is judged to the slot.",
    "Whether a door is new is said only from the door table and the files; without a table entry it stays unknown.",
    "No address or name was looked up.",
];

#[derive(Default)]
struct AlertAcc {
    facts: AlertFacts,
    groups: HashMap<(String, String), u64>,
    omitted: u64,
}

struct SigAcc {
    count: u64,
    first: f64,
    last: f64,
    inside: Vec<String>,
    at_least: bool,
}

struct TimedCount {
    count: u64,
    first: f64,
    last: f64,
}

impl TimedCount {
    fn new(t: f64) -> Self {
        TimedCount { count: 1, first: t, last: t }
    }
    fn see(&mut self, t: f64) {
        bump(&mut self.count);
        self.first = self.first.min(t);
        self.last = self.last.max(t);
    }
}

type BlockKey = (Option<IpAddr>, Option<IpAddr>, Option<u16>, Option<String>);

#[derive(Default)]
struct GatewayAcc {
    facts: GatewayFacts,
    categories: HashMap<String, u64>,
    categories_omitted: u64,
    signatures: HashMap<(String, String), SigAcc>,
    signatures_omitted: u64,
    blocks: HashMap<BlockKey, TimedCount>,
    blocks_omitted: u64,
    signins: HashMap<IpAddr, TimedCount>,
    signins_omitted: u64,
}

/// Pass-two sums for one listed door.
#[derive(Default)]
struct DoorSums {
    from_outside: Traffic,
    to_peers: Traffic,
    first: Option<u64>,
    last: Option<u64>,
    seen_before: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    First,
    Second,
}

/// Builds the document. Feed the summary files' lines with [`Builder::summary_line`], calling
/// [`Builder::end_of_file`] after each file; call [`Builder::start_second_pass`]; feed the same
/// bytes again the same way; add the optional inputs; then [`Builder::finish`].
pub struct Builder {
    opts: Options,
    nets: Nets,
    pass: Pass,
    blocks: Assembler,
    inputs: InputFacts,
    slots: BTreeMap<u64, SlotSeen>,
    upstream_ranges: BTreeMap<u64, u64>,
    keyed: Traffic,
    folded: Folded,
    trailer_flows: u64,
    trailer_flows_saturated: bool,
    by_vantage: BTreeMap<&'static str, u64>,
    by_vantage_saturated: bool,
    per_net_out: Vec<Traffic>,
    per_net_in: Vec<Traffic>,
    per_net_to_inside: Vec<Traffic>,
    per_net_from_inside: Vec<Traffic>,
    inside_pairs: HashMap<(usize, usize), Traffic>,
    inside_total: Traffic,
    outside_to_outside: Traffic,
    devices: HashMap<IpAddr, Device>,
    devices_omitted_flows: u64,
    door_keys: HashMap<DoorKey, DoorAcc>,
    door_keys_omitted_flows: u64,
    uploads: HashMap<(IpAddr, IpAddr), Traffic>,
    uploads_omitted_flows: u64,
    protocols: BTreeMap<u8, Traffic>,
    listed_doors: Vec<DoorKey>,
    doors_found: u64,
    door_index: HashMap<DoorKey, usize>,
    peer_index: HashMap<(IpAddr, IpAddr, u8), Vec<usize>>,
    door_sums: Vec<DoorSums>,
    door_table: Option<DoorState>,
    alerts: Option<AlertAcc>,
    gateway: Option<GatewayAcc>,
    geo: Option<Box<Geo>>,
    geo_acc: GeoAcc,
    profiles: Option<Box<ProfileEngine>>,
}

impl Builder {
    /// A builder for `site` and `opts`.
    pub fn new(site: &FlowSite, opts: Options) -> Result<Builder, &'static str> {
        opts.check()?;
        Ok(Self::empty(Nets::of(site)?, opts))
    }

    fn empty(nets: Nets, opts: Options) -> Builder {
        let n = nets.names.len();
        Builder {
            opts,
            pass: Pass::First,
            blocks: Assembler::default(),
            inputs: InputFacts::default(),
            slots: BTreeMap::new(),
            upstream_ranges: BTreeMap::new(),
            keyed: Traffic::default(),
            folded: Folded::default(),
            trailer_flows: 0,
            trailer_flows_saturated: false,
            by_vantage: BTreeMap::new(),
            by_vantage_saturated: false,
            per_net_out: vec![Traffic::default(); n],
            per_net_in: vec![Traffic::default(); n],
            per_net_to_inside: vec![Traffic::default(); n],
            per_net_from_inside: vec![Traffic::default(); n],
            inside_pairs: HashMap::new(),
            inside_total: Traffic::default(),
            outside_to_outside: Traffic::default(),
            devices: HashMap::new(),
            devices_omitted_flows: 0,
            door_keys: HashMap::new(),
            door_keys_omitted_flows: 0,
            uploads: HashMap::new(),
            uploads_omitted_flows: 0,
            protocols: BTreeMap::new(),
            listed_doors: Vec::new(),
            doors_found: 0,
            door_index: HashMap::new(),
            peer_index: HashMap::new(),
            door_sums: Vec::new(),
            door_table: None,
            alerts: None,
            gateway: None,
            geo: None,
            geo_acc: GeoAcc::default(),
            profiles: None,
            nets,
        }
    }

    /// If checked copies conflict, discard provisional totals and reread the pinned inputs with
    /// every conflicting identity excluded. Clean inputs keep their original two-pass path.
    pub fn restart_if_conflicted(&mut self) -> bool {
        if !self.blocks.new_conflict { return false; }
        self.blocks.identities.retain(|_, evidence| evidence.is_none());
        let mut clean = Self::empty(std::mem::take(&mut self.nets), self.opts.clone());
        clean.blocks.identities = std::mem::take(&mut self.blocks.identities);
        clean.inputs.rotated_file_read = self.inputs.rotated_file_read;
        clean.inputs.ancillary_short_reads = std::mem::take(&mut self.inputs.ancillary_short_reads);
        clean.door_table = self.door_table.take();
        clean.alerts = self.alerts.take();
        clean.gateway = self.gateway.take();
        // Fed only in the second pass, so nothing of the discarded run is in them.
        clean.geo = self.geo.take();
        clean.profiles = self.profiles.take();
        *self = clean;
        true
    }

    /// Note that the rotated file was present and read.
    pub fn note_rotated_file(&mut self) {
        self.inputs.rotated_file_read = true;
    }

    /// Record a truncated ancillary snapshot.
    pub fn ancillary_read(&mut self, name: &'static str, pinned_bytes: u64, read_bytes: u64) {
        if pinned_bytes != read_bytes {
            self.inputs.ancillary_short_reads.insert(name, AncillaryShortRead { pinned_bytes, read_bytes });
            if name == "gateway_events" {
                self.gateway.get_or_insert_with(GatewayAcc::default).facts.partial = true;
            } else if name == "dns_hours" {
                if let Some(e) = self.profiles.as_deref_mut() {
                    e.note_dns_short_read();
                }
            } else {
                self.alerts.get_or_insert_with(AlertAcc::default).facts.partial = true;
            }
        }
    }

    /// One summary line, in either pass.
    pub fn summary_line(&mut self, line: Line<'_>) {
        let parsed = match line {
            Line::Whole(raw) => parse_summary_line(raw),
            Line::TooLong => Err("summary_line_too_long"),
            Line::Unterminated(_) => Err("summary_line_unterminated"),
        };
        if self.pass == Pass::First {
            bump(&mut self.inputs.summary_lines);
            match &parsed {
                Err(code) => bump(self.inputs.summary_lines_refused.entry(code).or_insert(0)),
                Ok(SummaryLine::Start(s)) => self.note_start(s),
                Ok(_) => {}
            }
        }
        if self.pass == Pass::First {
            match &parsed {
                Ok(SummaryLine::ClockGap { slot_start_unix, slot_secs })
                    if *slot_secs == self.opts.slot_secs && self.opts.period.contains(*slot_start_unix) => {
                        self.slots.entry(*slot_start_unix).or_default().gaps.add(Gaps::CLOCK_STEP_BACKWARD);
                    }
                Ok(SummaryLine::UpstreamGap { slot_start_unix, slot_secs, through_slot_unix })
                    if *slot_secs == self.opts.slot_secs => {
                        let from = (*slot_start_unix).max(self.opts.period.from_unix);
                        let until = through_slot_unix.unwrap_or(*slot_start_unix).saturating_add(*slot_secs).min(self.opts.period.to_unix);
                        if from < until {
                            let end = self.upstream_ranges.entry(from).or_default();
                            *end = (*end).max(until);
                        }
                    }
                _ => {}
            }
        }
        let bytes = if let Line::Whole(raw) = line { raw } else { &[] };
        for end in self.blocks.line(parsed, bytes).into_iter().flatten() {
            self.block(end);
        }
    }

    /// The end of one summary file, in either pass: an open block there was cut short.
    pub fn end_of_file(&mut self) {
        if let Some(end) = self.blocks.end_of_file() {
            self.block(end);
        }
    }

    fn note_start(&mut self, s: &StartLine) {
        bump(&mut self.inputs.writer_starts);
        bump(self.inputs.writer_starts_found.entry(s.previous_tail.label()).or_insert(0));
    }

    fn block(&mut self, end: BlockEnd) {
        match self.pass {
            Pass::First => self.first_pass_block(end),
            Pass::Second => self.second_pass_block(end),
        }
    }

    fn first_pass_block(&mut self, end: BlockEnd) {
        let v = match end {
            BlockEnd::UnknownUnclosed => {
                bump(self.inputs.blocks_not_counted.entry("unclosed").or_insert(0));
                return;
            }
            BlockEnd::Unverified { slot, slot_secs, why } => {
                bump(self.inputs.blocks_not_counted.entry(why.label()).or_insert(0));
                if why != Unverified::Replay && slot_secs == self.opts.slot_secs && self.opts.period.contains(slot) {
                    let e = self.slots.entry(slot).or_default();
                    e.unverified = e.unverified.saturating_add(1);
                }
                return;
            }
            BlockEnd::Verified(v) => v,
        };
        bump(&mut self.inputs.blocks_checked);
        let unidentified = v.trailer.block.is_none();
        if unidentified {
            bump(&mut self.inputs.blocks_unidentified);
        }
        let (slot, slot_secs) = (v.trailer.slot_start_unix, v.trailer.slot_secs);
        if slot_secs != self.opts.slot_secs {
            bump(&mut self.inputs.blocks_other_slot_length);
            return;
        }
        let e = self.inputs.earliest_checked_slot.get_or_insert(slot);
        *e = (*e).min(slot);
        let l = self.inputs.latest_checked_slot.get_or_insert(slot);
        *l = (*l).max(slot);
        if !self.opts.period.contains(slot) {
            return;
        }
        let seen = self.slots.entry(slot).or_default();
        seen.verified = seen.verified.saturating_add(1);
        seen.gaps.add(v.trailer.gaps);
        seen.identity = if v.trailer.finality == SlotFinality::Legacy { None } else { v.trailer.block };
        seen.unidentified |= unidentified;
        self.trailer_flows_saturated |= v.flows_saturated;
        seen.overflow |= v.trailer.flows_folded > 0;
        sat(&mut self.trailer_flows, v.trailer.flows, &mut self.trailer_flows_saturated);
        for p in &v.pairs {
            self.pair(p);
        }
        if let Some(o) = &v.overflow {
            self.folded.add(o);
        }
    }

    fn pair(&mut self, p: &PairLine) {
        let s = sampling_class(&p.sampling);
        let c = &p.counts;
        let (src, dst) = (normalize_ip(p.key.src), normalize_ip(p.key.dst));
        sat(self.by_vantage.entry(p.vantage.label()).or_insert(0), c.flows, &mut self.by_vantage_saturated);
        self.keyed.add(c, s);
        self.protocols.entry(p.key.proto).or_default().add(c, s);
        let (sn, dn) = (self.nets.of_ip(src), self.nets.of_ip(dst));
        let at = |v: &mut Vec<Traffic>, i: usize| {
            if let Some(t) = v.get_mut(i) {
                t.add(c, s);
            }
        };
        match (sn, dn) {
            (Some(a), Some(b)) => {
                at(&mut self.per_net_to_inside, a);
                at(&mut self.per_net_from_inside, b);
                self.inside_total.add(c, s);
                self.inside_pairs.entry((a, b)).or_default().add(c, s);
            }
            (Some(a), None) => {
                at(&mut self.per_net_out, a);
                if self.uploads.len() < MAX_UPLOAD_PAIRS || self.uploads.contains_key(&(src, dst)) {
                    self.uploads.entry((src, dst)).or_default().add(c, s);
                } else {
                    self.uploads_omitted_flows = self.uploads_omitted_flows.saturating_add(c.flows);
                }
            }
            (None, Some(b)) => {
                at(&mut self.per_net_in, b);
                self.door_line(p, src, dst, c.flows);
            }
            (None, None) => self.outside_to_outside.add(c, s),
        }
        if sn.is_some()
            && let Some(d) = self.device(src, c.flows)
        {
            d.sent.add(c, s);
        }
        if dn.is_some()
            && let Some(d) = self.device(dst, c.flows)
        {
            d.received.add(c, s);
        }
    }

    fn device(&mut self, ip: IpAddr, flows: u64) -> Option<&mut Device> {
        if self.devices.len() >= MAX_DEVICES && !self.devices.contains_key(&ip) {
            self.devices_omitted_flows = self.devices_omitted_flows.saturating_add(flows);
            return None;
        }
        Some(self.devices.entry(ip).or_default())
    }

    fn door_eligible(p: &PairLine, outside: IpAddr, inside: IpAddr) -> bool {
        has_ports(p.key.proto) && p.key.dst_port != 0
            && crate::doors::door_address(outside) && crate::doors::door_address(inside)
    }

    fn door_line(&mut self, p: &PairLine, outside: IpAddr, inside: IpAddr, flows: u64) {
        if !Self::door_eligible(p, outside, inside) {
            return;
        }
        let key = DoorKey { inside, proto: p.key.proto, port: p.key.dst_port };
        let (min, window, t) = (self.opts.door_min_outside, self.opts.door_window_secs, p.slot_start_unix);
        if !self.door_keys.contains_key(&key) && self.door_keys.len() >= MAX_DOOR_KEYS {
            self.door_keys_omitted_flows = self.door_keys_omitted_flows.saturating_add(flows);
            return;
        }
        self.door_keys.entry(key).or_insert_with(DoorAcc::new).see(outside, t, min, window);
    }

    /// Between the passes: pick the doors to list and free the candidate table. The summary files
    /// must then be fed again, byte for byte.
    pub fn start_second_pass(&mut self) {
        if let Some(end) = self.blocks.end_of_file() {
            self.block(end);
        }
        if self.blocks.new_conflict { return; }
        // Resolve after both files: either the witness or its predecessor can be encountered first.
        for (slot, seen) in &mut self.slots {
            if let Some(prior) = seen.identity
                && let Some(sequence) = prior.sequence.checked_add(1)
                && let Some(Some(next)) = self.blocks.identities.get(&BlockIdentity { segment: prior.segment, sequence })
            {
                seen.finality_witnessed = next.witness == Some((*slot, self.opts.slot_secs));
            }
        }
        self.pass = Pass::Second;
        self.blocks.identities.retain(|_, evidence| evidence.is_none());
        self.blocks = Assembler { identities: std::mem::take(&mut self.blocks.identities), ..Assembler::default() };
        let mut found: Vec<(usize, DoorKey)> =
            self.door_keys.iter().filter(|(_, a)| a.qualified_at.is_some()).map(|(k, a)| (a.distinct, *k)).collect();
        self.doors_found = u64::try_from(found.len()).unwrap_or(u64::MAX);
        found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        found.truncate(MAX_LISTED_DOORS);
        self.listed_doors = found.into_iter().map(|(_, k)| k).collect();
        for (i, k) in self.listed_doors.iter().enumerate() {
            self.door_index.insert(*k, i);
            if let Some(acc) = self.door_keys.get(k) {
                for (peer, _) in &acc.peers {
                    self.peer_index.entry((k.inside, *peer, k.proto)).or_default().push(i);
                }
            }
        }
        self.door_sums = self.listed_doors.iter().map(|_| DoorSums::default()).collect();
        // The candidate table is kept only for the listed doors' address lists.
        let keep: std::collections::HashSet<DoorKey> = self.listed_doors.iter().copied().collect();
        self.door_keys.retain(|k, _| keep.contains(k));
        self.door_keys.shrink_to_fit();
    }

    fn second_pass_block(&mut self, end: BlockEnd) {
        let BlockEnd::Verified(v) = end else { return };
        if v.trailer.slot_secs != self.opts.slot_secs {
            return;
        }
        if (self.geo.is_some() || self.profiles.is_some()) && self.opts.period.contains(v.trailer.slot_start_unix) {
            for p in &v.pairs {
                self.enrich(p);
            }
        }
        if self.listed_doors.is_empty() {
            return;
        }
        let t = v.trailer.slot_start_unix;
        let before = t < self.opts.period.from_unix;
        let inside = self.opts.period.contains(t);
        for p in &v.pairs {
            let (src, dst) = (normalize_ip(p.key.src), normalize_ip(p.key.dst));
            let s = sampling_class(&p.sampling);
            let key = DoorKey { inside: dst, proto: p.key.proto, port: p.key.dst_port };
            if let Some(&i) = self.door_index.get(&key)
                && self.nets.of_ip(src).is_none()
                && Self::door_eligible(p, src, dst)
                && let Some(sum) = self.door_sums.get_mut(i)
            {
                sum.seen_before |= before;
                if inside {
                    sum.from_outside.add(&p.counts, s);
                    sum.first = Some(sum.first.map_or(t, |f| f.min(t)));
                    sum.last = Some(sum.last.map_or(t, |l| l.max(t)));
                }
            }
            if inside && let Some(idx) = self.peer_index.get(&(src, dst, p.key.proto)) {
                for i in idx {
                    if let Some(sum) = self.door_sums.get_mut(*i) {
                        sum.to_peers.add(&p.counts, s);
                    }
                }
            }
        }
    }

    /// The door table (from its file), for the `new_in_period` flag, the collector's own view and
    /// the table inventory.
    pub fn door_table(&mut self, table: DoorState) {
        self.door_table = Some(table);
    }

    /// Give outside peers a country and an ASN from local databases (`geo_summary`, and `geo` on
    /// upload destinations). The rules in `geo` should name the site's inside networks.
    pub fn enable_geo(&mut self, geo: Geo) {
        self.geo = Some(Box::new(geo));
    }

    /// Profile every inside device of the period with `engine` (`device_profiles` and
    /// `device_deviations`). With [`Builder::enable_geo`] too, profiles learn countries and ASNs.
    pub fn enable_profiles(&mut self, mut engine: ProfileEngine) {
        engine.set_period(self.opts.period.from_unix, self.opts.period.to_unix);
        self.profiles = Some(Box::new(engine));
    }

    /// One line of an hourly DNS row file ([`crate::device_profile::dns`]); ignored without a
    /// profile engine. Feed these before the summary passes' second pass ends.
    pub fn dns_hour_line(&mut self, raw: Option<&[u8]>) {
        let Some(e) = self.profiles.as_deref_mut() else { return };
        match raw.map(crate::device_profile::dns::parse_dns_hour) {
            None => e.refuse_dns_row("dns_row_too_long"),
            Some(Err(code)) => e.refuse_dns_row(code),
            Some(Ok(row)) => e.add_dns_row(row),
        }
    }

    fn enrich(&mut self, p: &PairLine) {
        let (src, dst) = (normalize_ip(p.key.src), normalize_ip(p.key.dst));
        if let Some(geo) = self.geo.as_deref_mut() {
            let remote = match (self.nets.of_ip(src), self.nets.of_ip(dst)) {
                (Some(_), None) => Some((dst, true)),
                (None, Some(_)) => Some((src, false)),
                _ => None,
            };
            if let Some((r, outbound)) = remote {
                self.geo_acc.add(geo.lookup(r), outbound, &p.counts);
            }
        }
        if let Some(e) = self.profiles.as_deref_mut() {
            let o = PairObs {
                slot_start_unix: p.slot_start_unix,
                src,
                dst,
                proto: p.key.proto,
                dst_port: p.key.dst_port,
                flows: p.counts.flows,
                bytes: p.counts.bytes,
            };
            e.observe(&o, self.geo.as_deref_mut());
        }
    }

    /// One line of the collector's alert file.
    pub fn alert_line(&mut self, raw: Option<&[u8]>) {
        let acc = self.alerts.get_or_insert_with(AlertAcc::default);
        bump(&mut acc.facts.lines);
        let Some(o) = raw.and_then(json_object(MAX_ALERT_LINE_BYTES)) else {
            bump(&mut acc.facts.lines_refused);
            return;
        };
        let kind = text(o.get("defense_flow_type"));
        let t = o.get("observed_at").and_then(serde_json::Value::as_f64);
        let (Some(kind), Some(t)) = (kind, t) else {
            bump(&mut acc.facts.lines_refused);
            return;
        };
        if !self.opts.period.contains_f(t) {
            return;
        }
        bump(&mut acc.facts.in_period);
        let src_net = text(o.get("src_network"));
        let dst_net = text(o.get("dst_network"));
        let network = match (src_net, dst_net) {
            (Some("external"), Some(d)) | (None, Some(d)) => d,
            (Some(s), _) => s,
            (None, None) => "",
        };
        let key = (kind.to_owned(), network.to_owned());
        if acc.groups.len() < MAX_ALERT_GROUPS || acc.groups.contains_key(&key) {
            bump(acc.groups.entry(key).or_insert(0));
        } else {
            bump(&mut acc.omitted);
        }
    }

    /// One line of the gateway events file. Only `observed_at`, `category`, `action`, `signature`,
    /// `signature_id`, `src_ip`, `dst_ip`, `dst_port` and `transport` are read; each is optional.
    pub fn gateway_line(&mut self, raw: Option<&[u8]>) {
        let nets = &self.nets;
        let period = self.opts.period;
        let acc = self.gateway.get_or_insert_with(GatewayAcc::default);
        bump(&mut acc.facts.lines);
        let Some(o) = raw.and_then(json_object(MAX_GATEWAY_LINE_BYTES)) else {
            bump(&mut acc.facts.lines_refused);
            return;
        };
        let Some(t) = event_time(o.get("observed_at")) else {
            bump(&mut acc.facts.without_time);
            return;
        };
        if !period.contains_f(t) {
            return;
        }
        bump(&mut acc.facts.in_period);
        let category = text(o.get("category"));
        let action = text(o.get("action"));
        let ip_of = |k: &str| text(o.get(k)).and_then(|s| s.parse::<IpAddr>().ok()).map(normalize_ip);
        let (src, dst) = (ip_of("src_ip"), ip_of("dst_ip"));
        let is_inside = |ip: Option<IpAddr>| ip.is_some_and(|a| nets.of_ip(a).is_some());
        let cat = category.unwrap_or("(none)").to_owned();
        if acc.categories.len() < MAX_CATEGORIES || acc.categories.contains_key(&cat) {
            bump(acc.categories.entry(cat).or_insert(0));
        } else {
            bump(&mut acc.categories_omitted);
        }
        if category == Some("ips_detection") {
            let key = (
                text(o.get("signature")).unwrap_or("(none)").to_owned(),
                text(o.get("signature_id")).unwrap_or("").to_owned(),
            );
            let inside: Vec<String> = [src, dst].into_iter().filter(|a| is_inside(*a)).flatten().map(|a| a.to_string()).collect();
            if acc.signatures.len() < MAX_SIGNATURES || acc.signatures.contains_key(&key) {
                let e = acc.signatures.entry(key).or_insert_with(|| SigAcc { count: 0, first: t, last: t, inside: Vec::new(), at_least: false });
                bump(&mut e.count);
                e.first = e.first.min(t);
                e.last = e.last.max(t);
                for a in inside {
                    if !e.inside.contains(&a) {
                        if e.inside.len() < MAX_LISTED_ADDRESSES {
                            e.inside.push(a);
                        } else {
                            e.at_least = true;
                        }
                    }
                }
            } else {
                bump(&mut acc.signatures_omitted);
            }
        }
        if action == Some("blocked") {
            let port = o.get("dst_port").and_then(serde_json::Value::as_u64).and_then(|p| u16::try_from(p).ok());
            let key: BlockKey = (src, dst, port, text(o.get("transport")).map(str::to_owned));
            if let Some(e) = acc.blocks.get_mut(&key) {
                e.see(t);
            } else if acc.blocks.len() < MAX_BLOCK_GROUPS {
                acc.blocks.insert(key, TimedCount::new(t));
            } else {
                bump(&mut acc.blocks_omitted);
            }
        }
        if category == Some("admin_access") {
            match src {
                None => bump(&mut acc.facts.admin_signins_without_address),
                Some(ip) => {
                    if let Some(e) = acc.signins.get_mut(&ip) {
                        e.see(t);
                    } else if acc.signins.len() < MAX_SIGNIN_SOURCES {
                        acc.signins.insert(ip, TimedCount::new(t));
                    } else {
                        bump(&mut acc.signins_omitted);
                    }
                }
            }
        }
    }

    /// The document, made at `now_unix`.
    pub fn finish(self, now_unix: u64) -> Result<NetworkSummary, &'static str> {
        self.finish_with_state(now_unix).map(|(doc, _)| doc)
    }

    /// The document and, with a profile engine, the profile state to save.
    pub fn finish_with_state(mut self, now_unix: u64) -> Result<(NetworkSummary, Option<ProfileState>), &'static str> {
        if let Some(end) = self.blocks.end_of_file() {
            self.block(end);
        }
        if self.blocks.new_conflict { return Err("network_summary_conflict_reread_required"); }
        let period = self.opts.period;
        let slot_secs = self.opts.slot_secs;
        let mut caps = Vec::new();
        let top = self.opts.top;

        // Coverage.
        let expected = (period.to_unix - period.from_unix) / slot_secs;
        let (mut complete, mut partial, mut missing, mut not_counted, mut restarts, mut overflow, mut checked) =
            (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        let mut reasons: BTreeMap<&'static str, u64> = BTreeMap::new();
        let mut ranges: Vec<MissingRange> = Vec::new();
        let mut ranges_omitted = 0u64;
        let earliest = self.inputs.earliest_checked_slot;
        let latest = self.inputs.latest_checked_slot;
        let place = |t: u64| match (earliest, latest) {
            (Some(e), _) if t < e => "before_earliest_checked_slot",
            (_, Some(l)) if t > l => "after_latest_checked_slot",
            (None, None) => "no_checked_slot",
            _ => "between_checked_slots",
        };
        let mut t = period.from_unix;
        let mut upstream_until = 0;
        while t < period.to_unix {
            if let Some(end) = self.upstream_ranges.get(&t) { upstream_until = upstream_until.max(*end); }
            if t < upstream_until && let Some(s) = self.slots.get_mut(&t) { s.gaps.add(Gaps::UPSTREAM_LOSS); }
            let seen = self.slots.get(&t);
            let (verified, unverified) = seen.map_or((0, 0), |s| (s.verified, s.unverified));
            if unverified > 0 {
                not_counted += 1;
            }
            if verified > 1 {
                restarts += 1;
            }
            if seen.is_some_and(|s| s.overflow) {
                overflow += 1;
            }
            match (verified, seen) {
                (0, _) | (_, None) => {
                    missing += 1;
                    let p = place(t);
                    let extend = matches!(ranges.last(), Some(r) if r.to_unix == t && r.place == p);
                    if extend {
                        if let Some(r) = ranges.last_mut() {
                            r.to_unix = t + slot_secs;
                            r.slots += 1;
                        }
                    } else if ranges.len() < MAX_MISSING_RANGES {
                        ranges.push(MissingRange { from_unix: t, to_unix: t + slot_secs, slots: 1, place: p });
                    } else {
                        ranges_omitted += 1;
                    }
                }
                (1, Some(s)) if s.finality_witnessed && s.gaps.is_empty() && s.unverified == 0 && !s.unidentified && !s.overflow => {
                    checked += 1;
                    complete += 1;
                }
                (_, Some(s)) => {
                    checked += 1;
                    partial += 1;
                    if !s.finality_witnessed && !s.unidentified && s.gaps.is_empty() && !s.overflow {
                        bump(reasons.entry("finality_unconfirmed").or_insert(0));
                    }
                    if s.unidentified {
                        bump(reasons.entry("unidentified_block").or_insert(0));
                    }
                    if s.overflow {
                        bump(reasons.entry("folded_keys").or_insert(0));
                    }
                    for label in s.gaps.labels() {
                        bump(reasons.entry(label).or_insert(0));
                    }
                    if s.verified > 1 {
                        bump(reasons.entry("restart_segments").or_insert(0));
                    }
                    if s.unverified > 0 {
                        bump(reasons.entry("block_not_counted").or_insert(0));
                    }
                }
            }
            t += slot_secs;
        }
        if ranges_omitted > 0 {
            caps.push(CapHit { list: "coverage.no_verified_coverage_ranges", cap: MAX_MISSING_RANGES, omitted: ranges_omitted });
        }

        // Inside to inside.
        let n = self.nets.names.len();
        let mut seen_pairs: Vec<NetworkPairSeen> = self
            .inside_pairs
            .iter()
            .map(|((a, b), t)| NetworkPairSeen { src_network: self.nets.name(Some(*a)), dst_network: self.nets.name(Some(*b)), traffic: *t })
            .collect();
        seen_pairs.sort_by(|x, y| {
            y.traffic.flows.cmp(&x.traffic.flows).then_with(|| (&x.src_network, &x.dst_network).cmp(&(&y.src_network, &y.dst_network)))
        });
        if seen_pairs.len() > MAX_NETWORK_PAIRS {
            caps.push(CapHit { list: "coverage.inside_to_inside.pairs_seen", cap: MAX_NETWORK_PAIRS, omitted: (seen_pairs.len() - MAX_NETWORK_PAIRS) as u64 });
            seen_pairs.truncate(MAX_NETWORK_PAIRS);
        }
        let mut not_seen = Vec::new();
        let mut not_seen_omitted = 0u64;
        for a in 0..n {
            for b in 0..n {
                if self.inside_pairs.contains_key(&(a, b)) {
                    continue;
                }
                let (Some(na), Some(nb)) = (self.nets.cidrs.get(a), self.nets.cidrs.get(b)) else { continue };
                let (ha, hb) = (nth_host(na, 1), nth_host(nb, if a == b { 2 } else { 1 }));
                let cov = self.nets.vantage.classify(ha, hb);
                if cov == Coverage::Unknown(crate::vantage::UnknownWhy::FamilyMismatch) {
                    continue;
                }
                let word = match cov {
                    Coverage::NotCovered(_) => "not_covered",
                    Coverage::Covered if checked == 0 => "no_verified_coverage",
                    Coverage::Covered => "no_retained_pair_evidence",
                    Coverage::Unknown(_) => "unknown_coverage",
                };
                if not_seen.len() < MAX_NETWORK_PAIRS {
                    not_seen.push(NetworkPairNotSeen {
                        src_network: self.nets.name(Some(a)),
                        dst_network: self.nets.name(Some(b)),
                        word,
                        vantage: cov.label(),
                    });
                } else {
                    not_seen_omitted += 1;
                }
            }
        }
        if not_seen_omitted > 0 {
            caps.push(CapHit { list: "coverage.inside_to_inside.pairs_not_seen", cap: MAX_NETWORK_PAIRS, omitted: not_seen_omitted });
        }
        let inside_seen = self.inside_total.flows > 0;
        let statement = if inside_seen {
            format!("Records between inside networks were seen in this period: {} flows.", self.inside_total.flows)
        } else if checked == 0 {
            "No slot of this period has verified coverage: nothing can be said about records between inside networks.".to_owned()
        } else if n == 1 {
            format!("No retained record identifies traffic between inside addresses in the {checked} checked slots (one inside network is named).")
        } else {
            format!("No retained record identifies traffic between two inside networks in the {checked} checked slots.")
        };

        // Devices.
        let mut per_net_devices = vec![0u64; n];
        for ip in self.devices.keys() {
            if let Some(c) = self.nets.of_ip(*ip).and_then(|i| per_net_devices.get_mut(i)) {
                *c += 1;
            }
        }
        let devices_capped = self.devices_omitted_flows > 0;
        if devices_capped {
            caps.push(CapHit { list: "devices (flows of untracked devices)", cap: MAX_DEVICES, omitted: self.devices_omitted_flows });
        }
        let networks = (0..n)
            .map(|i| NetworkFacts {
                name: self.nets.name(Some(i)),
                cidr: self.nets.cidrs.get(i).map(ToString::to_string).unwrap_or_default(),
                to_internet: self.per_net_out.get(i).copied().unwrap_or_default(),
                from_internet: self.per_net_in.get(i).copied().unwrap_or_default(),
                to_inside: self.per_net_to_inside.get(i).copied().unwrap_or_default(),
                from_inside: self.per_net_from_inside.get(i).copied().unwrap_or_default(),
                devices_seen: per_net_devices.get(i).copied().unwrap_or(0),
                devices_seen_at_least: devices_capped,
            })
            .collect();
        let mut devs: Vec<(&IpAddr, &Device)> = self.devices.iter().collect();
        devs.sort_by(|a, b| (b.1.sent.rank() + b.1.received.rank()).cmp(&(a.1.sent.rank() + a.1.received.rank())).then_with(|| a.0.cmp(b.0)));
        let devices_top = devs
            .into_iter()
            .take(top)
            .map(|(ip, d)| DeviceFacts {
                address: ip.to_string(),
                network: self.nets.name(self.nets.of_ip(*ip)),
                sent: d.sent,
                received: d.received,
            })
            .collect();

        // Doors.
        if self.door_keys_omitted_flows > 0 {
            caps.push(CapHit { list: "doors.candidate_keys (flows not considered)", cap: MAX_DOOR_KEYS, omitted: self.door_keys_omitted_flows });
        }
        if self.doors_found > MAX_LISTED_DOORS as u64 {
            caps.push(CapHit { list: "doors.items", cap: MAX_LISTED_DOORS, omitted: self.doors_found - MAX_LISTED_DOORS as u64 });
        }
        let table_views: Option<HashMap<DoorKey, (bool, DoorTableView)>> = self.door_table.as_ref().map(|t| {
            t.doors
                .iter()
                .filter_map(|d| {
                    let view = DoorTableView {
                        first_seen: d.first_seen,
                        last_seen: d.last_seen,
                        learned: d.learned,
                        outside_count: d.outside.len(),
                        outside_count_at_least: d.outside_at_least,
                        bytes_from_outside: d.bytes_from_outside,
                        bytes_to_outside: d.bytes_to_outside,
                    };
                    d.key().map(|k| (k, (d.learned, view)))
                })
                .collect()
        });
        let items: Vec<DoorFacts> = self
            .listed_doors
            .iter()
            .enumerate()
            .filter_map(|(i, k)| {
                let acc = self.door_keys.get(k)?;
                let sums = self.door_sums.get(i)?;
                let table = table_views.as_ref().and_then(|m| m.get(k)).map(|(_, v)| v.clone());
                let new_in_period = match &table {
                    _ if sums.seen_before => Some(false),
                    Some(v) if v.first_seen < period.from_unix as f64 => Some(false),
                    Some(v) if v.first_seen < period.to_unix as f64 => Some(true),
                    _ => None,
                };
                Some(DoorFacts {
                    inside: k.inside.to_string(),
                    network: self.nets.name(self.nets.of_ip(k.inside)),
                    proto: k.proto,
                    proto_name: ip_protocol_name(k.proto),
                    port: k.port,
                    outside_count: acc.distinct,
                    outside_count_at_least: acc.at_least,
                    outside_addresses: acc.peers.iter().map(|(a, _)| a.to_string()).collect(),
                    first_slot_unix: sums.first,
                    last_slot_unix: sums.last,
                    met_rule_slot_unix: acc.qualified_at,
                    from_outside: sums.from_outside,
                    inside_to_listed_addresses_any_port: sums.to_peers,
                    seen_before_period_in_files: sums.seen_before,
                    new_in_period,
                    door_table: table,
                })
            })
            .collect();
        let table_inventory = table_views.map(|views| {
            let learned = views.values().filter(|(l, _)| *l).count() as u64;
            let doors_in_table = views.len() as u64;
            let mut rows: Vec<(DoorKey, bool, DoorTableView)> = views.into_iter().map(|(k, (l, v))| (k, l, v)).collect();
            rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.last_seen.total_cmp(&a.2.last_seen)).then_with(|| a.0.cmp(&b.0)));
            if rows.len() > MAX_TABLE_DOORS_LISTED {
                caps.push(CapHit { list: "doors.table_inventory.items", cap: MAX_TABLE_DOORS_LISTED, omitted: (rows.len() - MAX_TABLE_DOORS_LISTED) as u64 });
                rows.truncate(MAX_TABLE_DOORS_LISTED);
            }
            TableInventory {
                means: TABLE_INVENTORY_MEANS,
                doors: doors_in_table,
                learned,
                listed: rows.len(),
                list_cap: MAX_TABLE_DOORS_LISTED,
                items: rows
                    .into_iter()
                    .map(|(k, learned, view)| TableDoor {
                        inside: k.inside.to_string(),
                        network: self.nets.name(self.nets.of_ip(k.inside)),
                        proto: k.proto,
                        proto_name: ip_protocol_name(k.proto),
                        port: k.port,
                        learned,
                        door_table: view,
                        met_rule_in_period: self.door_index.contains_key(&k),
                    })
                    .collect(),
            }
        });
        let doors = DoorsFacts {
            rule: format!(
                "The same inside address, protocol and port reached from at least {} distinct outside addresses whose slots lie within {} seconds of each other (outside-to-inside lines of checked blocks; up to 16 addresses kept per door, the longest unseen giving way).",
                self.opts.door_min_outside, self.opts.door_window_secs
            ),
            min_outside_addresses: self.opts.door_min_outside,
            window_secs: self.opts.door_window_secs,
            found: self.doors_found,
            items,
            door_table_read: self.door_table.is_some(),
            table_inventory,
        };

        // Uploads.
        if self.uploads_omitted_flows > 0 {
            caps.push(CapHit { list: "upload_destinations (flows of untracked pairs)", cap: MAX_UPLOAD_PAIRS, omitted: self.uploads_omitted_flows });
        }
        let mut ups: Vec<(&(IpAddr, IpAddr), &Traffic)> = self.uploads.iter().collect();
        ups.sort_by(|a, b| b.1.rank().cmp(&a.1.rank()).then_with(|| a.0.cmp(b.0)));
        let upload_destinations_top = ups
            .into_iter()
            .take(top)
            .map(|((i, o), t)| UploadFacts {
                inside: i.to_string(),
                inside_network: self.nets.name(self.nets.of_ip(*i)),
                outside: o.to_string(),
                traffic: *t,
                geo: self.geo.as_deref_mut().and_then(|g| match g.lookup(*o) {
                    Lookup::Public(info) => Some(info),
                    Lookup::Local(_) => None,
                }),
            })
            .collect();

        let protocols = self
            .protocols
            .iter()
            .map(|(p, t)| ProtocolFacts { number: *p, name: ip_protocol_name(*p), traffic: *t })
            .collect();

        let alerts = self.alerts.map(|acc| {
            if acc.omitted > 0 {
                caps.push(CapHit { list: "alerts.by_kind_and_network", cap: MAX_ALERT_GROUPS, omitted: acc.omitted });
            }
            let mut groups: Vec<(String, String, u64)> = acc.groups.into_iter().map(|((k, n), c)| (k, n, c)).collect();
            groups.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| (&a.0, &a.1).cmp(&(&b.0, &b.1))));
            AlertFacts { by_kind_and_network: groups, ..acc.facts }
        });

        let nets = &self.nets;
        let gateway_events = self.gateway.map(|acc| {
            let mut f = acc.facts;
            for (list, cap, omitted) in [
                ("gateway_events.by_category", MAX_CATEGORIES, acc.categories_omitted),
                ("gateway_events.signatures", MAX_SIGNATURES, acc.signatures_omitted),
                ("gateway_events.blocks", MAX_BLOCK_GROUPS, acc.blocks_omitted),
                ("gateway_events.admin_signins", MAX_SIGNIN_SOURCES, acc.signins_omitted),
            ] {
                if omitted > 0 {
                    caps.push(CapHit { list, cap, omitted });
                }
            }
            let mut cats: Vec<(String, u64)> = acc.categories.into_iter().collect();
            cats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            f.by_category = cats;
            let mut sigs: Vec<SignatureFacts> = acc
                .signatures
                .into_iter()
                .map(|((signature, signature_id), s)| SignatureFacts {
                    signature,
                    signature_id,
                    count: s.count,
                    first: s.first,
                    last: s.last,
                    inside_addresses: s.inside,
                    inside_addresses_at_least: s.at_least,
                })
                .collect();
            sigs.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| (&a.signature, &a.signature_id).cmp(&(&b.signature, &b.signature_id))));
            if sigs.len() > top {
                caps.push(CapHit { list: "gateway_events.signatures (top)", cap: top, omitted: (sigs.len() - top) as u64 });
                sigs.truncate(top);
            }
            f.signatures = sigs;
            f.block_groups = acc.blocks.len() as u64;
            let mut blocks: Vec<(BlockKey, TimedCount)> = acc.blocks.into_iter().collect();
            blocks.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
            if blocks.len() > top {
                caps.push(CapHit { list: "gateway_events.blocks (top)", cap: top, omitted: (blocks.len() - top) as u64 });
                blocks.truncate(top);
            }
            f.blocks = blocks
                .into_iter()
                .map(|((src, dst, dst_port, transport), c)| {
                    let inside = |ip: Option<IpAddr>| ip.map(|a| nets.of_ip(a).is_some());
                    let direction = match (inside(src), inside(dst)) {
                        (Some(false), Some(true)) => "inbound",
                        (Some(true), Some(false)) => "outbound",
                        (Some(true), Some(true)) => "inside",
                        (Some(false), Some(false)) => "outside",
                        _ => "unknown",
                    };
                    BlockFacts {
                        src: src.map(|a| a.to_string()),
                        dst: dst.map(|a| a.to_string()),
                        dst_port,
                        transport,
                        direction,
                        count: c.count,
                        first: c.first,
                        last: c.last,
                    }
                })
                .collect();
            let mut signins: Vec<(IpAddr, TimedCount)> = acc.signins.into_iter().collect();
            signins.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
            if signins.len() > top {
                caps.push(CapHit { list: "gateway_events.admin_signins (top)", cap: top, omitted: (signins.len() - top) as u64 });
                signins.truncate(top);
            }
            f.admin_signins = signins
                .into_iter()
                .map(|(ip, c)| SigninFacts {
                    source: ip.to_string(),
                    network: nets.name(nets.of_ip(ip)),
                    count: c.count,
                    first: c.first,
                    last: c.last,
                })
                .collect();
            f
        });

        let (device_profiles, device_deviations, lateral_sweeps, profile_state) = match self.profiles.take() {
            Some(e) => {
                let (facts, deviations, sweeps, state) = e.finish_with_sweeps();
                (Some(facts), Some(deviations), sweeps, Some(state))
            }
            None => (None, None, None, None),
        };
        if let Some(s) = lateral_sweeps.as_ref().filter(|s| s.items_omitted > 0) {
            caps.push(CapHit { list: "lateral_sweeps.items", cap: MAX_LISTED_SWEEPS, omitted: s.items_omitted });
        }
        let geo_summary = self.geo.take().map(|geo| {
            let acc = std::mem::take(&mut self.geo_acc);
            if acc.asns_omitted_flows > 0 {
                caps.push(CapHit { list: "geo_summary.asns (flows of untracked ASNs)", cap: MAX_GEO_ASNS, omitted: acc.asns_omitted_flows });
            }
            let mut countries: Vec<(CountryCode, GeoTraffic)> = acc.countries.into_iter().collect();
            countries.sort_by(|a, b| b.1.rank().cmp(&a.1.rank()).then_with(|| a.0.cmp(&b.0)));
            let countries_seen = countries.len() as u64;
            let mut asns: Vec<(u32, GeoTraffic)> = acc.asns.into_iter().collect();
            asns.sort_by(|a, b| b.1.rank().cmp(&a.1.rank()).then_with(|| a.0.cmp(&b.0)));
            let asns_seen = asns.len() as u64;
            let orgs = acc.orgs;
            GeoSummary {
                geo_status: geo.status().clone(),
                lines_with_outside_peer: acc.lines,
                countries_seen,
                top_countries: countries.into_iter().take(top).map(|(c, t)| GeoCountryFacts { country: c.as_str().to_owned(), traffic: t }).collect(),
                asns_seen,
                asns_seen_at_least: acc.asns_omitted_flows > 0,
                top_asns: asns.into_iter().take(top).map(|(a, t)| GeoAsnFacts { asn: a, org: orgs.get(&a).cloned(), traffic: t }).collect(),
                no_country: acc.no_country,
                local_space_flows: acc.local,
                new_countries_seen: device_profiles.as_ref().map(|f| f.new_site_countries.clone()).unwrap_or_default(),
                new_countries_known: device_profiles.is_some(),
                means: GEO_MEANS,
            }
        });
        let mut limits = LIMITS.to_vec();
        if geo_summary.is_some() {
            limits.push(GEO_LIMIT);
        }
        if device_profiles.is_some() {
            limits.push(PROFILE_LIMIT);
        }
        let doc = NetworkSummary {
            schema: NETWORK_SUMMARY_SCHEMA,
            generated_at_unix: now_unix,
            period,
            coverage: CoverageFacts {
                slot_secs,
                slots_expected: expected,
                slots_complete: complete,
                slots_partial: partial,
                slots_without_verified_coverage: missing,
                slots_with_blocks_not_counted: not_counted,
                slots_with_restart_segments: restarts,
                partial_reasons: reasons,
                slots_with_overflow: overflow,
                keyed: self.keyed,
                folded: self.folded,
                trailer_flows: self.trailer_flows,
                trailer_flows_saturated: self.trailer_flows_saturated,
                no_verified_coverage_ranges: ranges,
                no_verified_coverage_means: NO_VERIFIED_COVERAGE_MEANS,
                gateway_topology_configured: !self.nets.vantage.is_empty(),
                flows_by_vantage: self.by_vantage,
                flows_by_vantage_saturated: self.by_vantage_saturated,
                inside_to_inside: InsideToInside {
                    seen: inside_seen,
                    statement,
                    slots_checked: checked,
                    slots_complete: complete,
                    no_retained_pair_evidence_means: NO_RETAINED_PAIR_EVIDENCE_MEANS,
                    traffic: self.inside_total,
                    pairs_seen: seen_pairs,
                    pairs_not_seen: not_seen,
                },
            },
            inputs: self.inputs,
            networks,
            outside_to_outside: self.outside_to_outside,
            devices_top,
            devices_seen: self.devices.len() as u64,
            doors,
            upload_destinations_top,
            protocols,
            alerts,
            gateway_events,
            caps_hit: caps,
            limits,
            geo_summary,
            device_profiles,
            device_deviations,
            lateral_sweeps,
        };
        Ok((doc, profile_state))
    }
}

const GEO_LIMIT: &str = "Countries and ASNs come from local database files only. They describe where an address block is registered or routed, not where a host or person is, and they are only as current as the files.";

const PROFILE_LIMIT: &str = "Device profiles learn from what crosses the gateway. Devices on one subnet talking to each other are not seen; a device still learning raises nothing; a deviation is a change against the device's own past, never proof of compromise. Connections a device opens to ports 32768 and above look like replies and are not learned; traffic from outside to a device never counts as its own activity.";

/// A strict JSON object from one line (duplicate keys refused), at most `max` bytes.
fn json_object(max: usize) -> impl Fn(&[u8]) -> Option<serde_json::Map<String, serde_json::Value>> {
    move |raw| {
        if raw.len() > max {
            return None;
        }
        match spud_proto::strict::from_slice::<serde_json::Value>(raw, &spud_proto::strict::Limits::with_max_bytes(max)) {
            Ok(serde_json::Value::Object(o)) => Some(o),
            _ => None,
        }
    }
}

/// A short printable text value, or `None`.
fn text(v: Option<&serde_json::Value>) -> Option<&str> {
    let s = v?.as_str()?;
    (!s.is_empty() && s.len() <= MAX_TEXT_BYTES && !s.chars().any(char::is_control)).then_some(s)
}

/// `observed_at` as Unix seconds: a number, or an RFC 3339 text.
fn event_time(v: Option<&serde_json::Value>) -> Option<f64> {
    match v? {
        serde_json::Value::Number(n) => n.as_f64().filter(|t| t.is_finite() && *t >= 0.0),
        serde_json::Value::String(s) if s.len() <= 64 => {
            let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
            let secs = t.unix_timestamp_nanos() as f64 / 1e9;
            (secs >= 0.0).then_some(secs)
        }
        _ => None,
    }
}

/// Leave one byte for the newline and refuse a whole write before extending the buffer.
#[derive(Default)]
struct SummaryBytes(Vec<u8>);

impl io::Write for SummaryBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() >= MAX_SUMMARY_BYTES.saturating_sub(self.0.len()) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encode a single compact JSON line. A document too large for the readers never
/// reaches the atomic writer or advances the saved profile state.
pub fn encode(summary: &NetworkSummary) -> Result<Vec<u8>, &'static str> {
    let mut out = SummaryBytes::default();
    serde_json::to_writer(&mut out, summary).map_err(|err| {
        if err.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            "network_summary_too_large"
        } else {
            "network_summary_encode_failed"
        }
    })?;
    out.0.push(b'\n');
    Ok(out.0)
}

#[cfg(test)]
mod tests;
