//! Conversation summary: who talked to whom, per fixed time slot.
//!
//! For each slot (five minutes by default) the collector keeps one entry per key — source address,
//! destination address, destination port, IP protocol — with the number of flows, bytes and
//! packets seen in that slot. When the slot ends, the entries are written as canonical JSON lines
//! (sorted keys) to an owner-only file, followed by one `slot` trailer line that closes the block.
//! A reader later builds a map of usual conversations from these lines.
//!
//! Rules:
//! - **Bounded.** At most `max_keys_per_slot` keys per slot. Flows for further keys are folded into
//!   one `overflow` line for that slot and counted in health; nothing is dropped silently.
//! - **Never scaled.** Bytes and packets are summed exactly as exported. A flow without a byte or
//!   packet count adds nothing to that sum and is counted in `flows_without_bytes` /
//!   `flows_without_packets` instead, never as a stand-in zero. The sampling facts the collector
//!   recorded are carried as they are (`sampling_mixed` when flows of one key disagree).
//! - **Vantage.** Each pair line says whether the pair crosses the gateway or stays inside one
//!   subnet ([`crate::vantage`]), so a reader can say "not covered" rather than "never seen".
//! - **Whole blocks.** A slot's lines are encoded first and appended in one write, so a slot is
//!   never split across a rotation. A failed append is cut back to where it began; if that fails
//!   the file is switched off until restart. Each writer starts its segment with a `start` line
//!   that says what it found at the end of the file (a whole block, a cut block or a cut line), so
//!   a block a restart interrupted, and a slot written by two writers, stay visible as such.
//! - **Complete means known.** The trailer's `complete` is true only when the writer saw the slot
//!   from its start to its end with no gap over [`GAP_TOLERANCE_NS`] in its time readings, no
//!   backward clock step, no record dropped on its way to the summary and no loss the collector
//!   counted (kernel socket drops, missing sequence numbers). Otherwise `incomplete` lists why
//!   ([`Gaps`]) and the slot has no verified coverage. A closed slot is held for
//!   [`UPSTREAM_SETTLE_NS`] before it is written, so late-noticed loss still marks it.
//! - **Off the receive thread.** The summary runs on the optional outputs' writer thread
//!   ([`crate::optional`]); an unopenable file switches it off and never stops the collector.
//! - **Time is an argument.** Slots are decided from the collector's receipt time on each record
//!   and from the wall time passed to [`ConversationTable::tick`]; nothing here reads a clock.
//!
//! [`parse_summary_line`] reads one line back into a typed [`SummaryLine`], strictly: the line must
//! be exactly what this module writes, byte for byte.

use crate::error::FlowError;
use crate::model::{FlowRecord, SamplingMeta, ScopedRate, normalize_ip, proto_name};
use crate::output::{MAX_MAX_RECORD_FILE_BYTES, MIN_MAX_RECORD_FILE_BYTES};
use crate::vantage::{Coverage, GatewayVantage};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// The schema for pair, overflow, start and clock-gap lines and historical slot trailers.
/// Version 2 added the `start` line and the trailer's `incomplete` list; a version 1 line is refused.
pub const SUMMARY_SCHEMA: &str = "spudguard.flow_conversations/v2";
/// Trailers produced by writers that can witness a preceding slot's finality.
pub const SLOT_SCHEMA: &str = "spudguard.flow_conversations/v3";
/// Default slot length, in seconds.
pub const DEFAULT_SLOT_SECS: u64 = 300;
/// Shortest accepted slot, in seconds.
pub const MIN_SLOT_SECS: u64 = 60;
/// Longest accepted slot, in seconds.
pub const MAX_SLOT_SECS: u64 = 3_600;
/// Default cap on keys in one slot.
pub const DEFAULT_MAX_KEYS_PER_SLOT: usize = 4_096;
/// Largest historical key cap the report accepts.
pub const MAX_MAX_KEYS_PER_SLOT: usize = 65_536;
/// Largest key cap accepted by the collector.
pub const MAX_COLLECTOR_KEYS_PER_SLOT: usize = 4_096;
/// Default cap on the summary file, in bytes (32 MiB); one rotated `.1` file is kept beside it.
pub const DEFAULT_MAX_SUMMARY_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Longest summary line, newline included. Every line this module writes fits.
pub const MAX_SUMMARY_LINE_BYTES: usize = 1_024;

const SECOND_NS: u64 = 1_000_000_000;
const DAY_SECS: u64 = 86_400;

fn default_slot_secs() -> u64 {
    DEFAULT_SLOT_SECS
}

fn default_max_keys() -> usize {
    DEFAULT_MAX_KEYS_PER_SLOT
}

fn default_max_file_bytes() -> u64 {
    DEFAULT_MAX_SUMMARY_FILE_BYTES
}

/// The optional `conversation_summary` section of the service configuration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryConfig {
    /// Absolute path of the summary file (appended, `0600`, in a private directory).
    pub path: PathBuf,
    /// Slot length in seconds (`60..=3600`, dividing a day evenly; default 300).
    #[serde(default = "default_slot_secs")]
    pub slot_secs: u64,
    /// Keys kept per slot before further keys fold into the overflow line (`1..=4096`, default 4096).
    #[serde(default = "default_max_keys")]
    pub max_keys_per_slot: usize,
    /// Cap on the summary file in bytes (`1 MiB..=4 GiB`, default 32 MiB), rotated to one `.1` file.
    /// It must hold one full slot: at least `(max_keys_per_slot + 2) * 1024` bytes.
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
}

impl SummaryConfig {
    /// Refuse values the writer cannot honour.
    pub fn validate(&self) -> Result<(), FlowError> {
        if !crate::intel_feed::plain_absolute_file(&self.path) {
            return Err(FlowError::Config("summary_path_invalid"));
        }
        if !slot_secs_ok(self.slot_secs) {
            return Err(FlowError::Config("summary_slot_out_of_range"));
        }
        if !(1..=MAX_COLLECTOR_KEYS_PER_SLOT).contains(&self.max_keys_per_slot) {
            return Err(FlowError::Config("summary_key_cap_out_of_range"));
        }
        if !(MIN_MAX_RECORD_FILE_BYTES..=MAX_MAX_RECORD_FILE_BYTES).contains(&self.max_file_bytes) {
            return Err(FlowError::Config("summary_file_limit_out_of_range"));
        }
        if self.max_file_bytes < max_block_bytes(self.max_keys_per_slot) {
            return Err(FlowError::Config("summary_file_limit_below_one_slot"));
        }
        Ok(())
    }

    /// Estimate for two slot tables, the typed lines and up to two encoding buffers.
    pub fn memory_estimate_bytes(&self) -> u64 {
        self.table_estimate_bytes()
            .saturating_add((self.max_keys_per_slot as u64).saturating_mul(std::mem::size_of::<SummaryLine>() as u64))
            .saturating_add(max_block_bytes(self.max_keys_per_slot).saturating_mul(2))
    }

    pub(crate) fn table_estimate_bytes(&self) -> u64 {
        let per_key = 4 * std::mem::size_of::<(ConversationKey, PairEntry)>();
        (self.max_keys_per_slot as u64).saturating_mul(per_key as u64)
    }

    /// The rotated file kept beside the summary file (`<path>.1`).
    pub fn rotated_path(&self) -> Option<PathBuf> {
        let mut name = self.path.file_name()?.to_os_string();
        name.push(".1");
        Some(self.path.with_file_name(name))
    }
}

fn slot_secs_ok(secs: u64) -> bool {
    (MIN_SLOT_SECS..=MAX_SLOT_SECS).contains(&secs) && DAY_SECS.is_multiple_of(secs)
}

/// Largest block one slot can produce: every pair line, the overflow line and the trailer.
fn max_block_bytes(max_keys: usize) -> u64 {
    let lines = u64::try_from(max_keys).unwrap_or(u64::MAX).saturating_add(2);
    lines.saturating_mul(MAX_SUMMARY_LINE_BYTES as u64)
}

/// Start of the slot containing `unix_ns`, in Unix seconds.
pub fn slot_start_unix(unix_ns: u64, slot_secs: u64) -> u64 {
    let secs = unix_ns / SECOND_NS;
    match slot_secs {
        0 => secs,
        s => secs - secs % s,
    }
}

/// One conversation key. Addresses are normalised (IPv4-mapped IPv6 becomes IPv4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConversationKey {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// Destination port (0 when the protocol has none).
    pub dst_port: u16,
    /// IP protocol number.
    pub proto: u8,
}

impl ConversationKey {
    /// The key of one record.
    pub fn of(rec: &FlowRecord) -> Self {
        ConversationKey {
            src: normalize_ip(rec.src_addr),
            dst: normalize_ip(rec.dst_addr),
            dst_port: rec.dst_port,
            proto: rec.proto,
        }
    }
}

/// What the summary reads from one record: a fixed-size copy, made on the receive thread without
/// allocating and handed to the optional outputs' writer thread ([`crate::optional`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SummaryFlow {
    /// The key.
    pub key: ConversationKey,
    /// The collector's receipt time, Unix nanoseconds.
    pub received_ns: u64,
    /// Byte count when present; never scaled.
    pub bytes: Option<u64>,
    /// Packet count when present; never scaled.
    pub packets: Option<u64>,
    /// The sampling facts the collector recorded.
    pub sampling: SamplingMeta,
}

impl From<&FlowRecord> for SummaryFlow {
    fn from(rec: &FlowRecord) -> Self {
        SummaryFlow {
            key: ConversationKey::of(rec),
            received_ns: rec.received_ns,
            bytes: rec.byte_count.value(),
            packets: rec.packet_count.value(),
            sampling: rec.sampling,
        }
    }
}

/// Counts for one key (or the overflow) in one slot. Never scaled for sampling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotCounts {
    /// Flow records seen.
    pub flows: u64,
    /// Sum of the byte counts that were present.
    pub bytes: u64,
    /// Sum of the packet counts that were present.
    pub packets: u64,
    /// Flows that carried no byte count (they add nothing to `bytes`).
    pub flows_without_bytes: u64,
    /// Flows that carried no packet count (they add nothing to `packets`).
    pub flows_without_packets: u64,
    /// A sum reached `u64::MAX` and stopped there.
    pub counter_saturated: bool,
}

impl SlotCounts {
    fn add(&mut self, bytes: Option<u64>, packets: Option<u64>) {
        self.flows = self.flows.saturating_add(1);
        match bytes {
            Some(b) => self.bytes = sat_add(self.bytes, b, &mut self.counter_saturated),
            None => self.flows_without_bytes = self.flows_without_bytes.saturating_add(1),
        }
        match packets {
            Some(p) => self.packets = sat_add(self.packets, p, &mut self.counter_saturated),
            None => self.flows_without_packets = self.flows_without_packets.saturating_add(1),
        }
    }

    fn check(&self) -> Result<(), &'static str> {
        if self.flows == 0 || self.flows_without_bytes > self.flows || self.flows_without_packets > self.flows {
            return Err("summary_counts_inconsistent");
        }
        Ok(())
    }
}

fn sat_add(a: u64, b: u64, saturated: &mut bool) -> u64 {
    match a.checked_add(b) {
        Some(v) => {
            *saturated |= v == u64::MAX;
            v
        }
        None => {
            *saturated = true;
            u64::MAX
        }
    }
}

/// The sampling facts of one key's flows, as the collector recorded them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SamplingFact {
    /// Every flow of the key carried these facts.
    Uniform(SamplingMeta),
    /// Flows of the key carried different facts.
    Mixed,
}

impl SamplingFact {
    fn fold(self, next: SamplingMeta) -> Self {
        match self {
            SamplingFact::Uniform(seen) if seen == next => self,
            _ => SamplingFact::Mixed,
        }
    }
}

/// One key's entry in an open slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairEntry {
    /// The counts.
    pub counts: SlotCounts,
    /// The sampling facts.
    pub sampling: SamplingFact,
}

/// Why a slot's coverage is not known to be complete. A slot is `complete` only when none of these
/// happened: the writer saw it from its start to its end, with no gap in its own time readings,
/// no backward clock step, no record dropped on the way to it and no loss the collector noticed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gaps(u8);

/// Every reason with its label, in the order they are written.
const GAP_LABELS: [(Gaps, &str); 7] = [
    (Gaps::CLOCK_STEP_BACKWARD, "clock_step_backward"),
    (Gaps::HANDOFF_DROPS, "handoff_drops"),
    (Gaps::OBSERVATION_GAP, "observation_gap"),
    (Gaps::STARTED_MID_SLOT, "started_mid_slot"),
    (Gaps::STOPPED_MID_SLOT, "stopped_mid_slot"),
    (Gaps::UPSTREAM_LOSS, "upstream_loss"),
    (Gaps::CLOCK_STEP_FORWARD, "clock_step_forward"),
];

impl Gaps {
    /// None: complete.
    pub const NONE: Gaps = Gaps(0);
    /// The wall clock went back by more than [`GAP_TOLERANCE_NS`] (later records were folded in).
    pub const CLOCK_STEP_BACKWARD: Gaps = Gaps(1);
    /// Records were dropped on the way from the receive thread to the summary (its queue was full).
    pub const HANDOFF_DROPS: Gaps = Gaps(2);
    /// Two consecutive time readings (records or the once-a-second clock) were more than
    /// [`GAP_TOLERANCE_NS`] apart: a stall, a forward clock step or a pause. Nothing is known in between.
    pub const OBSERVATION_GAP: Gaps = Gaps(4);
    /// The writer started after the slot began.
    pub const STARTED_MID_SLOT: Gaps = Gaps(8);
    /// The writer stopped before the slot ended.
    pub const STOPPED_MID_SLOT: Gaps = Gaps(16);
    /// The collector counted datagrams dropped by the kernel or missing sequence numbers while the
    /// slot was open (or within the settle time after it).
    pub const UPSTREAM_LOSS: Gaps = Gaps(32);
    /// Wall time advanced faster than the monotonic clock near a slot boundary.
    pub const CLOCK_STEP_FORWARD: Gaps = Gaps(64);

    /// True when no reason applies.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// True when every reason in `other` applies.
    pub fn contains(self, other: Gaps) -> bool {
        self.0 & other.0 == other.0
    }

    /// Add reasons.
    pub fn add(&mut self, other: Gaps) {
        self.0 |= other.0;
    }

    /// The labels, in their fixed order.
    pub fn labels(self) -> Vec<&'static str> {
        GAP_LABELS.iter().filter(|(g, _)| self.contains(*g)).map(|(_, l)| *l).collect()
    }

    fn from_labels(labels: &[String]) -> Result<Gaps, &'static str> {
        let mut out = Gaps::NONE;
        let mut next = 0usize;
        for label in labels {
            let at = GAP_LABELS.iter().position(|(_, l)| *l == label.as_str()).ok_or("summary_incomplete_invalid")?;
            if at < next {
                return Err("summary_incomplete_invalid");
            }
            next = at.saturating_add(1);
            if let Some((g, _)) = GAP_LABELS.get(at) {
                out.add(*g);
            }
        }
        Ok(out)
    }
}

/// Two time readings further apart than this (or a step back by more) make the slot's coverage
/// unknown. The writer's own clock reading arrives once a second.
pub const GAP_TOLERANCE_NS: u64 = 2 * SECOND_NS;

#[derive(Debug)]
struct OpenSlot {
    start_unix: u64,
    entries: BTreeMap<ConversationKey, PairEntry>,
    overflow: SlotCounts,
    late_records: u64,
    gaps: Gaps,
}

impl OpenSlot {
    fn new(start_unix: u64) -> Self {
        OpenSlot { start_unix, entries: BTreeMap::new(), overflow: SlotCounts::default(), late_records: 0, gaps: Gaps::NONE }
    }
}

/// A slot that ended: its entries in key order, the overflow and the trailer facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedSlot {
    /// Slot start, Unix seconds.
    pub start_unix: u64,
    /// Slot length, seconds.
    pub slot_secs: u64,
    /// Why coverage is not known to be complete (empty: complete).
    pub gaps: Gaps,
    /// The key cap in force.
    pub keys_cap: u64,
    /// Entries, sorted by key.
    pub pairs: Vec<(ConversationKey, PairEntry)>,
    /// Flows folded because the key cap was reached (`flows == 0` when none).
    pub overflow: SlotCounts,
    /// Records whose receipt time was earlier than this slot (the wall clock stepped back); they
    /// are counted here rather than dropped.
    pub late_records: u64,
}

impl ClosedSlot {
    /// True when the slot's coverage is known to be complete.
    pub fn complete(&self) -> bool {
        self.gaps.is_empty()
    }

    /// End of the slot, Unix nanoseconds.
    pub fn end_ns(&self) -> u64 {
        self.start_unix.saturating_add(self.slot_secs).saturating_mul(SECOND_NS)
    }
}

/// The bounded per-slot table. Pure: time comes from the records and from [`Self::tick`].
#[derive(Debug)]
pub struct ConversationTable {
    next_clock_gap: Gaps,
    slot_secs: u64,
    max_keys: usize,
    last_ns: u64,
    current: OpenSlot,
    flows_folded: u64,
    slots_with_overflow: u64,
    late_records: u64,
}

impl ConversationTable {
    /// A table whose first slot contains `now_unix_ns`. `slot_secs` and `max_keys` must already be
    /// validated (see [`SummaryConfig::validate`]).
    pub fn new(slot_secs: u64, max_keys: usize, now_unix_ns: u64) -> Self {
        let start = slot_start_unix(now_unix_ns, slot_secs);
        let mut current = OpenSlot::new(start);
        if now_unix_ns > start.saturating_mul(SECOND_NS) {
            current.gaps.add(Gaps::STARTED_MID_SLOT);
        }
        ConversationTable {
            next_clock_gap: Gaps::default(),
            slot_secs,
            max_keys,
            last_ns: now_unix_ns,
            current,
            flows_folded: 0,
            slots_with_overflow: 0,
            late_records: 0,
        }
    }

    /// Slot length, seconds.
    pub fn slot_secs(&self) -> u64 {
        self.slot_secs
    }

    /// Start of the open slot, Unix seconds.
    pub fn open_slot_start(&self) -> u64 {
        self.current.start_unix
    }

    /// Keys in the open slot.
    pub fn open_keys(&self) -> usize {
        self.current.entries.len()
    }

    /// Flows folded into overflow lines since start.
    pub fn flows_folded(&self) -> u64 {
        self.flows_folded
    }

    /// Slots in which the key cap was reached since start.
    pub fn slots_with_overflow(&self) -> u64 {
        self.slots_with_overflow
    }

    /// Records counted into a later slot than their receipt time since start.
    pub fn late_records(&self) -> u64 {
        self.late_records
    }

    /// Open a first slot again at `now_unix_ns`, as [`Self::new`] does; the totals since start stay.
    fn restart(&mut self, now_unix_ns: u64) {
        let fresh = ConversationTable::new(self.slot_secs, self.max_keys, now_unix_ns);
        (self.current, self.last_ns, self.next_clock_gap) = (fresh.current, fresh.last_ns, fresh.next_clock_gap);
    }

    /// Account for one time reading; close the open slot first when the reading lies in a later one.
    fn advance(&mut self, t_ns: u64) -> Option<ClosedSlot> {
        if t_ns.saturating_add(GAP_TOLERANCE_NS) < self.last_ns {
            self.current.gaps.add(Gaps::CLOCK_STEP_BACKWARD);
        }
        let gap = t_ns > self.last_ns.saturating_add(GAP_TOLERANCE_NS);
        if gap {
            self.current.gaps.add(Gaps::OBSERVATION_GAP);
        }
        let slot = slot_start_unix(t_ns, self.slot_secs);
        let closed = (slot > self.current.start_unix).then(|| self.roll(slot));
        if closed.is_some() {
            self.current.gaps.add(std::mem::take(&mut self.next_clock_gap));
        }
        if gap && closed.is_some() {
            // The new slot began inside the gap: its start was not observed.
            self.current.gaps.add(Gaps::OBSERVATION_GAP);
        }
        self.last_ns = self.last_ns.max(t_ns);
        closed
    }

    /// Count one record in the slot of its receipt time. When that time is in a later slot, the open
    /// slot is closed first and returned.
    pub fn observe(&mut self, rec: &FlowRecord) -> Option<ClosedSlot> {
        self.observe_flow(&SummaryFlow::from(rec), 0)
    }

    /// Count one record. `drops_before` records were dropped on the way here just before it: the
    /// slot they fell in (the open one, or the next if this record starts it) is marked.
    pub fn observe_flow(&mut self, f: &SummaryFlow, drops_before: u64) -> Option<ClosedSlot> {
        if drops_before > 0 {
            self.current.gaps.add(Gaps::HANDOFF_DROPS);
        }
        let closed = self.advance(f.received_ns);
        if drops_before > 0 && closed.is_some() {
            self.current.gaps.add(Gaps::HANDOFF_DROPS);
        }
        if slot_start_unix(f.received_ns, self.slot_secs) < self.current.start_unix {
            self.current.late_records = self.current.late_records.saturating_add(1);
            self.late_records = self.late_records.saturating_add(1);
        }
        if let Some(entry) = self.current.entries.get_mut(&f.key) {
            entry.counts.add(f.bytes, f.packets);
            entry.sampling = entry.sampling.fold(f.sampling);
        } else if self.current.entries.len() < self.max_keys {
            let mut counts = SlotCounts::default();
            counts.add(f.bytes, f.packets);
            self.current.entries.insert(f.key, PairEntry { counts, sampling: SamplingFact::Uniform(f.sampling) });
        } else {
            if self.current.overflow.flows == 0 {
                self.slots_with_overflow = self.slots_with_overflow.saturating_add(1);
            }
            self.current.overflow.add(f.bytes, f.packets);
            self.flows_folded = self.flows_folded.saturating_add(1);
        }
        closed
    }

    /// Close the open slot when `now_unix_ns` lies in a later one, so a quiet slot still ends.
    pub fn tick(&mut self, now_unix_ns: u64) -> Option<ClosedSlot> {
        self.tick_after_drops(now_unix_ns, 0)
    }

    /// [`Self::tick`] for a clock reading that `drops_before` dropped records preceded.
    pub fn tick_after_drops(&mut self, now_unix_ns: u64, drops_before: u64) -> Option<ClosedSlot> {
        if drops_before > 0 {
            self.current.gaps.add(Gaps::HANDOFF_DROPS);
        }
        let closed = self.advance(now_unix_ns);
        if drops_before > 0 && closed.is_some() {
            self.current.gaps.add(Gaps::HANDOFF_DROPS);
        }
        closed
    }

    /// Mark the open slot: the collector counted loss before its records reached the summary.
    pub fn note_upstream_loss(&mut self) {
        self.current.gaps.add(Gaps::UPSTREAM_LOSS);
    }

    /// Mark the open slot: records were dropped on the way to the summary.
    pub fn note_handoff_drops(&mut self) {
        self.current.gaps.add(Gaps::HANDOFF_DROPS);
    }

    /// Close the open slot at shutdown; it is marked `stopped_mid_slot`.
    pub fn finish(&mut self) -> ClosedSlot {
        let start = self.current.start_unix;
        let mut slot = std::mem::replace(&mut self.current, OpenSlot::new(start));
        slot.gaps.add(Gaps::STOPPED_MID_SLOT);
        self.current.gaps.add(Gaps::STARTED_MID_SLOT);
        self.close(slot)
    }

    fn roll(&mut self, next_start_unix: u64) -> ClosedSlot {
        let slot = std::mem::replace(&mut self.current, OpenSlot::new(next_start_unix));
        self.close(slot)
    }

    fn close(&self, slot: OpenSlot) -> ClosedSlot {
        ClosedSlot {
            start_unix: slot.start_unix,
            slot_secs: self.slot_secs,
            gaps: slot.gaps,
            keys_cap: u64::try_from(self.max_keys).unwrap_or(u64::MAX),
            pairs: slot.entries.into_iter().collect(),
            overflow: slot.overflow,
            late_records: slot.late_records,
        }
    }
}

/// One summary line, typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SummaryLine {
    /// Counts for one key in one slot.
    Pair(PairLine),
    /// Flows folded because the slot's key cap was reached.
    Overflow(OverflowLine),
    /// The trailer that closes a slot's block.
    Slot(SlotLine),
    /// The first line a writer appends after it opens the file: a segment boundary.
    Start(StartLine),
    /// Amend coverage after a backward step noticed after the prior trailer was written.
    ClockGap {
        /// Previously written slot start.
        slot_start_unix: u64,
        /// Length of that slot.
        slot_secs: u64,
    },
    /// A counted upstream-loss interval reached an already written slot.
    UpstreamGap {
        /// Last affected slot, inclusive, when later than the first.
        through_slot_unix: Option<u64>,
        /// Start of the affected slot.
        slot_start_unix: u64,
        /// Length of that slot.
        slot_secs: u64,
    },
}

/// What the writer found at the end of the file when it opened it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailState {
    /// No file, or an empty one.
    NewFile,
    /// The file ended with a slot trailer: the last block is whole.
    AfterTrailer,
    /// The file ended with a start line (a writer started and wrote no slot).
    AfterStart,
    /// A whole coverage amendment follows the last block.
    AfterClockGap,
    /// The last line was a counted upstream-loss amendment.
    AfterUpstreamGap,
    /// The file ended with a whole line that is not a trailer or start line: the last block was cut
    /// short (its slot has no verified coverage).
    UnclosedBlock,
    /// The file ended inside a line: the writer added a line end first, so the cut line stays as an
    /// unreadable line and nothing is joined to it.
    TornLine,
}

impl TailState {
    /// The label on the start line and in health.
    pub fn label(self) -> &'static str {
        match self {
            TailState::NewFile => "new_file",
            TailState::AfterTrailer => "after_trailer",
            TailState::AfterStart => "after_start",
            TailState::AfterClockGap => "after_clock_gap",
            TailState::AfterUpstreamGap => "after_upstream_gap",
            TailState::UnclosedBlock => "unclosed_block",
            TailState::TornLine => "torn_line",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        [TailState::NewFile, TailState::AfterTrailer, TailState::AfterStart, TailState::AfterClockGap, TailState::AfterUpstreamGap, TailState::UnclosedBlock, TailState::TornLine]
            .into_iter()
            .find(|t| t.label() == label)
    }
}

/// A `start` line: one writer's segment begins here. Blocks before it belong to an earlier writer;
/// a block that a start line interrupts was never closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartLine {
    /// This writer's identity, absent on historical start lines.
    pub segment: Option<Segment>,
    /// Start of the slot the writer started in, Unix seconds.
    pub slot_start_unix: u64,
    /// Slot length, seconds.
    pub slot_secs: u64,
    /// The key cap in force.
    pub keys_cap: u64,
    /// The writer's start, Unix seconds.
    pub started_unix: u64,
    /// What the writer found at the end of the file.
    pub previous_tail: TailState,
    /// The slot of the last trailer in the file, when the file ended with one. A block for the same
    /// or an earlier slot after this line is a restart segment, never a duplicate.
    pub previous_last_slot_start_unix: Option<u64>,
}

/// A `pair` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairLine {
    /// Slot start, Unix seconds.
    pub slot_start_unix: u64,
    /// Slot length, seconds.
    pub slot_secs: u64,
    /// The key.
    pub key: ConversationKey,
    /// The counts.
    pub counts: SlotCounts,
    /// The sampling facts.
    pub sampling: SamplingFact,
    /// Whether the gateway can see this pair.
    pub vantage: Coverage,
}

/// An `overflow` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverflowLine {
    /// Slot start, Unix seconds.
    pub slot_start_unix: u64,
    /// Slot length, seconds.
    pub slot_secs: u64,
    /// The key cap that was reached.
    pub keys_cap: u64,
    /// The folded flows' counts.
    pub counts: SlotCounts,
}

/// Writer identity duplicated in each trailer so rotations are independently readable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    /// Writer start time in Unix nanoseconds.
    pub started_unix_ns: u64,
    /// Process ID of the writer.
    pub pid: u32,
}

/// A unique block in a writer segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockIdentity {
    /// Segment identified by the start line.
    pub segment: Segment,
    /// One-based block number, increasing across rotations.
    pub sequence: u64,
}

/// The finality information carried by a slot trailer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotFinality {
    /// Version 2 has no finality protocol.
    Legacy,
    /// A version 3 trailer without a witness for its predecessor.
    Provisional,
    /// This segment observed the amendment window close for its preceding sequence's slot.
    FinalizesPrevious(u64),
}

impl SlotFinality {
    fn previous(self) -> Option<u64> {
        match self {
            Self::FinalizesPrevious(previous) => Some(previous),
            Self::Provisional | Self::Legacy => None,
        }
    }
}

/// Continuous wall-time interval supported by actual compatible kernel counter observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelPollBounds {
    /// End of the successful baseline poll, Unix nanoseconds.
    pub from_ns: u64,
    /// Start of the latest successful poll, Unix nanoseconds.
    pub through_ns: u64,
}

impl Default for KernelPollBounds {
    fn default() -> Self { Self { from_ns: u64::MAX, through_ns: 0 } }
}

impl KernelPollBounds {
    pub(crate) fn covers(self, start: u64, width: u64) -> bool {
        let first = start.checked_mul(SECOND_NS);
        let end = start.checked_add(width).and_then(|v| v.checked_mul(SECOND_NS));
        first.is_some_and(|v| self.from_ns <= v) && end.is_some_and(|v| v <= self.through_ns)
    }
}

/// A `slot` trailer line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotLine {
    /// Whether this writer supports finality and what previous slot it witnessed.
    pub finality: SlotFinality,
    /// Source poll support for this witness. Absent from historical version 3 trailers.
    pub kernel_poll_bounds: Option<KernelPollBounds>,
    /// Absent on historical trailers.
    pub block: Option<BlockIdentity>,
    /// Slot start, Unix seconds.
    pub slot_start_unix: u64,
    /// Slot length, seconds.
    pub slot_secs: u64,
    /// Coverage known to be complete (exactly when `gaps` is empty).
    pub complete: bool,
    /// Why coverage is not known to be complete.
    pub gaps: Gaps,
    /// The key cap in force.
    pub keys_cap: u64,
    /// `pair` lines in this block.
    pub pair_lines: u64,
    /// All flows in the slot, folded ones included.
    pub flows: u64,
    /// Flows folded into the overflow line.
    pub flows_folded: u64,
    /// Records counted here whose receipt time was earlier.
    pub late_records: u64,
}

#[derive(Serialize)]
struct PairWire<'a> {
    schema: &'a str,
    kind: &'a str,
    slot_start_unix: u64,
    slot_secs: u64,
    src_addr: String,
    dst_addr: String,
    dst_port: u16,
    proto: &'a str,
    proto_num: u8,
    flows: u64,
    bytes: u64,
    packets: u64,
    flows_without_bytes: u64,
    flows_without_packets: u64,
    counter_saturated: bool,
    vantage: &'a str,
    sampling_mixed: bool,
    sampling_rate: Option<u32>,
    sampling_rate_ie: Option<u16>,
    scoped_sampling: Option<&'a str>,
    scoped_sampling_interval: Option<u32>,
}

#[derive(Serialize)]
struct OverflowWire<'a> {
    schema: &'a str,
    kind: &'a str,
    slot_start_unix: u64,
    slot_secs: u64,
    keys_cap: u64,
    flows: u64,
    bytes: u64,
    packets: u64,
    flows_without_bytes: u64,
    flows_without_packets: u64,
    counter_saturated: bool,
}

#[derive(Serialize)]
struct SlotWire<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    kernel_poll_bounds: Option<KernelPollBounds>,
    #[serde(skip_serializing_if = "Option::is_none")]
    finalizes_previous: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block: Option<BlockIdentity>,
    schema: &'a str,
    kind: &'a str,
    slot_start_unix: u64,
    slot_secs: u64,
    complete: bool,
    incomplete: Vec<&'a str>,
    keys_cap: u64,
    pair_lines: u64,
    flows: u64,
    flows_folded: u64,
    late_records: u64,
}

#[derive(Serialize)]
struct StartWire<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    segment: Option<Segment>,
    schema: &'a str,
    kind: &'a str,
    slot_start_unix: u64,
    slot_secs: u64,
    keys_cap: u64,
    started_unix: u64,
    previous_tail: &'a str,
    previous_last_slot_start_unix: Option<u64>,
}

fn scoped_label(s: ScopedRate) -> (&'static str, Option<u32>) {
    match s {
        ScopedRate::None => ("none", None),
        ScopedRate::OneIn(n) => ("one_in", Some(n)),
        ScopedRate::Ambiguous => ("ambiguous", None),
    }
}

fn canonical<T: Serialize>(wire: &T) -> Result<Vec<u8>, &'static str> {
    let bytes = spud_proto::canonical::to_vec_serialize(wire).map_err(|_| "summary_encode_failed")?;
    if bytes.len() >= MAX_SUMMARY_LINE_BYTES {
        return Err("summary_line_too_long");
    }
    Ok(bytes)
}

/// Encode one line, canonical JSON with sorted keys, **without** the trailing newline.
pub fn encode_line(line: &SummaryLine) -> Result<Vec<u8>, &'static str> {
    match line {
        SummaryLine::Pair(p) => {
            let (rate, ie, scoped, interval) = match p.sampling {
                SamplingFact::Uniform(m) => {
                    let (label, n) = scoped_label(m.scoped);
                    (Some(m.compat_rate), m.compat_ie, Some(label), n)
                }
                SamplingFact::Mixed => (None, None, None, None),
            };
            canonical(&PairWire {
                schema: SUMMARY_SCHEMA,
                kind: "pair",
                slot_start_unix: p.slot_start_unix,
                slot_secs: p.slot_secs,
                src_addr: p.key.src.to_string(),
                dst_addr: p.key.dst.to_string(),
                dst_port: p.key.dst_port,
                proto: proto_name(p.key.proto),
                proto_num: p.key.proto,
                flows: p.counts.flows,
                bytes: p.counts.bytes,
                packets: p.counts.packets,
                flows_without_bytes: p.counts.flows_without_bytes,
                flows_without_packets: p.counts.flows_without_packets,
                counter_saturated: p.counts.counter_saturated,
                vantage: p.vantage.label(),
                sampling_mixed: matches!(p.sampling, SamplingFact::Mixed),
                sampling_rate: rate,
                sampling_rate_ie: ie,
                scoped_sampling: scoped,
                scoped_sampling_interval: interval,
            })
        }
        SummaryLine::Overflow(o) => canonical(&OverflowWire {
            schema: SUMMARY_SCHEMA,
            kind: "overflow",
            slot_start_unix: o.slot_start_unix,
            slot_secs: o.slot_secs,
            keys_cap: o.keys_cap,
            flows: o.counts.flows,
            bytes: o.counts.bytes,
            packets: o.counts.packets,
            flows_without_bytes: o.counts.flows_without_bytes,
            flows_without_packets: o.counts.flows_without_packets,
            counter_saturated: o.counts.counter_saturated,
        }),
        SummaryLine::Slot(s) => canonical(&SlotWire {
            schema: if s.finality == SlotFinality::Legacy { SUMMARY_SCHEMA } else { SLOT_SCHEMA },
            kind: "slot",
            finalizes_previous: s.finality.previous(),
            kernel_poll_bounds: s.kernel_poll_bounds,
            block: s.block,
            slot_start_unix: s.slot_start_unix,
            slot_secs: s.slot_secs,
            complete: s.complete,
            incomplete: s.gaps.labels(),
            keys_cap: s.keys_cap,
            pair_lines: s.pair_lines,
            flows: s.flows,
            flows_folded: s.flows_folded,
            late_records: s.late_records,
        }),
        SummaryLine::ClockGap { slot_start_unix, slot_secs } => canonical(&serde_json::json!({
            "schema": SUMMARY_SCHEMA, "kind": "clock_gap",
            "slot_start_unix": slot_start_unix, "slot_secs": slot_secs,
        })),
        SummaryLine::UpstreamGap { slot_start_unix, slot_secs, through_slot_unix } => {
            let mut line = serde_json::json!({"schema": SLOT_SCHEMA, "kind": "upstream_gap",
                "slot_start_unix": slot_start_unix, "slot_secs": slot_secs});
            if let (Some(last), Some(fields)) = (through_slot_unix, line.as_object_mut()) {
                fields.insert("through_slot_unix".to_owned(), (*last).into());
            }
            canonical(&line)
        }
        SummaryLine::Start(s) => canonical(&StartWire {
            schema: SUMMARY_SCHEMA,
            kind: "start",
            segment: s.segment,
            slot_start_unix: s.slot_start_unix,
            slot_secs: s.slot_secs,
            keys_cap: s.keys_cap,
            started_unix: s.started_unix,
            previous_tail: s.previous_tail.label(),
            previous_last_slot_start_unix: s.previous_last_slot_start_unix,
        }),
    }
}

impl ClosedSlot {
    /// The typed lines of this slot: pair lines in key order, the overflow line when flows were
    /// folded, then the trailer.
    pub fn lines(&self, vantage: &GatewayVantage) -> Vec<SummaryLine> {
        let mut out = Vec::with_capacity(self.pairs.len().saturating_add(2));
        let mut flows: u64 = 0;
        for (key, entry) in &self.pairs {
            flows = flows.saturating_add(entry.counts.flows);
            out.push(SummaryLine::Pair(PairLine {
                slot_start_unix: self.start_unix,
                slot_secs: self.slot_secs,
                key: *key,
                counts: entry.counts,
                sampling: entry.sampling,
                vantage: vantage.classify(key.src, key.dst),
            }));
        }
        if self.overflow.flows > 0 {
            flows = flows.saturating_add(self.overflow.flows);
            out.push(SummaryLine::Overflow(OverflowLine {
                slot_start_unix: self.start_unix,
                slot_secs: self.slot_secs,
                keys_cap: self.keys_cap,
                counts: self.overflow,
            }));
        }
        out.push(SummaryLine::Slot(SlotLine {
            finality: SlotFinality::Legacy,
            kernel_poll_bounds: None,
            block: None,
            slot_start_unix: self.start_unix,
            slot_secs: self.slot_secs,
            complete: self.complete(),
            gaps: self.gaps,
            keys_cap: self.keys_cap,
            pair_lines: u64::try_from(self.pairs.len()).unwrap_or(u64::MAX),
            flows,
            flows_folded: self.overflow.flows,
            late_records: self.late_records,
        }));
        out
    }

    /// The whole block, newline-terminated lines, ready for one append.
    pub fn encode(&self, vantage: &GatewayVantage) -> Result<Vec<u8>, &'static str> {
        self.encode_block(vantage, None, None)
    }

    fn encode_block(&self, vantage: &GatewayVantage, identity: Option<BlockIdentity>, finalizes_previous: Option<(u64, KernelPollBounds)>) -> Result<Vec<u8>, &'static str> {
        let mut block = Vec::new();
        for mut line in self.lines(vantage) {
            if let SummaryLine::Slot(trailer) = &mut line {
                trailer.block = identity;
                if identity.is_some() {
                    trailer.finality = finalizes_previous.map_or(SlotFinality::Provisional, |(slot, _)| SlotFinality::FinalizesPrevious(slot));
                    trailer.kernel_poll_bounds = finalizes_previous.map(|(_, bounds)| bounds);
                }
            }
            block.extend_from_slice(&encode_line(&line)?);
            block.push(b'\n');
        }
        Ok(block)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLine {
    #[serde(default)]
    block: Option<BlockIdentity>,
    #[serde(default)]
    segment: Option<Segment>,
    schema: String,
    kind: String,
    slot_start_unix: u64,
    slot_secs: u64,
    #[serde(default)]
    src_addr: Option<String>,
    #[serde(default)]
    dst_addr: Option<String>,
    #[serde(default)]
    dst_port: Option<u16>,
    #[serde(default)]
    proto: Option<String>,
    #[serde(default)]
    proto_num: Option<u8>,
    #[serde(default)]
    flows: Option<u64>,
    #[serde(default)]
    bytes: Option<u64>,
    #[serde(default)]
    packets: Option<u64>,
    #[serde(default)]
    flows_without_bytes: Option<u64>,
    #[serde(default)]
    flows_without_packets: Option<u64>,
    #[serde(default)]
    counter_saturated: Option<bool>,
    #[serde(default)]
    vantage: Option<String>,
    #[serde(default)]
    sampling_mixed: Option<bool>,
    #[serde(default)]
    sampling_rate: Option<u32>,
    #[serde(default)]
    sampling_rate_ie: Option<u16>,
    #[serde(default)]
    scoped_sampling: Option<String>,
    #[serde(default)]
    scoped_sampling_interval: Option<u32>,
    #[serde(default)]
    keys_cap: Option<u64>,
    #[serde(default)]
    complete: Option<bool>,
    #[serde(default)]
    kernel_poll_bounds: Option<KernelPollBounds>,
    #[serde(default)]
    finalizes_previous: Option<u64>,
    #[serde(default)]
    through_slot_unix: Option<u64>,
    #[serde(default)]
    pair_lines: Option<u64>,
    #[serde(default)]
    flows_folded: Option<u64>,
    #[serde(default)]
    late_records: Option<u64>,
    #[serde(default)]
    incomplete: Option<Vec<String>>,
    #[serde(default)]
    started_unix: Option<u64>,
    #[serde(default)]
    previous_tail: Option<String>,
    #[serde(default)]
    previous_last_slot_start_unix: Option<u64>,
}

const MISSING: &str = "summary_field_missing";

fn need<T>(v: Option<T>) -> Result<T, &'static str> {
    v.ok_or(MISSING)
}

fn addr(s: Option<String>) -> Result<IpAddr, &'static str> {
    let ip: IpAddr = need(s)?.parse().map_err(|_| "summary_address_invalid")?;
    if normalize_ip(ip) != ip {
        return Err("summary_address_invalid");
    }
    Ok(ip)
}

impl RawLine {
    fn counts(&self) -> Result<SlotCounts, &'static str> {
        let counts = SlotCounts {
            flows: need(self.flows)?,
            bytes: need(self.bytes)?,
            packets: need(self.packets)?,
            flows_without_bytes: need(self.flows_without_bytes)?,
            flows_without_packets: need(self.flows_without_packets)?,
            counter_saturated: need(self.counter_saturated)?,
        };
        counts.check()?;
        Ok(counts)
    }

    fn sampling(&self) -> Result<SamplingFact, &'static str> {
        if need(self.sampling_mixed)? {
            return Ok(SamplingFact::Mixed);
        }
        let scoped = match (self.scoped_sampling.as_deref(), self.scoped_sampling_interval) {
            (Some("none"), None) => ScopedRate::None,
            (Some("one_in"), Some(n)) => ScopedRate::OneIn(n),
            (Some("ambiguous"), None) => ScopedRate::Ambiguous,
            _ => return Err("summary_sampling_invalid"),
        };
        Ok(SamplingFact::Uniform(SamplingMeta {
            compat_rate: need(self.sampling_rate)?,
            compat_ie: self.sampling_rate_ie,
            scoped,
        }))
    }

    fn into_typed(self) -> Result<SummaryLine, &'static str> {
        let witnessed_format = self.schema == SLOT_SCHEMA && self.kind == "slot";
        if self.schema != SUMMARY_SCHEMA && !witnessed_format && !(self.schema == SLOT_SCHEMA && self.kind == "upstream_gap") {
            return Err("summary_schema_unsupported");
        }
        if !slot_secs_ok(self.slot_secs) || !self.slot_start_unix.is_multiple_of(self.slot_secs) {
            return Err("summary_slot_invalid");
        }
        let (slot_start_unix, slot_secs) = (self.slot_start_unix, self.slot_secs);
        match self.kind.as_str() {
            "pair" => {
                let counts = self.counts()?;
                let sampling = self.sampling()?;
                let vantage = Coverage::from_label(&need(self.vantage)?).ok_or("summary_vantage_invalid")?;
                let key = ConversationKey {
                    src: addr(self.src_addr)?,
                    dst: addr(self.dst_addr)?,
                    dst_port: need(self.dst_port)?,
                    proto: need(self.proto_num)?,
                };
                if key.src.is_ipv4() != key.dst.is_ipv4() {
                    return Err("summary_address_family_mismatch");
                }
                if self.proto.as_deref() != Some(proto_name(key.proto)) {
                    return Err("summary_proto_mismatch");
                }
                Ok(SummaryLine::Pair(PairLine { slot_start_unix, slot_secs, key, counts, sampling, vantage }))
            }
            "overflow" => {
                let counts = self.counts()?;
                let keys_cap = need(self.keys_cap)?;
                if keys_cap == 0 {
                    return Err("summary_key_cap_invalid");
                }
                Ok(SummaryLine::Overflow(OverflowLine { slot_start_unix, slot_secs, keys_cap, counts }))
            }
            "slot" => {
                let complete = need(self.complete)?;
                let gaps = Gaps::from_labels(&need(self.incomplete)?)?;
                if complete != gaps.is_empty() {
                    return Err("summary_incomplete_invalid");
                }
                let finality = if witnessed_format {
                    if self.block.is_none() { return Err("summary_finality_invalid"); }
                    self.finalizes_previous.map_or(SlotFinality::Provisional, SlotFinality::FinalizesPrevious)
                } else {
                    if self.finalizes_previous.is_some() { return Err("summary_finality_invalid"); }
                    SlotFinality::Legacy
                };
                if self.kernel_poll_bounds.is_some_and(|b| b.from_ns > b.through_ns || finality.previous().is_none()) {
                    return Err("summary_finality_invalid");
                }
                let line = SlotLine {
                    finality,
                    kernel_poll_bounds: self.kernel_poll_bounds,
                    block: self.block,
                    slot_start_unix,
                    slot_secs,
                    complete,
                    gaps,
                    keys_cap: need(self.keys_cap)?,
                    pair_lines: need(self.pair_lines)?,
                    flows: need(self.flows)?,
                    flows_folded: need(self.flows_folded)?,
                    late_records: need(self.late_records)?,
                };
                if line.finality.previous().is_some_and(|previous| {
                    !previous.is_multiple_of(slot_secs) || previous >= slot_start_unix
                        || line.block.is_none_or(|id| id.sequence < 2)
                }) {
                    return Err("summary_finality_invalid");
                }
                if line.block.is_some_and(|b| b.sequence == 0 || b.segment.pid == 0) || line.keys_cap == 0 || line.pair_lines > line.keys_cap || line.flows_folded > line.flows {
                    return Err("summary_counts_inconsistent");
                }
                Ok(SummaryLine::Slot(line))
            }
            "upstream_gap" if self.schema == SLOT_SCHEMA => {
                let through_slot_unix = self.through_slot_unix;
                if through_slot_unix.is_some_and(|t| t <= slot_start_unix || !t.is_multiple_of(slot_secs)) {
                    return Err("summary_slot_invalid");
                }
                Ok(SummaryLine::UpstreamGap { slot_start_unix, slot_secs, through_slot_unix })
            }
            "clock_gap" => Ok(SummaryLine::ClockGap { slot_start_unix, slot_secs }),
            "start" => {
                let line = StartLine {
                    segment: self.segment,
                    slot_start_unix,
                    slot_secs,
                    keys_cap: need(self.keys_cap)?,
                    started_unix: need(self.started_unix)?,
                    previous_tail: TailState::from_label(&need(self.previous_tail)?).ok_or("summary_tail_invalid")?,
                    previous_last_slot_start_unix: self.previous_last_slot_start_unix,
                };
                if line.keys_cap == 0
                    || line.segment.is_some_and(|s| s.pid == 0 || s.started_unix_ns / SECOND_NS != line.started_unix)
                    || crate::conversation::slot_start_unix(line.started_unix.saturating_mul(SECOND_NS), slot_secs)
                        != slot_start_unix
                {
                    return Err("summary_slot_invalid");
                }
                Ok(SummaryLine::Start(line))
            }
            _ => Err("summary_kind_unknown"),
        }
    }
}

/// Parse one summary line (with or without its trailing newline). Strict: at most
/// [`MAX_SUMMARY_LINE_BYTES`] bytes, no duplicate or unknown keys, the known schema, consistent
/// counts, and exactly the canonical bytes this module writes for the same values.
pub fn parse_summary_line(line: &[u8]) -> Result<SummaryLine, &'static str> {
    if line.len() > MAX_SUMMARY_LINE_BYTES {
        return Err("summary_line_too_long");
    }
    let body = line.strip_suffix(b"\n").unwrap_or(line);
    if body.is_empty() || body.contains(&b'\n') || body.contains(&b'\r') {
        return Err("summary_line_malformed");
    }
    let limits = spud_proto::strict::Limits::with_max_bytes(MAX_SUMMARY_LINE_BYTES);
    let raw: RawLine = spud_proto::from_slice(body, &limits).map_err(|_| "summary_line_malformed")?;
    let typed = raw.into_typed()?;
    if encode_line(&typed)? != body {
        return Err("summary_line_not_canonical");
    }
    Ok(typed)
}

/// What the health file says about the summary. Present only when the summary is configured.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SummaryFacts {
    /// Always `true`: the object is absent when the summary is not configured.
    pub enabled: bool,
    /// `writing`, or `off` (the file could not be opened or repaired; the collector runs on and
    /// the summary stays off until restart; `last_error` says why).
    pub state: &'static str,
    /// What the writer found at the end of the file when it opened it (`null` when it could not open).
    pub previous_tail: Option<&'static str>,
    /// Slot length, seconds.
    pub slot_secs: u64,
    /// Key cap per slot.
    pub keys_cap: u64,
    /// Slots written whole since start.
    pub slots_written: u64,
    /// Of those, slots written with a reason their coverage is not known to be complete.
    pub slots_incomplete: u64,
    /// Start of the last slot written (`null` before the first).
    pub last_slot_start_unix: Option<u64>,
    /// Keys in the open slot.
    pub open_slot_keys: u64,
    /// Lines written since start (start lines included).
    pub lines_written: u64,
    /// Bytes written since start.
    pub bytes_written: u64,
    /// Bytes in the current summary file.
    pub file_bytes_current: u64,
    /// Rotations of the summary file to `.1` since start.
    pub rotations: u64,
    /// Failed appends whose partial bytes were cut off again, leaving the file on a whole block.
    pub blocks_cut_back: u64,
    /// Flows folded into overflow lines because a slot's key cap was reached.
    pub flows_folded: u64,
    /// Slots in which the key cap was reached.
    pub slots_with_overflow: u64,
    /// Records counted in a later slot than their receipt time (wall clock stepped back).
    pub late_records: u64,
    /// Slots that could not be encoded or written (their counts are lost and counted here).
    pub slots_lost: u64,
    /// Last summary error code (`null` when none). Never contains addresses or paths.
    pub last_error: Option<&'static str>,
}

/// Where whole slot blocks go. One call appends one block or nothing.
pub trait BlockSink {
    /// Whether this sink has latched off.
    fn is_off(&self) -> bool {
        false
    }
    /// Append one block and return the bytes written (a repair line end included); on failure
    /// nothing of it stays in the file (or the sink switches itself off).
    fn append(&mut self, block: &[u8]) -> Result<u64, &'static str>;
    /// Bytes in the current file.
    fn bytes_current(&self) -> u64;
    /// Rotations since open.
    fn rotations(&self) -> u64 {
        0
    }
    /// Failed appends cut back to the block boundary.
    fn cut_backs(&self) -> u64 {
        0
    }
}

/// An owner-only file appended one whole block (one or more whole lines) at a time and rotated to
/// one `.1` file: the summary file and the door alert file. A failed append is cut back to the
/// length before it, so the file never ends in part of a block; when that cut fails too, the file
/// is switched off until restart. A file found ending inside a line gets a line end before the
/// first new block, so nothing new is joined to the cut line.
#[derive(Debug)]
pub struct WholeLineFile {
    path: PathBuf,
    max_bytes: u64,
    parent: crate::paths::SummaryParent,
    rotated_path: PathBuf,
    rotated_inode: Option<(u64, u64)>,
    rotation_pending: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    file: Option<std::fs::File>,
    bytes: u64,
    rotations: u64,
    cut_backs: u64,
    needs_line_end: bool,
    off: bool,
}

/// Read what a file ends with, from at most one line's worth of bytes at its end. The slot of the
/// last trailer is returned when the file ends with one.
pub fn read_tail(path: &Path) -> Result<(TailState, Option<u64>), &'static str> {
    use std::io::{Read, Seek, SeekFrom};
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((TailState::NewFile, None)),
        Err(_) => return Err("summary_open_failed"),
        Ok(_) => {}
    }
    let parent = crate::paths::SummaryParent::capture(path).map_err(|_| "summary_open_failed")?;
    let mut f = parent.open_file(path, false).map_err(|_| "summary_open_failed")?;
    let len = f.metadata().map_err(|_| "summary_open_failed")?.len();
    if len == 0 {
        return Ok((TailState::NewFile, None));
    }
    let want = len.min(MAX_SUMMARY_LINE_BYTES as u64 + 1);
    f.seek(SeekFrom::Start(len - want)).map_err(|_| "summary_open_failed")?;
    let mut buf = Vec::with_capacity(usize::try_from(want).unwrap_or(0));
    f.take(want).read_to_end(&mut buf).map_err(|_| "summary_open_failed")?;
    let Some(body) = buf.strip_suffix(b"\n") else { return Ok((TailState::TornLine, None)) };
    let line = match body.iter().rposition(|b| *b == b'\n') {
        Some(at) => body.get(at.saturating_add(1)..).unwrap_or(&[]),
        None if len == want => body,
        None => return Ok((TailState::UnclosedBlock, None)),
    };
    Ok(match parse_summary_line(line) {
        Ok(SummaryLine::Slot(s)) => (TailState::AfterTrailer, Some(s.slot_start_unix)),
        Ok(SummaryLine::Start(_)) => (TailState::AfterStart, None),
        Ok(SummaryLine::ClockGap { .. }) => (TailState::AfterClockGap, None),
        Ok(SummaryLine::UpstreamGap { .. }) => (TailState::AfterUpstreamGap, None),
        _ => (TailState::UnclosedBlock, None),
    })
}

impl WholeLineFile {
    /// Open (or create) the file `0600` for appending. `ends_mid_line` says what [`read_tail`]
    /// found (a line end is then written before the first block).
    pub fn open(path: &Path, max_bytes: u64, ends_mid_line: bool) -> Result<Self, &'static str> {
        if !(MIN_MAX_RECORD_FILE_BYTES..=MAX_MAX_RECORD_FILE_BYTES).contains(&max_bytes) {
            return Err("file_limit_out_of_range");
        }
        let parent = crate::paths::SummaryParent::capture(path).map_err(|_| "open_failed")?;
        let rotated_path = crate::paths::rotated(path, 1).ok_or("open_failed")?;
        let inspect = |p: &Path| {
            let entry = parent.mutable_file(p).map_err(|_| "unsafe_output_name")?;
            if entry.is_some_and(|(_, _, bytes)| bytes > max_bytes) {
                return Err("existing_optional_file_exceeds_cap");
            }
            Ok(entry)
        };
        let rotated_inode = inspect(&rotated_path)?.map(|(dev, ino, _)| (dev, ino));
        inspect(path)?;
        let file = parent.open_file(path, true).map_err(|_| "open_failed")?;
        let bytes = file.metadata().map_err(|_| "open_failed")?.len();
        Ok(WholeLineFile {
            path: path.to_path_buf(),
            max_bytes,
            parent,
            rotated_path,
            rotated_inode,
            rotation_pending: None,
            file: Some(file),
            bytes,
            rotations: 0,
            cut_backs: 0,
            needs_line_end: ends_mid_line && bytes > 0,
            off: false,
        })
    }

    /// True when the file switched itself off (a failed rotation or a failed cut-back).
    pub fn is_off(&self) -> bool {
        self.off
    }

    /// Open a line file that is not the summary: its end is looked at only for a cut line.
    pub fn open_lines(path: &Path, max_bytes: u64) -> Result<Self, &'static str> {
        let torn = matches!(read_tail(path), Ok((TailState::TornLine, _)));
        WholeLineFile::open(path, max_bytes, torn)
    }

    fn rotate(&mut self) -> Result<(), &'static str> {
        self.rotate_with_sync(spud_store::fs::sync_dir)
    }

    pub(crate) fn rotate_with_sync(
        &mut self, sync: impl FnOnce(&Path) -> Result<(), spud_store::StoreError>,
    ) -> Result<(), &'static str> {
        use std::os::unix::fs::MetadataExt;
        self.parent.check().map_err(|_| "summary_rotate_failed")?;
        let dir = self.path.parent().ok_or("summary_rotate_failed")?;
        let active = self.parent.mutable_file(&self.path).map_err(|_| "summary_rotate_failed")?;
        let rotated = self.parent.mutable_file(&self.rotated_path).map_err(|_| "summary_rotate_failed")?;
        let opened = self.file.as_ref().ok_or("summary_rotate_failed")?
            .metadata().map_err(|_| "summary_rotate_failed")?;
        if active.map(|(dev, ino, _)| (dev, ino)) != Some((opened.dev(), opened.ino()))
            || rotated.map(|(dev, ino, _)| (dev, ino)) != self.rotated_inode
        {
            return Err("summary_rotate_failed");
        }
        if let Some(rotating) = &self.rotation_pending {
            rotating.store(true, std::sync::atomic::Ordering::Release);
        }
        self.file = None;
        std::fs::rename(&self.path, &self.rotated_path).map_err(|_| "summary_rotate_failed")?;
        self.rotated_inode = Some((opened.dev(), opened.ino()));
        sync(dir).map_err(|_| "summary_rotate_failed")?;
        self.file = Some(self.parent.open_file(&self.path, true).map_err(|_| "summary_reopen_failed")?);
        if let Some(rotating) = &self.rotation_pending {
            rotating.store(false, std::sync::atomic::Ordering::Release);
        }
        self.bytes = 0;
        self.rotations = self.rotations.saturating_add(1);
        Ok(())
    }
}

/// A file a block can be appended to and cut back again.
pub trait AppendTarget: std::io::Write {
    /// Set the file's length (cut off what a failed append left).
    fn cut_to(&mut self, len: u64) -> std::io::Result<()>;
}

impl AppendTarget for std::fs::File {
    fn cut_to(&mut self, len: u64) -> std::io::Result<()> {
        self.set_len(len)
    }
}

/// What one append did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appended {
    /// The whole block is in the file.
    Whole,
    /// The append failed and the file was cut back to `before`: nothing of the block stays.
    CutBack,
    /// The append failed and the cut failed too: the file may end inside the block.
    CutBackFailed,
}

/// Append `block` to a file that is `before` bytes long; on failure cut the file back to `before`.
pub fn append_whole<F: AppendTarget>(file: &mut F, before: u64, block: &[u8]) -> Appended {
    if file.write_all(block).and_then(|()| file.flush()).is_ok() {
        return Appended::Whole;
    }
    match file.cut_to(before) {
        Ok(()) => Appended::CutBack,
        Err(_) => Appended::CutBackFailed,
    }
}

impl BlockSink for WholeLineFile {
    fn is_off(&self) -> bool {
        self.off
    }
    fn append(&mut self, block: &[u8]) -> Result<u64, &'static str> {
        if self.off {
            return Err("summary_file_off");
        }
        let joined;
        let block = if self.needs_line_end {
            joined = [b"!\n".as_slice(), block].concat();
            joined.as_slice()
        } else {
            block
        };
        let len = u64::try_from(block.len()).map_err(|_| "summary_block_too_large")?;
        if len > self.max_bytes {
            return Err("summary_block_too_large");
        }
        if self.bytes > 0
            && self.bytes.saturating_add(len) > self.max_bytes
            && let Err(code) = self.rotate()
        {
            self.off = true;
            return Err(code);
        }
        let before = self.bytes;
        let Some(file) = self.file.as_mut() else {
            self.off = true;
            return Err("summary_file_off");
        };
        match append_whole(file, before, block) {
            Appended::Whole => {
                self.bytes = before.saturating_add(len);
                self.needs_line_end = false;
                Ok(len)
            }
            Appended::CutBack => {
                self.cut_backs = self.cut_backs.saturating_add(1);
                Err("summary_write_failed")
            }
            Appended::CutBackFailed => {
                self.off = true;
                Err("summary_cut_back_failed")
            }
        }
    }

    fn bytes_current(&self) -> u64 {
        self.bytes
    }

    fn rotations(&self) -> u64 {
        self.rotations
    }

    fn cut_backs(&self) -> u64 {
        self.cut_backs
    }
}

impl Drop for WholeLineFile {
    fn drop(&mut self) {
        if let Some(file) = &self.file {
            let _ = file.sync_all();
        }
    }
}

/// How long a closed slot is held before it is written, so a loss the collector notices a little
/// late (it reads the kernel's drop counter every five seconds) still marks it.
pub const UPSTREAM_SETTLE_NS: u64 = 6 * SECOND_NS;
// Allow for millisecond precision and skew between the two clock reads.
const CLOCK_STEP_TOLERANCE_NS: u64 = 20_000_000;
/// Readings up to this long before the open slot are folded into it. An earlier one means that the
/// slot was opened by a clock that was ahead.
const MAX_FOLDED_STEP_BACK_NS: u64 = 3_600 * SECOND_NS;

/// The table plus its output file. Runs on the optional outputs' writer thread ([`crate::optional`]),
/// never on the receive thread. Nothing here can stop the collector: an unopenable file switches
/// the summary off (health says why), and a failed write loses that slot, counted.
pub struct ConversationSummary<S: BlockSink = WholeLineFile> {
    table: ConversationTable,
    sink: Option<S>,
    vantage: GatewayVantage,
    pending: Option<ClosedSlot>,
    segment: Option<Segment>,
    upstream_seen: u64,
    kernel_support: KernelPollBounds,
    last_clock: Option<(u64, u64)>,
    last_observed_wall: u64,
    amended_slot: Option<(u64, Gaps)>,
    amended_upstream_from: u64,
    previous_tail: Option<TailState>,
    slots_written: u64,
    slots_incomplete: u64,
    last_slot_start_unix: Option<u64>,
    lines_written: u64,
    bytes_written: u64,
    slots_lost: u64,
    last_error: Option<&'static str>,
}

impl ConversationSummary<WholeLineFile> {
    /// Open (or create) the `0600` summary file for a validated configuration, look at its end, and
    /// write a start line. The first slot contains `now_unix_ns`. Never fails: when the file cannot
    /// be opened or the start line cannot be written, the summary is off and says why in health.
    pub fn start(cfg: &SummaryConfig, vantage: GatewayVantage, now_unix_ns: u64) -> Self {
        Self::start_checked(cfg, vantage, now_unix_ns, &|| true, None)
    }

    pub(crate) fn start_checked(cfg: &SummaryConfig, vantage: GatewayVantage, now_unix_ns: u64, allowed: &dyn Fn() -> bool,
        rotation_pending: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        let table = ConversationTable::new(cfg.slot_secs, cfg.max_keys_per_slot, now_unix_ns);
        let opened = cfg.validate().map_err(|e| e.code()).and_then(|()| {
            let (tail, last) = read_tail(&cfg.path)?;
            if !allowed() { return Err("optional_start_timeout"); }
            let mut file = WholeLineFile::open(&cfg.path, cfg.max_file_bytes, tail == TailState::TornLine)
                .map_err(|code| if code == "existing_optional_file_exceeds_cap" { code } else { "summary_open_failed" })?;
            file.rotation_pending = rotation_pending;
            Ok((file, tail, last))
        });
        match opened {
            Ok((file, tail, last)) => {
                let mut s = ConversationSummary::new(table, Some(file), vantage);
                if allowed() {
                    s.begin(tail, last, now_unix_ns);
                }
                s
            }
            Err(code) => {
                let mut s = ConversationSummary::new(table, None, vantage);
                s.last_error = Some(code);
                s
            }
        }
    }
}

/// The bounds of source observations between which the running loss counter rose.
#[derive(Clone, Copy)]
pub(crate) struct LossWindow {
    pub(crate) first_ns: u64,
    pub(crate) last_ns: u64,
}

impl Default for LossWindow {
    fn default() -> Self { Self { first_ns: u64::MAX, last_ns: 0 } }
}

impl LossWindow {
    pub(crate) fn include(&mut self, from: u64, to: u64) {
        self.first_ns = self.first_ns.min(from).min(to);
        self.last_ns = self.last_ns.max(from).max(to);
    }

    pub(crate) fn present(self) -> bool { self.first_ns <= self.last_ns }
}

impl<S: BlockSink> ConversationSummary<S> {
    /// A summary that stays off with `code` (its path may not be used); nothing is opened.
    pub fn refused(cfg: &SummaryConfig, vantage: GatewayVantage, code: &'static str, now_unix_ns: u64) -> Self {
        let table = ConversationTable::new(cfg.slot_secs, cfg.max_keys_per_slot, now_unix_ns);
        let mut s = ConversationSummary::new(table, None, vantage);
        s.last_error = Some(code);
        s
    }

    /// Assemble from a table, a sink (`None`: off) and the gateway vantage.
    pub fn new(table: ConversationTable, sink: Option<S>, vantage: GatewayVantage) -> Self {
        let last_observed_wall = table.last_ns;
        ConversationSummary {
            table,
            sink,
            vantage,
            pending: None,
            segment: None,
            upstream_seen: 0,
            kernel_support: KernelPollBounds::default(),
            last_clock: None,
            last_observed_wall,
            amended_slot: None,
            amended_upstream_from: u64::MAX,
            previous_tail: None,
            slots_written: 0,
            slots_incomplete: 0,
            last_slot_start_unix: None,
            lines_written: 0,
            bytes_written: 0,
            slots_lost: 0,
            last_error: None,
        }
    }

    /// Write the start line (after a line end when the file ended inside a line). When it cannot
    /// be written the summary switches off: without it a reader could not tell this writer's
    /// blocks from an earlier one's.
    pub fn begin(&mut self, tail: TailState, last_slot: Option<u64>, now_unix_ns: u64) {
        self.previous_tail = Some(tail);
        let segment = Segment { started_unix_ns: now_unix_ns, pid: std::process::id() };
        self.segment = Some(segment);
        let line = SummaryLine::Start(StartLine {
            segment: Some(segment),
            slot_start_unix: self.table.open_slot_start(),
            slot_secs: self.table.slot_secs,
            keys_cap: u64::try_from(self.table.max_keys).unwrap_or(u64::MAX),
            started_unix: now_unix_ns / SECOND_NS,
            previous_tail: tail,
            previous_last_slot_start_unix: last_slot,
        });
        let mut block = Vec::new();
        let encoded = encode_line(&line);
        let result = match (encoded, self.sink.as_mut()) {
            (Ok(bytes), Some(sink)) => {
                block.extend_from_slice(&bytes);
                block.push(b'\n');
                sink.append(&block)
            }
            (Err(code), _) => Err(code),
            (_, None) => Err("summary_file_off"),
        };
        match result {
            Ok(written) => {
                self.lines_written = self.lines_written.saturating_add(1);
                self.bytes_written = self.bytes_written.saturating_add(written);
            }
            Err(code) => {
                self.sink = None;
                self.last_error = Some(code);
            }
        }
    }

    /// True while the summary writes.
    pub fn is_on(&self) -> bool {
        self.sink.as_ref().is_some_and(|s| !s.is_off())
    }

    /// Count one record (`drops_before` records were dropped on the way just before it).
    pub fn flow(&mut self, f: &SummaryFlow, drops_before: u64) {
        if !self.is_on() {
            return;
        }
        self.note_wall(f.received_ns);
        if self.is_on() && let Some(slot) = self.table.observe_flow(f, drops_before) {
            self.closed(slot);
        }
    }

    /// Count one record (tests and simple callers).
    pub fn observe(&mut self, rec: &FlowRecord) {
        self.flow(&SummaryFlow::from(rec), 0);
    }

    /// A clock reading: close the open slot if `now_unix_ns` lies past it; mark loss the collector
    /// counted since the last reading (`upstream_loss_total` is its running total); write a held
    /// slot once its settle time has passed.
    pub fn clock(&mut self, now_unix_ns: u64, drops_before: u64, upstream_loss_total: u64) {
        if !self.is_on() {
            return;
        }
        self.note_wall(now_unix_ns);
        if !self.is_on() { return; }
        let increased = upstream_loss_total > self.upstream_seen;
        self.upstream(upstream_loss_total);
        if let Some(slot) = self.table.tick_after_drops(now_unix_ns, drops_before) {
            self.closed(slot);
            if increased { self.table.note_upstream_loss(); }
        }
        if self.pending.as_ref().is_some_and(|p| now_unix_ns >= p.end_ns().saturating_add(UPSTREAM_SETTLE_NS))
            && let Some(p) = self.pending.take()
        {
            self.write(&p);
        }
    }

    fn note_wall(&mut self, wall_ns: u64) {
        if wall_ns < std::mem::replace(&mut self.last_observed_wall, wall_ns) {
            self.mark_backward_step();
        }
        let open_ns = self.table.open_slot_start().saturating_mul(SECOND_NS);
        if wall_ns.saturating_add(MAX_FOLDED_STEP_BACK_NS) < open_ns && self.is_on() {
            self.restart(wall_ns);
        }
    }

    /// The clock was ahead by more than [`MAX_FOLDED_STEP_BACK_NS`] and has been set right: end the
    /// slot it opened and go on as a collector restart would, with a start line and a slot of the
    /// present. Folding instead would put every record until the clock reaches that slot again
    /// (days, or years) into it, and write nothing until then.
    fn restart(&mut self, now_unix_ns: u64) {
        // Observed by the clock that was ahead: no witness for any slot from here on.
        self.kernel_support = KernelPollBounds::default();
        let last = self.table.finish();
        if let Some(p) = self.pending.take() {
            self.write(&p);
        }
        self.write(&last);
        self.table.restart(now_unix_ns);
        // The present is not new to this writer: part of it may have passed under the other clock,
        // even when this reading is the exact start of a slot.
        self.table.current.gaps.add(Gaps::CLOCK_STEP_BACKWARD);
        let previous = self.last_slot_start_unix.take();
        (self.amended_slot, self.amended_upstream_from) = (None, u64::MAX);
        if self.segment.is_some() && self.is_on() {
            let found = self.previous_tail;
            let tail = if previous.is_some() { TailState::AfterTrailer } else { TailState::AfterStart };
            self.begin(tail, previous, now_unix_ns);
            // Health keeps saying what this process found when it started.
            self.previous_tail = found;
        }
    }

    /// The actual source counter observations bound this continuous interval. An empty interval
    /// (from > through) or a slot outside it cannot support a finality witness.
    pub fn kernel_observations(&mut self, from_ns: u64, through_ns: u64) {
        self.kernel_support = KernelPollBounds { from_ns, through_ns };
    }

    /// Mark the retained slots overlapping a source-observed increase, including the slot that
    /// the observation opens. Skipped slots remain missing. A previously written slot in the
    /// amendment window cannot receive a later witness once this interval covers it.
    pub(crate) fn source_loss(&mut self, window: LossWindow) {
        if !window.present() || !self.is_on() { return; }
        let first = slot_start_unix(window.first_ns, self.table.slot_secs);
        let last = slot_start_unix(window.last_ns, self.table.slot_secs);
        let covered = first..=last;
        if let Some(written) = self.last_slot_start_unix {
            let from = self.segment.map_or(first, |s| first.max(slot_start_unix(s.started_unix_ns, self.table.slot_secs)));
            let through = last.min(written);
            if from <= through {
                self.amend_written(from, through, Gaps::UPSTREAM_LOSS);
                if !self.is_on() { return; }
            }
        }
        if let Some(held) = &mut self.pending && covered.contains(&held.start_unix) {
            held.gaps.add(Gaps::UPSTREAM_LOSS);
        }
        if covered.contains(&self.table.open_slot_start()) {
            self.table.note_upstream_loss();
        }
        if last > self.table.open_slot_start() {
            self.tick(window.last_ns);
            self.table.note_upstream_loss();
        }
    }

    /// A reversal observed between accepted hand-offs. A throttled reading may already have
    /// crossed a slot boundary that this writer has not seen.
    pub(crate) fn source_reversal(&mut self, peak_ns: u64) {
        if peak_ns == 0 || !self.is_on() { return; }
        self.mark_backward_step();
        if slot_start_unix(peak_ns, self.table.slot_secs) > self.table.open_slot_start() {
            self.tick(peak_ns);
            if self.is_on() { self.mark_backward_step(); }
        }
    }

    fn mark_backward_step(&mut self) {
        self.table.current.gaps.add(Gaps::CLOCK_STEP_BACKWARD);
        let Some(previous) = self.table.current.start_unix.checked_sub(self.table.slot_secs) else { return };
        if let Some(held) = &mut self.pending
            && held.start_unix == previous
        {
            held.gaps.add(Gaps::CLOCK_STEP_BACKWARD);
        } else if self.last_slot_start_unix == Some(previous) {
            self.amend_written(previous, previous, Gaps::CLOCK_STEP_BACKWARD);
        }
    }

    fn amend_written(&mut self, from: u64, previous: u64, gap: Gaps) {
        let mut known = self.amended_slot.filter(|(t, _)| *t == previous).map_or(Gaps::NONE, |(_, gaps)| gaps);
        if known.contains(gap) && (gap != Gaps::UPSTREAM_LOSS || self.amended_upstream_from <= from) { return; }
        let slot_secs = self.table.slot_secs;
        let line = if gap == Gaps::UPSTREAM_LOSS {
            SummaryLine::UpstreamGap { slot_start_unix: from, slot_secs, through_slot_unix: (from < previous).then_some(previous) }
        } else {
            SummaryLine::ClockGap { slot_start_unix: previous, slot_secs }
        };
        let result = encode_line(&line).and_then(|mut bytes| {
            bytes.push(b'\n');
            self.sink.as_mut().ok_or("summary_file_off")?.append(&bytes)
        });
        match result {
            Ok(written) => {
                if self.last_slot_start_unix == Some(previous) {
                    known.add(gap);
                    self.amended_slot = Some((previous, known));
                    if gap == Gaps::UPSTREAM_LOSS { self.amended_upstream_from = from; }
                }
                self.lines_written = self.lines_written.saturating_add(1);
                self.bytes_written = self.bytes_written.saturating_add(written);
            }
            Err(code) => {
                self.last_error = Some(code);
                self.sink = None;
            }
        }
    }

    /// Compare wall and monotonic advances before settling a slot.
    pub fn observe_clock_step(&mut self, wall_ns: u64, mono_ms: u64) {
        if !self.is_on() {
            return;
        }
        self.note_wall(wall_ns);
        if !self.is_on() { return; }
        let Some((last_wall, last_mono)) = self.last_clock.replace((wall_ns, mono_ms)) else { return };
        let expected = last_wall.saturating_add(mono_ms.saturating_sub(last_mono).saturating_mul(1_000_000));
        let slot_ns = self.table.current.start_unix.saturating_mul(SECOND_NS);
        let next_ns = slot_ns.saturating_add(self.table.slot_secs.saturating_mul(SECOND_NS));
        // Detect small reversals across a boundary as well as larger wall/monotonic divergence.
        let crossed_back = wall_ns < slot_ns && last_wall >= slot_ns;
        if !crossed_back && expected.abs_diff(wall_ns) <= CLOCK_STEP_TOLERANCE_NS {
            return;
        }
        if wall_ns < expected {
            self.mark_backward_step();
            return;
        }
        let gap = Gaps::CLOCK_STEP_FORWARD;
        if wall_ns.abs_diff(slot_ns) <= UPSTREAM_SETTLE_NS || expected.abs_diff(slot_ns) <= UPSTREAM_SETTLE_NS {
            self.table.current.gaps.add(gap);
            if let Some(held) = &mut self.pending
                && held.end_ns() == slot_ns
            {
                held.gaps.add(gap);
            }
        }
        if wall_ns.abs_diff(next_ns) <= UPSTREAM_SETTLE_NS || expected.abs_diff(next_ns) <= UPSTREAM_SETTLE_NS {
            self.table.current.gaps.add(gap);
            self.table.next_clock_gap = gap;
        }
    }

    /// [`Self::clock`] without drops or loss (tests and simple callers).
    pub fn tick(&mut self, now_unix_ns: u64) {
        let upstream = self.upstream_seen;
        self.clock(now_unix_ns, 0, upstream);
    }

    fn upstream(&mut self, total: u64) {
        if total > self.upstream_seen {
            self.upstream_seen = total;
            self.table.note_upstream_loss();
            if let Some(p) = self.pending.as_mut() {
                p.gaps.add(Gaps::UPSTREAM_LOSS);
            }
        }
    }

    fn closed(&mut self, slot: ClosedSlot) {
        if let Some(p) = self.pending.take() {
            self.write(&p);
        }
        if self.is_on() {
            self.pending = Some(slot);
        }
    }

    /// Write the held slot and the open one, marked `stopped_mid_slot`, at shutdown.
    /// `drops_pending` records were dropped after the last one that arrived.
    pub fn finish(&mut self, drops_pending: u64, upstream_loss_total: u64) {
        if !self.is_on() {
            return;
        }
        self.upstream(upstream_loss_total);
        if drops_pending > 0 {
            self.table.note_handoff_drops();
        }
        let last = self.table.finish();
        if let Some(p) = self.pending.take() {
            self.write(&p);
        }
        self.write(&last);
    }

    /// The sink (for inspection in tests).
    pub fn sink(&self) -> Option<&S> {
        self.sink.as_ref()
    }

    /// The sink, mutably (for fault injection in tests).
    pub fn sink_mut(&mut self) -> Option<&mut S> {
        self.sink.as_mut()
    }

    fn write(&mut self, slot: &ClosedSlot) {
        if !self.is_on() {
            return;
        }
        let identity = self.segment.map(|segment| BlockIdentity { segment, sequence: self.slots_written.saturating_add(1) });
        // A backward observation can amend the open slot and its immediate predecessor.
        // A failed amendment closes the sink. Only a later successful block outside that
        // window can certify the previous one; a crash or missing rotation leaves it partial.
        let finalizes_previous = self.last_slot_start_unix.filter(|previous| {
            self.kernel_support.covers(*previous, self.table.slot_secs)
                && identity.is_some() && self.amended_slot.is_none_or(|(slot, _)| slot != *previous)
                && previous.saturating_add(self.table.slot_secs) < self.table.open_slot_start()
        });
        let block = match slot.encode_block(&self.vantage, identity, finalizes_previous.map(|p| (p, self.kernel_support))) {
            Ok(block) => block,
            Err(code) => {
                self.lost(code);
                return;
            }
        };
        let Some(sink) = self.sink.as_mut() else {
            self.lost("summary_file_off");
            return;
        };
        let written = match sink.append(&block) {
            Ok(n) => n,
            Err(code) => {
                self.lost(code);
                return;
            }
        };
        let lines = u64::try_from(block.iter().filter(|b| **b == b'\n').count()).unwrap_or(u64::MAX);
        self.slots_written = self.slots_written.saturating_add(1);
        if !slot.complete() {
            self.slots_incomplete = self.slots_incomplete.saturating_add(1);
        }
        self.last_slot_start_unix = Some(slot.start_unix);
        self.lines_written = self.lines_written.saturating_add(lines);
        self.bytes_written = self.bytes_written.saturating_add(written);
        self.last_error = None;
    }

    fn lost(&mut self, code: &'static str) {
        self.slots_lost = self.slots_lost.saturating_add(1);
        self.last_error = Some(code);
    }

    /// The health facts.
    pub fn facts(&self) -> SummaryFacts {
        SummaryFacts {
            enabled: true,
            state: if self.is_on() { "writing" } else { "off" },
            previous_tail: self.previous_tail.map(TailState::label),
            slot_secs: self.table.slot_secs,
            keys_cap: u64::try_from(self.table.max_keys).unwrap_or(u64::MAX),
            slots_written: self.slots_written,
            slots_incomplete: self.slots_incomplete,
            last_slot_start_unix: self.last_slot_start_unix,
            open_slot_keys: u64::try_from(self.table.open_keys()).unwrap_or(u64::MAX),
            lines_written: self.lines_written,
            bytes_written: self.bytes_written,
            file_bytes_current: self.sink.as_ref().map_or(0, BlockSink::bytes_current),
            rotations: self.sink.as_ref().map_or(0, BlockSink::rotations),
            blocks_cut_back: self.sink.as_ref().map_or(0, BlockSink::cut_backs),
            flows_folded: self.table.flows_folded(),
            slots_with_overflow: self.table.slots_with_overflow(),
            late_records: self.table.late_records(),
            slots_lost: self.slots_lost,
            last_error: self.last_error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Counter;
    use crate::output::tests_support::record;

    const T0: u64 = 1_793_580_000; // a slot boundary for 300 s (and for 60 s)

    fn at(secs: u64) -> u64 {
        secs * SECOND_NS
    }

    fn rec(src: &str, dst: &str, port: u16, received_secs: u64, bytes: u64) -> FlowRecord {
        let mut r = record();
        r.src_addr = src.parse().unwrap();
        r.dst_addr = dst.parse().unwrap();
        r.dst_port = port;
        r.received_ns = at(received_secs);
        r.bytes = bytes;
        r.byte_count = Counter::Measured(bytes);
        r.packets = 2;
        r.packet_count = Counter::Measured(2);
        r
    }

    fn vantage() -> GatewayVantage {
        GatewayVantage::new(vec!["192.0.2.0/24".parse().unwrap(), "198.51.100.0/24".parse().unwrap()]).unwrap()
    }

    fn parse_block(block: &[u8]) -> Vec<SummaryLine> {
        block.split_inclusive(|b| *b == b'\n').map(|l| parse_summary_line(l).unwrap()).collect()
    }

    #[test]
    fn slot_rollover_by_record_and_by_tick() {
        let mut t = ConversationTable::new(300, 16, at(T0));
        assert!(t.observe(&rec("192.0.2.10", "198.51.100.20", 443, T0 + 1, 100)).is_none());
        assert!(t.observe(&rec("192.0.2.10", "198.51.100.20", 443, T0 + 299, 50)).is_none());
        assert!(t.tick(at(T0 + 299)).is_none(), "same slot");
        let closed = t.observe(&rec("192.0.2.10", "198.51.100.20", 443, T0 + 300, 7)).unwrap();
        assert_eq!(closed.start_unix, T0);
        assert_eq!(closed.gaps, Gaps::OBSERVATION_GAP, "it existed from the slot's start, but 298 s passed without a reading");
        assert_eq!(closed.pairs.len(), 1);
        let (_, e) = closed.pairs[0];
        assert_eq!((e.counts.flows, e.counts.bytes, e.counts.packets), (2, 150, 4));
        // A quiet slot still ends on the clock.
        let quiet = t.tick(at(T0 + 600)).unwrap();
        assert_eq!(quiet.start_unix, T0 + 300);
        assert_eq!(quiet.pairs[0].1.counts.flows, 1);
        let empty = t.tick(at(T0 + 900)).unwrap();
        assert!(empty.pairs.is_empty(), "an empty slot still produces a trailer");
        let block = empty.encode(&vantage()).unwrap();
        assert_eq!(parse_block(&block).len(), 1);
    }

    #[test]
    fn first_slot_after_start_and_last_at_shutdown_are_incomplete() {
        let mut t = ConversationTable::new(300, 16, at(T0 + 10));
        t.observe(&rec("192.0.2.10", "198.51.100.20", 443, T0 + 11, 1));
        let first = t.tick(at(T0 + 300)).unwrap();
        assert_eq!(first.gaps.labels(), ["observation_gap", "started_mid_slot"], "started ten seconds into the slot");
        t.observe(&rec("192.0.2.10", "198.51.100.20", 443, T0 + 301, 1));
        let last = t.finish();
        assert_eq!(last.start_unix, T0 + 300);
        assert!(!last.complete());
        assert!(last.gaps.contains(Gaps::STOPPED_MID_SLOT));
        assert_eq!(last.pairs.len(), 1);
    }

    /// Ticks once a second, as the writer gets them.
    fn ticks(t: &mut ConversationTable, from: u64, to: u64) -> Vec<ClosedSlot> {
        (from..=to).filter_map(|s| t.tick(at(s))).collect()
    }

    #[test]
    fn complete_only_when_seen_whole_without_gap_step_or_loss() {
        let mut t = ConversationTable::new(300, 16, at(T0));
        let closed = ticks(&mut t, T0, T0 + 300);
        assert_eq!(closed.len(), 1);
        assert!(closed[0].complete(), "seen from start to end, every second");
        assert_eq!(closed[0].gaps.labels(), Vec::<&str>::new());
        // a reading ten seconds after the last one: a gap (a stall or a forward clock step)
        let mut closed = ticks(&mut t, T0 + 301, T0 + 400);
        closed.extend(ticks(&mut t, T0 + 410, T0 + 600));
        assert_eq!(closed[0].gaps, Gaps::OBSERVATION_GAP);
        // a dropped record, a counted upstream loss and a backward clock step each mark the slot
        let mut s = ConversationTable::new(300, 16, at(T0));
        let mut f = SummaryFlow::from(&rec("192.0.2.1", "198.51.100.1", 80, T0 + 1, 1));
        assert!(s.observe_flow(&f, 1).is_none());
        let c = ticks(&mut s, T0 + 1, T0 + 300).remove(0);
        assert_eq!(c.gaps, Gaps::HANDOFF_DROPS);
        ticks(&mut s, T0 + 301, T0 + 400);
        s.note_upstream_loss();
        let c = ticks(&mut s, T0 + 401, T0 + 600).remove(0);
        assert_eq!(c.gaps, Gaps::UPSTREAM_LOSS);
        ticks(&mut s, T0 + 601, T0 + 700);
        f.received_ns = at(T0 + 699);
        s.observe_flow(&f, 0);
        let c = ticks(&mut s, T0 + 701, T0 + 900).remove(0);
        assert_eq!(c.gaps, Gaps::NONE, "a step back within the tolerance is no step");
        ticks(&mut s, T0 + 901, T0 + 1000);
        assert!(s.tick(at(T0 + 950)).is_none());
        let c = ticks(&mut s, T0 + 1001, T0 + 1200).remove(0);
        assert_eq!(c.gaps, Gaps::CLOCK_STEP_BACKWARD);
        // a forward jump over several slots: the slot left and the slot reached are both marked,
        // and the skipped slots are never written (a reader shows them as no verified coverage)
        ticks(&mut s, T0 + 1201, T0 + 1300);
        let jumped = s.tick(at(T0 + 2_150)).unwrap();
        assert_eq!((jumped.start_unix, jumped.gaps), (T0 + 1_200, Gaps::OBSERVATION_GAP));
        let after = ticks(&mut s, T0 + 2_151, T0 + 2_400).remove(0);
        assert_eq!((after.start_unix, after.gaps), (T0 + 2_100, Gaps::OBSERVATION_GAP));
        // records dropped just before the record that opens a new slot mark both slots
        let mut d = ConversationTable::new(300, 16, at(T0));
        ticks(&mut d, T0, T0 + 299);
        f.received_ns = at(T0 + 300);
        let left = d.observe_flow(&f, 2).unwrap();
        assert_eq!(left.gaps, Gaps::HANDOFF_DROPS);
        let reached = ticks(&mut d, T0 + 300, T0 + 600).remove(0);
        assert_eq!(reached.gaps, Gaps::HANDOFF_DROPS);
        // the labels round-trip through the trailer and are checked strictly
        let block = reached.encode(&vantage()).unwrap();
        let text = String::from_utf8(block.clone()).unwrap();
        assert!(text.contains("\"complete\":false,\"flows\":1,\"flows_folded\":0,\"incomplete\":[\"handoff_drops\"]"), "{text}");
        let trailer = text.lines().last().unwrap();
        for (from, to, code) in [
            ("[\"handoff_drops\"]", "[\"upstream_loss\",\"handoff_drops\"]", "summary_incomplete_invalid"),
            ("[\"handoff_drops\"]", "[\"handoff_drops\",\"handoff_drops\"]", "summary_incomplete_invalid"),
            ("[\"handoff_drops\"]", "[\"nothing\"]", "summary_incomplete_invalid"),
            ("[\"handoff_drops\"]", "[]", "summary_incomplete_invalid"),
        ] {
            assert_eq!(parse_summary_line(trailer.replace(from, to).as_bytes()).unwrap_err(), code);
        }
    }

    #[test]
    fn late_records_are_counted_in_the_open_slot() {
        let mut t = ConversationTable::new(300, 16, at(T0 + 300));
        t.observe(&rec("192.0.2.10", "198.51.100.20", 443, T0 + 5, 1));
        assert_eq!(t.late_records(), 1);
        let s = t.finish();
        assert_eq!((s.start_unix, s.late_records, s.pairs.len()), (T0 + 300, 1, 1));
    }

    #[test]
    fn key_cap_folds_into_one_overflow_line_and_is_counted() {
        let mut t = ConversationTable::new(300, 2, at(T0));
        t.observe(&rec("192.0.2.1", "198.51.100.1", 80, T0, 10));
        t.observe(&rec("192.0.2.2", "198.51.100.1", 80, T0, 10));
        t.observe(&rec("192.0.2.3", "198.51.100.1", 80, T0, 10));
        t.observe(&rec("192.0.2.4", "198.51.100.1", 80, T0, 5));
        t.observe(&rec("192.0.2.1", "198.51.100.1", 80, T0, 1)); // existing key keeps counting
        assert_eq!((t.flows_folded(), t.slots_with_overflow()), (2, 1));
        let s = t.tick(at(T0 + 300)).unwrap();
        let lines = parse_block(&s.encode(&vantage()).unwrap());
        assert_eq!(lines.len(), 4, "two pairs, one overflow, one trailer");
        let SummaryLine::Overflow(o) = &lines[2] else { panic!("overflow line") };
        assert_eq!((o.keys_cap, o.counts.flows, o.counts.bytes), (2, 2, 15));
        let SummaryLine::Slot(tr) = &lines[3] else { panic!("trailer") };
        assert_eq!((tr.pair_lines, tr.flows, tr.flows_folded), (2, 5, 2));
        // The next slot starts with room again.
        t.observe(&rec("192.0.2.9", "198.51.100.1", 80, T0 + 301, 1));
        assert_eq!(t.open_keys(), 1);
        assert_eq!(t.slots_with_overflow(), 1);
    }

    #[test]
    fn missing_counters_are_counted_not_zeroed_and_sampling_is_carried() {
        let mut t = ConversationTable::new(300, 8, at(T0));
        let mut a = rec("192.0.2.1", "198.51.100.1", 53, T0, 0);
        a.proto = 17;
        a.byte_count = Counter::Unavailable;
        a.sampling = SamplingMeta { compat_rate: 100, compat_ie: Some(34), scoped: ScopedRate::OneIn(100) };
        let mut b = a.clone();
        b.byte_count = Counter::Measured(40);
        t.observe(&a);
        t.observe(&b);
        let mut c = rec("192.0.2.2", "198.51.100.1", 53, T0, 9);
        c.proto = 17;
        t.observe(&c);
        let mut d = c.clone();
        d.sampling.compat_rate = 10;
        t.observe(&d);
        let lines = parse_block(&t.finish().encode(&vantage()).unwrap());
        let SummaryLine::Pair(p) = &lines[0] else { panic!() };
        assert_eq!((p.counts.flows, p.counts.bytes, p.counts.flows_without_bytes), (2, 40, 1));
        assert_eq!(p.sampling, SamplingFact::Uniform(a.sampling), "carried as recorded, counters unscaled");
        let SummaryLine::Pair(q) = &lines[1] else { panic!() };
        assert_eq!(q.sampling, SamplingFact::Mixed);
    }

    #[test]
    fn counters_saturate_and_say_so() {
        let mut t = ConversationTable::new(300, 8, at(T0));
        t.observe(&rec("192.0.2.1", "198.51.100.1", 443, T0, u64::MAX - 1));
        t.observe(&rec("192.0.2.1", "198.51.100.1", 443, T0, 5));
        let lines = parse_block(&t.finish().encode(&vantage()).unwrap());
        let SummaryLine::Pair(p) = &lines[0] else { panic!() };
        assert_eq!(p.counts.bytes, u64::MAX);
        assert!(p.counts.counter_saturated);
    }

    #[test]
    fn vantage_marks_same_subnet_and_crossing_pairs() {
        let mut t = ConversationTable::new(300, 8, at(T0));
        t.observe(&rec("192.0.2.10", "192.0.2.20", 445, T0, 1));
        t.observe(&rec("192.0.2.10", "198.51.100.20", 445, T0, 1));
        t.observe(&rec("192.0.2.10", "203.0.113.5", 443, T0, 1));
        t.observe(&rec("2001:db8::1", "2001:db8::2", 22, T0, 1));
        let lines = parse_block(&t.finish().encode(&vantage()).unwrap());
        let marks: Vec<&str> = lines
            .iter()
            .filter_map(|l| match l {
                SummaryLine::Pair(p) => Some(p.vantage.label()),
                _ => None,
            })
            .collect();
        assert_eq!(marks, ["same_subnet", "crosses_gateway", "crosses_gateway", "unknown_neither_endpoint_known"]);
        let none = t.finish().encode(&GatewayVantage::none()).unwrap();
        assert_eq!(parse_block(&none).len(), 1);
    }

    #[test]
    fn example_line_is_canonical_and_round_trips() {
        let mut t = ConversationTable::new(300, 8, at(T0));
        t.observe(&rec("192.0.2.10", "198.51.100.20", 443, T0 + 3, 1500));
        let block = t.tick(at(T0 + 300)).unwrap().encode(&vantage()).unwrap();
        let text = String::from_utf8(block.clone()).unwrap();
        let first = text.lines().next().unwrap();
        assert_eq!(
            first,
            concat!(
                r#"{"bytes":1500,"counter_saturated":false,"dst_addr":"198.51.100.20","dst_port":443,"flows":1,"#,
                r#""flows_without_bytes":0,"flows_without_packets":0,"kind":"pair","packets":2,"proto":"TCP","#,
                r#""proto_num":6,"sampling_mixed":false,"sampling_rate":0,"sampling_rate_ie":null,"#,
                r#""schema":"spudguard.flow_conversations/v2","scoped_sampling":"none","scoped_sampling_interval":null,"#,
                r#""slot_secs":300,"slot_start_unix":1793580000,"src_addr":"192.0.2.10","vantage":"crosses_gateway"}"#
            )
        );
        for line in parse_block(&block) {
            let mut again = encode_line(&line).unwrap();
            again.push(b'\n');
            assert_eq!(parse_summary_line(&again).unwrap(), line);
        }
        // IPv6 at the longest address form still fits the line cap.
        let mut t = ConversationTable::new(300, 8, at(T0));
        let mut r = rec("2001:db8:ffff:ffff:ffff:ffff:ffff:fff1", "2001:db8:ffff:ffff:ffff:ffff:ffff:fff2", 65535, T0, u64::MAX);
        r.sampling = SamplingMeta { compat_rate: u32::MAX, compat_ie: Some(u16::MAX), scoped: ScopedRate::OneIn(u32::MAX) };
        t.observe(&r);
        assert_eq!(parse_block(&t.finish().encode(&vantage()).unwrap()).len(), 2);
    }

    #[test]
    fn parser_is_strict() {
        let mut t = ConversationTable::new(300, 8, at(T0));
        t.observe(&rec("192.0.2.10", "198.51.100.20", 443, T0, 1));
        let block = t.finish().encode(&vantage()).unwrap();
        let good = std::str::from_utf8(&block).unwrap().lines().next().unwrap().to_owned();
        assert!(parse_summary_line(good.as_bytes()).is_ok(), "newline optional");
        let cases = [
            (good.replace("\"flows\":1,", "\"flows\":1,\"flows\":1,"), "summary_line_malformed"),
            (good.replace("\"kind\":\"pair\"", "\"kind\":\"pair\",\"extra\":1"), "summary_line_malformed"),
            (good.replace("flow_conversations/v2", "flow_conversations/v1"), "summary_schema_unsupported"),
            (good.replace("\"kind\":\"pair\"", "\"kind\":\"other\""), "summary_kind_unknown"),
            (good.replace("\"flows\":1,", "\"flows\":0,"), "summary_counts_inconsistent"),
            (good.replace("1793580000", "1793580001"), "summary_slot_invalid"),
            (good.replace("crosses_gateway", "somewhere"), "summary_vantage_invalid"),
            (good.replace("198.51.100.20", "198.51.100.020"), "summary_address_invalid"),
            (good.replace("192.0.2.10", "::ffff:192.0.2.10"), "summary_address_invalid"),
            (good.replace("\"proto\":\"TCP\"", "\"proto\":\"UDP\""), "summary_proto_mismatch"),
            (good.replace("\"sampling_rate_ie\":null,", ""), "summary_line_not_canonical"),
            (good.replace(',', ", "), "summary_line_not_canonical"),
            (good.replace("\"vantage\":\"crosses_gateway\"", ""), "summary_line_malformed"),
            (format!("{good}\n\n"), "summary_line_malformed"),
        ];
        for (line, code) in cases {
            assert_eq!(parse_summary_line(line.as_bytes()).unwrap_err(), code, "{line}");
        }
        assert_eq!(parse_summary_line(&vec![b' '; MAX_SUMMARY_LINE_BYTES + 1]).unwrap_err(), "summary_line_too_long");
        assert_eq!(parse_summary_line(b"").unwrap_err(), "summary_line_malformed");
    }

    #[test]
    fn config_defaults_and_validation() {
        let c: SummaryConfig = serde_json::from_str(r#"{"path":"/var/lib/spud-flow/conversations.jsonl"}"#).unwrap();
        assert_eq!((c.slot_secs, c.max_keys_per_slot, c.max_file_bytes), (300, 4096, DEFAULT_MAX_SUMMARY_FILE_BYTES));
        c.validate().unwrap();
        assert_eq!(c.rotated_path().unwrap(), Path::new("/var/lib/spud-flow/conversations.jsonl.1"));
        let bad = |f: &dyn Fn(&mut SummaryConfig), code: &str| {
            let mut x = c.clone();
            f(&mut x);
            assert_eq!(x.validate().unwrap_err().code(), code);
        };
        bad(&|x| x.path = "relative.jsonl".into(), "summary_path_invalid");
        bad(&|x| x.path = "/var/lib/../x.jsonl".into(), "summary_path_invalid");
        bad(&|x| x.slot_secs = 59, "summary_slot_out_of_range");
        bad(&|x| x.slot_secs = 7 * 60, "summary_slot_out_of_range");
        bad(&|x| x.max_keys_per_slot = 0, "summary_key_cap_out_of_range");
        bad(&|x| x.max_file_bytes = 1024, "summary_file_limit_out_of_range");
        bad(&|x| x.max_keys_per_slot = 4_097, "summary_key_cap_out_of_range");
        bad(&|x| x.max_file_bytes = MIN_MAX_RECORD_FILE_BYTES, "summary_file_limit_below_one_slot");
        assert!(serde_json::from_str::<SummaryConfig>(r#"{"path":"/x/y","bogus":1}"#).is_err());
    }

    struct VecSink {
        data: Vec<u8>,
        writes: u64,
        fail: bool,
    }

    impl BlockSink for VecSink {
        fn append(&mut self, block: &[u8]) -> Result<u64, &'static str> {
            if self.fail {
                return Err("summary_write_failed");
            }
            self.writes += 1;
            self.data.extend_from_slice(block);
            Ok(block.len() as u64)
        }

        fn bytes_current(&self) -> u64 {
            self.data.len() as u64
        }
    }

    #[test]
    fn writer_starts_with_a_start_line_holds_a_slot_for_the_settle_time_and_counts_failures() {
        let sink = VecSink { data: Vec::new(), writes: 0, fail: false };
        let mut s = ConversationSummary::new(ConversationTable::new(300, 1, at(T0)), Some(sink), vantage());
        s.begin(TailState::AfterTrailer, Some(T0 - 300), at(T0));
        s.observe(&rec("192.0.2.1", "198.51.100.1", 443, T0, 1));
        s.observe(&rec("192.0.2.2", "198.51.100.1", 443, T0, 1));
        s.tick(at(T0 + 300));
        assert_eq!(s.sink().unwrap().writes, 1, "only the start line: the closed slot is held");
        s.clock(at(T0 + 303), 0, 1);
        s.tick(at(T0 + 306));
        let f = s.facts();
        assert_eq!(s.sink().unwrap().writes, 2, "one append per slot");
        assert_eq!((f.slots_written, f.lines_written, f.last_slot_start_unix), (1, 4, Some(T0)));
        assert_eq!((f.flows_folded, f.slots_with_overflow, f.slots_lost, f.slots_incomplete), (1, 1, 0, 1));
        assert_eq!((f.state, f.previous_tail), ("writing", Some("after_trailer")));
        assert_eq!(f.bytes_written, s.sink().unwrap().data.len() as u64);
        let lines = parse_block(&s.sink().unwrap().data);
        let SummaryLine::Start(start) = &lines[0] else { panic!("start line first") };
        assert_eq!((start.started_unix, start.previous_last_slot_start_unix), (T0, Some(T0 - 300)));
        let SummaryLine::Slot(tr) = lines.last().unwrap() else { panic!("trailer") };
        // No time reading came between T0 and T0 + 300 (an observation gap); the loss noticed within
        // the settle time also marks the held slot.
        let mut want = Gaps::OBSERVATION_GAP;
        want.add(Gaps::UPSTREAM_LOSS);
        assert_eq!(tr.gaps, want, "loss noticed within the settle time marks the held slot");
        s.sink_mut().unwrap().fail = true;
        s.finish(0, 1);
        let f = s.facts();
        assert_eq!((f.slots_written, f.slots_lost, f.last_error), (1, 1, Some("summary_write_failed")));
    }

    #[test]
    fn an_unopenable_file_switches_the_summary_off_and_nothing_else() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        // a directory where the file should be
        let path = dir.path().join("conversations.jsonl");
        std::fs::create_dir(&path).unwrap();
        let cfg = SummaryConfig { path: path.clone(), slot_secs: 300, max_keys_per_slot: 16, max_file_bytes: MIN_MAX_RECORD_FILE_BYTES };
        let mut s = ConversationSummary::start(&cfg, vantage(), at(T0));
        assert!(!s.is_on());
        s.observe(&rec("192.0.2.1", "198.51.100.1", 443, T0, 1));
        s.tick(at(T0 + 900));
        s.finish(0, 0);
        let f = s.facts();
        assert_eq!((f.state, f.last_error, f.slots_written, f.slots_lost), ("off", Some("summary_open_failed"), 0, 0));
        assert!(path.is_dir(), "nothing was replaced");
    }

    /// A file that takes `room` bytes and then fails, as a full disk does.
    struct ShortFile {
        data: Vec<u8>,
        room: usize,
        cut_works: bool,
    }

    impl std::io::Write for ShortFile {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.room == 0 {
                return Err(std::io::Error::other("no space"));
            }
            let n = buf.len().min(self.room);
            self.room -= n;
            self.data.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl AppendTarget for ShortFile {
        fn cut_to(&mut self, len: u64) -> std::io::Result<()> {
            if !self.cut_works {
                return Err(std::io::Error::other("cut failed"));
            }
            self.data.truncate(len as usize);
            Ok(())
        }
    }

    #[test]
    fn a_short_write_is_cut_back_to_the_block_boundary() {
        let whole = b"line one\nline two\n";
        let mut f = ShortFile { data: b"before\n".to_vec(), room: 5, cut_works: true };
        assert_eq!(append_whole(&mut f, 7, whole), Appended::CutBack);
        assert_eq!(f.data, b"before\n", "nothing of the failed block stays");
        f.room = 100;
        assert_eq!(append_whole(&mut f, 7, whole), Appended::Whole);
        assert_eq!(f.data, b"before\nline one\nline two\n");
        let mut g = ShortFile { data: b"before\n".to_vec(), room: 5, cut_works: false };
        assert_eq!(append_whole(&mut g, 7, whole), Appended::CutBackFailed, "the writer then switches the file off");
    }

    #[test]
    fn a_reopened_file_is_checked_at_its_end_and_marked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join("conversations.jsonl");
        let cfg = SummaryConfig { path: path.clone(), slot_secs: 300, max_keys_per_slot: 16, max_file_bytes: MIN_MAX_RECORD_FILE_BYTES };
        let write_private = |bytes: &[u8]| {
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        // A first writer leaves a whole block.
        let mut s = ConversationSummary::start(&cfg, vantage(), at(T0 + 10));
        s.observe(&rec("192.0.2.1", "198.51.100.1", 443, T0 + 11, 1));
        s.finish(0, 0);
        drop(s);
        let mut s = ConversationSummary::start(&cfg, vantage(), at(T0 + 20));
        assert_eq!(s.facts().previous_tail, Some("after_trailer"));
        s.finish(0, 0);
        drop(s);
        let text = std::fs::read_to_string(&path).unwrap();
        let lines = parse_block(text.as_bytes());
        let starts: Vec<&StartLine> = lines.iter().filter_map(|l| if let SummaryLine::Start(x) = l { Some(x) } else { None }).collect();
        assert_eq!(starts.len(), 2, "each writer marks its segment");
        assert_eq!((starts[1].previous_tail, starts[1].previous_last_slot_start_unix), (TailState::AfterTrailer, Some(T0)));
        let slots: Vec<u64> = lines.iter().filter_map(|l| if let SummaryLine::Slot(x) = l { Some(x.slot_start_unix) } else { None }).collect();
        assert_eq!(slots, [T0, T0], "the same slot twice, in two marked segments");

        // A cut block (a pair line, no trailer) and then a cut line.
        let pair = text.lines().find(|l| l.contains("\"kind\":\"pair\"")).unwrap().to_owned();
        write_private(format!("{pair}\n").as_bytes());
        let mut s = ConversationSummary::start(&cfg, vantage(), at(T0 + 30));
        assert_eq!(s.facts().previous_tail, Some("unclosed_block"));
        s.finish(0, 0);
        drop(s);
        let cut = &pair[..pair.len() / 2];
        write_private(cut.as_bytes());
        let s = ConversationSummary::start(&cfg, vantage(), at(T0 + 40));
        assert_eq!(s.facts().previous_tail, Some("torn_line"));
        drop(s);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(format!("{cut}!").as_str()), "the cut line stays visibly invalid");
        assert!(parse_summary_line(cut.as_bytes()).is_err());
        let SummaryLine::Start(start) = parse_summary_line(lines.next().unwrap().as_bytes()).unwrap() else { panic!("start") };
        assert_eq!(start.previous_tail, TailState::TornLine);
    }

    #[test]
    fn summary_file_rotates_to_one_dot_one_file_and_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join("conversations.jsonl");
        let cfg = SummaryConfig { path: path.clone(), slot_secs: 60, max_keys_per_slot: 900, max_file_bytes: MIN_MAX_RECORD_FILE_BYTES };
        cfg.validate().unwrap();
        let mut s = ConversationSummary::start(&cfg, vantage(), at(T0));
        assert!(s.is_on());
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // Each slot is several hundred kilobytes; six slots force two rotations.
        for slot in 0..6u64 {
            for i in 0..900u32 {
                let src = format!("192.0.2.{}", i % 250);
                let r = rec(&src, "198.51.100.1", u16::try_from(1000 + i).unwrap(), T0 + slot * 60, 1);
                s.observe(&r);
            }
        }
        s.finish(0, 0);
        let f = s.facts();
        assert_eq!((f.slots_written, f.slots_lost), (6, 0));
        assert!(f.rotations >= 2, "rotations {}", f.rotations);
        let rotated = cfg.rotated_path().unwrap();
        assert!(rotated.exists());
        assert!(!dir.path().join("conversations.jsonl.2").exists(), "only one rotated file is kept");
        for p in [&path, &rotated] {
            let bytes = std::fs::read(p).unwrap();
            let lines = parse_block(&bytes);
            assert!(matches!(lines.last(), Some(SummaryLine::Slot(_))), "every file ends on a whole slot");
            assert!(bytes.len() as u64 <= MIN_MAX_RECORD_FILE_BYTES);
        }
    }

    fn test_cfg(dir: &Path) -> SummaryConfig {
        SummaryConfig { path: dir.join("summary.jsonl"), slot_secs: 300, max_keys_per_slot: 16, max_file_bytes: MIN_MAX_RECORD_FILE_BYTES }
    }

    fn private_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    #[test]
    fn real_append_failure_latches_the_summary_without_building_more_slots() {
        let dir = private_dir();
        let cfg = test_cfg(dir.path());
        let mut s = ConversationSummary::start(&cfg, vantage(), at(T0));
        let old = std::fs::read(&cfg.path).unwrap();
        s.sink_mut().unwrap().file = Some(std::fs::File::open(&cfg.path).unwrap());
        s.finish(0, 0);
        let failed = s.facts();
        assert_eq!((failed.state, failed.last_error, failed.slots_lost), ("off", Some("summary_cut_back_failed"), 1));
        s.observe(&rec("192.0.2.1", "198.51.100.1", 443, T0 + 302, 1));
        s.tick(at(T0 + 600));
        assert_eq!(s.facts(), failed);
        assert_eq!(std::fs::read(&cfg.path).unwrap(), old);
    }

    #[test]
    fn a_rotation_destination_occupied_after_open_refuses_real_filesystem_rotation() {
        let dir = private_dir();
        let cfg = test_cfg(dir.path());
        let mut s = ConversationSummary::start(&cfg, vantage(), at(T0));
        let active = std::fs::read(&cfg.path).unwrap();
        let rotated = cfg.rotated_path().unwrap();
        std::fs::create_dir(&rotated).unwrap();
        std::fs::write(rotated.join("preserve"), b"kept").unwrap();
        // A short test with the production byte-limit path triggered at the next block.
        s.observe(&rec("192.0.2.1", "198.51.100.1", 443, T0 + 1, 1));
        // Derive a limit that admits the next whole block but requires rotation.
        let block = s.table.finish().encode_block(&s.vantage, s.segment.map(|segment| BlockIdentity { segment, sequence: 1 }), None).unwrap();
        s.sink_mut().unwrap().max_bytes = block.len() as u64;
        assert_eq!(s.sink_mut().unwrap().append(&block), Err("summary_rotate_failed"));
        assert!(s.sink().unwrap().is_off());
        assert_eq!(std::fs::read(&cfg.path).unwrap(), active);
        assert_eq!(std::fs::read(rotated.join("preserve")).unwrap(), b"kept");
    }

    #[test]
    fn a_denied_filesystem_rename_latches_the_summary() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = private_dir();
        // Root can rename in a directory without its owner's write bit.
        if std::fs::metadata(dir.path()).unwrap().uid() == 0 {
            return;
        }
        let cfg = test_cfg(dir.path());
        let mut sink = WholeLineFile::open(&cfg.path, cfg.max_file_bytes, false).unwrap();
        sink.append(b"before\n").unwrap();
        sink.max_bytes = 8;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = sink.append(b"after\n");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result, Err("summary_rotate_failed"));
        assert!(sink.is_off());
        assert_eq!(std::fs::read(&cfg.path).unwrap(), b"before\n");
        assert!(!cfg.rotated_path().unwrap().exists());
    }

    #[test]
    fn restart_does_not_complete_a_trailer_missing_only_its_newline() {
        use std::io::Write;
        let dir = private_dir();
        let cfg = test_cfg(dir.path());
        let mut s = ConversationSummary::start(&cfg, vantage(), at(T0));
        s.finish(0, 0);
        drop(s);
        let original = std::fs::read(&cfg.path).unwrap();
        let mut file = std::fs::OpenOptions::new().write(true).truncate(true).open(&cfg.path).unwrap();
        file.write_all(original.strip_suffix(b"\n").unwrap()).unwrap();
        drop(file);
        let writer = ConversationSummary::start(&cfg, vantage(), at(T0 + 1));
        assert_eq!(writer.facts().previous_tail, Some("torn_line"));
        drop(writer);
        let now = std::fs::read(&cfg.path).unwrap();
        let lines: Vec<_> = now.split(|&byte| byte == b'\n').collect();
        assert!(matches!(parse_summary_line(lines[0]), Ok(SummaryLine::Start(_))));
        assert!(parse_summary_line(lines[1]).is_err(), "the old trailer still cannot parse");
        assert!(matches!(parse_summary_line(lines[2]), Ok(SummaryLine::Start(_))));
    }

    #[test]
    fn a_small_clock_step_at_the_boundary_marks_both_slots_partial() {
        let sink = VecSink { data: Vec::new(), writes: 0, fail: false };
        let mut summary = ConversationSummary::new(ConversationTable::new(300, 1, at(T0)), Some(sink), vantage());
        for step in 0..=300 {
            let wall = at(T0 + step);
            summary.observe_clock_step(wall, step * 1_000);
            summary.clock(wall, 0, 0);
        }
        let backwards = at(T0 + 300) - 500_000_000;
        summary.observe_clock_step(backwards, 301_000);
        summary.clock(backwards, 0, 0);
        summary.finish(0, 0);
        let trailers: Vec<_> = parse_block(&summary.sink().unwrap().data).into_iter().filter_map(|line| match line {
            SummaryLine::Slot(slot) => Some(slot),
            _ => None,
        }).collect();
        assert_eq!(trailers.len(), 2);
        assert!(trailers.iter().all(|s| !s.complete && s.gaps.contains(Gaps::CLOCK_STEP_BACKWARD)));
    }

    /// The clock ran a year ahead, then was set right. The slots of the present must be written as
    /// they pass, not folded into the slot of next year.
    #[test]
    fn a_large_clock_step_back_goes_on_with_slots_of_the_present() {
        let dir = private_dir();
        let cfg = test_cfg(dir.path());
        let ahead = T0 + 365 * DAY_SECS;
        let mut s = ConversationSummary::start(&cfg, vantage(), at(ahead));
        let mut mono = 0;
        let mut run = |s: &mut ConversationSummary, from: u64, to: u64| {
            for t in from..to {
                s.observe_clock_step(at(t), mono);
                s.clock(at(t), 0, 0);
                if t % 100 == 50 {
                    s.observe(&rec("192.0.2.10", "198.51.100.20", 443, t, 1));
                }
                mono += 1_000;
            }
        };
        run(&mut s, ahead, ahead + 400);
        run(&mut s, T0, T0 + 1_000);
        s.finish(0, 0);
        assert_eq!((s.facts().slots_lost, s.facts().previous_tail), (0, Some("new_file")));
        let lines = parse_block(&std::fs::read(&cfg.path).unwrap());
        let starts: Vec<_> = lines.iter().filter_map(|l| match l {
            SummaryLine::Start(l) => Some((l.slot_start_unix, l.previous_tail, l.previous_last_slot_start_unix)),
            _ => None,
        }).collect();
        assert_eq!(starts, [
            (ahead, TailState::NewFile, None),
            (T0, TailState::AfterTrailer, Some(ahead + 300)),
        ]);
        let slots: Vec<_> = lines.iter().filter_map(|l| match l {
            SummaryLine::Slot(l) => {
                Some((l.slot_start_unix, l.flows, l.late_records, l.gaps.contains(Gaps::CLOCK_STEP_BACKWARD)))
            }
            _ => None,
        }).collect();
        assert_eq!(slots, [
            (ahead, 3, 0, false),
            (ahead + 300, 1, 0, true),
            (T0, 3, 0, true),
            (T0 + 300, 3, 0, false),
            (T0 + 600, 3, 0, false),
            (T0 + 900, 1, 0, false),
        ]);
    }

    /// Whoever notices the large step back (a record, a clock reading, or a direct caller, with no
    /// monotonic time to compare), the first slot of the present is marked, also when it begins
    /// exactly there, and what the clock that was ahead observed is no witness for it.
    #[test]
    fn a_large_clock_step_back_marks_the_slot_it_returns_to_and_drops_the_kernel_witness() {
        type Back = fn(&mut ConversationSummary<VecSink>);
        let ways: [(&str, Back); 3] = [
            ("restart", |s| s.restart(at(T0))),
            ("clock", |s| s.clock(at(T0), 0, 0)),
            ("flow", |s| s.observe(&rec("192.0.2.10", "198.51.100.20", 443, T0, 1))),
        ];
        for (way, back) in ways {
            let ahead = T0 + 365 * DAY_SECS;
            let sink = VecSink { data: Vec::new(), writes: 0, fail: false };
            let mut s = ConversationSummary::new(ConversationTable::new(300, 8, at(ahead)), Some(sink), vantage());
            s.begin(TailState::NewFile, None, at(ahead));
            // An unbroken observation, as far as that clock could tell, of the present as well.
            s.kernel_observations(at(T0), at(ahead));
            back(&mut s);
            assert_eq!(s.kernel_support, KernelPollBounds::default(), "{way}");
            assert_eq!(s.table.open_slot_start(), T0, "{way}");
            assert_eq!(s.table.current.gaps, Gaps::CLOCK_STEP_BACKWARD, "{way}: an exact slot start");

            for t in T0 + 1..=T0 + 1_300 {
                s.clock(at(t), 0, 0);
            }
            s.finish(0, 0);
            let slots: Vec<_> = parse_block(&s.sink().unwrap().data).into_iter().filter_map(|line| match line {
                SummaryLine::Slot(l) => Some(l),
                _ => None,
            }).collect();
            let first = slots.iter().find(|l| l.slot_start_unix == T0).unwrap();
            assert!(!first.complete && first.gaps.contains(Gaps::CLOCK_STEP_BACKWARD), "{way}");
            assert!(slots.iter().all(|l| l.finality.previous().is_none()), "{way}");
        }
    }

    #[test]
    fn a_flow_crossing_before_the_clock_does_not_hide_a_small_wall_reversal() {
        let sink = VecSink { data: Vec::new(), writes: 0, fail: false };
        let mut summary = ConversationSummary::new(ConversationTable::new(300, 1, at(T0)), Some(sink), vantage());
        for second in 0..300 {
            summary.clock(at(T0 + second), 0, 0);
        }
        let boundary = at(T0 + 300);
        summary.observe_clock_step(boundary - 995_000_000, 299_005);
        let mut flow = SummaryFlow::from(&rec("192.0.2.1", "198.51.100.1", 443, T0 + 300, 1));
        flow.received_ns = boundary + 5_000_000;
        summary.flow(&flow, 0);
        summary.observe_clock_step(boundary - 5_000_000, 300_005);
        summary.clock(boundary - 5_000_000, 0, 0);
        flow.received_ns = boundary - 5_000_000;
        summary.flow(&flow, 0);
        summary.finish(0, 0);
        let trailers: Vec<_> = parse_block(&summary.sink().unwrap().data).into_iter().filter_map(|line| {
            if let SummaryLine::Slot(trailer) = line { Some(trailer) } else { None }
        }).collect();
        assert_eq!(trailers.len(), 2);
        assert!(trailers.iter().all(|trailer| trailer.gaps.contains(Gaps::CLOCK_STEP_BACKWARD)));
    }

    #[test]
    fn wall_reversal_after_settling_appends_a_coverage_amendment() {
        let sink = VecSink { data: Vec::new(), writes: 0, fail: false };
        let mut summary = ConversationSummary::new(ConversationTable::new(300, 1, at(T0)), Some(sink), vantage());
        for second in 0..=307 {
            summary.clock(at(T0 + second), 0, 0);
        }
        assert_eq!(summary.facts().slots_written, 1);
        summary.clock(at(T0 + 306), 0, 0);
        summary.finish(0, 0);
        let lines = parse_block(&summary.sink().unwrap().data);
        assert!(matches!(lines.as_slice(), [SummaryLine::Slot(first), SummaryLine::ClockGap { slot_start_unix: T0, slot_secs: 300 }, SummaryLine::Slot(second)]
            if first.complete && second.gaps.contains(Gaps::CLOCK_STEP_BACKWARD)));
    }

    #[test]
    fn shared_2750_dir_writes_0640_summary_and_rotates_while_refusing_looser_modes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("summary-shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o2750)).unwrap();
        assert_eq!(std::fs::metadata(&shared).unwrap().permissions().mode() & 0o7777, 0o2750);

        let path = shared.join("conversations.jsonl");
        let cfg = SummaryConfig {
            path: path.clone(),
            slot_secs: 300,
            max_keys_per_slot: 16,
            max_file_bytes: MIN_MAX_RECORD_FILE_BYTES,
        };
        let mut s = ConversationSummary::start(&cfg, vantage(), at(T0));
        assert!(s.is_on(), "shared 2750 dir must start cleanly: {:?}", s.facts());
        s.observe(&rec("192.0.2.1", "198.51.100.1", 443, T0, 1));
        s.tick(at(T0 + 305));
        s.finish(0, 0);
        let facts = s.facts();
        assert_eq!((facts.state, facts.last_error, facts.slots_written), ("writing", None, 2));
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777, 0o640);

        // Re-opening and tail reading an existing 0640 file inside a 2750 dir succeeds and rotates cleanly.
        assert_eq!(read_tail(&path).unwrap(), (TailState::AfterTrailer, Some(T0 + 300)));
        let mut sink = WholeLineFile::open(&path, MIN_MAX_RECORD_FILE_BYTES, false).unwrap();
        sink.rotate().unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777, 0o640);
        let rotated = shared.join("conversations.jsonl.1");
        assert_eq!(std::fs::metadata(&rotated).unwrap().permissions().mode() & 0o7777, 0o640);

        // Looser directory modes (0750 without setgid, 0755, 2770) are still refused.
        for bad_mode in [0o750, 0o755, 0o2770] {
            let bad = dir.path().join(format!("bad-{bad_mode:o}"));
            std::fs::create_dir(&bad).unwrap();
            std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            let bad_cfg = SummaryConfig {
                path: bad.join("conversations.jsonl"),
                slot_secs: 300,
                max_keys_per_slot: 16,
                max_file_bytes: MIN_MAX_RECORD_FILE_BYTES,
            };
            let bad_s = ConversationSummary::start(&bad_cfg, vantage(), at(T0));
            assert!(!bad_s.is_on(), "mode {bad_mode:o} must be refused");
            assert_eq!(bad_s.facts().last_error, Some("summary_open_failed"));
        }
    }

}
