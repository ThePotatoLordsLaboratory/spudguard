//! Bounded read-only reader over `spud-flowd` conversation summary files (`conversations.jsonl`
//! and optional rotated `.1`) for playbook inbound reply and single-touch checks.
//!
//! ## Hard rules
//!
//! - **Off by default.** Only consulted when `[feeds.flow_summary]` is configured in `site.toml`.
//! - **Read-only, bounded, symlink-safe.** Opens regular files only (`O_NOFOLLOW | O_NONBLOCK |
//!   O_CLOEXEC`), verifies identity across `lstat`/`fstat`, and reads at most
//!   [`MAX_FLOW_SUMMARY_SCAN_BYTES`] from the tail of each file.
//! - **Fail closed on coverage gaps.** Observing a real reply packet (`dst -> src`) or repeated
//!   inbound flows (`src -> dst >= 2`) is positive factual evidence even in an incomplete or
//!   overflowed slot. Claiming *no reply* (`complete_coverage == true`) requires at least one
//!   closed, complete, non-overflowed slot covering the alert timestamp with zero gap amendments
//!   touching the window.

#![forbid(unsafe_code)]

use crate::{Error, Result};
use serde::Deserialize;
use spud_flow::conversation::{SummaryLine, parse_summary_line};
use spud_flow::model::normalize_ip;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Maximum tail bytes scanned per conversation-summary file (`4 MiB`).
pub const MAX_FLOW_SUMMARY_SCAN_BYTES: u64 = 4 * 1024 * 1024;

/// Lookback slack before an alert timestamp so a flow flushed just before receipt is included.
pub const FLOW_WINDOW_LOOKBACK_SECS: u64 = 60;

/// Maximum Line 2 settle delay waiting for a flow conversation slot to flush (10 minutes).
pub const MAX_FLOW_SETTLE_SECONDS: u32 = 600;

/// Optional `[feeds.flow_summary]` site configuration pointing at `spud-flowd`'s
/// `conversations.jsonl`. Off when absent.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowSummaryInput {
    /// Absolute path to `spud-flowd`'s `conversations.jsonl`.
    pub path: PathBuf,
    /// Optional delay (seconds, `0..=600`, default `0`) before Line 2 reviews medium/low
    /// gateway or flow cases so `spud-flowd` can flush its covering conversation slot first.
    #[serde(default)]
    pub settle_seconds: u32,
}

impl FlowSummaryInput {
    /// Reject relative, overlong, or traversal paths, and settle delays above
    /// [`MAX_FLOW_SETTLE_SECONDS`].
    pub fn validate(&self) -> Result<()> {
        if !self.path.is_absolute()
            || self.path.as_os_str().len() > 4096
            || self.path.components().any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(Error::new("feed_flow_summary_path_invalid"));
        }
        if self.settle_seconds > MAX_FLOW_SETTLE_SECONDS {
            return Err(Error::new("feed_flow_summary_settle_invalid"));
        }
        Ok(())
    }
}

/// Flow-conversation evidence for one inbound `(src -> dst)` pair around an alert timestamp.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowPairObservation {
    /// Total inbound flows (`src -> dst`) seen in overlapping slots.
    pub inbound_flows: u64,
    /// Total return flows (`dst -> src`) seen in overlapping slots.
    pub reply_flows: u64,
    /// Total return packets (`dst -> src`) seen in overlapping slots.
    pub reply_packets: u64,
    /// Total return bytes (`dst -> src`) seen in overlapping slots.
    pub reply_bytes: u64,
    /// Number of closed slot trailers overlapping the query window.
    pub covering_slots: u64,
    /// True only when closed, complete, non-overflowed slots covered the alert timestamp and
    /// every overlapping slot had zero gaps or overflow folds.
    pub complete_coverage: bool,
}

/// Inspect `path` (and optional sibling rotated `<path>.1`) for `(src -> dst)` inbound touches
/// and `(dst -> src)` return traffic overlapping `[at - 60s, at + window_seconds]`.
///
/// Returns `Ok(None)` when the summary file does not exist yet.
pub fn inspect_pair_window(
    path: &Path,
    src: IpAddr,
    dst: IpAddr,
    at: f64,
    window_seconds: u32,
) -> Result<Option<FlowPairObservation>> {
    if !at.is_finite() || at < 0.0 {
        return Ok(None);
    }
    let src = normalize_ip(src);
    let dst = normalize_ip(dst);
    let event_sec = at.floor() as u64;
    let win_start = event_sec.saturating_sub(FLOW_WINDOW_LOOKBACK_SECS);
    let win_end = (at.ceil() as u64).saturating_add(u64::from(window_seconds));

    let mut files = Vec::with_capacity(2);
    if let Some(rot) = rotated_path(path)
        && let Some(bytes) = read_tail_bounded(&rot, MAX_FLOW_SUMMARY_SCAN_BYTES)?
    {
        files.push(bytes);
    }
    if let Some(bytes) = read_tail_bounded(path, MAX_FLOW_SUMMARY_SCAN_BYTES)? {
        files.push(bytes);
    }
    if files.is_empty() {
        return Ok(None);
    }

    let mut obs = FlowPairObservation::default();
    let mut event_slot_covered = false;
    let mut all_complete = true;
    let mut gap_touched_window = false;
    let mut closed_slots: BTreeMap<(u64, u64), SlotAccum> = BTreeMap::new();

    for buf in &files {
        let mut open_slots: BTreeMap<(u64, u64), SlotAccum> = BTreeMap::new();
        for raw_line in buf.split(|&b| b == b'\n') {
            if raw_line.is_empty() {
                continue;
            }
            let Ok(parsed) = parse_summary_line(raw_line) else {
                // A truncated leading line when tail-seeking or a torn line marks coverage
                // incomplete without hiding positive facts in valid lines.
                all_complete = false;
                continue;
            };
            match parsed {
                SummaryLine::Pair(p) => {
                    if !slot_overlaps(p.slot_start_unix, p.slot_secs, win_start, win_end) {
                        continue;
                    }
                    let entry = open_slots.entry((p.slot_start_unix, p.slot_secs)).or_default();
                    if p.key.src == src && p.key.dst == dst {
                        entry.inbound_flows = entry.inbound_flows.saturating_add(p.counts.flows);
                    } else if p.key.src == dst && p.key.dst == src {
                        entry.reply_flows = entry.reply_flows.saturating_add(p.counts.flows);
                        entry.reply_packets = entry.reply_packets.saturating_add(p.counts.packets);
                        entry.reply_bytes = entry.reply_bytes.saturating_add(p.counts.bytes);
                    }
                }
                SummaryLine::Overflow(o) => {
                    if slot_overlaps(o.slot_start_unix, o.slot_secs, win_start, win_end) {
                        open_slots.entry((o.slot_start_unix, o.slot_secs)).or_default().overflowed = true;
                    }
                }
                SummaryLine::Slot(s) => {
                    let key = (s.slot_start_unix, s.slot_secs);
                    let mut acc = open_slots.remove(&key).unwrap_or_default();
                    if !slot_overlaps(s.slot_start_unix, s.slot_secs, win_start, win_end) {
                        continue;
                    }
                    if s.flows_folded > 0 {
                        acc.overflowed = true;
                    }
                    acc.complete = s.complete && !acc.overflowed;
                    obs.covering_slots = obs.covering_slots.saturating_add(1);
                    if !acc.complete {
                        all_complete = false;
                    }
                    if slot_contains(s.slot_start_unix, s.slot_secs, event_sec) {
                        event_slot_covered = true;
                    }
                    // Keep the combined counts for this slot across restart segments.
                    let slot_entry = closed_slots.entry(key).or_default();
                    slot_entry.inbound_flows = slot_entry.inbound_flows.saturating_add(acc.inbound_flows);
                    slot_entry.reply_flows = slot_entry.reply_flows.saturating_add(acc.reply_flows);
                    slot_entry.reply_packets = slot_entry.reply_packets.saturating_add(acc.reply_packets);
                    slot_entry.reply_bytes = slot_entry.reply_bytes.saturating_add(acc.reply_bytes);
                }
                SummaryLine::Start(_) => {
                    // Any unclosed slot before a restart boundary stays unverified, but still
                    // contributes positive observed flows if it overlapped the window.
                    for (k, acc) in std::mem::take(&mut open_slots) {
                        if slot_overlaps(k.0, k.1, win_start, win_end) {
                            all_complete = false;
                            let slot_entry = closed_slots.entry(k).or_default();
                            slot_entry.inbound_flows = slot_entry.inbound_flows.saturating_add(acc.inbound_flows);
                            slot_entry.reply_flows = slot_entry.reply_flows.saturating_add(acc.reply_flows);
                            slot_entry.reply_packets = slot_entry.reply_packets.saturating_add(acc.reply_packets);
                            slot_entry.reply_bytes = slot_entry.reply_bytes.saturating_add(acc.reply_bytes);
                        }
                    }
                }
                SummaryLine::ClockGap { slot_start_unix, slot_secs } => {
                    if slot_overlaps(slot_start_unix, slot_secs, win_start, win_end) {
                        gap_touched_window = true;
                    }
                }
                SummaryLine::UpstreamGap { through_slot_unix, slot_start_unix, slot_secs } => {
                    let end = through_slot_unix
                        .unwrap_or(slot_start_unix)
                        .saturating_add(slot_secs);
                    if slot_start_unix <= win_end && end > win_start {
                        gap_touched_window = true;
                    }
                }
            }
        }
        // Any trailing unclosed pairs still count as positive observations, never complete coverage.
        for (k, acc) in open_slots {
            if slot_overlaps(k.0, k.1, win_start, win_end) {
                all_complete = false;
                let slot_entry = closed_slots.entry(k).or_default();
                slot_entry.inbound_flows = slot_entry.inbound_flows.saturating_add(acc.inbound_flows);
                slot_entry.reply_flows = slot_entry.reply_flows.saturating_add(acc.reply_flows);
                slot_entry.reply_packets = slot_entry.reply_packets.saturating_add(acc.reply_packets);
                slot_entry.reply_bytes = slot_entry.reply_bytes.saturating_add(acc.reply_bytes);
            }
        }
    }

    for acc in closed_slots.values() {
        obs.inbound_flows = obs.inbound_flows.saturating_add(acc.inbound_flows);
        obs.reply_flows = obs.reply_flows.saturating_add(acc.reply_flows);
        obs.reply_packets = obs.reply_packets.saturating_add(acc.reply_packets);
        obs.reply_bytes = obs.reply_bytes.saturating_add(acc.reply_bytes);
    }
    obs.complete_coverage = obs.covering_slots > 0 && event_slot_covered && all_complete && !gap_touched_window;
    Ok(Some(obs))
}

#[derive(Default)]
struct SlotAccum {
    inbound_flows: u64,
    reply_flows: u64,
    reply_packets: u64,
    reply_bytes: u64,
    overflowed: bool,
    complete: bool,
}

fn slot_overlaps(start: u64, secs: u64, win_start: u64, win_end: u64) -> bool {
    let end = start.saturating_add(secs);
    start <= win_end && end > win_start
}

fn slot_contains(start: u64, secs: u64, sec: u64) -> bool {
    sec >= start && sec < start.saturating_add(secs)
}

fn rotated_path(path: &Path) -> Option<PathBuf> {
    let mut name = path.file_name()?.to_os_string();
    name.push(".1");
    Some(path.with_file_name(name))
}

fn read_tail_bounded(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::new("flow_summary_stat_failed")),
    };
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(Error::new("flow_summary_not_regular"));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(crate::site::O_NOFOLLOW | crate::site::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::new("flow_summary_open_failed"))?;
    let fmeta = file.metadata().map_err(|_| Error::new("flow_summary_stat_failed"))?;
    if !fmeta.is_file() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err(Error::new("flow_summary_changed"));
    }
    let len = fmeta.len();
    let trimmed = len > max_bytes;
    if trimmed {
        file.seek(SeekFrom::Start(len - max_bytes))
            .map_err(|_| Error::new("flow_summary_seek_failed"))?;
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| Error::new("flow_summary_read_failed"))?;
    if trimmed {
        // Drop the partial first line after tail seek so parsing starts on a full line boundary.
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            buf.drain(..=pos);
        } else {
            buf.clear();
        }
    }
    Ok(Some(buf))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use spud_flow::conversation::{
        ConversationKey, Gaps, OverflowLine, PairLine, SamplingFact, SlotCounts, SlotFinality,
        SlotLine, encode_line,
    };
    use spud_flow::model::SamplingMeta;
    use spud_flow::vantage::Coverage;

    fn pair(slot: u64, src: &str, dst: &str, dport: u16, flows: u64, pkts: u64, bytes: u64) -> Vec<u8> {
        let mut line = encode_line(&SummaryLine::Pair(PairLine {
            slot_start_unix: slot,
            slot_secs: 60,
            key: ConversationKey {
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                dst_port: dport,
                proto: 17,
            },
            counts: SlotCounts {
                flows,
                bytes,
                packets: pkts,
                flows_without_bytes: 0,
                flows_without_packets: 0,
                counter_saturated: false,
            },
            sampling: SamplingFact::Uniform(SamplingMeta::UNKNOWN),
            vantage: Coverage::Covered,
        }))
        .unwrap();
        line.push(b'\n');
        line
    }

    fn slot(slot: u64, complete: bool, folded: u64, pairs: u64) -> Vec<u8> {
        let mut line = encode_line(&SummaryLine::Slot(SlotLine {
            finality: SlotFinality::Legacy,
            kernel_poll_bounds: None,
            block: None,
            slot_start_unix: slot,
            slot_secs: 60,
            complete,
            gaps: if complete { Gaps::NONE } else { Gaps::UPSTREAM_LOSS },
            keys_cap: 4096,
            pair_lines: pairs,
            flows: pairs + folded,
            flows_folded: folded,
            late_records: 0,
        }))
        .unwrap();
        line.push(b'\n');
        line
    }

    #[test]
    fn detects_reply_and_repeat_inbound_touches_in_real_summary_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conversations.jsonl");
        let mut content = Vec::new();
        // Slot 1798313100: inbound probe + host reply.
        content.extend(pair(1_798_313_100, "198.51.100.62", "192.0.2.223", 8211, 1, 1, 208));
        content.extend(pair(1_798_313_100, "192.0.2.223", "198.51.100.62", 53643, 1, 1, 47));
        content.extend(slot(1_798_313_100, true, 0, 2));
        // Slot 1798313160: second inbound probe + second host reply.
        content.extend(pair(1_798_313_160, "198.51.100.62", "192.0.2.223", 8211, 1, 1, 208));
        content.extend(pair(1_798_313_160, "192.0.2.223", "198.51.100.62", 42956, 1, 1, 53));
        content.extend(slot(1_798_313_160, true, 0, 2));
        std::fs::write(&path, content).unwrap();

        let obs = inspect_pair_window(
            &path,
            "198.51.100.62".parse().unwrap(),
            "192.0.2.223".parse().unwrap(),
            1_798_313_102.0,
            300,
        )
        .unwrap()
        .expect("file exists");

        assert_eq!(obs.inbound_flows, 2);
        assert_eq!(obs.reply_flows, 2);
        assert_eq!(obs.reply_packets, 2);
        assert_eq!(obs.reply_bytes, 100);
        assert!(obs.complete_coverage);
    }

    #[test]
    fn overflowed_or_gap_amended_slot_marks_coverage_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conversations.jsonl");
        let mut content = Vec::new();
        content.extend(pair(1_798_313_100, "198.51.100.62", "192.0.2.223", 8211, 1, 1, 208));
        content.extend(
            encode_line(&SummaryLine::Overflow(OverflowLine {
                slot_start_unix: 1_798_313_100,
                slot_secs: 60,
                keys_cap: 1,
                counts: SlotCounts {
                    flows: 3,
                    bytes: 300,
                    packets: 3,
                    flows_without_bytes: 0,
                    flows_without_packets: 0,
                    counter_saturated: false,
                },
            }))
            .unwrap(),
        );
        content.push(b'\n');
        content.extend(slot(1_798_313_100, true, 3, 1));
        std::fs::write(&path, content).unwrap();

        let obs = inspect_pair_window(
            &path,
            "198.51.100.62".parse().unwrap(),
            "192.0.2.223".parse().unwrap(),
            1_798_313_102.0,
            300,
        )
        .unwrap()
        .unwrap();

        assert_eq!(obs.inbound_flows, 1);
        assert_eq!(obs.reply_flows, 0);
        assert!(!obs.complete_coverage, "overflowed slot must never certify no_reply");
    }
}
