//! Counters that make loss and coverage gaps visible.
//!
//! Rules this module enforces by construction:
//!
//! * counters only go up (no reset or decrement method exists), saturating, never wrapping;
//! * "cannot observe" is a distinct state from "zero": [`LossReport::loss_observable`] is
//!   false for sources without kernel counters, and the capture-stats object is only built
//!   from real source counters, never from invented zeros;
//! * every way the sensor can fail to see or report traffic has its own counter, and
//!   [`Health::loss_indicators`] lists all of them so a caller cannot summarise loss away.
//!
//! A positive packet-drop report is **counted and reported, and capture goes on**. The pilot's
//! rule made it a fail-stop; on a running host that stopped the service several times a day, and
//! each restart lost the flow state and more traffic than the drop it reported. Now every report
//! whose cumulative drop count rose is one loss event, the cumulative count and the time of the
//! last loss are kept, and the service shows a degraded state while loss is recent. Capture still
//! stops when it cannot continue at all (a source failure, a counter that goes backwards, or
//! statistics that stop arriving). Zero reported drops never proves the absence of NIC, switch,
//! fragment or parser loss, which have their own counters.

use crate::source::SourceStats;
use spud_proto::{Value, map_of};

/// Fixed fault codes (stable snake_case; no packet text can reach them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultCode {
    /// The packet source failed before a clean end of input.
    SourceFailure,
    /// The source reported dropped packets. No longer raised (loss is counted, capture goes on);
    /// the code is kept so older health files and readers still parse.
    CapturePacketLoss,
    /// A cumulative counter went backwards.
    CaptureCounterRegression,
    /// No capture statistics within 40 s of start, or none for 35 s.
    CaptureHeartbeatStale,
    /// The durable record sink failed or is full.
    StoreFailure,
    /// The OS random source failed, so flows cannot be labelled.
    EntropyUnavailable,
}

impl FaultCode {
    /// Stable code string.
    pub fn as_str(self) -> &'static str {
        match self {
            FaultCode::SourceFailure => "source_failure",
            FaultCode::CapturePacketLoss => "capture_packet_loss",
            FaultCode::CaptureCounterRegression => "capture_counter_regression",
            FaultCode::CaptureHeartbeatStale => "capture_heartbeat_stale",
            FaultCode::StoreFailure => "store_failure",
            FaultCode::EntropyUnavailable => "entropy_unavailable",
        }
    }
}

/// Extends a 32-bit kernel counter into a monotonic 64-bit total using modular differences.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wrap32 {
    last: Option<u32>,
    total: u64,
}

impl Wrap32 {
    /// Observe a raw cumulative 32-bit value (for example `pcap_stats`). The first value
    /// sets the base; later values add the unsigned modular difference, so a wrap past
    /// 2^32 keeps counting instead of regressing.
    pub fn observe_cumulative(&mut self, raw: u32) -> u64 {
        match self.last {
            None => self.total = u64::from(raw),
            Some(last) => self.total = self.total.saturating_add(u64::from(raw.wrapping_sub(last))),
        }
        self.last = Some(raw);
        self.total
    }

    /// Add a reset-on-read delta (for example `PACKET_STATISTICS`).
    pub fn add_delta(&mut self, delta: u32) -> u64 {
        self.total = self.total.saturating_add(u64::from(delta));
        self.total
    }

    /// The current 64-bit total.
    pub fn total(&self) -> u64 {
        self.total
    }
}

/// First capture statistics must arrive within this many monotonic milliseconds of start.
pub const FIRST_STATS_DEADLINE_MS: u64 = 40_000;
/// Statistics older than this many milliseconds fault the capture.
pub const STALE_STATS_MS: u64 = 35_000;

/// Capture-statistics watchdog implementing the pilot's loss rules over an injected clock.
#[derive(Clone, Debug)]
pub struct CaptureMonitor {
    started_ms: u64,
    last_stats_ms: Option<u64>,
    last: Option<SourceStats>,
    reports: u64,
    loss_events: u64,
    dropped_total: u64,
    last_loss_ms: Option<u64>,
    regressions: u64,
    fault: Option<FaultCode>,
}

impl CaptureMonitor {
    /// Start watching at monotonic time `now_ms`.
    pub fn new(now_ms: u64) -> Self {
        CaptureMonitor {
            started_ms: now_ms,
            last_stats_ms: None,
            last: None,
            reports: 0,
            loss_events: 0,
            dropped_total: 0,
            last_loss_ms: None,
            regressions: 0,
            fault: None,
        }
    }

    /// Record one statistics report. Returns the sticky fault if one is (now) raised. A rise in
    /// the cumulative drop count is a loss event, not a fault.
    pub fn observe(&mut self, stats: SourceStats, now_ms: u64) -> Result<(), FaultCode> {
        if let Some(fault) = self.fault {
            return Err(fault);
        }
        if let Some(prev) = self.last
            && (stats.received < prev.received || stats.dropped < prev.dropped || stats.link < prev.link)
        {
            self.regressions = self.regressions.saturating_add(1);
            self.fault = Some(FaultCode::CaptureCounterRegression);
            return Err(FaultCode::CaptureCounterRegression);
        }
        let before = self.last.map_or(0, |prev| prev.dropped);
        self.last = Some(stats);
        self.last_stats_ms = Some(now_ms);
        self.reports = self.reports.saturating_add(1);
        if stats.dropped > before {
            // The report is cumulative: only a rise is new loss, and the total is the report's own.
            self.loss_events = self.loss_events.saturating_add(1);
            self.dropped_total = stats.dropped;
            self.last_loss_ms = Some(now_ms);
        }
        Ok(())
    }

    /// Check the heartbeat deadlines (call periodically, independent of packet arrival).
    pub fn check_liveness(&mut self, now_ms: u64) -> Result<(), FaultCode> {
        if let Some(fault) = self.fault {
            return Err(fault);
        }
        let stale = match self.last_stats_ms {
            None => now_ms.saturating_sub(self.started_ms) > FIRST_STATS_DEADLINE_MS,
            Some(at) => now_ms.saturating_sub(at) > STALE_STATS_MS,
        };
        if stale {
            self.fault = Some(FaultCode::CaptureHeartbeatStale);
            return Err(FaultCode::CaptureHeartbeatStale);
        }
        Ok(())
    }

    /// The sticky fault, if any.
    pub fn fault(&self) -> Option<FaultCode> {
        self.fault
    }

    /// Latest cumulative counters, or `None` before the first report.
    pub fn last(&self) -> Option<SourceStats> {
        self.last
    }

    /// Reports accepted.
    pub fn reports(&self) -> u64 {
        self.reports
    }

    /// Loss events: statistics reports in which the cumulative drop count rose.
    pub fn loss_events(&self) -> u64 {
        self.loss_events
    }

    /// Dropped packets reported for this capture session (cumulative).
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total
    }

    /// Monotonic time of the last report in which the drop count rose.
    pub fn last_loss_ms(&self) -> Option<u64> {
        self.last_loss_ms
    }

    /// Monotonic time of the last accepted statistics report.
    pub fn last_stats_ms(&self) -> Option<u64> {
        self.last_stats_ms
    }

    /// Counter regressions seen.
    pub fn regressions(&self) -> u64 {
        self.regressions
    }
}

/// The separate capture-statistics health object (`kind: capture_stats`): exactly
/// `schema_version`, `kind`, `ts`, `packets_received`, `packets_dropped`, `packets_link`.
/// No UID, tuple or `recorded_at`. Returns `None` when `ts` is not finite.
pub fn capture_stats_value(ts: f64, stats: &SourceStats) -> Option<Value> {
    let cap = crate::record::MAX_COUNTER;
    Some(Value::Object(map_of([
        ("schema_version", Value::from(1u64)),
        ("kind", Value::from("capture_stats")),
        ("ts", Value::from_f64(ts)?),
        ("packets_received", Value::from(stats.received.min(cap))),
        ("packets_dropped", Value::from(stats.dropped.min(cap))),
        ("packets_link", Value::from(stats.link.min(cap))),
    ])))
}

/// Pipeline counters. Every field is monotonic and saturating.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Health {
    // intake and scope (out-of-scope frames are scope, not loss)
    pub frames_seen: u64,
    pub frames_in_scope: u64,
    pub out_of_scope_mac: u64,
    pub out_of_scope_ethertype: u64,
    pub out_of_scope_vlan: u64,
    /// VLAN-tagged frames that were decoded (information, not loss).
    pub vlan_decoded: u64,
    /// Decoded frames with an IPv4-mapped IPv6 address (`::ffff:0:0/96`), which does not belong on
    /// a wire. They are kept as IPv6, apart from the IPv4 address embedded (information, not loss).
    pub ipv4_mapped_frames: u64,
    /// Frames dropped as mirrored duplicates of an earlier frame on the same link (information).
    pub mirror_duplicates: u64,
    /// Duplicate-filter entries evicted for capacity while still inside the window: a later
    /// duplicate of such a frame cannot be recognised (loss indicator).
    pub mirror_dedup_evictions: u64,
    /// Flows created from link-local addresses with no capture interface identified: flows on
    /// different links may have merged (loss indicator).
    pub link_local_unscoped: u64,
    // time
    pub bad_timestamp: u64,
    pub time_regressions: u64,
    /// Frames or idle ticks more than five seconds behind the sensor's clock: the wall clock was
    /// stepped back. Open flows were finalized early and time resynchronised (loss indicator:
    /// those flows are split).
    pub clock_steps_back: u64,
    // decode failures and unsupported coverage (loss indicators)
    /// Records whose original wire length exceeds their captured length.
    pub capture_truncated: u64,
    pub decode_truncated_frame: u64,
    pub decode_malformed_link: u64,
    pub decode_malformed_ip: u64,
    pub decode_extension_limit: u64,
    /// IPv6 extension-header chains that run past the end of the packet.
    pub decode_extension_truncated: u64,
    pub decode_fragments: u64,
    /// Wire bytes of the fragments counted in `decode_fragments` (not reassembled, so not in any
    /// flow). Information beside that loss indicator.
    pub decode_fragment_bytes: u64,
    pub decode_unsupported_protocol: u64,
    pub decode_truncated_transport: u64,
    pub decode_malformed_transport: u64,
    // flows
    pub flows_created: u64,
    pub flows_finalized: u64,
    pub flows_evicted: u64,
    /// Of `flows_evicted`, flows that had a reply (both sides sent): only evicted when no
    /// unanswered flow was among the nearest deadlines.
    pub flows_evicted_answered: u64,
    pub tuple_reuse: u64,
    pub uid_failures: u64,
    // tcp stream accounting
    pub tcp_content_gaps: u64,
    pub tcp_missed_bytes: u64,
    pub tcp_hole_overflow: u64,
    pub tcp_implausible_segments: u64,
    pub tcp_payload_truncated: u64,
    // application parsers
    pub udp_payload_truncated: u64,
    pub dns_gap_stops: u64,
    pub dns_messages: u64,
    pub dns_malformed: u64,
    pub dns_untracked_opcode: u64,
    pub dns_truncated_capture: u64,
    pub dns_question_unparsed: u64,
    pub dns_pressure_flushes: u64,
    pub tls_violations: u64,
    pub tls_oversize_hello: u64,
    pub tls_budget_denied: u64,
    pub http_violations: u64,
    pub http_ambiguous_framing: u64,
    pub http_encoded_body_not_decoded: u64,
    pub http_pressure_flushes: u64,
    pub http_gap_stops: u64,
    pub app_pressure_flushes: u64,
    // output
    pub records_conn: u64,
    pub records_dns: u64,
    pub records_tls: u64,
    pub records_http: u64,
    pub records_projection_rejected: u64,
    pub records_lost_sink: u64,
    pub sink_failures: u64,
    pub counters_clamped: u64,
}

impl Health {
    /// Records emitted to the sink so far.
    pub fn records_emitted(&self) -> u64 {
        [self.records_conn, self.records_dns, self.records_tls, self.records_http]
            .iter()
            .fold(0u64, |a, b| a.saturating_add(*b))
    }

    /// Every counter that means *traffic or state was not fully seen or reported*, with
    /// its current value (including zeros, so the full list is always visible).
    ///
    /// Not in this list because they are scope or information, not loss: out-of-scope
    /// frames, tuple reuse, DNS opcode skips.
    pub fn loss_indicators(&self) -> Vec<(&'static str, u64)> {
        vec![
            ("bad_timestamp", self.bad_timestamp),
            ("mirror_dedup_evictions", self.mirror_dedup_evictions),
            ("link_local_unscoped", self.link_local_unscoped),
            ("time_regressions", self.time_regressions),
            ("clock_steps_back", self.clock_steps_back),
            ("capture_truncated", self.capture_truncated),
            ("decode_truncated_frame", self.decode_truncated_frame),
            ("decode_malformed_link", self.decode_malformed_link),
            ("decode_malformed_ip", self.decode_malformed_ip),
            ("decode_extension_limit", self.decode_extension_limit),
            ("decode_extension_truncated", self.decode_extension_truncated),
            ("decode_fragments", self.decode_fragments),
            ("decode_unsupported_protocol", self.decode_unsupported_protocol),
            ("decode_truncated_transport", self.decode_truncated_transport),
            ("decode_malformed_transport", self.decode_malformed_transport),
            ("flows_evicted", self.flows_evicted),
            ("uid_failures", self.uid_failures),
            ("tcp_content_gaps", self.tcp_content_gaps),
            ("tcp_missed_bytes", self.tcp_missed_bytes),
            ("tcp_hole_overflow", self.tcp_hole_overflow),
            ("tcp_implausible_segments", self.tcp_implausible_segments),
            ("tcp_payload_truncated", self.tcp_payload_truncated),
            ("udp_payload_truncated", self.udp_payload_truncated),
            ("dns_gap_stops", self.dns_gap_stops),
            ("http_encoded_body_not_decoded", self.http_encoded_body_not_decoded),
            ("dns_malformed", self.dns_malformed),
            ("dns_truncated_capture", self.dns_truncated_capture),
            ("dns_question_unparsed", self.dns_question_unparsed),
            ("dns_pressure_flushes", self.dns_pressure_flushes),
            ("tls_violations", self.tls_violations),
            ("tls_oversize_hello", self.tls_oversize_hello),
            ("tls_budget_denied", self.tls_budget_denied),
            ("http_violations", self.http_violations),
            ("http_ambiguous_framing", self.http_ambiguous_framing),
            ("http_pressure_flushes", self.http_pressure_flushes),
            ("http_gap_stops", self.http_gap_stops),
            ("app_pressure_flushes", self.app_pressure_flushes),
            ("records_projection_rejected", self.records_projection_rejected),
            ("records_lost_sink", self.records_lost_sink),
            ("sink_failures", self.sink_failures),
            ("counters_clamped", self.counters_clamped),
        ]
    }

    /// True when any loss indicator is nonzero.
    pub fn is_degraded(&self) -> bool {
        self.loss_indicators().iter().any(|(_, n)| *n > 0)
    }
}

/// A complete loss statement: pipeline indicators plus capture-level loss, with the
/// observability flag that stops "unknown" from reading as "none".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LossReport {
    /// All pipeline loss indicators (zeros included).
    pub indicators: Vec<(&'static str, u64)>,
    /// Whether the packet source reports kernel loss at all.
    pub loss_observable: bool,
    /// Capture-level dropped packets retained from the monitor (valid only if observable).
    pub capture_dropped_total: u64,
    /// Capture loss events retained from the monitor.
    pub capture_loss_events: u64,
    /// Sticky fault, if any.
    pub fault: Option<FaultCode>,
}

impl LossReport {
    /// True when any loss is known, or when loss cannot be observed at all.
    /// A caller wanting "provably lossless" must require `!degraded_or_unknown()` **and**
    /// still treat zero drops as insufficient evidence (see the module docs).
    pub fn degraded_or_unknown(&self) -> bool {
        !self.loss_observable
            || self.fault.is_some()
            || self.capture_dropped_total > 0
            || self.capture_loss_events > 0
            || self.indicators.iter().any(|(_, n)| *n > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn wrap32_survives_2_pow_32_progression() {
        let mut counter = Wrap32::default();
        assert_eq!(counter.observe_cumulative(0), 0);
        assert_eq!(counter.observe_cumulative(u32::MAX - 5), u64::from(u32::MAX - 5));
        assert_eq!(counter.observe_cumulative(10), u64::from(u32::MAX) + 1 + 10);
        assert_eq!(counter.observe_cumulative(10), u64::from(u32::MAX) + 11);
        let mut delta = Wrap32::default();
        delta.add_delta(u32::MAX);
        assert_eq!(delta.add_delta(u32::MAX), u64::from(u32::MAX) * 2);
    }

    /// Was `first_positive_drop_is_fail_stop_counted_once`. The fail-stop is the defect seen on a
    /// running host (exit and restart several times a day); loss is now counted and capture goes on.
    #[test]
    fn drops_are_counted_per_rise_and_never_fault() {
        let mut monitor = CaptureMonitor::new(0);
        assert!(monitor.observe(SourceStats { received: 10, dropped: 0, link: 10 }, 1_000).is_ok());
        assert_eq!(monitor.last_loss_ms(), None);
        assert!(monitor.observe(SourceStats { received: 20, dropped: 7, link: 20 }, 2_000).is_ok());
        assert_eq!((monitor.loss_events(), monitor.dropped_total(), monitor.last_loss_ms()), (1, 7, Some(2_000)));
        // The same cumulative count is never summed again and is no new event.
        assert!(monitor.observe(SourceStats { received: 25, dropped: 7, link: 25 }, 3_000).is_ok());
        assert_eq!((monitor.loss_events(), monitor.dropped_total(), monitor.last_loss_ms()), (1, 7, Some(2_000)));
        assert!(monitor.observe(SourceStats { received: 30, dropped: 9, link: 30 }, 4_000).is_ok());
        assert_eq!((monitor.loss_events(), monitor.dropped_total(), monitor.last_loss_ms()), (2, 9, Some(4_000)));
        assert_eq!(monitor.fault(), None);
        assert_eq!(monitor.last_stats_ms(), Some(4_000));
    }

    #[test]
    fn counter_regression_faults() {
        let mut monitor = CaptureMonitor::new(0);
        monitor.observe(SourceStats { received: 10, dropped: 0, link: 10 }, 1).unwrap();
        let fault = monitor.observe(SourceStats { received: 9, dropped: 0, link: 10 }, 2).unwrap_err();
        assert_eq!(fault, FaultCode::CaptureCounterRegression);
        assert_eq!(monitor.regressions(), 1);
    }

    #[test]
    fn heartbeat_deadlines() {
        let mut monitor = CaptureMonitor::new(1_000);
        assert!(monitor.check_liveness(1_000 + FIRST_STATS_DEADLINE_MS).is_ok());
        assert_eq!(monitor.check_liveness(1_001 + FIRST_STATS_DEADLINE_MS), Err(FaultCode::CaptureHeartbeatStale));

        let mut monitor = CaptureMonitor::new(0);
        monitor.observe(SourceStats::default(), 10_000).unwrap();
        assert!(monitor.check_liveness(10_000 + STALE_STATS_MS).is_ok());
        assert_eq!(monitor.check_liveness(10_001 + STALE_STATS_MS), Err(FaultCode::CaptureHeartbeatStale));
    }

    #[test]
    fn capture_stats_object_has_exactly_the_pilot_keys() {
        let value = capture_stats_value(1_700_000_000.5, &SourceStats { received: 5, dropped: 0, link: 6 }).unwrap();
        let map = value.as_object().unwrap();
        let keys: Vec<&str> = map.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["kind", "packets_dropped", "packets_link", "packets_received", "schema_version", "ts"]);
        assert!(capture_stats_value(f64::NAN, &SourceStats::default()).is_none());
    }

    #[test]
    fn loss_report_never_reads_unknown_as_clean() {
        let health = Health::default();
        assert!(!health.is_degraded());
        let unknown = LossReport {
            indicators: health.loss_indicators(),
            loss_observable: false,
            capture_dropped_total: 0,
            capture_loss_events: 0,
            fault: None,
        };
        assert!(unknown.degraded_or_unknown(), "a source that cannot see loss is not 'no loss'");
        let observed = LossReport { loss_observable: true, ..unknown.clone() };
        assert!(!observed.degraded_or_unknown());
        let lossy = LossReport { capture_dropped_total: 1, ..observed };
        assert!(lossy.degraded_or_unknown());
    }

    #[test]
    fn every_indicator_is_listed_and_flips_degraded() {
        let health = Health { decode_fragments: 1, ..Default::default() };
        assert!(health.is_degraded());
        let names: Vec<_> = Health::default().loss_indicators().into_iter().map(|(n, _)| n).collect();
        let unique: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(names.len(), unique.len());
        assert!(names.contains(&"records_lost_sink") && names.contains(&"flows_evicted"));
    }

    proptest! {
        #[test]
        fn wrap32_total_is_monotonic(values in proptest::collection::vec(any::<u32>(), 1..64)) {
            let mut counter = Wrap32::default();
            let mut prev = 0u64;
            for v in values {
                let total = counter.observe_cumulative(v);
                prop_assert!(total >= prev);
                prev = total;
            }
        }

        #[test]
        fn monitor_never_panics_and_fault_is_sticky(
            reports in proptest::collection::vec((any::<u64>(), any::<u64>(), any::<u64>(), 0u64..200_000), 0..30)
        ) {
            let mut monitor = CaptureMonitor::new(0);
            let mut faulted = false;
            for (received, dropped, link, at) in reports {
                let result = monitor.observe(SourceStats { received, dropped, link }, at);
                faulted |= result.is_err();
                prop_assert_eq!(monitor.fault().is_some(), faulted);
            }
        }
    }
}
