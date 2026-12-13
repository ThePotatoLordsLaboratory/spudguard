//! Template cache identity, lifetime and resource limits (injected clock, no sleeping).

mod support;

use spud_flow::collector::EventKind;
use spud_flow::{Reason, Version};
use support::*;

fn tpl_msg(seq: u32, domain: u32, id: u16) -> Vec<u8> {
    ipfix(seq, domain, &[ipfix_tpl_set(id, &canonical_fields())])
}

fn data_msg(seq: u32, domain: u32, id: u16) -> Vec<u8> {
    ipfix(seq, domain, &[set(id, &spec_record())])
}

#[test]
fn templates_never_cross_exporter_port_domain_listener_or_version() {
    let mut rig = Rig::new();
    let a = addr("192.0.2.10:2055");
    rig.send(a, &tpl_msg(0, 1, 256));
    // same IP, different source port: starts cold
    assert_eq!(rig.send(addr("192.0.2.10:2056"), &data_msg(0, 1, 256)).records.len(), 0);
    // different exporter IP
    assert_eq!(rig.send(addr("192.0.2.11:2055"), &data_msg(0, 1, 256)).records.len(), 0);
    // different observation domain
    assert_eq!(rig.send(a, &data_msg(0, 2, 256)).records.len(), 0);
    // different listener
    assert_eq!(rig.send_listener(a, 9, &data_msg(0, 1, 256)).records.len(), 0);
    // v9 source id 1 is not IPFIX domain 1
    let v9data = v9(1, 5, EXPORT_SECS, 0, 1, &[set(256, &spec_record())]);
    assert_eq!(rig.send(a, &v9data).records.len(), 0);
    // the original stream still works
    assert_eq!(rig.send(a, &data_msg(0, 1, 256)).records.len(), 1);
    assert_eq!(rig.c.stats().count(Reason::UnknownTemplate), 5);
}

#[test]
fn ipv4_mapped_exporter_addresses_share_one_identity() {
    let mut rig = Rig::new();
    rig.send(addr("192.0.2.10:2055"), &tpl_msg(0, 1, 256));
    assert_eq!(rig.send(addr("[::ffff:192.0.2.10]:2055"), &data_msg(0, 1, 256)).records.len(), 1);
    assert_eq!(rig.c.exporter_count(), 1);
}

#[test]
fn identical_refresh_keeps_the_layout_and_extends_the_deadline_changed_definition_replaces() {
    let mut rig = Rig::new();
    let first = rig.go(&tpl_msg(0, 1, 256));
    assert!(first.events.iter().any(|e| matches!(e.kind, EventKind::TemplateInstalled { id: 256 })));
    rig.advance(1_000_000);
    let again = rig.go(&ipfix_at(EXPORT_SECS + 1, 0, 1, &[ipfix_tpl_set(256, &canonical_fields())]));
    assert!(!again.events.iter().any(|e| matches!(e.kind, EventKind::TemplateChanged { .. })), "identical refresh: no schema change");
    assert_eq!(rig.c.stats().templates_refreshed, 1);
    // changed layout: replaced atomically, generation bumped, old shape no longer decodes
    let changed = rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &[f(8, 4), f(12, 4)])]));
    assert!(changed.events.iter().any(|e| matches!(e.kind, EventKind::TemplateChanged { id: 256, generation: 2 })));
    assert_eq!(rig.c.stats().count(Reason::TemplateChanged), 1);
    let out = rig.go(&data_msg(0, 1, 256));
    assert_eq!(out.dropped, Some(Reason::Malformed), "35-byte record against the new 8-byte layout");
}

#[test]
fn templates_expire_on_the_monotonic_clock_and_traffic_does_not_keep_them_alive() {
    let mut rig = Rig::new();
    rig.go(&tpl_msg(0, 1, 256));
    // keep sending data every 10 minutes: data must not refresh the template deadline
    for i in 0..2u32 {
        rig.advance(600_000);
        assert_eq!(rig.go(&data_msg(i, 1, 256)).records.len(), 1, "alive at {} s", 600 * (i + 1));
    }
    rig.advance(600_000); // 1800 s after the definition
    let out = rig.go(&data_msg(2, 1, 256));
    assert_eq!(out.records.len(), 0, "expired templates cannot decode data");
    assert_eq!(rig.c.stats().count(Reason::UnknownTemplate), 1);
    assert!(out.events.iter().any(|e| matches!(e.kind, EventKind::TemplateExpired { id: 256 })));
    assert_eq!(rig.c.template_count(), 0, "memory returned");
    // a fresh definition revives the stream
    rig.go(&tpl_msg(2, 1, 256));
    rig.advance(3_000); // clear the 2 s duplicate window: the identical data datagram was already seen
    assert_eq!(rig.go(&data_msg(2, 1, 256)).records.len(), 1);
}

#[test]
fn tick_expires_templates_without_traffic() {
    let mut rig = Rig::new();
    rig.go(&tpl_msg(0, 1, 256));
    rig.advance(1_800_000);
    let ev = rig.c.tick(rig.now);
    assert!(ev.iter().any(|e| matches!(e.kind, EventKind::TemplateExpired { id: 256 })));
    assert_eq!(rig.c.template_count(), 0);
}

#[test]
fn custom_template_lifetime_is_honoured() {
    let mut cfg = cfg();
    cfg.limits.template_lifetime_secs = 60;
    let mut rig = Rig::with(cfg);
    rig.go(&tpl_msg(0, 1, 256));
    rig.advance(59_000);
    assert_eq!(rig.go(&data_msg(0, 1, 256)).records.len(), 1);
    rig.advance(1_000);
    assert_eq!(rig.go(&data_msg(1, 1, 256)).records.len(), 0);
}

#[test]
fn per_stream_and_global_template_limits_reject_new_and_preserve_existing() {
    let mut cfg = cfg();
    cfg.limits.max_templates_per_stream = 2;
    cfg.limits.max_templates_global = 3;
    let mut rig = Rig::with(cfg);
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &[f(8, 4)]), ipfix_tpl_set(257, &[f(8, 4)]), ipfix_tpl_set(258, &[f(8, 4)])]));
    assert_eq!(rig.c.template_count(), 2, "third template in the stream is rejected");
    assert_eq!(rig.c.stats().count(Reason::LimitExceeded), 1);
    rig.go(&ipfix(0, 2, &[ipfix_tpl_set(256, &[f(8, 4)]), ipfix_tpl_set(257, &[f(8, 4)])]));
    assert_eq!(rig.c.template_count(), 3, "global cap reached");
    // the first stream's templates are untouched
    let rec = vec![192, 0, 2, 1];
    let out = rig.go(&ipfix(1, 1, &[set(256, &rec)]));
    assert!(out.dropped.is_none());
}

#[test]
fn template_byte_budget_is_enforced() {
    let mut cfg = cfg();
    cfg.limits.max_template_bytes = 200;
    let mut rig = Rig::with(cfg);
    rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields())]));
    assert_eq!(rig.c.template_count(), 0, "one 8-field template exceeds a 200-byte budget");
    assert!(rig.c.stats().count(Reason::LimitExceeded) >= 1);
}

#[test]
fn too_many_template_fields_and_definitions_drop_the_datagram() {
    let mut rig = Rig::new();
    let many: Vec<Fld> = (0..129).map(|_| f(8, 4)).collect();
    assert_eq!(rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &many)])).dropped, Some(Reason::Malformed));
    let ok: Vec<Fld> = (0..128).map(|_| f(8, 4)).collect();
    assert_eq!(rig.go(&ipfix(0, 1, &[ipfix_tpl_set(256, &ok)])).dropped, None);
    let mut cfg = cfg();
    cfg.limits.max_template_defs_per_datagram = 2;
    let mut small = Rig::with(cfg);
    let sets: Vec<Vec<u8>> = (256..259).map(|i| ipfix_tpl_set(i, &[f(8, 4)])).collect();
    assert_eq!(small.go(&ipfix(0, 1, &sets)).dropped, Some(Reason::LimitExceeded));
    assert_eq!(small.c.template_count(), 0);
}

#[test]
fn an_oversized_declared_field_count_does_not_allocate() {
    let mut rig = Rig::new();
    let mut rec = be16(256);
    rec.extend(be16(65_535));
    rec.extend_from_slice(&[0, 8, 0, 4]);
    let out = rig.go(&ipfix(0, 1, &[set(2, &rec)]));
    assert_eq!(out.dropped, Some(Reason::Malformed));
}

#[test]
fn allowlist_fails_closed_and_unknown_exporters_cost_nothing() {
    let mut rig = Rig::new();
    let out = rig.send(addr("203.0.113.9:2055"), &tpl_msg(0, 1, 256));
    assert_eq!(out.dropped, Some(Reason::NotAllowed));
    assert_eq!((rig.c.exporter_count(), rig.c.stream_count()), (0, 0));
    let mut none = Rig::with(spud_flow::FlowConfig::default());
    assert_eq!(none.go(&tpl_msg(0, 1, 256)).dropped, Some(Reason::NotAllowed), "empty allowlist rejects all");
}

#[test]
fn exporter_and_stream_limits_reject_new_identities_only() {
    let mut cfg = cfg();
    cfg.limits.max_exporters = 2;
    cfg.limits.max_domains_per_exporter = 2;
    cfg.limits.max_streams = 3;
    let mut rig = Rig::with(cfg);
    rig.send(addr("192.0.2.1:1"), &tpl_msg(0, 1, 256));
    rig.send(addr("192.0.2.2:1"), &tpl_msg(0, 1, 256));
    assert_eq!(rig.send(addr("192.0.2.3:1"), &tpl_msg(0, 1, 256)).dropped, Some(Reason::LimitExceeded), "third exporter");
    rig.send(addr("192.0.2.1:1"), &tpl_msg(0, 2, 256));
    assert_eq!(rig.send(addr("192.0.2.1:1"), &tpl_msg(0, 3, 256)).dropped, Some(Reason::LimitExceeded), "third domain on one exporter");
    assert_eq!(rig.send(addr("192.0.2.2:1"), &tpl_msg(0, 2, 256)).dropped, Some(Reason::LimitExceeded), "global stream cap of 3");
    assert_eq!(rig.c.stream_count(), 3);
    // existing identities keep working
    assert_eq!(rig.send(addr("192.0.2.2:1"), &data_msg(0, 1, 256)).dropped, None);
}

#[test]
fn idle_streams_are_evicted_with_a_new_epoch_and_flushed_state() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    let epoch = rig.c.stream_health()[0].epoch;
    rig.advance(3_599_000);
    assert!(rig.c.tick(rig.now).is_empty() || rig.c.stream_count() == 1);
    assert_eq!(rig.c.stream_count(), 1);
    rig.advance(1_000);
    let ev = rig.c.tick(rig.now);
    assert!(ev.iter().any(|e| matches!(e.kind, EventKind::StreamEvicted)));
    assert_eq!((rig.c.stream_count(), rig.c.template_count(), rig.c.exporter_count()), (0, 0, 0));
    rig.go(&canonical_message(5));
    let h = rig.c.stream_health();
    assert!(h[0].epoch > epoch, "a returning exporter is a new epoch");
    assert_eq!(h[0].seq_stats.gaps_opened, 0, "the sequence was re-baselined, not compared with the old epoch");
}

#[test]
fn rate_limits_discard_before_parsing_with_their_own_counter() {
    let mut cfg = cfg();
    cfg.limits.exporter_rate = 1;
    cfg.limits.exporter_burst = 3;
    let mut rig = Rig::with(cfg);
    let m = tpl_msg(0, 1, 256);
    let limited = (0..10).filter(|_| rig.go(&m).dropped == Some(Reason::RateLimited)).count();
    assert!(limited >= 6, "burst of 3 then limited: {limited}");
    rig.advance(5_000);
    assert_ne!(rig.go(&data_msg(0, 1, 256)).dropped, Some(Reason::RateLimited), "tokens refill");
}

#[test]
fn oversized_datagrams_are_refused_before_parsing() {
    let mut rig = Rig::new();
    let big = vec![0u8; 9001];
    assert_eq!(rig.go(&big).dropped, Some(Reason::Oversized));
    let ok = vec![0u8; 9000];
    assert_eq!(rig.go(&ok).dropped, Some(Reason::UnsupportedVersion));
}

#[test]
fn ipfix_and_v9_streams_with_the_same_domain_are_independent() {
    let mut rig = Rig::new();
    rig.go(&canonical_message(0));
    rig.go(&v9(1, 5, EXPORT_SECS, 0, 1, &[v9_tpl_set(256, &[f(8, 4)])]));
    let h = rig.c.stream_health();
    assert_eq!(h.len(), 2);
    assert!(h.iter().any(|x| x.key.version == Version::NetflowV9) && h.iter().any(|x| x.key.version == Version::Ipfix));
}

/// Review F9: forged source ports from the exporter's own (allowed) address cannot fill the exporter
/// table and lock out the real exporter, whether the forged datagrams are junk or carry a valid header.
#[test]
fn forged_source_ports_cannot_starve_the_real_exporter() {
    let mut rig = Rig::new();
    for p in 1..=40u16 {
        rig.send(addr(&format!("192.0.2.10:{p}")), b"not a flow export header at all");
    }
    for p in 100..=140u16 {
        rig.send(addr(&format!("192.0.2.10:{p}")), &ipfix(0, 1, &[]));
    }
    assert!(rig.c.exporter_count() <= 4, "one address holds at most its port allowance: {}", rig.c.exporter_count());
    rig.advance(1_000);
    // The real exporter, from a new port (as after its own restart), is accepted.
    assert_eq!(rig.send(addr("192.0.2.10:2055"), &canonical_message(0)).dropped, None);
    assert!(rig.c.stats().exporters_evicted > 0, "making room is counted");
}

/// Junk from an allowed address creates no exporter state at all.
#[test]
fn a_datagram_without_a_valid_header_creates_no_exporter_state() {
    let mut rig = Rig::new();
    assert!(rig.send(addr("192.0.2.10:7"), b"junk").dropped.is_some());
    assert_eq!(rig.c.exporter_count(), 0);
}

/// A full table makes room from entries with no stream or a quiet one, never from active exporters.
#[test]
fn a_full_table_reuses_quiet_entries_and_keeps_active_ones() {
    let mut cfg = cfg();
    cfg.limits.max_exporters = 2;
    let mut rig = Rig::with(cfg);
    rig.send(addr("192.0.2.1:1"), &tpl_msg(0, 1, 256));
    rig.send(addr("192.0.2.2:1"), &tpl_msg(0, 1, 256));
    assert_eq!(rig.send(addr("192.0.2.3:1"), &tpl_msg(0, 1, 256)).dropped, Some(Reason::LimitExceeded), "both active");
    rig.advance(61_000);
    rig.send(addr("192.0.2.1:1"), &data_msg(0, 1, 256));
    assert_eq!(rig.send(addr("192.0.2.3:1"), &tpl_msg(0, 1, 256)).dropped, None, "the quiet one makes room");
    assert_eq!(rig.send(addr("192.0.2.1:1"), &data_msg(1, 1, 256)).dropped, None, "the active one stays");
    assert_eq!(rig.c.exporter_count(), 2);
    assert_eq!(rig.c.stats().exporters_evicted, 1);
}

#[test]
fn exporter_replacement_waits_for_a_complete_accepted_message() {
    for (next, wait) in [("192.0.2.10:2056", 0), ("192.0.2.11:2055", 61_000)] {
        let mut cfg = cfg();
        cfg.limits.max_ports_per_address = 1;
        cfg.limits.max_exporters = 1;
        cfg.limits.max_streams = 1;
        cfg.limits.max_template_defs_per_datagram = 1;
        cfg.limits.exporter_burst = 1;
        let mut rig = Rig::with(cfg);
        assert_eq!(rig.go(&tpl_msg(0, 1, 256)).dropped, None);
        let epoch = rig.c.stream_health().first().map(|s| s.epoch);
        rig.advance(wait);
        let next = addr(next);
        let two = ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields()), ipfix_tpl_set(257, &canonical_fields())]);
        assert_eq!(rig.send(next, &two).dropped, Some(Reason::LimitExceeded));
        assert_eq!(rig.c.stats().exporters_evicted, 0);
        assert_eq!(rig.c.stats().count(Reason::StreamEvicted), 0);
        assert_eq!(rig.c.stream_health().first().map(|s| s.epoch), epoch);
        rig.advance(1_000);
        assert_eq!(rig.go(&data_msg(1, 1, 256)).records.len(), 1);

        // A valid replacement keeps its first token charge, even at a stream cap of one.
        rig.advance(wait);
        assert_eq!(rig.send(next, &tpl_msg(0, 1, 256)).dropped, None);
        assert_eq!(rig.c.stats().exporters_evicted, 1);
        assert_eq!(rig.c.stats().count(Reason::StreamEvicted), 1);
        assert_eq!(rig.send(next, &data_msg(1, 1, 256)).dropped, Some(Reason::RateLimited));
        rig.advance(1_000);
        assert_eq!(rig.send(next, &data_msg(1, 1, 256)).records.len(), 1);
    }
}

#[test]
fn an_empty_exporter_cannot_free_a_stream_slot() {
    let mut cfg = cfg();
    cfg.limits.max_exporters = 2;
    cfg.limits.max_streams = 1;
    let mut rig = Rig::with(cfg);
    rig.go(&tpl_msg(0, 1, 256));
    for ip in ["192.0.2.11:2055", "192.0.2.12:2055"] {
        assert_eq!(rig.send(addr(ip), &tpl_msg(0, 1, 256)).dropped, Some(Reason::LimitExceeded));
    }
    assert_eq!(rig.c.stats().exporters_evicted, 0);
    assert_eq!(rig.c.stream_count(), 1);
    assert_eq!(rig.go(&data_msg(1, 1, 256)).records.len(), 1);
}

#[test]
fn older_empty_exporter_does_not_shadow_quiet_stream_victim() {
    let mut cfg = cfg();
    cfg.limits.max_exporters = 2;
    cfg.limits.max_streams = 1;
    let mut rig = Rig::with(cfg);
    // At t = 0, an empty entry is inserted by a malformed body with a valid IPFIX header.
    let malformed = ipfix(0, 1, &[vec![0, 2, 0, 2]]);
    assert!(rig.send(addr("192.0.2.11:2055"), &malformed).dropped.is_some());
    // At t = 1_000, a legitimate exporter opens the sole stream.
    rig.advance(1_000);
    assert_eq!(rig.send(addr("192.0.2.10:2055"), &tpl_msg(0, 1, 256)).dropped, None);
    // Once 192.0.2.10 becomes quiet, a newcomer must evict it rather than failing on older empty 192.0.2.11.
    rig.advance(61_000);
    assert_eq!(rig.send(addr("192.0.2.12:2055"), &tpl_msg(0, 1, 256)).dropped, None);
    assert_eq!(rig.c.stats().exporters_evicted, 1);
    assert_eq!(rig.c.stats().count(Reason::StreamEvicted), 1);
    assert_eq!(rig.c.stream_count(), 1);
    assert_eq!(rig.send(addr("192.0.2.12:2055"), &data_msg(1, 1, 256)).records.len(), 1);
}

#[test]
fn older_empty_port_does_not_shadow_same_ip_port_restart() {
    let mut cfg = cfg();
    cfg.limits.max_ports_per_address = 2;
    cfg.limits.max_exporters = 4;
    cfg.limits.max_streams = 1;
    let mut rig = Rig::with(cfg);
    // At t = 0, a stray/forged malformed datagram occupies one port slot on 192.0.2.10 with 0 streams.
    let malformed = ipfix(0, 1, &[vec![0, 2, 0, 2]]);
    assert!(rig.send(addr("192.0.2.10:9999"), &malformed).dropped.is_some());
    // At t = 1_000, the real exporter on 192.0.2.10:2055 holds the stream.
    rig.advance(1_000);
    assert_eq!(rig.send(addr("192.0.2.10:2055"), &tpl_msg(0, 1, 256)).dropped, None);
    // At t = 2_000, the real exporter restarts on 192.0.2.10:2056 and must replace 2055, not fail on 9999.
    rig.advance(1_000);
    assert_eq!(rig.send(addr("192.0.2.10:2056"), &tpl_msg(0, 1, 256)).dropped, None);
    assert_eq!(rig.c.stats().exporters_evicted, 1);
    assert_eq!(rig.c.stats().count(Reason::StreamEvicted), 1);
    assert_eq!(rig.c.stream_count(), 1);
    assert_eq!(rig.send(addr("192.0.2.10:2056"), &data_msg(1, 1, 256)).records.len(), 1);
}
