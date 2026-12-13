//! Sampling metadata from IPFIX Options Data. Counters are never scaled; scopes are never collapsed.

mod support;

use spud_flow::collector::EventKind;
use spud_flow::model::ScopedRate;
use spud_flow::sampling::ENTRY_COST;
use spud_flow::Reason;
use support::*;

const OPT: u16 = 400;

fn flow_tpl() -> Vec<u8> {
    ipfix_tpl_set(256, &[f(8, 4), f(12, 4), f(10, 4), f(1, 8)])
}

fn flow_rec(in_if: u32, bytes: u64) -> Vec<u8> {
    let mut r = vec![192, 0, 2, 1, 192, 0, 2, 2];
    r.extend(be32(in_if));
    r.extend_from_slice(&bytes.to_be_bytes());
    r
}

fn dom_tpl() -> Vec<u8> {
    ipfix_opt_tpl_set(OPT, &[f(149, 4)], &[f(34, 4), f(305, 4)])
}

fn dom_rec(domain: u32, interval: u32, selected: u32) -> Vec<u8> {
    let mut r = be32(domain);
    r.extend(be32(interval));
    r.extend(be32(selected));
    r
}

#[test]
fn domain_scoped_interval_and_legacy_scalar_are_kept_apart_and_bytes_untouched() {
    let mut rig = Rig::new();
    let out = rig.go(&ipfix(0, 1, &[flow_tpl(), dom_tpl(), set(OPT, &dom_rec(1, 1000, 7)), set(256, &flow_rec(3, 123_456))]));
    let r = &out.records[0];
    assert_eq!(r.bytes, 123_456, "exported bytes are never multiplied by a sampling rate");
    assert_eq!(r.sampling.scoped, ScopedRate::OneIn(1000));
    assert_eq!((r.sampling.compat_rate, r.sampling.compat_ie), (7, Some(305)), "legacy priority 305 > 50 > 34");
    assert_eq!(rig.c.stats().count(Reason::SamplingUnknown), 0);
    assert_eq!(rig.c.sampling_count(), 1);
}

#[test]
fn descriptor_persists_across_datagrams_until_its_own_ttl() {
    let mut cfg = cfg();
    cfg.limits.sampling_ttl_secs = 100;
    let mut rig = Rig::with(cfg);
    rig.go(&ipfix(0, 1, &[flow_tpl(), dom_tpl(), set(OPT, &dom_rec(1, 64, 1))]));
    let out = rig.go(&ipfix(1, 1, &[set(256, &flow_rec(1, 5))]));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::OneIn(64));
    rig.advance(99_000);
    assert_eq!(rig.go(&ipfix(2, 1, &[set(256, &flow_rec(1, 5))])).records[0].sampling.scoped, ScopedRate::OneIn(64));
    // matching Options Data refreshes the descriptor
    rig.go(&ipfix(3, 1, &[set(OPT, &dom_rec(1, 64, 1))]));
    rig.advance(99_000);
    assert_eq!(rig.go(&ipfix(4, 1, &[set(256, &flow_rec(1, 5))])).records[0].sampling.scoped, ScopedRate::OneIn(64));
    // without a refresh it lapses even though the flow template is alive
    rig.advance(2_000);
    let r = &rig.go(&ipfix(5, 1, &[set(256, &flow_rec(1, 5))])).records[0].clone();
    assert_eq!((r.sampling.scoped, r.sampling.compat_rate), (ScopedRate::None, 0));
    assert!(rig.c.stats().count(Reason::SamplingUnknown) >= 1);
}

#[test]
fn a_scope_naming_another_domain_cannot_set_this_domains_rate() {
    let mut rig = Rig::new();
    let out = rig.go(&ipfix(0, 1, &[flow_tpl(), dom_tpl(), set(OPT, &dom_rec(99, 10, 1)), set(256, &flow_rec(1, 5))]));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::None);
    assert_eq!(rig.c.sampling_count(), 0);
    assert_eq!(rig.c.stats().count(Reason::ScopeUnresolved), 1);
}

#[test]
fn unresolved_scope_never_becomes_a_global_rate() {
    let mut rig = Rig::new();
    // scope is exportingProcessId (144): cannot be tied to this domain's flows
    let tpl = ipfix_opt_tpl_set(OPT, &[f(144, 4)], &[f(34, 4)]);
    let mut rec = be32(5);
    rec.extend(be32(10));
    let out = rig.go(&ipfix(0, 1, &[flow_tpl(), tpl, set(OPT, &rec), set(256, &flow_rec(1, 5))]));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::None);
    assert_eq!(rig.c.sampling_count(), 0);
}

#[test]
fn interface_scopes_are_specific_and_conflicts_are_ambiguous() {
    let mut rig = Rig::new();
    let itpl = ipfix_opt_tpl_set(401, &[f(10, 4)], &[f(34, 4)]);
    let rec = |ifx: u32, n: u32| {
        let mut r = be32(ifx);
        r.extend(be32(n));
        r
    };
    let sets = [
        flow_tpl(),
        dom_tpl(),
        itpl,
        set(OPT, &dom_rec(1, 100, 1)),
        set(401, &rec(3, 10)),
        set(256, &[flow_rec(3, 1), flow_rec(4, 1)].concat()),
    ];
    let out = rig.go(&ipfix(0, 1, &sets));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::OneIn(10), "interface descriptor beats domain-wide");
    assert_eq!(out.records[1].sampling.scoped, ScopedRate::OneIn(100));
    // a second domain-wide descriptor from another options template that disagrees
    let tpl2 = ipfix_opt_tpl_set(402, &[f(149, 4)], &[f(34, 4)]);
    let out = rig.go(&ipfix(4, 1, &[tpl2, set(402, &rec(1, 7)), set(256, &flow_rec(4, 1))]));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::Ambiguous);
}

#[test]
fn a_changed_options_layout_discards_its_joins() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[flow_tpl(), dom_tpl(), set(OPT, &dom_rec(1, 100, 1))]));
    assert_eq!(rig.c.sampling_count(), 1);
    let changed = ipfix_opt_tpl_set(OPT, &[f(149, 4)], &[f(305, 4)]);
    let out = rig.go(&ipfix(1, 1, &[changed]));
    assert!(out.events.iter().any(|e| matches!(e.kind, EventKind::TemplateChanged { id: OPT, .. })));
    assert_eq!(rig.c.sampling_count(), 0, "joins that depended on the old layout are gone");
}

#[test]
fn expiry_of_the_options_template_discards_its_joins() {
    let mut rig = Rig::new();
    rig.go(&ipfix(0, 1, &[flow_tpl(), dom_tpl(), set(OPT, &dom_rec(1, 100, 1))]));
    rig.advance(1_800_000);
    rig.c.tick(rig.now);
    assert_eq!(rig.c.sampling_count(), 0);
}

#[test]
fn zero_and_oversized_values_are_found_but_not_used_as_rates() {
    let mut rig = Rig::new();
    let out = rig.go(&ipfix(0, 1, &[flow_tpl(), ipfix_opt_tpl_set(OPT, &[f(149, 4)], &[f(34, 4)]), set(OPT, &[be32(1), be32(0)].concat()), set(256, &flow_rec(1, 5))]));
    let r = &out.records[0];
    assert_eq!((r.sampling.compat_rate, r.sampling.compat_ie), (0, Some(34)), "a found zero stays found");
    assert_eq!(r.sampling.scoped, ScopedRate::None, "zero interval is invalid for a rate");
    // an 8-byte value that does not fit 32 bits is not narrowed
    let wide = ipfix_opt_tpl_set(OPT + 1, &[f(149, 4)], &[f(34, 8)]);
    let mut rec = be32(1);
    rec.extend_from_slice(&u64::MAX.to_be_bytes());
    let out = rig.go(&ipfix(1, 1, &[wide, set(OPT + 1, &rec), set(256, &flow_rec(1, 5))]));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::None);
}

#[test]
fn sampling_descriptor_budgets_reject_new_and_keep_existing() {
    let mut cfg = cfg();
    cfg.limits.max_sampling_per_stream = 1;
    let mut rig = Rig::with(cfg);
    let itpl = ipfix_opt_tpl_set(401, &[f(10, 4)], &[f(34, 4)]);
    let rec = |ifx: u32, n: u32| [be32(ifx), be32(n)].concat();
    rig.go(&ipfix(0, 1, &[flow_tpl(), itpl, set(401, &rec(3, 10)), set(401, &rec(4, 20))]));
    assert_eq!(rig.c.sampling_count(), 1);
    assert_eq!(rig.c.stats().count(Reason::LimitExceeded), 1);
    let out = rig.go(&ipfix(2, 1, &[set(256, &flow_rec(3, 1))]));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::OneIn(10), "existing descriptor preserved");
}

#[test]
fn sampling_capacity_returns_in_the_datagram_that_releases_it() {
    // Independently expire the layout, expire just the descriptor, or change the layout.
    for (template_ttl, sampling_ttl, change) in [(1, 10, false), (10, 1, false), (10, 10, true)] {
        let mut cfg = cfg();
        cfg.limits.template_lifetime_secs = template_ttl;
        cfg.limits.sampling_ttl_secs = sampling_ttl;
        cfg.limits.max_sampling_global = 1;
        cfg.limits.max_sampling_bytes = ENTRY_COST;
        let mut rig = Rig::with(cfg);
        rig.go(&ipfix(0, 1, &[dom_tpl(), set(OPT, &dom_rec(1, 64, 1))]));
        assert_eq!(rig.c.sampling_count(), 1);
        rig.advance(1_000); // No intervening maintenance tick.
        let (layout, record) = if change {
            (ipfix_opt_tpl_set(OPT, &[f(149, 4)], &[f(34, 4)]), [be32(1), be32(128)].concat())
        } else {
            (dom_tpl(), dom_rec(1, 128, 1))
        };
        let out = rig.go(&ipfix(1, 1, &[layout, set(OPT, &record), flow_tpl(), set(256, &flow_rec(1, 5))]));
        assert_eq!(out.dropped, None);
        assert_eq!(out.records.first().map(|r| r.sampling.scoped), Some(ScopedRate::OneIn(128)));
        assert_eq!(rig.c.sampling_count(), 1);
        assert_eq!(rig.c.stats().count(Reason::LimitExceeded), 0);
    }
}

#[test]
fn sampling_global_count_and_byte_limits_apply_across_streams() {
    for (count, bytes) in [(1, 2 * ENTRY_COST), (2, 2 * ENTRY_COST - 1)] {
        let mut cfg = cfg();
        cfg.limits.max_sampling_global = count;
        cfg.limits.max_sampling_bytes = bytes;
        let mut rig = Rig::with(cfg);
        for domain in [1, 2] {
            let out = rig.go(&ipfix(0, domain, &[dom_tpl(), set(OPT, &dom_rec(domain, 64, 1))]));
            assert_eq!(out.dropped, None);
            assert_eq!(rig.c.sampling_count(), 1);
        }
        assert_eq!(rig.c.stats().count(Reason::LimitExceeded), 1);
    }
}

#[test]
fn selection_only_options_keep_the_scalar_but_derive_no_rate() {
    let mut rig = Rig::new();
    let tpl = ipfix_opt_tpl_set(OPT, &[f(149, 4)], &[f(305, 4)]);
    let out = rig.go(&ipfix(0, 1, &[flow_tpl(), tpl, set(OPT, &[be32(1), be32(8)].concat()), set(256, &flow_rec(1, 5))]));
    assert_eq!(out.records[0].sampling.scoped, ScopedRate::None, "305 alone is not an inverse probability");
    assert_eq!(out.records[0].sampling.compat_rate, 8);
}
