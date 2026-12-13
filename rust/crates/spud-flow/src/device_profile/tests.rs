use super::dns::{self, DnsHour, DnsHourBuilder, DomainBloom};
use super::*;
use crate::geoip::{GeoDb, GeoKind, testing as g};
use crate::site::NetworkSite;
use std::os::unix::fs::PermissionsExt;

mod lateral;
mod sweeps;

/// A Tuesday, 00:00 UTC.
const T0: u64 = 20_837 * 86_400;
const TCP: u8 = 6;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn at(day: u64, hour: u64, minute: u64) -> u64 {
    T0 + day * 86_400 + hour * 3_600 + minute * 60
}

fn net(cidr: &str, name: &str) -> NetworkSite {
    NetworkSite { cidr: cidr.into(), name: name.into(), ..NetworkSite::default() }
}

fn site() -> FlowSite {
    FlowSite {
        network: vec![
            net("192.0.2.0/26", "LAN"),
            net("192.0.2.64/26", "IoT"),
            net("192.0.2.128/26", "Servers"),
            net("2001:db8:1::/64", "V6LAN"),
        ],
        ..FlowSite::default()
    }
}

fn geo() -> Geo {
    let inside = site().network.iter().map(|n| n.cidr.parse().unwrap()).collect();
    let mut geo = Geo::new(ScopeRules::new(inside).unwrap().testing_documentation_is_public());
    geo.set(GeoKind::Country, GeoDb::from_bytes(g::country_db(), GeoKind::Country));
    geo.set(GeoKind::Asn, GeoDb::from_bytes(g::asn_db(), GeoKind::Asn));
    geo
}

fn cfg() -> ProfileConfig {
    ProfileConfig { min_active_days: 3, min_active_slots: 10, min_dns_hours: 24, ..ProfileConfig::default() }
}

fn line(t: u64, src: &str, dst: &str, port: u16, flows: u64, bytes: u64) -> PairObs {
    PairObs { slot_start_unix: t, src: ip(src), dst: ip(dst), proto: TCP, dst_port: port, flows, bytes }
}

fn feed(e: &mut ProfileEngine, geo: &mut Geo, mut lines: Vec<PairObs>) {
    lines.sort_by_key(|l| l.slot_start_unix);
    for l in &lines {
        e.observe(l, Some(geo));
    }
}

fn row(device: &str, hour: u64, queries: u64, nx: u64) -> DnsHour {
    DnsHour {
        device: ip(device),
        hour_start_unix: hour,
        queries,
        unique_registrable: queries.min(20),
        nxdomain: nx,
        long_labels: 0,
        high_entropy_labels: 0,
        txt_null: 0,
        doh_queries: 0,
        first_seen_domains: 0,
        first_seen_top: vec![],
    }
}

const CAM: &str = "192.0.2.70";
const CAM2: &str = "192.0.2.80";
const WS: &str = "192.0.2.10";

/// Ten quiet days for a camera, a workstation and an always-on device.
fn routine(days: u64) -> Vec<PairObs> {
    let mut v = Vec::new();
    for day in 0..days {
        // Camera: two hours a day, two slots each, to one Dutch address.
        for hour in [10, 11] {
            for m in [0, 30] {
                v.push(line(at(day, hour, m), CAM, "198.51.100.10", 443, 2, 20_000));
                v.push(line(at(day, hour, m), "198.51.100.10", CAM, 50_000, 2, 200_000));
            }
        }
        // Workstation: 08:00-17:59, busy, one destination network.
        for hour in 8..18 {
            for m in [0, 30] {
                v.push(line(at(day, hour, m), WS, "198.51.100.10", 443, 80, 2_000_000));
                v.push(line(at(day, hour, m), "198.51.100.10", WS, 51_000, 80, 20_000_000));
            }
        }
        // Always on, low volume.
        for hour in 0..24 {
            v.push(line(at(day, hour, 5), CAM2, "198.51.100.10", 443, 2, 500_000));
            v.push(line(at(day, hour, 5), "198.51.100.10", CAM2, 50_001, 2, 5_000_000));
        }
    }
    v
}

fn devs<'a>(list: &'a [DeviationAlert], device: &str) -> Vec<&'a DeviationAlert> {
    list.iter().filter(|a| a.device == device).collect()
}

#[test]
fn learning_devices_raise_nothing_and_routine_behaviour_stays_quiet() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    // During learning (day 0 and 1) the camera reaches a new country at 03:00: suppressed.
    let mut lines = routine(10);
    lines.push(line(at(1, 3, 15), CAM, "203.0.113.5", 443, 3, 50_000));
    feed(&mut e, &mut geo, lines);
    let (facts, deviations, state) = e.finish();
    assert!(deviations.is_empty(), "nothing raised: {deviations:?}");
    assert!(facts.suppressed_learning.get("new_country").is_some_and(|n| *n >= 1));
    assert_eq!(facts.established, 3);
    let card = |a: &str| facts.cards.iter().find(|c| c.address == a).unwrap().clone();
    assert_eq!(card(CAM).character, "quiet_iot");
    assert_eq!(card(WS).character, "workstation_interactive");
    assert_eq!(card(CAM2).character, "periodic_beacon");
    assert_eq!(card(WS).active_hours_weekday, (8..18).collect::<Vec<u8>>());
    assert_eq!(card(CAM).top_countries.iter().map(|c| c.key.as_str()).collect::<Vec<_>>(), ["NL", "JP"]);
    assert_eq!(card(CAM).top_asns.first().map(|a| (a.asn, a.org.as_deref())), Some((64_500, Some("Example Transit"))));
    assert_eq!(card(CAM).device_kind, "unmanaged_lan");
    assert!(card(CAM).typical_hour.hours_sampled > 0 && card(WS).typical_hour.flows_p50 == 320, "flow records of both directions");
    assert_eq!(state.devices.len(), 3);
    assert!(state.high_water_slot_unix > at(9, 23, 0));
}

/// A damaged count in the state must not stop the daily run (integer overflow is checked in release
/// builds too).
#[test]
fn saturated_day_counts_do_not_stop_the_run() {
    let mut state = ProfileState::new(T0);
    (state.global_weekdays, state.global_weekend_days) = (u32::MAX, u32::MAX);
    let mut e = ProfileEngine::new(cfg(), &site(), Some(state), T0).unwrap();
    let mut geo = geo();
    feed(&mut e, &mut geo, vec![line(at(0, 9, 0), CAM, "203.0.113.5", 443, 3, 50_000)]);
    let (_, _, state) = e.finish();
    assert_eq!(state.site_countries, ["JP"]);
}

/// A name that does not exist under a new domain, asked first, must not hide the domain itself.
#[test]
fn a_domain_first_asked_as_nxdomain_is_still_first_seen_when_it_answers() {
    let mut filter = DomainBloom::new(7, 0);
    let mut b = DnsHourBuilder::new(ip("192.0.2.10"), T0);
    b.observe("nx.example.org", 1, dns::RCODE_NXDOMAIN, &mut filter);
    b.observe("www.example.org", 1, 0, &mut filter);
    b.observe("www.example.org", 28, 0, &mut filter);
    let r = b.finish();
    assert_eq!((r.unique_registrable, r.first_seen_domains), (1, 1));
    assert_eq!(r.first_seen_top, ["example.org"]);
}

#[test]
fn quiet_camera_off_hours_new_country_is_medium_and_explained() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    let mut lines = routine(10);
    lines.push(line(at(10, 3, 15), CAM, "203.0.113.5", 443, 3, 50_000));
    feed(&mut e, &mut geo, lines);
    let (facts, deviations, _) = e.finish();
    let cam = devs(&deviations, CAM);
    assert_eq!(cam.len(), 1, "{deviations:?}");
    let a = cam[0];
    assert_eq!(a.hour_start_unix, at(10, 3, 0));
    assert_eq!(a.severity, "medium");
    assert_eq!(a.character, "quiet_iot");
    assert_eq!(a.correlation, Some("quiet_device_off_hours_new_destination"));
    assert_eq!(a.reasons, ["off_hours_activity", "new_country", "new_asn"]);
    assert_eq!(a.authority, "none");
    assert!(a.evidence.iter().any(|e| e.reason == "new_country" && e.observed.starts_with("JP via 203.0.113.5")));
    assert!(a.evidence.iter().any(|e| e.reason == "off_hours_activity" && e.observed.starts_with("03:00 weekday")));
    assert!(a.evidence.iter().any(|e| e.reason == "new_asn" && e.observed.contains("AS64502 Example Hosting")));
    // Nothing else deviated over ten routine days.
    assert_eq!(deviations.len(), 1);
    assert_eq!(facts.cards.first().map(|c| c.address.as_str()), Some(CAM), "deviating devices are listed first");
}

#[test]
fn workstation_drift_is_information_only_and_lateral_sensitive_port_is_medium() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    let mut lines = routine(10);
    // A new CDN network (same country) during working hours: information only.
    lines.push(line(at(10, 14, 0), WS, "198.51.100.200", 443, 10, 100_000));
    // SMB to a server network never reached before.
    lines.push(line(at(10, 15, 0), WS, "192.0.2.130", 445, 4, 9_000));
    feed(&mut e, &mut geo, lines);
    let (facts, deviations, _) = e.finish();
    let ws = devs(&deviations, WS);
    assert_eq!(ws.len(), 1, "{ws:?}");
    let a = ws[0];
    assert_eq!(a.hour_start_unix, at(10, 15, 0));
    assert_eq!(a.severity, "medium");
    assert_eq!(a.correlation, Some("sensitive_port_across_networks"));
    assert_eq!(a.reasons, ["new_internal_peer", "cross_subnet_lateral", "new_sensitive_port"]);
    assert!(a.evidence.iter().any(|e| e.observed == "LAN -> Servers (192.0.2.130)"));
    assert!(a.evidence.iter().any(|e| e.observed.starts_with("TCP/445 smb to 192.0.2.130")));
    assert!(facts.information_only.get("new_asn").is_some_and(|n| *n >= 1));
    // The server that only received gets a profile (reached from inside) and raises nothing.
    assert!(facts.cards.iter().any(|c| c.address == "192.0.2.130" && c.maturity == "learning"));
}

#[test]
fn upload_against_a_download_heavy_baseline_to_a_new_network_is_medium() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    let mut lines = routine(4);
    lines.push(line(at(4, 12, 10), CAM2, "203.0.113.200", 443, 6, 150_000_000));
    lines.push(line(at(4, 12, 10), "203.0.113.200", CAM2, 50_002, 6, 1_000_000));
    feed(&mut e, &mut geo, lines);
    let (_, deviations, _) = e.finish();
    let a = devs(&deviations, CAM2);
    assert_eq!(a.len(), 1, "{deviations:?}");
    let a = a[0];
    assert_eq!(a.character, "periodic_beacon");
    assert_eq!(a.severity, "medium");
    assert_eq!(a.correlation, Some("upload_to_new_network"));
    for r in ["new_country", "new_asn", "bytes_out_spike", "upload_ratio_exfil"] {
        assert!(a.reasons.contains(&r), "{r} in {:?}", a.reasons);
    }
    let ev = a.evidence.iter().find(|e| e.reason == "bytes_out_spike").unwrap();
    assert_eq!(ev.observed, "150.0MB");
    assert!(ev.baseline.as_deref().unwrap().starts_with("p95=0.5MB"));
}

#[test]
fn dns_rows_are_scored_with_the_flow_hour_and_doh_on_a_workstation_is_information() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    for day in 0..10 {
        for hour in 8..18 {
            e.add_dns_row(row(WS, at(day, hour, 0), 100, 2));
        }
    }
    e.add_dns_row(row(WS, at(10, 12, 0), 1_000, 800));
    e.add_dns_row(DnsHour { high_entropy_labels: 40, ..row(WS, at(10, 13, 0), 300, 3) });
    e.add_dns_row(DnsHour { doh_queries: 5, ..row(WS, at(10, 16, 0), 100, 1) });
    // A row of an hour without flows is scored on its own, at the end.
    e.add_dns_row(DnsHour { high_entropy_labels: 30, first_seen_top: vec!["example.com".into()], first_seen_domains: 1, ..row(WS, at(11, 9, 0), 300, 3) });
    // A camera with DNS only (still learning its DNS): nothing.
    e.add_dns_row(row(CAM, at(10, 20, 0), 50, 0));
    let mut lines = routine(10);
    for hour in [12, 13, 16] {
        lines.push(line(at(10, hour, 0), WS, "198.51.100.10", 443, 80, 2_000_000));
    }
    feed(&mut e, &mut geo, lines);
    let (facts, deviations, state) = e.finish();
    let ws = devs(&deviations, WS);
    assert_eq!(ws.len(), 2, "{ws:?}");
    // 12:00 is raised; the 13:00 tunnel signal is in the same group within the cooldown: folded.
    let a = ws[0];
    assert_eq!((a.hour_start_unix, a.severity, a.correlation), (at(10, 12, 0), "medium", Some("dns_generated_names")));
    assert_eq!(a.reasons, ["dns_nxdomain_dga", "dns_volume_spike"]);
    assert_eq!((a.repeat_count, a.last_hour_start_unix), (1, at(10, 13, 0)));
    assert_eq!((ws[1].hour_start_unix, ws[1].severity), (at(11, 9, 0), "low"));
    assert_eq!(ws[1].reasons, ["dns_tunnel_entropy"]);
    assert!(ws[1].evidence[0].observed.ends_with("first seen: example.com"));
    assert!(facts.information_only.get("dns_doh_bypass").is_some_and(|n| *n == 1));
    let dnsf = facts.dns.unwrap();
    assert_eq!((dnsf.rows_read, dnsf.rows_used), (105, 105));
    let ws_state = state.devices.iter().find(|d| d.address == ip(WS)).unwrap();
    assert!(ws_state.dns_doh_seen && ws_state.dns_hours_total == 104);
    let card = facts.cards.iter().find(|c| c.address == WS).unwrap();
    assert_eq!(card.dns.as_ref().map(|d| (d.maturity, d.queries_p50)), Some(("established", 100)));
}

#[test]
fn repeats_fold_within_the_cooldown_and_a_later_one_is_raised_again() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    let mut lines = routine(12);
    // Same group (ports) three times within six hours, then again the next day.
    lines.push(line(at(10, 9, 0), WS, "192.0.2.131", 22, 1, 900));
    lines.push(line(at(10, 10, 0), WS, "192.0.2.132", 3389, 1, 900));
    lines.push(line(at(10, 11, 0), WS, "192.0.2.133", 5900, 1, 900));
    lines.push(line(at(11, 9, 0), WS, "192.0.2.134", 23, 1, 900));
    feed(&mut e, &mut geo, lines);
    let (facts, deviations, state) = e.finish();
    let ws = devs(&deviations, WS);
    // The first (09:00) also crossed into a new network: group lateral. 10:00 and 11:00 are
    // group ports: one raised, one folded into it. The next day is raised again.
    let groups: Vec<(&str, u64, u64)> = ws.iter().map(|a| (a.reason_group, a.hour_start_unix, a.repeat_count)).collect();
    assert_eq!(groups, [("lateral", at(10, 9, 0), 0), ("ports", at(10, 10, 0), 1), ("ports", at(11, 9, 0), 0)]);
    assert_eq!(ws[1].last_hour_start_unix, at(10, 11, 0));
    assert_eq!(facts.folded_repeats, 1);
    let d = state.devices.iter().find(|d| d.address == ip(WS)).unwrap();
    assert!(d.cooldowns.iter().any(|c| c.group == "ports" && c.last_hour_unix == at(11, 9, 0)));
    assert_eq!(d.recent.len(), 3);
}

#[test]
fn a_scan_flood_of_new_addresses_never_pushes_out_established_devices() {
    let quick = ProfileConfig { min_active_days: 1, min_active_slots: 1, ..ProfileConfig::default() };
    let mut geo = geo();
    let mut e = ProfileEngine::new(quick.clone(), &site(), None, T0).unwrap();
    let established: Vec<String> = (1..=300).map(|i| format!("2001:db8:1::{i:x}")).collect();
    for a in &established {
        e.observe(&line(at(0, 1, 0), a, "198.51.100.10", 443, 1, 100), Some(&mut geo));
    }
    let (_, _, state) = e.finish();
    assert_eq!(state.devices.iter().filter(|d| d.established_at_unix.is_some()).count(), 300);
    let mut e = ProfileEngine::new(quick.clone(), &site(), Some(state), T0).unwrap();
    for i in 0..3_000u32 {
        let a = format!("2001:db8:1::1:{:x}", i);
        e.observe(&line(at(0, 2, 0), &a, "198.51.100.10", 443, 1, 100), Some(&mut geo));
    }
    let (facts, _, state) = e.finish();
    assert_eq!(state.devices.len(), MAX_DEVICES);
    for a in &established {
        assert!(state.devices.iter().any(|d| d.address == ip(a)), "{a} kept");
    }
    assert_eq!(facts.evicted_learning, 3_000 - (MAX_DEVICES as u64 - 300));
    assert_eq!(facts.devices_tracked, MAX_DEVICES as u64);
    // Full of established devices: a new address is refused and counted.
    let mut e = ProfileEngine::new(quick, &site(), Some(state), T0).unwrap();
    e.observe(&line(at(0, 4, 0), "2001:db8:1::ffff:1", "198.51.100.10", 443, 1, 100), Some(&mut geo));
    let (facts, _, state) = e.finish();
    assert_eq!((facts.refused_full_lines, state.devices.len()), (1, MAX_DEVICES));
    // Stale devices make room first.
    let mut e = ProfileEngine::new(ProfileConfig { min_active_days: 1, min_active_slots: 1, ..ProfileConfig::default() }, &site(), Some(state), T0).unwrap();
    e.observe(&line(at(20, 4, 0), "2001:db8:1::ffff:2", "198.51.100.10", 443, 1, 100), Some(&mut geo));
    let (facts, _, _) = e.finish();
    assert_eq!((facts.evicted_stale, facts.refused_full_lines), (1, 0));
}

#[test]
fn only_inside_unicast_addresses_get_profiles_and_scans_from_outside_make_none() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    // From outside to every address of a network: no profile is made for a receiver.
    for k in 1..60 {
        e.observe(&line(at(0, 1, 0), "203.0.113.9", &format!("192.0.2.{k}"), 22, 1, 60), Some(&mut geo));
    }
    // Network and broadcast addresses, multicast and outside-to-outside are not devices.
    e.observe(&line(at(0, 1, 0), "192.0.2.0", "198.51.100.10", 443, 1, 60), Some(&mut geo));
    e.observe(&line(at(0, 1, 0), "192.0.2.63", "198.51.100.10", 443, 1, 60), Some(&mut geo));
    e.observe(&line(at(0, 1, 0), "198.51.100.10", "203.0.113.9", 443, 1, 60), Some(&mut geo));
    let (facts, _, state) = e.finish();
    assert!(state.devices.is_empty(), "{:?}", state.devices.iter().map(|d| d.address).collect::<Vec<_>>());
    assert_eq!(facts.devices_tracked, 0);
}

#[test]
fn a_rerun_over_the_same_period_learns_and_raises_nothing_twice() {
    let mut lines = routine(10);
    lines.push(line(at(10, 3, 15), CAM, "203.0.113.5", 443, 3, 50_000));
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo1 = geo();
    feed(&mut e, &mut geo1, lines.clone());
    let (_, first, state) = e.finish();
    assert_eq!(first.len(), 1);
    let before = state.clone();
    let mut e = ProfileEngine::new(cfg(), &site(), Some(state), T0).unwrap();
    let mut geo2 = geo();
    feed(&mut e, &mut geo2, lines.clone());
    let (facts, second, after) = e.finish();
    assert!(second.is_empty());
    assert_eq!(facts.lines_already_learned, lines.len() as u64);
    assert_eq!(after, before, "nothing learned twice");
}

#[test]
fn state_survives_a_save_and_bad_files_are_set_aside() {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("profiles.json");
    assert_eq!(state::load(&path, T0).state, "none");
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    feed(&mut e, &mut geo, routine(4));
    let (_, _, st) = e.finish();
    let written = state::save(&path, &st, T0).unwrap();
    assert!(written > 0);
    let back = state::load(&path, T0);
    assert_eq!((back.state, back.snapshot.as_ref()), ("loaded", Some(&st)));
    // A changed byte inside the snapshot: digest mismatch, set aside, fresh start.
    let text = std::fs::read_to_string(&path).unwrap();
    let damaged = text.replacen("\"active_slots\":", "\"active_slots\":1", 1);
    std::fs::write(&path, damaged).unwrap();
    let r = state::load(&path, T0);
    assert_eq!((r.state, r.reason), ("rejected", Some("state_digest_mismatch")));
    assert!(std::fs::symlink_metadata(&path).is_err(), "set aside");
    assert!(std::fs::read_dir(dir.path()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains(".rejected.")));
    // Not JSON at all.
    std::fs::write(&path, b"garbage").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(state::load(&path, T0 + 1).reason, Some("state_damaged"));
    // Valid digest over an out-of-bounds snapshot.
    let mut bad = st.clone();
    bad.devices[0].heat.pop();
    assert_eq!(state::save(&path, &bad, T0).unwrap_err(), "state_invalid");
    let body = spud_proto::canonical::to_vec_serialize(&bad).unwrap();
    let env = serde_json::json!({
        "format": state::PROFILE_STATE_FORMAT, "version": 1, "saved_at_unix": T0,
        "digest": spud_proto::digest::sha256_hex(&body).as_str(), "snapshot": bad,
    });
    std::fs::write(&path, serde_json::to_vec(&env).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(state::load(&path, T0 + 2).reason, Some("state_invalid"));
    // An unknown version.
    let env = serde_json::json!({
        "format": state::PROFILE_STATE_FORMAT, "version": 2, "saved_at_unix": T0,
        "digest": "00", "snapshot": st,
    });
    std::fs::write(&path, serde_json::to_vec(&env).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(state::load(&path, T0 + 3).reason, Some("state_unknown_version"));
    // A loose mode is refused too.
    state::save(&path, &st, T0).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(state::load(&path, T0 + 4).reason, Some("state_read_failed"));
    // Engines refuse a state that breaks a bound.
    assert!(ProfileEngine::new(cfg(), &site(), Some(bad), T0).is_err());
}

#[test]
fn labels_are_strict_and_mark_sensor_hosts() {
    let ok = br#"{"devices":[{"address":"192.0.2.10","asset_id":"sensor-01","label":"Desk PC"},{"address":"192.0.2.70","label":"Porch camera"}]}"#;
    let labels = parse_labels(ok).unwrap();
    assert_eq!(labels.len(), 2);
    for bad in [
        &br#"{"devices":[{"address":"192.0.2.010"}]}"#[..],
        br#"{"devices":[{"address":"192.0.2.10","asset_id":"bad id"}]}"#,
        br#"{"devices":[{"address":"192.0.2.10","label":" lead"}]}"#,
        br#"{"devices":[{"address":"192.0.2.10"},{"address":"192.0.2.10"}]}"#,
        br#"{"devices":[{"address":"192.0.2.10","extra":1}]}"#,
    ] {
        assert!(parse_labels(bad).is_err());
    }
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    e.set_labels(labels);
    let mut geo = geo();
    feed(&mut e, &mut geo, routine(1));
    let (facts, _, _) = e.finish();
    let ws = facts.cards.iter().find(|c| c.address == WS).unwrap();
    assert_eq!((ws.device_kind, ws.asset_id.as_deref(), ws.label.as_deref()), ("sensor_host", Some("sensor-01"), Some("Desk PC")));
    let cam = facts.cards.iter().find(|c| c.address == CAM).unwrap();
    assert_eq!((cam.device_kind, cam.label.as_deref()), ("unmanaged_lan", Some("Porch camera")));
}

#[test]
fn servers_and_media_devices_are_characterised() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    let mut v = Vec::new();
    for day in 0..4 {
        for hour in 0..24 {
            // A server answering inside clients on 443 all day.
            for c in 1..4 {
                v.push(line(at(day, hour, 0), &format!("192.0.2.{c}"), "192.0.2.140", 443, 5, 9_000));
            }
            v.push(line(at(day, hour, 0), "192.0.2.140", "192.0.2.1", 52_000, 5, 90_000));
        }
        // A television streaming in the evening.
        for hour in 18..23 {
            v.push(line(at(day, hour, 0), "192.0.2.90", "203.0.113.20", 443, 40, 1_000_000));
            v.push(line(at(day, hour, 0), "203.0.113.20", "192.0.2.90", 52_001, 40, 3_000_000_000));
        }
    }
    feed(&mut e, &mut geo, v);
    let (facts, _, _) = e.finish();
    let c = |a: &str| facts.cards.iter().find(|c| c.address == a).unwrap().character;
    assert_eq!(c("192.0.2.140"), "server_infrastructure");
    assert_eq!(c("192.0.2.90"), "media_consumer");
    assert!(facts.by_character.contains_key("server_infrastructure"));
}

#[test]
fn dns_rows_are_parsed_strictly_and_the_summariser_keeps_only_counts() {
    let good = dns::encode_dns_hour(&DnsHour { first_seen_top: vec!["example.co.uk".into()], first_seen_domains: 2, ..row("192.0.2.10", T0, 10, 1) });
    let back = dns::parse_dns_hour(&good).unwrap();
    assert_eq!(back.first_seen_top, ["example.co.uk"]);
    let edit = |from: &str, to: &str| dns::parse_dns_hour(String::from_utf8(good.clone()).unwrap().replace(from, to).as_bytes());
    assert_eq!(edit("\"nxdomain\":1", "\"nxdomain\":11").unwrap_err(), "dns_row_counts");
    assert_eq!(edit(&format!("\"hour_start_unix\":{T0}"), &format!("\"hour_start_unix\":{}", T0 + 1)).unwrap_err(), "dns_row_hour");
    assert_eq!(edit("example.co.uk", "www.example.co.uk").unwrap_err(), "dns_row_first_seen");
    assert_eq!(edit("192.0.2.10", "192.0.2.010").unwrap_err(), "dns_row_device");
    assert_eq!(edit("dns_device_hour/v1", "dns_device_hour/v9").unwrap_err(), "dns_row_schema");
    assert_eq!(edit("\"queries\"", "\"extra\":1,\"queries\"").unwrap_err(), "dns_row_invalid");
    // Registrable domains.
    for (name, want) in [
        ("www.example.com.", Some("example.com")),
        ("a.b.example.co.uk", Some("example.co.uk")),
        ("Example.COM", Some("example.com")),
        ("co.uk", None),
        ("localhost", None),
        ("_dmarc.example.com", Some("example.com")),
        ("bad..name", None),
        ("exa mple.com", None),
        ("ünicode.example", None),
    ] {
        assert_eq!(dns::registrable_domain(name).as_deref(), want, "{name}");
    }
    assert!(dns::is_doh_endpoint("dns.google") && dns::is_doh_endpoint("mozilla.cloudflare-dns.com"));
    assert!(!dns::is_doh_endpoint("notcloudflare-dns.com") && !dns::is_doh_endpoint("google.com"));
    // The summariser.
    let mut filter = DomainBloom::new(7, 0);
    let mut b = DnsHourBuilder::new(ip("192.0.2.10"), T0 + 1_234);
    b.observe("www.example.com", 1, 0, &mut filter);
    b.observe("mail.example.com", 1, 0, &mut filter);
    b.observe("nx1.example.org", 1, dns::RCODE_NXDOMAIN, &mut filter);
    b.observe("dns.google", 1, 0, &mut filter);
    b.observe("mfrggzdfmztwq2lknnwg23tpobyxe43uov3ho6dzpiydcmrtgq.t.example.net", dns::QTYPE_TXT, 0, &mut filter);
    b.observe(&format!("{}.example.net", "a".repeat(55)), 1, 0, &mut filter);
    let r = b.finish();
    assert_eq!(r.hour_start_unix, T0);
    assert_eq!((r.queries, r.nxdomain, r.txt_null, r.doh_queries, r.long_labels, r.high_entropy_labels), (6, 1, 1, 1, 1, 1));
    assert_eq!(r.unique_registrable, 4);
    assert_eq!(r.first_seen_top, ["example.com", "dns.google", "example.net"]);
    assert_eq!(r.first_seen_domains, 3, "NXDOMAIN names are not first-seen domains");
    // Seen again within the window: not first seen.
    let mut b = DnsHourBuilder::new(ip("192.0.2.10"), T0 + 7_200);
    b.observe("other.example.com", 1, 0, &mut filter);
    assert_eq!(b.finish().first_seen_domains, 0);
    assert!(dns::parse_dns_hour(&dns::encode_dns_hour(&r)).is_ok());
    assert!(dns::entropy_bits("aaaaaaaa") < 0.01 && dns::entropy_bits("abcdefghijklmnop") >= 3.99);
}

#[test]
fn bad_settings_are_refused() {
    for bad in [
        ProfileConfig { min_active_days: 0, ..ProfileConfig::default() },
        ProfileConfig { utc_offset_secs: 15 * 3_600, ..ProfileConfig::default() },
        ProfileConfig { cooldown_secs: 8 * 86_400, ..ProfileConfig::default() },
        ProfileConfig { stale_device_secs: 60, ..ProfileConfig::default() },
    ] {
        assert!(ProfileEngine::new(bad, &site(), None, T0).is_err());
    }
}

fn proto_line(t: u64, src: &str, dst: &str, proto: u8, port: u16) -> PairObs {
    PairObs { slot_start_unix: t, src: ip(src), dst: ip(dst), proto, dst_port: port, flows: 2, bytes: 4_000 }
}

fn device<'a>(st: &'a ProfileState, a: &str) -> &'a DeviceProfile {
    st.devices.iter().find(|d| d.address == ip(a)).unwrap()
}

#[test]
fn traffic_from_outside_moves_no_activity_mark_graduates_nothing_and_hides_no_off_hours() {
    // Every night at 03:00 a scanner reaches the camera; the camera never answers in that hour.
    let scans = |days: u64| -> Vec<PairObs> {
        (0..days).flat_map(|d| [0, 20, 40].map(|m| line(at(d, 3, m), "203.0.113.9", CAM, 23, 1, 60))).collect()
    };
    let run = |lines: Vec<PairObs>| {
        let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
        let mut geo = geo();
        feed(&mut e, &mut geo, lines);
        e.finish()
    };
    let (_, _, quiet) = run(routine(10));
    let mut lines = routine(10);
    lines.extend(scans(10));
    let (_, _, scanned) = run(lines);
    let (q, s) = (device(&quiet, CAM), device(&scanned, CAM));
    assert_eq!(s.heat, q.heat, "no rhythm bucket from scans");
    assert_eq!((s.active_hours, s.active_days, s.active_slots, s.last_seen_unix), (q.active_hours, q.active_days, q.active_slots, q.last_seen_unix));
    assert_eq!(s.hours, q.hours, "no volume-ring hour from scans");
    assert_eq!(s.last_active_hour_unix, q.last_active_hour_unix);
    // ... so the camera's later 03:00 connection to a new country is still off-hours.
    let mut lines = routine(10);
    lines.extend(scans(10));
    lines.push(line(at(10, 3, 15), CAM, "203.0.113.5", 443, 3, 50_000));
    let (_, deviations, _) = run(lines);
    let cam = devs(&deviations, CAM);
    assert_eq!(cam.len(), 1, "{deviations:?}");
    assert_eq!(cam[0].correlation, Some("quiet_device_off_hours_new_destination"));
    assert!(cam[0].reasons.contains(&"off_hours_activity"));
    // A device that sent once and is then only scanned never graduates and stays stale-able.
    let mut lines = vec![line(at(0, 10, 0), "192.0.2.75", "198.51.100.10", 443, 1, 100)];
    lines.extend((0..12).flat_map(|d| (0..24).map(move |h| line(at(d, h, 0), "203.0.113.9", "192.0.2.75", 22, 1, 60))));
    let (facts, _, st) = run(lines);
    let d = device(&st, "192.0.2.75");
    assert_eq!((d.established_at_unix, d.active_days, d.active_slots, d.active_hours), (None, 1, 1, 1));
    assert_eq!(d.last_seen_unix, at(0, 10, 0));
    assert_eq!(d.hours.len(), 1);
    // Lines before the profile existed (day 0, 00:00-09:59) make none; every later one is counted.
    assert_eq!(d.served_lines, 12 * 24 - 10, "inbound service lines are still counted");
    let card = facts.cards.iter().find(|c| c.address == "192.0.2.75").unwrap();
    assert_eq!(card.maturity, "learning");
}

#[test]
fn tunnels_and_echo_requests_are_profiled_without_ports_and_replies_are_not() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    let mut lines = routine(10);
    // ESP from the camera at 03:15 to a new country: D1 (off hours) and D2 (country, ASN), no port.
    lines.push(proto_line(at(10, 3, 15), CAM, "203.0.113.5", 50, 0));
    // GRE from the workstation to a server network it never reached: D3, no port.
    lines.push(proto_line(at(10, 15, 0), WS, "192.0.2.130", 47, 0));
    // An ICMP echo request (type 8 in the port) from the always-on device to a new country.
    lines.push(proto_line(at(10, 12, 5), CAM2, "203.0.113.5", 1, 0x0800));
    // An ICMP echo reply (port 0) and IGMP to a group: never learned.
    lines.push(proto_line(at(10, 12, 5), CAM2, "203.0.113.130", 1, 0));
    lines.push(proto_line(at(10, 13, 5), CAM2, "224.0.0.22", 2, 0));
    feed(&mut e, &mut geo, lines);
    let (_, deviations, st) = e.finish();
    let cam = devs(&deviations, CAM);
    assert_eq!(cam.len(), 1, "{deviations:?}");
    assert_eq!(cam[0].correlation, Some("quiet_device_off_hours_new_destination"));
    assert_eq!(cam[0].reasons, ["off_hours_activity", "new_country", "new_asn"]);
    let ws = devs(&deviations, WS);
    assert_eq!(ws.len(), 1, "{deviations:?}");
    assert_eq!(ws[0].reasons, ["new_internal_peer", "cross_subnet_lateral"]);
    assert!(ws[0].evidence.iter().any(|e| e.observed == "192.0.2.130 GRE"), "{:?}", ws[0].evidence);
    let beacon = device(&st, CAM2);
    assert!(beacon.countries.iter().any(|c| c.code == "JP"), "the echo request reached JP");
    assert!(!beacon.countries.iter().any(|c| c.code == "BR"), "the echo reply taught nothing");
    // No port of any protocol without ports was learned.
    for d in &st.devices {
        assert!(d.ports.iter().all(|p| crate::doors::has_ports(p.proto)), "{:?}", d.ports);
    }
}

#[test]
fn dns_rows_of_hours_without_flows_are_scored_in_time_order_before_later_flow_hours() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    for day in 0..10 {
        for hour in 8..18 {
            e.add_dns_row(row(WS, at(day, hour, 0), 100, 2));
        }
    }
    // 02:00 on day 10: generated names, no flows that hour. 14:00 on day 11: again, with flows.
    e.add_dns_row(row(WS, at(10, 2, 0), 1_000, 800));
    e.add_dns_row(row(WS, at(11, 14, 0), 1_200, 900));
    let mut lines = routine(10);
    lines.push(line(at(10, 9, 0), WS, "198.51.100.10", 443, 80, 2_000_000));
    lines.push(line(at(11, 14, 0), WS, "198.51.100.10", 443, 80, 2_000_000));
    feed(&mut e, &mut geo, lines);
    let (_, deviations, st) = e.finish();
    let ws: Vec<(u64, u64)> = devs(&deviations, WS).iter().map(|a| (a.hour_start_unix, a.repeat_count)).collect();
    assert_eq!(ws, [(at(10, 2, 0), 0), (at(11, 14, 0), 0)], "both raised, in order, neither folded into the other");
    let d = device(&st, WS);
    let tail: Vec<(u64, u64)> = d.dns_hours.iter().rev().take(2).rev().map(|h| (h.queries, h.nxdomain)).collect();
    assert_eq!(tail, [(1_000, 800), (1_200, 900)], "the ring is in time order");
    assert_eq!(d.dns_days, 12, "days 0-9, 10 and 11 each counted");
    let recent: Vec<u64> = d.recent.iter().map(|r| r.hour_start_unix).collect();
    assert_eq!(recent, [at(10, 2, 0), at(11, 14, 0)]);
}

#[test]
fn a_cooldown_folds_only_later_hours_of_its_window() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    feed(&mut e, &mut geo, routine(10));
    let (_, _, mut st) = e.finish();
    // A ports deviation remembered at day 10 14:00; one at 10:00 the same day comes before it.
    device_mut(&mut st, WS).cooldowns.push(Cooldown { group: "ports".into(), last_hour_unix: at(10, 14, 0), severity: "medium".into(), repeats: 0 });
    let mut e = ProfileEngine::new(cfg(), &site(), Some(st), T0).unwrap();
    feed(&mut e, &mut geo, vec![line(at(10, 10, 0), WS, "192.0.2.20", 3389, 1, 900)]);
    let (facts, deviations, _) = e.finish();
    assert_eq!(devs(&deviations, WS).len(), 1, "an earlier hour is not folded into a later window");
    assert_eq!(facts.folded_repeats, 0);
}

fn device_mut<'a>(st: &'a mut ProfileState, a: &str) -> &'a mut DeviceProfile {
    st.devices.iter_mut().find(|d| d.address == ip(a)).unwrap()
}

#[test]
fn prefix_filters_are_kept_decoded_in_the_run_and_saved_as_hex() {
    let quick = ProfileConfig { min_active_days: 1, min_active_slots: 1, ..ProfileConfig::default() };
    let mut geo = geo();
    let mut e = ProfileEngine::new(quick.clone(), &site(), None, T0).unwrap();
    for (k, dst) in ["198.51.100.10", "203.0.113.5", "2001:db8:a::5"].into_iter().enumerate() {
        e.observe(&line(at(0, 1, k as u64), WS, dst, 443, 1, 100), Some(&mut geo));
    }
    let (_, _, st) = e.finish();
    let d = device(&st, WS);
    assert_eq!(d.prefixes_learned, 3);
    assert_ne!(d.bloom_current, "0".repeat(BLOOM_WORDS * 16));
    assert!(state_accepts(&st).is_ok());
    // A later run starts from the saved hex: the same prefixes are known, a new one is not.
    let mut e = ProfileEngine::new(quick, &site(), Some(st), T0).unwrap();
    for dst in ["198.51.100.10", "203.0.113.5", "2001:db8:a::5", "2001:db8:b::9"] {
        e.observe(&line(at(0, 2, 0), WS, dst, 443, 1, 100), Some(&mut geo));
    }
    let (_, _, st) = e.finish();
    assert_eq!(device(&st, WS).prefixes_learned, 4);
}

#[test]
fn one_deviation_keeps_at_most_eight_evidence_items_with_every_reason_shown() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    let mut lines = routine(10);
    // In one hour: many new inside peers on sensitive ports, across two networks never reached.
    for (k, port) in [22u16, 3389, 5900, 23, 445, 1433].into_iter().enumerate() {
        lines.push(line(at(10, 15, k as u64), WS, &format!("192.0.2.{}", 130 + k), port, 1, 900));
        lines.push(line(at(10, 15, k as u64), WS, &format!("192.0.2.{}", 70 + k), port, 1, 900));
    }
    feed(&mut e, &mut geo, lines);
    let (_, deviations, _) = e.finish();
    let ws = devs(&deviations, WS);
    assert_eq!(ws.len(), 1, "{ws:?}");
    let a = ws[0];
    assert_eq!(a.evidence.len(), MAX_EVIDENCE_PER_ALERT);
    assert!(a.evidence_omitted > 0);
    for r in &a.reasons {
        assert!(a.evidence.iter().any(|e| e.reason == *r), "{r} has evidence");
    }
    // Two-byte characters: 252 bytes of them (a boundary) and the three-byte ellipsis.
    let cut = clip("é".repeat(200), MAX_EVIDENCE_TEXT_BYTES);
    assert_eq!((cut.len(), cut.ends_with('…')), (255, true), "cut at a character boundary, within the limit");
    assert!(clip("x".repeat(300), MAX_EVIDENCE_TEXT_BYTES).ends_with('…'));
    assert_eq!(clip("short".into(), MAX_EVIDENCE_TEXT_BYTES), "short");
}

#[test]
fn quarantine_refuses_unsafe_parents_and_entries_and_never_replaces_a_copy() {
    let mut e = ProfileEngine::new(cfg(), &site(), None, T0).unwrap();
    let mut geo = geo();
    feed(&mut e, &mut geo, routine(4));
    let (_, _, st) = e.finish();
    // A parent others may read: refused, nothing moved.
    let top = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let open = top.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = open.join("profiles.json");
    std::fs::write(&p, b"garbage").unwrap();
    assert_eq!(state::read(&p).state, "rejected");
    assert_eq!(state::set_aside(&p, T0).unwrap_err(), "state_quarantine_failed");
    assert_eq!(state::load(&p, T0).state, "rejected");
    assert_eq!(std::fs::read(&p).unwrap(), b"garbage", "left in place");
    // A private parent: a directory, a hard-linked file and a FIFO at the state name are refused.
    let dir = top.path().join("private");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let p = dir.join("profiles.json");
    std::fs::create_dir(&p).unwrap();
    assert_eq!(state::read(&p).state, "rejected");
    assert!(state::set_aside(&p, T0).is_err());
    assert!(p.is_dir());
    std::fs::remove_dir(&p).unwrap();
    std::fs::write(&p, b"garbage").unwrap();
    std::fs::hard_link(&p, dir.join("second-name")).unwrap();
    assert!(state::set_aside(&p, T0).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), b"garbage");
    std::fs::remove_file(dir.join("second-name")).unwrap();
    // read() changes nothing; set_aside() moves it, and a second one in the same second never
    // replaces the first copy.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(state::read(&p).reason, Some("state_damaged"));
    assert_eq!(std::fs::read(&p).unwrap(), b"garbage");
    state::set_aside(&p, T0).unwrap();
    std::fs::write(&p, b"garbage 2").unwrap();
    state::set_aside(&p, T0).unwrap();
    assert_eq!(std::fs::read(dir.join(format!("profiles.json.rejected.{T0}"))).unwrap(), b"garbage");
    assert_eq!(std::fs::read(dir.join(format!("profiles.json.rejected.{T0}-1"))).unwrap(), b"garbage 2");
    // A link at the state name is set aside as a link; its target is untouched.
    let target = dir.join("target");
    std::fs::write(&target, b"keep").unwrap();
    std::os::unix::fs::symlink(&target, &p).unwrap();
    state::set_aside(&p, T0 + 1).unwrap();
    assert!(std::fs::symlink_metadata(dir.join(format!("profiles.json.rejected.{}", T0 + 1))).unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    // The newest copies are kept; a hard-linked old copy is never pruned.
    std::fs::hard_link(dir.join(format!("profiles.json.rejected.{T0}")), dir.join("pinned")).unwrap();
    for k in 2..8 {
        std::fs::write(&p, b"x").unwrap();
        state::set_aside(&p, T0 + k).unwrap();
    }
    let kept: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("profiles.json.rejected."))
        .collect();
    assert!(kept.contains(&format!("profiles.json.rejected.{T0}")), "the hard-linked copy stays: {kept:?}");
    assert!(kept.contains(&format!("profiles.json.rejected.{}", T0 + 7)));
    // A good state saves fine after all that.
    state::save(&p, &st, T0).unwrap();
    assert_eq!(state::read(&p).state, "loaded");
}
