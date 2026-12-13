//! `internal_peer_fanout` and `management_port_sweep`: what raises them, what must not, their
//! bounds, and that a state saved before they existed still loads.

use super::*;
use crate::device_profile::lateral::*;

const UDP: u8 = 17;
const SERVER: &str = "192.0.2.140";

fn flow(t: u64, src: &str, dst: &str, proto: u8, port: u16) -> PairObs {
    PairObs { slot_start_unix: t, src: ip(src), dst: ip(dst), proto, dst_port: port, flows: 1, bytes: 600 }
}

fn run_from(state: Option<ProfileState>, lines: Vec<PairObs>) -> (DeviceProfilesFacts, Vec<DeviationAlert>, ProfileState) {
    let mut e = ProfileEngine::new(cfg(), &site(), state, T0).unwrap();
    let mut geo = geo();
    feed(&mut e, &mut geo, lines);
    e.finish()
}

fn run(lines: Vec<PairObs>) -> (DeviceProfilesFacts, Vec<DeviationAlert>, ProfileState) {
    run_from(None, lines)
}

fn with(list: &[DeviationAlert], device: &str, reason: &str) -> usize {
    list.iter().filter(|a| a.device == device && a.reasons.contains(&reason)).count()
}

/// Neither reason anywhere: raised, suppressed while learning, or recorded as information.
fn assert_neither(facts: &DeviceProfilesFacts, deviations: &[DeviationAlert]) {
    for code in ["internal_peer_fanout", "management_port_sweep"] {
        assert!(deviations.iter().all(|a| !a.reasons.contains(&code)), "{code}: {deviations:?}");
        assert!(!facts.suppressed_learning.contains_key(code), "{code} while learning");
        assert!(!facts.information_only.contains_key(code), "{code} as information");
    }
}

fn v6(k: u64) -> String {
    format!("2001:db8:1::{k:x}")
}

// ---- What raises them -----------------------------------------------------------------------

#[test]
fn a_quiet_device_that_sweeps_another_network_is_a_medium_fan_out() {
    let mut lines = routine(10);
    for k in 1..=20 {
        lines.push(flow(at(10, 10, k), CAM, &format!("192.0.2.{k}"), TCP, 445));
    }
    let (_, deviations, _) = run(lines);
    let cam = devs(&deviations, CAM);
    assert_eq!(cam.len(), 1, "{deviations:?}");
    let a = cam[0];
    assert_eq!((a.character, a.severity, a.reason_group, a.authority), ("quiet_iot", "medium", "lateral", "none"));
    assert_eq!(a.reasons, ["new_internal_peer", "cross_subnet_lateral", "internal_peer_fanout", "new_sensitive_port"]);
    let ev = a.evidence.iter().find(|e| e.reason == "internal_peer_fanout").unwrap();
    assert_eq!(ev.observed, "20");
    assert_eq!(ev.baseline.as_deref(), Some("p95=0, 0 inside peers learned, threshold 12"));
}

#[test]
fn a_workstation_that_pings_or_probes_many_new_peers_is_a_fan_out_at_the_floor_and_not_below() {
    for (proto, port) in [(1u8, 0x0800u16), (TCP, 80), (TCP, 9_100), (UDP, 161)] {
        for (count, want) in [(FANOUT_MIN_NEW_PEERS as u64 - 1, 0), (FANOUT_MIN_NEW_PEERS as u64, 1)] {
            let mut lines = routine(10);
            for k in 0..count {
                // Each reached twice: peers are counted, not lines.
                lines.push(flow(at(10, 9, k), WS, &format!("192.0.2.{}", 130 + k), proto, port));
                lines.push(flow(at(10, 9, k + 20), WS, &format!("192.0.2.{}", 130 + k), proto, port));
            }
            let (_, deviations, _) = run(lines);
            assert_eq!(with(&deviations, WS, "internal_peer_fanout"), want, "{proto}/{port} x{count}: {deviations:?}");
            assert_eq!(with(&deviations, WS, "management_port_sweep"), 0);
        }
    }
}

#[test]
fn a_sweep_begun_by_discovery_chatter_counts_once_it_reaches_out() {
    let mut lines = routine(10);
    for k in 0..15 {
        lines.push(flow(at(10, 9, k), WS, &format!("192.0.2.{}", 130 + k), UDP, 137));
        lines.push(flow(at(10, 9, 20 + k), WS, &format!("192.0.2.{}", 130 + k), TCP, 80));
    }
    let (_, deviations, _) = run(lines);
    assert_eq!(with(&deviations, WS, "internal_peer_fanout"), 1, "{deviations:?}");
}

#[test]
fn several_new_management_ports_at_one_server_are_a_medium_sweep() {
    let mut lines = routine(10);
    for (k, port) in [22u16, 445, 3389, 8006, 8787].into_iter().enumerate() {
        lines.push(flow(at(10, 9, k as u64), WS, SERVER, TCP, port));
    }
    let (_, deviations, _) = run(lines);
    let ws = devs(&deviations, WS);
    assert_eq!(ws.len(), 1, "{ws:?}");
    assert_eq!((ws[0].severity, ws[0].authority), ("medium", "none"));
    assert!(ws[0].reasons.contains(&"management_port_sweep") && !ws[0].reasons.contains(&"internal_peer_fanout"));
    let ev = ws[0].evidence.iter().find(|e| e.reason == "management_port_sweep").unwrap();
    assert_eq!(ev.observed, "5 services (TCP 22,445,3389,8006,8787) on 1 inside addresses");
    assert_eq!(ev.baseline.as_deref(), Some("none of them among the 1 ports learned"));
}

#[test]
fn ports_without_a_sensitive_name_make_a_sweep_too() {
    let mut lines = routine(10);
    for (k, port) in [8443u16, 8787, 9090, 10250].into_iter().enumerate() {
        lines.push(flow(at(10, 9, k as u64), WS, SERVER, TCP, port));
    }
    let (_, deviations, _) = run(lines);
    assert_eq!(with(&deviations, WS, "management_port_sweep"), 1, "{deviations:?}");
}

#[test]
fn three_services_are_a_sweep_only_over_several_targets() {
    let sweep = |targets: &[&str]| {
        let mut lines = routine(10);
        for (k, port) in [22u16, 445, 3389].into_iter().enumerate() {
            lines.push(flow(at(10, 9, k as u64), WS, targets[k % targets.len()], TCP, port));
        }
        with(&run(lines).1, WS, "management_port_sweep")
    };
    assert_eq!(sweep(&[SERVER]), 0);
    assert_eq!(sweep(&[SERVER, "192.0.2.141"]), 0);
    assert_eq!(sweep(&[SERVER, "192.0.2.141", "192.0.2.142"]), 1);
}

#[test]
fn a_fan_out_over_management_ports_names_the_correlation() {
    // Inside its own networks only, so that no older correlation applies first.
    let mut lines = routine(10);
    for day in 0..10 {
        lines.push(flow(at(day, 9, 0), WS, SERVER, TCP, 443));
    }
    for k in 0..16u64 {
        lines.push(flow(at(10, 9, k), WS, &format!("192.0.2.{}", 141 + k), TCP, [8443u16, 8787, 9090, 8006][(k % 4) as usize]));
    }
    let (_, deviations, _) = run(lines);
    let ws = devs(&deviations, WS);
    assert_eq!(ws.len(), 1, "{ws:?}");
    assert_eq!((ws[0].severity, ws[0].correlation), ("medium", Some("internal_sweep_on_management_ports")));
}

// ---- What must not --------------------------------------------------------------------------

#[test]
fn name_time_lease_and_discovery_chatter_is_neither() {
    // A server that answers names, time and leases for many: every answer goes to a port below
    // 32768, as if the server had opened it. In one hour it meets 40 clients at once.
    let mut lines = routine(10);
    for day in 0..10 {
        for hour in 0..24 {
            lines.push(flow(at(day, hour, 0), SERVER, "198.51.100.10", UDP, 53));
            lines.push(flow(at(day, hour, 0), SERVER, "192.0.2.10", UDP, 5353));
        }
    }
    for k in 1..=40u64 {
        let client = format!("192.0.2.{k}");
        for port in [53u16, 68, 123, 137, 500, 1900, 5353, 5355, 12_000 + k as u16] {
            lines.push(flow(at(10, 9, k), SERVER, &client, UDP, port));
        }
        // A reply to an ephemeral TCP port, an echo reply, and a tunnel.
        lines.push(flow(at(10, 9, k), SERVER, &client, TCP, 50_000));
        lines.push(flow(at(10, 9, k), SERVER, &client, 1, 0));
        lines.push(flow(at(10, 9, k), SERVER, &client, 47, 0));
        // And every client asks it, and speaks to groups and broadcast.
        lines.push(flow(at(10, 9, k), &client, SERVER, UDP, 53));
        lines.push(flow(at(10, 9, k), &client, "224.0.0.251", UDP, 5353));
        lines.push(flow(at(10, 9, k), &client, "192.0.2.63", UDP, 138));
    }
    let (facts, deviations, st) = run(lines);
    assert!(device(&st, SERVER).established_at_unix.is_some() && device(&st, SERVER).inside_peers.len() > 30, "the peers were still learned");
    assert_neither(&facts, &deviations);
}

#[test]
fn a_monitoring_host_that_always_reached_its_peers_and_ports_is_neither() {
    let mut lines = routine(10);
    let poll = |t: u64, lines: &mut Vec<PairObs>| {
        for k in 1..=30u64 {
            for port in [22u16, 445, 3306, 5432, 8006, 9090] {
                lines.push(flow(t + k, SERVER, &format!("192.0.2.{k}"), TCP, port));
            }
        }
    };
    for day in 0..4 {
        for hour in 0..24 {
            poll(at(day, hour, 0), &mut lines);
        }
    }
    // The day after, the same, and three new machines on the same ports.
    for hour in 0..24 {
        poll(at(4, hour, 0), &mut lines);
    }
    for k in 31..=33 {
        lines.push(flow(at(4, 12, 40), SERVER, &format!("192.0.2.{k}"), TCP, 22));
    }
    let (facts, deviations, st) = run(lines);
    assert!(device(&st, SERVER).established_at_unix.is_some());
    assert!(deviations.iter().all(|a| !a.reasons.contains(&"internal_peer_fanout") && !a.reasons.contains(&"management_port_sweep")), "{deviations:?}");
    assert!(!facts.information_only.contains_key("internal_peer_fanout"));
    // Its first hour, while learning, looked like both: counted, not raised.
    assert_eq!(facts.suppressed_learning.get("internal_peer_fanout"), Some(&1));
    assert_eq!(facts.suppressed_learning.get("management_port_sweep"), Some(&1));
}

#[test]
fn one_ssh_session_and_one_file_share_are_neither() {
    let mut lines = routine(10);
    for m in 0..30 {
        lines.push(flow(at(10, 9, m), WS, SERVER, TCP, 22));
        // One Windows file share: three ports, one service.
        for port in [135u16, 139, 445] {
            lines.push(flow(at(10, 14, m), WS, "192.0.2.141", TCP, port));
        }
    }
    let (facts, deviations, _) = run(lines);
    assert!(with(&deviations, WS, "new_sensitive_port") >= 1, "the older reason still says so");
    assert_neither(&facts, &deviations);
}

#[test]
fn management_ports_outside_or_already_learned_or_over_udp_are_not_a_sweep() {
    let mut lines = routine(10);
    for (k, port) in [22u16, 445, 3389, 8006, 8787].into_iter().enumerate() {
        lines.push(flow(at(5, 9, k as u64), WS, "198.51.100.10", TCP, port));
        lines.push(flow(at(10, 9, k as u64), WS, SERVER, TCP, port));
        lines.push(flow(at(10, 10, k as u64), CAM2, SERVER, UDP, port));
    }
    let (facts, deviations, _) = run(lines);
    assert_neither(&facts, &deviations);
}

#[test]
fn ordinary_traffic_while_learning_is_neither_and_a_sweep_while_learning_is_only_counted() {
    let mut lines = routine(2);
    for k in 1..=5 {
        lines.push(flow(at(0, 9, k), WS, &format!("192.0.2.{}", 130 + k), TCP, 443));
    }
    lines.push(flow(at(0, 9, 30), WS, SERVER, TCP, 22));
    let (facts, deviations, _) = run(lines.clone());
    assert_neither(&facts, &deviations);
    for k in 0..20u64 {
        lines.push(flow(at(1, 9, k), WS, &format!("192.0.2.{}", 141 + k), TCP, [23u16, 445, 3389, 8006][(k % 4) as usize]));
    }
    let (facts, deviations, st) = run(lines);
    assert!(deviations.is_empty() && device(&st, WS).established_at_unix.is_none());
    assert_eq!(facts.suppressed_learning.get("internal_peer_fanout"), Some(&1));
    assert_eq!(facts.suppressed_learning.get("management_port_sweep"), Some(&1));
}

// ---- Baselines and full tables --------------------------------------------------------------

#[test]
fn the_fan_out_floor_rises_with_the_peers_learned_and_with_the_usual_new_peers() {
    assert_eq!(fanout_threshold(0, 0), 12);
    assert_eq!(fanout_threshold(24, 4), 12);
    assert_eq!(fanout_threshold(25, 0), 13);
    assert_eq!(fanout_threshold(64, 0), 32);
    assert_eq!(fanout_threshold(3, 10), 30);
    assert_eq!(fanout_threshold(0, usize::MAX), usize::MAX);
    // A device that meets eight new peers every hour: fifteen more are not a fan-out, thirty are.
    let mut lines = Vec::new();
    for hour in 0..80u64 {
        for k in 0..8 {
            lines.push(flow(at(0, hour, 0), SERVER, &v6(0x1000 + hour * 8 + k), TCP, 443));
        }
    }
    for (count, want) in [(15u64, 0), (40, 1)] {
        let mut l = lines.clone();
        l.extend((0..count).map(|k| flow(at(0, 80, k), SERVER, &v6(0x9000 + k), TCP, 443)));
        let (_, deviations, st) = run(l);
        assert!(device(&st, SERVER).established_at_unix.is_some() && device(&st, SERVER).inside_peer_table_full);
        assert_eq!(with(&deviations, SERVER, "internal_peer_fanout"), want, "{count}: {deviations:?}");
    }
}

/// A server with more peers than its table holds: the misses of a full table are not new peers.
#[test]
fn a_host_with_more_peers_than_its_table_is_judged_by_its_usual_misses() {
    let mut lines = Vec::new();
    for day in 0..6 {
        for hour in 0..24 {
            lines.extend((0..100).map(|k| flow(at(day, hour, 0), SERVER, &v6(0x100 + k), TCP, 9_100)));
        }
    }
    let (facts, deviations, st) = run(lines);
    assert!(device(&st, SERVER).established_at_unix.is_some() && device(&st, SERVER).inside_peer_table_full);
    assert_eq!(device(&st, SERVER).inside_peer_full_hours as usize, RING);
    assert_eq!(with(&deviations, SERVER, "internal_peer_fanout"), 0, "{deviations:?}");
    assert!(!facts.information_only.contains_key("internal_peer_fanout"));
}

#[test]
fn a_full_table_waits_a_day_of_hours_and_then_still_sees_a_sweep() {
    let mut lines = Vec::new();
    // 70 peers once, then ten of them every hour for a little over three days.
    lines.extend((0..70).map(|k| flow(at(0, 0, 0), SERVER, &v6(0x100 + k), TCP, 443)));
    for hour in 0..80 {
        lines.extend((0..10).map(|k| flow(at(0, hour, 5), SERVER, &v6(0x100 + k), TCP, 443)));
    }
    let (_, _, st) = run(lines);
    let d = device(&st, SERVER);
    assert!(d.established_at_unix.is_some() && d.inside_peer_table_full && d.inside_peer_full_hours >= FANOUT_FULL_TABLE_HOURS);
    let sweep: Vec<PairObs> = (0..40).map(|k| flow(at(4, 0, k), SERVER, &v6(0x9000 + k), TCP, 443)).collect();
    let (_, deviations, _) = run_from(Some(st.clone()), sweep.clone());
    assert_eq!(with(&deviations, SERVER, "internal_peer_fanout"), 1, "{deviations:?}");
    // The same state as an older build saved it (the table full, no hour recorded since): its
    // usual misses are not known yet, so the same hour is information only.
    let mut old = st;
    device_mut(&mut old, SERVER).inside_peer_full_hours = 0;
    let (facts, deviations, _) = run_from(Some(old), sweep);
    assert_eq!(with(&deviations, SERVER, "internal_peer_fanout"), 0);
    assert_eq!(facts.information_only.get("internal_peer_fanout"), Some(&1));
}

#[test]
fn a_full_port_table_needs_more_services() {
    assert!(is_sweep(4, 1, false) && is_sweep(3, 3, false));
    assert!(!is_sweep(3, 2, false) && !is_sweep(2, 16, false));
    assert!(!is_sweep(5, 16, true) && is_sweep(6, 1, true));
}

// ---- Bounds ---------------------------------------------------------------------------------

#[test]
fn an_hour_holds_a_fixed_number_of_addresses_whatever_is_swept() {
    let mut hour = LateralHour::default();
    for k in 0..5_000u64 {
        let peer = ip(&v6(0x1000 + k));
        hour.note_peer(peer, false, true);
        for (index, _) in MANAGEMENT_PORTS.iter().enumerate() {
            hour.note_port(index, false, peer);
        }
    }
    assert_eq!((hour.reached(), hour.targets()), (MAX_HOUR_NEW_PEERS, MAX_HOUR_TARGETS));
    assert!(std::mem::size_of::<HourSample>() <= 32, "the new member fits the sample's padding");
    // Through the engine: one device sweeps 2,000 addresses on every management port.
    let mut lines = routine(10);
    for k in 0..2_000u64 {
        lines.push(flow(at(10, 9, 0), WS, &v6(0x1000 + k), TCP, MANAGEMENT_PORTS[k as usize % MANAGEMENT_PORTS.len()].0));
    }
    let (_, deviations, st) = run(lines);
    let ws = devs(&deviations, WS);
    assert_eq!(ws.len(), 1, "{ws:?}");
    assert!(ws[0].evidence.len() <= MAX_EVIDENCE_PER_ALERT);
    assert!(ws[0].evidence.iter().all(|e| e.observed.len() <= MAX_EVIDENCE_TEXT_BYTES));
    assert!(ws[0].evidence.iter().any(|e| e.reason == "internal_peer_fanout" && e.observed == "64 or more"));
    assert!(ws[0].evidence.iter().any(|e| e.reason == "management_port_sweep" && e.observed.ends_with("on 16 or more inside addresses")));
    let d = device(&st, WS);
    assert_eq!(d.inside_peers.len(), MAX_INSIDE_PEERS);
    assert_eq!(d.hours.last().unwrap().inside_new as usize, MAX_HOUR_NEW_PEERS);
    assert!(state_accepts(&st).is_ok());
    // A state past the bounds is refused.
    for k in 0..2 {
        let mut bad = st.clone();
        let d = device_mut(&mut bad, WS);
        if k == 0 {
            d.inside_peer_full_hours = RING as u32 + 1;
        } else {
            d.hours.last_mut().unwrap().inside_new = MAX_HOUR_NEW_PEERS as u32 + 1;
        }
        assert_eq!(state_accepts(&bad), Err("state_invalid"));
    }
}

#[test]
fn every_management_port_has_a_place_and_a_repeat_folds() {
    let mut ports: Vec<u16> = MANAGEMENT_PORTS.iter().map(|(p, _)| *p).collect();
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), MANAGEMENT_PORTS.len(), "no port twice");
    for (k, (p, _)) in MANAGEMENT_PORTS.iter().enumerate() {
        assert_eq!((management_index(TCP, *p), management_index(UDP, *p)), (Some(k), None));
    }
    // Two fan-outs an hour apart: one deviation, one repeat (the cooldown of the group).
    let mut lines = routine(10);
    for k in 0..30u64 {
        lines.push(flow(at(10, 9, k), WS, &v6(0x1000 + k), TCP, 80));
        lines.push(flow(at(10, 10, k), WS, &v6(0x2000 + k), TCP, 80));
    }
    let (facts, deviations, _) = run(lines);
    let ws = devs(&deviations, WS);
    assert_eq!((ws.len(), ws[0].repeat_count, facts.folded_repeats), (1, 1, 1), "{ws:?}");
}

// ---- A state saved before this existed ------------------------------------------------------

/// Written by the build at `df150423` (documentation addresses): three devices, two established,
/// one recent deviation, 40 recorded hours.
const PRE_8N_STATE: &[u8] = include_bytes!("../../../tests/fixtures/device_profile/pre_8n_state.json");

#[test]
fn a_state_saved_before_these_reasons_loads_and_is_written_back_unchanged() {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("profiles.json");
    spud_store::fs::write_private_file_atomic(&path, PRE_8N_STATE).unwrap();
    let back = state::read(&path);
    assert_eq!((back.state, back.reason), ("loaded", None), "its digest still holds");
    let st = back.snapshot.unwrap();
    assert_eq!(st.devices.len(), 3);
    assert!(st.devices.iter().all(|d| d.inside_peer_full_hours == 0 && d.hours.iter().all(|h| h.inside_new == 0)));
    assert!(device(&st, WS).established_at_unix.is_some() && device(&st, WS).hours.len() == 40);
    // The same bytes, so the same digest, from this build.
    let again = dir.path().join("again.json");
    state::save(&again, &st, T0).unwrap();
    assert!(std::fs::read(&again).unwrap() == PRE_8N_STATE);
    // Nothing is learned twice from its days, and the next hours are judged against it.
    let mut lines = vec![flow(at(3, 9, 0), WS, SERVER, TCP, 22)];
    lines.extend((0..20).map(|k| flow(at(4, 9, k), WS, &format!("192.0.2.{}", 140 + k), TCP, 80)));
    let (facts, deviations, st) = run_from(Some(st), lines);
    assert_eq!(facts.lines_already_learned, 1);
    assert_eq!(with(&deviations, WS, "internal_peer_fanout"), 1, "{deviations:?}");
    // What this build adds round-trips.
    assert_eq!(device(&st, WS).hours.last().unwrap().inside_new, 20);
    state::save(&again, &st, T0).unwrap();
    assert_eq!(state::read(&again).snapshot.as_ref(), Some(&st));
}
