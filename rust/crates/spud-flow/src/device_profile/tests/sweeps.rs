//! `lateral_sweeps`: no sweep is lost to folding, an older correlation or a full list; learning
//! devices and quiet days show nothing; and the list stays small whatever happens.

use super::*;
use crate::device_profile::lateral::MANAGEMENT_PORTS;
use crate::device_profile::sweeps::*;

const SERVER: &str = "192.0.2.140";

fn run(
    state: Option<ProfileState>,
    lines: Vec<PairObs>,
) -> (DeviceProfilesFacts, Vec<DeviationAlert>, Option<LateralSweeps>, ProfileState) {
    let mut e = ProfileEngine::new(cfg(), &site(), state, T0).unwrap();
    let mut geo = geo();
    feed(&mut e, &mut geo, lines);
    e.finish_with_sweeps()
}

fn v6(k: u64) -> String {
    format!("2001:db8:1::{k:x}")
}

/// `count` new peers of `src` from `t` on, over `ports` in turn.
fn sweep(t: u64, src: &str, first_peer: u64, count: u64, ports: &[u16]) -> Vec<PairObs> {
    (0..count).map(|k| line(t + k * 60, src, &v6(first_peer + k), ports[k as usize % ports.len()], 1, 600)).collect()
}

const MANAGEMENT: [u16; 5] = [8443, 8787, 9090, 22, 445];

#[test]
fn a_sweep_folded_into_an_earlier_deviation_is_still_told() {
    let mut lines = routine(10);
    // 09:00, a new network and a sensitive port: a medium deviation of the lateral group.
    lines.push(line(at(10, 9, 0), WS, SERVER, 3389, 1, 600));
    // 10:00, a fan-out, folded into it: its reason is in no deviation.
    lines.extend(sweep(at(10, 10, 0), WS, 0x1000, 20, &[80]));
    let (facts, deviations, sweeps, _) = run(None, lines);
    assert_eq!((deviations.len(), deviations[0].repeat_count, facts.folded_repeats), (1, 1, 1), "{deviations:?}");
    assert!(!deviations[0].reasons.contains(&"internal_peer_fanout"));
    let s = sweeps.unwrap();
    assert_eq!((s.devices, s.items.len(), s.items_omitted, s.hours_not_kept), (1, 1, 0, 0));
    assert_eq!((s.basis, s.authority), ("unauthenticated_network_flow", "none"));
    let i = &s.items[0];
    assert_eq!((i.device.as_str(), i.network.as_deref(), i.pattern), (WS, Some("LAN"), "internal_peer_fanout"));
    assert_eq!((i.hours, i.hours_folded, i.first_hour_start_unix), (1, 1, at(10, 10, 0)));
    assert_eq!(i.new_inside_peers, Some(PeerFigures { count: 20, at_least: false }));
    assert_eq!(i.management, None);
    assert_eq!(
        i.summary,
        "In one hour this device sent traffic to 20 inside addresses new to it. Flow records are unauthenticated: a reason to look, not proof."
    );
}

#[test]
fn a_combined_sweep_that_an_older_correlation_hides_is_named() {
    let mut lines = routine(10);
    lines.extend(sweep(at(10, 9, 0), WS, 0x1000, 20, &MANAGEMENT));
    let (_, deviations, sweeps, _) = run(None, lines);
    assert_eq!(deviations.len(), 1);
    assert_eq!(deviations[0].correlation, Some("sensitive_port_across_networks"), "the one place is taken");
    let s = sweeps.unwrap();
    assert_eq!(s.by_pattern, BTreeMap::from([("internal_sweep_on_management_ports", 1)]));
    let i = &s.items[0];
    assert_eq!(
        (i.pattern, i.severity, i.hours_folded, i.authority),
        ("internal_sweep_on_management_ports", "medium", 0, "none")
    );
    let m = i.management.as_ref().unwrap();
    assert_eq!(
        (m.services, m.ports.as_slice(), m.targets, m.targets_at_least),
        (5, &[22, 445, 8443, 8787, 9090][..], 16, true)
    );
    assert!(i.summary.starts_with("In one hour this device sent traffic to 20 inside addresses new to it, and to 5 management services new to it (TCP 22, 445, 8443, 8787, 9090) on 16 or more inside addresses."));
    assert!(
        s.statement.starts_with("1 established inside device ") && s.statement.contains("(severity medium at most)")
    );
}

#[test]
fn learning_and_quiet_days_have_no_sweeps_member() {
    let (facts, _, sweeps, _) = run(None, routine(10));
    assert!(sweeps.is_none() && !facts.suppressed_learning.contains_key("internal_peer_fanout"));
    let mut lines = routine(2);
    lines.extend(sweep(at(1, 9, 0), WS, 0x1000, 20, &MANAGEMENT));
    let (facts, deviations, sweeps, _) = run(None, lines);
    assert!(sweeps.is_none() && deviations.is_empty());
    assert_eq!(facts.suppressed_learning.get("internal_peer_fanout"), Some(&1));
    assert_eq!(facts.suppressed_learning.get("management_port_sweep"), Some(&1));
}

#[test]
fn the_busiest_hour_speaks_for_several_and_a_rerun_tells_nothing_twice() {
    let mut lines = routine(10);
    lines.extend(sweep(at(10, 1, 0), WS, 0x1000, 15, &[80]));
    lines.extend(sweep(at(10, 9, 0), WS, 0x2000, 30, &[80]));
    lines.extend(sweep(at(10, 17, 0), WS, 0x3000, 20, &[80]));
    let (_, _, sweeps, st) = run(None, lines.clone());
    let s = sweeps.unwrap();
    assert_eq!(s.items.len(), 1);
    let i = &s.items[0];
    // The last is under the floor the second one set (the peers it had learned by then).
    assert_eq!((i.hours, i.first_hour_start_unix, i.last_hour_start_unix), (2, at(10, 1, 0), at(10, 9, 0)));
    assert_eq!(i.new_inside_peers.unwrap().count, 30);
    assert!(i.summary.starts_with("In the busiest of 2 such hours this device sent traffic to 30 inside addresses"));
    let (_, _, again, _) = run(Some(st), lines);
    assert!(again.is_none());
}

/// Every device of a full table sweeps: a state of 512 established devices, each copied from one
/// that learned ordinarily.
#[test]
fn a_day_of_512_sweeping_devices_stays_small() {
    let (_, _, _, mut st) = run(None, routine(10));
    let model = device(&st, WS).clone();
    st.devices =
        (0..MAX_DEVICES as u64).map(|k| DeviceProfile { address: ip(&v6(0x1000 + k)), ..model.clone() }).collect();
    let mut lines = Vec::new();
    for k in 0..MAX_DEVICES as u64 {
        lines.extend((0..40).map(|p| {
            let port = MANAGEMENT_PORTS[p as usize % MANAGEMENT_PORTS.len()].0;
            line(at(10, 0, 0), &v6(0x1000 + k), &v6(0x8000 + p), port, 1, 600)
        }));
    }
    let labels = (0..MAX_DEVICES as u64)
        .map(|k| {
            let a = ip(&v6(0x1000 + k));
            (a, DeviceLabel { address: a.to_string(), asset_id: Some("a".repeat(64)), label: Some("l".repeat(48)) })
        })
        .collect();
    let mut e = ProfileEngine::new(cfg(), &site(), Some(st), T0).unwrap();
    e.set_labels(labels);
    let mut g = geo();
    feed(&mut e, &mut g, lines);
    let (facts, deviations, sweeps, _) = e.finish_with_sweeps();
    assert_eq!((facts.established, deviations.len()), (512, MAX_RUN_DEVIATIONS));
    assert!(facts.deviations_omitted > 0);
    let s = sweeps.unwrap();
    assert_eq!((s.devices, s.items.len(), s.hours_not_kept), (512, MAX_LISTED_SWEEPS, 0));
    assert_eq!(s.items_omitted + s.items.len() as u64, s.by_pattern.values().sum::<u64>());
    assert_eq!(
        s.by_pattern.get("internal_sweep_on_management_ports"),
        Some(&512),
        "also those past the deviations' list"
    );
    assert!(s.items.iter().all(|i| i.pattern == "internal_sweep_on_management_ports" && i.severity == "medium"));
    let bytes = serde_json::to_vec(&s).unwrap().len();
    eprintln!("lateral_sweeps of a saturated day: {bytes} bytes");
    assert!(bytes <= 40 * 1024, "{bytes} bytes");
}

#[test]
fn the_notes_of_a_run_have_a_hard_cap() {
    let mut notes = SweepNotes::default();
    let hour = |k: u64| SweepHour {
        device: ip(&v6(k)),
        pattern: Pattern::PeerFanout,
        character: Character::QuietIot,
        severity: Severity::Low,
        hour: T0,
        figures: HourFigures::default(),
        folded: false,
    };
    for k in 0..MAX_SWEEP_NOTES as u64 + 100 {
        notes.add(hour(k + 1));
        notes.add(hour(1)); // One already kept always counts.
    }
    let s = notes.view(|_| (None, None)).unwrap();
    assert_eq!((s.devices, s.items.len(), s.hours_not_kept), (MAX_SWEEP_NOTES as u64, MAX_LISTED_SWEEPS, 100));
    assert_eq!(s.items[0].hours, MAX_SWEEP_NOTES as u64 + 101, "most hours first");
    assert!(std::mem::size_of::<SweepHour>() * MAX_SWEEP_NOTES < 256 * 1024);
}

#[test]
fn patterns_round_trip_and_figures_no_writer_makes_are_refused() {
    for p in Pattern::ALL {
        assert_eq!(Pattern::parse(p.label()), Some(p));
    }
    assert_eq!(Pattern::parse("new_country"), None);
    assert_eq!(Pattern::of_reasons(["new_internal_peer", "cross_subnet_lateral"].iter()), None);
    assert_eq!(
        Pattern::of_reasons(["internal_peer_fanout", "management_port_sweep"].iter()),
        Some(Pattern::ManagementSweep)
    );
    let good = ManagementFigures { services: 1, ports: vec![135, 445], targets: 1, targets_at_least: false };
    assert!(good.possible() && PeerFigures { count: 64, at_least: true }.possible());
    assert!(!PeerFigures { count: 65, at_least: true }.possible());
    for bad in [
        ManagementFigures { ports: vec![445, 135], ..good.clone() },
        ManagementFigures { ports: vec![443], ..good.clone() },
        ManagementFigures { services: 3, ..good.clone() },
        ManagementFigures { targets: 17, ..good },
    ] {
        assert!(!bad.possible(), "{bad:?}");
    }
}
