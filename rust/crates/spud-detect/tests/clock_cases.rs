//! Questions of time: a machine with a wrong clock, a
//! clock that steps back, and state across a restart. Every value is a synthetic example.
use spud_detect::{RuleEngine, RuleEvent, TimedResult, baseline_rules};
use std::collections::BTreeMap;

type Fields = BTreeMap<&'static str, String>;
fn engine() -> RuleEngine {
    RuleEngine::new(baseline_rules().unwrap()).unwrap()
}
fn ssh_invalid(src: &str) -> Fields {
    [("decoder", "sshd".to_owned()), ("message", "Invalid user example".to_owned()), ("srcip", src.to_owned())].into()
}
fn ev<'a>(asset: &'a str, fields: &'a Fields) -> RuleEvent<'a> {
    RuleEvent { asset, fields: fields.iter().map(|(k, v)| (*k, v.as_str())).collect() }
}
fn ids(results: &[TimedResult]) -> Vec<Option<u32>> {
    results.iter().map(|r| r.matched.map(|m| m.id)).collect()
}

/// Event time: a machine whose clock runs two hours behind the manager keeps its lead-up
/// across a restart. Its records are judged on its own saved clock, as before the restart,
/// not expired against the manager's clock.
#[test]
fn a_machine_behind_keeps_its_history_across_a_restart() {
    const PROCESSING: u64 = 100_000;
    const BEHIND: u64 = PROCESSING - 7_200;
    let f = ssh_invalid("192.0.2.10");
    let mut e = engine().with_event_time(10).unwrap();
    for i in 0..7 {
        e.submit(i, &ev("host-a", &f), BEHIND + i, PROCESSING).unwrap();
    }
    assert_eq!(ids(&e.release_all().unwrap()), vec![Some(5710); 7]);
    let snapshot = e.snapshot();
    let mut restored = engine().with_event_time(10).unwrap();
    let report = restored.restore(&snapshot, PROCESSING).unwrap();
    assert_eq!((report.history_restored, report.history_expired), (snapshot.history.len(), 0));
    restored.submit(8, &ev("host-a", &f), BEHIND + 8, PROCESSING + 1).unwrap();
    let out = restored.release_all().unwrap();
    assert!(out.iter().all(|r| !r.late));
    assert_eq!(ids(&out), vec![Some(5712)]);
    // A machine that was quiet longer than the window on its own clock still expires.
    let mut later = engine().with_event_time(10).unwrap();
    let report = later.restore(&snapshot, PROCESSING).unwrap();
    assert_eq!(report.history_expired, 0);
    later.submit(9, &ev("host-a", &f), BEHIND + 1_000, PROCESSING + 1).unwrap();
    assert_eq!(ids(&later.release_all().unwrap()), vec![Some(5710)]);
}

/// Compatibility path: a cooldown stamped after the restart's clock (the manager's clock
/// stepped back) is pulled back to it and holds for one window only, never longer.
#[test]
fn a_cooldown_from_the_future_holds_one_window_after_a_restart() {
    let mut e = engine();
    let first = ssh_invalid("192.0.2.10");
    for i in 0..7 {
        assert_eq!(e.evaluate(&ev("host-a", &first), 10_000 + i).unwrap().map(|m| m.id), Some(5710));
    }
    assert_eq!(e.evaluate(&ev("host-a", &first), 10_007).unwrap().map(|m| m.id), Some(5712));
    let snapshot = e.snapshot();
    let mut restored = engine();
    let report = restored.restore(&snapshot, 5_000).unwrap();
    assert_eq!(report.cooldowns_restored, 1);
    assert!(report.clock_clamped >= 1);
    let second = ssh_invalid("192.0.2.20");
    for i in 0..8 {
        // The eighth reaches the threshold inside the cooldown: held back to its parent.
        assert_eq!(restored.evaluate(&ev("host-a", &second), 5_000 + i).unwrap().map(|m| m.id), Some(5710));
    }
    // A held-back firing still consumes its burst (upstream behaviour), so a fresh burst
    // after the window shows the cooldown has ended: at 5,067 not 10,067.
    let third = ssh_invalid("192.0.2.30");
    for i in 0..7 {
        assert_eq!(restored.evaluate(&ev("host-a", &third), 5_060 + i).unwrap().map(|m| m.id), Some(5710));
    }
    assert_eq!(restored.evaluate(&ev("host-a", &third), 5_067).unwrap().map(|m| m.id), Some(5712));
}

/// Compatibility path: a manager clock that steps back is refused before anything changes,
/// and the same event at the last accepted second is still counted.
#[test]
fn a_manager_clock_step_back_changes_nothing() {
    let mut e = engine();
    let f = ssh_invalid("192.0.2.10");
    for i in 0..7 {
        e.evaluate(&ev("host-a", &f), 1_000 + i).unwrap();
    }
    let before = e.snapshot();
    assert!(e.evaluate(&ev("host-a", &f), 999).is_err());
    assert_eq!(e.snapshot(), before);
    assert_eq!(e.last_processing_seconds(), Some(1_006));
    assert_eq!(e.evaluate(&ev("host-a", &f), 1_006).unwrap().map(|m| m.id), Some(5712));
}
