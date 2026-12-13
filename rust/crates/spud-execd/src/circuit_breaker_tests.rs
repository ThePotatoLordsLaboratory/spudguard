//! The blast-radius breaker: its ceilings, its trips, its clocks and its file. Nothing here acts
//! on a machine; names and addresses are documentation ones.
use super::*;
use ContainmentClass::{AddressBlock, HostIsolation};
use ContainmentOutcome::{ApplyFailed, Applied, ReadbackFailed, Released, RollbackUnconfirmed, Started, Unsettled};
use std::os::unix::fs::{PermissionsExt, symlink};

/// Synthetic "now".
const T: i64 = 1_800_000_000;

fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn fresh() -> (tempfile::TempDir, CircuitBreakerStore) {
    let d = dir();
    let store = CircuitBreakerStore::initialize(d.path(), BreakerLimits::default()).unwrap();
    (d, store)
}
fn reopen(d: &tempfile::TempDir) -> CircuitBreakerStore {
    CircuitBreakerStore::open(d.path(), BreakerLimits::default())
}
fn contain(class: ContainmentClass) -> ActionIntentKind {
    ActionIntentKind::AutonomousContainment { action_class: class, target_id: "guest-example".into() }
}
fn release() -> ActionIntentKind {
    ActionIntentKind::ReleaseOrRollback { target_id: "guest-example".into() }
}
fn denied(s: &CircuitBreakerStore, class: ContainmentClass, now: i64, trusted: bool) -> Option<DenyReason> {
    match s.check(&contain(class), now, trusted) {
        BreakerDecision::Allow => None,
        BreakerDecision::Deny { reason } => Some(reason),
    }
}
/// Nothing new may be contained, whatever the clock says, and release always may.
fn assert_stopped(s: &CircuitBreakerStore, want: DenyReason) {
    for now in [T, T - 400 * DAY, T + 400 * DAY, 0, -1, i64::MIN, i64::MAX] {
        for trusted in [true, false] {
            for class in ContainmentClass::ALL {
                assert_eq!(denied(s, class, now, trusted), Some(want), "{now} {trusted}");
            }
            assert_eq!(s.check(&release(), now, trusted), BreakerDecision::Allow, "{now} {trusted}");
        }
    }
}
fn note(s: &mut CircuitBreakerStore, class: ContainmentClass, o: ContainmentOutcome, now: i64) -> BreakerState {
    s.record_containment_outcome(class, "guest-example", o, now, true).unwrap()
}
fn tripped(state: BreakerState) -> Option<TripReason> {
    match state {
        BreakerState::Tripped { reason, .. } => Some(reason),
        _ => None,
    }
}
fn tripped_store() -> (tempfile::TempDir, CircuitBreakerStore) {
    let (d, mut s) = fresh();
    assert_eq!(tripped(note(&mut s, AddressBlock, RollbackUnconfirmed, T)), Some(TripReason::RollbackUnconfirmed));
    (d, s)
}
const NEEDS_PERSON: DenyReason = DenyReason::HumanApprovalRequired { trip: TripReason::RollbackUnconfirmed };
const LEFT_OPEN: DenyReason = DenyReason::StateUnusable { code: "breaker_unsettled_action" };
fn counters(s: &CircuitBreakerStore) -> BreakerCounters {
    s.status_summary().counters.unwrap()
}
fn file(d: &tempfile::TempDir) -> PathBuf {
    d.path().join(STATE_FILE)
}
fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

// ---- Limits ----

#[test]
fn limits_refuse_zero_absurd_and_a_switched_off_rollback_trip() {
    let ok = BreakerLimits::default();
    ok.validate().unwrap();
    BreakerLimits::CEILING.validate().unwrap();
    let set: [fn(&mut BreakerLimits, u32); 4] = [
        |l, v| l.max_isolations_per_hour = v,
        |l, v| l.max_blocks_per_hour = v,
        |l, v| l.max_fleet_actions_per_day = v,
        |l, v| l.max_consecutive_apply_failures = v,
    ];
    let mut bad = vec![BreakerLimits { trip_on_any_unconfirmed_rollback: false, ..ok }];
    for (f, top) in set.into_iter().zip([4, 12, 24, 5]) {
        for v in [0, top + 1, u32::MAX] {
            let mut l = ok;
            f(&mut l, v);
            bad.push(l);
        }
    }
    let (d, _) = fresh();
    for l in bad {
        assert_eq!(l.validate().unwrap_err().code(), "breaker_limits_invalid", "{l:?}");
        // Over a sound state file they still stop every containment, and no release.
        let s = CircuitBreakerStore::open(d.path(), l);
        assert_stopped(&s, DenyReason::StateUnusable { code: "breaker_limits_invalid" });
        assert_eq!(CircuitBreakerStore::initialize(dir().path(), l).unwrap_err().code(), "breaker_limits_invalid");
    }
}

#[test]
fn every_automatic_action_has_its_class() {
    let of = ActionClass::ALL.map(ContainmentClass::of);
    assert_eq!(of, [Some(AddressBlock), Some(HostIsolation), Some(HostIsolation), None, None]);
}

// ---- Rolling ceilings ----

#[test]
fn hourly_isolation_cap() {
    let (_d, mut s) = fresh();
    assert_eq!(denied(&s, HostIsolation, T, true), None);
    note(&mut s, HostIsolation, Applied, T);
    for now in [T, T + 1, T + HOUR - 1] {
        assert_eq!(denied(&s, HostIsolation, now, true), Some(DenyReason::HourlyIsolationCap));
        assert_eq!(denied(&s, AddressBlock, now, true), None, "the other class has its own ceiling");
    }
    assert_eq!(denied(&s, HostIsolation, T + HOUR, true), None);
    // One that was done anyway, without a reservation, is over the ceiling: that trips.
    assert_eq!(tripped(note(&mut s, HostIsolation, Applied, T + 5)), Some(TripReason::HourlyIsolationBreach));
}

#[test]
fn hourly_block_cap() {
    let (_d, mut s) = fresh();
    for i in 0..4 {
        assert_eq!(denied(&s, AddressBlock, T + i, true), None);
        assert_eq!(note(&mut s, AddressBlock, Applied, T + i), BreakerState::Closed);
    }
    assert_eq!(denied(&s, AddressBlock, T + 10, true), Some(DenyReason::HourlyBlockCap));
    assert_eq!(denied(&s, HostIsolation, T + 10, true), None);
    assert_eq!(denied(&s, AddressBlock, T + HOUR, true), None, "the first has aged out");
    assert_eq!(tripped(note(&mut s, AddressBlock, Applied, T + 10)), Some(TripReason::HourlyBlockBreach));
}

#[test]
fn reaching_the_daily_ceiling_trips_and_a_reset_refunds_nothing() {
    let (_d, mut s) = fresh();
    for i in 0..5 {
        assert_eq!(note(&mut s, AddressBlock, Applied, T + i * HOUR), BreakerState::Closed);
    }
    let last = T + 5 * HOUR;
    assert_eq!(denied(&s, HostIsolation, last, true), None);
    // The sixth may start. When it has ended, a person must look.
    assert_eq!(note(&mut s, HostIsolation, Started, last), BreakerState::Closed);
    assert_eq!(tripped(note(&mut s, HostIsolation, Applied, last)), Some(TripReason::FleetDailyCeiling));
    s.operator_reset("looked at all six", last + 1).unwrap();
    assert_eq!(s.state(), BreakerState::Closed);
    let later = last + 2 * HOUR;
    assert_eq!(denied(&s, AddressBlock, later, true), Some(DenyReason::FleetDailyCap));
    assert_eq!(denied(&s, AddressBlock, T + DAY - 1, true), Some(DenyReason::FleetDailyCap));
    assert_eq!(denied(&s, AddressBlock, T + DAY, true), None, "the first is a day old");
}

#[test]
fn a_started_containment_is_charged_once_and_never_given_back() {
    let (d, mut s) = fresh();
    assert_eq!(note(&mut s, HostIsolation, Started, T), BreakerState::Closed);
    // A crash here: the charge is on disk, and nothing else may start.
    let mut s2 = reopen(&d);
    assert_eq!(denied(&s2, HostIsolation, T + 60, true), Some(LEFT_OPEN));
    // Settled by its own outcome, not by another machine's or class's.
    s2.record_containment_outcome(HostIsolation, "guest-other", RollbackUnconfirmed, T + 61, true).unwrap();
    assert_eq!(counters(&s2).history_entries, 2);
    note(&mut s2, HostIsolation, ApplyFailed, T + 62);
    assert_eq!(counters(&s2).history_entries, 2);
    s2.operator_reset("looked", T + 63).unwrap();
    assert_eq!(denied(&s2, HostIsolation, T + 64, true), Some(DenyReason::HourlyIsolationCap));
}

/// A program that was killed, or whose outcome could not be written, leaves only its start.
#[test]
fn a_start_nobody_settled_refuses_every_program_until_an_operator_resets() {
    let (d, mut s) = fresh();
    assert_eq!(s.try_reserve(AddressBlock, "guest-example", T, true), BreakerDecision::Allow);
    drop(s);
    for _ in 0..3 {
        let mut s = reopen(&d);
        assert_stopped(&s, LEFT_OPEN);
        let before = std::fs::read(file(&d)).unwrap();
        for now in [T, T + 400 * DAY] {
            let again = s.try_reserve(HostIsolation, "guest-other", now, true);
            assert_eq!(again, BreakerDecision::Deny { reason: LEFT_OPEN });
        }
        assert_eq!(std::fs::read(file(&d)).unwrap(), before, "a refusal writes nothing");
        assert_eq!(s.state(), BreakerState::CorruptState { code: "breaker_unsettled_action" });
        let v = s.status_summary().to_value();
        assert_eq!(v.get("human_approval_required").and_then(Value::as_bool), Some(true));
        assert_eq!(v.get("release_allowed").and_then(Value::as_bool), Some(true));
        // Nothing but a person, or its own end, changes that.
        note(&mut s, AddressBlock, Released, T + 1);
        s.record_containment_outcome(AddressBlock, "other", Applied, T + 1, true).unwrap();
        s.settle_clock(T + 2 * DAY, true).unwrap();
    }
    let mut s = reopen(&d);
    let used = counters(&s).history_entries;
    s.operator_reset("the block had ended", T + 2).unwrap();
    assert_eq!((s.state(), counters(&s).history_entries), (BreakerState::Closed, used));
    assert_eq!(s.read().unwrap().history[0].outcome, Unsettled);
    assert_eq!(denied(&s, HostIsolation, T + 2, true), None);
    assert_eq!(denied(&s, AddressBlock, T + 2, true), Some(DenyReason::HourlyBlockCap), "nothing is refunded");
    // Only a reset says so.
    let said = s.record_containment_outcome(AddressBlock, "other", Unsettled, T + 3, true).unwrap_err();
    assert_eq!(said.code(), "breaker_outcome_invalid");
    assert_eq!(counters(&s).history_entries, used);
    // One that is settled leaves nothing for the next program to trip over.
    let mut s = reopen(&d);
    assert_eq!(s.try_reserve(HostIsolation, "guest-example", T + 4, true), BreakerDecision::Allow);
    note(&mut s, HostIsolation, Applied, T + 5);
    assert_eq!(denied(&reopen(&d), AddressBlock, T + DAY / 2, true), None);
}

#[test]
fn of_two_programs_that_both_passed_the_check_one_is_stopped() {
    let (d, mut a) = fresh();
    let mut b = reopen(&d);
    assert_eq!((denied(&a, HostIsolation, T, true), denied(&b, HostIsolation, T, true)), (None, None));
    assert_eq!(note(&mut a, HostIsolation, Started, T), BreakerState::Closed);
    let before = std::fs::read(file(&d)).unwrap();
    let second = b.record_containment_outcome(HostIsolation, "guest-other", Started, T, true).unwrap_err();
    assert_eq!(second.code(), "breaker_unsettled_action");
    let third = b.try_reserve(HostIsolation, "guest-third", T, true);
    assert_eq!(third, BreakerDecision::Deny { reason: LEFT_OPEN });
    // The one that was stopped used nothing up and stopped nobody else.
    assert_eq!(std::fs::read(file(&d)).unwrap(), before);
    assert_eq!(note(&mut a, HostIsolation, Applied, T + 1), BreakerState::Closed);
    for s in [&a, &b] {
        assert_eq!((s.state(), counters(s).history_entries, counters(s).total_trips), (BreakerState::Closed, 1, 0));
        assert_eq!(denied(s, AddressBlock, T + 1, true), None);
        assert_eq!(denied(s, HostIsolation, T + 1, true), Some(DenyReason::HourlyIsolationCap));
    }
}

#[test]
fn reservations_made_at_the_same_moment_never_pass_a_ceiling() {
    let (d, s) = fresh();
    let gate = std::sync::Barrier::new(6);
    let allowed = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..6)
            .map(|i| {
                let (mut s, gate) = (reopen(&d), &gate);
                scope.spawn(move || {
                    gate.wait();
                    let target = format!("guest-{i}");
                    // Again for as long as another is at work.
                    loop {
                        match s.try_reserve(AddressBlock, &target, T, true) {
                            BreakerDecision::Deny { reason: LEFT_OPEN } => {
                                std::thread::sleep(std::time::Duration::from_millis(5));
                            }
                            BreakerDecision::Allow => {
                                assert!(s.read().unwrap().unsettled(), "only one at a time");
                                s.record_containment_outcome(AddressBlock, &target, Applied, T, true).unwrap();
                                return BreakerDecision::Allow;
                            }
                            denied => return denied,
                        }
                    }
                })
            })
            .collect();
        runs.into_iter().map(|r| r.join().unwrap()).filter(|r| *r == BreakerDecision::Allow).count()
    });
    assert_eq!(allowed, 4);
    assert_eq!((s.state(), counters(&s).history_entries), (BreakerState::Closed, 4));
}

#[test]
fn a_start_that_is_refused_changes_nothing() {
    let refused = |d: &tempfile::TempDir, s: &mut CircuitBreakerStore, class, target: &str, want: DenyReason| {
        let before = std::fs::read(file(d)).unwrap();
        for trusted in [true, false] {
            assert_eq!(s.try_reserve(class, target, T, trusted), BreakerDecision::Deny { reason: want });
            let e = s.record_containment_outcome(class, target, Started, T, trusted).unwrap_err();
            assert_eq!(e.code(), want.code());
        }
        assert_eq!(std::fs::read(file(d)).unwrap(), before, "{want:?}");
    };
    // Tripped.
    let (d, mut s) = tripped_store();
    refused(&d, &mut s, HostIsolation, "guest-example", NEEDS_PERSON);
    // At each hourly ceiling, and for a name that is none.
    let (d, mut s) = fresh();
    note(&mut s, HostIsolation, Applied, T);
    for _ in 0..4 {
        note(&mut s, AddressBlock, Applied, T);
    }
    refused(&d, &mut s, HostIsolation, "guest-other", DenyReason::HourlyIsolationCap);
    refused(&d, &mut s, AddressBlock, "guest-other", DenyReason::HourlyBlockCap);
    refused(&d, &mut s, AddressBlock, "two words", DenyReason::InvalidTarget);
    assert_eq!(s.state(), BreakerState::Closed);
    // At the day's ceiling, with the breaker closed: six entries, none of them in the last hour.
    let (d, mut s) = fresh();
    for i in 1..=6 {
        let at = T - 10 * HOUR + i * HOUR;
        assert_eq!(s.try_reserve(AddressBlock, "guest-example", at, true), BreakerDecision::Allow);
        note(&mut s, AddressBlock, Applied, at);
    }
    // The sixth tripped it. A person looked, and the day is as full as before.
    s.operator_reset("looked at all six", T).unwrap();
    refused(&d, &mut s, HostIsolation, "guest-other", DenyReason::FleetDailyCap);
    assert_eq!(s.state(), BreakerState::Closed);
    // Failures counted under a higher limit than this handle's.
    let (d, _) = fresh();
    let mut lax = CircuitBreakerStore::open(d.path(), BreakerLimits::CEILING);
    for _ in 0..2 {
        assert_eq!(note(&mut lax, AddressBlock, ApplyFailed, T), BreakerState::Closed);
    }
    let want = DenyReason::HumanApprovalRequired { trip: TripReason::ConsecutiveFailures };
    refused(&d, &mut reopen(&d), AddressBlock, "guest-example", want);
}

#[test]
fn an_unconfirmed_removal_does_not_settle_a_start_on_the_same_target() {
    let (_d, mut s) = fresh();
    assert_eq!(s.try_reserve(AddressBlock, "guest-example", T, true), BreakerDecision::Allow);
    // The expiry of an older block on the same target fails meanwhile.
    note(&mut s, AddressBlock, RollbackUnconfirmed, T + 1);
    let outcomes = |s: &CircuitBreakerStore| s.read().unwrap().history.iter().map(|e| e.outcome).collect::<Vec<_>>();
    assert_eq!(outcomes(&s), [Started, RollbackUnconfirmed]);
    // The new one ends: its own entry is settled, and it is not charged twice.
    note(&mut s, AddressBlock, Applied, T + 2);
    assert_eq!(outcomes(&s), [Applied, RollbackUnconfirmed]);
    assert_eq!(tripped(s.state()), Some(TripReason::RollbackUnconfirmed));
}

// ---- Trips ----

#[test]
fn consecutive_failures_trip_and_a_success_starts_again() {
    for bad in [[ApplyFailed, ApplyFailed], [ReadbackFailed, ReadbackFailed], [ApplyFailed, ReadbackFailed]] {
        let (_d, mut s) = fresh();
        assert_eq!(note(&mut s, AddressBlock, bad[0], T), BreakerState::Closed);
        assert_eq!(note(&mut s, AddressBlock, Applied, T + 1), BreakerState::Closed);
        assert_eq!(note(&mut s, AddressBlock, bad[0], T + 2), BreakerState::Closed);
        assert_eq!(
            note(&mut s, AddressBlock, bad[1], T + 3),
            BreakerState::Tripped {
                reason: TripReason::ConsecutiveFailures,
                tripped_at_unix: T + 3,
                clock_trusted: true
            }
        );
        assert_stopped(&s, DenyReason::HumanApprovalRequired { trip: TripReason::ConsecutiveFailures });
        // A later success does not close it.
        assert!(tripped(note(&mut s, AddressBlock, Applied, T + 4)).is_some());
    }
}

#[test]
fn one_unconfirmed_rollback_trips_at_once_even_with_an_unusable_name() {
    for name in ["guest-example", "", "two words\n", &"x".repeat(4000)] {
        let (d, mut s) = fresh();
        let st = s.record_containment_outcome(HostIsolation, name, RollbackUnconfirmed, T, true).unwrap();
        assert_eq!(tripped(st), Some(TripReason::RollbackUnconfirmed));
        assert_stopped(&s, NEEDS_PERSON);
        assert_stopped(&reopen(&d), NEEDS_PERSON);
        assert_eq!(counters(&s).unconfirmed_rollbacks, 1);
    }
}

#[test]
fn a_second_failure_while_tripped_keeps_the_first_reason_and_time() {
    let (_d, mut s) = tripped_store();
    let first = s.state();
    for o in [ApplyFailed, ApplyFailed, RollbackUnconfirmed, Applied] {
        assert_eq!(note(&mut s, HostIsolation, o, T + 9 * DAY), first);
    }
    assert_eq!((counters(&s).total_trips, counters(&s).unconfirmed_rollbacks), (1, 2));
}

#[test]
fn a_target_that_is_no_plain_name_is_not_contained() {
    let (_d, s) = fresh();
    for bad in ["", "a b", "../x", "x\0", &"x".repeat(MAX_TARGET_BYTES + 1)] {
        let i = ActionIntentKind::AutonomousContainment { action_class: HostIsolation, target_id: bad.into() };
        assert_eq!(s.check(&i, T, true), BreakerDecision::Deny { reason: DenyReason::InvalidTarget });
        // Releasing it is still allowed.
        let r = ActionIntentKind::ReleaseOrRollback { target_id: bad.into() };
        assert_eq!(s.check(&r, T, true), BreakerDecision::Allow);
    }
}

// ---- Release ----

#[test]
fn release_is_allowed_while_tripped_at_every_ceiling_and_while_the_file_is_bad() {
    let (_d, s) = tripped_store();
    assert_stopped(&s, NEEDS_PERSON);
    let bodies: [&[u8]; 4] = [b"", b"not json", b"{}", &[0xff; 200]];
    for body in bodies {
        let (d, _) = tripped_store();
        std::fs::write(file(&d), body).unwrap();
        assert_stopped(&reopen(&d), DenyReason::StateUnusable { code: "breaker_state_corrupt" });
    }
    let gone = CircuitBreakerStore::open(Path::new("/nonexistent/breaker"), BreakerLimits::default());
    assert_stopped(&gone, DenyReason::StateUnusable { code: "breaker_dir_custody" });
    // At the ceilings, not tripped.
    let (_d, mut s) = fresh();
    note(&mut s, HostIsolation, Started, T);
    assert!(denied(&s, HostIsolation, T, true).is_some());
    assert_eq!(s.check(&release(), T, true), BreakerDecision::Allow);
}

// ---- Clocks ----

#[test]
fn a_clock_that_goes_back_clears_nothing_and_closes_nothing() {
    let (_d, mut s) = fresh();
    note(&mut s, HostIsolation, Applied, T);
    for back in [1, HOUR, DAY, 400 * DAY] {
        for trusted in [true, false] {
            assert_eq!(denied(&s, HostIsolation, T - back, trusted), Some(DenyReason::HourlyIsolationCap));
        }
        s.settle_clock(T - back, true).unwrap();
    }
    // An action taken while the clock is back counts in full once the clock is right again,
    // although its own time then looks ten days old.
    let (d, mut s) = fresh();
    note(&mut s, AddressBlock, Applied, T);
    note(&mut s, HostIsolation, Applied, T - 10 * DAY);
    assert_eq!(denied(&reopen(&d), HostIsolation, T + 60, true), Some(DenyReason::HourlyIsolationCap));
    s.settle_clock(T + 60, true).unwrap();
    assert_eq!(denied(&s, HostIsolation, T + 60 + HOUR - 1, true), Some(DenyReason::HourlyIsolationCap));
    assert_eq!(denied(&s, HostIsolation, T + 60 + HOUR, true), None);
    // And a trip outlives every step.
    let (d, mut s) = tripped_store();
    for now in [T - 400 * DAY, T + 400 * DAY, 0] {
        for trusted in [true, false] {
            s.settle_clock(now, trusted).unwrap();
            s.record_containment_outcome(AddressBlock, "guest-example", Applied, now, trusted).unwrap();
            assert_stopped(&s, NEEDS_PERSON);
            assert_stopped(&reopen(&d), NEEDS_PERSON);
        }
    }
}

#[test]
fn an_untrusted_jump_ahead_prunes_nothing() {
    let (d, mut s) = fresh();
    note(&mut s, HostIsolation, Applied, T);
    for now in [T + HOUR, T + DAY, T + 4000 * DAY, i64::MAX] {
        assert_eq!(denied(&s, HostIsolation, now, false), Some(DenyReason::HourlyIsolationCap));
        s.settle_clock(now, false).unwrap();
        // Recording under it prunes nothing either, and what it records is undated.
        s.record_containment_outcome(AddressBlock, "guest-example", Applied, now, false).unwrap();
    }
    assert_eq!(counters(&s).history_entries, 5);
    assert_eq!(denied(&s, HostIsolation, T + 60, true), Some(DenyReason::HourlyIsolationCap));
    // Vouched for or not, a clock past the year 2100 is wrong.
    assert_eq!(denied(&s, HostIsolation, *PLAUSIBLE.end() + 1, true), Some(DenyReason::HourlyIsolationCap));
    // The four undated entries count until a believed clock dates them, then for a full day.
    let mut s = reopen(&d);
    assert_eq!(denied(&s, AddressBlock, T + 2 * DAY, true), Some(DenyReason::HourlyBlockCap));
    s.settle_clock(T + 2 * DAY, true).unwrap();
    assert_eq!(denied(&s, AddressBlock, T + 2 * DAY + HOUR - 1, true), Some(DenyReason::HourlyBlockCap));
    assert_eq!(denied(&s, AddressBlock, T + 2 * DAY + HOUR, true), None);
}

#[test]
fn a_vouched_for_jump_ahead_that_is_taken_back_prunes_nothing_for_good() {
    let (_d, mut s) = fresh();
    note(&mut s, HostIsolation, Applied, T);
    let far = T + 300 * DAY;
    note(&mut s, AddressBlock, Applied, far);
    // Back to the right time: the first is all there. The clock is behind a dated entry, so
    // nothing ages until a person has looked.
    for now in [T + 60, T + 30 * DAY] {
        assert_eq!(denied(&s, HostIsolation, now, true), Some(DenyReason::HourlyIsolationCap));
    }
    s.operator_reset("the clock had jumped", T + 30 * DAY).unwrap();
    s.settle_clock(T + 30 * DAY, true).unwrap();
    assert_eq!(denied(&s, HostIsolation, T + 30 * DAY, true), None);
    assert_eq!(counters(&s).history_entries, 2);
}

#[test]
fn an_end_under_a_bad_clock_keeps_the_date_of_the_start() {
    let (_d, mut s) = fresh();
    note(&mut s, HostIsolation, Started, T);
    note(&mut s, HostIsolation, Applied, T - 1);
    assert_eq!(denied(&s, HostIsolation, T + HOUR - 1, true), Some(DenyReason::HourlyIsolationCap));
    assert_eq!(denied(&s, HostIsolation, T + HOUR, true), None);
}

#[test]
fn a_full_history_stays_bounded_and_readable_and_frees_no_place() {
    let (d, mut s) = fresh();
    let mut doc = s.read().unwrap();
    for _ in 0..MAX_HISTORY {
        doc.record(&s.limits, AddressBlock, "x".repeat(MAX_TARGET_BYTES), Applied, T, true);
    }
    s.write(&doc).unwrap();
    assert!(s.state() != BreakerState::CorruptState { code: "breaker_state_corrupt" });
    note(&mut s, AddressBlock, Applied, T + 1);
    assert_eq!(counters(&reopen(&d)).history_entries, MAX_HISTORY);
    // One that nobody settled is not among those dropped.
    let mut doc = s.read().unwrap();
    doc.history[0].outcome = Started;
    doc.revision += 1;
    s.write(&doc).unwrap();
    for i in 1..=3 {
        note(&mut s, AddressBlock, RollbackUnconfirmed, T + 1 + i);
    }
    let doc = s.read().unwrap();
    assert!(doc.unsettled() && doc.history.len() == MAX_HISTORY);
    s.operator_reset("storm", T + 5).unwrap();
    assert_eq!(denied(&s, AddressBlock, T + 5, true), Some(DenyReason::HourlyBlockCap));
    assert_eq!(denied(&s, HostIsolation, T + 5, true), Some(DenyReason::FleetDailyCap));
}

#[test]
fn a_trip_calls_its_clock_trusted_only_if_it_was_believed() {
    let trip = |before: Option<i64>, now: i64, vouched: bool| {
        let (d, mut s) = fresh();
        if let Some(t) = before {
            note(&mut s, HostIsolation, Applied, t);
        }
        s.record_containment_outcome(AddressBlock, "guest-example", RollbackUnconfirmed, now, vouched).unwrap();
        // As kept on disk, and as shown.
        let v = reopen(&d).status_summary().to_value();
        assert_eq!(v.get("tripped_at_unix").and_then(Value::as_i64), Some(now));
        v.get("tripped_clock_trusted").and_then(Value::as_bool).unwrap()
    };
    assert!(trip(None, T, true));
    assert!(trip(Some(T), T, true));
    assert!(!trip(None, T, false));
    // Vouched for, but impossible, or behind what was already dated.
    for now in [0, -1, PLAUSIBLE.start() - 1, PLAUSIBLE.end() + 1] {
        assert!(!trip(None, now, true), "{now}");
    }
    assert!(!trip(Some(T), T - 1, true));
}

// ---- The file ----

#[test]
fn state_is_private_and_survives_a_restart() {
    let (d, mut s) = fresh();
    note(&mut s, AddressBlock, ApplyFailed, T);
    let m = std::fs::symlink_metadata(file(&d)).unwrap();
    assert_eq!((m.mode() & 0o7777, m.nlink()), (0o600, 1));
    assert!(!d.path().join("breaker.pending").exists());
    let mut s = reopen(&d);
    assert_eq!(counters(&s).consecutive_failures, 1);
    // A temporary file from a crash is not state and does not get in the way.
    std::fs::write(d.path().join("breaker.pending"), b"torn").unwrap();
    assert_eq!(tripped(note(&mut s, AddressBlock, ApplyFailed, T + 1)), Some(TripReason::ConsecutiveFailures));
    let again = reopen(&d);
    assert_eq!(again.state(), s.state());
    assert_eq!(again.status_summary(), s.status_summary());
}

#[test]
fn another_mode_a_link_or_a_second_name_is_refused_for_containment() {
    let custody = DenyReason::StateUnusable { code: "breaker_state_custody" };
    for mode in [0o644, 0o640, 0o660, 0o700, 0o755, 0o400, 0o4600] {
        let (d, mut s) = fresh();
        chmod(&file(&d), mode);
        assert_stopped(&s, custody);
        assert_stopped(&reopen(&d), custody);
        assert_eq!(s.operator_reset("note", T).unwrap_err().code(), "breaker_state_custody");
        chmod(&file(&d), 0o600);
        assert_eq!(denied(&s, AddressBlock, T, true), None, "{mode:o}");
    }
    // A symlink, even to a sound state.
    let (d, s) = fresh();
    let real = d.path().join("real.json");
    std::fs::rename(file(&d), &real).unwrap();
    symlink(&real, file(&d)).unwrap();
    assert_stopped(&s, custody);
    assert_eq!(
        CircuitBreakerStore::initialize(d.path(), BreakerLimits::default()).unwrap_err().code(),
        "breaker_state_exists"
    );
    // A second name for the file, and a directory in its place.
    let (d, s) = fresh();
    std::fs::hard_link(file(&d), d.path().join("other.json")).unwrap();
    assert_stopped(&s, custody);
    let (d, s) = fresh();
    std::fs::remove_file(file(&d)).unwrap();
    std::fs::create_dir(file(&d)).unwrap();
    assert_stopped(&s, custody);
    // Another owner (a test cannot make such a file).
    assert!(file_custody(true, 1, 0o100600, 7, 7));
    assert!(!file_custody(true, 1, 0o100600, 8, 7));
}

#[test]
fn the_directory_must_be_private_and_real() {
    let code = "breaker_dir_custody";
    for mode in [0o755, 0o750, 0o770, 0o1700] {
        let (d, s) = fresh();
        chmod(d.path(), mode);
        assert_stopped(&s, DenyReason::StateUnusable { code });
        chmod(d.path(), 0o700);
    }
    let (d, _) = fresh();
    let outer = dir();
    let link = outer.path().join("link");
    symlink(d.path(), &link).unwrap();
    for p in [link.clone(), PathBuf::from(format!("{}/", link.display()))] {
        let s = CircuitBreakerStore::open(&p, BreakerLimits::default());
        assert!(matches!(denied(&s, AddressBlock, T, true), Some(DenyReason::StateUnusable { .. })));
        assert_eq!(s.check(&release(), T, true), BreakerDecision::Allow);
    }
}

#[test]
fn a_damaged_or_edited_file_is_refused_and_kept() {
    let (d, s) = tripped_store();
    let sound = std::fs::read(file(&d)).unwrap();
    drop(s);
    let body = spud_response::intent::decode_state(&sound).unwrap();
    let edited = |k: &str, v: Value| {
        let mut m = body.as_object().unwrap().clone();
        m.insert(k.into(), v);
        spud_response::intent::encode_state(&Value::Object(m)).unwrap()
    };
    let mut cases = vec![
        sound[..sound.len() / 2].to_vec(),
        [sound.as_slice(), b"\n"].concat(),
        // The digest is right in these; the content is not what this module writes.
        edited("schema", "spudguard.breaker.v2".into()),
        edited("extra", true.into()),
        edited("total_trips", 0.into()),
        edited("reset_count", 1.into()),
        edited("revision", (-1).into()),
        edited("trip", "no".into()),
        edited("history", Value::Array(vec![Value::Null])),
    ];
    // Edited without the digest.
    let text = String::from_utf8(sound.clone()).unwrap();
    cases.push(text.replace("\"total_trips\":1", "\"total_trips\":2").into_bytes());
    assert!(cases.iter().all(|c| *c != sound));
    for bytes in cases {
        std::fs::write(file(&d), &bytes).unwrap();
        let mut s = reopen(&d);
        assert_stopped(&s, DenyReason::StateUnusable { code: "breaker_state_corrupt" });
        assert_eq!(s.status_summary().counters, None);
        assert!(s.record_containment_outcome(AddressBlock, "guest-example", Applied, T, true).is_err());
        assert_eq!(s.operator_reset("try", T).unwrap_err().code(), "breaker_state_corrupt");
        assert!(CircuitBreakerStore::initialize(d.path(), BreakerLimits::default()).is_err());
        assert_eq!(std::fs::read(file(&d)).unwrap(), bytes, "the evidence is untouched");
    }
    std::fs::write(file(&d), &sound).unwrap();
    assert_stopped(&reopen(&d), NEEDS_PERSON);
}

#[test]
fn a_missing_or_older_file_does_not_undo_a_trip() {
    let (d, mut s) = fresh();
    let old = std::fs::read(file(&d)).unwrap();
    note(&mut s, AddressBlock, RollbackUnconfirmed, T);
    std::fs::write(file(&d), &old).unwrap();
    assert_stopped(&s, DenyReason::StateUnusable { code: "breaker_state_rolled_back" });
    std::fs::remove_file(file(&d)).unwrap();
    assert_stopped(&reopen(&d), DenyReason::StateUnusable { code: "breaker_state_missing" });
}

#[test]
fn an_outcome_that_could_not_be_written_stops_this_handle_until_a_reset() {
    let (d, mut s) = fresh();
    // Something in the way of the temporary file that cannot be unlinked.
    let pending = d.path().join("breaker.pending");
    std::fs::create_dir(&pending).unwrap();
    let e = s.record_containment_outcome(HostIsolation, "guest-example", RollbackUnconfirmed, T, true).unwrap_err();
    assert_eq!(e.code(), "breaker_write_uncertain");
    std::fs::remove_dir(&pending).unwrap();
    let lost = DenyReason::StateUnusable { code: "breaker_outcome_unrecorded" };
    assert_stopped(&s, lost);
    // The disk is well again. Nothing new may start, and nothing is written for it.
    let before = std::fs::read(file(&d)).unwrap();
    for class in ContainmentClass::ALL {
        let e = s.record_containment_outcome(class, "guest-example", Started, T, true).unwrap_err();
        assert_eq!(e.code(), "breaker_outcome_unrecorded");
        assert_eq!(s.try_reserve(class, "guest-example", T, true), BreakerDecision::Deny { reason: lost });
    }
    assert_eq!(std::fs::read(file(&d)).unwrap(), before);
    // An end is still written, and never answered with "closed".
    for (n, o) in [Applied, ApplyFailed, Applied, ReadbackFailed, RollbackUnconfirmed].into_iter().enumerate() {
        let said = note(&mut s, AddressBlock, o, T + 1);
        assert_eq!(said, BreakerState::CorruptState { code: "breaker_outcome_unrecorded" });
        assert_eq!(s.read().unwrap().history.len(), n + 1);
        assert_stopped(&s, lost);
    }
    s.operator_reset("disk repaired, removal checked by hand", T + 2).unwrap();
    assert_eq!(s.state(), BreakerState::Closed);
}

#[test]
fn a_start_that_could_not_be_written_stops_this_handle_too() {
    let (d, mut s) = fresh();
    let pending = d.path().join("breaker.pending");
    std::fs::create_dir(&pending).unwrap();
    let e = s.record_containment_outcome(HostIsolation, "guest-example", Started, T, true).unwrap_err();
    assert_eq!(e.code(), "breaker_write_uncertain");
    std::fs::remove_dir(&pending).unwrap();
    let lost = DenyReason::StateUnusable { code: "breaker_outcome_unrecorded" };
    assert_stopped(&s, lost);
    let again = s.try_reserve(HostIsolation, "guest-example", T, true);
    assert_eq!(again, BreakerDecision::Deny { reason: lost });
    assert_eq!(s.read().unwrap().history.len(), 0);
}

#[test]
fn a_check_alone_remembers_the_newest_state_it_saw() {
    let (d, a) = fresh();
    let old = std::fs::read(file(&d)).unwrap();
    let mut b = reopen(&d);
    note(&mut b, AddressBlock, RollbackUnconfirmed, T);
    // `a` writes nothing; it only looks.
    assert_eq!(denied(&a, AddressBlock, T, true), Some(NEEDS_PERSON));
    std::fs::write(file(&d), &old).unwrap();
    assert_stopped(&a, DenyReason::StateUnusable { code: "breaker_state_rolled_back" });
    // A refused older state does not lower what it remembers.
    assert_stopped(&a, DenyReason::StateUnusable { code: "breaker_state_rolled_back" });
}

#[test]
fn custody_is_that_of_the_opened_file_and_not_of_its_name() {
    let (d, s) = fresh();
    let owner = s.dir_owner().unwrap();
    let sound = std::fs::read(file(&d)).unwrap();
    let swap = || {
        std::fs::remove_file(file(&d)).unwrap();
        privfile::create_private_file_excl(&file(&d), &sound).unwrap();
    };
    // Opened while bad, and the name then points at a sound file: refused.
    chmod(&file(&d), 0o644);
    let opened = open_state(&file(&d)).unwrap();
    swap();
    assert_eq!(read_opened(opened, owner).unwrap_err().code(), "breaker_state_custody");
    // Opened while sound, and the name then points at something else: what was opened is read.
    let opened = open_state(&file(&d)).unwrap();
    std::fs::rename(file(&d), d.path().join("kept.json")).unwrap();
    std::fs::write(file(&d), b"other").unwrap();
    assert_eq!(read_opened(opened, owner).unwrap(), sound);
    // Opened, and then deleted: no name is left, so it is not the state.
    let opened = open_state(&file(&d)).unwrap();
    swap();
    assert_eq!(read_opened(opened, owner).unwrap_err().code(), "breaker_state_custody");
    // Another owner, and a symlink.
    assert_eq!(read_opened(open_state(&file(&d)).unwrap(), owner + 1).unwrap_err().code(), "breaker_state_custody");
    std::fs::remove_file(file(&d)).unwrap();
    symlink(d.path().join("kept.json"), file(&d)).unwrap();
    assert_eq!(open_state(&file(&d)).unwrap_err().code(), "breaker_state_custody");
}

// ---- Reset and summary ----

#[test]
fn only_an_operator_reset_closes_it_and_the_counters_stay() {
    let (d, mut s) = fresh();
    for n in 1..=3u64 {
        let now = T + n as i64 * 2 * DAY;
        note(&mut s, AddressBlock, ApplyFailed, now);
        note(&mut s, AddressBlock, RollbackUnconfirmed, now);
        assert_stopped(&reopen(&d), NEEDS_PERSON);
        for bad in ["", "   ", "line\nbreak", &"x".repeat(MAX_NOTE_CHARS + 1)] {
            assert_eq!(s.operator_reset(bad, now).unwrap_err().code(), "breaker_reset_note_invalid");
        }
        assert_eq!(s.state(), reopen(&d).state());
        assert!(tripped(s.state()).is_some());
        s.operator_reset("removal checked by hand", now).unwrap();
        s = reopen(&d);
        assert_eq!(s.state(), BreakerState::Closed);
        let c = counters(&s);
        assert_eq!((c.total_trips, c.reset_count, c.unconfirmed_rollbacks, c.consecutive_failures), (n, n, n, 0));
    }
}

#[test]
fn the_summary_is_bounded_names_nothing_and_never_calls_unknown_zero() {
    let (d, mut s) = tripped_store();
    note(&mut s, AddressBlock, ApplyFailed, T);
    let v = s.status_summary().to_value();
    let text = spud_proto::canonical(&v).unwrap();
    assert!(text.len() < 1024 && !text.contains("guest-example"), "{text}");
    assert_eq!(v.get("state").and_then(Value::as_str), Some("tripped"));
    assert_eq!(v.get("code").and_then(Value::as_str), Some("rollback_unconfirmed"));
    assert_eq!(v.get("tripped_at_unix").and_then(Value::as_i64), Some(T));
    assert_eq!(v.get("human_approval_required").and_then(Value::as_bool), Some(true));
    assert_eq!(v.get("release_allowed").and_then(Value::as_bool), Some(true));
    assert_eq!(v.get("counters").and_then(|c| c.get("total_trips")).and_then(Value::as_u64), Some(1));
    std::fs::write(file(&d), b"x").unwrap();
    let v = s.status_summary().to_value();
    assert_eq!(v.get("state").and_then(Value::as_str), Some("corrupt"));
    assert_eq!(v.get("code").and_then(Value::as_str), Some("breaker_state_corrupt"));
    assert_eq!(v.get("counters"), Some(&Value::Null));
    assert_eq!(v.get("release_allowed").and_then(Value::as_bool), Some(true));
}

#[test]
fn codes_are_well_formed() {
    let deny = [
        NEEDS_PERSON,
        DenyReason::InvalidTarget,
        DenyReason::HourlyIsolationCap,
        DenyReason::HourlyBlockCap,
        DenyReason::FleetDailyCap,
    ];
    let codes = deny
        .iter()
        .map(|d| d.code())
        .chain(TripReason::ALL.iter().map(|r| r.code()))
        .chain(ContainmentOutcome::ALL.iter().map(|o| o.code()))
        .chain(ContainmentClass::ALL.iter().map(|c| c.code()));
    for c in codes {
        assert!(Rejected::is_valid_code(c), "{c}");
    }
}

// ---- Releases ----

#[test]
fn a_release_marks_what_it_ended_and_refunds_nothing() {
    let (d, mut s) = fresh();
    assert_eq!(s.try_reserve(AddressBlock, "guest-example", T, true), BreakerDecision::Allow);
    note(&mut s, AddressBlock, Applied, T);
    note(&mut s, AddressBlock, ApplyFailed, T + 1);
    // Another class, and another target of the same class: neither is touched.
    note(&mut s, HostIsolation, Applied, T + 1);
    s.record_containment_outcome(AddressBlock, "other", Applied, T + 1, true).unwrap();
    note(&mut s, AddressBlock, ApplyFailed, T + 1);
    let before = s.read().unwrap();
    assert_eq!(note(&mut s, AddressBlock, Released, T + 9), BreakerState::Closed);
    let after = reopen(&d).read().unwrap();
    let mut want = before.clone();
    want.revision += 1;
    want.history[0].outcome = Released;
    assert_eq!(after, want, "only that entry, and neither its time nor any count");
    // Nothing of it is left to mark, and nothing is written.
    note(&mut s, AddressBlock, Released, T + 10);
    assert_eq!(reopen(&d).read().unwrap(), after);
    assert_eq!(denied(&s, HostIsolation, T + 10, true), Some(DenyReason::HourlyIsolationCap));
}

#[test]
fn a_start_that_never_ended_is_not_settled_by_its_release() {
    let (_d, mut s) = fresh();
    let outcomes = |s: &CircuitBreakerStore| s.read().unwrap().history.iter().map(|e| e.outcome).collect::<Vec<_>>();
    note(&mut s, HostIsolation, Started, T);
    note(&mut s, HostIsolation, Released, T + 1);
    assert_eq!(outcomes(&s), [Started]);
    assert_eq!(denied(&s, HostIsolation, T + 2, true), Some(LEFT_OPEN));
    // Once a person has looked it is marked as any other.
    s.operator_reset("looked", T + 3).unwrap();
    note(&mut s, HostIsolation, Released, T + 4);
    assert_eq!(outcomes(&s), [Released]);
    assert_eq!(denied(&s, HostIsolation, T + 5, true), Some(DenyReason::HourlyIsolationCap));
}

#[test]
fn a_release_is_recorded_while_tripped_and_trips_and_closes_nothing() {
    let (d, mut s) = fresh();
    note(&mut s, AddressBlock, Applied, T);
    s.record_containment_outcome(AddressBlock, "other", RollbackUnconfirmed, T, true).unwrap();
    assert_eq!(tripped(note(&mut s, AddressBlock, Released, T + 1)), Some(TripReason::RollbackUnconfirmed));
    assert_eq!(reopen(&d).read().unwrap().history[0].outcome, Released);
    assert_stopped(&s, NEEDS_PERSON);
    assert_eq!(counters(&s).total_trips, 1);
    // On a state that cannot be used it is an error, and the evidence is untouched.
    std::fs::write(file(&d), b"damaged").unwrap();
    assert!(s.record_containment_outcome(AddressBlock, "guest-example", Released, T + 2, true).is_err());
    assert_eq!(std::fs::read(file(&d)).unwrap(), b"damaged");
}
