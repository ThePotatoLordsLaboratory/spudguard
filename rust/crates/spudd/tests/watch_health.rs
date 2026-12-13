use serde_json::{Value, json};
use spud_notify::{
    config::NotifyConfig,
    message::OutgoingMessage,
    outbox::{PublishOutcome, Transport},
};
use spudd::watch_health::{Config, State, check, describe};
use std::cell::RefCell;

#[derive(Default)]
struct Recorder(RefCell<Vec<OutgoingMessage>>);
impl Transport for Recorder {
    fn publish(&self, message: &OutgoingMessage) -> PublishOutcome {
        self.0.borrow_mut().push(message.clone());
        PublishOutcome::Accepted { message_id: None }
    }
}
fn config() -> Config {
    Config {
        notify: NotifyConfig::with_topic_file("/synthetic/topic"),
        state_file: "/synthetic/watch-state".into(),
        max_age_seconds: 180,
        repeat_seconds: 21600,
        max_bytes_behind: 1000,
        daily_digest_hour: None,
    }
}
fn healthy() -> Value {
    json!({"schema":"spudguard.shadow-live.health.v1", "generated_at":1000,
        "paused_polls":0, "last_error":null, "last_upkeep_error":null,
        "source":{"bytes_behind":0}, "counters":{"gaps":0},
        "hot_cases":{"pending":0}, "hot_capacity_events":100,
        "cold":{"sealed_parts":0,"part_limit":100}})
}
fn run(state: &mut State, h: &Value, now: u64, fake: &Recorder) {
    check(&config(), state, Some(&serde_json::to_vec(h).unwrap()), now, fake).unwrap();
}
#[test]
fn a_phone_message_says_in_plain_words_what_is_wrong() {
    assert_eq!(
        describe("stale_seconds", 3602),
        "No health update from the manager for 61 min. It has stopped or is stuck. [stale_seconds 3602]"
    );
    assert_eq!(describe("bytes_behind", 20 * 1024 * 1024), "The manager is about 20 MB behind the alert file. [bytes_behind 20971520]");
    assert_eq!(describe("test", 1), "Test message. The alert path works and nothing is wrong. [test]");
    assert!(describe("feed_trouble", 2).contains("[feed_trouble 2]"));
    assert!(describe("holding_batch", 1).contains("[holding_batch 1]"));
    // A reason this build does not know still produces fixed words and the code.
    assert_eq!(describe("something_new", 7), "The manager needs attention. [something_new 7]");
}
#[test]
fn every_trigger_and_only_fixed_text_is_published() {
    for (pointer, value, reason, twice) in [
        ("/generated_at", json!(0), describe("stale_seconds", 1000), false),
        ("/paused_polls", json!(2), describe("paused_polls", 2), false),
        ("/counters/gaps", json!(3), describe("gaps", 3), false),
        ("/last_error", json!("SECRET alert /path host"), describe("last_error", 1), true),
        ("/last_upkeep_error", json!("SECRET evidence"), describe("last_upkeep_error", 1), true),
        ("/source/bytes_behind", json!(1001), describe("bytes_behind", 1001), true),
        ("/hot_cases/pending", json!(80), describe("hot_cases", 80), false),
        ("/cold/sealed_parts", json!(80), describe("sealed_parts", 80), false),
    ] {
        let fake = Recorder::default();
        let mut state = State::default();
        let mut h = healthy();
        run(&mut state, &h, 1000, &fake);
        *h.pointer_mut(pointer).unwrap() = value;
        run(&mut state, &h, 1000, &fake);
        assert_eq!(fake.0.borrow().len(), usize::from(!twice));
        if twice {
            run(&mut state, &h, 1000, &fake);
        }
        let messages = fake.0.borrow();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].title, "SpudGuard shadow health");
        assert_eq!(messages[0].body, reason.as_bytes());
        assert!(!reason.contains("SECRET") && reason.ends_with(']'));
        assert_eq!(messages[0].priority, "default");
        assert_eq!(messages[0].tags, None);
    }
}
#[test]
fn missing_unreadable_and_half_written_health_are_one_fixed_reason() {
    for bytes in [
        None,
        Some(b"".as_slice()),
        Some(b"{\"generated_at\":".as_slice()),
        Some(b"{}".as_slice()),
        Some(b"{\"schema\":1,\"schema\":2}".as_slice()),
    ] {
        let fake = Recorder::default();
        check(&config(), &mut State::default(), bytes, 1000, &fake).unwrap();
        assert_eq!(fake.0.borrow()[0].body, describe("health_invalid", 1).as_bytes());
    }
}
#[test]
fn persisted_suppression_and_one_recovery() {
    let fake = Recorder::default();
    let mut state = State::default();
    let mut h = healthy();
    h["hot_cases"]["pending"] = json!(80);
    run(&mut state, &h, 1000, &fake);
    // Exercise the actual serialized state across invocations.
    state = serde_json::from_slice(&spud_proto::canonical::to_vec_serialize(&state).unwrap()).unwrap();
    h["generated_at"] = json!(22599);
    run(&mut state, &h, 22599, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    h["generated_at"] = json!(22600);
    run(&mut state, &h, 22600, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    h["hot_cases"]["pending"] = json!(0);
    run(&mut state, &h, 22600, &fake);
    run(&mut state, &h, 22600, &fake);
    assert_eq!(fake.0.borrow().len(), 3);
    assert_eq!(fake.0.borrow()[2].body, b"Back to normal. [recovered]");
}
#[test]
fn a_clock_set_back_silences_no_alarm() {
    use spudd::watch_health::{load_state, run_routed};
    let (wrong, right) = (1_000_000u64, 900_000u64);
    let fake = Recorder::default();
    let mut state = State::default();
    let mut h = healthy();
    h["hot_cases"]["pending"] = json!(80);
    // Told at a wrong time, then again on the corrected clock, and then not before its time.
    // A small step back (the fourth) is none.
    for (now, told) in [(wrong, 1), (right, 2), (right + 60, 2), (right - 240, 2), (right + 21_600, 3)] {
        h["generated_at"] = json!(now);
        run(&mut state, &h, now, &fake);
        assert_eq!(fake.0.borrow().len(), told, "{now}");
    }

    // The loss of the manager.
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = config();
    config.state_file = dir.path().join("state.json");
    let fake = Recorder::default();
    for (start, told) in [(wrong, 1), (right, 2)] {
        for now in (start..=start + 720).step_by(120) {
            let mut state = load_state(&config.state_file).unwrap();
            run_routed(&config, &mut state, &dir.path().join("health.json"), now, &fake, true).unwrap();
        }
        assert_eq!(fake.0.borrow().len(), told);
    }

    // A manager that keeps restarting, on the same route.
    let path = dir.path().join("restarting.json");
    let mut state = State::default();
    let fake = Recorder::default();
    for (start, told) in [(wrong, 1), (right, 2)] {
        for now in (start..=start + 480).step_by(120) {
            let mut h = healthy();
            h["generated_at"] = json!(now);
            h["started_at"] = json!(now - 1);
            fs::write(&path, h.to_string()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            run_routed(&config, &mut state, &path, now, &fake, true).unwrap();
        }
        assert_eq!(fake.0.borrow().len(), told);
    }
}

#[test]
fn a_clock_set_back_starts_the_stall_timers_again() {
    let (wrong, right) = (1_000_000u64, 900_000u64);
    let fake = Recorder::default();
    let mut state = State::default();
    let mut waiting = 500;
    for now in [wrong, wrong + 60].into_iter().chain((right..=right + 420).step_by(60)) {
        let mut h = healthy();
        h["generated_at"] = json!(now);
        h["agent_cases"] = json!({"mode": "shadow", "position": 9999, "undecided": waiting});
        run(&mut state, &h, now, &fake);
        waiting += 10;
    }
    assert!(fake.0.borrow().iter().any(|m| String::from_utf8_lossy(&m.body).contains("[agent_decisions_stuck ")));

    let (mut state, fake) = (State::default(), Recorder::default());
    check_decision_backlog(&mut state, "on", wrong, 200_000, &fake);
    for low in 1..=8 {
        let now = right + low * 1000;
        check_decision_backlog(&mut state, "on", now - 1, 200_100, &fake);
        check_decision_backlog(&mut state, "on", now, 200_000 - low, &fake);
    }
    check_decision_backlog(&mut state, "on", right + 8201, 199_992, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
}

#[test]
fn pending_conditions_do_not_recover_and_invalid_breaks_consecutive_streak() {
    let fake = Recorder::default();
    let mut state = State::default();
    check(&config(), &mut state, None, 1000, &fake).unwrap();
    let mut h = healthy();
    h["last_error"] = json!("secret");
    run(&mut state, &h, 1000, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    check(&config(), &mut state, Some(b"{"), 1000, &fake).unwrap();
    run(&mut state, &h, 1000, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    run(&mut state, &healthy(), 1000, &fake);
    assert_eq!(fake.0.borrow()[1].body, b"Back to normal. [recovered]");
}
#[test]
fn the_state_file_is_read_back_after_every_kind_of_check_and_a_bad_one_is_set_aside() {
    use spudd::watch_health::{decode_state, encode_state, load_state, save_state};
    use std::os::unix::fs::PermissionsExt;
    // What the checker saves must be what it can load: every field a real health record
    // carries, including a start time with a fraction, goes through the file form.
    let fake = Recorder::default();
    let mut state = State::default();
    let mut h = healthy();
    h["started_at"] = json!(1_800_000_000.505_706_5);
    h["feeds"] = json!({"unifi":{"state":"error"}, "agents":{"state":"following","sequence_gaps":2}});
    h["holding_batch"] = json!(true);
    h["skipped_after_wait"] = json!(2);
    h["counters"]["admission_errors"] = json!(3);
    h["pressure"] = json!({"enabled": true, "paused_now": true});
    for now in [1000, 1001] {
        run(&mut state, &h, now, &fake);
        let bytes = encode_state(&state).unwrap();
        let back = decode_state(&bytes).expect("the checker cannot read its own state");
        assert_eq!(encode_state(&back).unwrap(), bytes);
        // The agents' gap count is saved as a whole number and survives the round trip.
        assert!(String::from_utf8_lossy(&bytes).contains("\"agent_sequence_gaps\":2"), "{}", String::from_utf8_lossy(&bytes));
    }
    assert!(!fake.0.borrow().is_empty());

    let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = d.path().join("state.json");
    save_state(&path, &state).unwrap();
    assert_eq!(encode_state(&load_state(&path).unwrap()).unwrap(), encode_state(&state).unwrap());

    // A state file it cannot read (here: one with a fraction, as a faulty build once wrote)
    // does not stop the checks. It is kept aside and the checker starts from nothing.
    std::fs::write(&path, br#"{"previous":{"started_at":1794380194.5057065},"sent":{},"troubled":false}"#).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let fresh = load_state(&path).unwrap();
    assert_eq!(encode_state(&fresh).unwrap(), encode_state(&State::default()).unwrap());
    assert!(!path.exists() && d.path().join("state.json.rejected").exists());
    // No file at all is a fresh start too.
    assert_eq!(encode_state(&load_state(&path).unwrap()).unwrap(), encode_state(&State::default()).unwrap());
}

#[test]
fn a_manager_that_keeps_restarting_is_reported_and_deliberate_restarts_are_not() {
    let fake = Recorder::default();
    let mut state = State::default();
    let mut h = healthy();
    h["started_at"] = json!(100.0);
    run(&mut state, &h, 1000, &fake);
    // An upgrade and then a change of settings: two restarts on two checks in a row. Nobody
    // is messaged, and nothing is owed afterwards.
    for (start, now) in [(200.0, 1001), (300.0, 1002)] {
        h["started_at"] = json!(start);
        run(&mut state, &h, now, &fake);
    }
    run(&mut state, &h, 1003, &fake);
    run(&mut state, &h, 1004, &fake);
    assert_eq!(fake.0.borrow().len(), 0);
    // A new start time on three checks in a row is a crash loop that fresh records would hide.
    for (start, now) in [(400.0, 1005), (500.0, 1006)] {
        h["started_at"] = json!(start);
        run(&mut state, &h, now, &fake);
    }
    assert_eq!(fake.0.borrow().len(), 0);
    h["started_at"] = json!(600.0);
    run(&mut state, &h, 1007, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("restarting", 3).as_bytes());
    assert_eq!(describe("restarting", 3), "The manager keeps restarting. [restarting 3]");
    // A record from a build that does not report its start time never triggers this.
    let fake = Recorder::default();
    let mut state = State::default();
    let old = healthy();
    for now in 1000..1006 {
        run(&mut state, &old, now, &fake);
    }
    assert_eq!(fake.0.borrow().len(), 0);
}

#[test]
fn new_reasons_fire_on_their_rules_and_not_before() {
    let fake = Recorder::default();
    let mut state = State::default();
    let mut h = healthy();
    h["feeds"] = json!({"unifi":{"state":"waiting_for_file"}});
    run(&mut state, &h, 1000, &fake);
    assert_eq!(fake.0.borrow().len(), 0);
    run(&mut state, &h, 1001, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("feed_trouble", 1).as_bytes());

    let fake = Recorder::default();
    let mut state = State::default();
    h = healthy();
    h["holding_batch"] = json!(true);
    run(&mut state, &h, 1000, &fake);
    assert_eq!(fake.0.borrow().len(), 0);
    run(&mut state, &h, 1001, &fake);
    assert_eq!(fake.0.borrow().len(), 1);

    let fake = Recorder::default();
    let mut state = State::default();
    h = healthy();
    h["skipped_after_wait"] = json!(1);
    run(&mut state, &h, 1000, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    h["skipped_after_wait"] = json!(2);
    run(&mut state, &h, 22601, &fake);
    assert_eq!(fake.0.borrow().len(), 2);

    let fake = Recorder::default();
    let mut state = State::default();
    h = healthy();
    h["counters"]["admission_errors"] = json!(1);
    run(&mut state, &h, 1000, &fake);
    assert_eq!(fake.0.borrow().len(), 1);

    let fake = Recorder::default();
    let mut state = State::default();
    h = healthy();
    h["pressure"] = json!({"enabled": true, "paused_now": true});
    run(&mut state, &h, 1000, &fake);
    assert_eq!(fake.0.borrow().len(), 0);
    run(&mut state, &h, 1001, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("pressure_pause", 1).as_bytes());
}

#[test]
fn a_rise_in_agent_sequence_gaps_is_reported_at_once_and_nothing_else_is() {
    let with_gaps = |n: u64| {
        let mut h = healthy();
        h["feeds"] = json!({"agents": {"state": "following", "sequence_gaps": n}});
        h
    };
    assert_eq!(
        describe("agent_sequence_gap", 3),
        "3 gap(s) in the records received from sensors. [agent_sequence_gap 3]"
    );
    let fake = Recorder::default();
    let mut state = State::default();
    // The first check has nothing to compare with; the same number again is quiet.
    run(&mut state, &with_gaps(4), 1000, &fake);
    run(&mut state, &with_gaps(4), 1001, &fake);
    assert_eq!(fake.0.borrow().len(), 0);
    // A rise is reported on that check, with the size of the rise.
    run(&mut state, &with_gaps(7), 1002, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("agent_sequence_gap", 3).as_bytes());
    // The new level is the baseline: the same number sends only the one-time "Back to normal",
    // and a lower number and a record without the field send nothing.
    run(&mut state, &with_gaps(7), 1003, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, b"Back to normal. [recovered]");
    run(&mut state, &with_gaps(5), 1004, &fake);
    run(&mut state, &healthy(), 1005, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    // A later rise after "Back to normal" is told at once: the recovery message said all was
    // well, so the repeat time no longer holds it back (ops review F1; this used to be suppressed).
    run(&mut state, &with_gaps(1), 1006, &fake);
    assert_eq!(fake.0.borrow().len(), 3, "a fault after a recovery message is told again at once");
    assert_eq!(fake.0.borrow()[2].body, describe("agent_sequence_gap", 1).as_bytes());
}

#[test]
fn a_fault_that_returns_after_back_to_normal_is_told_again_at_once() {
    let fake = Recorder::default();
    let mut state = State::default();
    let mut h = healthy();
    run(&mut state, &h, 1000, &fake);
    // The manager stops: stale is sent.
    run(&mut state, &h, 1000 + 600, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("stale_seconds", 600).as_bytes());
    // It is started again: "Back to normal".
    h["generated_at"] = json!(2200);
    run(&mut state, &h, 2200, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, b"Back to normal. [recovered]");
    // It stops again within the repeat time: told again, not held back for six hours.
    run(&mut state, &h, 2200 + 3600, &fake);
    assert_eq!(fake.0.borrow().len(), 3, "the newest message must not say all is well while the manager is down");
    assert_eq!(fake.0.borrow()[2].body, describe("stale_seconds", 3600).as_bytes());
    // Without a recovery in between, the repeat time still holds a reason back.
    run(&mut state, &h, 2200 + 7200, &fake);
    assert_eq!(fake.0.borrow().len(), 3);
}

#[test]
fn old_style_health_and_state_still_work() {
    let fake = Recorder::default();
    let mut state = State::default();
    let old = json!({"schema":"spudguard.shadow-live.health.v1","generated_at":1000,
        "paused_polls":0,"last_error":null,"last_upkeep_error":null,
        "source":{"bytes_behind":0},"counters":{"gaps":0},
        "hot_cases":{"pending":0},"hot_capacity_events":100,
        "cold":{"sealed_parts":0,"part_limit":100}});
    run(&mut state, &old, 1000, &fake);
    assert_eq!(fake.0.borrow().len(), 0);
    state = serde_json::from_slice(&spud_proto::canonical::to_vec_serialize(&state).unwrap()).unwrap();
    run(&mut state, &healthy(), 1001, &fake);
    assert_eq!(fake.0.borrow().len(), 0);
    // A state file written before the agents' gap count existed has no such field.
    let mut old_state: Value = serde_json::from_slice(&spud_proto::canonical::to_vec_serialize(&state).unwrap()).unwrap();
    old_state["previous"].as_object_mut().unwrap().remove("agent_sequence_gaps");
    let mut state = spudd::watch_health::decode_state(&serde_json::to_vec(&old_state).unwrap()).expect("old state is read");
    let mut h = healthy();
    h["feeds"] = json!({"agents": {"state": "following"}});
    run(&mut state, &h, 1002, &fake);
    assert_eq!(fake.0.borrow().len(), 0);
}

#[test]
fn test_message_is_sent_once_without_touching_state() {
    let fake = Recorder::default();
    let mut state = State::default();
    let before = spud_proto::canonical::to_vec_serialize(&state).unwrap();
    spudd::watch_health::send_test_message_with(&fake).unwrap();
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("test", 1).as_bytes());
    let after = spud_proto::canonical::to_vec_serialize(&state).unwrap();
    assert_eq!(before, after);
    check(&config(), &mut state, None, 1000, &fake).unwrap();
    assert_eq!(fake.0.borrow().len(), 2);
}

#[test]
fn sender_failure_is_a_checker_failure_and_does_not_suppress_retry() {
    let mut state = State::default();
    let fail = |_: &OutgoingMessage| PublishOutcome::Failed { code: "fixture_failure" };
    assert!(check(&config(), &mut state, None, 1000, &fail).is_err());
    let fake = Recorder::default();
    check(&config(), &mut state, None, 1001, &fake).unwrap();
    assert_eq!(fake.0.borrow().len(), 1);
}

#[test]
fn actual_files_missing_refused_permissions_and_truncated_are_reported() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("health.json");
    for content in [None, Some(serde_json::to_vec(&healthy()).unwrap()), Some(b"{".to_vec())] {
        if let Some(bytes) = content {
            std::fs::write(&path, bytes).unwrap();
            // A readable-by-others file is refused even when the process can read it.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let fake = Recorder::default();
        spudd::watch_health::check_file(&config(), &mut State::default(), &path, 1000, &fake).unwrap();
        assert_eq!(fake.0.borrow()[0].body, describe("health_invalid", 1).as_bytes());
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let fake = Recorder::default();
    spudd::watch_health::check_file(&config(), &mut State::default(), &path, 1000, &fake).unwrap();
    assert_eq!(fake.0.borrow()[0].body, describe("health_invalid", 1).as_bytes());
}

#[test]
fn publication_config_requires_exact_private_mode_and_absolute_path() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("notify.json");
    std::fs::write(&path, br#"{"topic_file":"/synthetic/topic"}"#).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(spudd::publication::load_config(&path).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(spudd::publication::load_config(&path).is_ok());
    assert!(spudd::publication::load_config(std::path::Path::new("relative.json")).is_err());
}

#[test]
fn an_agent_step_that_stops_deciding_while_records_pile_up_is_reported_in_plain_words() {
    let at = |now: u64| {
        let mut h = healthy();
        h["generated_at"] = json!(now);
        h
    };
    let with = |mode: &str, position: u64, undecided: u64, now: u64| {
        let mut h = at(now);
        h["agent_cases"] = json!({"mode": mode, "position": position, "undecided": undecided});
        h
    };
    assert_eq!(
        describe("agent_decisions_stuck", 120),
        "Sensor records are not being decided: 120 waiting, none decided for several minutes. [agent_decisions_stuck 120]"
    );
    let fake = Recorder::default();
    let mut state = State::default();
    // Moving: nothing to say, however many are waiting.
    for (i, now) in (1000..1600).step_by(60).enumerate() {
        run(&mut state, &with("shadow", 10 * i as u64, 500, now), now, &fake);
    }
    assert_eq!(fake.0.borrow().len(), 0);
    // Stopped at the same position with more waiting: quiet until the stall is old enough.
    let mut now = 1600;
    for waiting in [500, 510, 520, 530, 540] {
        run(&mut state, &with("shadow", 9999, waiting, now), now, &fake);
        now += 60;
    }
    run(&mut state, &with("shadow", 9999, 550, now), now, &fake);
    assert_eq!(fake.0.borrow().len(), 0, "not yet several minutes");
    now += 60;
    run(&mut state, &with("shadow", 9999, 560, now), now, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("agent_decisions_stuck", 560).as_bytes());
    // Moving again: the one "back to normal".
    run(&mut state, &with("shadow", 10_050, 10, now + 60), now + 60, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, b"Back to normal. [recovered]");
    // Stopped with nothing new arriving is not stuck, and `off` or no object is never stuck.
    let fake = Recorder::default();
    let mut state = State::default();
    for step in 0..10 {
        run(&mut state, &with("on", 7, 40, 5000 + step * 60), 5000 + step * 60, &fake);
    }
    for step in 0..10 {
        run(&mut state, &with("off", 7, 40 + step, 6000 + step * 60), 6000 + step * 60, &fake);
    }
    for step in 0..10 {
        run(&mut state, &at(7000 + step * 60), 7000 + step * 60, &fake);
    }
    assert_eq!(fake.0.borrow().len(), 0);
}

fn check_decision_backlog(state: &mut State, mode: &str, now: u64, waiting: u64, fake: &Recorder) {
    run(state, &decision_backlog(mode, now, waiting), now, fake);
}

fn decision_backlog(mode: &str, now: u64, waiting: u64) -> Value {
    let mut h = healthy();
    h["generated_at"] = json!(now);
    h["agent_cases"] = json!({"mode": mode, "position": now, "undecided": waiting,
        "event_time": {"reorder_seconds": 300}});
    h
}

#[test]
fn an_agent_backlog_that_stays_high_is_reported_repeated_and_cleared() {
    let (mut state, fake) = (State::default(), Recorder::default());
    let check = |state: &mut State, now, waiting| check_decision_backlog(state, "on", now, waiting, &fake);
    check(&mut state, 1000, 200_000);
    check(&mut state, 2500, 200_800);
    // This dip is still above the original backlog and does not end the stretch.
    check(&mut state, 2799, 200_600);
    assert!(fake.0.borrow().is_empty());
    check(&mut state, 2800, 200_600);
    assert_eq!(fake.0.borrow().len(), 1, "first report at 2800");
    assert_eq!(
        fake.0.borrow()[0].body,
        b"Sensor records are piling up. 200600 are waiting to be checked. Ask the person who runs SpudGuard to check why processing is slow. [agent_decisions_behind 200600]"
    );
    check(&mut state, 2860, 199_950);
    assert_eq!(fake.0.borrow().len(), 1, "no recovery on an above-floor dip at 2860");

    let repeat_at = 2800 + config().repeat_seconds;
    check(&mut state, repeat_at - 1, 199_949);
    assert_eq!(fake.0.borrow().len(), 1, "silent one second before the repeat");
    check(&mut state, repeat_at, 199_948);
    assert_eq!(fake.0.borrow().len(), 2, "repeat at {repeat_at} despite another dip");
    assert_eq!(fake.0.borrow()[1].body, describe("agent_decisions_behind", 199_948).as_bytes());

    check(&mut state, repeat_at + 60, 1_999);
    assert_eq!(fake.0.borrow().len(), 3, "recovery at {}", repeat_at + 60);
    assert_eq!(fake.0.borrow()[2].body, b"Back to normal. [recovered]");
    check(&mut state, repeat_at + 90, 1_999);
    assert_eq!(fake.0.borrow().len(), 3, "only one recovery");
    check(&mut state, repeat_at + 120, 2_000);
    let next_alert = repeat_at + 120 + 1800;
    check(&mut state, next_alert - 1, 2_000);
    assert_eq!(fake.0.borrow().len(), 3, "the new stretch is still too short");
    check(&mut state, next_alert, 2_000);
    assert_eq!(fake.0.borrow().len(), 4, "a recovered reason is due again at {next_alert}");
    assert_eq!(fake.0.borrow()[3].body, describe("agent_decisions_behind", 2_000).as_bytes());
    check(&mut state, next_alert + 60, 3_000);
    assert_eq!(fake.0.borrow().len(), 4, "silent inside the new cooldown");
}

#[test]
fn an_agent_backlog_below_its_start_below_the_floor_or_off_does_not_alert() {
    let (mut state, fake) = (State::default(), Recorder::default());
    // Even with a large backlog, repeated progress clears each stretch.
    for step in 0..=125 {
        check_decision_backlog(&mut state, "shadow", 1000 + step * 60, 200_000 - step * 100, &fake);
        assert!(fake.0.borrow().is_empty(), "continuous catch-up at step {step}");
    }
    // A dip below the floor ends this stretch. An equally large backlog after it starts over.
    for (now, waiting) in [(8600, 3_000), (10100, 1_999), (10400, 3_000), (11600, 3_000)] {
        check_decision_backlog(&mut state, "shadow", now, waiting, &fake);
        assert!(fake.0.borrow().is_empty(), "short bursts at {now}");
    }
    for (mode, waiting) in [("on", 1_999), ("off", 5_000)] {
        let (mut state, fake) = (State::default(), Recorder::default());
        for step in 0..=35 {
            check_decision_backlog(&mut state, mode, 1000 + step * 60, waiting, &fake);
            assert!(fake.0.borrow().is_empty(), "{mode} with {waiting} waiting at step {step}");
        }
    }
}

#[test]
fn a_noisy_agent_backlog_reports_at_the_sustained_limit() {
    let (mut state, fake) = (State::default(), Recorder::default());
    let start = 1000;
    let due = start + 7200;
    check_decision_backlog(&mut state, "on", start, 200_000, &fake);
    // Every low arrives before the trend could mature. Round-trip midway to verify that the
    // sustained timer survives the state-file save and load between one-shot checks.
    for low in 1..=6 {
        let now = start + low * 1000;
        check_decision_backlog(&mut state, "on", now - 1, 200_100, &fake);
        check_decision_backlog(&mut state, "on", now, 200_000 - low, &fake);
        assert!(fake.0.borrow().is_empty(), "before the sustained limit at {now}");
        state = spudd::watch_health::decode_state(&spudd::watch_health::encode_state(&state).unwrap()).unwrap();
    }
    check_decision_backlog(&mut state, "on", due - 1, 199_994, &fake);
    assert!(fake.0.borrow().is_empty(), "silent one second before the sustained limit");
    check_decision_backlog(&mut state, "on", due, 199_994, &fake);
    assert_eq!(fake.0.borrow().len(), 1, "first report at {due}, with a flat count");
    assert_eq!(fake.0.borrow()[0].body, describe("agent_decisions_behind", 199_994).as_bytes());
}

#[test]
fn an_active_agent_backlog_keeps_its_last_count_through_unreliable_health() {
    use spudd::watch_health::{decode_state, encode_state};

    let first_alert = 2800;
    let repeat_at = first_alert + config().repeat_seconds;
    let stale = decision_backlog("off", repeat_at - 181, 0);
    let future = decision_backlog("off", repeat_at + 61, 0);
    let mut missing_count = decision_backlog("on", repeat_at, 0);
    missing_count["agent_cases"].as_object_mut().unwrap().remove("undecided");
    for (bytes, other_reason) in [
        (Some(serde_json::to_vec(&stale).unwrap()), Some(describe("stale_seconds", 181))),
        (None, Some(describe("health_invalid", 1))),
        (Some(b"{".to_vec()), Some(describe("health_invalid", 1))),
        (Some(serde_json::to_vec(&future).unwrap()), Some(describe("health_invalid", 1))),
        (Some(serde_json::to_vec(&missing_count).unwrap()), None),
    ] {
        let (mut state, fake) = (State::default(), Recorder::default());
        check_decision_backlog(&mut state, "on", 1000, 200_000, &fake);
        check_decision_backlog(&mut state, "on", first_alert, 200_600, &fake);
        check_decision_backlog(&mut state, "on", first_alert + 60, 199_950, &fake);
        assert_eq!(fake.0.borrow().len(), 1);
        check(&config(), &mut state, bytes.as_deref(), repeat_at, &fake).unwrap();
        assert_eq!(fake.0.borrow().len(), 2);
        let mut expected = describe("agent_decisions_behind", 199_950);
        if let Some(other_reason) = other_reason {
            expected.push('\n');
            expected.push_str(&other_reason);
        }
        assert_eq!(fake.0.borrow()[1].body, expected.as_bytes());
        let saved = encode_state(&state).unwrap();
        let old: OldCheckerState = spud_proto::from_slice(&saved, &spud_proto::strict::Limits::MANIFEST).unwrap();
        let reserved: Vec<_> = old.sent.iter().filter(|(key, _)| key.starts_with('@')).collect();
        assert_eq!(reserved.len(), 1, "unreliable health clears both timers");
        assert_eq!(old.sent["@agent_backlog_active"], 199_950);
        state = decode_state(&saved).unwrap();

        check_decision_backlog(&mut state, "on", repeat_at + 60, 199_900, &fake);
        assert_eq!(fake.0.borrow().len(), 2, "the active reason survives save and load");
        check_decision_backlog(&mut state, "on", repeat_at + 120, 1_999, &fake);
        assert_eq!(fake.0.borrow().len(), 3);
        assert_eq!(fake.0.borrow()[2].body, b"Back to normal. [recovered]");
        check_decision_backlog(&mut state, "on", repeat_at + 180, 1_999, &fake);
        assert_eq!(fake.0.borrow().len(), 3, "only one recovery");
    }
}

#[test]
fn an_explicit_off_sample_clears_an_active_agent_backlog() {
    let (mut state, fake) = (State::default(), Recorder::default());
    check_decision_backlog(&mut state, "on", 1000, 2_900, &fake);
    check_decision_backlog(&mut state, "on", 2800, 3_000, &fake);
    assert_eq!(fake.0.borrow()[0].body, describe("agent_decisions_behind", 3_000).as_bytes());
    check_decision_backlog(&mut state, "off", 2860, 3_000, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, b"Back to normal. [recovered]");
    check_decision_backlog(&mut state, "on", 2920, 3_000, &fake);
    check_decision_backlog(&mut state, "on", 4719, 3_000, &fake);
    assert_eq!(fake.0.borrow().len(), 2, "enabling deciding starts a fresh stretch");
}

// cc36c0fa wire fixture for a healthy, moving checker with 3,000 records waiting.
// The sample type lists the fields emitted by that checker for this fixture.
const OLD_CHECKER_STATE: &[u8] = br#"{
    "previous": {
        "paused": 0, "gaps": 0, "error": false, "upkeep_error": false, "lag": 0,
        "feed_trouble": 0, "holding_batch": false, "skipped_after_wait": 0,
        "admission_errors": 0, "started_at": 0, "restarted": false, "restart_streak": 0,
        "pressure_pause": false, "agent_sequence_gaps": 0, "agent_position": 1000,
        "agent_undecided": 3000, "agent_stall_since": 0, "agent_stall_undecided": 0
    },
    "sent": {},
    "troubled": false
}"#;

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct OldCheckerState {
    previous: Option<OldCheckerSample>,
    sent: std::collections::BTreeMap<String, u64>,
    troubled: bool,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct OldCheckerSample {
    paused: u64,
    gaps: u64,
    error: bool,
    upkeep_error: bool,
    lag: u64,
    feed_trouble: u64,
    holding_batch: bool,
    skipped_after_wait: u64,
    admission_errors: u64,
    started_at: u64,
    restarted: bool,
    restart_streak: u64,
    pressure_pause: bool,
    agent_sequence_gaps: u64,
    agent_position: u64,
    agent_undecided: u64,
    agent_stall_since: u64,
    agent_stall_undecided: u64,
}

#[test]
fn an_agent_backlog_timer_round_trips_in_the_older_checker_state_shape() {
    use spud_proto::{canonical::to_vec_serialize, strict::Limits};
    use spudd::watch_health::{decode_state, encode_state};

    let (mut state, fake) = (State::default(), Recorder::default());
    check_decision_backlog(&mut state, "on", 1000, 3_000, &fake);
    let saved = encode_state(&state).unwrap();
    let old: OldCheckerState = spud_proto::from_slice(&saved, &Limits::MANIFEST)
        .expect("the old decoder accepts the reserved sent keys");
    let mut expected: OldCheckerState = spud_proto::from_slice(OLD_CHECKER_STATE, &Limits::MANIFEST).unwrap();
    expected.sent.extend([
        ("@agent_backlog_since".to_owned(), 1000),
        ("@agent_backlog_undecided".to_owned(), 3000),
        ("@agent_backlog_floor_since".to_owned(), 1000),
    ]);
    let saved_by_old = to_vec_serialize(&old).unwrap();
    assert_eq!(saved_by_old, to_vec_serialize(&expected).unwrap());
    assert_eq!(saved_by_old, saved);
    let mut state = decode_state(&saved_by_old).expect("the new decoder restores the timer");
    check_decision_backlog(&mut state, "on", 2800, 3_100, &fake);
    assert_eq!(fake.0.borrow()[0].body, describe("agent_decisions_behind", 3_100).as_bytes());
    let saved = encode_state(&state).unwrap();
    let old: OldCheckerState = spud_proto::from_slice(&saved, &Limits::MANIFEST)
        .expect("the old decoder accepts the active count too");
    assert_eq!(old.sent["@agent_backlog_active"], 3100);
    assert_eq!(old.sent["agent_decisions_behind"], 2800);
    let mut state = decode_state(&to_vec_serialize(&old).unwrap()).unwrap();
    check_decision_backlog(&mut state, "on", 2860, 2_500, &fake);
    assert_eq!(fake.0.borrow().len(), 1, "no recovery on a dip after reload");
    check_decision_backlog(&mut state, "on", 2920, 1_999, &fake);
    assert_eq!(fake.0.borrow()[1].body, b"Back to normal. [recovered]");

    // A state created by the old checker has no reserved keys even if there is a backlog.
    let fake = Recorder::default();
    let mut state = decode_state(OLD_CHECKER_STATE).expect("the new decoder accepts legacy state without a timer");
    check_decision_backlog(&mut state, "on", 2800, 3_000, &fake);
    assert!(fake.0.borrow().is_empty(), "the missing timer starts at the first new check");
    check_decision_backlog(&mut state, "on", 4600, 3_000, &fake);
    assert_eq!(fake.0.borrow()[0].body, describe("agent_decisions_behind", 3000).as_bytes());
}

#[test]
fn saving_state_keeps_real_send_times_when_backlog_keys_would_exceed_the_map_limit() {
    use spud_proto::{canonical::to_vec_serialize, strict::Limits};
    use spudd::watch_health::{decode_state, save_state};
    use std::os::unix::fs::PermissionsExt;

    let max = Limits::MANIFEST.max_container_items;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    // One extra real send and up to four reserved entries for an active eligible backlog: the
    // active count goes in first, then the trend's pair, then the floor timer.
    // At the limit the one oldest unrelated send time makes room for the active count.
    for (prior_entries, reserved, dropped) in [
        (max - 5, &["@agent_backlog_active", "@agent_backlog_floor_since", "@agent_backlog_since", "@agent_backlog_undecided"][..], None),
        (max - 4, &["@agent_backlog_active", "@agent_backlog_since", "@agent_backlog_undecided"][..], None),
        (max - 3, &["@agent_backlog_active"][..], None),
        (max - 2, &["@agent_backlog_active"][..], None),
        (max - 1, &["@agent_backlog_active"][..], Some("agent_silent_7")),
    ] {
        let mut old: OldCheckerState = spud_proto::from_slice(OLD_CHECKER_STATE, &Limits::MANIFEST).unwrap();
        old.sent.extend((0..prior_entries).map(|i| (format!("agent_silent_{i}"), if i == 7 { 999 } else { 1000 })));
        let mut state = decode_state(&to_vec_serialize(&old).unwrap()).unwrap();
        let fake = Recorder::default();
        check_decision_backlog(&mut state, "on", 1060, 3_000, &fake);
        check_decision_backlog(&mut state, "on", 2860, 3_000, &fake);
        assert_eq!(fake.0.borrow()[0].body, describe("agent_decisions_behind", 3_000).as_bytes());
        let path = dir.path().join(format!("state-{prior_entries}"));
        save_state(&path, &state).expect("save without exceeding the sent map limit");
        let bytes = std::fs::read(&path).unwrap();
        let mut reloaded = decode_state(&bytes).expect("the saved state reads back");
        let saved: OldCheckerState = spud_proto::from_slice(&bytes, &Limits::MANIFEST).unwrap();
        old.sent.insert("agent_decisions_behind".to_owned(), 2860);
        if let Some(dropped) = dropped {
            old.sent.remove(dropped).unwrap();
        }
        assert!(saved.sent.len() <= max);
        assert_eq!(saved.sent.len(), old.sent.len() + reserved.len());
        assert_eq!(saved.sent.keys().filter(|key| key.starts_with('@')).collect::<Vec<_>>(), reserved);
        for (key, time) in old.sent {
            assert_eq!(saved.sent[&key], time, "preserved send time for {key}");
        }
        // The active count always fits: a reload with the backlog still there is no recovery.
        check_decision_backlog(&mut reloaded, "on", 2920, 2_500, &fake);
        assert_eq!(fake.0.borrow().len(), 1, "no recovery after a reload with {prior_entries} saved sends");
    }
}

/// One send more than the map holds once left a state that could not be saved at all.
#[test]
fn more_send_times_than_the_map_holds_are_capped_and_the_state_file_is_never_set_aside() {
    use spud_proto::{canonical::to_vec_serialize, strict::Limits};
    use spudd::watch_health::{decode_state, encode_state, load_state, save_state};
    use std::os::unix::fs::PermissionsExt;

    let max = Limits::MANIFEST.max_container_items;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    for (name, backlog) in [("plain", false), ("backlog", true)] {
        // A full map; the protected reasons are its oldest send times.
        let mut old: OldCheckerState = spud_proto::from_slice(OLD_CHECKER_STATE, &Limits::MANIFEST).unwrap();
        old.sent.extend((0..max - 2).map(|i| (format!("agent_silent_{i}"), 1000)));
        old.sent.extend(["manager_health_unavailable", "restarting"].map(|key| (key.to_owned(), 1)));
        assert_eq!(old.sent.len(), max);
        let mut state = decode_state(&to_vec_serialize(&old).unwrap()).unwrap();
        let fake = Recorder::default();
        let sent = if backlog {
            check_decision_backlog(&mut state, "on", 1060, 3_000, &fake);
            check_decision_backlog(&mut state, "on", 2860, 3_000, &fake);
            "agent_decisions_behind"
        } else {
            check(&config(), &mut state, None, 2860, &fake).unwrap();
            "health_invalid"
        };
        assert_eq!(fake.0.borrow().len(), 1, "one send more than the map holds");

        let path = dir.path().join(format!("{name}.json"));
        save_state(&path, &state).expect("saved, capped");
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes, encode_state(&state).unwrap());
        let saved: OldCheckerState = spud_proto::from_slice(&bytes, &Limits::MANIFEST).expect("the old decoder reads it too");
        assert_eq!(saved.sent.len(), max);
        for (key, time) in [("manager_health_unavailable", 1), ("restarting", 1), (sent, 2860)] {
            assert_eq!(saved.sent[key], time, "{name}");
        }
        assert_eq!(saved.sent.contains_key("@agent_backlog_active"), backlog);
        // The oldest go, in name order: one, or two with the active count.
        assert!(!saved.sent.contains_key("agent_silent_0"), "{name}");
        assert_eq!(!saved.sent.contains_key("agent_silent_1"), backlog, "{name}");
        assert!(saved.sent.contains_key("agent_silent_10"), "{name}");

        let mut reloaded = load_state(&path).unwrap();
        assert!(path.exists() && !dir.path().join(format!("{name}.json.rejected")).exists(), "{name}: not set aside");
        assert_eq!(encode_state(&reloaded).unwrap(), bytes, "{name}");
        if backlog {
            check_decision_backlog(&mut reloaded, "on", 2920, 2_500, &fake);
            assert_eq!(fake.0.borrow().len(), 1, "no recovery after the reload");
        }
    }
}

#[test]
fn a_reorder_window_is_added_to_the_stall_limit_and_never_counted_as_a_stall() {
    let with = |position: u64, undecided: u64, now: u64| {
        let mut h = healthy();
        h["generated_at"] = json!(now);
        h["agent_cases"] = json!({"mode": "shadow", "position": position, "undecided": undecided,
            "event_time": {"reorder_seconds": 120}});
        h
    };
    let fake = Recorder::default();
    let mut state = State::default();
    let mut now = 1000;
    // Stopped, with more waiting, for the plain limit: still quiet, the window may be holding.
    for waiting in [500, 510, 520, 530, 540, 550, 560] {
        run(&mut state, &with(77, waiting, now), now, &fake);
        now += 60;
    }
    assert_eq!(fake.0.borrow().len(), 0, "inside the limit plus the window");
    for waiting in [570, 580] {
        run(&mut state, &with(77, waiting, now), now, &fake);
        now += 60;
    }
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("agent_decisions_stuck", 580).as_bytes());
}

fn with_devices(now: u64, named: Value, reading: &str) -> Value {
    let mut h = healthy();
    h["generated_at"] = json!(now);
    h["feeds"] = json!({"agents": {"state": reading}});
    // Unnamed devices delivering but none silent: their silence is a reason of its own
    // (`agent_unnamed_silent`), tested apart.
    h["agent_devices"] = json!({"silent_after_seconds": 900, "named": named, "unnamed": {"devices": 3, "silent": 0}});
    h
}

fn device(agent_id: &str, name: &str, silent: u64, failing: u64) -> Value {
    json!({"agent_id": agent_id, "name": name, "delivered": true, "silent_seconds": silent,
           "health": {"seen": true, "fault_latched": failing > 0, "failing_count": failing,
                      "failing_sources": [["journal", "journal_helper_exited"]]}})
}

/// Task C3: a sensor whose journal source is silent (`journal_source_silent`) is said at the
/// first check, like a sensor gone quiet, in plain words; another failing source still waits for
/// the second check.
#[test]
fn a_silent_journal_source_is_told_at_once_in_plain_words() {
    let silent = json!({"agent_id": "002", "name": "host1", "delivered": true, "silent_seconds": 10,
        "health": {"seen": true, "fault_latched": false, "failing_count": 1, "failing_sources": [["journal", "journal_source_silent"]]}});
    let fake = Recorder::default();
    let mut state = State::default();
    run(&mut state, &with_devices(1000, json!([silent, device("003", "host2", 10, 1)]), "following"), 1000, &fake);
    let sent = fake.0.borrow();
    assert_eq!(sent.len(), 1, "at once");
    let body = String::from_utf8(sent[0].body.clone()).unwrap();
    assert_eq!(body.lines().count(), 1, "only the silent source: {body}");
    assert!(body.contains("the system journal was written but this source read nothing for 30 minutes"), "{body}");
}

#[test]
fn each_named_device_is_reported_once_by_name_and_only_when_it_can_be_judged() {
    use spudd::watch_health::{DeviceRef::Id, agent_key, decode_state, describe_device, describe_device_ref, encode_state};
    assert_eq!(
        describe_device("agent_silent", "host1", 1020, &[]),
        "No records from host1 for 17 minutes. [agent_silent 1020]"
    );
    assert_eq!(
        describe_device("agent_source_failing", "host1", 1, &[("journal".into(), "journal_helper_exited".into())]),
        "The sensor on host1 reports a source that is not working: journal (journal_helper_exited). [agent_source_failing 1]"
    );
    assert_eq!(
        describe_device("agent_source_failing", "host1", 3, &[("a".into(), "x".into()), ("b".into(), "y".into())]),
        "The sensor on host1 reports 3 sources that are not working: a (x), b (y) and 1 more. [agent_source_failing 3]"
    );
    // Whatever the caller passes, the words around the name and sources stay fixed and plain.
    let hostile = describe_device(
        "agent_source_failing",
        "<a href=x>\u{202e}host\n1",
        1,
        &[("j\u{0}<i>".into(), "&amp; ok".into()), ("x".into(), "y".into()), ("z".into(), "w".into())],
    );
    assert_eq!(
        hostile,
        "The sensor on ?a href?x??host?1 reports a source that is not working: j??i? (?amp??ok), x (y). [agent_source_failing 1]"
    );
    assert_eq!((agent_key("002"), agent_key("0002"), agent_key("12345678")), (Some(1002), Some(10002), Some(112_345_678)));
    assert_eq!((agent_key("02"), agent_key("123456789"), agent_key("00a")), (None, None, None));

    let named = json!([device("002", "host1", 960, 0), device("003", "host2", 10, 1), device("004", "host3", 2000, 0)]);
    // Two checks in a row; then each device once, by its site id (the public server allows no
    // names, OD-7), in one message.
    let fake = Recorder::default();
    let mut state = State::default();
    run(&mut state, &with_devices(1000, named.clone(), "following"), 1000, &fake);
    assert!(fake.0.borrow().is_empty());
    let bytes = encode_state(&state).unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    assert!(text.contains("\"agent_silent\":[1002,1004]") && text.contains("\"agent_failing\":[1003]"), "{text}");
    state = decode_state(&bytes).unwrap();
    run(&mut state, &with_devices(1060, named.clone(), "following"), 1060, &fake);
    let body = String::from_utf8(fake.0.borrow()[0].body.clone()).unwrap();
    assert_eq!(
        body.lines().collect::<Vec<_>>(),
        vec![
            describe_device_ref("agent_silent", Id("002"), 960, &[]),
            describe_device_ref("agent_silent", Id("004"), 2000, &[]),
            describe_device_ref("agent_source_failing", Id("003"), 1, &[("journal".into(), "journal_helper_exited".into())]),
        ]
    );
    // Not again on the next check; a fourth device going silent is its own message.
    run(&mut state, &with_devices(1120, named.clone(), "following"), 1120, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    let mut more = named.as_array().unwrap().clone();
    more.push(device("005", "host4", 901, 0));
    for now in [1180, 1240] {
        run(&mut state, &with_devices(now, Value::Array(more.clone()), "following"), now, &fake);
    }
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, describe_device_ref("agent_silent", Id("005"), 901, &[]).as_bytes());

    // Silence is not judged while the agents input is not reading or the manager stands back:
    // the input's own reason says it once. A failing source still is.
    for (reading, pressure) in [("store_full", false), ("error", false), ("following", true)] {
        let fake = Recorder::default();
        let mut state = State::default();
        for now in [1000, 1060, 1120] {
            let mut h = with_devices(now, named.clone(), reading);
            h["pressure"] = json!({"enabled": true, "paused_now": pressure});
            run(&mut state, &h, now, &fake);
        }
        let all: String = fake.0.borrow().iter().map(|m| String::from_utf8_lossy(&m.body).into_owned()).collect();
        assert!(!all.contains("[agent_silent"), "{reading} {pressure}: {all}");
        assert!(all.contains("Sensor 003 reports a source"), "{reading} {pressure}: {all}");
    }

    // Entries that are not the expected shape are left out; an unusable limit leaves out silence.
    let fake = Recorder::default();
    let mut state = State::default();
    let odd = json!([
        {"agent_id": "2", "name": "host1", "delivered": true, "silent_seconds": 5000},
        {"agent_id": "006", "delivered": true, "silent_seconds": 5000},
        {"agent_id": "007", "name": "host7", "delivered": false, "silent_seconds": 5000},
        {"agent_id": "008", "name": "host8", "delivered": true, "silent_seconds": "5000"},
        {"agent_id": "009", "name": 9, "delivered": true, "silent_seconds": 5000},
    ]);
    for now in [1000, 1060, 1120] {
        run(&mut state, &with_devices(now, odd.clone(), "following"), now, &fake);
    }
    assert!(fake.0.borrow().is_empty());
    for limit in [json!(60), json!(-1), json!("900"), json!(null)] {
        let fake = Recorder::default();
        let mut state = State::default();
        for now in [1000, 1060] {
            let mut h = with_devices(now, json!([device("002", "host1", 5000, 0)]), "following");
            h["agent_devices"]["silent_after_seconds"] = limit.clone();
            run(&mut state, &h, now, &fake);
        }
        assert!(fake.0.borrow().is_empty(), "{limit}");
    }
}

#[test]
fn the_device_members_of_the_state_file_read_back_and_an_untroubled_file_keeps_the_older_shape() {
    use spudd::watch_health::{decode_state, encode_state};
    let fake = Recorder::default();
    let mut state = State::default();
    // Trouble: the new members are written, as whole numbers, and read back.
    run(&mut state, &with_devices(1000, json!([device("002", "host1", 5000, 2)]), "following"), 1000, &fake);
    let bytes = encode_state(&state).unwrap();
    let back = decode_state(&bytes).expect("reads its own state");
    assert_eq!(encode_state(&back).unwrap(), bytes);
    // No trouble: neither member is written, so the file is the shape an older build reads (an
    // older build refuses a state with members it does not know, sets it aside and starts afresh).
    run(&mut state, &with_devices(1060, json!([device("002", "host1", 10, 0)]), "following"), 1060, &fake);
    let text = String::from_utf8(encode_state(&state).unwrap()).unwrap();
    assert!(!text.contains("agent_silent\":") && !text.contains("agent_failing"), "{text}");
    // A state file an older build wrote (no device members) is read by this one.
    let old: Value = serde_json::from_str(&text).unwrap();
    assert!(old["previous"].get("agent_silent").is_none());
    let mut state = decode_state(text.as_bytes()).expect("older state is read");
    run(&mut state, &with_devices(1120, json!([device("002", "host1", 5000, 0)]), "following"), 1120, &fake);
    run(&mut state, &with_devices(1180, json!([device("002", "host1", 5000, 0)]), "following"), 1180, &fake);
    assert!(fake.0.borrow().iter().any(|m| m.body == describe_device_bytes("002", 5000)));
    // Anything else in those members is refused as a whole, like any other bad state file.
    let bad = text.replacen("\"previous\":{", "\"previous\":{\"agent_silent\":[\"002\"],", 1);
    assert!(decode_state(bad.as_bytes()).is_none(), "{bad}");
}

fn describe_device_bytes(id: &str, silent: u64) -> Vec<u8> {
    spudd::watch_health::describe_device_ref("agent_silent", spudd::watch_health::DeviceRef::Id(id), silent, &[]).into_bytes()
}

/// A device the site names that has never delivered is reported, once, as a silent device, in
/// words that say it never delivered; before its limit, or while it cannot be judged, it is not.
#[test]
fn a_named_device_that_never_delivered_is_reported_once_as_silent() {
    use spudd::watch_health::{DeviceRef::Id, describe_device, describe_device_ref};
    assert_eq!(
        describe_device("agent_never_delivered", "host9", 1020, &[]),
        "host9 has never delivered a record; it was named 17 minutes ago. [agent_silent 1020]"
    );
    assert_eq!(
        describe_device_ref("agent_never_delivered", Id("009"), 1020, &[]),
        "Sensor 009 has never delivered a record; it was named 17 minutes ago. [agent_silent 1020]"
    );
    let never = |named: u64| {
        json!({"agent_id": "009", "name": "host9", "delivered": false, "silent_seconds": null,
               "named_seconds": named, "health": {"seen": false}})
    };
    // Inside the limit: nothing.
    let fake = Recorder::default();
    let mut state = State::default();
    for now in [1000, 1060, 1120] {
        run(&mut state, &with_devices(now, json!([never(600)]), "following"), now, &fake);
    }
    assert!(fake.0.borrow().is_empty());
    // Past it, on two checks in a row: one message, then not again.
    let fake = Recorder::default();
    let mut state = State::default();
    for (now, named) in [(1000, 950), (1060, 1010), (1120, 1070), (1180, 1130)] {
        run(&mut state, &with_devices(now, json!([never(named)]), "following"), now, &fake);
    }
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe_device_ref("agent_never_delivered", Id("009"), 1010, &[]).as_bytes());
    // Not judged while the agents input is not reading; an older health record without
    // `named_seconds` says nothing about it.
    let fake = Recorder::default();
    let mut state = State::default();
    for now in [1000, 1060, 1120] {
        run(&mut state, &with_devices(now, json!([never(5000)]), "store_full"), now, &fake);
        let old = json!({"agent_id": "010", "name": "host10", "delivered": false, "silent_seconds": null});
        run(&mut state, &with_devices(now, json!([old]), "following"), now, &fake);
    }
    let all: String = fake.0.borrow().iter().map(|m| String::from_utf8_lossy(&m.body).into_owned()).collect();
    assert!(!all.contains("never delivered"), "{all}");
}

/// A device the site file holds back on purpose is neither silent nor never delivered; a failing
/// source it reports is still said.
#[test]
fn a_held_device_is_not_reported_as_silent_or_never_delivered() {
    let fake = Recorder::default();
    let mut state = State::default();
    for now in [1000, 1060, 1120, 1180] {
        let mut quiet = device("005", "host-a", 5000, 0);
        quiet["held"] = json!("endpoint_resource_budget");
        let never = json!({"agent_id": "006", "name": "host-b", "delivered": false, "silent_seconds": null,
                           "named_seconds": 5000, "health": {"seen": false}, "held": "endpoint_resource_budget"});
        let mut failing = device("007", "host-c", 10, 1);
        failing["held"] = json!("endpoint_resource_budget");
        run(&mut state, &with_devices(now, json!([quiet, never, failing]), "following"), now, &fake);
    }
    let all: Vec<String> = fake.0.borrow().iter().map(|m| String::from_utf8_lossy(&m.body).into_owned()).collect();
    assert!(all.iter().all(|m| !m.contains("sensor 005") && !m.contains("Sensor 006")), "{all:?}");
    assert_eq!(all.iter().filter(|m| m.contains("Sensor 007") && m.contains("agent_source_failing")).count(), 1, "{all:?}");
    assert!(all.iter().all(|m| !m.contains("host-")), "no names on the public server: {all:?}");
}

/// OD-7, without `NotifyConfig::validate`: the public server is the whole ntfy.sh domain, in any
/// case and with trailing dots, so none of its spellings lets a machine be named; a private
/// server (one that merely ends in the letters, or has ntfy.sh as a label inside it) still does.
#[test]
fn no_spelling_of_the_public_server_allows_names() {
    for (server, named) in [
        ("https://ntfy.sh.", false),
        ("https://ntfy.sh..", false),
        ("https://NTFY.SH.", false),
        ("https://www.ntfy.sh", false),
        ("https://push.NTFY.sh.", false),
        ("https://ntfy.example.test", true),
        ("https://notntfy.sh", true),
        ("https://ntfy.sh.example.test", true),
    ] {
        let mut config = config();
        config.notify.server = server.into();
        config.notify.brief_host_labels = true;
        // The address itself is accepted: the refusal comes from the public-server rule.
        assert!(config.notify.server_url().is_ok(), "{server}");
        assert_eq!(spudd::watch_health::names_allowed(&config.notify), named, "{server}");
    }
}

/// OD-7: a device is named by its site name only when the phone service's settings allow names
/// (`brief_host_labels`) and the server is not the public one; otherwise by its site id.
#[test]
fn a_machine_is_named_only_when_the_phone_settings_allow_names_on_a_private_server() {
    let silent = json!([device("002", "host-a", 5000, 1)]);
    for (server, labels, named) in [
        ("https://ntfy.sh", false, false),
        ("https://ntfy.sh", true, false),
        ("https://NTFY.SH", true, false),
        ("https://ntfy.example.org", false, false),
        ("https://ntfy.example.org", true, true),
    ] {
        let mut config = config();
        config.notify.server = server.into();
        config.notify.brief_host_labels = labels;
        assert_eq!(spudd::watch_health::names_allowed(&config.notify), named, "{server} {labels}");
        let fake = Recorder::default();
        let mut state = State::default();
        for now in [1000, 1060] {
            let h = with_devices(now, silent.clone(), "following");
            check(&config, &mut state, Some(&serde_json::to_vec(&h).unwrap()), now, &fake).unwrap();
        }
        let messages = fake.0.borrow();
        assert_eq!(messages.len(), 1, "{server} {labels}");
        let body = String::from_utf8_lossy(&messages[0].body).into_owned();
        assert_eq!(body.contains("host-a"), named, "{server} {labels}: {body}");
        assert_eq!(body.contains("sensor 002") && body.contains("Sensor 002 reports"), !named, "{server} {labels}: {body}");
        assert!(body.contains("[agent_silent 5000]") && body.contains("[agent_source_failing 1]"), "codes keep their names: {body}");
        assert!(!body.contains("agent on") && !body.contains("An agent"), "{body}");
    }
}

#[test]
fn stale_projected_feed_alerts_after_two_checks_and_ignores_context_dns() {
    let fake = Recorder::default();
    let mut state = State::default();
    let mut h = healthy();
    // Context-only DNS staleness does not fire feed_stale.
    h["feeds"] = json!({"dns": {"state": "stale"}, "unifi": {"state": "following"}});
    run(&mut state, &h, 1000, &fake);
    run(&mut state, &h, 1060, &fake);
    assert!(fake.0.borrow().is_empty());

    // A stale projected input fires on the second check in a row, then recovers when fresh again.
    h["feeds"] = json!({"dns": {"state": "stale"}, "unifi": {"state": "stale", "bytes_behind": 0}});
    h["generated_at"] = json!(1120.0);
    run(&mut state, &h, 1120, &fake);
    assert!(fake.0.borrow().is_empty());
    h["generated_at"] = json!(1180.0);
    run(&mut state, &h, 1180, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("feed_stale", 1).as_bytes());
    h["feeds"] = json!({"dns": {"state": "stale"}, "unifi": {"state": "following", "bytes_behind": 0}});
    h["generated_at"] = json!(1240.0);
    run(&mut state, &h, 1240, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, describe("recovered", 1).as_bytes());
}
#[test]
fn old_status_files_overdue_jobs_and_near_dates_are_told_on_the_second_check_and_flagged_inputs_count_as_stale() {
    let with = |counts: Value| {
        let mut h = healthy();
        h["freshness"] = json!({"counts": counts, "lines": []});
        h
    };
    for (counts, reason) in [
        (json!({"status_old": 1}), describe("status_old", 1)),
        (json!({"job_no_record": 1, "job_overdue": 1}), describe("job_overdue", 2)),
        (json!({"expiry_now": 1}), describe("expiry_now", 1)),
    ] {
        let fake = Recorder::default();
        let mut state = State::default();
        run(&mut state, &with(counts.clone()), 1000, &fake);
        assert!(fake.0.borrow().is_empty(), "not on the first check");
        run(&mut state, &with(counts), 1000, &fake);
        let messages = fake.0.borrow();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].body, reason.as_bytes());
    }
    // A look-alike: a date only listed or a warning, and fresh status files, tell nothing.
    let fake = Recorder::default();
    let mut state = State::default();
    for _ in 0..3 {
        run(&mut state, &with(json!({"expiry_warning": 2, "expiry_listed": 1})), 1000, &fake);
    }
    assert!(fake.0.borrow().is_empty());
    // The agents input keeps `following` and says `stale: true`: counted as a stale input.
    assert_eq!(spudd::watch_health::feed_stale(&json!({"agents": {"state": "following", "stale": true}})), 1);
    assert_eq!(spudd::watch_health::feed_stale(&json!({"agents": {"state": "following", "stale": false}})), 0);
}

/// A device id mistyped in the site file (ops review F7): the real device delivers unnamed, and a
/// held entry for the wrong id is never "never delivered". The checker says so by counts only:
/// unnamed devices gone silent, and held ids that never delivered while unnamed devices deliver.
/// A site that names a device before its first delivery, with no unnamed device, stays quiet.
#[test]
fn a_mistyped_device_id_is_reported_by_counts_and_a_device_named_before_delivery_is_not() {
    use spudd::watch_health::describe;
    let held_never = json!({"agent_id": "006", "name": "host-b", "delivered": false, "silent_seconds": null,
                            "named_seconds": 5000, "health": {"seen": false}, "held": "endpoint_resource_budget"});
    let with = |now: u64, unnamed: Value, id_check: Value| {
        let mut h = with_devices(now, json!([held_never.clone()]), "following");
        h["agent_devices"]["unnamed"] = unnamed;
        h["agent_devices"]["id_check"] = id_check;
        h
    };
    let fake = Recorder::default();
    let mut state = State::default();
    // The real device delivers unnamed while the held (mistyped) id never delivered: told on the
    // second check, with counts only.
    let check_ids = json!({"named_never_delivered": 1, "held_never_delivered": 1, "unnamed_devices": 1});
    run(&mut state, &with(1000, json!({"devices": 1, "silent": 0}), check_ids.clone()), 1000, &fake);
    assert!(fake.0.borrow().is_empty());
    run(&mut state, &with(1060, json!({"devices": 1, "silent": 0}), check_ids.clone()), 1060, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("agent_id_mismatch", 1).as_bytes());
    // Then the unnamed device goes silent: that is told too (it is watched by nobody else).
    run(&mut state, &with(1120, json!({"devices": 1, "silent": 1}), check_ids.clone()), 1120, &fake);
    run(&mut state, &with(1180, json!({"devices": 1, "silent": 1}), check_ids.clone()), 1180, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, describe("agent_unnamed_silent", 1).as_bytes());
    let all: String = fake.0.borrow().iter().map(|m| String::from_utf8_lossy(&m.body).into_owned()).collect();
    assert!(!all.contains("host-") && !all.contains("006"), "counts only: {all}");
    assert!(describe("agent_id_mismatch", 1).contains("mistyped"));

    // Named before its first delivery, no unnamed device: quiet (held), and nothing about ids.
    let fake = Recorder::default();
    let mut state = State::default();
    let fine = json!({"named_never_delivered": 1, "held_never_delivered": 1, "unnamed_devices": 0});
    for now in [1000, 1060, 1120] {
        run(&mut state, &with(now, json!({"devices": 0, "silent": 0}), fine.clone()), now, &fake);
    }
    assert!(fake.0.borrow().is_empty());
    // An older manager's record (no `id_check`): unnamed silence is still told.
    let fake = Recorder::default();
    let mut state = State::default();
    for now in [1000, 1060] {
        let mut h = with(now, json!({"devices": 2, "silent": 2}), Value::Null);
        h["agent_devices"].as_object_mut().unwrap().remove("id_check");
        run(&mut state, &h, now, &fake);
    }
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("agent_unnamed_silent", 2).as_bytes());
    // Not judged while the input is not reading.
    let fake = Recorder::default();
    let mut state = State::default();
    for now in [1000, 1060, 1120] {
        let mut h = with(now, json!({"devices": 2, "silent": 2}), check_ids.clone());
        h["feeds"]["agents"]["state"] = json!("store_full");
        run(&mut state, &h, now, &fake);
    }
    let all: String = fake.0.borrow().iter().map(|m| String::from_utf8_lossy(&m.body).into_owned()).collect();
    assert!(!all.contains("agent_unnamed_silent"), "{all}");
}

/// The sensor's native journal reader gives two source statuses of its own (spud-agent 0e0abf7):
/// the checker's message says them in plain words; any other status stays its reduced code.
#[test]
fn the_native_journal_reader_s_statuses_are_said_in_plain_words() {
    use spudd::watch_health::describe_device;
    assert_eq!(
        describe_device("agent_source_failing", "host1", 1, &[("journal".into(), "journal_native_no_files".into())]),
        "The sensor on host1 reports a source that is not working: journal (no system journal file could be read). [agent_source_failing 1]"
    );
    assert_eq!(
        describe_device(
            "agent_source_failing",
            "host1",
            2,
            &[("journal".into(), "journal_native_live_set_aside".into()), ("auth".into(), "tail_missing".into())]
        ),
        "The sensor on host1 reports 2 sources that are not working: journal (the live system journal file was set aside after failed re-checks), auth (tail_missing). [agent_source_failing 2]"
    );
}

/// The network sensor's status record (spud-netsensor 3d8e3e3) as `[feeds.netsensor]` shows it:
/// blind, faulted or dead is told on the second check in a row, in plain words; running, quiet or
/// degraded, and no status record at all, are not.
#[test]
fn a_blind_faulted_or_dead_network_sensor_is_told_on_the_second_check() {
    let with = |status: Value| {
        let mut h = healthy();
        h["feeds"] = json!({"netsensor": {"state": "following", "sensor_status": status}});
        h
    };
    for quiet in [json!({"present": false}), json!({"present": true, "state": "quiet"}), json!({"present": true, "state": "degraded"})] {
        let fake = Recorder::default();
        let mut state = State::default();
        run(&mut state, &with(quiet.clone()), 1000, &fake);
        run(&mut state, &with(quiet.clone()), 1060, &fake);
        assert!(fake.0.borrow().is_empty(), "{quiet}");
    }
    for (status, code, value) in [
        (json!({"present": true, "state": "blind"}), "netsensor_blind", 1),
        (json!({"present": true, "state": "faulted"}), "netsensor_faulted", 1),
        (json!({"present": true, "state": "dead", "age_seconds": 900}), "netsensor_dead", 900),
    ] {
        let fake = Recorder::default();
        let mut state = State::default();
        let mut h = with(status.clone());
        run(&mut state, &h, 1000, &fake);
        assert!(fake.0.borrow().is_empty(), "one check is not enough: {status}");
        h["generated_at"] = json!(1060.0);
        run(&mut state, &h, 1060, &fake);
        assert_eq!(fake.0.borrow().len(), 1, "{status}");
        assert_eq!(fake.0.borrow()[0].body, describe(code, value).as_bytes());
    }
    assert_eq!(
        describe("netsensor_dead", 900),
        "The network sensor has not written its status for 15 minutes: it is gone or stuck. [netsensor_dead 900]"
    );
}

/// [`run`] on a record written just now.
fn run_now(state: &mut State, h: &Value, now: u64, fake: &Recorder) {
    let mut h = h.clone();
    h["generated_at"] = json!(now);
    run(state, &h, now, fake);
}

/// A stand-back for host pressure that overlaps a backup (it runs, or finished within fifteen
/// minutes) and has lasted at most twenty minutes is not messaged; without a backup, or longer,
/// it is, as before.
#[test]
fn a_stand_back_while_the_backup_runs_is_not_messaged_unless_it_lasts() {
    let paused = |since: u64, backup: Value| {
        let mut h = healthy();
        h["pressure"] = json!({"enabled": true, "paused_now": true, "paused_since": since});
        h["backup"] = backup;
        h
    };
    let running = json!({"known": true, "running": true, "finished_seconds_ago": 86_000});
    // The backup runs: two checks, ten minutes in, nothing sent.
    let (fake, mut state) = (Recorder::default(), State::default());
    run_now(&mut state, &paused(1000, running.clone()), 1300, &fake);
    run_now(&mut state, &paused(1000, running.clone()), 1600, &fake);
    assert!(fake.0.borrow().is_empty());
    // Past the bound it is sent.
    run_now(&mut state, &paused(1000, running.clone()), 1000 + spudd::watch_health::BACKUP_STAND_BACK_SECONDS + 1, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("pressure_pause", 1).as_bytes());
    // Just finished counts as running.
    let (fake, mut state) = (Recorder::default(), State::default());
    let finished = json!({"known": true, "running": false, "finished_seconds_ago": 120});
    run_now(&mut state, &paused(1000, finished.clone()), 1300, &fake);
    run_now(&mut state, &paused(1000, finished), 1400, &fake);
    assert!(fake.0.borrow().is_empty());
    // No backup known, or none near: messaged as before.
    for backup in [json!({"known": false}), json!({"known": true, "running": false, "finished_seconds_ago": 7200}), Value::Null] {
        let (fake, mut state) = (Recorder::default(), State::default());
        run_now(&mut state, &paused(1000, backup.clone()), 1300, &fake);
        run_now(&mut state, &paused(1000, backup.clone()), 1400, &fake);
        assert_eq!(fake.0.borrow().len(), 1, "{backup}");
    }
    // A manager that does not say when the pause began: messaged as before.
    let (fake, mut state) = (Recorder::default(), State::default());
    let mut h = healthy();
    h["pressure"] = json!({"enabled": true, "paused_now": true});
    h["backup"] = running;
    run_now(&mut state, &h, 1300, &fake);
    run_now(&mut state, &h, 1400, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
}

/// Free space under the low mark on two checks in a row is messaged; a warning is not.
#[test]
fn disk_space_under_the_low_mark_on_two_checks_is_messaged() {
    let with = |state: &str, free: f64| {
        let mut h = healthy();
        h["disk"] = json!({"places": {"state": {"free_percent": 40.0, "state": "ok"},
                                      "backups": {"free_percent": free, "state": state}}});
        h
    };
    let (fake, mut state) = (Recorder::default(), State::default());
    run_now(&mut state, &with("warning", 12.0), 1000, &fake);
    run_now(&mut state, &with("warning", 12.0), 1120, &fake);
    assert!(fake.0.borrow().is_empty());
    run_now(&mut state, &with("low", 4.4), 1240, &fake);
    assert!(fake.0.borrow().is_empty(), "one check is not enough");
    run_now(&mut state, &with("low", 4.2), 1360, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("disk_low", 4).as_bytes());
    assert!(describe("disk_low", 4).starts_with("Disk space is low: 4% free"));
    // Back above it: back to normal.
    run_now(&mut state, &with("ok", 30.0), 1480, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, describe("recovered", 1).as_bytes());
}

/// Something high or critical waiting to be stored is sent at once; anything else once it has
/// waited past the bound.
#[test]
fn an_input_waiting_is_told_at_once_when_urgent_and_after_the_bound_otherwise() {
    let with = |seconds: u64, level: &str| {
        let mut h = healthy();
        h["input_waiting"] = json!({"main": {"waiting": false, "seconds": null, "highest_level": null},
                                    "flow": {"waiting": true, "seconds": seconds, "highest_level": level}});
        h
    };
    let (fake, mut state) = (Recorder::default(), State::default());
    run_now(&mut state, &with(600, "medium"), 1000, &fake);
    assert!(fake.0.borrow().is_empty());
    run_now(&mut state, &with(1900, "medium"), 1120, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("input_waiting", 1900).as_bytes());
    let (fake, mut state) = (Recorder::default(), State::default());
    run_now(&mut state, &with(30, "critical"), 1000, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("urgent_waiting", 30).as_bytes());
    // Nothing waits any more: back to normal.
    let mut quiet = healthy();
    quiet["input_waiting"] = json!({"flow": {"waiting": false}});
    run_now(&mut state, &quiet, 1120, &fake);
    assert_eq!(fake.0.borrow()[1].body, describe("recovered", 1).as_bytes());
}

#[test]
fn outbox_growth_uses_comparable_real_snapshots() {
    let fake = Recorder::default();
    let mut state = State::default();
    let mut h = healthy();
    run(&mut state, &h, 1000, &fake); // Older health without outbox fields.
    h["started_at"] = json!(999.25);
    for (mode, held, failed) in [("none", 1, 2), ("none", 3, 4), ("shadow_notify", 5, 6)] {
        h["publication"] = json!(mode);
        h["notifications"] = json!({"by_state":{"held_stale":held,"failed":failed}});
        run(&mut state, &h, 1000, &fake);
    }
    h["started_at"] = json!(999.75); // Even a restart in the same whole second rebases.
    h["notifications"]["by_state"] = json!({"held_stale":15,"failed":16});
    run(&mut state, &h, 1000, &fake);
    h["notifications"]["failed"] = json!(123); // Attempt counter, not terminal rows.
    h["notifications"]["by_state"] = json!({"held_stale":12}); // Shrink; missing group means zero.
    run(&mut state, &h, 1000, &fake);
    assert!(fake.0.borrow().is_empty());

    state = spudd::watch_health::decode_state(&spudd::watch_health::encode_state(&state).unwrap()).unwrap();
    h["notifications"]["by_state"] = json!({"held_stale":14,"failed":1});
    run(&mut state, &h, 1000, &fake);
    let messages = fake.0.borrow();
    assert_eq!(messages.len(), 1);
    let expected = format!("{}\n{}", describe("outbox_failed", 1), describe("outbox_held_stale", 2));
    assert_eq!(messages[0].body, expected.as_bytes());
}

#[test]
fn outbox_growth_respects_cooldown_across_quiet_checks_and_other_recovery() {
    let fake = Recorder::default();
    let mut state = State::default();
    let mut h = healthy();
    h["started_at"] = json!(998);
    h["publication"] = json!("shadow_notify");
    let samples = [(1000, 0, 0), (1001, 1, 0), (1002, 1, 0), (1003, 2, 80),
                   (1004, 2, 0), (1005, 3, 0), (22601, 4, 0)];
    for (now, failed, hot) in samples {
        h["generated_at"] = json!(now);
        h["hot_cases"]["pending"] = json!(hot);
        h["notifications"] = json!({"by_state":{"failed":failed}});
        run(&mut state, &h, now, &fake);
    }
    let bodies: Vec<_> = fake.0.borrow().iter().map(|m| String::from_utf8(m.body.clone()).unwrap()).collect();
    assert_eq!(
        bodies,
        [describe("outbox_failed", 1), describe("hot_cases", 80), describe("recovered", 1), describe("outbox_failed", 1)]
    );
}

#[test]
fn emergency_route_persists_evidence_and_filters_before_publication() {
    use spudd::watch_health::{load_state, run_routed};
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = config();
    config.state_file = dir.path().join("state.json");
    config.daily_digest_hour = Some(0);
    let path = dir.path().join("health.json");
    let fake = Recorder::default();
    let run = |now, h: Option<Value>, emergency| {
        if let Some(h) = h {
            fs::write(&path, h.to_string()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        } else if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        let mut state = load_state(&config.state_file).unwrap();
        run_routed(&config, &mut state, &path, now, &fake, emergency).unwrap();
    };
    let mut pressure = healthy();
    pressure["cold"]["sealed_parts"] = json!(99);
    run(1000, Some(pressure.clone()), true);
    run(1120, None, true);
    run(1240, Some({ let mut h = healthy(); h["generated_at"] = json!(1240); h }), true);
    run(1360, None, true);
    // An unobserved interval cannot qualify a loss.
    for now in [2100, 2220, 2340, 2460, 2580] {
        run(now, Some(pressure.clone()), true);
    }
    assert!(fake.0.borrow().is_empty());
    run(2700, Some(pressure.clone()), true);
    run(2820, None, true);
    let mut fresh = healthy();
    fresh["generated_at"] = json!(2940);
    run(2940, Some(fresh.clone()), true);
    assert_eq!(fake.0.borrow().len(), 1);
    let msg = fake.0.borrow()[0].body.clone();
    assert_eq!(msg, b"The checker has had no usable current manager health for 10 minutes. Check the manager. [manager_health_unavailable]");
    for now in [3060, 3180, 3300, 3420, 3540, 3660] {
        run(now, None, true);
    }
    assert_eq!(fake.0.borrow().len(), 2);
    for now in [3780, 3900, 4020, 4140] {
        let mut restarting = pressure.clone();
        restarting["generated_at"] = json!(now);
        restarting["started_at"] = json!(now - 1);
        run(now, Some(restarting), true);
    }
    assert_eq!(fake.0.borrow().len(), 3);
    let restart = String::from_utf8(fake.0.borrow()[2].body.clone()).unwrap();
    assert!(restart.contains("[restarting 3]") && !restart.contains("sealed_parts"));
    fresh["generated_at"] = json!(4260);
    run(4260, Some(fresh), false);
    assert!(fake.0.borrow().iter().any(|m| m.title == spudd::brief_digest::DIGEST_TITLE));
}

fn check_backlog_route(config: &Config, now: u64, waiting: u64, emergency_only: bool, fake: &Recorder) -> OldCheckerState {
    use spudd::watch_health::{load_state, run_routed};

    let health = config.state_file.with_file_name("health.json");
    spud_store::fs::write_private_file_atomic(&health, &serde_json::to_vec(&decision_backlog("on", now, waiting)).unwrap())
        .unwrap();
    let mut state = load_state(&config.state_file).unwrap();
    run_routed(config, &mut state, &health, now, fake, emergency_only).unwrap();
    spud_proto::from_slice(&std::fs::read(&config.state_file).unwrap(), &spud_proto::strict::Limits::MANIFEST).unwrap()
}

#[test]
fn an_emergency_route_keeps_an_active_backlog_local() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = config();
    config.state_file = dir.path().join("state.json");
    let fake = Recorder::default();

    check_backlog_route(&config, 1000, 200_000, true, &fake);
    check_backlog_route(&config, 2800, 200_600, true, &fake);
    let saved = check_backlog_route(&config, 2860, 199_950, true, &fake);
    assert!(fake.0.borrow().is_empty());
    assert_eq!(saved.sent["@agent_backlog_since"], 2860);
    assert_eq!(saved.sent["@agent_backlog_undecided"], 199_950);
    assert_eq!(saved.sent["@agent_backlog_floor_since"], 1000);
    assert_eq!(saved.sent["@agent_backlog_active"], 199_950);
    assert!(!saved.sent.contains_key("agent_decisions_behind"));

    // The first ordinary check can clear a backlog that never went to the phone.
    let cleared = check_backlog_route(&config, 2920, 1_999, false, &fake);
    assert!(fake.0.borrow().is_empty());
    assert!(cleared.sent.is_empty());
}

#[test]
fn an_active_agent_backlog_survives_return_to_the_normal_route() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = config();
    config.state_file = dir.path().join("state.json");
    let fake = Recorder::default();

    check_backlog_route(&config, 1000, 200_000, true, &fake);
    check_backlog_route(&config, 2800, 200_600, true, &fake);
    assert!(fake.0.borrow().is_empty());

    let saved = check_backlog_route(&config, 2860, 199_950, false, &fake);
    assert_eq!(saved.sent["agent_decisions_behind"], 2860);
    assert_eq!(fake.0.borrow().len(), 1);
    assert_eq!(fake.0.borrow()[0].body, describe("agent_decisions_behind", 199_950).as_bytes());

    // A backlog that was sent can still recover after another emergency-only check.
    check_backlog_route(&config, 2920, 199_900, true, &fake);
    assert_eq!(fake.0.borrow().len(), 1);
    check_backlog_route(&config, 2980, 1_999, false, &fake);
    check_backlog_route(&config, 3040, 1_999, false, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, b"Back to normal. [recovered]");
}

fn backlog_route_config() -> (tempfile::TempDir, Config) {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let mut config = config();
    config.state_file = dir.path().join("state.json");
    (dir, config)
}

#[test]
fn a_reported_backlog_cleared_during_emergency_recovers_once_in_ordinary_mode() {
    let (_dir, config) = backlog_route_config();
    let fake = Recorder::default();
    check_backlog_route(&config, 1000, 200_000, false, &fake);
    check_backlog_route(&config, 2800, 200_600, false, &fake);
    assert_eq!(fake.0.borrow().len(), 1);

    for now in [2860, 2920] {
        let saved = check_backlog_route(&config, now, 1_999, true, &fake);
        assert_eq!(fake.0.borrow().len(), 1, "the emergency route stays silent at {now}");
        assert!(saved.troubled, "the announced alarm still owes a recovery at {now}");
        assert_eq!(saved.sent["agent_decisions_behind"], 2800);
        assert!(!saved.sent.contains_key("@agent_backlog_active"));
    }
    let saved = check_backlog_route(&config, 2980, 1_999, false, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, b"Back to normal. [recovered]");
    assert!(saved.sent.is_empty(), "the recovery clears the send time");
    check_backlog_route(&config, 3040, 1_999, false, &fake);
    assert_eq!(fake.0.borrow().len(), 2, "only one recovery");

    // The debt is paid: a later backlog known only to the local log recovers in silence.
    check_backlog_route(&config, 3100, 200_000, true, &fake);
    let saved = check_backlog_route(&config, 4900, 200_600, true, &fake);
    assert_eq!(saved.sent["@agent_backlog_active"], 200_600);
    assert!(!saved.troubled);
    check_backlog_route(&config, 4960, 1_999, false, &fake);
    assert_eq!(fake.0.borrow().len(), 2, "no recovery for an alarm that was never sent");
}

#[test]
fn a_second_backlog_begun_in_emergency_mode_keeps_the_cooldown_and_recovers_once() {
    let (_dir, config) = backlog_route_config();
    let fake = Recorder::default();
    check_backlog_route(&config, 1000, 200_000, false, &fake);
    check_backlog_route(&config, 2800, 200_600, false, &fake);
    check_backlog_route(&config, 2860, 1_999, true, &fake);
    // A second backlog while the first alarm's recovery is still owed: never two alarms inside
    // the cooldown, and "back to normal" only when the count is below the floor.
    check_backlog_route(&config, 2920, 300_000, true, &fake);
    check_backlog_route(&config, 4720, 300_600, true, &fake);
    let repeat_at = 2800 + config.repeat_seconds;
    for now in [4780, repeat_at - 1] {
        check_backlog_route(&config, now, 300_700, false, &fake);
        assert_eq!(fake.0.borrow().len(), 1, "no recovery or early alert at {now}");
    }
    check_backlog_route(&config, repeat_at, 300_800, false, &fake);
    assert_eq!(fake.0.borrow().len(), 2);
    assert_eq!(fake.0.borrow()[1].body, describe("agent_decisions_behind", 300_800).as_bytes());
    check_backlog_route(&config, repeat_at + 60, 1_999, false, &fake);
    assert_eq!(fake.0.borrow().len(), 3);
    assert_eq!(fake.0.borrow()[2].body, b"Back to normal. [recovered]");
}

#[test]
fn a_backlog_alarm_the_sender_refuses_owes_no_recovery() {
    use spudd::watch_health::{load_state, run_routed};

    let refuses = |_: &OutgoingMessage| PublishOutcome::Failed { code: "synthetic_refusal" };
    let (_dir, config) = backlog_route_config();
    let fake = Recorder::default();
    check_backlog_route(&config, 1000, 200_000, false, &fake);
    let health = config.state_file.with_file_name("health.json");
    let sample = serde_json::to_vec(&decision_backlog("on", 2800, 200_600)).unwrap();
    spud_store::fs::write_private_file_atomic(&health, &sample).unwrap();
    let mut state = load_state(&config.state_file).unwrap();
    assert!(run_routed(&config, &mut state, &health, 2800, &refuses, false).is_err());
    check_backlog_route(&config, 2860, 1_999, false, &fake);
    assert!(fake.0.borrow().is_empty(), "no recovery for a refused alarm");
}
