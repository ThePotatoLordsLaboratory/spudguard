//! Quiet hours on the live path: low and medium wait for the window's end, high wakes when the
//! window says so, critical, urgent system and test notifications never wait, and without a
//! window nothing changes at all.
use super::*;
use spud_notify::outbox::{MAX_ATTEMPTS, claim_batch};

/// 2027-01-15 00:00:00 UTC.
const MIDNIGHT: i64 = 1_799_971_200;

fn at(hour: i64, minute: i64) -> f64 {
    (MIDNIGHT + hour * 3_600 + minute * 60) as f64
}

/// 22:00 to 07:00 UTC.
fn night(wake_on_high: bool) -> QuietHoursConfig {
    QuietHoursConfig { enabled: true, start_utc_minute: 22 * 60, end_utc_minute: 7 * 60, wake_on_high, wake_on_critical: true }
}

fn outbox(rows: &[(&str, &str, bool)], created: f64) -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    spud_notify::schema::initialize(&conn).unwrap();
    for (id, severity, test) in rows {
        conn.execute(
            "INSERT INTO notifications(event_id,severity,state,created,next_attempt,test_event) VALUES(?1,?2,'pending',?3,?3,?4)",
            params![id, severity, created, i64::from(*test)],
        )
        .unwrap();
    }
    conn
}

fn next_attempt(conn: &Connection, id: &str) -> f64 {
    conn.query_row("SELECT next_attempt FROM notifications WHERE event_id=?1", [id], |r| r.get(0)).unwrap()
}

fn row(conn: &Connection, id: &str) -> (String, i64) {
    conn.query_row("SELECT state,attempts FROM notifications WHERE event_id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
}

#[test]
fn low_and_medium_wait_for_the_end_of_the_window_and_are_not_dropped() {
    let now = at(23, 30);
    let mut conn = outbox(&[("low-1", "low", false), ("medium-1", "medium", false)], now);
    let mut gate = QuietGate::new(Some(night(true)));
    assert_eq!(gate.hold_due(&mut conn, now).unwrap(), 2);
    let release = at(24 + 7, 0);
    for id in ["low-1", "medium-1"] {
        assert_eq!(next_attempt(&conn, id), release);
        // Same row, same state, no attempt used: nothing dropped.
        assert_eq!(row(&conn, id), ("pending".to_owned(), 0));
    }
    // Nothing is due during the window; once it ends, both go out.
    assert!(claim_batch(&mut conn, at(24 + 6, 59)).unwrap().is_none());
    let claim = claim_batch(&mut conn, release).unwrap().unwrap();
    assert_eq!(claim.members.len(), 2);
    // A second pass holds nothing more: they are no longer due.
    assert_eq!(gate.hold_due(&mut conn, now).unwrap(), 0);
    assert_eq!(gate.held(), 2);
    let health = gate.health(now).unwrap();
    assert_eq!(health["held"], 2);
    assert_eq!(health["source"], "notify_file");
    assert_eq!(health["release_at"], release as i64);
    assert_eq!(health["critical_never_held"], true);
}

#[test]
fn high_wakes_only_when_the_window_says_so() {
    let now = at(2, 0);
    let mut conn = outbox(&[("high-1", "high", false)], now);
    assert_eq!(QuietGate::new(Some(night(true))).hold_due(&mut conn, now).unwrap(), 0);
    assert_eq!(next_attempt(&conn, "high-1"), now);
    assert_eq!(QuietGate::new(Some(night(false))).hold_due(&mut conn, now).unwrap(), 1);
    assert_eq!(next_attempt(&conn, "high-1"), at(7, 0));
}

#[test]
fn critical_urgent_system_and_test_notifications_always_go_at_once() {
    let now = at(3, 0);
    let rows = [("critical-1", "critical", false), ("test-1", "medium", true), ("odd-1", "not-a-level", false)];
    let mut conn = outbox(&rows, now);
    // Even with high held too.
    let mut gate = QuietGate::new(Some(night(false)));
    assert_eq!(gate.hold_due(&mut conn, now).unwrap(), 0);
    for (id, ..) in rows {
        assert_eq!(next_attempt(&conn, id), now, "{id}");
    }
    let claim = claim_batch(&mut conn, now).unwrap().unwrap();
    assert_eq!(claim.members.first().unwrap().severity, "critical");
    // The decision itself, for every level and class, at every minute of a day.
    for minute in 0..1_440 {
        let t = MIDNIGHT + minute * 60;
        for cfg in [night(false), QuietHoursConfig { wake_on_critical: false, ..night(false) }] {
            assert_eq!(decide(Some(&cfg), t, Severity::Critical, AlertClass::Case), QuietDecision::DeliverNow);
            for severity in [Severity::Low, Severity::Medium, Severity::High, Severity::Critical] {
                assert_eq!(decide(Some(&cfg), t, severity, AlertClass::UrgentSystem), QuietDecision::DeliverNow);
            }
        }
    }
    for code in URGENT_SYSTEM_CODES {
        assert_eq!(AlertClass::of_code(code), AlertClass::UrgentSystem, "{code}");
        assert_eq!(decide(Some(&night(false)), at(3, 0) as i64, Severity::Low, AlertClass::of_code(code)), QuietDecision::DeliverNow);
    }
    assert_eq!(AlertClass::of_code("case"), AlertClass::Case);
}

#[test]
fn without_a_window_nothing_changes() {
    let now = at(23, 30);
    let rows = [("low-1", "low", false), ("medium-1", "medium", false), ("high-1", "high", false)];
    let mut conn = outbox(&rows, now);
    let before: Vec<f64> = rows.iter().map(|(id, ..)| next_attempt(&conn, id)).collect();
    let mut gate = QuietGate::default();
    assert_eq!(gate.hold_due(&mut conn, now).unwrap(), 0);
    // A window that is off, or does not validate, is no window either.
    let off = QuietHoursConfig { enabled: false, ..night(false) };
    let broken = QuietHoursConfig { wake_on_critical: false, ..night(false) };
    for cfg in [off, broken] {
        assert_eq!(QuietGate::new(Some(cfg)).hold_due(&mut conn, now).unwrap(), 0);
        let mut console = QuietGate::default();
        console.set_console(Some(cfg));
        assert_eq!(console.hold_due(&mut conn, now).unwrap(), 0);
    }
    let after: Vec<f64> = rows.iter().map(|(id, ..)| next_attempt(&conn, id)).collect();
    assert_eq!(before, after);
    // And the health record has no entry for it.
    assert!(gate.health(now).is_none());
    assert!(QuietGate::new(None).effective().is_none());
}

#[test]
fn the_consoles_window_takes_the_files_place_and_can_be_put_back() {
    let now = at(12, 0);
    let mut conn = outbox(&[("medium-1", "medium", false)], now);
    let mut gate = QuietGate::new(Some(night(true)));
    // Noon is outside the file's window.
    assert_eq!(gate.hold_due(&mut conn, now).unwrap(), 0);
    let noon = QuietHoursConfig { enabled: true, start_utc_minute: 11 * 60, end_utc_minute: 13 * 60, wake_on_high: true, wake_on_critical: true };
    gate.set_console(Some(noon));
    assert_eq!(gate.health(now).unwrap()["source"], "console");
    assert_eq!(gate.hold_due(&mut conn, now).unwrap(), 1);
    assert_eq!(next_attempt(&conn, "medium-1"), at(13, 0));
    gate.set_console(None);
    assert_eq!(gate.effective(), Some(&night(true)));
}

#[test]
fn a_held_notification_keeps_its_retry_budget() {
    let now = at(23, 0);
    let mut conn = outbox(&[("medium-1", "medium", false)], now);
    conn.execute("UPDATE notifications SET attempts=?1 WHERE event_id='medium-1'", [MAX_ATTEMPTS - 1]).unwrap();
    assert_eq!(QuietGate::new(Some(night(true))).hold_due(&mut conn, now).unwrap(), 1);
    assert_eq!(row(&conn, "medium-1"), ("pending".to_owned(), MAX_ATTEMPTS - 1));
    // An invalid clock holds nothing and is told.
    let mut gate = QuietGate::new(Some(night(true)));
    assert!(gate.hold_due(&mut conn, f64::NAN).is_err());
    assert_eq!(gate.health(now).unwrap()["last_error"], "invalid_notification_time");
}

/// An outbox beside the queue's `events`, each notification's event with this body.
fn outbox_with_events(rows: &[(&str, &str, &str)], created: f64) -> Connection {
    let conn = outbox(&rows.iter().map(|(id, severity, _)| (*id, *severity, false)).collect::<Vec<_>>(), created);
    conn.execute_batch(spud_core::queue::SCHEMA).unwrap();
    for (id, _, body) in rows {
        conn.execute(
            "INSERT INTO events(id,body,body_digest,priority,created,updated,state) VALUES(?1,?2,'x',0,?3,?3,'done')",
            params![id, body, created],
        )
        .unwrap();
    }
    conn
}

fn rule(signature_id: &str) -> String {
    format!(r#"{{"event_id":"x","signature_id":"{signature_id}","detector_severity":"high"}}"#)
}

#[test]
fn an_alert_about_the_defense_itself_is_never_held_even_when_high_does_not_wake() {
    let now = at(3, 0);
    let urgent = ["sg-defender-failure-v1", "80704", "80702", "80705", "506", "sg-source-loss-v1", "sg-blackbox-local-clear-v1", "sg-blackbox-loss-v1", "gw-ips-mode-change"];
    let mut rows: Vec<(String, &str, String)> = Vec::new();
    for (n, code) in urgent.iter().enumerate() {
        for severity in ["high", "medium"] {
            rows.push((format!("urgent-{severity}-{n}"), severity, rule(code)));
        }
    }
    // A rule given as a number is the same rule.
    rows.push(("urgent-number".into(), "high", r#"{"event_id":"x","signature_id":80704}"#.into()));
    // An event that is there but cannot be read: in doubt, deliver.
    rows.push(("corrupt-high".into(), "high", "{not json".into()));
    rows.push(("corrupt-medium".into(), "medium", "{\"signature_id\":".into()));
    // Ordinary cases wait.
    rows.push(("case-high".into(), "high", rule("5715")));
    rows.push(("case-medium".into(), "medium", rule("31101")));
    rows.push(("case-no-rule".into(), "high", r#"{"event_id":"x"}"#.into()));
    let borrowed: Vec<(&str, &str, &str)> = rows.iter().map(|(id, s, b)| (id.as_str(), *s, b.as_str())).collect();
    let mut conn = outbox_with_events(&borrowed, now);
    // An event already archived out of the queue is an ordinary case.
    conn.execute(
        "INSERT INTO notifications(event_id,severity,state,created,next_attempt,test_event) VALUES('archived-medium','medium','pending',?1,?1,0)",
        [now],
    )
    .unwrap();
    let mut gate = QuietGate::new(Some(night(false)));
    assert_eq!(gate.hold_due(&mut conn, now).unwrap(), 4);
    for (id, ..) in &borrowed {
        let held = id.starts_with("case-");
        assert_eq!(next_attempt(&conn, id), if held { at(7, 0) } else { now }, "{id}");
    }
    assert_eq!(next_attempt(&conn, "archived-medium"), at(7, 0));
    for code in urgent {
        assert_eq!(AlertClass::of_code(code), AlertClass::UrgentSystem, "{code}");
    }
}

#[test]
fn a_burst_of_alerts_that_are_never_held_does_not_let_routine_ones_through() {
    let now = at(2, 0);
    let mut conn = outbox(&[], now);
    // 300 due first that are never held (critical, test, high while high wakes), then 10 routine.
    for n in 0..300 {
        let (severity, test) = match n % 3 {
            0 => ("critical", 0),
            1 => ("medium", 1),
            _ => ("high", 0),
        };
        conn.execute(
            "INSERT INTO notifications(event_id,severity,state,created,next_attempt,test_event) VALUES(?1,?2,'pending',?3,?3,?4)",
            params![format!("first-{n:03}"), severity, now - 600.0 + f64::from(n), test],
        )
        .unwrap();
    }
    for n in 0..10 {
        conn.execute(
            "INSERT INTO notifications(event_id,severity,state,created,next_attempt,test_event) VALUES(?1,'medium','pending',?2,?2,0)",
            params![format!("routine-{n}"), now - 1.0],
        )
        .unwrap();
    }
    assert_eq!(QuietGate::new(Some(night(true))).hold_due(&mut conn, now).unwrap(), 10);
    for n in 0..10 {
        assert_eq!(next_attempt(&conn, &format!("routine-{n}")), at(7, 0));
    }
    let held: i64 = conn.query_row("SELECT count(*) FROM notifications WHERE next_attempt>?1", [now], |r| r.get(0)).unwrap();
    assert_eq!(held, 10);

    // Urgent ones ahead of routine ones, more than a pass reads: every routine one is held still.
    let rows: Vec<(String, &str, String)> = (0..300)
        .map(|n| (format!("a-urgent-{n:03}"), "medium", rule("sg-defender-failure-v1")))
        .chain((0..10).map(|n| (format!("b-routine-{n}"), "medium", rule("31101"))))
        .collect();
    let borrowed: Vec<(&str, &str, &str)> = rows.iter().map(|(id, s, b)| (id.as_str(), *s, b.as_str())).collect();
    let mut conn = outbox_with_events(&borrowed, now);
    assert_eq!(QuietGate::new(Some(night(true))).hold_due(&mut conn, now).unwrap(), 10);
    assert_eq!(next_attempt(&conn, "a-urgent-299"), now);
    assert_eq!(next_attempt(&conn, "b-routine-9"), at(7, 0));
}

#[test]
fn a_backlog_larger_than_a_pass_is_held_whole() {
    let now = at(23, 30);
    let ids: Vec<String> = (0..300).map(|n| format!("medium-{n:03}")).collect();
    let rows: Vec<(&str, &str, bool)> = ids.iter().map(|id| (id.as_str(), "medium", false)).collect();
    let mut conn = outbox(&rows, now);
    assert_eq!(QuietGate::new(Some(night(true))).hold_due(&mut conn, now).unwrap(), 300);
    // Nothing is left for the publisher to send now.
    assert!(claim_batch(&mut conn, now).unwrap().is_none());
    for id in &ids {
        assert_eq!(next_attempt(&conn, id), at(24 + 7, 0), "{id}");
    }
}

#[test]
fn an_event_body_that_is_json_but_no_object_is_unreadable_and_goes_at_once() {
    let now = at(3, 0);
    // Valid JSON, but no event: never read as one, never held.
    let mut rows: Vec<(String, &str, String)> = Vec::new();
    for (n, body) in ["[]", "null", "123", "\"corrupt\"", "true", "[{\"signature_id\":\"5715\"}]"].iter().enumerate() {
        for severity in ["high", "medium", "low"] {
            rows.push((format!("odd-{severity}-{n}"), severity, (*body).to_owned()));
        }
    }
    // An ordinary case beside them still waits.
    rows.push(("case-medium".into(), "medium", rule("31101")));
    let borrowed: Vec<(&str, &str, &str)> = rows.iter().map(|(id, s, b)| (id.as_str(), *s, b.as_str())).collect();
    let mut conn = outbox_with_events(&borrowed, now);
    let mut gate = QuietGate::new(Some(night(false)));
    assert_eq!(gate.hold_due(&mut conn, now).unwrap(), 1);
    for (id, ..) in &borrowed {
        let held = id.starts_with("case-");
        assert_eq!(next_attempt(&conn, id), if held { at(7, 0) } else { now }, "{id}");
    }
    assert_eq!(class_of(EVENT_UNREADABLE, None), AlertClass::UrgentSystem);
}

#[test]
fn a_sensor_that_cannot_read_its_own_lines_is_urgent_as_in_the_other_two_lists() {
    assert_eq!(URGENT_SIGNATURE_IDS.len(), 10);
    assert_eq!(AlertClass::of_code("sg-unreadable-line-v1"), AlertClass::UrgentSystem);
    let now = at(3, 0);
    let rows = [("blinded-high", "high", rule("sg-unreadable-line-v1")), ("blinded-low", "low", rule("sg-unreadable-line-v1")), ("case-low", "low", rule("5715"))];
    let borrowed: Vec<(&str, &str, &str)> = rows.iter().map(|(id, s, b)| (*id, *s, b.as_str())).collect();
    let mut conn = outbox_with_events(&borrowed, now);
    let mut gate = QuietGate::new(Some(night(false)));
    assert_eq!(gate.hold_due(&mut conn, now).unwrap(), 1);
    assert_eq!((next_attempt(&conn, "blinded-high"), next_attempt(&conn, "blinded-low")), (now, now));
    assert_eq!(next_attempt(&conn, "case-low"), at(7, 0));
    assert_eq!(decide(Some(&night(false)), now as i64, Severity::Low, AlertClass::of_code("sg-unreadable-line-v1")), QuietDecision::DeliverNow);
}
