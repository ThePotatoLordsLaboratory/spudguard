#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use super::*;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

const T: i64 = 1_767_225_600;

fn event(n: u64) -> String {
    format!("evt-{n:064x}")
}

fn audit_line(n: u64, time: i64, state: &str, user: Option<&str>, action: Option<&str>) -> String {
    let ok = state == "ok";
    let id = ec::audit_context_id("store-a", &event(n));
    serde_json::json!({
        "schema": ec::TRUENAS_AUDIT_CONTEXT_SCHEMA, "id": id, "server": "store-a", "service": "SYSTEM",
        "event_id": event(n), "audit_id": "00000000-0000-4000-8000-0000000000a1", "time": time, "success": true,
        "state": state, "select": if ok { serde_json::json!("detail") } else { serde_json::Value::Null },
        "username": if ok { serde_json::json!(user) } else { serde_json::Value::Null },
        "user_id": if ok && user == Some("root") { serde_json::json!(0) } else { serde_json::Value::Null },
        "action": if ok { serde_json::json!(action) } else { serde_json::Value::Null },
        "action_note": if ok && action.is_some() { serde_json::json!("arguments_dropped") } else { serde_json::Value::Null },
        "session": if ok { serde_json::json!("3") } else { serde_json::Value::Null },
        "address": if ok { serde_json::json!("192.0.2.10") } else { serde_json::Value::Null },
    })
    .to_string()
}

fn gateway_line(n: u64, class: &str, direction: Option<&str>, reason: Option<&str>, title: Option<&str>) -> String {
    serde_json::json!({
        "schema": ec::GATEWAY_EVENT_CONTEXT_SCHEMA, "id": ec::gateway_context_id(&event(n)), "event_id": event(n),
        "class": class, "direction": direction, "direction_reason": reason, "class_title": title,
        "extension_keys": if title.is_some() { serde_json::json!(["src"]) } else { serde_json::Value::Null },
    })
    .to_string()
}

fn privdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn config(audit: Option<&Path>, gateway: Option<&Path>) -> crate::feeds::Config {
    let input = |p: &Path| RecordInput {
        path: p.to_owned(),
        stale_after_seconds: None,
        new_path_start: None,
        promote_high_impact_to_cases: false,
    };
    crate::feeds::Config {
        truenas_audit_context: audit.map(input),
        gateway_context: gateway.map(input),
        ..crate::feeds::Config::default()
    }
}

fn append(path: &Path, lines: &[String]) {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for line in lines {
        f.write_all(line.as_bytes()).unwrap();
        f.write_all(b"\n").unwrap();
    }
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_secs_f64(seconds as f64).unwrap()
}

fn store_conn(state: &Path) -> Connection {
    Connection::open(state.join(STORE)).unwrap()
}

#[test]
fn without_either_section_nothing_is_opened_or_made() {
    let dir = privdir();
    assert!(EventContext::open(&config(None, None), dir.path(), at(T)).unwrap().is_none());
    assert!(!dir.path().join(STORE).exists());
    assert!(!dir.path().join("follow.sqlite").exists());
}

#[test]
fn records_are_checked_kept_newest_per_event_and_counted_once() {
    let dir = privdir();
    let files = privdir();
    let audit = files.path().join("truenas-audit-context.jsonl");
    let gateway = files.path().join("unifi-context.jsonl");
    let mut ctx = EventContext::open(&config(Some(&audit), Some(&gateway)), dir.path(), at(T)).unwrap().unwrap();
    // Absent files: waiting, no fault.
    ctx.poll(at(T));
    let mut health = serde_json::Map::new();
    ctx.health(at(T), &mut health).unwrap();
    assert_eq!(health["truenas_audit_context"]["state"], "waiting_for_file");
    assert_eq!(health["gateway_context"]["last_error"], serde_json::Value::Null);
    append(
        &audit,
        &[
            audit_line(1, T, "ok", Some("root"), Some("/usr/sbin/example-task")),
            audit_line(2, T + 1, "not_found", None, None),
            // The same record again (the receiver wrote it again after a crash).
            audit_line(1, T, "ok", Some("root"), Some("/usr/sbin/example-task")),
            // Its id does not match: refused by the receiver's own checker.
            audit_line(3, T, "ok", Some("root"), None).replace("store-a", "store-b"),
            "not json".to_owned(),
        ],
    );
    append(
        &gateway,
        &[
            gateway_line(10, "203", Some("reply_like"), Some("well_known_service_port"), None),
            gateway_line(11, "203", Some("not_reply_like"), Some("destination_port_low"), None),
            gateway_line(12, "412", None, None, Some("Example Unnamed Event")),
        ],
    );
    ctx.poll(at(T + 60));
    let mut health = serde_json::Map::new();
    ctx.health(at(T + 60), &mut health).unwrap();
    let a = &health["truenas_audit_context"];
    assert_eq!(
        (a["state"].as_str(), a["accepted"].as_u64(), a["repeated"].as_u64()),
        (Some("following"), Some(2), Some(1)),
        "{a}"
    );
    assert_eq!(a["rejected"], serde_json::json!({"record_id_mismatch": 1, "record_json_invalid": 1}), "{a}");
    assert_eq!(health["gateway_context"]["accepted"], 3);
    let store = ctx.store_health();
    assert_eq!(store["rows"], serde_json::json!({"audit": 2, "gateway": 3}), "{store}");
    // Read back by the console and the brief.
    let conn = store_conn(dir.path());
    let who = lines_for(&conn, &event(1)).unwrap();
    assert_eq!(
        who[0],
        ("Who", "account root (user id 0) ran /usr/sbin/example-task (its arguments are not kept), from 192.0.2.10, session 3. \
                 From the storage server's own audit row: data from the device.".to_owned())
    );
    assert_eq!(
        lines_for(&conn, &event(2)).unwrap(),
        vec![("Who", "Not known: the server returned no such row.".to_owned())]
    );
    let reply = lines_for(&conn, &event(10)).unwrap();
    assert!(
        reply[0].1.starts_with(
            "Looks like a late reply between two of our own machines (its source port is a well-known service port)."
        ),
        "{reply:?}"
    );
    assert_eq!(
        lines_for(&conn, &event(11)).unwrap()[0].1,
        "Not shaped like a late reply (its destination port is a service port)."
    );
    assert_eq!(
        lines_for(&conn, &event(12)).unwrap(),
        vec![(
            "Gateway title",
            "The gateway's own title for this class: Example Unnamed Event (device text).".to_owned()
        )]
    );
    assert!(lines_for(&conn, &event(99)).unwrap().is_empty());
    let day = T.div_euclid(86_400);
    let counts = day_counts(&conn, day).unwrap().unwrap();
    assert_eq!((counts["blocks"].as_i64(), counts["reply_like"].as_i64()), (Some(2), Some(1)), "{counts}");
    assert_eq!(counts["audit_records"], 2, "a record read again is counted once: {counts}");
    assert_eq!(counts["by_reason"], serde_json::json!({"destination_port_low": 1, "well_known_service_port": 1}));
    // A restart reads on from where it was: nothing twice.
    drop(ctx);
    let mut again =
        EventContext::open(&config(Some(&audit), Some(&gateway)), dir.path(), at(T + 120)).unwrap().unwrap();
    again.poll(at(T + 120));
    assert_eq!(day_counts(&conn, day).unwrap().unwrap()["blocks"], 2);
}

#[test]
fn the_store_keeps_at_most_its_bound_the_oldest_going_first() {
    let dir = privdir();
    let mut store = Store::open(dir.path(), T as f64).unwrap();
    let make = |n: u64| {
        Checked::Gateway(
            ec::check_gateway_context(
                gateway_line(n, "203", Some("reply_like"), Some("site_service_port"), None).as_bytes(),
            )
            .unwrap(),
        )
    };
    let first: Vec<Checked> = (0..5).map(make).collect();
    store.keep(Kind::Gateway, &first, T as f64).unwrap();
    let rest: Vec<Checked> = (5..(MAX_ROWS_PER_KIND as u64 + 5)).map(make).collect();
    store.keep(Kind::Gateway, &rest, (T + 1) as f64).unwrap();
    let summary = store.summary().unwrap();
    assert_eq!(summary["rows"]["gateway"], MAX_ROWS_PER_KIND, "{summary}");
    assert_eq!(summary["pruned"]["gateway"], 5);
    let conn = store_conn(dir.path());
    assert!(kept(&conn, &event(0)).unwrap().is_none(), "the oldest went first");
    assert!(kept(&conn, &event(5)).unwrap().is_some());
}

#[test]
fn a_steady_rhythm_is_said_simply_and_an_unsteady_one_not_at_all() {
    // Every hour for 39 hours, newest first.
    let hourly: Vec<i64> = (0..40).map(|k| T - k * 3_600).collect();
    let r = steady(&hourly).unwrap();
    assert_eq!((r.every, r.since, r.events), (3_600, 39 * 3_600, 40));
    assert_eq!(rhythm_words(&r), "the same event has come every 60 minutes for the last 39 hours (40 times)");
    // A little jitter is still steady.
    let jitter: Vec<i64> = (0..6).map(|k| T - k * 3_600 + if k % 2 == 0 { 40 } else { -40 }).collect();
    assert!(steady(&jitter).is_some());
    // A run broken further back: only the steady part counts.
    let mut broken: Vec<i64> = (0..6).map(|k| T - k * 600).collect();
    broken.push(T - 6 * 600 - 7_000);
    assert_eq!(steady(&broken).unwrap().since, 5 * 600);
    // Too few, too fast, or irregular: nothing said.
    assert!(steady(&hourly[..4]).is_none());
    assert!(steady(&(0..10).map(|k| T - k * 30).collect::<Vec<_>>()).is_none());
    assert!(steady(&[T, T - 100, T - 1_000, T - 1_100, T - 5_000, T - 5_050]).is_none());
    assert_eq!(
        rhythm_words(&Rhythm { every: 86_400, since: 10 * 86_400, events: 11 }),
        "the same event has come every day for the last 10 days (11 times)"
    );
}

#[test]
fn the_rhythm_is_of_the_same_server_account_and_program() {
    let dir = privdir();
    let files = privdir();
    let audit = files.path().join("audit.jsonl");
    let mut lines: Vec<String> = (0..12)
        .map(|k| audit_line(100 + k, T - (11 - k as i64) * 3_600, "ok", Some("root"), Some("/usr/sbin/example-task")))
        .collect();
    // Another account at other times: not of the same kind.
    lines.extend((0..12).map(|k| {
        audit_line(200 + k, T - (11 - k as i64) * 1_000 - 17, "ok", Some("alice"), Some("/usr/sbin/example-task"))
    }));
    append(&audit, &lines);
    let mut ctx = EventContext::open(&config(Some(&audit), None), dir.path(), at(T)).unwrap().unwrap();
    ctx.poll(at(T));
    let conn = store_conn(dir.path());
    let shown = lines_for(&conn, &event(111)).unwrap();
    assert_eq!(
        shown[1],
        (
            "Repeats",
            "The same event has come every 60 minutes for the last 11 hours (12 times). Shown only; it closes nothing."
                .to_owned()
        )
    );
    let words = brief_words(&conn, &event(111)).unwrap();
    assert_eq!(words[0], ("who", "account root (user id 0) ran /usr/sbin/example-task (its arguments are not kept), from 192.0.2.10, session 3".to_owned()));
    assert_eq!(words[1].0, "repeats");
    // The first of the run has nothing before it.
    assert_eq!(lines_for(&conn, &event(100)).unwrap().len(), 1);
}

#[test]
fn an_account_that_does_not_look_like_one_is_never_shown() {
    let body = serde_json::json!({"state": "ok", "username": "hunter2 correct horse", "success": false, "address": "not an address"});
    let words = who_words(&body);
    assert_eq!(
        words,
        "an account name that does not look like one (21 characters, not shown) (the call failed). From the storage server's own audit row: data from the device."
    );
    assert!(!words.contains("hunter2"));
    for state in ec::AUDIT_CONTEXT_STATES.iter().filter(|s| **s != "ok") {
        assert_ne!(state_words(state), state_words("unknown_state"), "{state}");
    }
    for reason in ec::DIRECTION_REASONS {
        assert_ne!(reason_words(reason), reason_words("new_reason"), "{reason}");
    }
}

#[test]
fn the_documented_example_parses_and_an_unknown_member_is_refused() {
    let block = crate::freshness::tests::example_block("# BEGIN event context example", "# END event context example");
    let site = crate::site::SiteConfig::from_toml_str(&format!("schema = 1\n{block}\n")).unwrap();
    let named: Vec<&str> = inputs(site.feeds()).iter().map(|(k, _)| k.input()).collect();
    assert_eq!(named, ["truenas_audit_context", "gateway_context"]);
    for bad in [
        "[feeds.truenas_audit_context]\npath = \"/x\"\nextra = 1\n",
        "[feeds.gateway_context]\npath = \"relative\"\n",
        "[feeds.gateway_context]\npath = \"/x\"\nstale_after_seconds = 10\n",
        "[feeds.truenas_audit_context]\npath = \"/x\"\nnew_path_start = \"middle\"\n",
    ] {
        assert!(crate::site::SiteConfig::from_toml_str(&format!("schema = 1\n{bad}")).is_err(), "{bad}");
    }
    // The example site (none declared): off.
    let example = crate::site::SiteConfig::from_toml_str(crate::site::testing::EXAMPLE_TOML).unwrap();
    assert!(inputs(example.feeds()).is_empty());
}
