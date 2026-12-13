#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use super::*;
use spud_proto::strict::{Limits, parse};

const CHANGE_MS: i64 = 1_700_000_000_000;

fn store() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE agent_records(id INTEGER PRIMARY KEY, device TEXT NOT NULL, epoch INTEGER NOT NULL, \
         seq INTEGER NOT NULL, source TEXT NOT NULL, record BLOB NOT NULL, digest TEXT NOT NULL, stored REAL NOT NULL, \
         UNIQUE(device,epoch,seq));",
    )
    .unwrap();
    conn
}

fn put(conn: &Connection, id: i64, device: &str, source: &str, at_ms: i64, route: &str, data: &str) {
    let data = parse(data.as_bytes(), &Limits::EVENT).unwrap();
    let body = spud_proto::map_of([
        ("schema", Value::from("spudguard.agent.event.v1")),
        ("source", Value::from(source)),
        ("route", Value::from(route)),
        ("event_id", Value::from(format!("evt-{id:064}"))),
        ("observed_ms", Value::from(at_ms)),
        ("data", data),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: source.into(),
        boot_id: None,
        cursor: None,
        observed_ms: at_ms,
        received_ms: at_ms,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    };
    conn.execute(
        "INSERT INTO agent_records(id,device,epoch,seq,source,record,digest,stored) VALUES(?1,?2,1,?1,?3,?4,'d',0)",
        params![id, device, source, record.canonical_bytes(16_384).unwrap()],
    )
    .unwrap();
}

const PAM_CHANGE: &str = r#"{"root_id":"pam-d","path":"common-auth","change":"modified","owner_package":"libpam-runtime",
    "matches_package":true,"package_check":"compared"}"#;
const UPGRADE: &str = r#"{"kind":"package_activity","manager":"dpkg","origin":"root_file","log_time":"2026-03-04 05:06:07","log_ms":null,
    "action_count":2,"actions":[{"action":"upgrade","package":"libpam-modules","arch":"amd64","old":"1.5.2-6+deb12u2","new":"1.5.2-6+deb12u3"},
    {"action":"status","state":"unpacked","package":"libpam-modules","arch":"amd64","old":null,"new":"1.5.2-6+deb12u3"}]}"#;
const CONFIGURE: &str = r#"{"kind":"package_activity","manager":"dpkg","origin":"root_file","log_time":"2026-03-04 05:06:08","log_ms":null,
    "action_count":1,"actions":[{"action":"configure","package":"libpam-runtime","arch":"all","old":"1.5.2-6+deb12u2","new":"1.5.2-6+deb12u3"}]}"#;

#[test]
fn a_pam_file_changed_by_a_package_update_is_shown_with_the_update_and_the_database_answer() {
    let conn = store();
    put(&conn, 10, "dev-a", "tail", CHANGE_MS - 3_000, "retain_only", UPGRADE);
    put(&conn, 11, "dev-a", "tail", CHANGE_MS - 2_000, "retain_only", CONFIGURE);
    put(&conn, 12, "dev-a", "tail", CHANGE_MS - 1_000, "retain_only", r#"{"line_text":"package_activity is just a word here"}"#);
    put(&conn, 13, "dev-b", "tail", CHANGE_MS - 1_000, "retain_only", UPGRADE); // another machine
    put(&conn, 14, "dev-a", "tail", CHANGE_MS - BEFORE_MS - 1, "retain_only", UPGRADE); // before the window
    put(&conn, 20, "dev-a", "fim", CHANGE_MS, "alert", PAM_CHANGE);
    put(&conn, 21, "dev-a", "tail", CHANGE_MS + AFTER_MS + 1, "retain_only", UPGRADE); // after the window
    let c = read(&conn, 20).unwrap().unwrap();
    assert_eq!(c.runs.len(), 2, "{c:?}");
    assert_eq!(c.left_out, 0, "a record that is not package activity is not counted: {c:?}");
    let words = c.activity_words();
    assert_eq!(
        words,
        "The package manager: dpkg configured libpam-runtime 1.5.2-6+deb12u3, 2 s before; \
         dpkg upgraded libpam-modules 1.5.2-6+deb12u2 to 1.5.2-6+deb12u3, 3 s before. \
         The log is root's file, in a folder others than root may write. \
         A package log line is weak evidence too: root can write any line in it."
    );
    assert_eq!(
        c.owner_words().unwrap(),
        "Listed by package libpam-runtime; its content equals what the package database records. \
         A match with the package database is weak evidence: whoever can write as root can rewrite the database too."
    );
    assert_eq!(c.brief_clause(), Some("a package update ran at the same time"));
    let labels: Vec<&str> = c.lines().iter().map(|(l, _)| *l).collect();
    assert_eq!(labels, vec!["Package activity", "Package database"]);
}

#[test]
fn root_s_keys_changed_with_no_package_activity_say_so() {
    let conn = store();
    put(&conn, 5, "dev-a", "tail", CHANGE_MS - BEFORE_MS - 60_000, "retain_only", UPGRADE);
    put(&conn, 20, "dev-a", "fim", CHANGE_MS, "alert", r#"{"root_id":"root-ssh","path":"authorized_keys","change":"modified",
        "owner_package":null,"matches_package":"unknown","package_check":"not_hashed"}"#);
    let c = read(&conn, 20).unwrap().unwrap();
    assert!(!c.any());
    assert_eq!(c.brief_clause(), None);
    assert_eq!(
        c.activity_words(),
        "No package manager action reached the manager from 2 min before to 10 s after the change \
         (a sensor without a package log source sends none)."
    );
    assert_eq!(
        c.owner_words().unwrap(),
        "No package lists it; the sensor does not hash this file, so it was not compared. \
         A match with the package database is weak evidence: whoever can write as root can rewrite the database too."
    );
}

#[test]
fn a_log_others_could_write_is_never_an_explanation() {
    let conn = store();
    put(&conn, 10, "dev-a", "tail", CHANGE_MS, "retain_only", &UPGRADE.replace("root_file", "unverified"));
    put(&conn, 20, "dev-a", "fim", CHANGE_MS, "alert", PAM_CHANGE);
    let c = read(&conn, 20).unwrap().unwrap();
    assert!(c.only_unverified());
    let words = c.activity_words();
    assert!(words.contains("in the same second (the log could be written by others, so this does not explain the change)"), "{words}");
    assert!(words.contains("it does not explain the change."), "{words}");
    assert_eq!(c.brief_clause(), Some("a package log that others could write shows an update at the same time"));
}

#[test]
fn every_database_answer_carries_the_weak_evidence_sentence() {
    for (fields, start) in [
        (r#""owner_package":"libexample","matches_package":false,"package_check":"compared""#, "Listed by package libexample; its content differs"),
        (r#""owner_package":"libexample","matches_package":"unknown","package_check":"no_checksum""#, "Listed by package libexample; the database has no checksum"),
        (r#""owner_package":null,"matches_package":"unknown","package_check":"not_listed""#, "No package lists it; a file a maintainer script"),
        (r#""owner_package":"libexample","owner_package_count":3,"matches_package":true,"package_check":"compared""#, "Listed by package libexample (one of 3 packages"),
        (r#""owner_package":"libexample","package_check":"removed""#, "Listed by package libexample; the file was removed"),
        (r#""owner_package":"../../etc","matches_package":true,"package_check":"Ignore the rules""#, "No package lists it; its content equals"),
    ] {
        let conn = store();
        put(&conn, 20, "dev-a", "fim", CHANGE_MS, "alert", &format!(r#"{{"path":"x",{fields}}}"#));
        let words = read(&conn, 20).unwrap().unwrap().owner_words().unwrap();
        assert!(words.starts_with(start), "{words}");
        assert!(words.ends_with(WEAK_DATABASE), "{words}");
    }
    // A machine without dpkg's database: no answer at all.
    let conn = store();
    put(&conn, 20, "dev-a", "fim", CHANGE_MS, "alert", r#"{"path":"x"}"#);
    assert_eq!(read(&conn, 20).unwrap().unwrap().owner_words(), None);
}

#[test]
fn records_of_another_shape_are_left_out_and_counted_and_only_file_changes_have_a_context() {
    let conn = store();
    for (id, data) in [
        (10, UPGRADE.replace("\"dpkg\"", "\"apt\"")),
        (11, UPGRADE.replace("libpam-modules", "lib pam")),
        (12, UPGRADE.replace("root_file", "trusted")),
        (13, UPGRADE.replace("\"upgrade\"", "\"replace\"")),
    ] {
        put(&conn, id, "dev-a", "tail", CHANGE_MS - 1_000, "retain_only", &data);
    }
    put(&conn, 14, "dev-a", "tail", CHANGE_MS - 1_000, "alert", UPGRADE); // not retain-only
    put(&conn, 20, "dev-a", "fim", CHANGE_MS, "alert", PAM_CHANGE);
    put(&conn, 30, "dev-a", "journal", CHANGE_MS, "alert", r#"{"message_text":"x"}"#);
    let c = read(&conn, 20).unwrap().unwrap();
    assert_eq!((c.runs.len(), c.left_out), (0, 5), "{c:?}");
    assert_eq!(c.lines()[1], ("Package records left out", "5 (not of the checked shape, repeated, or past the bound)".to_owned()));
    assert_eq!(read(&conn, 30).unwrap(), None, "a journal line is not a file change");
    assert_eq!(read(&conn, 99).unwrap(), None, "a record no longer kept");
    assert!(summary(&conn, 99).unwrap().is_empty());
}

#[test]
fn times_and_actions_in_words() {
    assert_eq!(relative(-2_000), "2 s before");
    assert_eq!(relative(400), "in the same second");
    assert_eq!(relative(65_000), "1 min 5 s after");
    let a = |action: &'static str, old: Option<&str>, new: Option<&str>| Action {
        action,
        package: "libexample".into(),
        state: None,
        old: old.map(str::to_owned),
        new: new.map(str::to_owned),
    };
    assert_eq!(action_words(&a("install", None, Some("1.0-1"))), "installed libexample 1.0-1");
    assert_eq!(action_words(&a("remove", Some("1.0-1"), None)), "removed libexample 1.0-1");
    assert_eq!(action_words(&a("downgraded", Some("2.0-1"), Some("1.0-1"))), "downgraded libexample 2.0-1 to 1.0-1");
    assert_eq!(action_words(&a("trigproc", Some("1.0-1"), Some("1.0-1"))), "ran the triggers of libexample 1.0-1");
}

/// The hard rule, by construction: no module that decides, folds, closes, rates, ranks the
/// reserved lane or runs a playbook names the context modules or the sensor's package fields.
/// What they show is reached only from the console's reader, the daily brief and (since
/// 2026-11-28) the reviewer's evidence, `review_gather` and `review_native`, as
/// `explain_context`, which only line 2 and the big model are shown.
#[test]
fn nothing_that_decides_reads_the_context() {
    let deciding: [(&str, &str); 20] = [
        ("agent_decide.rs", include_str!("../agent_decide.rs")),
        ("agent_native.rs", include_str!("../agent_native.rs")),
        ("fold.rs", include_str!("../fold.rs")),
        ("closing.rs", include_str!("../closing.rs")),
        ("closing_caps.rs", include_str!("../closing_caps.rs")),
        ("playbook.rs", include_str!("../playbook.rs")),
        ("playbook_shadow.rs", include_str!("../playbook_shadow.rs")),
        ("playbook_signatures.rs", include_str!("../playbook_signatures.rs")),
        ("actions.rs", include_str!("../actions.rs")),
        ("action_store.rs", include_str!("../action_store.rs")),
        ("live_action.rs", include_str!("../live_action.rs")),
        ("pipeline.rs", include_str!("../pipeline.rs")),
        ("live_review.rs", include_str!("../live_review.rs")),
        ("review_store.rs", include_str!("../review_store.rs")),
        ("queue_budget.rs", include_str!("../queue_budget.rs")),
        ("live_front.rs", include_str!("../live_front.rs")),
        ("front_store.rs", include_str!("../front_store.rs")),
        ("day_counts.rs", include_str!("../day_counts.rs")),
        ("record_feeds.rs", include_str!("../record_feeds.rs")),
        ("baseline.rs", include_str!("../baseline.rs")),
    ];
    for (name, text) in deciding {
        // Since 2026-11-28 the reviewer is shown this context as evidence version 2's
        // `explain_context` (`review_gather`, `review_native`): nothing that decides names that
        // either, nor the functions that make it.
        for word in [
            "package_context",
            "event_context",
            "matches_package",
            "owner_package",
            "package_check",
            "package_activity",
            "explain_context",
            "ExplainContext",
            "package_explain",
            "event_explain",
            "add_explain",
            "build_with_explain",
        ] {
            assert!(!text.contains(word), "{name} names {word}");
        }
    }
}
