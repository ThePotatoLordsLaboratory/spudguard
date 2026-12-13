use super::*;
use std::os::unix::fs::PermissionsExt;

const CASE_A: &str = "evt-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CASE_B: &str = "evt-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn check(case: &str, answer: &str, wrong: Option<&str>, reason: &str) -> NewCheck {
    NewCheck { case_id: case.into(), answer: answer.into(), wrong: wrong.map(str::to_owned), reason: reason.into() }
}

fn read_all(path: &Path) -> (Vec<Chained>, Option<u64>) {
    let db = open_ro(&DbPath::new(path).unwrap(), &OpenOptions::read_only()).unwrap();
    read_after(db.conn(), 0, &Sha256Hex::zero(), 100).unwrap()
}

#[test]
fn the_coordinator_s_inbox_is_chained_checked_and_bounded() {
    let dir = private_dir();
    let path = dir.path().join("coordinator-checks.sqlite");
    assert_eq!(record(&path, &check(CASE_A, "right", None, "routine backup run"), 1000.0).unwrap(), 1);
    assert_eq!(record(&path, &check(CASE_B, "wrong", Some("needed_me"), "an account I do not know"), 1001.0).unwrap(), 2);
    let (found, broken) = read_all(&path);
    assert_eq!(broken, None);
    assert_eq!(found.iter().map(|c| (c.seq, c.case_id.as_str(), c.answer.as_str())).collect::<Vec<_>>(), vec![
        (1, CASE_A, "right"),
        (2, CASE_B, "wrong")
    ]);
    assert_eq!(found[1].wrong.as_deref(), Some("needed_me"));
    // Read on from the first, by its hash.
    let db = open_ro(&DbPath::new(&path).unwrap(), &OpenOptions::read_only()).unwrap();
    let (next, broken) = read_after(db.conn(), 1, &found[0].hash, 10).unwrap();
    assert_eq!((next.len(), broken), (1, None));
    drop(db);
    // Each part of a check is checked before anything is written.
    for (bad, code) in [
        (check("evt-1", "right", None, "x"), "check_case_invalid"),
        (check(CASE_A, "maybe", None, "x"), "check_answer_invalid"),
        (check(CASE_A, "right", Some("needed_me"), "x"), "check_answer_invalid"),
        (check(CASE_A, "wrong", Some("not_a_code"), "x"), "check_answer_invalid"),
        (check(CASE_A, "right", None, ""), "check_reason_invalid"),
        (check(CASE_A, "right", None, &"x".repeat(REASON_CHARS + 1)), "check_reason_invalid"),
        (check(CASE_A, "right", None, "two\nlines"), "check_reason_invalid"),
    ] {
        assert_eq!(record(&path, &bad, 1002.0).unwrap_err().code(), code);
    }
    // A changed row breaks the chain: reading stops there, and nothing more can be written.
    let raw = spud_store::rusqlite::Connection::open(&path).unwrap();
    raw.execute("UPDATE checks SET answer='wrong',wrong='needed_me' WHERE seq=1", []).unwrap();
    drop(raw);
    let (found, broken) = read_all(&path);
    assert_eq!((found.len(), broken), (0, Some(1)));
    assert_eq!(record(&path, &check(CASE_A, "right", None, "again"), 1003.0).unwrap_err().code(), FAULT_CHAIN);
}

#[test]
fn a_check_can_never_be_written_or_read_as_the_other_kind_of_person_s() {
    let dir = private_dir();
    // The owner's inbox, as the console writes it.
    let owner = dir.path().join("owner-answers.sqlite");
    drop(spud_console::answers::AnswerInbox::open(&owner).unwrap());
    assert_eq!(record(&owner, &check(CASE_A, "right", None, "x"), 1000.0).unwrap_err().code(), FAULT_CHAIN);
    let db = open_ro(&DbPath::new(&owner).unwrap(), &OpenOptions::read_only()).unwrap();
    assert_eq!(read_after(db.conn(), 0, &Sha256Hex::zero(), 10).unwrap_err().code(), FAULT_CHAIN);
    drop(db);
    // The coordinator's inbox is not the console's: the console's reader refuses it.
    let coordinator = dir.path().join("coordinator-checks.sqlite");
    record(&coordinator, &check(CASE_A, "right", None, "x"), 1000.0).unwrap();
    let db = open_ro(&DbPath::new(&coordinator).unwrap(), &OpenOptions::read_only()).unwrap();
    assert!(spud_console::answers::read_after(db.conn(), 0, &Sha256Hex::zero(), 10).is_err());
    drop(db);
    // A row whose actor is not the coordinator is not a coordinator's check.
    let raw = spud_store::rusqlite::Connection::open(&coordinator).unwrap();
    raw.execute("UPDATE checks SET actor='owner' WHERE seq=1", []).unwrap();
    drop(raw);
    assert_eq!(read_all(&coordinator), (Vec::new(), Some(1)));
    // The site file refuses one file for both.
    let base = crate::site::testing::EXAMPLE_TOML;
    let both = format!("{base}\n[owner_answers]\ninbox = \"/srv/example/inbox.sqlite\"\n[checks]\ncoordinator_inbox = \"/srv/example/inbox.sqlite\"\n");
    assert!(crate::site::SiteConfig::from_toml_str(&both).is_err());
    let apart = format!("{base}\n[owner_answers]\ninbox = \"/srv/example/a.sqlite\"\n[checks]\ncoordinator_inbox = \"/srv/example/b.sqlite\"\n");
    assert!(crate::site::SiteConfig::from_toml_str(&apart).is_ok());
}

#[test]
fn what_an_answer_says_about_a_would_close() {
    assert_eq!(stance_of("right", None), Stance::Agrees);
    for code in ["did_not_need_me", "model_misread_routine"] {
        assert_eq!(stance_of("wrong", Some(code)), Stance::Agrees, "{code}");
    }
    for code in ["needed_me", "model_misread_worth_a_look", "model_misread_suspicious", "model_misread_cannot_tell"] {
        assert_eq!(stance_of("wrong", Some(code)), Stance::Disagrees, "{code}");
    }
    assert_eq!(stance_of("wrong", Some("action_wrong")), Stance::Neither);
    assert_eq!(stance_of("wrong", None), Stance::Neither);
    assert_eq!(stance_of("right", Some("needed_me")), Stance::Neither);
}

#[test]
fn every_switch_starts_off_and_the_coordinator_counts_only_for_the_lowest_risk_class() {
    let parse = |t: &str| toml::from_str::<ChecksSection>(t).map_err(|_| "parse".to_owned()).and_then(|s| s.validate().map(|()| s));
    let none = parse("").unwrap();
    assert!(!none.count_owner && !none.count_coordinator && none.coordinator_classes.is_empty() && none.coordinator_inbox.is_none());
    assert_eq!(none.brake_sample(), DEFAULT_BRAKE_SAMPLE);
    assert!(!none.coordinator_counts_for(ClosingClass::UnreviewedAfterADay));
    let on = parse("count_coordinator = true\ncoordinator_classes = [\"unreviewed_after_a_day\"]\n").unwrap();
    assert!(on.coordinator_counts_for(ClosingClass::UnreviewedAfterADay));
    assert!(!on.coordinator_counts_for(ClosingClass::SiteBinding));
    // Named but switched off: nothing counts.
    let off = parse("coordinator_classes = [\"unreviewed_after_a_day\"]\n").unwrap();
    assert!(!off.coordinator_counts_for(ClosingClass::UnreviewedAfterADay));
    for class in ["site_binding", "repeat_of_closed", "model_expected"] {
        assert_eq!(
            parse(&format!("count_coordinator = true\ncoordinator_classes = [\"{class}\"]\n")).unwrap_err(),
            "checks.coordinator_classes: class_not_allowed_for_coordinator"
        );
    }
    assert_eq!(parse("coordinator_classes = [\"keys\"]\n").unwrap_err(), "checks.coordinator_classes: unknown_class");
    assert!(parse("brake_sample_per_week = 0\n").is_err());
    assert!(parse("brake_sample_per_week = 21\n").is_err());
    assert!(parse("coordinator_inbox = \"relative.sqlite\"\n").is_err());
    assert!(parse("coordinator_resumed = [\"unreviewed_after_a_day:20833\"]\n").is_ok());
    assert!(parse("coordinator_resumed = [\"unreviewed_after_a_day\"]\n").is_err());
    assert!(parse("counted = true\n").is_err());
}

#[test]
fn the_brief_lines_name_who_and_say_nothing_leaves_trial_by_itself() {
    let p = Progress {
        class: "unreviewed_after_a_day".into(),
        needed: 10,
        confirmed_owner: 1,
        confirmed_coordinator: 2,
        disputed: 1,
        not_counted_owner: 4,
        ..Progress::default()
    };
    assert_eq!(
        progress_words(&p),
        "unreviewed_after_a_day: 3 of 10 confirmed, 1 disagreement, by: owner 1, coordinator 2; not counted (switch off or held): owner 4, coordinator 0"
    );
    let section = json!({"coordinator_checks": 5, "coordinator_said_wrong": 1, "count_owner": false, "count_coordinator": true,
        "brakes_in_force": 0, "classes": [
            {"class": "unreviewed_after_a_day", "needed": 10, "something": true, "words": progress_words(&p)},
            {"class": "site_binding", "needed": 10, "something": false, "words": "site_binding: 0 of 10 confirmed"}]});
    assert_eq!(brief_lines(&section), vec![
        "- The coordinator's checks: 5, of them 1 said wrong. Counting towards a closing going live: your checks off, the coordinator's on. No closing leaves trial by itself.".to_owned(),
        format!("- Checked so far, {}.", progress_words(&p)),
    ]);
}

/// Manager item 2b: the brake's waiting rows carry the coordinator's own answer, its fixed
/// "wrong" kind and its reason (read from its inbox when the sample is drawn, cleaned), beside the
/// stance; a check no longer kept gives nulls.
#[test]
fn the_brakes_waiting_rows_carry_the_coordinators_answer_and_reason() {
    let dir = private_dir();
    let path = dir.path().join("coordinator-checks.sqlite");
    record(&path, &check(CASE_A, "wrong", Some("did_not_need_me"), "nightly backup, as every night"), 1000.0).unwrap();
    let reasons = inbox_reasons(&path, [1, 2].into_iter());
    assert_eq!(reasons.into_iter().collect::<Vec<_>>(), [(1, "nightly backup, as every night".to_owned())]);
    assert!(inbox_reasons(&dir.path().join("missing.sqlite"), [1].into_iter()).is_empty());
    let conn = Connection::open_in_memory().unwrap();
    // A table an older build made, without the column: upgraded in place.
    conn.execute_batch(
        "CREATE TABLE manager_brake_sample(week INTEGER NOT NULL, check_seq INTEGER NOT NULL, ledger_seq INTEGER NOT NULL, \
         case_id TEXT NOT NULL, class TEXT NOT NULL, stance TEXT NOT NULL, owner_said TEXT, PRIMARY KEY(week,check_seq,ledger_seq));",
    )
    .unwrap();
    conn.execute_batch(SCHEMA).unwrap();
    upgrade_brake_sample(&conn).unwrap();
    upgrade_brake_sample(&conn).unwrap();
    conn.execute(
        "INSERT INTO manager_coordinator_checks(seq,at,day,taken,case_id,answer,wrong) VALUES(1,0,0,0,?1,'wrong','did_not_need_me')",
        [CASE_A],
    )
    .unwrap();
    for (seq, case, reason) in [(1, CASE_A, Some("  nightly\u{7}backup  ")), (2, CASE_B, None)] {
        conn.execute(
            "INSERT INTO manager_brake_sample(week,check_seq,ledger_seq,case_id,class,stance,owner_said,reason) \
             VALUES(3,?1,?1,?2,'unreviewed_after_a_day','agree',NULL,?3)",
            params![seq, case, reason],
        )
        .unwrap();
    }
    let h = health_of(&conn, &ChecksSection::default(), 100_000.0).unwrap();
    let waiting = h["coordinator"]["brake"]["waiting"].as_array().unwrap().clone();
    assert_eq!(waiting[0]["coordinator_said"], "agree");
    assert_eq!(waiting[0]["answer"], "wrong");
    assert_eq!(waiting[0]["wrong"], "did_not_need_me");
    assert_eq!(waiting[0]["reason"], "nightly backup");
    assert_eq!((waiting[1]["answer"].clone(), waiting[1]["reason"].clone()), (Json::Null, Json::Null));
    assert_eq!(clean_reason(&"x".repeat(REASON_CHARS + 5)).chars().count(), REASON_CHARS);
}

/// A manager with the checks' tables, and the coordinator's inbox at `inbox`.
fn manager_with_inbox(dir: &tempfile::TempDir, inbox: &Path) -> (Manager, Checks) {
    let state = dir.path().join("shadow-manager-checks");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut manager = Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
    let section = ChecksSection { coordinator_inbox: Some(inbox.to_owned()), ..ChecksSection::default() };
    let checks = Checks::open(&mut manager, &section).unwrap();
    (manager, checks)
}

/// Decision L4 (2026-11-28): the coordinator's reason is kept with the check when it is taken in,
/// cleaned as it is shown; a reason the inbox could never hold (a control character, more than
/// 200 characters) is refused when it is recorded.
#[test]
fn the_coordinator_s_reason_is_kept_with_the_check() {
    let dir = private_dir();
    let inbox = dir.path().join("coordinator-checks.sqlite");
    let long = "r".repeat(REASON_CHARS);
    record(&inbox, &check(CASE_A, "wrong", Some("did_not_need_me"), "my own install, host A"), 1_800_000_000.0).unwrap();
    record(&inbox, &check(CASE_B, "right", None, &long), 1_800_000_001.0).unwrap();
    for bad in ["a\u{7}bell", &"r".repeat(REASON_CHARS + 1)] {
        assert_eq!(record(&inbox, &check(CASE_A, "right", None, bad), 1_800_000_002.0).unwrap_err().code(), "check_reason_invalid");
    }
    let (mut manager, mut checks) = manager_with_inbox(&dir, &inbox);
    checks.pass(&mut manager, 1_800_000_100.0);
    let conn = manager.queue.0.db().conn();
    let kept: Vec<(i64, String)> = conn
        .prepare("SELECT seq,reason FROM manager_coordinator_reasons ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(kept, vec![(1, "my own install, host A".to_owned()), (2, long)]);
    // Shown as typed but for control characters, at most 200 characters.
    assert_eq!(clean_reason("a\u{7}b\u{202e}c\n"), "a b\u{202e}c");
    assert_eq!(clean_reason(&"x".repeat(250)).chars().count(), REASON_CHARS);
}

/// The reasons' table beside a store the live build (`2ddc8437`) wrote: this build opens it and
/// adds the table; the older build goes on writing and evicting checks there by its own named
/// columns (it never reads or trims the table); this build, opened again, drops the reasons of
/// checks no longer kept and keeps the others. Rows taken in by the older build have no reason.
#[test]
fn a_store_of_the_live_build_opens_here_and_again_there() {
    let dir = private_dir();
    let inbox = dir.path().join("coordinator-checks.sqlite");
    let (mut manager, _) = manager_with_inbox(&dir, &inbox);
    let older_insert = "INSERT OR IGNORE INTO manager_coordinator_checks(seq,at,day,taken,case_id,answer,wrong,case_exists) \
                        VALUES(?1,1,0,1.0,?2,'right',NULL,1)";
    {
        let conn = manager.queue.0.db_mut();
        conn.execute(older_insert, params![1, CASE_A]).unwrap();
        conn.execute("INSERT INTO manager_coordinator_reasons(seq,reason) VALUES(1,'kept'),(9,'of a check gone')", []).unwrap();
        // The older build, again: it takes in check 2 and evicts nothing of this table.
        conn.execute(older_insert, params![2, CASE_B]).unwrap();
        conn.execute("DELETE FROM manager_coordinator_checks WHERE seq=9", []).unwrap();
    }
    let section = ChecksSection { coordinator_inbox: Some(inbox.clone()), ..ChecksSection::default() };
    Checks::open(&mut manager, &section).unwrap();
    let conn = manager.queue.0.db().conn();
    let reasons: Vec<(i64, String)> =
        conn.prepare("SELECT seq,reason FROM manager_coordinator_reasons ORDER BY seq").unwrap().query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(reasons, vec![(1, "kept".to_owned())], "the reason of a check no longer kept is dropped");
    let checks: i64 = conn.query_row("SELECT count(*) FROM manager_coordinator_checks", [], |r| r.get(0)).unwrap();
    assert_eq!(checks, 2, "the older build's rows stand; check 2 has no reason");
}
