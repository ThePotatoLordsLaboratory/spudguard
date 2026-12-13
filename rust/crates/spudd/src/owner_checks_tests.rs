//! The owner's answers taken in from the console's inbox: once each, in order, across a restart;
//! a broken chain is a fault and nothing past it is taken; an answer about a case the manager no
//! longer holds is kept and marked; the closing ledger and every class's progress are left alone;
//! `history_context` shows the answer; health and the daily brief count them.
//!
//! Everything is made up: the example site, the shadow fixture's alerts and answers written with
//! the console's own inbox code.

use super::*;
use crate::{
    follow::Start,
    live::{Live, LiveOptions},
    site::SiteConfig,
};
use spud_console::answers::{About, Answer, AnswerInbox, NewAnswer, Wrong};
use spud_proto::types::Timestamp;
use std::{fs, io::Write, os::unix::fs::PermissionsExt};

const T0: i64 = 1_800_000_300;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

fn private(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

struct World {
    _dir: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    inbox: PathBuf,
    site: &'static SiteConfig,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = dir.path().to_owned();
        let state = root.join("shadow-manager-test");
        private(&state);
        private(&root.join("console"));
        let inbox = root.join("console").join("owner-answers.sqlite");
        fs::write(root.join("alerts"), "").unwrap();
        let text = format!("schema=1\n[owner_answers]\ninbox={inbox:?}\n");
        let site: &'static SiteConfig = Box::leak(Box::new(SiteConfig::from_toml_str(&text).unwrap()));
        World { _dir: dir, root, state, inbox, site }
    }

    fn open(&self, offset: i64) -> Live<'static> {
        Live::open(
            LiveOptions {
                source: self.root.join("alerts"),
                state: self.state.clone(),
                start: Start::Beginning,
                review: None,
                publication: Default::default(),
                hot_seconds: 21_600,
                headroom_events: 256,
                seal_batch_records: 3,
                pressure: None,
            },
            self.site,
            "example-collector",
            at(offset),
        )
        .unwrap()
    }

    /// The shadow fixture's alerts, admitted and ended (no reviewer: every case ends at once).
    fn admit(&self, live: &mut Live<'static>) -> Vec<String> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shadow/alerts.json");
        let mut file = fs::OpenOptions::new().append(true).open(self.root.join("alerts")).unwrap();
        for line in fs::read_to_string(path).unwrap().lines().filter(|l| !l.is_empty()) {
            file.write_all(line.trim_end().as_bytes()).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.sync_all().unwrap();
        live.poll(at(0)).unwrap();
        live.poll(at(0)).unwrap();
        live.upkeep(at(1)).unwrap();
        let conn = live.manager().queue.0.db().conn();
        let mut statement = conn.prepare("SELECT id FROM events ORDER BY id").unwrap();
        let ids: Vec<String> = statement.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
        assert!(ids.len() >= 2, "the fixture makes cases");
        ids
    }

    /// The console writes one answer, as its POST would.
    fn answer(&self, n: u32, case: &str, answer: Answer, at_offset: i64) {
        self.answer_by(n, case, answer, at_offset, "operator");
    }

    /// Line 3's advice on a case, chained like any answer (`line3:<model>`, Wave 33).
    fn advice(&self, n: u32, case: &str, answer: Answer, at_offset: i64) {
        self.answer_by(n, case, answer, at_offset, "line3:qwen-big");
    }

    fn answer_by(&self, n: u32, case: &str, answer: Answer, at_offset: i64, actor: &str) {
        let mut inbox = AnswerInbox::open(&self.inbox).unwrap();
        let a = NewAnswer {
            case_id: case.to_owned(),
            about: About { rules: "stays_open".into(), front: "not_supplied".into(), second: "not_asked:no_budget".into() },
            answer,
            note: matches!(answer, Answer::Wrong(_)).then(|| "made-up note".to_owned()),
            shown_sha256: "c".repeat(64),
            request_id: format!("00000000-0000-4000-8000-{n:012}"),
        };
        inbox.record(&a, actor, (T0 + at_offset) as f64).unwrap();
    }
}

/// One owner's check as the tests compare it: place, case, answer, what was wrong, whether the
/// case exists, counted.
type Check = (i64, String, String, Option<String>, Option<i64>, i64);
/// The closing ledger's rows (case, review, reopened) and the classes' standing and progress.
type Ledger = (Vec<(String, Option<String>, Option<f64>)>, Json);

fn checks(live: &Live<'_>) -> Vec<Check> {
    let conn = live.manager().queue.0.db().conn();
    let mut statement =
        conn.prepare("SELECT seq,case_id,answer,wrong,case_exists,counted FROM manager_owner_checks ORDER BY seq").unwrap();
    statement
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
}

/// What the closing step keeps that an answer must never change: every ledger row's review and
/// reopening, and each class's standing and progress.
fn ledger(live: &Live<'_>, now: i64) -> Ledger {
    let conn = live.manager().queue.0.db().conn();
    let mut statement = conn.prepare("SELECT case_id,review,reopened_at FROM closings.auto_outcomes ORDER BY seq").unwrap();
    let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(|r| r.unwrap()).collect();
    let mut classes = crate::closing::health(live.manager(), at(now))["classes"].clone();
    // Counts of today's decisions are not the owner's: keep standing and progress only.
    for (_, class) in classes.as_object_mut().unwrap().iter_mut() {
        let class = class.as_object_mut().unwrap();
        class.retain(|k, _| matches!(k.as_str(), "stored_mode" | "since_day" | "mode_in_force" | "progress"));
    }
    (rows, classes)
}

#[test]
fn answers_are_taken_once_in_order_and_across_a_restart_and_change_no_closing() {
    let w = World::new();
    let mut live = w.open(0);
    let ids = w.admit(&mut live);
    let (a, b) = (ids[0].clone(), ids[1].clone());
    let gone = format!("evt-{}", "d".repeat(64));
    // Nothing answered yet: the inbox does not exist, and the manager waits for it.
    live.upkeep(at(30)).unwrap();
    let health = live.health(at(30)).unwrap();
    assert_eq!(health["owner_checks"]["state"], "waiting_for_inbox");
    assert_eq!(health["owner_checks"]["total"], 0);
    let before = ledger(&live, 30);

    w.answer(1, &a, Answer::Right, 40);
    w.answer(2, &b, Answer::Wrong(Wrong::DidNotNeedMe), 41);
    w.answer(3, &gone, Answer::Wrong(Wrong::NeededMe), 42);
    live.upkeep(at(60)).unwrap();
    let taken = checks(&live);
    assert_eq!(
        taken,
        vec![
            (1, a.clone(), "right".into(), None, Some(1), 0),
            (2, b.clone(), "wrong".into(), Some("did_not_need_me".into()), Some(1), 0),
            (3, gone.clone(), "wrong".into(), Some("needed_me".into()), Some(0), 0),
        ],
        "in order, each once, the case that does not exist kept and marked"
    );
    // The note is not taken in, only that there was one.
    let conn = live.manager().queue.0.db().conn();
    let notes: Vec<i64> = conn.prepare("SELECT has_note FROM manager_owner_checks ORDER BY seq").unwrap()
        .query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(notes, [0, 1, 1]);
    let columns: Vec<String> = conn.prepare("SELECT name FROM pragma_table_info('manager_owner_checks')").unwrap()
        .query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    assert!(!columns.iter().any(|c| c == "note"));
    // Nothing in the closing ledger or any class's progress changed; no sample review written.
    assert_eq!(ledger(&live, 60), before);
    let (rows, _) = ledger(&live, 60);
    assert!(rows.iter().all(|(_, review, reopened)| review.is_none() && reopened.is_none()));
    // Health: counted false, today's count by the answer's own day, the newest time.
    let health = live.health(at(60)).unwrap();
    let h = &health["owner_checks"];
    assert_eq!((h["counted"].clone(), h["state"].clone(), h["fault"].clone()), (json!(false), json!("reading"), Json::Null));
    assert_eq!((h["total"].clone(), h["today"].clone(), h["said_wrong_today"].clone()), (json!(3), json!(3), json!(2)));
    assert_eq!((h["since_start"].clone(), h["case_gone"].clone(), h["newest_at"].clone()), (json!(3), json!(1), json!(T0 + 42)));
    assert_eq!(h["read_to"], 3);

    // Upkeep again with nothing new: nothing taken twice.
    live.upkeep(at(90)).unwrap();
    assert_eq!(checks(&live).len(), 3);
    // A restart: the place read to is kept in the manager's own store.
    live.close(at(100)).unwrap();
    let mut live = w.open(200);
    live.upkeep(at(200)).unwrap();
    assert_eq!(checks(&live).len(), 3, "nothing read again after a restart");
    assert_eq!(live.health(at(200)).unwrap()["owner_checks"]["since_start"], 0);
    w.answer(4, &a, Answer::Wrong(Wrong::ModelMisreadSuspicious), 210);
    live.upkeep(at(230)).unwrap();
    let taken = checks(&live);
    assert_eq!(taken.len(), 4);
    assert_eq!((taken[3].0, taken[3].3.as_deref()), (4, Some("model_misread_suspicious")));
    assert_eq!(ledger(&live, 230), before);
}

#[test]
fn a_broken_chain_is_a_fault_and_nothing_past_it_is_taken() {
    let w = World::new();
    let mut live = w.open(0);
    let ids = w.admit(&mut live);
    for n in 1..=4 {
        w.answer(n, &ids[0], Answer::Right, 40 + i64::from(n));
    }
    // Row 3 changed by someone after the console wrote it.
    {
        let conn = spud_store::rusqlite::Connection::open(&w.inbox).unwrap();
        conn.execute("UPDATE answers SET answer='wrong', wrong='needed_me' WHERE seq=3", []).unwrap();
    }
    live.upkeep(at(60)).unwrap();
    assert_eq!(checks(&live).iter().map(|c| c.0).collect::<Vec<_>>(), [1, 2], "what comes before the break only");
    let h = live.health(at(60)).unwrap()["owner_checks"].clone();
    assert_eq!((h["state"].clone(), h["fault"].clone(), h["broken_at"].clone()), (json!("fault"), json!(FAULT_CHAIN), json!(3)));
    // It stays a fault and takes nothing more while the break is there; the manager runs on.
    live.upkeep(at(90)).unwrap();
    assert_eq!(checks(&live).len(), 2);
    // An answer already taken that is changed afterwards also stops reading.
    {
        let conn = spud_store::rusqlite::Connection::open(&w.inbox).unwrap();
        conn.execute("UPDATE answers SET answer='right', wrong=NULL WHERE seq=3", []).unwrap();
        conn.execute("UPDATE answers SET at=at+1 WHERE seq=2", []).unwrap();
    }
    live.upkeep(at(120)).unwrap();
    assert_eq!(checks(&live).len(), 2);
    assert_eq!(live.health(at(120)).unwrap()["owner_checks"]["broken_at"], 2);
}

#[test]
fn history_context_shows_the_owners_earlier_answer_and_the_brief_counts_the_day() {
    let w = World::new();
    let mut live = w.open(0);
    let ids = w.admit(&mut live);
    let a = ids[0].clone();
    let other = format!("evt-{}", "e".repeat(64));
    let today = crate::brief_days::day_of((T0 + 60) as f64);
    // The closing step counts the endings of cases from sensor records only (they have a shape);
    // count case A's ending as it would, before the owner answers about it.
    let made_up = crate::history::Kind { machine: "002", rule: "5715", shape: 7 };
    assert!(crate::history::record(live.manager().queue.0.db().conn(), &a, &made_up, crate::history::STAYED_OPEN, false, today).unwrap());
    let kind_of = |live: &Live<'_>| {
        let (machine, rule, shape, _) = crate::history::linked(live.manager().queue.0.db().conn(), &a).unwrap().unwrap();
        (machine, rule, shape)
    };
    let (machine, rule, shape) = kind_of(&live);
    let kind = crate::history::Kind { machine: &machine, rule: &rule, shape };
    let owner = |live: &Live<'_>| match crate::history::read(live.manager().queue.0.db().conn(), &kind, &other, today).unwrap() {
        crate::history::Read::Shown { history, .. } => (history.owner_agreed, history.owner_disagreed),
        other => panic!("{other:?}"),
    };
    assert_eq!(owner(&live), (0, 0));
    w.answer(1, &a, Answer::Wrong(Wrong::NeededMe), 40);
    live.upkeep(at(60)).unwrap();
    assert_eq!(owner(&live), (0, 1), "the owner's answer about an earlier case of this kind");
    // The newest answer per case counts, once.
    w.answer(2, &a, Answer::Right, 50);
    live.upkeep(at(70)).unwrap();
    assert_eq!(owner(&live), (1, 0));
    // The case itself is never counted in its own history.
    match crate::history::read(live.manager().queue.0.db().conn(), &kind, &a, today).unwrap() {
        crate::history::Read::Shown { history, .. } => assert_eq!((history.owner_agreed, history.owner_disagreed), (0, 0)),
        other => panic!("{other:?}"),
    }
    // The daily brief: one line, answers that day and how many said wrong.
    let brief = crate::daily_brief::build(&w.state, &crate::daily_brief::SiteView::of(w.site), today, (T0 + 80) as f64, None, None);
    assert_eq!(brief["owner_answers"], json!({"answers": 2, "said_wrong": 1, "said_right": 1, "case_gone": 0, "counted": false}));
    let text = crate::daily_brief::render_text(&brief);
    assert!(text.contains("- Your answers in the console: 2, of them 1 said wrong. Recorded, not counted"), "{text}");
    // A site without [owner_answers] keeps no table and its brief has no such member.
    let bare = World::new();
    let text = "schema=1\n";
    let site: &'static SiteConfig = Box::leak(Box::new(SiteConfig::from_toml_str(text).unwrap()));
    let bare = World { site, ..bare };
    let mut plain = bare.open(0);
    plain.upkeep(at(30)).unwrap();
    assert!(plain.health(at(30)).unwrap().get("owner_checks").is_none());
    let brief = crate::daily_brief::build(&bare.state, &crate::daily_brief::SiteView::of(bare.site), today, (T0 + 80) as f64, None, None);
    assert!(brief.get("owner_answers").is_none());
}

/// Astra R1 of Wave 33, P1 #1: Line 3's advisory rows (`line3:<model>`) in the answer inbox are
/// read and checked by the chain's rule, and the place read to moves past them, so the person's
/// answers after them are still taken in, across a restart too; but none is taken in as an
/// owner's check: the closing ledger, every class's progress, health's counts and history are as
/// if Line 3 had said nothing. A changed advisory row still breaks the chain.
#[test]
fn line3_advisory_rows_are_read_past_and_never_taken_in_as_owner_checks() {
    let w = World::new();
    let mut live = w.open(0);
    let ids = w.admit(&mut live);
    let (a, b) = (ids[0].clone(), ids[1].clone());
    live.upkeep(at(30)).unwrap();
    let before = ledger(&live, 30);
    // A person's answer, Line 3's advice, a person's answer, and Line 3's advice last.
    w.answer(1, &a, Answer::Right, 40);
    w.advice(2, &b, Answer::Wrong(Wrong::NeededMe), 41);
    w.answer(3, &b, Answer::Wrong(Wrong::DidNotNeedMe), 42);
    w.advice(4, &a, Answer::Wrong(Wrong::ModelMisreadSuspicious), 43);
    live.upkeep(at(60)).unwrap();
    let taken = checks(&live);
    assert_eq!(taken.iter().map(|c| c.0).collect::<Vec<_>>(), [1, 3], "the person's answers only");
    let conn = live.manager().queue.0.db().conn();
    let advisory: i64 = conn.query_row("SELECT count(*) FROM manager_owner_checks WHERE actor LIKE 'line3:%'", [], |r| r.get(0)).unwrap();
    assert_eq!(advisory, 0);
    // The place read to is past the last advice; the chain held throughout.
    let h = live.health(at(60)).unwrap()["owner_checks"].clone();
    assert_eq!((h["state"].clone(), h["fault"].clone(), h["read_to"].clone()), (json!("reading"), Json::Null, json!(4)));
    assert_eq!((h["total"].clone(), h["today"].clone(), h["said_wrong_today"].clone(), h["since_start"].clone()), (json!(2), json!(2), json!(1), json!(2)));
    // Nothing in the closing ledger or any class's progress changed.
    assert_eq!(ledger(&live, 60), before);
    // Nothing more to read; then a person's answer after the advice is taken in.
    live.upkeep(at(70)).unwrap();
    assert_eq!(checks(&live).len(), 2);
    w.answer(5, &a, Answer::Wrong(Wrong::NeededMe), 80);
    live.upkeep(at(90)).unwrap();
    assert_eq!(checks(&live).iter().map(|c| c.0).collect::<Vec<_>>(), [1, 3, 5]);
    // Advice last again, then a restart: the place read to (an advisory row) is kept and holds.
    w.advice(6, &b, Answer::Right, 100);
    live.upkeep(at(110)).unwrap();
    assert_eq!(live.health(at(110)).unwrap()["owner_checks"]["read_to"], 6);
    live.close(at(120)).unwrap();
    let mut live = w.open(200);
    w.answer(7, &b, Answer::Right, 210);
    live.upkeep(at(230)).unwrap();
    assert_eq!(checks(&live).iter().map(|c| c.0).collect::<Vec<_>>(), [1, 3, 5, 7]);
    let h = live.health(at(230)).unwrap()["owner_checks"].clone();
    assert_eq!((h["fault"].clone(), h["read_to"].clone()), (Json::Null, json!(7)));
    // The history of the case's kind counts the person's answers only (none here: no kind).
    let skip = std::collections::BTreeSet::new();
    let kind = crate::history::Kind { machine: "002", rule: "5715", shape: 7 };
    assert_eq!(earlier_answers(live.manager().queue.0.db().conn(), &kind, "evt-none", 0, &skip).unwrap(), (0, 0));
    // A changed advisory row breaks the chain like any other: nothing at or after it is taken.
    w.advice(8, &a, Answer::Right, 240);
    w.answer(9, &a, Answer::Wrong(Wrong::NeededMe), 241);
    {
        let conn = spud_store::rusqlite::Connection::open(&w.inbox).unwrap();
        conn.execute("UPDATE answers SET answer='wrong', wrong='needed_me' WHERE seq=8", []).unwrap();
    }
    live.upkeep(at(260)).unwrap();
    assert_eq!(checks(&live).len(), 4);
    let h = live.health(at(260)).unwrap()["owner_checks"].clone();
    assert_eq!((h["fault"].clone(), h["broken_at"].clone(), h["read_to"].clone()), (json!(FAULT_CHAIN), json!(8), json!(7)));
    assert_eq!(ledger(&live, 260), before);
    // The SQL every reader uses to leave advice out says what the console's own test says.
    assert_eq!(HUMAN_ONLY, format!("NOT ({})", spud_console::answers::ADVISORY_ACTOR_SQL));
    assert_eq!(ADVISORY_ONLY, format!("({})", spud_console::answers::ADVISORY_ACTOR_SQL));
}

/// Put `note` on inbox row `seq` (the last row) and keep its chain whole: what a writer that
/// skipped the console's own check could leave.
fn forge_note(inbox: &Path, seq: i64, note: &str) {
    use spud_proto::{Value, digest::operator_audit_hash, strict::Limits};
    let conn = spud_store::rusqlite::Connection::open(inbox).unwrap();
    let (body, previous): (String, String) =
        conn.query_row("SELECT body,previous FROM answers WHERE seq=?1", [seq], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    let Value::Object(mut map) = spud_proto::strict::parse(body.as_bytes(), &Limits::with_max_bytes(8 * 1024)).unwrap() else { panic!("a body") };
    map.insert("note".into(), Value::from(note));
    let body = Value::Object(map);
    let hash = operator_audit_hash(&body, &Sha256Hex::parse(&previous).unwrap());
    conn.execute(
        "UPDATE answers SET note=?1,body=?2,hash=?3 WHERE seq=?4",
        params![note, spud_proto::canonical::to_string(&body), hash.as_str(), seq],
    )
    .unwrap();
}

/// Astra R2 of Wave 33, P2 #3: a "right" answer carries no note or one of the three 1-tap ruling
/// notes, exactly. One with any other note, its chain whole (written past the console's own
/// check), is refused like any answer this build cannot read: nothing at or after it is taken in.
#[test]
fn a_right_answer_with_a_note_that_is_no_quick_ruling_is_refused() {
    let w = World::new();
    let mut live = w.open(0);
    let ids = w.admit(&mut live);
    let a = ids[0].clone();
    w.answer(1, &a, Answer::Right, 40);
    {
        let mut inbox = AnswerInbox::open(&w.inbox).unwrap();
        let quick = NewAnswer {
            case_id: a.clone(),
            about: About { rules: "stays_open".into(), front: "not_supplied".into(), second: "not_asked:no_budget".into() },
            answer: Answer::Right,
            note: Some(spud_console::answers::QUICK_RULING_NOTES[2].into()),
            shown_sha256: "c".repeat(64),
            request_id: format!("00000000-0000-4000-8000-{:012}", 2),
        };
        inbox.record(&quick, "operator", (T0 + 41) as f64).unwrap();
    }
    w.answer(3, &a, Answer::Right, 42);
    forge_note(&w.inbox, 3, "not a quick ruling");
    w.answer(4, &a, Answer::Wrong(Wrong::NeededMe), 43);
    assert_eq!(AnswerInbox::open(&w.inbox).unwrap().verify().unwrap().0, 4, "the chain holds");
    live.upkeep(at(60)).unwrap();
    assert_eq!(checks(&live).iter().map(|c| c.0).collect::<Vec<_>>(), [1, 2], "the plain and the quick-ruling right only");
    let h = live.health(at(60)).unwrap()["owner_checks"].clone();
    assert_eq!((h["fault"].clone(), h["broken_at"].clone(), h["read_to"].clone()), (json!(FAULT_ROW), json!(3), json!(2)));
    live.upkeep(at(90)).unwrap();
    assert_eq!(checks(&live).len(), 2, "still nothing at or after it");

    // Astra R3 of Wave 33: an advisory actor's malformed "right" note is also refused before
    // advancing past it, stopping intake cleanly before the malformed row.
    let w2 = World::new();
    let mut live2 = w2.open(0);
    let ids2 = w2.admit(&mut live2);
    let a2 = ids2[0].clone();
    w2.answer(1, &a2, Answer::Right, 40);
    w2.answer(2, &a2, Answer::Right, 41);
    {
        let mut inbox = AnswerInbox::open(&w2.inbox).unwrap();
        let adv = NewAnswer {
            case_id: a2.clone(),
            about: About { rules: "stays_open".into(), front: "not_supplied".into(), second: "not_asked:no_budget".into() },
            answer: Answer::Right,
            note: None,
            shown_sha256: "d".repeat(64),
            request_id: format!("00000000-0000-4000-8000-{:012}", 3),
        };
        inbox.record(&adv, "line3:fxbot", (T0 + 42) as f64).unwrap();
    }
    forge_note(&w2.inbox, 3, "not a quick ruling");
    w2.answer(4, &a2, Answer::Wrong(Wrong::NeededMe), 43);
    assert_eq!(AnswerInbox::open(&w2.inbox).unwrap().verify().unwrap().0, 4, "the chain holds");
    live2.upkeep(at(60)).unwrap();
    assert_eq!(checks(&live2).iter().map(|c| c.0).collect::<Vec<_>>(), [1, 2], "stopped before malformed advisory row");
    let h2 = live2.health(at(60)).unwrap()["owner_checks"].clone();
    assert_eq!((h2["fault"].clone(), h2["broken_at"].clone(), h2["read_to"].clone()), (json!(FAULT_ROW), json!(3), json!(2)));
    live2.upkeep(at(90)).unwrap();
    assert_eq!(checks(&live2).len(), 2, "still nothing at or after malformed advisory row");
}

/// Wave 36C, Astra P2 #2: the manager reads a "wrong" answer's note as the console's writer
/// keeps every note (trimmed, one line without control characters, at most `NOTE_CHARS`). A
/// "wrong" whose note the writer would have refused (written past its check, its chain whole) is
/// refused like any answer this build cannot read: nothing at or after it is taken in.
#[test]
fn a_wrong_answer_whose_note_the_writer_would_refuse_is_refused() {
    let long = "x".repeat(spud_console::answers::NOTE_CHARS + 1);
    for forged in ["two\nlines", " padded", long.as_str()] {
        let w = World::new();
        let mut live = w.open(0);
        let ids = w.admit(&mut live);
        let a = ids[0].clone();
        w.answer(1, &a, Answer::Right, 40);
        w.answer(2, &a, Answer::Wrong(Wrong::NeededMe), 41);
        w.answer(3, &a, Answer::Wrong(Wrong::DidNotNeedMe), 42);
        forge_note(&w.inbox, 3, forged);
        w.answer(4, &a, Answer::Right, 43);
        assert_eq!(AnswerInbox::open(&w.inbox).unwrap().verify().unwrap().0, 4, "the chain holds");
        live.upkeep(at(60)).unwrap();
        assert_eq!(checks(&live).iter().map(|c| c.0).collect::<Vec<_>>(), [1, 2], "the clean wrong note is read; {forged:?} is not");
        let h = live.health(at(60)).unwrap()["owner_checks"].clone();
        assert_eq!((h["fault"].clone(), h["broken_at"].clone(), h["read_to"].clone()), (json!(FAULT_ROW), json!(3), json!(2)), "{forged:?}");
    }
}

/// Wave 34: Line 3's "right" keeps its short reason after the 1-tap ruling note. Such a row is
/// read and passed over like any of Line 3's advice; the same note on a person's "right" (written
/// past the console's own check, its chain whole) is refused, and nothing at or after it is taken.
#[test]
fn line3_s_reason_on_right_is_read_past_and_never_allowed_on_a_person_s() {
    let with_why = spud_console::owner_answer::line3_note("high", spud_console::owner_answer::QuickRuling::WorthALook, "Needs a look: a new login.");
    assert!(with_why.starts_with(spud_console::answers::QUICK_RULING_NOTES[1]));
    let about = || About { rules: "stays_open".into(), front: "not_supplied".into(), second: "not_asked:no_budget".into() };
    let right = |n: u32, case: &str| NewAnswer {
        case_id: case.to_owned(),
        about: about(),
        answer: Answer::Right,
        note: Some(with_why.clone()),
        shown_sha256: "e".repeat(64),
        request_id: format!("00000000-0000-4000-8000-{n:012}"),
    };
    // Line 3's, written by the console's own advisory write: passed over, the person's after it taken.
    let w = World::new();
    let mut live = w.open(0);
    let ids = w.admit(&mut live);
    let (a, b) = (ids[0].clone(), ids[1].clone());
    w.answer(1, &a, Answer::Right, 40);
    let advice = AnswerInbox::open(&w.inbox).unwrap().record_advisory_if_human_unruled(&right(2, &b), "line3:fxbot", (T0 + 41) as f64).unwrap();
    assert!(matches!(advice, spud_console::answers::AdvisoryRecorded::Recorded(_)), "{advice:?}");
    w.answer(3, &b, Answer::Wrong(Wrong::NeededMe), 42);
    live.upkeep(at(60)).unwrap();
    assert_eq!(checks(&live).iter().map(|c| c.0).collect::<Vec<_>>(), [1, 3], "Line 3's row read past, never taken in");
    let h = live.health(at(60)).unwrap()["owner_checks"].clone();
    assert_eq!((h["fault"].clone(), h["read_to"].clone()), (json!(null), json!(3)));
    // The same note on a person's "right": refused by the console, and by the manager when forged.
    let w2 = World::new();
    let mut live2 = w2.open(0);
    let a2 = w2.admit(&mut live2)[0].clone();
    assert_eq!(AnswerInbox::open(&w2.inbox).unwrap().record(&right(1, &a2), "operator", (T0 + 40) as f64).unwrap_err().code(), "invalid_answer");
    w2.answer(1, &a2, Answer::Right, 40);
    w2.answer(2, &a2, Answer::Right, 41);
    forge_note(&w2.inbox, 2, &with_why);
    w2.answer(3, &a2, Answer::Wrong(Wrong::NeededMe), 42);
    assert_eq!(AnswerInbox::open(&w2.inbox).unwrap().verify().unwrap().0, 3, "the chain holds");
    live2.upkeep(at(60)).unwrap();
    assert_eq!(checks(&live2).iter().map(|c| c.0).collect::<Vec<_>>(), [1], "nothing at or after the forged row");
    let h2 = live2.health(at(60)).unwrap()["owner_checks"].clone();
    assert_eq!((h2["fault"].clone(), h2["broken_at"].clone(), h2["read_to"].clone()), (json!(FAULT_ROW), json!(2), json!(1)));
}

/// Astra R2 of Wave 33: Line 3's advice in `manager_owner_checks` (as an earlier build might have
/// taken it in) is left out by every reader of the table directly: health's counts, the daily
/// brief's counts and the history of a case's kind are as if it were not there.
#[test]
fn every_reader_of_the_owner_checks_leaves_line3_advice_out() {
    fn put(conn: &Connection, seq: i64, actor: &str, case: &str, answer: &str, wrong: Option<&str>) {
        conn.execute(
            "INSERT INTO manager_owner_checks(seq,at,day,taken,actor,case_id,about_rules,about_front,about_second,answer,wrong,\
             has_note,shown_sha256,evidence_sha256,inbox_hash,counted,case_exists,machine,rule,shape) \
             VALUES(?1,?2,?3,?2,?4,?5,'would_close','none','none',?6,?7,0,?8,NULL,?8,0,1,'002','5715',7)",
            params![seq, T0 + 40, (T0 + 40).div_euclid(86_400), actor, case, answer, wrong, "ab".repeat(32)],
        )
        .unwrap();
    }
    let w = World::new();
    let mut live = w.open(0);
    let ids = w.admit(&mut live);
    live.upkeep(at(30)).unwrap();
    let day = (T0 + 40).div_euclid(86_400);
    let kind = crate::history::Kind { machine: "002", rule: "5715", shape: 7 };
    let skip = std::collections::BTreeSet::new();
    let read = |live: &Live<'_>| {
        let conn = live.manager().queue.0.db().conn();
        let h = live.health(at(60)).unwrap()["owner_checks"].clone();
        (
            (h["total"].clone(), h["today"].clone(), h["said_wrong_today"].clone(), h["case_gone"].clone()),
            brief_counts(conn, day).unwrap(),
            earlier_answers(conn, &kind, "evt-none", 0, &skip).unwrap(),
        )
    };
    put(live.manager().queue.0.db().conn(), 1, "operator", &ids[0], "wrong", Some("needed_me"));
    let before = read(&live);
    assert_eq!(before.0, (json!(1), json!(1), json!(1), json!(0)));
    assert_eq!(before.1, Some(json!({"answers": 1, "said_wrong": 1, "said_right": 0, "case_gone": 0, "counted": false})));
    assert_eq!(before.2, (0, 1));
    // Advice on another case of the kind, and a later "right" of Line 3's on the person's case.
    let conn = live.manager().queue.0.db().conn();
    put(conn, 2, "line3:qwen-big", &ids[1], "wrong", Some("needed_me"));
    put(conn, 3, "line3:", &ids[1], "right", None);
    put(conn, 4, "line3:qwen-big", &ids[0], "right", None);
    assert_eq!(read(&live), before, "advice changes no count");
}
