//! The agent's own records, through the real decoders, to a decision.
//!
//! `spud-agent/tests/fixtures/detect_events.jsonl` is produced by the agent's code and pinned by
//! a test in that crate. Here each of its records travels the manager's real path: an export
//! line as the gateway writes it, the evidence store, the real projection
//! (`spud_ingest::agent_alert::project`), the rule engine, and a decision. Nothing is injected.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_proto::{Value, strict::Limits, types::Timestamp};
use spudd::{
    agent_decide::{self, DecisionLine},
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    site::SiteConfig,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
/// After the newest record in the fixture, so that none of them is "ahead" of the manager.
const NOW: i64 = 1_700_001_000;

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs_f64((NOW + n) as f64).unwrap()
}

fn dir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

/// One export line as the gateway writes it for an event document the agent delivered.
fn export_line(seq: i64, event: &Value) -> Vec<u8> {
    let source = event.get("source").and_then(Value::as_str).unwrap();
    let observed_ms = event.get("observed_ms").and_then(Value::as_i64).unwrap();
    let record = spud_wire::msg::EventRecord {
        source: source.into(),
        boot_id: None,
        cursor: event.get("event_id").and_then(Value::as_str).map(str::to_owned),
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: event.clone(),
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(DEVICE, 1, seq, source, &record).unwrap()
}

fn exported(state: &Path) -> Vec<DecisionLine> {
    let mut out = Vec::new();
    agent_decide::export_decisions(state, 0, 253_402_300_799, &mut out).unwrap();
    out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| agent_decide::parse_decision_line(l).unwrap()).collect()
}

/// Decide the fixture with `cases` and `[feeds.agents] fold`.
fn decide(cases: &str, fold: bool) -> (tempfile::TempDir, PathBuf, Vec<DecisionLine>) {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = dir(&tmp.path().join("shadow-manager-test"), 0o700);
    fs::write(tmp.path().join("alerts"), "").unwrap();
    let export = dir(&tmp.path().join("gateway-export"), 0o750).join("export.jsonl");
    let ack = dir(&tmp.path().join("manager-ack"), 0o750).join("consumer-ack.json");
    let mut file = fs::OpenOptions::new().create(true).append(true).open(&export).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
    for (n, text) in FIXTURE.lines().filter(|l| !l.is_empty()).enumerate() {
        let event = spud_proto::strict::parse(text.as_bytes(), &Limits::EVENT).unwrap();
        file.write_all(&export_line(i64::try_from(n).unwrap() + 1, &event)).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
    let site = SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases={cases:?}\nfold={fold}\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n",
        spudd::site::testing::EXAMPLE_TOML,
    ))
    .unwrap();
    let options = LiveOptions {
        source: tmp.path().join("alerts"),
        state: state.clone(),
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    // No projector is injected: this is the one production wires in.
    let mut live = Live::open(options, &site, site.collector_id(), at(0)).unwrap();
    for n in 0..20 {
        live.poll(at(n)).unwrap();
    }
    // Event time: every record is read in the first poll. Each source of the device (journal
    // 1 to 7, tailed file 8 and 9, audit 10 to 12, file watch 13) is ordered on its own: a record
    // is judged once a record of the same source more than the window newer has arrived, or
    // when its hold of the window runs out. Before the holds run out only the records that
    // never wait are decided (6 and 7, evidence only).
    let early = exported(&state);
    assert_eq!(early.iter().map(|d| d.record).collect::<Vec<_>>(), vec![6, 7]);
    let window = i64::try_from(agent_decide::DEFAULT_REORDER_SECONDS).unwrap();
    for n in 20..=window + 1 {
        live.poll(at(n)).unwrap();
    }
    // Folding: the watched file's change (13) opens a burst that waits for more changes under
    // its folder for a minute of manager time.
    if fold {
        let burst = spudd::fold::BURST_SECONDS;
        for n in window + 2..=window + 2 + burst {
            live.poll(at(n)).unwrap();
        }
    }
    drop(live);
    let lines = exported(&state);
    // Nothing judged early is judged again or differently, and every record is judged.
    assert!(early.iter().all(|e| lines.iter().filter(|l| l.record == e.record).eq([e])), "{early:?}");
    assert_eq!(lines.iter().map(|d| d.record).collect::<Vec<_>>(), (1..=13).collect::<Vec<_>>());
    (tmp, state, lines)
}

/// (stored record, outcome, evidence code, rule id, rule level).
type Row = (i64, String, Option<String>, Option<u32>, Option<u8>);

fn rows(lines: &[DecisionLine]) -> Vec<Row> {
    lines.iter().map(|d| (d.record, d.outcome.clone(), d.code.clone(), d.rule_id, d.rule_level)).collect()
}

#[test]
fn every_fixture_record_gets_the_decision_its_content_calls_for() {
    for fold in [false, true] {
        fixture_decisions(fold);
    }
}

/// Where each record of the fixture is folded (`fold = true`): (record, case, role, kind). The
/// accepted SSH login (1) and its session-opened line (4) name the same account on the same
/// program within a second; the fixture's journal records carry no process id, so they are tied
/// by machine, boot, program and account. Nothing else folds: the invalid user (2) names another
/// account, the first sudo (3) is a sudo run of its own, the line that could not be read (6) and
/// the root shell (10) are of one kind each, the two promiscuous-mode records (11, 12) are level
/// 10 and never fold, and the watched file (13) is a burst of one.
const FOLDED: [(i64, i64, &str, &str); 9] = [
    (1, 1, "opened", "login"),
    (2, 2, "opened", "login"),
    (3, 3, "opened", "sudo"),
    (4, 1, "member", "login"),
    (6, 6, "opened", "single"),
    (10, 10, "opened", "single"),
    (11, 11, "alone", "alone"),
    (12, 12, "alone", "alone"),
    (13, 13, "opened", "files"),
];

fn fixture_decisions(fold: bool) {
    let (_tmp, _state, lines) = decide("shadow", fold);
    let case = |record: i64, id: u32, level: u8| (record, "would_be_case".to_owned(), None, Some(id), Some(level));
    let quiet = |record: i64, rule: Option<(u32, u8)>| (record, "no_match".to_owned(), None, rule.map(|r| r.0), rule.map(|r| r.1));
    let evidence = |record: i64, code: &str| (record, "evidence_only".to_owned(), Some(code.to_owned()), None, None);
    // A would-be case named by the finding for a line that could not be read: no typed rule,
    // and the projector's reason kept beside it.
    let unreadable = |record: i64, code: &str| (record, "would_be_case".to_owned(), Some(code.to_owned()), None, None);
    assert_eq!(
        rows(&lines),
        [
            case(1, 5715, 3),                        // a login accepted over SSH
            case(2, 5710, 5),                        // an SSH login tried for a user that does not exist
            case(3, 5403, 4),                        // this user's first sudo on this host
            case(4, 5501, 3),                        // a login session opened
            quiet(5, Some((5521, 0))),               // a scheduled task's session: named, and it does not alert
            unreadable(6, "journal_text_omitted"),   // a line too long for the agent to carry: a would-be case
            evidence(7, "retain_only_route"),        // a record its host did not mark for detection
            quiet(8, None),                          // a JSON line no rule is about
            quiet(9, Some((31108, 0))),              // an ordinary successful web request
            case(10, 100743, 7),                     // root started a shell with no login session and no terminal
            case(11, 80710, 10),                     // an interface put into promiscuous mode
            case(12, 80710, 10),                     // the same, seen without its system call
            case(13, 550, 7),                        // a watched file changed
        ]
    );
    assert!(lines.iter().all(|d| d.mapped && d.asset == "002" && d.mode == "shadow" && !d.routine));
    // The fixture's records arrive in time order: none is late, ahead or pushed out early.
    assert!(lines.iter().all(|d| !d.late && !d.ahead && !d.forced));
    // Each alert is named by the typed rules. No record of the fixture carries the origin flags
    // and fields the native pack needs (a journal `message_class`, a verified audit record, a
    // file change in a group the pack rates: record 13's group is the fixture's own `test`), so
    // the native pack has no finding on any of them. Record 6 is
    // a verified journal line whose text was left out: the finding for a line that could not be
    // read names it, at level 5.
    let named: Vec<(i64, Option<&str>)> = lines.iter().map(|d| (d.record, d.named_by.as_deref())).collect();
    let typed = [1, 2, 3, 4, 10, 11, 12, 13];
    for (record, by) in named {
        let want = if record == 6 { Some("native") } else { typed.contains(&record).then_some("typed") };
        assert_eq!(by, want, "record {record}");
    }
    for d in &lines {
        let want = (d.record == 6).then_some((spud_detect::UNREADABLE_LINE_CODE, 5));
        assert_eq!(d.native_code.as_deref().zip(d.native_level), want, "record {}", d.record);
    }
    // The per-record decisions above are the same both ways; only `fold = true` adds where each
    // was folded (a version 7 line).
    let folded: Vec<(i64, i64, &str, &str)> = lines
        .iter()
        .filter_map(|d| Some((d.record, d.fold_case?, d.fold_role.as_deref()?, d.fold_kind.as_deref()?)))
        .collect();
    if fold {
        assert_eq!(folded, FOLDED);
        assert!(lines.iter().all(|d| (d.fold_case.is_some()) == (d.schema == agent_decide::DECISION_SCHEMA_V7)));
    } else {
        assert!(folded.is_empty());
        assert!(lines.iter().all(|d| d.schema != agent_decide::DECISION_SCHEMA_V7));
    }
}

/// With cases on and `fold = false`, each alert is one case that carries the rule's plain-words
/// name, and so is the line that could not be read (record 6); nothing else in the fixture
/// becomes a case: nine cases. With `fold = true` (the default) the session-opened line (4) is
/// folded into the accepted login's case (1): eight cases, with the same names.
#[test]
fn with_cases_on_each_alert_is_one_named_case() {
    for fold in [false, true] {
        named_cases(fold);
    }
}

fn named_cases(fold: bool) {
    let (_tmp, state, lines) = decide("on", fold);
    let made: Vec<i64> = lines.iter().filter(|d| d.outcome == "case").map(|d| d.record).collect();
    assert_eq!(made, [1, 2, 3, 4, 6, 10, 11, 12, 13]);
    let folded: Vec<i64> = lines.iter().filter(|d| d.admission.as_deref() == Some("folded")).map(|d| d.record).collect();
    assert_eq!(folded, if fold { vec![4] } else { vec![] });
    assert!(lines.iter().filter(|d| d.outcome == "case" && !folded.contains(&d.record)).all(|d| d.admission.as_deref() == Some("admitted")));
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let mut statement = db.conn().prepare("SELECT body FROM events ORDER BY created,id").unwrap();
    let bodies: Vec<serde_json::Value> =
        statement.query_map([], |r| r.get::<_, String>(0)).unwrap().map(|b| serde_json::from_str(&b.unwrap()).unwrap()).collect();
    let cases: Vec<&serde_json::Value> = bodies.iter().filter(|b| b["manager_input"] == agent_decide::INPUT_NAME).collect();
    assert_eq!(cases.len(), if fold { 8 } else { 9 });
    let login = cases.iter().find(|c| c.get("manager_fold").is_some());
    if fold {
        let login = login.unwrap();
        assert_eq!(login["manager_fold"]["text"], "SSH login by a user, session opened: 2 records");
        assert_eq!(login["manager_fold"]["rules"], serde_json::json!(["5501", "5715"]));
        assert_eq!(login["source_metadata"]["folded"]["records"], 2);
        assert_eq!(login["signature_id"], "5715");
    } else {
        assert!(login.is_none());
    }
    let names: Vec<&str> = cases.iter().filter_map(|c| c["signature"].as_str()).collect();
    // The root-shell rule is the one whose routine check compares the whole rule object, so
    // its case carries that object's own description.
    let root_shell = spud_ingest::routine::fixed_rule("100743").unwrap().get("description").and_then(Value::as_str).unwrap();
    for want in [
        spud_detect::rule_label(5715).unwrap().description,
        spud_detect::rule_label(5403).unwrap().description,
        root_shell,
        spud_detect::rule_label(80710).unwrap().description,
        spud_detect::rule_label(550).unwrap().description,
        "A log line from sudo was too long to read.",
    ] {
        assert!(names.contains(&want), "no case named {want:?} in {names:?}");
    }
}
