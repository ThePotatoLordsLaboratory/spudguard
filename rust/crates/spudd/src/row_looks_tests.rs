//! Row looks through the real path: the manager's stores, `row_now`, the inbox, the intake,
//! the evidence beside the rows (health and the brief's reading), and the console's own rule on it
//! (`spud_console::looks::decide_row`). Every name, path and number here is made up.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use crate::checks::{Checks, ChecksSection};
use spud_console::looks::{RowDecision, RowEvidence, RowWaits, decide_row};
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};

const DAY: i64 = 20_000;
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const DEVICE_B: &str = "2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c";
const DEVICE_C: &str = "3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d";

/// The site's names for the devices, as `[feeds.agents.devices]` gives them (made up).
fn names(pairs: &[(&str, &str, &str)]) -> BTreeMap<String, crate::agent_decide::DeviceName> {
    let text: String = pairs.iter().map(|(device, id, name)| format!("[\"{device}\"]\nagent_id=\"{id}\"\nname=\"{name}\"\n")).collect();
    toml::from_str(&text).unwrap()
}

fn private(path: &Path) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// A live state with the agents' evidence store (the tables the looks read), the hot queue with
/// the checks' tables, and the coordinator's two inboxes.
struct World {
    _dir: tempfile::TempDir,
    state: PathBuf,
    inbox: PathBuf,
    manager: Manager,
    checks: Checks,
    evidence: spud_store::Db,
    devices: BTreeMap<String, crate::agent_decide::DeviceName>,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        private(dir.path());
        let state = dir.path().join("shadow-manager-looks");
        std::fs::create_dir(&state).unwrap();
        private(&state);
        let inbox = dir.path().join("coordinator-looks.sqlite");
        let mut manager = Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
        let section = ChecksSection { coordinator_looks_inbox: Some(inbox.clone()), ..ChecksSection::default() };
        let checks = Checks::open(&mut manager, &section).unwrap();
        let evidence = spud_store::open_rw(
            &DbPath::new(state.join(crate::agent_feed::EVIDENCE_DB)).unwrap(),
            &OpenOptions::rust_owned(),
        )
        .unwrap();
        evidence
            .execute_batch(
                "CREATE TABLE agent_counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);\
                 CREATE TABLE agent_records(id INTEGER PRIMARY KEY, device TEXT NOT NULL, record BLOB);\
                 CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, device TEXT NOT NULL, observed_ms INTEGER NOT NULL, \
                 decided REAL NOT NULL, outcome TEXT NOT NULL DEFAULT 'nothing', rule_level INTEGER, named_by TEXT, \
                 native_level INTEGER, rule_id INTEGER, native_code TEXT);\
                 CREATE TABLE agent_announced(record INTEGER PRIMARY KEY, marker TEXT NOT NULL, reason TEXT, day INTEGER NOT NULL, \
                 mismatch TEXT, hash_status TEXT, completes INTEGER);\
                 CREATE TABLE agent_announced_removals(record INTEGER PRIMARY KEY, asset TEXT NOT NULL, path TEXT NOT NULL, \
                 observed_ms INTEGER NOT NULL, sha256 TEXT, day INTEGER NOT NULL);",
            )
            .unwrap();
        evidence.execute_batch(crate::day_counts::EVIDENCE_TABLES).unwrap();
        let devices: BTreeMap<String, crate::agent_decide::DeviceName> =
            toml::from_str::<BTreeMap<String, crate::agent_decide::DeviceName>>(&format!("[\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host-a\"\n"))
                .unwrap();
        World { _dir: dir, state, inbox, manager, checks, evidence, devices }
    }

    /// A high would-be case `record` decided on `DAY` and counted in the group of rule 5402 on
    /// host A, by this build's own counting transaction ([`crate::day_counts`]).
    fn grouped(&self, record: i64) {
        self.grouped_on(DEVICE, record);
    }

    /// [`World::grouped`] on another device.
    fn grouped_on(&self, device: &str, record: i64) {
        let conn = self.evidence.conn();
        let at = (DAY * 86_400 + 60) as f64;
        crate::day_counts::decisions_begin(conn, at).unwrap();
        conn.execute(
            "INSERT INTO agent_decisions(record,device,observed_ms,decided,outcome,rule_level,named_by,rule_id) \
             VALUES(?1,?2,?3,?4,'would_be_case',12,'typed',5402)",
            params![record, device, DAY * 86_400_000, at],
        )
        .unwrap();
        let count = crate::day_counts::DecisionCount {
            record,
            device,
            outcome: "would_be_case",
            rule: Some("5402".to_owned()),
            level: Some(12),
            expected: false,
            unreadable: false,
        };
        crate::day_counts::decision_written(conn, at, &count).unwrap();
        conn.execute("INSERT INTO agent_counters VALUES('decide_records',1) ON CONFLICT(name) DO UPDATE SET value=value+1", []).unwrap();
        crate::day_counts::decisions_end(conn, 1, at).unwrap();
    }

    /// The high would-be case `record` taken off its group: an announced replacement completed it.
    fn taken_off(&self, record: i64) {
        let conn = self.evidence.conn();
        conn.execute(
            "INSERT INTO agent_announced(record,marker,reason,day,completes) VALUES(?1,'announced','upgrade',?2,?3)",
            params![record + 100_000, DAY, record],
        )
        .unwrap();
        crate::day_counts::removal_completed(conn, record).unwrap();
    }

    /// An older build decides one more high would-be case of the group between two of this
    /// build's batches: it moves the store's total and the group's count, not the group's mark.
    fn older_build_grouped(&self, rule: &str) {
        let conn = self.evidence.conn();
        conn.execute("INSERT INTO agent_counters VALUES('decide_records',1) ON CONFLICT(name) DO UPDATE SET value=value+1", []).unwrap();
        conn.execute(
            "INSERT INTO agent_decision_days(day,device,name,count) VALUES(?1,?2,?3,1) \
             ON CONFLICT(day,device,name) DO UPDATE SET count=count+1",
            params![DAY, DEVICE, format!("wb_high:{rule}")],
        )
        .unwrap();
    }

    /// A change of `path` (below a made-up root) on host A that matched no announcement.
    fn unmatched(&self, record: i64, value: &str) {
        let data = spud_proto::map_of([
            ("root_path", Value::from("/srv/example/watched")),
            ("path", Value::Object(spud_proto::map_of([("value", Value::from(value))]))),
        ]);
        let bytes = spud_wire::msg::EventRecord {
            source: "fim".into(),
            boot_id: None,
            cursor: None,
            observed_ms: DAY * 86_400_000,
            received_ms: DAY * 86_400_000,
            truncated: false,
            gap: false,
            body: Value::Object(spud_proto::map_of([("data", Value::Object(data))])),
        }
        .canonical_bytes(16_384)
        .unwrap();
        self.evidence.execute("INSERT INTO agent_records(id,device,record) VALUES(?1,?2,?3)", params![record, DEVICE, bytes]).unwrap();
        self.evidence
            .execute(
                "INSERT INTO agent_decisions(record,device,observed_ms,decided) VALUES(?1,?2,?3,?4)",
                params![record, DEVICE, DAY * 86_400_000, (DAY * 86_400) as f64],
            )
            .unwrap();
        self.evidence
            .execute(
                "INSERT INTO agent_announced(record,marker,reason,day,mismatch) VALUES(?1,'announcement_mismatch','upgrade',?2,'other_content')",
                params![record, DAY],
            )
            .unwrap();
    }

    /// The stored brief of `DAY` with these counts: the high cases listed one by one (by these
    /// made-up event ids), all of them unless `high` is `None` (then the count is unknown).
    fn brief(&self, high: Option<&[&str]>, mismatches: u64) {
        let high_cases = match high {
            Some(ids) => serde_json::json!({"count": ids.len(), "partial": false,
                "listed": ids.iter().map(|id| serde_json::json!({"event_id": id, "level": "high"})).collect::<Vec<_>>()}),
            None => serde_json::json!({"count": null, "partial": false, "listed": []}),
        };
        let n = high.map(|ids| ids.len() as u64 + mismatches);
        let brief = serde_json::json!({"schema": crate::daily_brief::SCHEMA, "day": crate::brief_days::date(DAY), "day_number": DAY,
            "needs_a_person": {"count": n, "complete": true, "high_cases": high_cases,
                "announcement_mismatches": {"count": mismatches, "by_reason": {"other_content": mismatches}},
                "silent_devices": {"count": 0}, "failing_sources": {"count": 0}, "stores_filling": {"count": 0},
                "steps_failing": {"count": 0}, "lasting_errors": {"count": 0}, "stall_messages": {"count": null, "read": false}}});
        let dir = self.state.join(crate::daily_brief::BRIEFS_DIR);
        spud_store::fs::ensure_private_dir(&dir).unwrap();
        let path = dir.join(format!("{}.json", crate::brief_days::date(DAY)));
        if !path.exists() {
            spud_store::fs::create_private_file_excl(&path).unwrap();
        }
        spud_store::fs::write_private_file_atomic(&path, serde_json::to_vec(&brief).unwrap().as_slice()).unwrap();
    }

    /// The row as `record-look --show` reads it now.
    fn show(&self, subject: &Subject) -> RowNow {
        row_now(&self.state, &self.devices, subject).unwrap()
    }

    /// Record a look against the mark `seen` (as `record-look --mark` does: the row read now, the
    /// look refused when its mark is another), and take it in at `taken`.
    fn look_at(&mut self, subject: &Subject, seen: &str, answer: &str, wrong: Option<&str>, taken: f64) -> Result<RowNow> {
        let row = row_now(&self.state, &self.devices, subject)?;
        let look = NewLook { subject: subject.clone(), answer: answer.into(), wrong: wrong.map(Into::into), reason: "my own install".into() };
        record(&self.inbox, &look, seen, &row, taken - 10.0)?;
        self.checks.pass(&mut self.manager, taken);
        Ok(row)
    }

    /// Record a look against the mark the row shows now, and take it in at `taken`.
    fn look(&mut self, subject: &Subject, answer: &str, wrong: Option<&str>, taken: f64) -> RowNow {
        let seen = self.show(subject).mark;
        self.look_at(subject, &seen, answer, wrong, taken).unwrap()
    }

    fn conn(&self) -> &Connection {
        self.manager.queue.0.db().conn()
    }

    /// A health record's evidence beside today's rows, as the deciding step and `annotate` make it.
    fn health(&self, now: f64) -> serde_json::Value {
        let label = |device: &str| crate::agent_decide::machine_label(&self.devices, device);
        let marks = group_marks(self.evidence.conn(), DAY, label).unwrap();
        let count = marks.get(&("host-a".to_owned(), "5402".to_owned())).map_or(0, |(_, n)| *n);
        let mut high = serde_json::json!({"groups": [["host-a", "5402", count]]});
        add_group_looks(&mut high, &marks);
        let mut changes = Vec::new();
        for m in crate::daily_brief::unresolved_marks(self.evidence.conn(), DAY, 12).unwrap() {
            let path = crate::agent_decide::listed_path(self.evidence.conn(), m.record).unwrap();
            changes.push(change_entry(&label(&m.device), path.as_deref(), m.record));
        }
        let mut health = serde_json::json!({"agent_cases": {
            "high_today": high,
            "announcements": {"unresolved_looks": changes},
        }});
        annotate(&mut health, self.conn(), now);
        health
    }
}

const NOW: f64 = (DAY * 86_400 + 3_600) as f64;
const READ_AT: f64 = (DAY * 86_400 + 7_200) as f64;

fn group() -> Subject {
    Subject::Group { day: DAY, machine: "host-a".into(), rule: "5402".into() }
}

fn decided(entry: &serde_json::Value, day: Option<u64>) -> RowDecision {
    decide_row(&RowEvidence::from_json(entry, day).unwrap(), READ_AT)
}

const CLEAR: Option<&str> = Some("did_not_need_me");

fn change(record: i64) -> Subject {
    Subject::Change { day: DAY, machine: "host-a".into(), path: "/srv/example/watched/a.conf".into(), record }
}

/// A group's mark as the manager makes it, from its epoch and each device's added count.
fn gm(epoch: i64, who: &[(&str, i64)]) -> String {
    group_mark(epoch, &who.iter().map(|(d, n)| ((*d).to_owned(), *n)).collect())
}

/// Z11: the mark's exact shape: `e<epoch>-<added>-` and 16 hex digits of the SHA-256 of the
/// canonical `[[device, added], ...]` in key order; it fits a mark the console reads.
#[test]
fn a_group_s_mark_is_its_epoch_its_added_count_and_who_added_them() {
    let digest = spud_proto::digest::sha256_hex(format!("[[\"{DEVICE}\",2],[\"{DEVICE_B}\",1]]").as_bytes());
    let mark = gm(4, &[(DEVICE_B, 1), (DEVICE, 2)]);
    assert_eq!(mark, format!("e4-3-{}", &digest.as_str()[..16]));
    assert!(spud_console::looks::is_mark(&gm(i64::MAX, &[(DEVICE, i64::MAX)])), "the widest fits");
    assert_eq!(gm(i64::MAX, &[(DEVICE, i64::MAX)]).len(), 57);
    assert_ne!(gm(0, &[(DEVICE, 1)]), gm(0, &[(DEVICE_B, 1)]), "another device, the same count");
    assert_ne!(gm(0, &[(DEVICE, 2), (DEVICE_B, 1)]), gm(0, &[(DEVICE, 1), (DEVICE_B, 2)]), "the same total, other shares");
}

/// The twelfth reading, next: an inbox that cannot be read is said as failing, not as reading.
#[test]
fn an_inbox_that_cannot_be_read_is_not_said_to_be_reading() {
    let mut w = World::new();
    let db = spud_store::open_rw(&DbPath::new(&w.inbox).unwrap(), &OpenOptions::python_shared()).unwrap();
    db.execute_batch("CREATE TABLE inbox(key TEXT PRIMARY KEY,value TEXT NOT NULL);INSERT INTO inbox VALUES('format','spudguard.coordinator-row-looks.v1');").unwrap();
    drop(db);
    w.checks.pass(&mut w.manager, NOW);
    let h = w.checks.health(&w.manager, NOW);
    assert!(h["row_looks"]["last_error"].is_string(), "{h}");
    assert_eq!(h["row_looks"]["state"], "read_failing", "{h}");
}

fn group_entry(h: &serde_json::Value) -> serde_json::Value {
    h["agent_cases"]["high_today"]["group_looks"][0].clone()
}

/// Z3: a subject that cannot be found is refused with a plain word; `--show` prints the row now.
#[test]
fn record_look_refuses_a_subject_that_does_not_exist() {
    let w = World::new();
    let refused = |s: &Subject| row_now(&w.state, &w.devices, s).unwrap_err().code();
    assert_eq!(refused(&group()), "look_no_such_group");
    assert_eq!(refused(&Subject::Group { day: DAY, machine: "host-b".into(), rule: "5402".into() }), "look_no_such_group");
    assert_eq!(refused(&change(30)), "look_no_such_change");
    let brief = Subject::BriefRow { day: DAY, kind: "high_cases".into() };
    assert_eq!(refused(&brief), "look_no_stored_brief");
    w.brief(None, 2);
    assert_eq!(refused(&brief), "look_brief_count_unknown");
    // Found: the row now.
    w.grouped(7);
    w.grouped(9);
    let g = w.show(&group());
    assert_eq!((g.mark.as_str(), g.count, g.record, g.refused), (gm(0, &[(DEVICE, 2)]).as_str(), 2, None, None));
    w.unmatched(30, "a.conf");
    assert_eq!(w.show(&change(30)), RowNow { mark: "r30".into(), count: 1, record: Some(30), refused: None });
    assert_eq!(refused(&change(31)), "look_no_such_change", "another record of the path");
    let elsewhere = Subject::Change { day: DAY, machine: "host-a".into(), path: "/srv/example/watched/b.conf".into(), record: 30 };
    assert_eq!(refused(&elsewhere), "look_no_such_change", "the record under another path");
    // A day's row the brief only counts: shown, and a look about it is refused.
    let mismatches = Subject::BriefRow { day: DAY, kind: "announcement_mismatches".into() };
    let m = w.show(&mismatches);
    assert_eq!((m.count, m.refused), (2, Some(NOT_LISTED)));
    assert!(m.mark.starts_with('b') && m.mark.len() == 33, "{}", m.mark);
    // `--show`'s line.
    let line = g.to_json(&group());
    assert_eq!(line, serde_json::json!({"kind": "group", "day": DAY, "machine": "host-a", "rule": "5402", "path": null,
        "brief_kind": null, "mark": gm(0, &[(DEVICE, 2)]), "count": 2, "record": null, "look_refused": null}));
    // Refused before anything is written: a subject of no kind's shape, a reason the inbox could
    // never hold, a mark that is no mark, a row only counted.
    let look = |subject: Subject, reason: &str| NewLook { subject, answer: "right".into(), wrong: None, reason: reason.into() };
    let bad = look(Subject::BriefRow { day: DAY, kind: "made_up".into() }, "x");
    assert_eq!(record(&w.inbox, &bad, &g.mark, &g, NOW).unwrap_err().code(), "look_subject_invalid");
    assert_eq!(record(&w.inbox, &look(group(), &"r".repeat(201)), &g.mark, &g, NOW).unwrap_err().code(), "check_reason_invalid");
    assert_eq!(record(&w.inbox, &look(group(), "x"), "e0 2", &g, NOW).unwrap_err().code(), "look_mark_invalid");
    assert_eq!(record(&w.inbox, &look(mismatches, "x"), &m.mark, &m, NOW).unwrap_err().code(), NOT_LISTED);
    assert!(!w.inbox.exists(), "nothing was written");
}

/// Z3, Z10 (4): a look recorded against a mark the row no longer has is refused, and nothing is
/// written.
#[test]
fn a_look_against_an_old_mark_is_refused() {
    let mut w = World::new();
    w.grouped(7);
    let seen = w.show(&group()).mark;
    w.grouped(8);
    assert_eq!(w.look_at(&group(), &seen, "wrong", CLEAR, NOW).unwrap_err().code(), "look_row_changed");
    assert!(matches!(kept(w.conn(), &group()).unwrap(), Ok(None)));
    let now = w.show(&group()).mark;
    assert_ne!(now, seen);
    w.look_at(&group(), &now, "wrong", CLEAR, NOW).unwrap();
    assert_eq!(decided(&group_entry(&w.health(NOW)), None), RowDecision::LookedAt);
}

/// Finding 1 (Z1, Z2): a group looked at waits again whenever a member is ADDED, whatever its
/// record number: a lower-numbered member released after the look too; a member taken off does
/// not make it wait; one taken off and another added (the same count) does. The look keeps the
/// count it covered.
#[test]
fn a_group_looked_at_waits_again_when_a_member_is_added_whatever_its_number() {
    let mut w = World::new();
    w.grouped(9);
    assert_eq!(decided(&group_entry(&w.health(NOW)), None), RowDecision::Waits(RowWaits::NoLook));
    w.look(&group(), "wrong", CLEAR, NOW);
    assert_eq!(decided(&group_entry(&w.health(NOW)), None), RowDecision::LookedAt);
    // A member with a lower record number, released after the look.
    w.grouped(7);
    let entry = group_entry(&w.health(NOW));
    assert_eq!(decided(&entry, None), RowDecision::Waits(RowWaits::Changed));
    assert_eq!((entry["look"]["count"].as_u64(), entry["look"]["mark"].as_str(), entry["mark"].as_str()), (Some(1), Some(gm(0, &[(DEVICE, 1)]).as_str()), Some(gm(0, &[(DEVICE, 2)]).as_str())));
    w.look(&group(), "wrong", CLEAR, NOW);
    assert_eq!(decided(&group_entry(&w.health(NOW)), None), RowDecision::LookedAt);
    // One taken off: what is left was covered.
    w.taken_off(9);
    let h = w.health(NOW);
    assert_eq!((decided(&group_entry(&h), None), h["agent_cases"]["high_today"]["groups"][0][2].as_i64()), (RowDecision::LookedAt, Some(1)));
    // Another added: the same count as at the look, and it waits again.
    w.grouped(5);
    let h = w.health(NOW);
    assert_eq!((decided(&group_entry(&h), None), h["agent_cases"]["high_today"]["groups"][0][2].as_i64()), (RowDecision::Waits(RowWaits::Changed), Some(2)));
}

/// Z2: an older build deciding in between (it adds members without raising their marks) changes
/// every group's mark at once, through the epoch: a look recorded before covers nothing after.
#[test]
fn an_older_build_deciding_in_between_changes_every_group_s_mark() {
    let mut w = World::new();
    w.grouped(7);
    w.look(&group(), "wrong", CLEAR, NOW);
    assert_eq!(decided(&group_entry(&w.health(NOW)), None), RowDecision::LookedAt);
    w.older_build_grouped("5402");
    w.older_build_grouped("5710");
    // Until this build decides again, the mark is as it was (the older build raised nothing).
    // When it does, it sees the store's total moved without it: a new epoch; and the group the
    // older build began starts from its count.
    w.grouped(8);
    let entry = group_entry(&w.health(NOW));
    assert_eq!(entry["mark"], gm(1, &[(DEVICE, 2)]));
    assert_eq!(decided(&entry, None), RowDecision::Waits(RowWaits::Changed));
    let other = Subject::Group { day: DAY, machine: "host-a".into(), rule: "5710".into() };
    assert_eq!(w.show(&other), RowNow { mark: gm(1, &[(DEVICE, 1)]), count: 1, record: None, refused: None });
}

/// Z2: the groups already there the first time this build counts start from their count then.
#[test]
fn groups_already_there_start_from_their_count() {
    let w = World::new();
    w.older_build_grouped("5402");
    w.older_build_grouped("5402");
    assert_eq!(row_now(&w.state, &w.devices, &group()).unwrap_err().code(), "look_row_not_whole", "no mark yet: no look");
    w.grouped(8);
    assert_eq!(w.show(&group()), RowNow { mark: gm(0, &[(DEVICE, 3)]), count: 3, record: None, refused: None });
}

/// Z11 (twelfth reading, finding 1): a group's mark names its contributors. Devices renamed so
/// that another device now carries the looked-at name, and one contributor swapped for another
/// with the same added count inside a shared name: both wait again.
#[test]
fn a_group_s_mark_changes_when_its_contributors_change_under_one_name() {
    let mut w = World::new();
    w.devices = names(&[(DEVICE, "002", "host-a"), (DEVICE_B, "003", "host-b")]);
    w.grouped_on(DEVICE, 7);
    w.grouped_on(DEVICE_B, 8);
    w.look(&group(), "wrong", CLEAR, NOW);
    assert_eq!(decided(&group_entry(&w.health(NOW)), None), RowDecision::LookedAt);
    // Renamed: A is host-c, B is host-a; the manager restarts with the new names.
    w.devices = names(&[(DEVICE, "002", "host-c"), (DEVICE_B, "003", "host-a")]);
    let entry = group_entry(&w.health(NOW));
    assert_eq!(decided(&entry, None), RowDecision::Waits(RowWaits::Changed), "another device's case under the old look: {entry}");
    // Back to one name shared by A and C, looked at; then C swapped for B (one case each).
    let mut w = World::new();
    w.devices = names(&[(DEVICE, "002", "host-a"), (DEVICE_B, "003", "host-b"), (DEVICE_C, "004", "host-a")]);
    w.grouped_on(DEVICE, 7);
    w.grouped_on(DEVICE_B, 8);
    w.grouped_on(DEVICE_C, 9);
    w.look(&group(), "wrong", CLEAR, NOW);
    let before = group_entry(&w.health(NOW));
    assert_eq!(decided(&before, None), RowDecision::LookedAt);
    w.devices = names(&[(DEVICE, "002", "host-a"), (DEVICE_B, "003", "host-a"), (DEVICE_C, "004", "host-c")]);
    let after = group_entry(&w.health(NOW));
    assert_ne!(after["mark"], before["mark"]);
    assert_eq!(decided(&after, None), RowDecision::Waits(RowWaits::Changed), "the same count, another contributor");
}

/// Z2, Z10 (3): two changes of one path are two rows; one look clears one.
#[test]
fn two_changes_of_one_path_are_two_rows() {
    let mut w = World::new();
    w.unmatched(30, "a.conf");
    w.unmatched(31, "a.conf");
    w.look(&change(30), "wrong", CLEAR, NOW);
    let h = w.health(NOW);
    let changes = h["agent_cases"]["announcements"]["unresolved_looks"].as_array().unwrap().clone();
    let of = |record: u64| changes.iter().find(|c| c["record"] == record).unwrap();
    assert_eq!(decided(of(30), None), RowDecision::LookedAt);
    assert_eq!(decided(of(31), None), RowDecision::Waits(RowWaits::NoLook));
    assert_eq!((of(30)["mark"].as_str(), of(30)["look"]["mark"].as_str()), (Some("r30"), Some("r30")));
}

/// R9: the newest look by the sequence of intake decides, in both orders of answer; the count of
/// looks is kept.
#[test]
fn two_looks_about_one_subject_in_both_orders() {
    let mut w = World::new();
    w.grouped(7);
    w.look(&group(), "wrong", CLEAR, NOW);
    w.look(&group(), "wrong", Some("needed_me"), NOW);
    let entry = group_entry(&w.health(NOW));
    assert_eq!(decided(&entry, None), RowDecision::Waits(RowWaits::CoordinatorNote));
    assert_eq!(entry["looks"], 2);
    w.look(&group(), "wrong", CLEAR, NOW);
    let entry = group_entry(&w.health(NOW));
    assert_eq!((decided(&entry, None), entry["looks"].as_u64()), (RowDecision::LookedAt, Some(3)));
    assert_eq!(entry["look"]["reason"], "my own install");
}

/// Finding 2 (Z2): a look about a day's row counts only when taken in on a later day; the brief
/// written again saying the same about the same keeps it; with other members at the same count,
/// or at a lower count, the row waits again.
#[test]
fn a_day_row_waits_again_when_the_brief_says_other_members_at_any_count() {
    let mut w = World::new();
    w.brief(Some(&["evt-a", "evt-b", "evt-c"]), 0);
    let row = Subject::BriefRow { day: DAY, kind: "high_cases".into() };
    let served = |w: &World| brief_rows(&crate::daily_brief::read_brief(&w.state, DAY).unwrap().unwrap(), Some(w.conn())).unwrap();
    let next = NOW + 86_400.0;
    let at = |w: &World| decide_row(&RowEvidence::from_json(&served(w)["high_cases"], Some(DAY as u64)).unwrap(), next + 60.0);
    // Taken in on the day itself: the day was not closed.
    w.look(&row, "wrong", CLEAR, NOW);
    let rows = served(&w);
    assert!(rows.get("announcement_mismatches").is_none(), "a kind counted zero is not a row");
    assert_eq!(decide_row(&RowEvidence::from_json(&rows["high_cases"], Some(DAY as u64)).unwrap(), READ_AT), RowDecision::Waits(RowWaits::SameDay));
    // Taken in the next day: it counts.
    w.look(&row, "wrong", CLEAR, next);
    assert_eq!(served(&w)["day_number"], DAY);
    assert_eq!(at(&w), RowDecision::LookedAt);
    assert_eq!(served(&w)["high_cases"]["look"]["count"], 3);
    // Written again, the same about the same: it stays cleared.
    w.brief(Some(&["evt-a", "evt-b", "evt-c"]), 0);
    assert_eq!(at(&w), RowDecision::LookedAt);
    // Other members at the same count.
    w.brief(Some(&["evt-a", "evt-b", "evt-d"]), 0);
    assert_eq!(at(&w), RowDecision::Waits(RowWaits::Changed));
    // Looked at again, then a lower count.
    w.look(&row, "wrong", CLEAR, next);
    assert_eq!(at(&w), RowDecision::LookedAt);
    w.brief(Some(&["evt-a", "evt-b"]), 0);
    assert_eq!(at(&w), RowDecision::Waits(RowWaits::Changed));
    // A hot queue that cannot be read: each row has one unreadable row and waits.
    let unread = brief_rows(&crate::daily_brief::read_brief(&w.state, DAY).unwrap().unwrap(), None).unwrap();
    assert_eq!(decide_row(&RowEvidence::from_json(&unread["high_cases"], Some(DAY as u64)).unwrap(), next), RowDecision::Waits(RowWaits::Unreadable));
}

/// R9: at most `MAX_SUBJECTS` subjects; the oldest day goes first, counted as forgotten.
#[test]
fn the_subjects_kept_are_bounded_oldest_day_first() {
    let w = World::new();
    let tx = w.conn();
    for k in 0..=MAX_SUBJECTS {
        let look = LookRow {
            seq: k + 1,
            at: 1,
            actor: COORDINATOR.into(),
            subject: Subject::BriefRow { day: DAY + k, kind: "high_cases".into() },
            mark: "b0".into(),
            count: 0,
            answer: "right".into(),
            wrong: None,
            reason: "r".into(),
        };
        take(tx, &look, NOW).unwrap();
    }
    bound(tx).unwrap();
    assert_eq!(forgotten(tx), Some(1));
    let oldest = Subject::BriefRow { day: DAY, kind: "high_cases".into() };
    assert!(matches!(kept(tx, &oldest).unwrap(), Ok(None)), "the oldest day went first");
}

/// The longest the evidence beside the rows can be in a health record (Z9), in bytes, as
/// [`the_looks_at_their_worst_in_bytes`] computes it; the documents say this number.
pub(crate) const LOOKS_WORST_BYTES: usize = 32_908;

/// Z9: the worst case of the looks in the health record, computed in bytes from what is
/// permitted: 8 groups and 12 changes, each with the longest machine name (48 characters of four
/// bytes each: `display_name` keeps any alphanumeric character), the longest rule (64 characters)
/// and path (64 characters of four bytes: `folder_text`), the widest numbers, an 80-character mark
/// on the row and on the look, the longest code, and a reason of 200 characters of four bytes
/// each (a quote or a backslash, escaped, is two bytes; control characters are refused), plus
/// `row_looks` with the widest `forgotten`.
#[test]
fn the_looks_at_their_worst_in_bytes() {
    use spud_console::looks::{Look, RowEvidence, RowLook};
    let wide = '\u{1D400}';
    assert_eq!(wide.len_utf8(), 4);
    let code = spud_console::answers::Wrong::ALL.iter().map(|w| w.code()).max_by_key(|c| c.len()).unwrap();
    let mark = "~".repeat(spud_console::looks::MAX_MARK_CHARS);
    let look = RowLook {
        look: Look {
            who: Some(COORDINATOR.into()),
            at: Some(i64::MIN as f64),
            answer: Some("wrong".into()),
            code: Some(code.into()),
            reason: Some(wide.to_string().repeat(crate::checks::REASON_CHARS)),
        },
        mark: Some(mark.clone()),
        count: Some(u64::MAX),
        taken_day: Some(u64::MAX),
    };
    let evidence = |record: Option<u64>| RowEvidence { mark: Some(mark.clone()), record, day: None, look: Some(look.clone()), looks: u64::MAX, unreadable: u64::MAX };
    let entry = |key: serde_json::Value, record: Option<u64>| {
        let mut e = key;
        for (k, v) in evidence(record).to_json().as_object().unwrap() {
            e[k] = v.clone();
        }
        e
    };
    let machine = wide.to_string().repeat(crate::agent_watch::MAX_NAME_CHARS);
    let groups: Vec<serde_json::Value> = (0..8).map(|_| entry(serde_json::json!({"machine": machine, "rule": "r".repeat(64)}), None)).collect();
    let path = wide.to_string().repeat(crate::agent_decide::MAX_LISTED_PATH_CHARS);
    let changes: Vec<serde_json::Value> =
        (0..12).map(|_| entry(serde_json::json!({"machine": machine, "path": path, "record": u64::MAX}), Some(u64::MAX))).collect();
    let row_looks = serde_json::json!({"forgotten": u64::MAX});
    // As they sit in the record: each member's name, its value, and the separators.
    let member = |name: &str, v: &serde_json::Value| serde_json::to_vec(&serde_json::json!({name: v})).unwrap().len() - 1;
    let bytes = member(GROUP_LOOKS_MEMBER, &serde_json::json!(groups))
        + member(UNRESOLVED_LOOKS_MEMBER, &serde_json::json!(changes))
        + member(spud_console::looks::ROW_LOOKS, &row_looks);
    eprintln!("the row looks at their worst: {bytes} bytes");
    assert_eq!(bytes, LOOKS_WORST_BYTES, "the documents say this number");
    assert!(bytes < crate::live::HEALTH_LIMIT_BYTES, "{bytes}");
}

const GROUP_LOOKS_MEMBER: &str = spud_console::looks::GROUP_LOOKS;
const UNRESOLVED_LOOKS_MEMBER: &str = spud_console::looks::UNRESOLVED_LOOKS;

/// R7: the looks beside the rows are cut before anything else when the record is too large, and
/// the record says so; the rows themselves stay.
#[test]
fn the_health_record_cuts_the_looks_first_at_its_size_limit() {
    let reason = '\u{1D400}'.to_string().repeat(200);
    let one = |key: serde_json::Value| {
        let mut e = serde_json::json!({"mark": "~".repeat(80), "looks": 1, "unreadable": 0,
            "look": {"who": "coordinator", "at": 1.8e9, "answer": "wrong", "code": "did_not_need_me", "reason": reason, "mark": "~".repeat(80), "count": 9, "taken_day": 20_000}});
        for (k, v) in key.as_object().unwrap() {
            e[k] = v.clone();
        }
        e
    };
    let groups: Vec<serde_json::Value> = (0..8).map(|_| one(serde_json::json!({"machine": "host-a", "rule": "5402"}))).collect();
    let changes: Vec<serde_json::Value> = (0..12).map(|i| one(serde_json::json!({"machine": "host-a", "path": "/srv/example/a.conf", "record": i}))).collect();
    let mut health = serde_json::json!({
        "agent_cases": {"high_today": {"groups": [["host-a", "5402", 1]], "group_looks": groups},
                        "announcements": {"unresolved_list": [["host-a", "/srv/example/watched/a.conf", "other_content", 1]], "unresolved_looks": changes},
                        "row_looks": {"forgotten": 0}},
        "padding": "x".repeat(4_000),
    });
    let limit = serde_json::to_vec(&health).unwrap().len() - 1_000;
    crate::live::shorten_health(&mut health, limit);
    assert!(serde_json::to_vec(&health).unwrap().len() <= limit);
    assert_eq!(health["health_shortened"]["row_looks_cut"], true);
    assert!(health["agent_cases"]["high_today"].get("group_looks").is_none());
    assert!(health["agent_cases"]["announcements"].get("unresolved_looks").is_none());
    assert_eq!(health["agent_cases"]["high_today"]["groups"].as_array().unwrap().len(), 1, "the rows stay");
    assert_eq!(health["agent_cases"]["announcements"]["unresolved_list"].as_array().unwrap().len(), 1);
    assert!(health["agent_cases"].get("row_looks").is_some());
}

/// A store of the live build (`b72d4907`) opened by this build and then again by the live build:
/// this build adds its three tables beside the checks' (an older build runs its own schema, which
/// names none of them, and leaves them alone); its looks are kept across the return.
#[test]
fn a_store_of_the_live_build_opens_here_and_again_there() {
    let mut w = World::new();
    w.grouped(7);
    w.look(&group(), "wrong", Some("did_not_need_me"), NOW);
    // The live build opens the store: its own schema of the checks, unchanged by this build.
    w.conn().execute_batch(crate::checks::SCHEMA).unwrap();
    w.conn().execute("INSERT INTO manager_coordinator_checks(seq,at,day,taken,case_id,answer,wrong,case_exists) VALUES(1,1,0,1.0,'evt-x','right',NULL,1)", []).unwrap();
    // This build again.
    let section = ChecksSection { coordinator_looks_inbox: Some(w.inbox.clone()), ..ChecksSection::default() };
    Checks::open(&mut w.manager, &section).unwrap();
    assert!(matches!(kept(w.conn(), &group()).unwrap(), Ok(Some(_))));
    assert_eq!(decided(&w.health(NOW)["agent_cases"]["high_today"]["group_looks"][0], None), RowDecision::LookedAt);
}

/// Z6: a health record is returned only as it was measured, its marker included. On the boundary
/// (the record fits once the looks are out, but not with the marker): with a device member left to
/// cut it is cut and the record fits; with nothing left it says `still_over`.
#[test]
fn a_shortened_record_is_measured_with_its_marker() {
    let looks: Vec<serde_json::Value> = (0..8).map(|_| serde_json::json!({"machine": "host-a", "rule": "5402", "pad": "x".repeat(400)})).collect();
    let size = |v: &serde_json::Value| serde_json::to_vec(v).unwrap().len();
    for with_device in [false, true] {
        let mut health = serde_json::json!({"agent_cases": {"high_today": {"groups": [], "group_looks": looks}}, "padding": "y".repeat(2_000)});
        if with_device {
            health["agent_devices"] = serde_json::json!({"named": [{"agent_id": "002", "health": {"seen": true, "fault_detail": {"pad": "z".repeat(300)}}}]});
        }
        let mut without = health.clone();
        without["agent_cases"]["high_today"].as_object_mut().unwrap().remove("group_looks");
        // Fits by ten bytes without the looks; the marker is longer than that.
        let limit = size(&without) + 10;
        crate::live::shorten_health(&mut health, limit);
        let out = size(&health);
        let marker = &health["health_shortened"];
        assert_eq!(marker["row_looks_cut"], true, "{marker}");
        if with_device {
            assert!(out <= limit, "{out} > {limit}: {marker}");
            assert!(marker.get("still_over").is_none(), "{marker}");
        } else {
            assert_eq!(marker["still_over"], true, "nothing else to cut: said so ({out} > {limit})");
            assert!(marker["bytes_after"].is_u64(), "{marker}");
        }
    }
}

/// The health record as the manager serves it at `now`, written where the console reads it and
/// read back through the console's reader ([`crate::live_console::LiveReader`]): the deciding
/// step's own pieces for today (`high_today`, the groups' marks, today's unmatched changes and
/// their entries), the looks added from the hot queue ([`annotate`]) and the shortening, in a
/// fixed frame for the members this test does not make.
fn served_health(w: &World, now: f64) -> serde_json::Value {
    use spud_console::live::{LiveReading, LiveSource};
    let conn = w.evidence.conn();
    let today = now.div_euclid(86_400.0) as i64;
    let label = |device: &str| crate::agent_decide::machine_label(&w.devices, device);
    let mut high = crate::day_counts::high_today(conn, today, label).unwrap();
    add_group_looks(&mut high, &group_marks(conn, today, label).unwrap());
    let day = crate::daily_brief::announcement_day(conn, today).unwrap();
    let (mut list, mut looks) = (Vec::new(), Vec::new());
    for m in crate::daily_brief::unresolved_marks(conn, today, 12).unwrap() {
        let path = crate::agent_decide::listed_path(conn, m.record).unwrap();
        list.push(serde_json::json!([label(&m.device), path, m.code, 60]));
        looks.push(change_entry(&label(&m.device), path.as_deref(), m.record));
    }
    let mut health = serde_json::json!({
        "generated_at": now - 40.0, "mode": "shadow_live", "publication": "none", "model": "configured_models", "execution": "none",
        "notifications": {"sent": 0, "failed": 0},
        "feeds": {"agents": {"state": "following", "bytes_behind": 0, "lines_read": 10, "admitted": 10, "rejected": {}, "paused_polls": 0, "gaps": 0, "last_error": null}},
        "agent_devices": {"silent_after_seconds": 900, "named": [{"agent_id": "002", "name": "host-a", "delivered": true, "silent_seconds": 20,
            "named_seconds": 864_000, "health": {"seen": true, "age_seconds": 30, "fault_latched": false, "sources_reported": true,
            "failing_sources": [], "failing_count": 0, "sources_omitted": 0}}],
            "unnamed": {"devices": 0, "silent": 0}, "watch_holes": {"sensors": 0, "folders_by_reason": {}, "root_readers_not_working": 0}},
        "agent_cases": {"mode": "shadow",
            "announcements": {"live": 0, "announced": 0, "mismatch": list.len(), "note_error": null, "unresolved": day.unresolved(),
                "not_comparable": day.not_comparable(), "removals_completed": 0, "unresolved_list": list, "unresolved_looks": looks},
            "high_today": high},
        "review": {"state": "active", "verdict_version": {"fallback_today": false}, "today": {"by_outcome": {"verdict": 12, "invalid_answer": 0, "timeout": 0, "transport_error": 0, "contract_unsupported": 0}}},
        "last_upkeep_error": null,
    });
    annotate(&mut health, w.conn(), now);
    crate::live::shorten_health(&mut health, crate::live::HEALTH_LIMIT_BYTES);
    let path = w.state.join("health.json");
    if !path.exists() {
        spud_store::fs::create_private_file_excl(&path).unwrap();
    }
    spud_store::fs::write_private_file_atomic(&path, serde_json::to_vec(&health).unwrap().as_slice()).unwrap();
    let reader = crate::live_console::LiveReader::open(&w.state, crate::live_console::Budget::default()).unwrap();
    match LiveSource::health(&reader) {
        LiveReading::Available(h) => h,
        other => panic!("the health record as served: {other:?}"),
    }
}

/// The newest stored brief as the console's reader serves it, `row_looks` beside it.
fn served_brief(w: &World) -> serde_json::Value {
    use spud_console::live::{LiveReading, LiveSource};
    let reader = crate::live_console::LiveReader::open(&w.state, crate::live_console::Budget::default()).unwrap();
    match LiveSource::brief(&reader) {
        LiveReading::Available(b) => b,
        other => panic!("the brief as served: {other:?}"),
    }
}

/// Z10: the manager's real evidence joined to the console's rendered Needs you page. A store with
/// a group, changes and a stored brief; looks recorded through the command's own path (`row_now`,
/// `--mark`, `record`) and taken in by the intake; the health record and the brief as the
/// console's reader serves them; the console's day, lists and page from them
/// (`LiveDay::from_documents`, `render_needs`); the sentences asserted.
#[test]
fn the_manager_s_evidence_on_the_rendered_needs_you_page() {
    use spud_console::views::today_live::{LiveDay, render_needs};
    const AGAIN: &str = "It has changed since that look, so it waits again.";
    const EARLIER: &str = "The coordinator looked at it earlier, ";
    let mut w = World::new();
    // Yesterday's brief, with nothing that needs a person (Today reads one).
    let yesterday = |w: &World| {
        let mut b = served_brief(w);
        b["day_number"] = serde_json::json!(DAY - 1);
        b["day"] = serde_json::json!(crate::brief_days::date(DAY - 1));
        b["needs_a_person"] = serde_json::json!({"count": 0, "complete": true, "high_cases": {"count": 0, "partial": false},
            "silent_devices": {"count": 0}, "failing_sources": {"count": 0}, "stores_filling": {"count": 0}, "steps_failing": {"count": 0},
            "announcement_mismatches": {"count": 0}, "lasting_errors": {"count": 0}, "stall_messages": {"count": null, "read": false}});
        b.as_object_mut().unwrap().remove("row_looks");
        b
    };
    let page = |w: &World, now: f64, brief: serde_json::Value| {
        let day = LiveDay::from_documents(&served_health(w, now), brief, now);
        (day.needs(), render_needs(&day).into_string())
    };
    w.brief(Some(&[]), 0);
    let group_row = |needs: &spud_console::views::needs_you::NeedList| needs.items.iter().find(|n| n.code == "high_today" && n.machine == "host-a").cloned();
    let looked = |needs: &spud_console::views::needs_you::NeedList, end: &str| needs.looked_at.iter().any(|r| !r.case && r.said.ends_with(end));

    // (1) A group cleared, then a member with a LOWER record number released into it.
    w.grouped(9);
    w.look(&group(), "wrong", CLEAR, NOW);
    let (needs, html) = page(&w, NOW, yesterday(&w));
    assert!(group_row(&needs).is_none() && looked(&needs, "It covered the 1 counted then."), "{html}");
    w.grouped(7);
    let (needs, html) = page(&w, NOW, yesterday(&w));
    let row = group_row(&needs).expect("the group waits again");
    assert!(row.why.contains(EARLIER) && row.why.contains(AGAIN), "{}", row.why);
    assert!(html.contains(AGAIN), "{html}");
    // (5) Looked at again; one member taken off: still cleared; another added (the same count as
    // at the look): it waits again.
    w.look(&group(), "wrong", CLEAR, NOW);
    w.taken_off(9);
    let (needs, _) = page(&w, NOW, yesterday(&w));
    assert!(group_row(&needs).is_none() && looked(&needs, "It covered the 2 counted then."));
    w.grouped(5);
    let (needs, _) = page(&w, NOW, yesterday(&w));
    let row = group_row(&needs).expect("one taken off and another added: it waits again");
    assert!(row.why.contains(EARLIER) && row.why.contains(AGAIN), "{}", row.why);
    // (4) A look recorded against the mark the row had before: refused, nothing recorded.
    let seen = w.show(&group()).mark;
    w.grouped(4);
    assert_eq!(w.look_at(&group(), &seen, "wrong", CLEAR, NOW).unwrap_err().code(), "look_row_changed");
    assert_eq!(kept(w.conn(), &group()).unwrap().unwrap().map(|k| k.looks), Some(2));

    // Z11: devices renamed so another device now carries the looked-at name (host-a: B's one
    // case, host-c: A's), after a restart; and one contributor swapped for another with the same
    // count inside a shared name. Both wait again and say an earlier look exists.
    {
        let mut v = World::new();
        v.brief(Some(&[]), 0);
        v.devices = names(&[(DEVICE, "002", "host-a"), (DEVICE_B, "003", "host-b"), (DEVICE_C, "004", "host-d")]);
        v.grouped_on(DEVICE, 7);
        v.grouped_on(DEVICE_B, 8);
        v.look(&group(), "wrong", CLEAR, NOW);
        let (needs, _) = page(&v, NOW, yesterday(&v));
        assert!(group_row(&needs).is_none() && looked(&needs, "It covered the 1 counted then."));
        v.devices = names(&[(DEVICE, "002", "host-c"), (DEVICE_B, "003", "host-a"), (DEVICE_C, "004", "host-d")]);
        let (needs, html) = page(&v, NOW, yesterday(&v));
        let row = group_row(&needs).expect("renamed: host-a's case is another device's and waits");
        assert!(row.why.contains(EARLIER) && row.why.contains(AGAIN), "{} {html}", row.why);
        // A shared name: host-a is A and D, one case each, looked at; D's name moves to B.
        v.devices = names(&[(DEVICE, "002", "host-a"), (DEVICE_B, "003", "host-b"), (DEVICE_C, "004", "host-a")]);
        v.grouped_on(DEVICE_C, 9);
        let seen = v.show(&group()).mark;
        v.look_at(&group(), &seen, "wrong", CLEAR, NOW).unwrap();
        let (needs, _) = page(&v, NOW, yesterday(&v));
        assert!(group_row(&needs).is_none() && looked(&needs, "It covered the 2 counted then."));
        v.devices = names(&[(DEVICE, "002", "host-a"), (DEVICE_B, "003", "host-a"), (DEVICE_C, "004", "host-d")]);
        let (needs, _) = page(&v, NOW, yesterday(&v));
        let row = group_row(&needs).expect("the same count, another contributor: it waits");
        assert!(row.why.contains(EARLIER) && row.why.contains(AGAIN), "{}", row.why);
    }

    // (3) Two changes of one file: one look clears one row.
    w.unmatched(30, "a.conf");
    w.unmatched(31, "a.conf");
    w.look(&change(30), "wrong", CLEAR, NOW);
    let (needs, html) = page(&w, NOW, yesterday(&w));
    assert!(looked(&needs, "It covered this change (record 30)."), "{html}");
    let waits = needs.items.iter().find(|n| n.code == "announcement_mismatch").expect("the other change waits");
    assert!(waits.why.contains("No look is about this change; a look about another change of the same file does not cover it."), "{}", waits.why);

    // (2) The next day: yesterday's high cases, listed one by one, looked at after the day.
    let next = NOW + 86_400.0;
    let brief_row = Subject::BriefRow { day: DAY, kind: "high_cases".into() };
    w.brief(Some(&["evt-a", "evt-b", "evt-c"]), 0);
    w.look(&brief_row, "wrong", CLEAR, next);
    let day_row = |needs: &spud_console::views::needs_you::NeedList| needs.items.iter().find(|n| n.code == "high_cases").cloned();
    let (needs, html) = page(&w, next + 60.0, served_brief(&w));
    assert!(day_row(&needs).is_none() && looked(&needs, "It covered the 3 counted that day."), "{html}");
    // Written again saying the same about the same: it stays cleared.
    w.brief(Some(&["evt-a", "evt-b", "evt-c"]), 0);
    let (needs, _) = page(&w, next + 60.0, served_brief(&w));
    assert!(day_row(&needs).is_none());
    // Other members at the same count: it waits again.
    w.brief(Some(&["evt-a", "evt-b", "evt-d"]), 0);
    let (needs, html) = page(&w, next + 60.0, served_brief(&w));
    let row = day_row(&needs).expect("other members at the same count");
    assert!(row.why.contains(AGAIN), "{}", row.why);
    assert!(html.contains("a look is recorded, but it did not clear them") && !html.contains("nothing here records that someone has looked"), "{html}");
    // Looked at again, then a lower count: it waits again.
    w.look(&brief_row, "wrong", CLEAR, next);
    w.brief(Some(&["evt-a", "evt-b"]), 0);
    let (needs, _) = page(&w, next + 60.0, served_brief(&w));
    let row = day_row(&needs).expect("a lower count");
    assert!(row.why.contains(AGAIN), "{}", row.why);
}
