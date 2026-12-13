//! The daily brief through the real path: a fixture day driven through the live loop (agent
//! records, decisions, a silent device, a device that never delivered, a failing source, a
//! mismatched announcement, deferred closings, a would-act, an alert from the alert file), the
//! brief written by upkeep, and every number checked against the stores. Also: an empty day, a
//! number that cannot be read, the text form's length and words, written once a day, a missed
//! day written later, the 90-day keep, and the stall checker's daily message.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_notify::{
    message::OutgoingMessage,
    outbox::{PublishOutcome, Transport},
};
use spud_proto::{Value, strict::Limits, types::Timestamp};
use spud_store::rusqlite::{Connection, OpenFlags, params};
use spudd::{
    brief_days, brief_digest, daily_brief,
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    site::SiteConfig,
    watch_health,
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
/// Named `node-a` (agent 002): delivers the fixture, a failing source and a burst of failures.
const NODE_A: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
/// Named `node-b` (agent 003): never delivers.
const NODE_B: &str = "3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d";
/// Named `node-c` (agent 004): delivers once on day two, then nothing.
const NODE_C: &str = "4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e";
const NOW: i64 = 1_700_001_000;
const DAY: i64 = 86_400;
/// An outside address (documentation range).
const OUTSIDE: &str = "203.0.113.5";
/// Every action list supplied, the device eligible for the block.
const SUPPLIED: &str = "[actions]\nown_networks = [\"198.51.100.0/24\"]\ngateways = []\nname_servers = []\n\
    time_sources = []\nnotification_route = []\nmanagement = []\napproved_machines = []\nowner_addresses = []\n\
    [actions.eligible]\nblock_address = [\"002\"]\n";
/// A content hash nobody delivers: the announced change is not what arrives.
const ANNOUNCED_SHA: &str = "0000000000000000000000000000000000000000000000000000000000000001";

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs_f64((NOW + n) as f64).unwrap()
}

fn day_number(n: i64) -> i64 {
    (NOW + n).div_euclid(DAY)
}

fn mkdir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

fn append(path: &Path, lines: &[Vec<u8>]) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
    for line in lines {
        file.write_all(line).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
}

/// The fixture's records as export lines of `NODE_A`, observed `shift` seconds later.
fn fixture_lines(first: i64, shift: i64) -> Vec<Vec<u8>> {
    FIXTURE
        .lines()
        .filter(|l| !l.is_empty())
        .enumerate()
        .map(|(n, text)| {
            let mut event = spud_proto::strict::parse(text.as_bytes(), &Limits::EVENT).unwrap();
            let Value::Object(map) = &mut event else { panic!() };
            let observed = map.get("observed_ms").and_then(Value::as_i64).unwrap() + shift * 1000;
            map.insert("observed_ms".into(), Value::from(observed));
            if shift > 0 {
                let id = map.get("event_id").and_then(Value::as_str).unwrap().to_owned();
                map.insert("event_id".into(), Value::from(format!("{id}-{shift}")));
            }
            let source = map.get("source").and_then(Value::as_str).unwrap().to_owned();
            let record = spud_wire::msg::EventRecord {
                source: source.clone(),
                boot_id: None,
                cursor: None,
                observed_ms: observed,
                received_ms: observed,
                truncated: false,
                gap: false,
                body: event,
            }
            .canonical_bytes(16_384)
            .unwrap();
            gateway_listen::export_line(NODE_A, 1, first + i64::try_from(n).unwrap(), &source, &record).unwrap()
        })
        .collect()
}

/// One verified sshd journal record of `NODE_A`, observed at `NOW + offset`.
fn sshd(seq: i64, offset: i64, message: &str) -> Vec<u8> {
    let observed_ms = (NOW + offset) * 1000;
    let text = format!(
        r#"{{"boot_id":"boot0","claimed_fields":{{"MESSAGE":{{"bytes":{},"encoding":"utf8","sha256":"{}","truncated":false,"value":"{message}"}},"SYSLOG_IDENTIFIER":"sshd"}},"content_collected":true,"cursor":"s=t;i={seq}","endpoint_authenticated":false,"imported_claims":{{}},"native_reader_origin":true,"realtime_us":{},"selector":{{"identity":"verified","profile":"sshd","reason":"profile_match"}},"stream":"journal1","trusted_journal_fields":{{"_COMM":"sshd","_EXE":"/usr/sbin/sshd","_HOSTNAME":"host1","_SYSTEMD_UNIT":"ssh.service","_UID":"0"}}}}"#,
        message.len(),
        spud_proto::digest::sha256_hex(message.as_bytes()).as_str(),
        observed_ms * 1000,
    );
    let data = spud_proto::strict::parse(text.as_bytes(), &Limits::EVENT).unwrap();
    let event_id = format!("evt-burst-{seq:058x}");
    let body = spud_proto::map_of([
        ("schema", Value::from("spudguard.agent.event.v1")),
        ("source", Value::from("journal")),
        ("route", Value::from("alert")),
        ("event_id", Value::from(event_id.as_str())),
        ("observed_ms", Value::from(observed_ms)),
        ("data", data),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "journal".into(),
        boot_id: None,
        cursor: Some(event_id),
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(NODE_A, 1, seq, "journal", &record).unwrap()
}

/// Twenty failed passwords from one outside address against two accounts, ten seconds apart.
fn burst(seq: i64, first: i64) -> Vec<Vec<u8>> {
    (0..20)
        .map(|n| {
            let account = if n % 2 == 0 { "user1" } else { "user2" };
            sshd(seq + n, first + n * 10, &format!("Failed password for {account} from {OUTSIDE} port {} ssh2", 50_000 + n))
        })
        .collect()
}

/// One tail record of `device`.
fn tail_line(device: &str, seq: i64, observed_ms: i64) -> Vec<u8> {
    let record = spud_wire::msg::EventRecord {
        source: "tail".into(),
        boot_id: None,
        cursor: None,
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: Value::Object(spud_proto::map_of([("n", Value::from(seq))])),
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(device, 1, seq, "tail", &record).unwrap()
}

/// What the agent's sink receives.
#[derive(Default)]
struct Take(Vec<spud_agent::event::AgentEvent>);

impl spud_agent::event::EventSink for Take {
    fn admit(
        &mut self,
        batch: &[spud_agent::event::AgentEvent],
    ) -> Result<spud_agent::event::Admission, spud_agent::event::SinkError> {
        self.0.extend(batch.iter().cloned());
        Ok(spud_agent::event::Admission { accepted: batch.len(), duplicates: 0 })
    }
}

/// A rich health record of `device` that reports one source not working, made by the agent's
/// own report function.
fn failing_health_line(device: &str, seq: i64) -> Vec<u8> {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let db = spud_agent::state::open_state(dir.path(), 1).unwrap();
    db.conn()
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,\
             next_ms INTEGER NOT NULL DEFAULT 0,backoff_ms INTEGER NOT NULL DEFAULT 1000,\
             status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
        )
        .unwrap();
    db.conn()
        .execute("INSERT INTO endpoint_sources(id,binding,status) VALUES('journal','b','journal_helper_exited')", [])
        .unwrap();
    let mut sink = Take::default();
    spud_agent::health::runtime_report(db.conn(), &mut sink, seq, true, &"03".repeat(32)).unwrap();
    let event = sink.0.pop().unwrap();
    let record = spud_wire::msg::EventRecord {
        source: event.source().as_str().into(),
        boot_id: None,
        cursor: Some(event.id().as_str().into()),
        observed_ms: event.observed_ms(),
        received_ms: event.observed_ms(),
        truncated: false,
        gap: false,
        body: event.to_value().unwrap(),
    };
    gateway_listen::export_line(device, 1, seq, "health", &record.canonical_bytes(16_384).unwrap()).unwrap()
}

/// One alert of the alert file.
fn alert(n: i64, rule: &str, level: i64) -> Vec<u8> {
    serde_json::json!({"timestamp": NOW + DAY + n, "agent": {"id": "002", "name": "machine-text.example.test"},
        "rule": {"id": rule, "level": level, "description": "Machine supplied description"}, "data": {}})
    .to_string()
    .into_bytes()
}

struct Setup {
    tmp: tempfile::TempDir,
    alerts: PathBuf,
    export: PathBuf,
    ack: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let state = mkdir(&tmp.path().join("shadow-manager-test"), 0o700);
        let alerts = tmp.path().join("alerts");
        fs::write(&alerts, "").unwrap();
        let export = mkdir(&tmp.path().join("gateway-export"), 0o750).join("export.jsonl");
        let ack = mkdir(&tmp.path().join("manager-ack"), 0o750).join("consumer-ack.json");
        Self { tmp, alerts, export, ack, state }
    }

    fn site(&self) -> SiteConfig {
        self.site_held(&[])
    }

    /// The site, with the named agent ids held back on purpose for `endpoint_resource_budget`.
    fn site_held(&self, held: &[&str]) -> SiteConfig {
        let mut text = format!(
            "{}\n[feeds.agents]\npath={:?}\nack={:?}\ncases=\"shadow\"\n",
            spudd::site::testing::EXAMPLE_TOML,
            self.export,
            self.ack
        );
        for (device, id, name) in [(NODE_A, "002", "node-a"), (NODE_B, "003", "node-b"), (NODE_C, "004", "node-c")] {
            text.push_str(&format!("[feeds.agents.devices.\"{device}\"]\nagent_id={id:?}\nname={name:?}\n"));
            if held.contains(&id) {
                text.push_str("held = \"endpoint_resource_budget\"\n");
            }
        }
        text.push_str(SUPPLIED);
        SiteConfig::from_toml_str(&text).unwrap()
    }

    fn open<'a>(&self, site: &'a SiteConfig, n: i64) -> Live<'a> {
        let options = LiveOptions {
            source: self.alerts.clone(),
            state: self.state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21_600,
            headroom_events: 256,
            seal_batch_records: 2000,
            pressure: None,
        };
        let _ = &self.tmp;
        Live::open(options, site, site.collector_id(), at(n)).unwrap()
    }

    fn db(&self, name: &str) -> Connection {
        Connection::open_with_flags(self.state.join(name), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
    }
}

/// Upkeep at `n`, then wait for any brief it started and record it.
fn upkeep_and_brief(live: &mut Live<'_>, n: i64) {
    live.upkeep(at(n)).unwrap();
    live.finish_brief(at(n));
}

fn polls(live: &mut Live<'_>, from: i64, count: i64, step: i64) -> i64 {
    for k in 0..count {
        live.poll(at(from + k * step)).unwrap();
    }
    from + count * step
}

/// The fixture day: day one delivers the fixture; day two (the day the brief is about)
/// delivers it again, an alert-file line at high and one routine-level, a mismatched file
/// change, a failing source, a burst that would be blocked, one record from a device that then
/// goes silent; a third device never delivers. Returns the setup, the health at the end of day
/// two and day two's number.
fn fixture_day() -> (Setup, serde_json::Value, i64) {
    let s = Setup::new();
    let site = s.site();
    let mut live = s.open(&site, 0);
    // Day one.
    append(&s.export, &fixture_lines(1, 0));
    append(&s.export, &[tail_line(NODE_C, 1, (NOW + 1) * 1000)]);
    let end = polls(&mut live, 0, 30, 1);
    upkeep_and_brief(&mut live, end);
    // Day two. The first upkeep closes day one in the day log.
    let t2 = DAY;
    upkeep_and_brief(&mut live, t2);
    let request = spudd::announce::Request {
        asset: "002",
        path: "/srv/example/watched/app.conf",
        sha256: ANNOUNCED_SHA,
        valid_seconds: 900,
        reason: "a planned change",
    };
    spudd::announce::announce(&s.state, &request, NOW + t2).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&s.alerts)
        .unwrap()
        .write_all(&[alert(1, "100743", 12), b"\n".to_vec(), alert(2, "5402", 3), b"\n".to_vec()].concat())
        .unwrap();
    let mut lines = fixture_lines(14, DAY);
    lines.push(failing_health_line(NODE_A, 27));
    lines.extend(burst(28, t2 + 20));
    append(&s.export, &lines);
    append(&s.export, &[tail_line(NODE_C, 2, (NOW + t2 + 10) * 1000)]);
    // The burst ends at t2 + 210; it is read after that, as an agent delivers it.
    let end = polls(&mut live, t2 + 260, 20, 25);
    upkeep_and_brief(&mut live, end);
    // Later the same day: node-c has been silent and node-b never delivered for over 15
    // minutes, on two looks; node-a keeps delivering.
    let late = end + 1000;
    append(&s.export, &[tail_line(NODE_A, 48, (NOW + late) * 1000)]);
    polls(&mut live, late, 3, 10);
    upkeep_and_brief(&mut live, late + 30);
    polls(&mut live, late + 60, 3, 10);
    upkeep_and_brief(&mut live, late + 120);
    let health = live.health(at(late + 120)).unwrap();
    // Day three: the brief of day two is written by upkeep.
    for k in 0..4 {
        upkeep_and_brief(&mut live, 2 * DAY + 60 + k * 30);
    }
    live.close(at(2 * DAY + 200)).unwrap();
    (s, health, day_number(t2))
}

fn count(conn: &Connection, sql: &str, args: impl spud_store::rusqlite::Params) -> u64 {
    u64::try_from(conn.query_row(sql, args, |r| r.get::<_, i64>(0)).unwrap()).unwrap()
}

#[test]
fn the_fixture_day_brief_matches_the_stores() {
    let (s, health, day) = fixture_day();
    let (from, to) = ((day * DAY) as f64, ((day + 1) * DAY) as f64);
    let brief = daily_brief::read_brief(&s.state, day).unwrap().expect("written by upkeep");
    let text = fs::read_to_string(s.state.join("briefs").join(format!("{}.txt", brief_days::date(day)))).unwrap();
    eprintln!("{text}");
    eprintln!("{}", brief_digest::body(&s.state, day + 1, &BTreeMap::new()));
    assert_eq!(brief["schema"], "spudguard.daily-brief.v1");
    assert_eq!(brief["day"], brief_days::date(day));
    assert_eq!(brief["not_available"], serde_json::json!([]), "{brief:#}");
    // Every number below comes from the day counts kept while things happened, and still equals
    // what the stores hold.
    assert_eq!(
        brief["day_counts"],
        serde_json::json!({"records": "whole", "decisions": "whole", "cases": "whole", "counted_from": null})
    );

    // Agent records of the day, per device and source.
    let evidence = s.db("agent-evidence.sqlite");
    let mut by_device: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_source: BTreeMap<String, u64> = BTreeMap::new();
    let mut statement = evidence
        .prepare("SELECT device,source,count(*) FROM agent_records WHERE stored>=?1 AND stored<?2 GROUP BY device,source")
        .unwrap();
    let names = BTreeMap::from([(NODE_A, "node-a"), (NODE_B, "node-b"), (NODE_C, "node-c")]);
    for row in statement.query_map(params![from, to], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))).unwrap() {
        let (device, source, n) = row.unwrap();
        *by_device.entry(names[device.as_str()].to_owned()).or_default() += u64::try_from(n).unwrap();
        *by_source.entry(daily_brief::source_words(&source).to_owned()).or_default() += u64::try_from(n).unwrap();
    }
    let records = &brief["what_happened"]["agent_records"];
    assert_eq!(records["by_device"], serde_json::to_value(&by_device).unwrap());
    assert_eq!(records["by_source"], serde_json::to_value(&by_source).unwrap());
    let stored: u64 = by_device.values().sum();
    assert_eq!(records["stored"], stored);
    assert_eq!(stored, 13 + 1 + 20 + 1 + 1, "the fixture, a health record, the burst, node-c's record, node-a's tail");
    assert_eq!(records["stored_by_counter"], stored, "the running total agrees");
    assert_eq!(records["partial"], false);

    // Decisions of the day, by outcome, and the high ones.
    let mut outcomes: BTreeMap<String, u64> = BTreeMap::new();
    let mut statement =
        evidence.prepare("SELECT outcome,count(*) FROM agent_decisions WHERE decided>=?1 AND decided<?2 GROUP BY outcome").unwrap();
    for row in statement.query_map(params![from, to], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).unwrap() {
        let (outcome, n) = row.unwrap();
        outcomes.insert(outcome, u64::try_from(n).unwrap());
    }
    let decisions = &brief["what_happened"]["decisions"];
    assert_eq!(decisions["by_outcome"], serde_json::to_value(&outcomes).unwrap());
    assert_eq!(decisions["total"], outcomes.values().sum::<u64>());
    let would_be = outcomes.get("would_be_case").copied().unwrap_or(0);
    assert!(would_be > 0);
    assert_eq!(decisions["would_be_cases"], would_be);
    let top: u64 = brief["what_happened"]["top_rules"].as_array().unwrap().iter().map(|r| r["would_be_cases"].as_u64().unwrap()).sum();
    let rules = count(
        &evidence,
        "SELECT count(DISTINCT CASE WHEN named_by='native' THEN native_code ELSE rule_id END) FROM agent_decisions \
         WHERE decided>=?1 AND decided<?2 AND outcome='would_be_case'",
        params![from, to],
    );
    if rules <= 10 {
        assert_eq!(top, would_be, "every would-be case is under one of the listed rules");
    }
    let agent_high = count(
        &evidence,
        "SELECT count(*) FROM agent_decisions WHERE decided>=?1 AND decided<?2 AND outcome='would_be_case' \
         AND (CASE WHEN named_by='native' THEN native_level ELSE rule_level END)>=10",
        params![from, to],
    );
    // Cases leave the hot queue for the archive after the hot hold: count both.
    let (queue, archive) = (s.db("shadow-queue.sqlite"), s.db("shadow-archive.sqlite"));
    let both = |sql: &str| count(&queue, sql, params![from, to]) + count(&archive, sql, params![from, to]);
    let alert_high = both(
        "SELECT count(*) FROM events WHERE created>=?1 AND created<?2 \
         AND json_extract(body,'$.detector_severity') IN ('high','critical')",
    );
    assert_eq!(alert_high, 1, "the alert-file line at level 12");
    let high = &brief["needs_a_person"]["high_cases"];
    assert_eq!(high["count"], agent_high + alert_high);
    assert!(high["listed"].as_array().unwrap().iter().any(|c| c["input"] == "alert_file" && c["machine"] == "node-a"));
    assert_eq!(
        high["listed"].as_array().unwrap().len() as u64,
        (agent_high + alert_high).min(daily_brief::MAX_LISTED as u64)
    );
    // Every one of them counted by the machine it was on, not only those listed.
    let machines = high["machines"].as_array().unwrap();
    assert!(machines.len() <= daily_brief::MAX_MACHINES);
    let on: u64 = machines.iter().map(|m| m["count"].as_u64().unwrap()).sum();
    assert_eq!(on + high["machines_more_cases"].as_u64().unwrap(), agent_high + alert_high, "{high:#}");
    assert!(machines.iter().any(|m| m["machine"] == "node-a"), "{high:#}");
    assert!(machines.iter().all(|m| m["critical"].as_u64().unwrap() <= m["count"].as_u64().unwrap()), "{high:#}");
    let text = daily_brief::render_text(&brief);
    let line = text.lines().find(|l| l.starts_with("- High or critical cases nothing would close:")).unwrap();
    assert!(line.contains(" (on node-a "), "{line}");

    // Devices: node-b never delivered, node-c went silent, node-a reports a failing source.
    let needs = &brief["needs_a_person"];
    assert_eq!(needs["silent_devices"]["silent"], serde_json::json!(["node-c"]), "{needs:#}");
    assert_eq!(needs["silent_devices"]["never_delivered"], serde_json::json!(["node-b"]));
    assert_eq!(needs["silent_devices"]["count"], 2);
    assert_eq!(needs["failing_sources"]["devices"], serde_json::json!([{"machine": "node-a", "sources": 1}]));

    // The announcement that did not match.
    let mismatches = count(
        &evidence,
        "SELECT count(*) FROM agent_announced WHERE day=?1 AND marker='announcement_mismatch'",
        [day],
    );
    assert_eq!(mismatches, 1);
    assert_eq!(needs["announcement_mismatches"]["count"], mismatches);
    assert_eq!(needs["announcement_mismatches"]["by_reason"]["other_content"], 1);
    let total: u64 = needs["kinds"].as_array().unwrap().iter().map(|k| k["count"].as_u64().unwrap()).sum();
    assert_eq!(needs["count"], total);
    assert_eq!(needs["complete"], true);

    // Closing and actions: the same day counts the manager showed in health that day.
    let closing = &health["closing"];
    let section = &brief["deciding_without_a_person"]["closing"];
    for (class, value) in closing["classes"].as_object().unwrap() {
        assert_eq!(section["classes"][class]["would_close_day"], value["would_close_today"], "{class}");
    }
    assert!(closing["deferred"]["put_today"].as_u64().unwrap() > 0, "deferred closings that day: {closing}");
    assert_eq!(section["put_aside"]["put"], closing["deferred"]["put_today"]);
    assert_eq!(section["decided"], closing["decided_today"]);
    assert_eq!(brief["what_happened"]["first_appearances"], closing["first_appearances_today"]);
    let actions = &health["actions"];
    let block = &brief["deciding_without_a_person"]["actions"]["classes"]["block_address"];
    assert_eq!(actions["classes"]["block_address"]["would_act_today"], 1, "{actions}");
    assert_eq!(block["would_act_day"], 1);
    assert_eq!(block["would_act_in_all"], 1);
    assert_eq!(block["would_not_act"], actions["classes"]["block_address"]["would_not_act_today"]);
    assert_eq!(block["not_supplied"], actions["classes"]["block_address"]["not_supplied_today"]);
    assert_eq!(brief["deciding_without_a_person"]["nothing_closed_or_done_for_real"], true);
    let routine: BTreeMap<String, u64> = {
        let mut statement = evidence.prepare("SELECT kind,sum(count) FROM agent_binding_days WHERE day=?1 GROUP BY kind").unwrap();
        statement
            .query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .unwrap()
            .map(|r| r.map(|(k, v)| (k, u64::try_from(v).unwrap())).unwrap())
            .collect()
    };
    assert_eq!(brief["what_happened"]["routine_by_kind"], serde_json::to_value(&routine).unwrap());

    // The alert file: two lines that day, one case (the level-3 line is a case too, or routine).
    let alerts = &brief["what_happened"]["alert_file"];
    assert_eq!(alerts["lines"], 2);
    let created = both("SELECT count(*) FROM events WHERE created>=?1 AND created<?2 AND coalesce(json_extract(body,'$.manager_input'),'')<>'agent-records'");
    assert_eq!(alerts["cases"], created);

    // Housekeeping: no restart that day; the one start was on day one.
    let house = &brief["housekeeping"];
    assert_eq!(house["starts"], 0);
    assert_eq!(house["backups"]["known"], false);
    let day_one = daily_brief::read_brief(&s.state, day - 1).unwrap().expect("day one written too");
    assert_eq!(day_one["housekeeping"]["starts"], 1);
    // Compared with the day before.
    let compared = &brief["compared_with_day_before"];
    assert_eq!(compared["day"], brief_days::date(day - 1));
    let (a, b) = (daily_brief::key_numbers(&brief), daily_brief::key_numbers(&day_one));
    assert_eq!(compared["records"], serde_json::json!(i128::from(a.0.unwrap()) - i128::from(b.0.unwrap())));
    assert_eq!(compared["needs_a_person"], serde_json::json!(i128::from(a.2.unwrap()) - i128::from(b.2.unwrap())));

    // The text form: short, and no text from a machine.
    assert!(text.lines().count() <= daily_brief::MAX_TEXT_LINES, "{text}");
    assert!(text.contains("Needs a person:"));
    assert!(text.contains("node-b (never delivered)"));
    assert!(text.contains("Nothing was closed or done for real"));
    for machine_text in [
        "host1", "user1", "user2", OUTSIDE, "/srv/", "app.conf", "machine-text", "Machine supplied", "evt-", NODE_A, "sshd",
        "journal_helper_exited", "a planned change",
    ] {
        assert!(!text.contains(machine_text), "{machine_text} in\n{text}");
    }
    // Owner-only files.
    for extension in ["json", "txt"] {
        let path = s.state.join("briefs").join(format!("{}.{extension}", brief_days::date(day)));
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(fs::metadata(s.state.join("briefs")).unwrap().permissions().mode() & 0o777, 0o700);
}

#[test]
fn a_number_that_cannot_be_read_is_not_available_and_the_command_prints_both_forms() {
    let (s, _, day) = fixture_day();
    let site = s.site();
    // Without the day log the alert file's day numbers and the per-day watch are not known.
    fs::remove_file(s.state.join(brief_days::DAY_LOG_FILE)).unwrap();
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(day)), daily_brief::Form::Json, None, (NOW + 3 * DAY) as f64, &mut out).unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(brief["what_happened"]["alert_file"]["lines"], serde_json::Value::Null);
    assert_eq!(brief["needs_a_person"]["silent_devices"]["count"], serde_json::Value::Null);
    assert_eq!(brief["needs_a_person"]["complete"], false);
    let missing = brief["not_available"].as_array().unwrap();
    assert!(missing.contains(&"alert_file_counts".into()) && missing.contains(&"silent_devices".into()), "{missing:?}");
    // What the stores still hold is still read.
    assert!(brief["what_happened"]["agent_records"]["stored"].as_u64().unwrap() > 0);
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(day)), daily_brief::Form::Text, None, (NOW + 3 * DAY) as f64, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("Alert file: lines not available"), "{text}");
    assert!(text.contains("- Devices silent or never delivered: not available."), "{text}");
    assert!(!text.contains("Nothing needs a person."));
    // A store that cannot be read at all.
    fs::write(s.state.join("agent-evidence.sqlite"), b"not a database at all, not even close; long enough to be read.").unwrap();
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(day)), daily_brief::Form::Json, None, (NOW + 3 * DAY) as f64, &mut out).unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(brief["what_happened"]["agent_records"]["stored"], serde_json::Value::Null);
    assert!(brief["not_available"].as_array().unwrap().contains(&"agent_records".into()));
    // A bad day is refused.
    let mut out = Vec::new();
    assert!(daily_brief::run(&s.state, &site, Some("2026-02-30"), daily_brief::Form::Json, None, (NOW + 3 * DAY) as f64, &mut out).is_err());
}

#[test]
fn an_empty_day_says_nothing_needs_a_person_in_one_line() {
    let s = Setup::new();
    let text = format!("{}\n[feeds.agents]\npath={:?}\nack={:?}\ncases=\"shadow\"\n", spudd::site::testing::EXAMPLE_TOML, s.export, s.ack);
    let site = SiteConfig::from_toml_str(&text).unwrap();
    append(&s.export, &[]);
    let mut live = s.open(&site, 0);
    for n in [0, 600, 1200] {
        live.poll(at(n)).unwrap();
        upkeep_and_brief(&mut live, n + 1);
    }
    for k in 0..3 {
        live.poll(at(DAY + k)).unwrap();
        upkeep_and_brief(&mut live, DAY + k + 1);
    }
    live.close(at(DAY + 60)).unwrap();
    let day = day_number(0);
    let brief = daily_brief::read_brief(&s.state, day).unwrap().unwrap();
    assert_eq!(brief["needs_a_person"]["count"], 0, "{brief:#}");
    assert_eq!(brief["needs_a_person"]["complete"], true);
    assert_eq!(brief["what_happened"]["alert_file"]["lines"], 0);
    let text = daily_brief::render_text(&brief);
    assert_eq!(text.lines().filter(|l| l.contains("eeds a person") && !l.starts_with("Compared")).count(), 1, "{text}");
    assert!(text.contains("\nNothing needs a person.\n"), "{text}");
    assert!(text.lines().count() <= daily_brief::MAX_TEXT_LINES);
}

#[test]
fn a_brief_is_written_once_a_day_missed_days_later_and_ninety_kept() {
    let s = Setup::new();
    let text = format!("{}\n[feeds.agents]\npath={:?}\nack={:?}\n", spudd::site::testing::EXAMPLE_TOML, s.export, s.ack);
    let site = SiteConfig::from_toml_str(&text).unwrap();
    append(&s.export, &[]);
    let mut live = s.open(&site, 0);
    upkeep_and_brief(&mut live, 1);
    // Nothing is due before the first day has ended.
    assert!(daily_brief::written_days(&s.state).unwrap().is_empty());
    upkeep_and_brief(&mut live, DAY);
    let day = day_number(0);
    assert_eq!(daily_brief::written_days(&s.state).unwrap(), vec![day]);
    let json = s.state.join("briefs").join(format!("{}.json", brief_days::date(day)));
    let first = fs::read(&json).unwrap();
    // Later upkeeps that day write nothing again.
    for k in 1..5 {
        upkeep_and_brief(&mut live, DAY + k * 60);
    }
    let h = live.health(at(DAY + 400)).unwrap();
    assert_eq!(h["brief"]["writer"]["written_since_start"], 1, "{}", h["brief"]);
    assert_eq!(h["brief"]["writer"]["last_day"], brief_days::date(day));
    assert_eq!(h["brief"]["writer"]["failures"], 0);
    assert_eq!(fs::read(&json).unwrap(), first);
    live.close(at(DAY + 500)).unwrap();
    // Down for days two to four; back on day five: the missed days are written, oldest first.
    let mut live = s.open(&site, 4 * DAY + 10);
    for k in 0..6 {
        upkeep_and_brief(&mut live, 4 * DAY + 20 + k);
    }
    let days = daily_brief::written_days(&s.state).unwrap();
    assert_eq!(days, (day..day + 4).collect::<Vec<_>>());
    let missed = daily_brief::read_brief(&s.state, day + 2).unwrap().unwrap();
    assert_eq!(missed["manager_ran"], false);
    assert!(daily_brief::render_text(&missed).contains("it was not running"));
    // Day one says the manager started once and watched it.
    let one = daily_brief::read_brief(&s.state, day).unwrap().unwrap();
    assert_eq!(one["housekeeping"]["starts"], 1);
    live.close(at(4 * DAY + 100)).unwrap();

    // The keep: the newest 90 days of brief files; other files are left alone.
    let briefs = s.state.join("briefs");
    for k in 1..=95 {
        let name = brief_days::date(day - k);
        fs::write(briefs.join(format!("{name}.json")), "{}").unwrap();
        fs::write(briefs.join(format!("{name}.txt")), "x").unwrap();
    }
    fs::write(briefs.join("notes.txt"), "kept").unwrap();
    daily_brief::prune(&s.state).unwrap();
    let left = daily_brief::written_days(&s.state).unwrap();
    assert_eq!(left.len(), daily_brief::KEEP_BRIEFS);
    assert_eq!(left.first().copied(), Some(day + 4 - 90));
    assert!(briefs.join("notes.txt").exists());
    assert!(!briefs.join(format!("{}.txt", brief_days::date(day - 95))).exists());
}

/// Manager item 6: yesterday's stored brief written by another build than the one running is
/// written again once by the running build, the earlier files kept beside it under a name the
/// readers ignore; a restart of the same build writes nothing again.
#[test]
fn a_brief_written_by_another_build_is_written_again_once_and_the_earlier_one_kept() {
    let s = Setup::new();
    let text = format!("{}\n[feeds.agents]\npath={:?}\nack={:?}\n", spudd::site::testing::EXAMPLE_TOML, s.export, s.ack);
    let site = SiteConfig::from_toml_str(&text).unwrap();
    append(&s.export, &[]);
    // Upkeep until the running build is known (the day log reads it in the background). That is
    // the SHA-256 of this test program: about 560 MB in a debug build, some 40 seconds on a
    // processor without SHA instructions, so 100 seconds are allowed.
    let known = |live: &mut Live<'_>, from: i64| -> (i64, String) {
        for k in 0..400 {
            upkeep_and_brief(live, from + k);
            let h = live.health(at(from + k)).unwrap();
            if let Some(build) = h["brief"]["day_log"]["build"].as_str() {
                return (from + k, build.to_owned());
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        panic!("the build never became known");
    };
    let mut live = s.open(&site, 0);
    let (_, build) = known(&mut live, 1);
    let day = day_number(0);
    for k in 0..3 {
        upkeep_and_brief(&mut live, DAY + k);
    }
    assert_eq!(daily_brief::written_days(&s.state).unwrap(), vec![day]);
    let stored = daily_brief::read_brief(&s.state, day).unwrap().unwrap();
    assert_eq!(stored["written_by"], build.as_str(), "the brief records its writer");
    live.close(at(DAY + 10)).unwrap();
    // As if an older build had written it: no `written_by`, another build in its day log.
    let briefs = s.state.join("briefs");
    let json = briefs.join(format!("{}.json", brief_days::date(day)));
    let mut older = stored.clone();
    older.as_object_mut().unwrap().remove("written_by");
    older["housekeeping"]["builds"] = serde_json::json!(["0123456789abcdef"]);
    older["needs_a_person"]["marker"] = "written by the older build".into();
    fs::write(&json, serde_json::to_vec_pretty(&older).unwrap()).unwrap();
    // The new build starts after midnight: it writes the day again, once.
    let mut live = s.open(&site, DAY + 20);
    let (end, _) = known(&mut live, DAY + 21);
    for k in 1..4 {
        upkeep_and_brief(&mut live, end + k);
    }
    let again = daily_brief::read_brief(&s.state, day).unwrap().unwrap();
    assert_eq!(again["written_by"], build.as_str());
    assert!(again["needs_a_person"]["marker"].is_null(), "written again");
    let kept = briefs.join(format!("{}.by-0123456789abcdef.json", brief_days::date(day)));
    let earlier: serde_json::Value = serde_json::from_slice(&fs::read(&kept).unwrap()).unwrap();
    assert_eq!(earlier["needs_a_person"]["marker"], "written by the older build");
    assert!(briefs.join(format!("{}.by-0123456789abcdef.txt", brief_days::date(day))).exists());
    assert_eq!(daily_brief::written_days(&s.state).unwrap(), vec![day], "the kept files are not briefs to the readers");
    let h = live.health(at(end + 5)).unwrap();
    let written = &h["brief"]["writer"]["written_again"];
    assert_eq!(written["rewritten_since_start"], 1, "{h}");
    assert_eq!(written["last_rewritten_day"], brief_days::date(day));
    assert_eq!(written["last_rewritten_from"], "0123456789abcdef");
    live.close(at(end + 10)).unwrap();
    // The same build again: nothing more.
    let mut live = s.open(&site, end + 20);
    let (end, _) = known(&mut live, end + 21);
    for k in 1..4 {
        upkeep_and_brief(&mut live, end + k);
    }
    assert_eq!(live.health(at(end + 5)).unwrap()["brief"]["writer"]["written_again"]["rewritten_since_start"], 0);
    let names = fs::read_dir(&briefs).unwrap().count();
    assert_eq!(names, 4, "the day's two files and the two kept");
    // The kept files go with their day.
    for k in 1..=95 {
        let name = brief_days::date(day + k);
        fs::write(briefs.join(format!("{name}.json")), "{}").unwrap();
    }
    daily_brief::prune(&s.state).unwrap();
    assert!(!kept.exists());
}

/// A file change on node-a (`FIXTURE` record 13, the watched file), edited, observed at
/// `NOW + offset`.
fn file_change(seq: i64, offset: i64, edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut event: serde_json::Value = serde_json::from_str(FIXTURE.lines().nth(12).unwrap()).unwrap();
    edit(&mut event);
    let observed_ms = (NOW + offset) * 1000;
    event["observed_ms"] = observed_ms.into();
    event["event_id"] = format!("evt-brief-change-{seq}").into();
    let record = spud_wire::msg::EventRecord {
        source: "fim".into(),
        boot_id: None,
        cursor: None,
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: Value::try_from(event).unwrap(),
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(NODE_A, 1, seq, "fim", &record).unwrap()
}

/// Announced changes are expected: a change that matched its announcement, and a removal its
/// announced replacement completed, are counted on their own line of "what happened" and are not
/// a high case nothing would close. A change that did not match stays under "needs a person".
#[test]
fn announced_changes_are_listed_as_expected_and_mismatches_still_need_a_person() {
    const NEW: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";
    let s = Setup::new();
    let site = s.site();
    let mut live = s.open(&site, 0);
    let request = spudd::announce::Request {
        asset: "002",
        path: "/srv/example/watched/app.conf",
        sha256: NEW,
        valid_seconds: 600,
        reason: "an upgrade",
    };
    spudd::announce::announce(&s.state, &request, NOW + 90).unwrap();
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE.lines().nth(12).unwrap()).unwrap();
    let old = fixture["data"]["old"]["sha256"].clone();
    let lines = vec![
        // A removal, completed 4 s later by the announced replacement.
        file_change(1, 100, |e| {
            e["data"]["new"] = serde_json::Value::Null;
            e["data"]["change"] = "deleted".into();
            e["data"]["state"] = "absent".into();
            e["data"]["settled"] = "quiet".into();
            e["data"]["replaces"] = serde_json::Value::Null;
        }),
        file_change(2, 104, |e| {
            e["data"]["old"] = serde_json::Value::Null;
            e["data"]["new"]["sha256"] = NEW.into();
            e["data"]["settled"] = "closed".into();
            e["data"]["replaces"] =
                serde_json::json!({"how": "remove_then_add", "sha256": old, "inode": 5, "removed_ms": (NOW + 100) * 1000});
        }),
        // A change that matches the announcement as it is.
        file_change(3, 130, |_| {}),
        // A change to other content: a mismatch.
        file_change(4, 160, |e| e["data"]["new"]["sha256"] = "e".repeat(64).into()),
    ];
    append(&s.export, &lines);
    let end = polls(&mut live, 100, 30, 25);
    upkeep_and_brief(&mut live, end);
    drop(live);
    let day = day_number(0);
    // The shipped rules rate a watched file's change at level 7; a site's own program files
    // may meet a rule rated high. Rate all four high, as such a rule would.
    let evidence = Connection::open(s.state.join("agent-evidence.sqlite")).unwrap();
    let changed = evidence.execute("UPDATE agent_decisions SET rule_level=12 WHERE outcome='would_be_case'", []).unwrap();
    assert_eq!(changed, 4);
    let marks: Vec<(i64, String, Option<String>)> = evidence
        .prepare("SELECT record,marker,mismatch FROM agent_announced ORDER BY record")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        marks,
        [
            (1, "announcement_mismatch".to_owned(), Some("removed".to_owned())),
            (2, "announced".to_owned(), None),
            (3, "announced".to_owned(), None),
            (4, "announcement_mismatch".to_owned(), Some("other_content".to_owned())),
        ]
    );
    drop(evidence);
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(day)), daily_brief::Form::Json, None, (NOW + 2 * DAY) as f64, &mut out).unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let needs = &brief["needs_a_person"];
    assert_eq!(needs["high_cases"]["count"], 1, "only the mismatch: {needs:#}");
    assert_eq!(needs["high_cases"]["listed"].as_array().unwrap().len(), 1);
    assert_eq!(needs["announcement_mismatches"]["count"], 1);
    assert_eq!(needs["announcement_mismatches"]["by_reason"], serde_json::json!({"other_content": 1}));
    assert_eq!(
        brief["what_happened"]["announced_changes"],
        serde_json::json!({"matched": 2, "completed_removals": 1, "temporary_removals": 0, "not_compared": 0, "not_compared_by_status": {}})
    );
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("- Announced changes: matched 2, removals completed by an announced replacement 1."), "{text}");
    assert!(text.contains("- High or critical cases nothing would close: 1"), "{text}");
}

/// Review 2026-11-27, C7 (with C2): a high case that is a change done as announced although its
/// marker is not "matched" (the sensor sent no content for it, or it is the removal of a temporary
/// file whose content a matched announced change has) is not a thing that needs a person: it is
/// taken off the high count and its list, shown on a line of its own, and the phone message's
/// count leaves it out. A change to other content stays. Read from rows as the running build
/// writes them.
#[test]
fn high_cases_done_as_announced_are_a_line_of_their_own_and_need_nobody() {
    const NEW: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";
    let s = Setup::new();
    let site = s.site();
    let mut live = s.open(&site, 0);
    for path in ["/srv/example/watched/app.conf", "/srv/example/watched/app.conf.tmp"] {
        let request = spudd::announce::Request { asset: "002", path, sha256: NEW, valid_seconds: 600, reason: "an upgrade" };
        spudd::announce::announce(&s.state, &request, NOW + 90).unwrap();
    }
    let lines = vec![
        // The sensor sends no content for it: could not be compared.
        file_change(1, 100, |e| {
            e["data"]["new"]["sha256"] = serde_json::Value::Null;
            e["data"]["new"]["hash_status"] = "metadata_only".into();
        }),
        // The temporary file written with the announced content (matched) ...
        file_change(2, 110, |e| {
            e["data"]["path"]["value"] = "app.conf.tmp".into();
            e["data"]["path"]["bytes"] = 12.into();
            e["data"]["new"]["sha256"] = NEW.into();
        }),
        // ... then renamed away: its removal.
        file_change(3, 111, |e| {
            e["data"]["path"]["value"] = "app.conf.tmp".into();
            e["data"]["path"]["bytes"] = 12.into();
            e["data"]["old"]["sha256"] = NEW.into();
            e["data"]["new"] = serde_json::Value::Null;
            e["data"]["change"] = "deleted".into();
            e["data"]["state"] = "absent".into();
        }),
        // A change to other content: a real mismatch.
        file_change(4, 160, |e| e["data"]["new"]["sha256"] = "e".repeat(64).into()),
    ];
    append(&s.export, &lines);
    let end = polls(&mut live, 100, 30, 25);
    upkeep_and_brief(&mut live, end);
    drop(live);
    let day = day_number(0);
    let evidence = Connection::open(s.state.join("agent-evidence.sqlite")).unwrap();
    evidence.execute("UPDATE agent_decisions SET rule_level=12 WHERE outcome='would_be_case'", []).unwrap();
    let marks: Vec<(i64, String, Option<String>)> = evidence
        .prepare("SELECT record,marker,mismatch FROM agent_announced ORDER BY record")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    // This build marks the removal of exactly the announced content as announced (task C2).
    assert_eq!(marks, [
        (1, "announcement_mismatch".to_owned(), Some("no_content_hash".to_owned())),
        (2, "announced".to_owned(), None),
        (3, "announced".to_owned(), None),
        (4, "announcement_mismatch".to_owned(), Some("other_content".to_owned())),
    ]);
    // The running build (before this round) wrote it as a `removed` mismatch with the removal's
    // row: the brief must work on such rows too.
    let observed: i64 = evidence.query_row("SELECT observed_ms FROM agent_decisions WHERE record=3", [], |r| r.get(0)).unwrap();
    evidence.execute("UPDATE agent_announced SET marker='announcement_mismatch',mismatch='removed' WHERE record=3", []).unwrap();
    evidence
        .execute(
            "INSERT INTO agent_announced_removals(record,asset,path,observed_ms,sha256,day) VALUES(3,'002','/srv/example/watched/app.conf.tmp',?1,?2,?3)",
            spud_store::rusqlite::params![observed, NEW, day],
        )
        .unwrap();
    drop(evidence);
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(day)), daily_brief::Form::Json, None, (NOW + 2 * DAY) as f64, &mut out).unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let needs = &brief["needs_a_person"];
    assert_eq!(needs["high_cases"]["count"], 1, "only the other content: {needs:#}");
    assert_eq!(needs["high_cases"]["listed"].as_array().unwrap().len(), 1);
    assert_eq!(needs["announcement_mismatches"]["by_reason"], serde_json::json!({"other_content": 1}));
    let done = &needs["done_as_announced"];
    assert_eq!((done["count"].as_u64(), done["machines_count"].as_u64()), (Some(2), Some(1)), "{done:#}");
    assert_eq!(done["by_why"], serde_json::json!({"not_compared": 1, "temporary_file": 1}));
    assert_eq!(done["listed"].as_array().unwrap().len(), 2);
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("- Done as announced: 2 changes on 1 machine ("), "{text}");
    assert!(text.contains("- High or critical cases nothing would close: 1"), "{text}");
    assert!(text.contains("- 1 announced changes could not be compared: 1 because the sensor sends no content for that folder."), "{text}");
    // The phone message counts only the real mismatch's two things (its high case and its mismatch).
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(day)), daily_brief::Form::Digest, None, (NOW + 2 * DAY) as f64, &mut out).unwrap();
    let digest = String::from_utf8(out).unwrap();
    assert!(digest.contains("2 things need you on"), "{digest}");
    assert_eq!(needs["count"], 2, "{needs:#}");
}

/// Review of 2026-11-27 (manager item 1): a change of root's SSH keys, seen by the root reader, is
/// rated by the native pack (high) beside the ported file-change rule (550, level 7). The case is
/// high and says why; the first read of the place makes no case; a change that matches its
/// announcement is still expected, whatever its level; and no closing class can close the case.
#[test]
fn a_change_of_roots_keys_is_high_says_why_and_an_announced_one_stays_expected() {
    const NEW: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";
    let s = Setup::new();
    let site = s.site();
    let mut live = s.open(&site, 0);
    let request =
        spudd::announce::Request { asset: "002", path: "/root/.ssh/authorized_keys", sha256: NEW, valid_seconds: 600, reason: "a new key" };
    spudd::announce::announce(&s.state, &request, NOW + 90).unwrap();
    let keys = |e: &mut serde_json::Value| {
        e["data"]["group"] = "authorized_keys".into();
        e["data"]["root_id"] = "root-ssh".into();
        e["data"]["root_path"] = "/root/.ssh".into();
        e["data"]["path"]["value"] = "authorized_keys".into();
        e["data"]["path"]["bytes"] = 15.into();
        e["data"]["observed_by"] = "root_reader".into();
    };
    let lines = vec![
        // The root reader's first full read of the place: a baseline, never a case.
        file_change(1, 100, |e| {
            keys(e);
            e["data"]["old"] = serde_json::Value::Null;
            e["data"]["change"] = "created".into();
            e["data"]["initial_baseline"] = true.into();
            e["route"] = "retain_only".into();
        }),
        // The announced change, with the announced content.
        file_change(2, 130, |e| {
            keys(e);
            e["data"]["new"]["sha256"] = NEW.into();
        }),
        // A change nobody announced.
        file_change(3, 160, |e| {
            keys(e);
            e["data"]["new"]["sha256"] = "e".repeat(64).into();
        }),
    ];
    append(&s.export, &lines);
    let end = polls(&mut live, 100, 30, 25);
    upkeep_and_brief(&mut live, end);
    let closing = live.health(at(end)).unwrap()["closing"].clone();
    drop(live);
    let evidence = s.db("agent-evidence.sqlite");
    type Row = (i64, String, Option<i64>, Option<i64>, Option<String>, Option<String>, Option<i64>);
    let rows: Vec<Row> = evidence
        .prepare("SELECT record,outcome,rule_id,rule_level,named_by,native_code,native_level FROM agent_decisions ORDER BY record")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let trust = Some("sg-trust-change-v1".to_owned());
    let case = |record: i64| (record, "would_be_case".to_owned(), Some(550), Some(7), Some("typed".to_owned()), trust.clone(), Some(10));
    assert_eq!(rows, [(1, "evidence_only".to_owned(), None, None, None, None, None), case(2), case(3)]);
    drop(evidence);
    // Nothing can close it: high, and a change of keys.
    for class in closing["classes"].as_object().unwrap().values() {
        assert_eq!(class["would_close_today"], 0, "{closing}");
    }
    assert_eq!(closing["never_holds_today"]["never_high_or_critical"], 2, "{closing}");
    assert_eq!(closing["never_holds_today"]["never_keys_tasks_services_or_accounts"], 2, "{closing}");
    let day = day_number(0);
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(day)), daily_brief::Form::Json, None, (NOW + 2 * DAY) as f64, &mut out).unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let needs = &brief["needs_a_person"];
    assert_eq!(needs["high_cases"]["count"], 1, "only the change nobody announced: {needs:#}");
    let listed = &needs["high_cases"]["listed"][0];
    assert_eq!(listed["record"], 3, "{listed}");
    assert_eq!(listed["rule"], "550");
    assert_eq!(listed["level"], "high");
    assert_eq!(listed["why"], "Trust file changed: root's SSH keys.");
    assert_eq!(brief["what_happened"]["announced_changes"]["matched"], 1, "{brief:#}");
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("A watched file was changed on disk. Why high: Trust file changed: root's SSH keys."), "{text}");
}

/// A package record of node-a (the sensor's `package_activity`, retain-only), read at `NOW + offset`
/// seconds less `early_ms`.
fn package_line(seq: i64, offset: i64, early_ms: i64, origin: &str) -> Vec<u8> {
    let observed_ms = (NOW + offset) * 1000 - early_ms;
    let data = serde_json::json!({"kind": "package_activity", "manager": "dpkg", "origin": origin,
        "log_time": "2026-03-04 05:06:07", "log_ms": null, "action_count": 1,
        "actions": [{"action": "upgrade", "package": "libpam-modules", "arch": "amd64", "old": "1.5.2-6+deb12u2", "new": "1.5.2-6+deb12u3"}],
        "collector_id": "packages", "device": 2049, "inode": 131, "epoch": 0, "offset": 1200, "end_offset": 1330, "path": "/var/log/dpkg.log"});
    let body = serde_json::json!({"schema": "spudguard.agent.event.v1", "source": "tail", "route": "retain_only",
        "event_id": format!("evt-brief-package-{seq}"), "observed_ms": observed_ms, "data": data});
    let record = spud_wire::msg::EventRecord {
        source: "tail".into(),
        boot_id: None,
        cursor: None,
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: Value::try_from(body).unwrap(),
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(NODE_A, 1, seq, "tail", &record).unwrap()
}

/// Package activity beside a file change (spud-agent's package log source): a change of a PAM
/// file two seconds after a package update says so on its listed line; the same change with no
/// package activity does not. Shown only: both are decided alike (same rule, same level, same
/// outcome), both stay high and listed, and no closing class would close either.
#[test]
fn a_package_update_at_the_same_time_is_said_and_changes_nothing_else() {
    let s = Setup::new();
    let site = s.site();
    let mut live = s.open(&site, 0);
    let pam = |e: &mut serde_json::Value| {
        e["data"]["group"] = "pam".into();
        e["data"]["root_id"] = "pam-d".into();
        e["data"]["root_path"] = "/etc/pam.d".into();
        e["data"]["path"]["value"] = "common-auth".into();
        e["data"]["path"]["bytes"] = 11.into();
        e["data"]["owner_package"] = serde_json::Value::Null;
        e["data"]["matches_package"] = "unknown".into();
        e["data"]["package_check"] = "not_listed".into();
    };
    let lines = vec![
        // The first read of the place: a baseline.
        file_change(1, 100, |e| {
            pam(e);
            e["data"]["old"] = serde_json::Value::Null;
            e["data"]["change"] = "created".into();
            e["data"]["initial_baseline"] = true.into();
            e["route"] = "retain_only".into();
        }),
        // An upgrade 2 s before the second change: said beside it.
        package_line(2, 130, 2_000, "root_file"),
        file_change(3, 130, |e| {
            pam(e);
            e["data"]["new"]["sha256"] = "e".repeat(64).into();
        }),
        // A change ten minutes later with no package activity around it.
        file_change(4, 730, |e| {
            pam(e);
            e["data"]["old"]["sha256"] = "e".repeat(64).into();
            e["data"]["new"]["sha256"] = "f".repeat(64).into();
        }),
    ];
    append(&s.export, &lines);
    let end = polls(&mut live, 100, 40, 25);
    upkeep_and_brief(&mut live, end);
    let closing = live.health(at(end)).unwrap()["closing"].clone();
    drop(live);
    let evidence = s.db("agent-evidence.sqlite");
    type Row = (i64, String, Option<i64>, Option<i64>, Option<String>, Option<i64>);
    let rows: Vec<Row> = evidence
        .prepare("SELECT record,outcome,rule_id,rule_level,native_code,native_level FROM agent_decisions WHERE record IN (3,4) ORDER BY record")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    drop(evidence);
    assert_eq!(rows.len(), 2, "{rows:?}");
    let (with, without) = (&rows[0], &rows[1]);
    assert_eq!((&with.1, with.2, with.3, &with.4, with.5), (&without.1, without.2, without.3, &without.4, without.5), "decided alike: {rows:?}");
    assert_eq!(with.1, "would_be_case", "{rows:?}");
    for class in closing["classes"].as_object().unwrap().values() {
        assert_eq!(class["would_close_today"], 0, "{closing}");
    }
    let day = day_number(0);
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(day)), daily_brief::Form::Json, None, (NOW + 2 * DAY) as f64, &mut out).unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let high = &brief["needs_a_person"]["high_cases"];
    assert_eq!(high["count"], 2, "both stay high and counted: {high:#}");
    let listed = high["listed"].as_array().unwrap();
    let by_record = |n: i64| listed.iter().find(|c| c["record"] == n).unwrap();
    assert_eq!(by_record(3)["package"], "a package update ran at the same time", "{high:#}");
    assert!(by_record(4).get("package").is_none(), "{high:#}");
    let text = daily_brief::render_text(&brief);
    assert!(text.contains(". A package update ran at the same time."), "{text}");
    assert_eq!(text.matches("A package update ran at the same time.").count(), 1, "{text}");
}

/// Review finding F11: storage audit calls this build refused for a method its list does not
/// know are one standing line, read from the current health record; none, no line.
#[test]
fn storage_calls_of_an_unknown_method_are_a_standing_line() {
    let s = Setup::new();
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1", "feeds": {"truenas_middleware": {
        "methods_not_known": 3, "methods_not_known_by_name": {"cronjob.create": 2, "Not A Method": 1}}}});
    let path = s.state.join("health.json");
    spud_store::fs::create_private_file_excl(&path).unwrap();
    spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
    let brief = daily_brief::build(&s.state, &daily_brief::SiteView::of(&s.site()), day, now, Some(&log_with(day, &[])), None);
    assert_eq!(brief["storage_methods_not_known"], serde_json::json!({"count": 3, "methods": ["cronjob.create"]}), "{brief:#}");
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("- Storage audit: 3 call(s) of a method the receiver watches were refused because this manager's list does not know it (cronjob.create). They are counted, not judged: the manager needs the newer list."), "{text}");
    spud_store::fs::write_private_file_atomic(&path, br#"{"schema":"spudguard.shadow-live.health.v1","feeds":{"truenas_middleware":{"methods_not_known":0}}}"#).unwrap();
    let brief = daily_brief::build(&s.state, &daily_brief::SiteView::of(&s.site()), day, now, Some(&log_with(day, &[])), None);
    assert!(brief.get("storage_methods_not_known").is_none(), "{brief:#}");
}

/// The receiver's context beside listed storage and gateway cases, and the day's count of
/// blocks shaped like late replies, as the text form says them. Words only: the items stay
/// listed and counted as before.
#[test]
fn storage_and_gateway_context_is_said_on_listed_lines_and_blocks_are_counted() {
    let brief = serde_json::json!({
        "schema": daily_brief::SCHEMA, "day": "2026-01-01",
        "needs_a_person": {"count": 2, "high_cases": {"count": 2, "listed": [
            {"input": "alert_file", "rule": null, "name": "A rule this build cannot name.", "level": "high", "machine": null,
             "at": "10:00", "outcome": "case", "event_id": "evt-1", "source": "storage",
             "who": "account root (user id 0) ran /usr/sbin/example-task, from 192.0.2.10",
             "repeats": "the same event has come every 60 minutes for the last 39 hours (40 times)"},
            {"input": "alert_file", "rule": null, "name": "A rule this build cannot name.", "level": "high", "machine": null,
             "at": "11:00", "outcome": "case", "event_id": "evt-2", "source": "gateway",
             "reply": "looks like a late reply between two of our own machines (its source port is a well-known service port)"}
        ]}},
        "what_happened": {"event_context": {"blocks": 40, "reply_like": 32, "not_reply_like": 8}},
    });
    let text = daily_brief::render_text(&brief);
    assert!(
        text.contains("10:00 high on a machine the site does not name: A rule this build cannot name. Account root (user id 0) ran /usr/sbin/example-task, from 192.0.2.10. The same event has come every 60 minutes for the last 39 hours (40 times)."),
        "{text}"
    );
    assert!(text.contains("11:00 high on a machine the site does not name: A rule this build cannot name. Looks like a late reply between two of our own machines (its source port is a well-known service port)."), "{text}");
    assert!(text.contains("- Firewall blocks whose context was read: 32 of 40 looked like late replies between two of our own machines. Each stays as it was."), "{text}");
    // Without the context: neither line, as before.
    let plain = daily_brief::render_text(&serde_json::json!({"schema": daily_brief::SCHEMA, "what_happened": {}}));
    assert!(!plain.contains("Firewall blocks"), "{plain}");
}

/// A manager started two hours after a UTC day ended, for the first time with a day log, writes
/// that day's brief (and the missed days before it, back to when the state began), although its
/// day log has nothing for those days. A state that began today writes nothing for earlier days.
/// `--digest` prints the stall checker's message for a day, before and after its brief is written.
#[test]
fn a_start_after_midnight_writes_the_days_before_and_the_digest_can_be_read_first() {
    let set_mtime = |path: &Path, secs: i64| {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(secs).unwrap())).unwrap();
    };
    let s = Setup::new();
    let text = format!("{}\n[feeds.agents]\npath={:?}\nack={:?}\n", spudd::site::testing::EXAMPLE_TOML, s.export, s.ack);
    let site = SiteConfig::from_toml_str(&text).unwrap();
    append(&s.export, &[]);
    // The state began on day zero under a build without a day log.
    let live = s.open(&site, 0);
    live.close(at(10)).unwrap();
    fs::remove_file(s.state.join(brief_days::DAY_LOG_FILE)).unwrap();
    set_mtime(&s.state.join("SHADOW-LIVE"), NOW);
    let (zero, one) = (day_number(0), day_number(DAY));
    let start = (one + 1) * DAY - NOW + 2 * 3600;
    // Before the brief of day one is written, the digest says what the checker would send.
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(one)), daily_brief::Form::Digest, None, (NOW + start) as f64, &mut out).unwrap();
    let before = String::from_utf8(out).unwrap();
    assert!(before.starts_with(&format!("{}\n\n", brief_digest::DIGEST_TITLE)), "{before}");
    assert!(before.lines().nth(2).unwrap().contains(&brief_days::date(one)), "{before}");
    let mut live = s.open(&site, start);
    for k in 0..4 {
        upkeep_and_brief(&mut live, start + 1 + k);
    }
    assert_eq!(daily_brief::written_days(&s.state).unwrap(), vec![zero, one]);
    let brief = daily_brief::read_brief(&s.state, one).unwrap().unwrap();
    assert_eq!(brief["manager_ran"], false);
    live.close(at(start + 60)).unwrap();
    // After it is written, the digest is exactly the checker's message, the next day.
    let mut out = Vec::new();
    daily_brief::run(&s.state, &site, Some(&brief_days::date(one)), daily_brief::Form::Digest, None, (NOW + start) as f64, &mut out).unwrap();
    let body = brief_digest::body(&s.state, one + 1, &BTreeMap::new());
    assert_eq!(String::from_utf8(out).unwrap(), format!("{}\n\n{body}\n", brief_digest::DIGEST_TITLE));

    // A state that began today: nothing is written for days before it.
    let fresh = Setup::new();
    let text = format!("{}\n[feeds.agents]\npath={:?}\nack={:?}\n", spudd::site::testing::EXAMPLE_TOML, fresh.export, fresh.ack);
    let site = SiteConfig::from_toml_str(&text).unwrap();
    append(&fresh.export, &[]);
    let mut live = fresh.open(&site, start);
    set_mtime(&fresh.state.join("SHADOW-LIVE"), NOW + start);
    for k in 0..4 {
        upkeep_and_brief(&mut live, start + 1 + k);
    }
    assert!(daily_brief::written_days(&fresh.state).unwrap().is_empty());
}

// ----------------------------------------------------------------------------- the stall checker

struct Fake {
    sent: RefCell<Vec<(String, String)>>,
    fail: RefCell<bool>,
}

impl Fake {
    fn new() -> Self {
        Fake { sent: RefCell::new(Vec::new()), fail: RefCell::new(false) }
    }
}

impl Transport for Fake {
    fn publish(&self, message: &OutgoingMessage) -> PublishOutcome {
        if *self.fail.borrow() {
            return PublishOutcome::Failed { code: "synthetic_failure" };
        }
        self.sent.borrow_mut().push((message.title.to_owned(), String::from_utf8(message.body.clone()).unwrap()));
        PublishOutcome::Accepted { message_id: None }
    }
}

/// A state directory with a healthy health record and a brief for `brief_day`, and a checker
/// configuration with the daily message from `hour`.
fn checker_setup(brief_day: Option<i64>, now: u64, hour: Option<u64>) -> (tempfile::TempDir, PathBuf, watch_health::Config) {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = mkdir(&tmp.path().join("shadow-manager-test"), 0o700);
    let health = serde_json::json!({
        "schema": "spudguard.shadow-live.health.v1", "generated_at": now as f64, "paused_polls": 0,
        "last_error": null, "last_upkeep_error": null, "source": {"bytes_behind": 0}, "counters": {},
        "hot_cases": {}, "hot_capacity_events": 10000, "cold": {"sealed_parts": 0, "part_limit": 4096},
    });
    let path = state.join("health.json");
    fs::write(&path, health.to_string()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    if let Some(day) = brief_day {
        let brief = serde_json::json!({
            "schema": daily_brief::SCHEMA, "day": brief_days::date(day),
            "needs_a_person": {"count": 3, "complete": true, "kinds": [{"kind": "high_cases", "count": 2},
                {"kind": "silent_devices", "count": 1}]},
            "what_happened": {"decisions": {"would_be_cases": 14}},
            "deciding_without_a_person": {"closing": {"classes": {"unreviewed_after_a_day": {
                "would_close_in_all": 120, "would_close_required": 500, "days_in_shadow": 3, "days_required": 14}}},
                "nothing_closed_or_done_for_real": true},
        });
        let dir = state.join("briefs");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join(format!("{}.json", brief_days::date(day)));
        fs::write(&file, brief.to_string()).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let config = watch_health::Config {
        notify: spud_notify::config::NotifyConfig::with_topic_file("/synthetic/topic"),
        state_file: tmp.path().join("watch-state.json"),
        max_age_seconds: 180,
        repeat_seconds: 21600,
        max_bytes_behind: 1000,
        daily_digest_hour: hour,
    };
    (tmp, path, config)
}

/// One run of the checker on a health record written just now (nothing wrong).
fn run_checker(config: &watch_health::Config, health: &Path, now: u64, fake: &Fake) {
    let mut record: serde_json::Value = serde_json::from_slice(&fs::read(health).unwrap()).unwrap();
    record["generated_at"] = (now as f64).into();
    fs::write(health, record.to_string()).unwrap();
    run_as_is(config, health, now, fake);
}

/// One run of the checker on the health record as it is.
fn run_as_is(config: &watch_health::Config, health: &Path, now: u64, fake: &Fake) {
    let mut state = watch_health::load_state(&config.state_file).unwrap();
    let _ = watch_health::run_once(config, &mut state, health, now, fake);
}

#[test]
fn the_daily_message_is_sent_once_at_its_hour_retried_and_says_when_the_brief_is_stale() {
    let today = 20_000i64;
    let midnight = (today * DAY) as u64;
    let (_tmp, health, config) = checker_setup(Some(today - 1), midnight + 5 * 3600, Some(6));
    let fake = Fake::new();
    // Before its hour: nothing.
    run_checker(&config, &health, midnight + 5 * 3600 + 3000, &fake);
    assert!(fake.sent.borrow().is_empty());
    // At its hour: one message, fixed words and numbers.
    run_checker(&config, &health, midnight + 6 * 3600 + 10, &fake);
    run_checker(&config, &health, midnight + 6 * 3600 + 130, &fake);
    let sent = fake.sent.borrow().clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, brief_digest::DIGEST_TITLE);
    assert_eq!(
        sent[0].1,
        format!(
            "3 things need you on {}:\n- 2 high or critical cases nothing would close.\n- 1 sensor silent or never delivered.",
            brief_days::date(today - 1)
        )
    );
    // Off by default.
    let (_tmp2, health2, mut config2) = checker_setup(Some(today - 1), midnight + 6 * 3600, None);
    let fake2 = Fake::new();
    run_checker(&config2, &health2, midnight + 6 * 3600 + 10, &fake2);
    assert!(fake2.sent.borrow().is_empty());

    // A failure is tried again at the next check, at most six times that day.
    config2.daily_digest_hour = Some(0);
    *fake2.fail.borrow_mut() = true;
    for k in 0..8 {
        run_checker(&config2, &health2, midnight + 6 * 3600 + 10 + k * 120, &fake2);
    }
    let days = brief_digest::load(&brief_digest::day_file(&config2.state_file));
    assert_eq!((days.digest_attempts, days.digest_sent), (brief_digest::MAX_ATTEMPTS, false));
    *fake2.fail.borrow_mut() = false;
    run_checker(&config2, &health2, midnight + 8 * 3600, &fake2);
    assert!(fake2.sent.borrow().is_empty(), "not again that day");
    // The next day it is sent, and says the brief is stale.
    run_checker(&config2, &health2, midnight + DAY as u64 + 60, &fake2);
    let sent = fake2.sent.borrow().clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].1.contains("[brief_stale 2]"), "{}", sent[0].1);

    // No brief at all.
    let (_tmp3, health3, config3) = checker_setup(None, midnight + 6 * 3600, Some(6));
    let fake3 = Fake::new();
    run_checker(&config3, &health3, midnight + 6 * 3600 + 10, &fake3);
    assert!(fake3.sent.borrow()[0].1.contains("[brief_missing]"));
}

/// The phone message for a reader who is not technical: the first line says whether anything is
/// wrong; things are counted once however many checker messages they took; a store at the level
/// its design keeps it is not a thing; no bare ratios; what could not be read is named; machines
/// only by name when names are allowed; a short message.
#[test]
fn the_phone_message_says_first_whether_anything_is_wrong_and_counts_distinct_things() {
    let day = 20_000i64;
    let whole = serde_json::json!({"records": "whole", "decisions": "whole", "cases": "whole", "counted_from": null});
    let practice = serde_json::json!({"closing": {"classes": {"unreviewed_after_a_day": {
        "would_close_in_all": 9780, "would_close_required": 500, "days_in_shadow": 16, "days_required": 14}}},
        "playbooks": {"by_outcome": {"close_routine": 2787, "daily": 1612, "now": 464}},
        "nothing_closed_or_done_for_real": true});
    // As the running system's day read: two silent sensors (the checker wrote about them eight
    // times), a store at its working level, a part not read, faults, a credential.
    let busy = serde_json::json!({
        "schema": daily_brief::SCHEMA, "day": brief_days::date(day), "day_counts": whole,
        "needs_a_person": {"count": 2, "complete": false, "kinds": [{"kind": "silent_devices", "count": 2}],
            "high_cases": {"count": 0}, "silent_devices": {"count": 2, "silent": ["node-c"], "never_delivered": ["node-b"]},
            "stores_filling": {"count": 0, "percent": {}, "steady_percent": {"agent_evidence_store": 70.0}}},
        "what_happened": {"decisions": {"would_be_cases": null}},
        "deciding_without_a_person": practice,
        "sensor_faults": {"count": 2, "recovered_file_change_losses": 11},
        "watching": {"dates_now": [{"level": "warning", "name": "gateway-key", "days_left": 9}]},
        "not_available": ["agent_records"],
    });
    let checker = BTreeMap::from([(day, BTreeMap::from([("agent_silent".to_owned(), 8u64)]))]);
    let message = brief_digest::body_of(&busy, day, day + 1, &checker);
    eprintln!("--- a day with problems\n{message}");
    assert_eq!(
        message,
        format!(
            "2 things need you on {}:\n- 2 sensors silent or never delivered.\nCould not read: sensor records.\n\
             Sensors with a fault: 2.\nCredentials and certificates: 1 within 14 days.\n\
             Still in practice mode: closing unreviewed cases has practised enough and waits for your decision.",
            brief_days::date(day)
        )
    );
    for bare in [" of 500", "day 16 of 14", "9780", "stall checker messages", "thing(s)", "not available", "Playbooks", "node-"] {
        assert!(!message.contains(bare), "{bare}: {message}");
    }
    assert!(message.lines().count() <= 10);
    // With names allowed (a private server and `brief_host_labels`): the machines by name.
    let named = brief_digest::body_of_named(&busy, day, day + 1, &checker, true);
    assert!(named.contains("- 2 sensors silent or never delivered (node-c, node-b)."), "{named}");
    // A checker reason the brief does not list is one more thing, however many messages.
    let more = BTreeMap::from([(day, BTreeMap::from([("agent_silent".to_owned(), 8u64), ("pressure_pause".to_owned(), 3)]))]);
    let message = brief_digest::body_of(&busy, day, day + 1, &more);
    assert!(message.starts_with("3 things need you on "), "{message}");
    assert!(message.contains("\n- The stall checker also said: the manager stood back for host pressure.\n"), "{message}");

    // A quiet day: one line says so.
    let quiet = serde_json::json!({
        "schema": daily_brief::SCHEMA, "day": brief_days::date(day), "day_counts": whole,
        "needs_a_person": {"count": 0, "complete": true, "kinds": []},
        "deciding_without_a_person": {"nothing_closed_or_done_for_real": true},
        "sensor_faults": {"count": 0, "recovered_file_change_losses": 3},
        "not_available": [],
    });
    let message = brief_digest::body_of(&quiet, day, day + 1, &BTreeMap::new());
    eprintln!("--- a quiet day\n{message}");
    assert_eq!(message, format!("All quiet on {}: nothing needs you.", brief_days::date(day)));

    // One real problem: a critical case, counted by machines; by name only when allowed.
    let mut one = quiet.clone();
    one["needs_a_person"] = serde_json::json!({"count": 1, "complete": true, "kinds": [{"kind": "high_cases", "count": 1}],
        "high_cases": {"count": 1, "machines": [{"machine": "node-a", "count": 1, "critical": 1}], "machines_more": 0}});
    let message = brief_digest::body_of(&one, day, day + 1, &BTreeMap::new());
    eprintln!("--- a day with one real problem\n{message}");
    assert_eq!(message, format!("1 thing needs you on {}:\n- 1 high or critical case nothing would close on 1 machine.", brief_days::date(day)));
    let named = brief_digest::body_of_named(&one, day, day + 1, &BTreeMap::new(), true);
    assert!(named.ends_with("- 1 high or critical case nothing would close (on node-a 1)."), "{named}");

    // A day the manager has no counts for: said, and what could not be read is named.
    let mut none = quiet.clone();
    none["day_counts"] = serde_json::json!({"records": "none", "decisions": "none", "cases": "none", "counted_from": null});
    none["needs_a_person"]["complete"] = false.into();
    none["not_available"] = serde_json::json!(["agent_records", "alert_file_cases", "silent_devices", "lasting_errors"]);
    let message = brief_digest::body_of(&none, day, day + 1, &BTreeMap::new());
    eprintln!("--- a day without counts\n{message}");
    assert_eq!(
        message,
        format!(
            "Nothing found that needs you on {}, but part of the day could not be read.\n\
             Could not read: sensor records, alert-file cases, the manager's day log.\n\
             No day counts: the manager ran an older build or was stopped that day.",
            brief_days::date(day)
        )
    );
}

#[test]
fn the_ordinary_messages_are_unchanged_and_counted_for_the_brief() {
    let today = 20_000i64;
    let midnight = (today * DAY) as u64;
    let now = midnight + 6 * 3600;
    let (_tmp, health, config) = checker_setup(Some(today - 1), now, Some(6));
    // A stale health record: the ordinary check reports it.
    let fake = Fake::new();
    run_as_is(&config, &health, now + 600, &fake);
    let sent = fake.sent.borrow().clone();
    // The same ordinary message the checker sends without the daily message, first.
    let alone = Fake::new();
    let (_t, health_b, mut plain) = checker_setup(Some(today - 1), now, None);
    plain.daily_digest_hour = None;
    run_as_is(&plain, &health_b, now + 600, &alone);
    assert_eq!(alone.sent.borrow().len(), 1);
    assert_eq!(sent.first(), alone.sent.borrow().first());
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].0, brief_digest::DIGEST_TITLE);
    // The checker's own state file is the same as without the daily message.
    assert_eq!(fs::read(&config.state_file).unwrap(), fs::read(&plain.state_file).unwrap());
    // What it sent is counted per day for the brief; a device's number is cut off.
    let counts = brief_digest::checker_day_counts(&brief_digest::day_file(&config.state_file), today).unwrap();
    assert_eq!(counts, BTreeMap::from([("stale_seconds".to_owned(), 1)]));
    let mut days = brief_digest::CheckerDays::default();
    let after = BTreeMap::from([("agent_silent_1002".to_owned(), 5u64), ("gaps".to_owned(), 5)]);
    assert!(brief_digest::note_sent(&mut days, &BTreeMap::new(), &after, 5));
    assert_eq!(days.sent[&0], BTreeMap::from([("agent_silent".to_owned(), 1), ("gaps".to_owned(), 1)]));
    // The stall checker's messages of the brief's day are added to the daily message.
    let body = brief_digest::body(health.parent().unwrap(), today, &BTreeMap::from([(today - 1, BTreeMap::from([("gaps".to_owned(), 2)]))]));
    // One thing more, however many messages it took; never a ratio of messages.
    assert!(body.starts_with("4 things need you on "), "{body}");
    assert!(body.contains("\n- The stall checker also said: part of the alert file was not read."), "{body}");
}

#[test]
fn sensor_records_piling_up_are_said_in_the_daily_message_in_plain_words() {
    let today = 20_000i64;
    let (_tmp, health, _) = checker_setup(Some(today - 1), (today * DAY) as u64 + 6 * 3600, Some(6));
    let said = BTreeMap::from([("agent_decisions_behind".to_owned(), 2)]);
    let body = brief_digest::body(health.parent().unwrap(), today, &BTreeMap::from([(today - 1, said)]));
    assert!(body.contains("\n- The stall checker also said: sensor records were piling up."), "{body}");
    assert!(!body.contains("another problem"), "{body}");
}

#[test]
fn the_text_form_of_a_full_day_stays_short() {
    let case = serde_json::json!({"at": "12:00", "level": "critical", "machine": "node-a", "name": "Root started a shell with no login session and no terminal."});
    let rule = serde_json::json!({"rule": "5760", "name": "SSH reported a wrong password or keyboard login failure.", "would_be_cases": 9});
    let counts: serde_json::Map<String, serde_json::Value> = (0..20).map(|k| (format!("reason_{k}"), serde_json::json!(k + 1))).collect();
    let class = serde_json::json!({"would_act_day": 1, "decided_day": 3, "would_act_in_all": 2, "would_act_required": 20,
        "days_in_shadow": 4, "days_required": 30, "would_not_act": counts, "not_supplied": counts});
    let closing = serde_json::json!({"would_close_day": 1, "would_close_in_all": 2, "would_close_required": 500, "days_in_shadow": 4, "days_required": 14});
    let brief = serde_json::json!({
        "schema": daily_brief::SCHEMA, "day": "2026-11-10", "manager_ran": true,
        "needs_a_person": {"count": 99, "complete": false,
            "high_cases": {"count": 40, "partial": true, "listed": vec![case; 10],
                "machines": (0..8).map(|k| serde_json::json!({"machine": format!("node-{k}"), "count": 4, "critical": k % 2})).collect::<Vec<_>>(),
                "machines_more": 3, "machines_more_cases": 8},
            "silent_devices": {"count": 3, "silent": ["a", "b"], "never_delivered": ["c"]},
            "failing_sources": {"count": 2, "devices": [{"machine": "a", "sources": 2}, {"machine": "b", "sources": 1}]},
            "stores_filling": {"count": 4, "percent": {"agent_archive": 81.0, "working_store": 90.0}},
            "steps_failing": {"count": 3, "by_step": {"ageing": 3, "closing": 2, "actions": 1}},
            "announcement_mismatches": {"count": 5, "by_reason": counts},
            "lasting_errors": {"count": 2, "errors": [{"code": "database_busy", "where": "reading", "longest_seconds": 600}]},
            "stall_messages": {"count": 9, "by_reason": counts}},
        "what_happened": {"alert_file": {}, "agent_records": {"by_device": counts, "by_source": counts},
            "decisions": {"total": 1, "by_outcome": counts}, "top_rules": vec![rule; 10], "routine_by_kind": counts,
            "unreadable_lines": {}},
        "deciding_without_a_person": {"closing": {"classes": {"site_binding": closing, "repeat_of_closed": closing,
            "model_expected": closing, "unreviewed_after_a_day": closing}, "put_aside": {}},
            "actions": {"classes": {"block_address": class, "restrict_guest": class, "isolate_guest": class,
                "collect_evidence": class, "exact_undo_fix": class}},
            "nothing_closed_or_done_for_real": true},
        "housekeeping": {"agent_records": {}, "alert_cases_sealed": {}, "builds": ["0123456789abcdef"]},
        "compared_with_day_before": {"records": 5, "would_be_cases": -2, "needs_a_person": 0},
        "not_available": ["alert_file_counts"],
    });
    let text = daily_brief::render_text(&brief);
    assert!(text.lines().count() <= daily_brief::MAX_TEXT_LINES, "{} lines:\n{text}", text.lines().count());
    assert!(text.contains("Compared with the day before: records +5, would-be cases -2, needs a person no change."), "{text}");
    // The machines of the high count, on the count's own line, bounded.
    assert!(
        text.contains("- High or critical cases nothing would close: 40 (on node-0 4, node-1 4 (1 critical), node-2 4, "),
        "{text}"
    );
    assert!(text.contains("node-7 4 (1 critical), and 3 more machines (8))."), "{text}");
    // A brief written before the machines were named: the count alone, as before.
    let mut old = brief.clone();
    old["needs_a_person"]["high_cases"].as_object_mut().unwrap().remove("machines");
    assert!(daily_brief::render_text(&old).contains("- High or critical cases nothing would close: 40."));
}

// ------------------------------------------------------------------------- sensor faults

/// A health record whose `agent_devices.named` is `named`, written as the manager writes it.
fn write_health(state: &Path, named: serde_json::Value) {
    let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1",
        "agent_devices": {"fault_clears_after_quiet_seconds": 86_400, "named": named}});
    let path = state.join("health.json");
    if !path.exists() {
        spud_store::fs::create_private_file_excl(&path).unwrap();
    }
    spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
}

fn device(agent_id: &str, latched: bool, detail: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"agent_id": agent_id, "name": "as health shows it", "delivered": true,
        "health": {"seen": true, "fault_latched": latched, "fault_latched_seconds": if latched { serde_json::json!(7200) } else { serde_json::Value::Null },
                   "fault_detail": detail}})
}

fn faults_brief(s: &Setup, named: serde_json::Value) -> (serde_json::Value, String, String) {
    write_health(&s.state, named);
    let site = daily_brief::SiteView::of(&s.site());
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    let brief = daily_brief::build(&s.state, &site, day, now, None, None);
    let text = daily_brief::render_text(&brief);
    let digest = brief_digest::body_of(&brief, day, day + 1, &BTreeMap::new());
    (brief, text, digest)
}

#[test]
fn the_brief_names_each_sensor_with_a_fault_and_the_digest_counts_them() {
    let s = Setup::new();
    // None.
    let quiet = serde_json::json!({"latched": 0, "last_ms": null, "cleared": 2, "newest": null, "more": 0, "last_cleared": null});
    let (brief, text, digest) = faults_brief(&s, serde_json::json!([device("002", false, quiet.clone()), device("003", false, serde_json::Value::Null)]));
    assert_eq!(brief["sensor_faults"]["count"], 0, "{:#}", brief["sensor_faults"]);
    assert!(!text.contains("Sensors with a fault"), "{text}");
    assert!(!digest.contains("Sensors with a fault"), "{digest}");
    // One: its name from the site file, the condition in words, since when, how often.
    let first_ms = (NOW - 3600) * 1000;
    let one = serde_json::json!({"latched": 1, "last_ms": first_ms + 5000, "cleared": 0,
        "newest": ["journal_loss", first_ms, first_ms + 5000, 7, 300], "more": 1, "last_cleared": null});
    let (brief, text, digest) = faults_brief(&s, serde_json::json!([device("002", true, one), device("003", false, quiet.clone())]));
    let faults = &brief["sensor_faults"];
    assert_eq!((faults["count"].as_u64(), faults["more"].as_u64()), (Some(1), Some(0)));
    let listed = &faults["listed"][0];
    assert_eq!((listed["machine"].as_str(), listed["condition"].as_str()), (Some("node-a"), Some("journal_loss")));
    assert_eq!((listed["times_seen"].as_u64(), listed["since_from"].as_str()), (Some(7), Some("sensor")));
    assert!(text.contains("Sensors with a fault when this brief was written: 1."), "{text}");
    let since = (NOW - 3600) as f64;
    let expected = format!(
        "- node-a: journal records lost, since {} {:02}:{:02} UTC, seen 7 times, and 1 other conditions.",
        brief_days::date(brief_days::day_of(since)),
        (NOW - 3600).rem_euclid(DAY) / 3600,
        (NOW - 3600).rem_euclid(3600) / 60
    );
    assert!(text.contains(&expected), "{expected}\n{text}");
    assert!(text.contains("A sensor's fault clears itself after a day with nothing new."), "{text}");
    assert!(digest.lines().any(|l| l == "Sensors with a fault: 1."), "{digest}");
    // A latch with no list yet: "not listed", since when the manager saw it.
    let (brief, text, _) = faults_brief(&s, serde_json::json!([device("003", true, serde_json::Value::Null)]));
    assert_eq!(brief["sensor_faults"]["listed"][0]["condition"], "unlisted");
    assert_eq!(brief["sensor_faults"]["listed"][0]["since_from"], "manager");
    assert!(text.contains("- node-b: a condition not listed yet, since "), "{text}");
    assert!(text.contains("(first seen by the manager)"), "{text}");
    // An older brief, without the section: nothing about it in the text or the digest.
    let mut old = brief.clone();
    old.as_object_mut().unwrap().remove("sensor_faults");
    assert!(!daily_brief::render_text(&old).contains("Sensors with a fault"));
    assert!(!brief_digest::body_of(&old, day_number(0), day_number(0) + 1, &BTreeMap::new()).contains("Sensors with a fault"));
}

/// A file-change loss the sensor says it recovered from (it read the folders again) is not a
/// fault: one plain line with a count. A loss it did not recover from, or another condition, is.
#[test]
fn a_file_change_loss_the_sensor_recovered_is_one_line_and_not_a_fault() {
    let s = Setup::new();
    let first_ms = (NOW - 3600) * 1000;
    let fim_only = serde_json::json!({"latched": 1, "last_ms": first_ms, "cleared": 0,
        "newest": ["fim_loss", first_ms, first_ms, 3, 300], "more": 0, "last_cleared": null});
    let with = |agent_id: &str, latched: bool, fim: serde_json::Value| {
        let mut d = device(agent_id, latched, if latched { fim_only.clone() } else { serde_json::Value::Null });
        d["health"]["fim_loss"] = fim;
        d
    };
    let day_ms = day_number(0) * DAY * 1000;
    let named = serde_json::json!([
        // The flag an older sensor build raised; the sensor now counts no loss it did not recover.
        with("002", true, serde_json::json!({"recovered": 2, "recovered_last_ms": first_ms, "unrecovered": 0, "open_ms": null,
                                             "latched_only_fim_loss": true})),
        // No flag, a loss recovered that day.
        with("003", false, serde_json::json!({"recovered": 1, "recovered_last_ms": day_ms + 60_000, "unrecovered": 0,
                                              "open_ms": null, "latched_only_fim_loss": false})),
        // A loss the sensor could not recover from: a fault.
        with("004", true, serde_json::json!({"recovered": 0, "recovered_last_ms": null, "unrecovered": 1, "open_ms": null,
                                             "latched_only_fim_loss": true})),
    ]);
    let (brief, text, _) = faults_brief(&s, named);
    let faults = &brief["sensor_faults"];
    assert_eq!(faults["count"], 1, "{faults:#}");
    assert_eq!(faults["listed"][0]["machine"], "node-c");
    assert_eq!(faults["recovered_file_change_losses"], 2);
    assert!(
        text.contains("Sensors that lost file-change records and read the folders again, so nothing was missed (not a fault): 2."),
        "{text}"
    );
    // A sensor that does not send the keys: as before, its flag is a fault.
    let (brief, text, _) = faults_brief(&s, serde_json::json!([device("002", true, fim_only.clone())]));
    assert_eq!(brief["sensor_faults"]["count"], 1);
    assert_eq!(brief["sensor_faults"]["recovered_file_change_losses"], 0);
    assert!(!text.contains("read the folders again"), "{text}");
}

#[test]
fn more_than_eight_sensors_with_a_fault_are_counted_after_eight_lines() {
    let s = Setup::new();
    let ms = (NOW - 600) * 1000;
    let named: Vec<serde_json::Value> = (0..11)
        .map(|i| {
            device(&format!("{:03}", 100 + i), true, serde_json::json!({"latched": 1, "last_ms": ms, "cleared": 0,
                "newest": [crate_code(i), ms, ms, 1, 10], "more": 0, "last_cleared": null}))
        })
        .collect();
    let (brief, text, digest) = faults_brief(&s, serde_json::Value::Array(named));
    let faults = &brief["sensor_faults"];
    assert_eq!((faults["count"].as_u64(), faults["more"].as_u64()), (Some(11), Some(3)));
    assert_eq!(faults["listed"].as_array().unwrap().len(), daily_brief::MAX_FAULT_LINES);
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("- a machine the site does not name: ")).collect();
    assert_eq!(lines.len(), daily_brief::MAX_FAULT_LINES, "{text}");
    assert!(text.contains("- and 3 more sensors with a fault."), "{text}");
    assert!(digest.contains("Sensors with a fault: 11."), "{digest}");
    assert!(text.lines().count() <= daily_brief::MAX_TEXT_LINES);
}

fn crate_code(i: usize) -> &'static str {
    spudd::agent_watch::LATCH_CODES[i % spudd::agent_watch::LATCH_CODES.len()]
}

#[test]
fn a_hostile_fault_detail_shows_only_fixed_words_and_numbers() {
    let s = Setup::new();
    let hostile = serde_json::json!({"latched": 1, "last_ms": -5, "cleared": "many",
        "newest": ["<b>rm -rf /home/user</b>\u{202e}", -1000, "x", "seven", {"q": 1}], "more": 1_000_000_000_u64,
        "last_cleared": ["journal_loss", 1, 2, 3, 4]});
    let mut entry = device("002", false, hostile);
    entry["name"] = serde_json::json!("evil-name\u{202e}<script>");
    entry["health"]["fault_latched_seconds"] = serde_json::json!("soon");
    let (brief, text, digest) = faults_brief(&s, serde_json::json!([entry, {"agent_id": 5, "health": "nonsense"}, "junk"]));
    let faults = &brief["sensor_faults"];
    assert_eq!(faults["count"], 1, "{faults:#}");
    let listed = &faults["listed"][0];
    assert_eq!(listed["machine"], "node-a");
    assert_eq!(listed["condition"], "other");
    assert_eq!((listed["since"].clone(), listed["times_seen"].clone()), (serde_json::Value::Null, serde_json::Value::Null));
    assert_eq!(listed["other_conditions"], 0);
    assert!(text.contains("- node-a: another condition.\n"), "{text}");
    let json = faults.to_string();
    for bad in ["rm -rf", "<b>", "\u{202e}", "evil", "script", "/home"] {
        assert!(!text.contains(bad) && !json.contains(bad) && !digest.contains(bad), "{bad}");
    }
    assert!(digest.contains("Sensors with a fault: 1."), "{digest}");
}

/// A sensor whose every latched condition an announced restart explains is listed apart and not
/// counted as a fault; one with any condition not explained is a fault as before; the digest
/// counts only the faults and says nothing about them when every flagged sensor is explained. A
/// health record of an older build (no `fault_restart`) and a brief of an older build (no
/// `restarted_as_announced`) are read as before.
#[test]
fn a_restart_that_was_announced_is_listed_apart_and_not_counted_in_the_digest() {
    let s = Setup::new();
    let ms = (NOW - 3600) * 1000;
    let at = NOW - 3700;
    let detail = |n: u64| serde_json::json!({"latched": n, "last_ms": ms, "cleared": 0,
        "newest": ["fim_loss", ms, ms, 1, 60], "more": n - 1, "last_cleared": null});
    let explained = |agent: &str, e: u64, u: u64| {
        let mut d = device(agent, true, detail(e + u));
        d["health"]["fault_restart"] = serde_json::json!({"explained": e, "not_explained": u, "announced_at": at});
        d
    };
    let digest_faults = |digest: &str| digest.lines().filter(|l| l.contains("fault")).map(str::to_owned).collect::<Vec<_>>();
    // All explained: listed apart, the digest says nothing about faults.
    let (brief, text, digest) = faults_brief(&s, serde_json::json!([explained("002", 2, 0), explained("003", 1, 0)]));
    let faults = &brief["sensor_faults"];
    assert_eq!(faults["count"], 0, "{faults:#}");
    let restarted = &faults["restarted_as_announced"];
    assert_eq!((restarted["count"].as_u64(), restarted["more"].as_u64()), (Some(2), Some(0)));
    assert_eq!(restarted["listed"][0], serde_json::json!({"machine": "node-a", "announced_at": at as f64, "conditions": 2}));
    assert!(!text.contains("Sensors with a fault"), "{text}");
    assert!(text.contains("Sensors restarted as announced, not counted as a fault: 2."), "{text}");
    let when = format!(
        "{} {:02}:{:02} UTC",
        brief_days::date(brief_days::day_of(at as f64)),
        at.rem_euclid(DAY) / 3600,
        at.rem_euclid(3600) / 60
    );
    assert!(text.contains(&format!("- node-a: restarted as announced at {when}, 2 conditions after it.")), "{text}");
    assert!(digest_faults(&digest).is_empty(), "{digest}");
    // Some: one explained in full, one with a condition not explained (a fault), one not
    // announced at all, one from an older build's health record (no `fault_restart`).
    let (brief, text, digest) = faults_brief(
        &s,
        serde_json::json!([explained("002", 2, 0), explained("003", 1, 1), device("004", true, detail(1)), device("005", true, serde_json::Value::Null)]),
    );
    let faults = &brief["sensor_faults"];
    assert_eq!((faults["count"].as_u64(), faults["restarted_as_announced"]["count"].as_u64()), (Some(3), Some(1)));
    assert_eq!(faults["listed"][0]["machine"], "node-b");
    assert!(text.contains("Sensors with a fault when this brief was written: 3."), "{text}");
    assert!(text.contains("Sensors restarted as announced, not counted as a fault: 1."), "{text}");
    assert_eq!(digest_faults(&digest), vec!["Sensors with a fault: 3.".to_owned()], "{digest}");
    // Zero explained: exactly as before.
    let (brief, _, digest) = faults_brief(&s, serde_json::json!([device("002", true, detail(1)), device("003", true, detail(2))]));
    assert_eq!((brief["sensor_faults"]["count"].as_u64(), brief["sensor_faults"]["restarted_as_announced"]["count"].as_u64()), (Some(2), Some(0)));
    assert_eq!(digest_faults(&digest), vec!["Sensors with a fault: 2.".to_owned()], "{digest}");
    // Shapes that do not say "every condition explained" are faults: none explained, a count out
    // of range, no time, text where a number goes.
    for restart in [
        serde_json::json!({"explained": 0, "not_explained": 0, "announced_at": at}),
        serde_json::json!({"explained": 1000, "not_explained": 0, "announced_at": at}),
        serde_json::json!({"explained": 1, "not_explained": 0, "announced_at": null}),
        serde_json::json!({"explained": 1, "not_explained": "0", "announced_at": at}),
        serde_json::json!({"explained": 1, "announced_at": at}),
        serde_json::json!("all of them"),
    ] {
        let mut d = device("002", true, detail(1));
        d["health"]["fault_restart"] = restart.clone();
        let (brief, _, digest) = faults_brief(&s, serde_json::json!([d]));
        assert_eq!(brief["sensor_faults"]["count"], 1, "{restart}");
        assert!(digest.contains("Sensors with a fault: 1."), "{restart}");
    }
    // An older brief, without the new member: its count is read as before.
    let mut old = brief.clone();
    old["sensor_faults"].as_object_mut().unwrap().remove("restarted_as_announced");
    assert!(!daily_brief::render_text(&old).contains("restarted as announced"));
    assert!(brief_digest::body_of(&old, day_number(0), day_number(0) + 1, &BTreeMap::new()).contains("Sensors with a fault: 2."));
}

// ------------------------------------------------------------------------- sensor gaps

/// Gap records of `device` with these reasons, made by the sensor's own gap report, from `seq` on.
fn gap_lines(device: &str, seq: i64, reasons: &[&str]) -> Vec<Vec<u8>> {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let db = spud_agent::state::open_state(dir.path(), 1).unwrap();
    for (i, reason) in reasons.iter().enumerate() {
        let at = (NOW + DAY) * 1000 + i64::try_from(i).unwrap();
        spud_agent::state::record_gap(db.conn(), "fim", "watched-root", reason, (None, None, None), (None, None), (None, None), at)
            .unwrap();
    }
    let mut sink = Take::default();
    for _ in 0..=reasons.len() / 64 {
        spud_agent::health::report_gaps(db.conn(), &mut sink, 64).unwrap();
    }
    assert_eq!(sink.0.len(), reasons.len());
    sink.0
        .iter()
        .enumerate()
        .map(|(i, event)| {
            let record = spud_wire::msg::EventRecord {
                source: event.source().as_str().into(),
                boot_id: None,
                cursor: Some(event.id().as_str().into()),
                observed_ms: event.observed_ms(),
                received_ms: event.observed_ms(),
                truncated: false,
                gap: true,
                body: event.to_value().unwrap(),
            };
            gateway_listen::export_line(device, 1, seq + i64::try_from(i).unwrap(), "gap", &record.canonical_bytes(16_384).unwrap())
                .unwrap()
        })
        .collect()
}

/// A record that says it is a gap but carries text where the reason is.
fn hostile_gap_line(device: &str, seq: i64, data: Value) -> Vec<u8> {
    let body = Value::Object(spud_proto::map_of([("source", Value::from("gap")), ("data", data)]));
    let record = spud_wire::msg::EventRecord {
        source: "gap".into(),
        boot_id: None,
        cursor: None,
        observed_ms: (NOW + DAY) * 1000,
        received_ms: (NOW + DAY) * 1000,
        truncated: false,
        gap: true,
        body,
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(device, 1, seq, "gap", &record).unwrap()
}

/// Deliver `lines` on day two of the setup's site and build day two's brief, its text and the digest.
fn gaps_brief(s: &Setup, site: &SiteConfig, lines: &[Vec<u8>]) -> (serde_json::Value, String, String) {
    let mut live = s.open(site, DAY);
    append(&s.export, lines);
    polls(&mut live, DAY + 100, 1 + i64::try_from(lines.len() / 256).unwrap(), 5);
    live.close(at(DAY + 200)).unwrap();
    let day = day_number(DAY);
    let brief = daily_brief::build(&s.state, &daily_brief::SiteView::of(site), day, ((day + 1) * DAY + 600) as f64, None, None);
    let text = daily_brief::render_text(&brief);
    let digest = brief_digest::body_of(&brief, day, day + 1, &BTreeMap::new());
    (brief, text, digest)
}

#[test]
fn a_day_without_gap_records_says_nothing_about_gaps() {
    let s = Setup::new();
    let site = s.site();
    let (brief, text, digest) = gaps_brief(&s, &site, &[tail_line(NODE_A, 1, (NOW + DAY) * 1000)]);
    let gaps = &brief["what_happened"]["sensor_gaps"];
    assert_eq!(gaps["total"], 0, "{gaps:#}");
    assert_eq!(gaps["sensors"], serde_json::json!([]));
    assert!(!text.contains("Gaps reported"), "{text}");
    assert!(!digest.contains("Gaps reported"), "{digest}");
    // A site without the agents input: no section at all.
    let plain = SiteConfig::from_toml_str(spudd::site::testing::EXAMPLE_TOML).unwrap();
    let other = Setup::new();
    let brief = daily_brief::build(&other.state, &daily_brief::SiteView::of(&plain), day_number(DAY), (NOW + 2 * DAY) as f64, None, None);
    assert!(brief["what_happened"]["sensor_gaps"].is_null());
    assert!(!brief["not_available"].as_array().unwrap().iter().any(|m| m == "sensor_gaps"));
}

#[test]
fn the_brief_names_each_sensors_gaps_by_reason_in_fixed_words_and_the_digest_counts_them() {
    let s = Setup::new();
    let site = s.site();
    let mut lines = gap_lines(NODE_A, 1, &["fim_watch_failed", "fim_watch_failed", "journal_vacuum", "fim_watch_failed", "fim_new_reason"]);
    // Text where the reason should be, a reason that is not text, and no data at all.
    lines.push(hostile_gap_line(NODE_A, 6, Value::Object(spud_proto::map_of([("reason", Value::from("<b>rm -rf /home/user</b>\u{202e}"))]))));
    lines.push(hostile_gap_line(NODE_A, 7, Value::Object(spud_proto::map_of([("reason", Value::from(7))]))));
    lines.push(hostile_gap_line(NODE_A, 8, Value::from("nonsense")));
    lines.extend(gap_lines(NODE_C, 1, &["rotated_files_skipped", "rotated_files_skipped"]));
    let (brief, text, digest) = gaps_brief(&s, &site, &lines);
    let gaps = &brief["what_happened"]["sensor_gaps"];
    assert_eq!(gaps["total"], 10, "{gaps:#}");
    assert_eq!((gaps["more_sensors"].as_u64(), gaps["unnamed_records"].as_u64()), (Some(0), Some(0)));
    let a = &gaps["sensors"][0];
    assert_eq!((a["machine"].as_str(), a["total"].as_u64()), (Some("node-a"), Some(8)));
    let reasons: Vec<(String, u64)> = a["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["code"].as_str().unwrap().to_owned(), r["count"].as_u64().unwrap()))
        .collect();
    assert_eq!(reasons, [("other".to_owned(), 4), ("fim_watch_failed".to_owned(), 3), ("journal_vacuum".to_owned(), 1)]);
    assert_eq!(a["reasons"][1]["words"], "folder watch could not be set");
    let c = &gaps["sensors"][1];
    assert_eq!((c["machine"].as_str(), c["total"].as_u64()), (Some("node-c"), Some(2)));
    assert!(text.contains("- Gaps reported by sensors (what a sensor knows it did not see): 10."), "{text}");
    assert!(
        text.contains("  - node-a: another reason 4, folder watch could not be set 3, system journal cleaned before it was read 1.\n"),
        "{text}"
    );
    assert!(text.contains("  - node-c: rotated log files skipped 2.\n"), "{text}");
    assert!(digest.lines().any(|l| l == "Gaps reported by sensors: 10."), "{digest}");
    let json = gaps.to_string();
    for bad in ["rm -rf", "<b>", "\u{202e}", "/home", "fim_new_reason", "watched-root", "nonsense"] {
        assert!(!text.contains(bad) && !json.contains(bad) && !digest.contains(bad), "{bad}");
    }
    // An older brief, without the section: nothing about it in the text or the digest.
    let mut old = brief.clone();
    old["what_happened"].as_object_mut().unwrap().remove("sensor_gaps");
    assert!(!daily_brief::render_text(&old).contains("Gaps reported"));
    assert!(!brief_digest::body_of(&old, day_number(DAY), day_number(DAY) + 1, &BTreeMap::new()).contains("Gaps reported"));
}

#[test]
fn more_than_eight_sensors_or_reasons_are_counted_after_eight() {
    let s = Setup::new();
    let device = |i: usize| format!("{:0>64}", format!("{:x}", 0xa0 + i));
    let mut text = format!(
        "{}\n[feeds.agents]\npath={:?}\nack={:?}\ncases=\"shadow\"\n",
        spudd::site::testing::EXAMPLE_TOML,
        s.export,
        s.ack
    );
    for i in 0..11 {
        text.push_str(&format!("[feeds.agents.devices.\"{}\"]\nagent_id=\"{:03}\"\nname=\"sensor-{i:02}\"\n", device(i), 100 + i));
    }
    let site = SiteConfig::from_toml_str(&text).unwrap();
    // sensor-00 sends one record of each of the 21 reasons; sensors 01 to 10 send 20 down to
    // 11; a machine the site does not name sends 3.
    // (21 of the known reasons: the list has grown since, task C3.)
    let all: Vec<&str> = daily_brief::GAP_REASONS.iter().map(|(c, _)| *c).take(21).collect();
    let mut lines = gap_lines(&device(0), 1, &all);
    for i in 1..11 {
        lines.extend(gap_lines(&device(i), 1, &vec!["fim_scan_truncated"; 21 - i]));
    }
    lines.extend(gap_lines(&"f".repeat(64), 1, &["journal_truncated"; 3]));
    let (brief, text, digest) = gaps_brief(&s, &site, &lines);
    let gaps = &brief["what_happened"]["sensor_gaps"];
    let total: u64 = 21 + (11..=20).sum::<u64>() + 3;
    assert_eq!(gaps["total"].as_u64(), Some(total), "{gaps:#}");
    let sensors = gaps["sensors"].as_array().unwrap();
    assert_eq!(sensors.len(), daily_brief::MAX_GAP_SENSORS);
    // Most first: sensor-00 (21), then 01 (20) ... 07 (14); 08, 09 and 10 are counted.
    let names: Vec<&str> = sensors.iter().map(|s| s["machine"].as_str().unwrap()).collect();
    assert_eq!(names, ["sensor-00", "sensor-01", "sensor-02", "sensor-03", "sensor-04", "sensor-05", "sensor-06", "sensor-07"]);
    assert_eq!((gaps["more_sensors"].as_u64(), gaps["more_sensor_records"].as_u64()), (Some(3), Some(13 + 12 + 11)));
    assert_eq!(gaps["unnamed_records"], 3);
    let first = &sensors[0];
    assert_eq!(first["reasons"].as_array().unwrap().len(), daily_brief::MAX_GAP_REASONS);
    assert_eq!((first["more_reasons"].as_u64(), first["more_reason_records"].as_u64()), (Some(13), Some(13)));
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("  - sensor-")).collect();
    assert_eq!(lines.len(), daily_brief::MAX_GAP_SENSORS, "{text}");
    assert!(lines[0].ends_with(", and 13 for 13 other reasons."), "{text}");
    assert!(text.contains("  - and 36 from 3 other sensors.\n"), "{text}");
    assert!(text.contains("  - and 3 from machines the site does not name.\n"), "{text}");
    assert!(digest.contains(&format!("Gaps reported by sensors: {total}.")), "{digest}");
    assert!(text.lines().count() <= daily_brief::MAX_TEXT_LINES);
}

// ------------------------------------------------------------------------- not watched, dates

/// A day log whose `day` is closed (the next day has its first look), with `unwatched` seconds.
fn log_with(day: i64, unwatched: &[(&str, u64)]) -> brief_days::DayLog {
    let mut log = brief_days::DayLog { schema: brief_days::DAY_LOG_SCHEMA.to_owned(), first_day: Some(day), ..Default::default() };
    let mut today = brief_days::Day { observed_seconds: 86_400, ..Default::default() };
    today.baseline.insert("alerts.lines".into(), 0);
    for (key, seconds) in unwatched {
        today.unwatched.insert((*key).to_owned(), *seconds);
    }
    log.days.insert(day, today);
    let mut next = brief_days::Day::default();
    next.baseline.insert("alerts.lines".into(), 0);
    log.days.insert(day + 1, next);
    log
}

/// A machine held back on purpose is not silent or never delivered under "needs a person": it
/// has its own line, with its reason, and one that delivered anyway is said to be no longer held.
#[test]
fn sensors_held_back_on_purpose_are_listed_apart_and_not_called_silent() {
    let s = Setup::new();
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    let mut log = log_with(day, &[]);
    let entry = log.days.get_mut(&day).unwrap();
    // node-a silent (not held), node-b held that day and never delivered, node-c silent earlier
    // in the day but held by the site file now, and delivered again later.
    entry.silent = ["002", "004"].map(str::to_owned).into();
    entry.never_delivered = ["003"].map(str::to_owned).into();
    entry.held.insert("003".into(), "endpoint_resource_budget".into());
    entry.held_delivered.insert("004".into());
    let site = daily_brief::SiteView::of(&s.site_held(&["004"]));
    let brief = daily_brief::build(&s.state, &site, day, now, Some(&log), None);
    let needs = &brief["needs_a_person"];
    assert_eq!(needs["silent_devices"]["silent"], serde_json::json!(["node-a"]), "{needs:#}");
    assert_eq!(needs["silent_devices"]["never_delivered"], serde_json::json!([]));
    assert_eq!(needs["silent_devices"]["count"], 1);
    let held = &brief["held_sensors"];
    assert_eq!(held["count"], 2, "{held:#}");
    assert_eq!(held["delivered_again"], 1);
    assert_eq!(held["listed"][0], serde_json::json!({"machine": "node-c", "reason": "endpoint_resource_budget", "delivered_again": true}));
    assert_eq!(held["listed"][1], serde_json::json!({"machine": "node-b", "reason": "endpoint_resource_budget", "delivered_again": false}));
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("- Devices silent or never delivered: 1 (node-a (silent))."), "{text}");
    assert!(
        text.contains("Sensors held back on purpose: 2 (node-c: endpoint_resource_budget, node-b: endpoint_resource_budget)."),
        "{text}"
    );
    assert!(text.contains("- node-c is marked held but delivered records that day: it is no longer held in fact."), "{text}");
    // A site that holds nothing: no section, no line, silence counted as before.
    let brief = daily_brief::build(&s.state, &daily_brief::SiteView::of(&s.site()), day, now, Some(&log_with(day, &[])), None);
    assert!(brief.get("held_sensors").is_none(), "{brief:#}");
    assert!(!daily_brief::render_text(&brief).contains("held back"));
}

/// Review 2026-11-27, C8: for a past day, a sensor that delivers again by the time the brief is
/// written was silent for part of the day only: one plain line, not a thing that needs a person
/// (the phone message does not count it); one still silent or never delivered stays. A sensor held
/// that day, delivering that day, whose held mark is gone from the site file now, is not said to
/// be "no longer held in fact" again.
#[test]
fn a_sensor_delivering_again_is_one_line_and_a_lifted_hold_is_not_repeated() {
    let s = Setup::new();
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    let mut log = log_with(day, &[]);
    let entry = log.days.get_mut(&day).unwrap();
    entry.silent = ["002", "004"].map(str::to_owned).into();
    entry.never_delivered = ["003"].map(str::to_owned).into();
    // Held that day, delivered that day, and the site file holds nothing now.
    entry.held.insert("005".into(), "endpoint_resource_budget".into());
    entry.held_delivered.insert("005".into());
    let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1", "agent_devices": {"silent_after_seconds": 900, "named": [
        {"agent_id": "002", "name": "node-a", "delivered": true, "silent_seconds": 30},
        {"agent_id": "003", "name": "node-b", "delivered": false, "silent_seconds": null},
        {"agent_id": "004", "name": "node-c", "delivered": true, "silent_seconds": 5000}]}});
    let path = s.state.join("health.json");
    spud_store::fs::create_private_file_excl(&path).unwrap();
    spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
    let site = daily_brief::SiteView::of(&s.site());
    let brief = daily_brief::build(&s.state, &site, day, now, Some(&log), None);
    let needs = &brief["needs_a_person"];
    assert_eq!(needs["silent_devices"]["silent"], serde_json::json!(["node-c"]), "{needs:#}");
    assert_eq!(needs["silent_devices"]["never_delivered"], serde_json::json!(["node-b"]));
    assert_eq!(needs["silent_devices"]["delivering_again"], serde_json::json!(["node-a"]));
    assert_eq!(needs["silent_devices"]["count"], 2);
    assert!(brief.get("held_sensors").is_none(), "{brief:#}");
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("- 1 sensor was silent for part of the day, delivering again: node-a."), "{text}");
    assert!(!text.contains("no longer held"), "{text}");
    // Today's brief (the day is not over) says nothing of the kind.
    let brief = daily_brief::build(&s.state, &site, day, ((day + 1) * DAY - 600) as f64, Some(&log), None);
    assert_eq!(brief["needs_a_person"]["silent_devices"]["count"], 3);
}

/// Task C3: watched folders the sensors cannot watch for want of coverage are one standing line,
/// with the sensors and the folders by reason; `absent` and `covered_by_reader` are no lack.
#[test]
fn folders_the_sensors_cannot_watch_are_one_standing_line() {
    let s = Setup::new();
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1", "agent_devices": {"silent_after_seconds": 900, "named": [],
        "watch_holes": {"sensors": 12, "folders_by_reason": {"failed": 24, "unresolvable": 12, "absent": 3}, "root_readers_not_working": 1}}});
    let path = s.state.join("health.json");
    spud_store::fs::create_private_file_excl(&path).unwrap();
    spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
    let brief = daily_brief::build(&s.state, &daily_brief::SiteView::of(&s.site()), day, now, Some(&log_with(day, &[])), None);
    assert_eq!(brief["watch_holes"]["folders_by_reason"], serde_json::json!({"failed": 24, "unresolvable": 12}), "{brief:#}");
    let text = daily_brief::render_text(&brief);
    assert!(
        text.contains("- Coverage: 12 sensors cannot watch 36 folder(s) they are set to watch (24 watch could not be set, 12 could not be opened). This lasts until it is fixed. The root reader is not working on 1."),
        "{text}"
    );
    // Sensors that send only the counts: the brief is as before, no names, no groups.
    assert!(brief["watch_holes"].get("groups").is_none() && brief["watch_holes"].get("by_sensor").is_none(), "{brief:#}");
    assert!(!text.contains("  - 12 sensors cannot watch"), "{text}");
    assert_eq!(daily_brief::gap_reason_words("fim_reader_stale"), "root reader's state too old");
    assert_eq!(daily_brief::condition_words("fim_reader"), "the root reader for protected folders stopped working");
}

/// Named holes (sensors that send `fim_watch_hole_list`): the manager's groups said in plain
/// words by root id, most sensors first, and each sensor whose holes the health record shows in
/// the JSON; nothing below a root enters the brief.
#[test]
fn named_holes_are_grouped_in_plain_words() {
    let s = Setup::new();
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    let lacking = |name: &str, rows: serde_json::Value, more: u64| {
        serde_json::json!({"agent_id": "001", "name": name, "delivered": true,
            "health": {"seen": true, "fim_hole_roots": rows, "fim_hole_roots_more": more}})
    };
    let mut named = Vec::new();
    for n in 0..14 {
        named.push(lacking(&format!("node-{n}"), serde_json::json!([["cron-spool", "failed"], ["root-ssh", "reader_missing"]]), 0));
    }
    named.push(lacking("host-a", serde_json::json!([["sudoers-d", "unresolvable"], ["user0-ssh", "failed"]]), 0));
    named.push(lacking("host-b", serde_json::json!([["root-ssh", "failed"]]), 3));
    // An older sensor: counts only, no names.
    named.push(serde_json::json!({"agent_id": "009", "name": "host-c", "delivered": true, "health": {"seen": true}}));
    let groups = serde_json::json!([
        {"sensors": 14, "roots": ["cron-spool", "root-ssh"], "roots_more": 0},
        {"sensors": 1, "roots": ["not_named", "root-ssh"], "roots_more": 0},
        {"sensors": 1, "roots": ["sudoers-d", "user0-ssh"], "roots_more": 0},
    ]);
    let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1", "agent_devices": {"silent_after_seconds": 900,
        "named": named,
        "watch_holes": {"sensors": 17, "folders_by_reason": {"failed": 17, "reader_missing": 14, "unresolvable": 2}, "root_readers_not_working": 0,
                        "sensors_naming": 16, "sensors_by_root": {"cron-spool": 14, "root-ssh": 15, "sudoers-d": 1, "user0-ssh": 1, "not_named": 1},
                        "unnamed_holes": 3, "roots_more": 0, "groups": groups, "hole_detail_omitted": 0}}});
    let path = s.state.join("health.json");
    spud_store::fs::create_private_file_excl(&path).unwrap();
    spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
    let brief = daily_brief::build(&s.state, &daily_brief::SiteView::of(&s.site()), day, now, Some(&log_with(day, &[])), None);
    let holes = &brief["watch_holes"];
    assert_eq!(holes["named_sensors"], 16, "{brief:#}");
    assert_eq!(holes["groups"][0]["places"], serde_json::json!(["the users' crontabs", "root's SSH keys"]));
    assert_eq!(holes["groups"][0]["sensors"], 14);
    assert_eq!(holes["by_sensor"].as_array().unwrap().len(), 16);
    assert_eq!(holes["by_sensor_more"], 0);
    assert_eq!(
        holes["by_sensor"][0]["holes"][0],
        serde_json::json!({"root": "cron-spool", "place": "the users' crontabs", "reason": "watch could not be set"})
    );
    assert_eq!(holes["by_sensor"][15]["more"], 3);
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("  - 14 sensors cannot watch the users' crontabs and root's SSH keys."), "{text}");
    assert!(text.contains("  - 1 sensor cannot watch places it did not name and root's SSH keys."), "{text}");
    assert!(text.contains("  - 1 sensor cannot watch the sudoers folder and an account's own SSH keys."), "{text}");
}

fn write_freshness(state: &Path, freshness: serde_json::Value) {
    let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1", "freshness": freshness});
    let path = state.join("health.json");
    if !path.exists() {
        spud_store::fs::create_private_file_excl(&path).unwrap();
    }
    spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
}

#[test]
fn inputs_not_watched_for_over_an_hour_and_dates_due_are_named_in_the_brief_and_counted_in_the_message() {
    let s = Setup::new();
    let site = daily_brief::SiteView::of(&s.site());
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    write_freshness(&s.state, serde_json::json!({
        "calendar": [
            {"name": "gateway-key", "kind": "credential", "days_left": 2, "level": "now", "from": "site"},
            {"name": "viewer-token", "kind": "token", "days_left": 29, "level": "listed", "from": "site"},
            {"name": "far-cert", "kind": "certificate", "days_left": 200, "level": null, "from": "site"}],
        "jobs": {"manager-backup": {"state": "overdue", "since_seconds": 180_000}, "off-vm-pull": {"state": "ran", "since_seconds": 3_000},
                 "weekly-check": {"state": "no_record"}, "Bad Name!": {"state": "ran"}},
        "status": {"collector-health": {"state": "fresh"}},
    }));
    let log = log_with(day, &[("feeds.unifi", 7_200), ("status.collector-health", 4_000), ("feeds.flow", 1_800)]);
    let brief = daily_brief::build(&s.state, &site, day, now, Some(&log), None);
    let w = &brief["watching"];
    let named: Vec<&str> = w["not_watched"].as_array().unwrap().iter().map(|x| x["key"].as_str().unwrap()).collect();
    assert_eq!(named, vec!["feeds.unifi", "status.collector-health"], "half an hour is not named: {w:#}");
    assert_eq!(w["dates_now"].as_array().unwrap().len(), 2);
    assert_eq!(w["jobs_overdue_now"][0]["name"], "manager-backup");
    assert_eq!(w["manager_not_running_minutes"], serde_json::Value::Null);
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("- Not watched for over an hour: gateway input (120 min), status file collector-health (67 min)."), "{text}");
    assert!(text.contains("- The credential gateway-key runs out in 2 day(s)."), "{text}");
    assert!(text.contains("- The token viewer-token runs out in 29 day(s)."), "{text}");
    assert!(!text.contains("far-cert"), "{text}");
    assert!(text.contains("- Jobs with no recent run: manager-backup, weekly-check."), "{text}");
    // Housekeeping gives each declared job's state now instead of "Backups: not known" (ops F8).
    let jobs = &brief["housekeeping"]["declared_jobs_now"];
    assert_eq!(jobs.as_array().map(Vec::len), Some(3), "a name the site could not have written is left out: {jobs:#}");
    assert_eq!(jobs[0], serde_json::json!({"name": "manager-backup", "state": "overdue", "since_seconds": 180_000}));
    assert!(text.contains("Declared jobs (such as backups): manager-backup is overdue (last run 50 h ago), off-vm-pull ran within its period (50 min ago), weekly-check has no record of any run."), "{text}");
    assert!(!text.contains("Backups: not known"), "{text}");
    let digest = brief_digest::body_of(&brief, day, day + 1, &BTreeMap::new());
    assert!(digest.contains("Not watched for over an hour: gateway input (2 h), 1 status file(s)."), "{digest}");
    assert!(digest.contains("Credentials and certificates: 1 within 3 days, 1 within 30 days."), "{digest}");
    assert!(digest.contains("Jobs with no recent run: 2."), "{digest}");
    assert!(!digest.contains("collector-health") && !digest.contains("gateway-key"), "no site names in the message: {digest}");

    // A look-alike day: half an hour not watched, nothing due: no section, no line.
    let quiet = Setup::new();
    write_freshness(&quiet.state, serde_json::json!({"calendar": [], "jobs": {}, "status": {}}));
    let brief = daily_brief::build(&quiet.state, &site, day, now, Some(&log_with(day, &[("feeds.flow", 1_800)])), None);
    assert!(brief.get("watching").is_none(), "{brief:#}");
    let digest = brief_digest::body_of(&brief, day, day + 1, &BTreeMap::new());
    assert!(!digest.contains("Not watched") && !digest.contains("Credentials"), "{digest}");
    // No job declared: the housekeeping words are as before.
    assert!(daily_brief::render_text(&brief).contains("Backups: not known to the manager."));
}

#[test]
fn yesterdays_brief_waits_while_the_manager_stands_back_but_not_past_six_hours() {
    let s = Setup::new();
    let site = s.site();
    let day = day_number(0);
    let log = log_with(day, &[]);
    let mut writer = daily_brief::Writer::new(&s.state, &site);
    let start = ((day + 1) * DAY) as f64;
    writer.tick(start + 3_600.0, true, &log);
    writer.finish(start + 3_600.0);
    assert!(daily_brief::written_days(&s.state).unwrap().is_empty(), "standing back an hour into the day: not yet");
    writer.tick(start + 6.0 * 3_600.0 + 1.0, true, &log);
    writer.finish(start + 6.0 * 3_600.0 + 1.0);
    assert_eq!(daily_brief::written_days(&s.state).unwrap(), vec![day], "written late rather than not at all");
}

/// A mistyped device id (ops review F7): held ids that never delivered while sensors deliver
/// under ids the site file does not name, and unnamed sensors gone silent, are said in the brief
/// by counts only. A device named before its first delivery, nothing unnamed: nothing is said.
#[test]
fn a_held_id_that_never_delivered_beside_an_unnamed_sensor_is_said_in_the_brief() {
    let write = |state: &Path, id_check: serde_json::Value, unnamed: serde_json::Value| {
        let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1",
            "agent_devices": {"named": [], "unnamed": unnamed, "id_check": id_check}});
        let path = state.join("health.json");
        if !path.exists() {
            spud_store::fs::create_private_file_excl(&path).unwrap();
        }
        spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
    };
    let s = Setup::new();
    let site = daily_brief::SiteView::of(&s.site());
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    write(&s.state, serde_json::json!({"named_never_delivered": 2, "held_never_delivered": 1, "unnamed_devices": 1}),
          serde_json::json!({"devices": 1, "silent": 1}));
    let brief = daily_brief::build(&s.state, &site, day, now, None, None);
    assert_eq!(
        brief["sensor_ids"],
        serde_json::json!({"held_never_delivered": 1, "named_never_delivered": 2, "unnamed_devices": 1, "unnamed_silent": 1})
    );
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("- 1 held sensor id(s) have never delivered while 1 sensor(s) deliver under ids the site file does not name: an id may be mistyped. Compare the site file with `spudd gateway-devices`."), "{text}");
    assert!(text.contains("- 1 sensor(s) the site file does not name have sent nothing past the silence limit."), "{text}");
    // Named before its first delivery, nothing unnamed: no section, no line.
    let quiet = Setup::new();
    write(&quiet.state, serde_json::json!({"named_never_delivered": 1, "held_never_delivered": 1, "unnamed_devices": 0}),
          serde_json::json!({"devices": 0, "silent": 0}));
    let brief = daily_brief::build(&quiet.state, &site, day, now, None, None);
    assert!(brief.get("sensor_ids").is_none(), "{brief:#}");
    assert!(!daily_brief::render_text(&brief).contains("mistyped"));
}

/// A rule engine that ran out of room for what it counts (spud-detect's key bound) says so in the
/// health record; the brief gives one plain line naming each such rule by its plain name, from
/// either engine. No rule losing keys: no section, no line.
#[test]
fn a_rule_losing_history_keys_is_said_in_the_brief_by_its_plain_name() {
    let write = |state: &Path, alerts: serde_json::Value, sensors: serde_json::Value| {
        let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1",
            "history_key_losses": {"counter_scope": "since_start", "rules": {}, "rules_losing_keys": alerts},
            "agent_cases": {"history_key_losses": {"counter_scope": "since_start", "rules": {}, "rules_losing_keys": sensors}}});
        let path = state.join("health.json");
        if !path.exists() {
            spud_store::fs::create_private_file_excl(&path).unwrap();
        }
        spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
    };
    let s = Setup::new();
    let site = daily_brief::SiteView::of(&s.site());
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    let rule = spud_detect::baseline_rules().unwrap().into_iter().find(|r| r.frequency.is_some()).unwrap().id;
    let name = spud_detect::rule_label(rule).map(|l| l.description.to_owned()).unwrap_or_else(|| format!("Rule {rule} matched."));
    write(&s.state, serde_json::json!([rule]), serde_json::json!([rule]));
    let brief = daily_brief::build(&s.state, &site, day, now, None, None);
    assert_eq!(brief["rules_not_seeing_everything"], serde_json::json!({"count": 1, "rules": [{"rule": rule, "name": name}]}));
    let text = daily_brief::render_text(&brief);
    assert!(text.contains(&format!("- A rule is not seeing everything: {name} (rule {rule}).")), "{text}");
    let quiet = Setup::new();
    write(&quiet.state, serde_json::json!([]), serde_json::json!([]));
    let brief = daily_brief::build(&quiet.state, &site, day, now, None, None);
    assert!(brief.get("rules_not_seeing_everything").is_none(), "{brief:#}");
    assert!(!daily_brief::render_text(&brief).contains("not seeing everything"));
}

/// The network sensor's status (spud-netsensor 3d8e3e3): blind, faulted or dead is one plain line;
/// running, quiet or degraded is nothing.
#[test]
fn a_blind_faulted_or_dead_network_sensor_is_one_line_in_the_brief() {
    let write = |state: &Path, status: serde_json::Value| {
        let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1",
            "feeds": {"netsensor": {"state": "following", "sensor_status": status}}});
        let path = state.join("health.json");
        if !path.exists() {
            spud_store::fs::create_private_file_excl(&path).unwrap();
        }
        spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
    };
    let s = Setup::new();
    let site = daily_brief::SiteView::of(&s.site());
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    for (status, line) in [
        (serde_json::json!({"present": true, "state": "blind", "age_seconds": 30}), "- The network sensor is blind: its interface's link is down, so it sees nothing."),
        (serde_json::json!({"present": true, "state": "faulted", "age_seconds": 30}), "- The network sensor stopped on a fault."),
        (serde_json::json!({"present": true, "state": "dead", "age_seconds": 900}), "- The network sensor has not written its status for 15 minutes: it is gone or stuck."),
    ] {
        write(&s.state, status.clone());
        let brief = daily_brief::build(&s.state, &site, day, now, None, None);
        assert_eq!(brief["network_sensor"]["state"], status["state"]);
        assert!(daily_brief::render_text(&brief).contains(line), "{status}");
    }
    for status in [serde_json::json!({"present": true, "state": "quiet"}), serde_json::json!({"present": false})] {
        write(&s.state, status);
        let brief = daily_brief::build(&s.state, &site, day, now, None, None);
        assert!(brief.get("network_sensor").is_none(), "{brief:#}");
    }
}

/// A sensor whose native system journal reader fails with one of its own statuses (spud-agent
/// 0e0abf7) is one plain line, with the reader's fault sum; another failing status is not.
#[test]
fn a_failing_native_journal_reader_is_said_in_plain_words() {
    let write = |state: &Path, named: serde_json::Value| {
        let health = serde_json::json!({"schema": "spudguard.shadow-live.health.v1", "agent_devices": {"named": named}});
        let path = state.join("health.json");
        if !path.exists() {
            spud_store::fs::create_private_file_excl(&path).unwrap();
        }
        spud_store::fs::write_private_file_atomic(&path, health.to_string().as_bytes()).unwrap();
    };
    let s = Setup::new();
    let site = daily_brief::SiteView::of(&s.site());
    let day = day_number(0);
    let now = ((day + 1) * DAY + 600) as f64;
    write(&s.state, serde_json::json!([
        {"agent_id": "002", "health": {"seen": true, "failing_count": 1, "journal_native_faults": 3,
            "failing_sources": [["journal", "journal_native_no_files"]]}},
        {"agent_id": "003", "health": {"seen": true, "failing_count": 1, "failing_sources": [["auth", "tail_missing"]]}},
    ]));
    let brief = daily_brief::build(&s.state, &site, day, now, None, None);
    assert_eq!(
        brief["journal_readers"],
        serde_json::json!({"listed": [{"machine": "node-a", "status": "journal_native_no_files", "faults": 3}]})
    );
    let text = daily_brief::render_text(&brief);
    assert!(
        text.contains("- node-a: the sensor's system journal reader is not working: no system journal file could be read (3 read faults counted so far)."),
        "{text}"
    );
    assert!(!text.contains("node-b: the sensor's system journal"), "{text}");
}

/// A store at or past its mark needs a person only when it is heading for its limit: near it, or
/// rising over the days before. One that stays at its working level is a plain line, not a thing.
#[test]
fn a_store_at_its_working_level_is_steady_and_only_a_rising_or_full_one_needs_a_person() {
    let s = Setup::new();
    let site = daily_brief::SiteView::of(&s.site());
    let day = day_number(0);
    let mut log = log_with(day, &[]);
    for (back, evidence, archive, hot) in [(3, 700, 800, 500), (2, 700, 810, 500), (1, 705, 830, 500), (0, 702, 840, 960)] {
        let d = log.days.entry(day - back).or_default();
        d.evidence_fill_max = Some(evidence);
        d.archive_fill_max = Some(archive);
        d.hot_fill_max = Some(hot);
        d.sealed_fill_max = Some(10);
        d.observed_seconds = 86_400;
        d.baseline.insert("alerts.lines".into(), 0);
    }
    let now = ((day + 1) * DAY + 600) as f64;
    let brief = daily_brief::build(&s.state, &site, day, now, Some(&log), None);
    let stores = &brief["needs_a_person"]["stores_filling"];
    assert_eq!(stores["count"], 2, "{stores:#}");
    assert_eq!(stores["percent"], serde_json::json!({"agent_archive": 84.0, "working_store": 96.0}));
    assert_eq!(stores["steady_percent"], serde_json::json!({"agent_evidence_store": 70.2}));
    assert_eq!(stores["trend"], serde_json::json!({"agent_evidence_store": "steady", "agent_archive": "rising", "working_store": "near_limit"}));
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("- Stores filling towards their limit: 2 (agent archive 84%, working store 96%)."), "{text}");
    assert!(text.contains("- Stores at the level their design keeps them, not rising: agent evidence store 70%."), "{text}");
    let digest = brief_digest::body_of(&brief, day, day + 1, &BTreeMap::new());
    assert!(digest.contains("- 2 stores filling towards the limit: sensor archive 84%, working store 96%."), "{digest}");
    // Without days before in the log the trend is not known: counted, as before.
    let brief = daily_brief::build(&s.state, &site, day, now, Some(&log_with(day, &[])), None);
    assert_eq!(brief["needs_a_person"]["stores_filling"]["count"], 0);
    let mut alone = log_with(day, &[]);
    alone.days.get_mut(&day).unwrap().evidence_fill_max = Some(720);
    let brief = daily_brief::build(&s.state, &site, day, now, Some(&alone), None);
    assert_eq!(brief["needs_a_person"]["stores_filling"]["trend"]["agent_evidence_store"], "unknown");
    assert_eq!(brief["needs_a_person"]["stores_filling"]["count"], 1);
}

/// Standing back while the backup ran is said in the brief (the checker sends no message for it),
/// and free space under the warning mark is one line.
#[test]
fn a_backup_stand_back_and_low_disk_space_are_lines_in_the_brief() {
    let s = Setup::new();
    let site = daily_brief::SiteView::of(&s.site());
    let day = day_number(0);
    let mut log = log_with(day, &[]);
    let entry = log.days.get_mut(&day).unwrap();
    entry.pressure_paused_seconds = 900;
    entry.pressure_paused_backup_seconds = 660;
    entry.disk_free_min = BTreeMap::from([("state".to_owned(), 400), ("backups".to_owned(), 118)]);
    let brief = daily_brief::build(&s.state, &site, day, ((day + 1) * DAY + 600) as f64, Some(&log), None);
    assert_eq!(brief["housekeeping"]["pressure_paused_backup_seconds"], 660);
    assert_eq!(brief["housekeeping"]["disk_free_min_percent"], serde_json::json!({"backups": 11.8, "state": 40.0}));
    let text = daily_brief::render_text(&brief);
    assert!(text.contains("- Of that, while the backup ran or had just finished: 11 min (no phone message for it)."), "{text}");
    assert!(
        text.contains("- Disk space: the file system of the backups went down to 11.8% free (warning under 15%, a message under 5%)."),
        "{text}"
    );
    assert!(!text.contains("the manager's state went down"), "{text}");
}
