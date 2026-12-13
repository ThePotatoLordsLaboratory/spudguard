//! Playbooks in shadow through the live loop: every case the manager ends gets its playbook's
//! would-be outcome recorded beside its real end, counted in health, the daily brief and the
//! daily message; the case itself ends exactly as before. The tables are additive, survive a
//! backup, and a store without them (an older build's) is brought up to date; a failing playbook
//! step never stops a case's own change. Synthetic values only.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use spud_proto::{Value, types::Timestamp};
use spudd::{
    follow::Start,
    live::{DEFAULT_HEADROOM_EVENTS, Live, LiveOptions},
    site::SiteConfig,
};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Friday 08:00 UTC, a few minutes on.
const T0: i64 = 1_800_000_300;
const UNIFI: &str = include_str!("fixtures/feeds/unifi-cef-v1-ok.json");

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

fn append(path: &Path, text: &str) {
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    writeln!(f, "{}", text.trim_end()).unwrap();
    f.sync_all().unwrap();
}

struct Setup {
    dir: tempfile::TempDir,
    site: SiteConfig,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path().join("shadow-manager-test");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.path().join("alerts.json"), "").unwrap();
        let text = format!(
            r#"schema = 1
[collector]
id = "collector.example.test"
manager = "manager.example.test"
[[host]]
agent_id = "002"
name = "node-a.example.test"
[[host]]
agent_id = "019"
name = "infer.example.test"
[[flow.network]]
cidr = "192.0.2.0/24"
name = "MAIN LAN"
[feeds.flow]
path = {flow:?}
[feeds.unifi]
path = {unifi:?}
[playbooks]
open_services = ["192.0.2.10:443/tcp"]
[[playbooks.schedule]]
name = "backup-verify"
between = ["192.0.2.20", "192.0.2.30"]
ports = [2049]
days = ["fri"]
from = "07:00"
until = "09:00"
[[playbooks.storage_pair]]
name = "nfs-backup"
server = "192.0.2.30"
client = "192.0.2.20"
ports = [2049]
max_per_day = 20
[[playbooks.entry]]
id = "new_device_sensitive"
stricter_than = 2
pass = "now"
"#,
            flow = dir.path().join("flow.jsonl"),
            unifi = dir.path().join("unifi.jsonl"),
        );
        Self { site: SiteConfig::from_toml_str(&text).unwrap(), dir }
    }
    fn state(&self) -> PathBuf {
        self.dir.path().join("shadow-manager-test")
    }
    fn open_state(&self, state: &Path, offset: i64) -> Live<'_> {
        let options = LiveOptions {
            source: self.dir.path().join("alerts.json"),
            review: None,
            publication: Default::default(),
            state: state.to_owned(),
            start: Start::Beginning,
            hot_seconds: 21_600,
            headroom_events: DEFAULT_HEADROOM_EVENTS,
            seal_batch_records: 3,
            pressure: None,
        };
        Live::open(options, &self.site, self.site.collector_id(), at(offset)).unwrap()
    }
    fn open(&self, offset: i64) -> Live<'_> {
        self.open_state(&self.state(), offset)
    }
}

/// One line of the old system's alert file.
fn alert(rule: &str, level: u8, agent: &str, n: u32, data: serde_json::Value) -> String {
    serde_json::json!({
        "timestamp": T0 - 100 + i64::from(n), "agent": {"id": agent, "name": "fixture"},
        "rule": {"id": rule, "level": level, "description": "fixture", "groups": []},
        "decoder": {"name": "fixture"}, "full_log": format!("synthetic line {n}"), "location": "fixture", "data": data,
    })
    .to_string()
}

/// One flow collector alert.
fn flow(kind: &'static str, src: &str, n: u32, fill: impl FnOnce(&mut spud_flow::detector::Alert)) -> String {
    let mut a = spud_flow::detector::Alert {
        bytes_last_hour: None,
        defense_flow_type: kind,
        distinct_hosts: None,
        distinct_ports: None,
        dst_network: None,
        dstip: None,
        dstport: None,
        list: None,
        mac: None,
        observed_at: (T0 - 50) as f64 + f64::from(n),
        sampling_rate: None,
        src_network: "MAIN LAN".into(),
        srcip: src.into(),
        bytes: None,
        direction: None,
        in_if: None,
        out_if: None,
        packets: None,
        proto: None,
        proto_num: None,
        srcport: None,
        tcp_flags: None,
    };
    fill(&mut a);
    String::from_utf8(a.to_json_line().unwrap()).unwrap()
}

/// A gateway class-200 IPS detection as `spud-feedsd` projects it.
fn ips(signature: &str, src: &str, dst: &str, src_port: u64, dst_port: u64, n: u64) -> String {
    let mut v = spud_proto::strict::parse(UNIFI.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let m = v.as_object_mut().unwrap();
    for (k, value) in [
        ("signature_id", Value::from("200")),
        ("signature", Value::from("Gateway IPS signature detected")),
        ("category", Value::from("ips_detection")),
        ("action", Value::from("detected")),
        ("src_ip", Value::from(src)),
        ("dst_ip", Value::from(dst)),
        ("src_port", Value::from(src_port)),
        ("dst_port", Value::from(dst_port)),
        ("observed_at", Value::from(T0 - 30)),
    ] {
        m.insert(k.into(), value);
    }
    let mut detail = spud_proto::Map::new();
    detail.insert("signature_id".into(), signature.into());
    detail.insert("mapping".into(), "unresolved".into());
    m.insert("ips".into(), Value::Object(detail));
    m.get_mut("source_occurrence").unwrap().as_object_mut().unwrap().insert("sequence".into(), n.into());
    m.remove("event_id");
    let id = spud_proto::digest::event_id_for(m);
    m.insert("event_id".into(), id.as_str().into());
    String::from_utf8(spud_proto::canonical::to_vec(&v)).unwrap()
}

fn write_inputs(s: &Setup) {
    let alerts = s.dir.path().join("alerts.json");
    append(&alerts, &alert("100766", 7, "002", 1, serde_json::json!({})));
    append(&alerts, &alert("100743", 7, "019", 2, serde_json::json!({})));
    append(&alerts, &alert("5760", 5, "002", 3, serde_json::json!({"srcip": "203.0.113.9"})));
    append(&alerts, &alert("900000", 10, "002", 4, serde_json::json!({})));
    let flows = s.dir.path().join("flow.jsonl");
    append(&flows, &flow("threat_intel_contact", "192.0.2.50", 1, |a| {
        a.dstip = Some("198.51.100.9".into());
        a.dstport = Some(443);
        a.list = Some("c2_ip");
    }));
    append(&flows, &flow("new_device_sensitive", "192.0.2.77", 2, |a| a.mac = Some("02:00:5e:10:00:07".into())));
    let unifi = s.dir.path().join("unifi.jsonl");
    // Inside the declared window on a storage port, then on another service.
    append(&unifi, &ips("2100498", "192.0.2.30", "192.0.2.20", 2049, 50_000, 1));
    append(&unifi, &ips("2100498", "192.0.2.30", "192.0.2.20", 22, 50_001, 2));
    // The old system's copy: no IPS details, so no playbook.
    append(&unifi, UNIFI);
}

fn queue(state: &Path) -> spud_store::Db {
    spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap()
}

/// `(playbook, outcome, real_end, would_be, reason)` by case.
fn outcomes(state: &Path) -> BTreeMap<String, (String, String, String, i64, String)> {
    let db = queue(state);
    let mut st = db
        .conn()
        .prepare("SELECT case_id,playbook,outcome,real_end,would_be,reason FROM manager_playbook_outcomes ORDER BY case_id")
        .unwrap();
    st.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn by_playbook(state: &Path) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (_, (playbook, outcome, ..)) in outcomes(state) {
        out.entry(playbook).or_default().push(outcome);
    }
    for v in out.values_mut() {
        v.sort();
    }
    out
}

fn run(s: &Setup) -> (Live<'_>, u32) {
    write_inputs(s);
    let mut live = s.open(0);
    for _ in 0..10 {
        live.poll(at(0)).unwrap();
    }
    let report = live.upkeep(at(1)).unwrap();
    (live, report.finished)
}

#[test]
fn each_ended_case_gets_its_playbook_outcome_beside_its_real_end_and_ends_as_before() {
    let s = Setup::new();
    let (live, finished) = run(&s);
    // Four alert-file cases, two flow cases, three gateway cases.
    assert_eq!(finished, 9);
    let want = r#"{"execution":"none","reason":"shadow_no_model","source_alert_retained":true,"status":"incomplete"}"#;
    let db = queue(&s.state());
    let ends: Vec<(String, Option<String>)> = {
        let mut st = db.conn().prepare("SELECT state,result FROM events").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
    };
    assert!(ends.iter().all(|(state, result)| state == "incomplete" && result.as_deref() == Some(want)), "{ends:?}");
    let got = by_playbook(&s.state());
    let expected: BTreeMap<String, Vec<String>> = [
        ("service_unit_change", vec!["daily"]),
        ("root_shell_no_session", vec!["now"]),
        // Version 2: guessing from outside the site's networks is told now.
        ("ssh_password_guessing", vec!["now"]),
        ("listed_contact", vec!["now"]),
        ("new_device_sensitive", vec!["now"]),
        // Version 2: a declared pair in its window, but the gateway input has no freshness
        // limit, so daily (no longer capped as never excused).
        ("gateway_storage_content", vec!["daily"]),
        ("gateway_content_other", vec!["now"]),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.into_iter().map(str::to_owned).collect()))
    .collect();
    assert_eq!(got, expected);
    for (playbook, _, real_end, would_be, reason) in outcomes(&s.state()).values() {
        assert_eq!((real_end.as_str(), *would_be), ("incomplete/shadow_no_model", 0), "{playbook}");
        assert!(!reason.is_empty() && reason.len() <= 320, "{reason}");
    }
    let gateway_reason = outcomes(&s.state()).values().find(|o| o.0 == "gateway_storage_content").unwrap().4.clone();
    // No freshness limit on the input, and counting began with this run, so the pair's daily
    // count can not yet be told within its cap.
    assert!(gateway_reason.contains("Unknown, which never closes: input_fresh, within_pair_cap."), "{gateway_reason}");
    assert!(!gateway_reason.contains("Never excused"), "{gateway_reason}");
    // Health: counts per playbook and outcome, the unmatched two, nothing carried out.
    let health = live.health(at(1)).unwrap();
    assert!(serde_json::to_vec(&health).unwrap().len() < 65_536);
    let p = &health["playbooks"];
    assert_eq!(p["mode"], "shadow");
    assert_eq!(p["carries_out"], "nothing");
    assert_eq!(p["errors"], 0, "{p:#}");
    // Twenty-nine built-in entries (the accepted login added with "I am away", twelve with the
    // record feeds and the sensor's typed facts), one made stricter.
    assert_eq!(p["catalogue"]["built_in"], 28);
    assert_eq!(p["catalogue"]["site_stricter"], 1);
    assert_eq!(p["catalogue"]["schedules"], 1);
    let today = &p["today"];
    assert_eq!(today["matched"], 7, "{today:#}");
    assert_eq!(today["unmatched"], 2, "{today:#}");
    assert_eq!(today["by_outcome"], serde_json::json!({"close_routine": 0, "daily": 2, "now": 5}));
    assert_eq!(today["by_playbook"]["gateway_content_other"]["now"], 1);
    assert_eq!(today["never_excused"]["root_shell"], 1);
    // Version 2: a content signature is not an exploit, so neither gateway case is capped.
    assert_eq!(today["never_excused"]["exploit_signature_new_pair"], serde_json::Value::Null);
    assert_eq!(today["never_excused"]["outbound_listed_contact"], 1);
    assert_eq!(today["proposed"]["block_indicator"], 1);
    // Version 2 asks no check of the unbuilt map; the storage entry asks the input's freshness.
    assert_eq!(today["unknown_checks"]["normal_conversation"], serde_json::Value::Null);
    assert_eq!(today["unknown_checks"]["input_fresh"], 1);
    assert_eq!(today["unknown_checks"]["within_pair_cap"], 1);
    assert_eq!(today["proposed"]["collect_evidence"], 2);
    assert_eq!(today["never_excused"]["persistence_unknown_author"], 1);
    assert_eq!(p["outcomes"]["rows"], 7);
    // The closing step decided exactly as without playbooks.
    assert_eq!(health["closing"]["errors"], 0);
    live.close(at(2)).unwrap();

    // The daily brief and the daily message carry the counts.
    let site = spudd::daily_brief::SiteView::of(&s.site);
    let day = T0.div_euclid(86_400);
    let brief = spudd::daily_brief::build(&s.state(), &site, day, (T0 + 3_600) as f64, None, None);
    let counts = &brief["deciding_without_a_person"]["playbooks"];
    assert_eq!(counts["mode"], "shadow");
    assert_eq!(counts["matched"], 7);
    assert_eq!(counts["by_outcome"]["now"], 5);
    let text = spudd::daily_brief::render_text(&brief);
    assert!(
        text.contains("- Playbooks (shadow, nothing closed, sent or carried out): 7 cases matched, 2 matched none; would close as routine 0, list daily 2, tell now 5;"),
        "{text}"
    );
    // The phone message leaves the playbooks' practice counts to the full brief.
    let message = spudd::brief_digest::body_of(&brief, day, day + 1, &BTreeMap::new());
    assert!(!message.contains("Playbooks"), "{message}");
    // A day without counts: no playbook member, so that brief is as before.
    let before = spudd::daily_brief::build(&s.state(), &site, day - 3, (T0 + 3_600) as f64, None, None);
    assert!(before["deciding_without_a_person"].get("playbooks").is_none());
    assert!(!spudd::brief_digest::body_of(&before, day - 3, day - 2, &BTreeMap::new()).contains("Playbooks"));
    // One case's record, as a reader sees it.
    let id = outcomes(&s.state()).into_iter().find(|(_, o)| o.0 == "listed_contact").unwrap().0;
    let r = spudd::playbook_shadow::outcome_of(queue(&s.state()).conn(), &id).unwrap().unwrap();
    assert_eq!((r.playbook.as_str(), r.version, r.outcome.as_str()), ("listed_contact", 2, "now"));
    assert!(r.reason.contains("Proposed only, never carried out: block_indicator."), "{}", r.reason);
    assert_eq!(r.answers, vec!["intel listed: yes (the flow collector found the address on its threat list)".to_owned()]);
    assert_eq!((r.never_excused.as_deref(), r.proposed.as_deref()), (Some("outbound_listed_contact"), Some("block_indicator")));
    assert_eq!(r.closing, None);
    assert!(spudd::playbook_shadow::outcome_of(queue(&s.state()).conn(), "evt-none").unwrap().is_none());
}

#[test]
fn the_tables_are_backed_up_and_an_older_store_is_brought_up_to_date() {
    let s = Setup::new();
    let (live, _) = run(&s);
    live.close(at(2)).unwrap();
    // Backed up with the queue, checked and restored.
    let out = s.dir.path().join("backups");
    let report = spudd::live_backup::backup_live(&s.state(), &out, &spudd::live_backup::BackupOptions::new(T0 + 3)).unwrap();
    spudd::live_backup::verify_snapshot(&report.snapshot, true).unwrap();
    let restored = s.dir.path().join("shadow-manager-restored");
    spudd::live_backup::restore_snapshot(&report.snapshot, &restored).unwrap();
    assert_eq!(outcomes(&restored), outcomes(&s.state()));
    let again = s.open_state(&restored, 4);
    assert_eq!(again.health(at(4)).unwrap()["playbooks"]["today"]["matched"], 7);
    again.close(at(4)).unwrap();

    // An older build's store: none of this build's tables and no `playbook` column. It opens,
    // gets them, and works. What an older build does on this build's store is the reverse: it
    // creates only its own tables (`IF NOT EXISTS`), writes `manager_case_facts` by column name
    // and never reads the new tables, which these statements stand for.
    {
        let conn = spud_store::rusqlite::Connection::open(restored.join("shadow-queue.sqlite")).unwrap();
        let older_build = "INSERT INTO manager_case_facts(case_id,facts,at,record) VALUES('evt-older','{}',1.0,NULL)";
        conn.execute(older_build, []).unwrap();
        conn.execute("DELETE FROM manager_case_facts WHERE case_id='evt-older'", []).unwrap();
        conn.execute_batch(
            "DROP TABLE manager_playbook_outcomes; DROP TABLE manager_playbook_repeats; DROP TABLE manager_playbook_days; \
             DROP TABLE manager_playbook_state; ALTER TABLE manager_case_facts DROP COLUMN playbook;",
        )
        .unwrap();
    }
    let reopened = s.open_state(&restored, 5);
    let p = reopened.health(at(5)).unwrap()["playbooks"].clone();
    assert_eq!(p["mode"], "shadow");
    assert_eq!(p["outcomes"]["rows"], 0);
    assert_eq!(p["today"], serde_json::Value::Null);
    reopened.close(at(5)).unwrap();
    let db = queue(&restored);
    let column: bool = db
        .conn()
        .query_row("SELECT count(*)>0 FROM pragma_table_info('manager_case_facts') WHERE name='playbook'", [], |r| r.get(0))
        .unwrap();
    assert!(column);
}

#[test]
fn a_failing_playbook_step_never_stops_the_case_and_is_counted() {
    let s = Setup::new();
    write_inputs(&s);
    let mut live = s.open(0);
    // Take the step's table away under the running manager: every record fails.
    {
        let conn = spud_store::rusqlite::Connection::open(s.state().join("shadow-queue.sqlite")).unwrap();
        conn.execute_batch("DROP TABLE manager_playbook_outcomes").unwrap();
    }
    for _ in 0..10 {
        live.poll(at(0)).unwrap();
    }
    let report = live.upkeep(at(1)).unwrap();
    assert_eq!(report.finished, 9);
    let health = live.health(at(1)).unwrap();
    let p = &health["playbooks"];
    // Each matched case failed alone and was rolled back; the cases ended as before.
    assert_eq!(p["errors"], 7, "{p:#}");
    assert_eq!(p["last_error"], "manager_store_failure", "{p:#}");
    assert_eq!(p["today"]["unmatched"], 2, "{p:#}");
    assert_eq!(p["today"]["matched"], 0, "{p:#}");
    assert_eq!(p["outcomes"]["rows"], serde_json::Value::Null, "{p:#}");
    assert_eq!(health["closing"]["errors"], 0);
    assert!(health["closing"]["decided_today"].as_u64().unwrap() > 0);
    live.close(at(2)).unwrap();
}

#[test]
fn mode_off_records_nothing_and_says_so() {
    let mut s = Setup::new();
    let text = "schema = 1\n[collector]\nid = \"collector.example.test\"\nmanager = \"manager.example.test\"\n[playbooks]\nmode = \"off\"\n";
    s.site = SiteConfig::from_toml_str(text).unwrap();
    let alerts = s.dir.path().join("alerts.json");
    append(&alerts, &alert("100743", 7, "019", 1, serde_json::json!({})));
    let mut live = s.open(0);
    live.poll(at(0)).unwrap();
    assert_eq!(live.upkeep(at(1)).unwrap().finished, 1);
    let p = live.health(at(1)).unwrap()["playbooks"].clone();
    assert_eq!(p["mode"], "off");
    live.close(at(2)).unwrap();
    assert!(outcomes(&s.state()).is_empty());
}

// ------------------------------------------------------------------ cases from sensor records

/// Named by the site as agent 002.
const NAMED: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";

/// One exported sensor record of `kind` (`fail`: a failed SSH password; `unit`: a service unit
/// file added under the project's own prefix).
fn sensor_line(seq: i64, kind: &str) -> Vec<u8> {
    let observed_ms = (T0 - 200 + seq) * 1000;
    let body = spud_proto::map_of([
        ("event_id", Value::from(format!("evt-{seq}"))),
        ("kind", Value::from(kind)),
        ("observed_ms", Value::from(observed_ms)),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "journal".into(),
        boot_id: None,
        cursor: None,
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    }
    .canonical_bytes(16_384)
    .unwrap();
    spudd::gateway_listen::export_line(NAMED, 1, seq, "journal", &record).unwrap()
}

/// The projector for those records, in the shape the manager's rules read.
fn project(
    asset: &spud_ingest::agent_alert::Asset<'_>,
    event: &Value,
) -> Result<spud_ingest::agent_alert::Projection, spud_proto::Rejected> {
    use spud_proto::Map;
    let kind = event.get("kind").and_then(Value::as_str).ok_or(spud_proto::Rejected::new("invalid_agent_event"))?;
    let observed = event.get("observed_ms").and_then(Value::as_i64).ok_or(spud_proto::Rejected::new("invalid_agent_event"))?;
    let mut record = Map::new();
    record.insert("agent".into(), Value::Object(spud_proto::map_of([("id", Value::from(asset.id)), ("name", Value::from(asset.name))])));
    record.insert("manager".into(), Value::Object(spud_proto::map_of([("name", Value::from(asset.manager))])));
    record.insert("timestamp".into(), Value::from(observed / 1000));
    record.insert("id".into(), event.get("event_id").cloned().unwrap_or(Value::Null));
    match kind {
        "fail" => {
            let stamp = "Jan 15 08:00:00";
            record.insert("location".into(), Value::from("journald"));
            record.insert(
                "full_log".into(),
                Value::from(format!("{stamp} {} sshd[123]: Failed password for user1 from 192.0.2.10 port 22 ssh2", asset.name)),
            );
            record.insert(
                "predecoder".into(),
                Value::Object(spud_proto::map_of([
                    ("timestamp", Value::from(stamp)),
                    ("hostname", Value::from(asset.name)),
                    ("program_name", Value::from("sshd")),
                ])),
            );
            record.insert("decoder".into(), Value::Object(spud_proto::map_of([("name", Value::from("sshd"))])));
            record.insert(
                "data".into(),
                Value::Object(spud_proto::map_of([("srcip", Value::from("192.0.2.10")), ("srcuser", Value::from("user1"))])),
            );
        }
        _ => return Err(spud_proto::Rejected::new("invalid_agent_event")),
    }
    Ok(spud_ingest::agent_alert::Projection::Candidate(record))
}

#[test]
fn sensor_cases_get_their_outcome_as_would_be_cases_and_as_queue_cases() {
    for cases in ["shadow", "on"] {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path().join("shadow-manager-test");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.path().join("alerts"), "").unwrap();
        let export_dir = dir.path().join("gateway-export");
        fs::create_dir(&export_dir).unwrap();
        fs::set_permissions(&export_dir, fs::Permissions::from_mode(0o750)).unwrap();
        let ack_dir = dir.path().join("manager-ack");
        fs::create_dir(&ack_dir).unwrap();
        fs::set_permissions(&ack_dir, fs::Permissions::from_mode(0o750)).unwrap();
        let export = export_dir.join("export.jsonl");
        let text = format!(
            "{}\n[feeds.agents]\npath={export:?}\nack={:?}\ncases={cases:?}\nfold=false\n[feeds.agents.devices.\"{NAMED}\"]\nagent_id=\"002\"\nname=\"node-a.example.test\"\n",
            spudd::site::testing::EXAMPLE_TOML,
            ack_dir.join("consumer-ack.json"),
        );
        let site = SiteConfig::from_toml_str(&text).unwrap();
        {
            let mut f = fs::OpenOptions::new().create(true).append(true).open(&export).unwrap();
            fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
            f.write_all(&sensor_line(1, "fail")).unwrap();
            f.write_all(b"\n").unwrap();
            f.sync_all().unwrap();
        }
        let options = LiveOptions {
            source: dir.path().join("alerts"),
            review: None,
            publication: Default::default(),
            state: state.clone(),
            start: Start::Beginning,
            hot_seconds: 21_600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        let mut live = Live::open(options, &site, site.collector_id(), at(0)).unwrap().with_agent_projector(project);
        for _ in 0..20 {
            live.poll(at(0)).unwrap();
        }
        let settle = spudd::agent_decide::DEFAULT_REORDER_SECONDS as i64 + 1;
        for _ in 0..20 {
            live.poll(at(settle)).unwrap();
        }
        if cases == "on" {
            // Stored with what the record says for the playbooks, beside its record facts.
            let db = queue(&state);
            let kept: String = db.conn().query_row("SELECT playbook FROM manager_case_facts", [], |r| r.get(0)).unwrap();
            assert_eq!(kept, r#"{"cve":null,"file_change":false,"unit":null}"#);
            assert!(outcomes(&state).is_empty(), "nothing is decided before the case ends");
            assert_eq!(live.upkeep(at(settle + 1)).unwrap().finished, 1);
        }
        let got = outcomes(&state);
        assert_eq!(got.len(), 1, "{cases}: {got:?}");
        let (playbook, outcome, real_end, would_be, _) = got.values().next().unwrap().clone();
        assert_eq!((playbook.as_str(), outcome.as_str()), ("ssh_password_guessing", "daily"), "{cases}");
        match cases {
            "shadow" => assert_eq!((real_end.as_str(), would_be), ("would_be", 1)),
            _ => assert_eq!((real_end.as_str(), would_be), ("incomplete/shadow_no_model", 0)),
        }
        let p = live.health(at(settle + 1)).unwrap()["playbooks"].clone();
        assert_eq!((p["errors"].as_u64(), p["today"]["matched"].as_u64()), (Some(0), Some(1)), "{cases}: {p:#}");
        live.close(at(settle + 2)).unwrap();
    }
}

#[test]
fn an_accepted_login_is_told_now_only_while_the_owner_has_said_they_are_away() {
    let outcome_with = |away: bool| {
        let s = Setup::new();
        let mut live = s.open(0);
        if away {
            let request = spudd::announce_away::Request::Until { until: T0 + 86_400, reason: "travel" };
            spudd::announce_away::announce(&s.state(), request, T0 - 10).unwrap();
        }
        append(&s.dir.path().join("alerts.json"), &alert("5715", 3, "002", 1, serde_json::json!({"srcip": "192.0.2.10"})));
        for _ in 0..3 {
            live.poll(at(0)).unwrap();
        }
        live.upkeep(at(1)).unwrap();
        let health = live.health(at(1)).unwrap();
        live.close(at(2)).unwrap();
        let got = by_playbook(&s.state());
        (got.get("login_accepted").cloned(), health["playbooks"]["owner"].clone())
    };
    let (here, owner_here) = outcome_with(false);
    assert_eq!(here, Some(vec!["daily".to_owned()]));
    assert_eq!(owner_here["away"], "no");
    let (away, owner_away) = outcome_with(true);
    assert_eq!(away, Some(vec!["now".to_owned()]));
    assert_eq!((owner_away["away"].as_str(), owner_away["away_until"].as_i64()), (Some("yes"), Some(T0 + 86_400)));
    assert_eq!(owner_away["facts"]["vpn_peers"], serde_json::Value::Null, "no fact sheet: unknown, not none");
}

/// The record files through the live loop: each line checked, counted, and its findings recorded
/// by the playbook step in shadow; refusals counted by code; nothing queued.
#[test]
fn record_files_give_shadow_outcomes_and_refusals_are_counted() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join("alerts.json"), "").unwrap();
    let (audit, settings) = (dir.path().join("truenas-middleware.jsonl"), dir.path().join("gateway-settings.jsonl"));
    let text = format!(
        "schema = 1\n[collector]\nid = \"collector.example.test\"\nmanager = \"manager.example.test\"\n\
         [[flow.network]]\ncidr = \"192.0.2.0/24\"\nname = \"MAIN LAN\"\n\
         [feeds.truenas_middleware]\npath = {audit:?}\n[feeds.gateway_settings]\npath = {settings:?}\nstale_after_seconds = 172800\n"
    );
    let s = Setup { site: SiteConfig::from_toml_str(&text).unwrap(), dir };
    let sha = |parts: &[&str]| spud_proto::digest::sha256_hex(parts.join("\0").as_bytes()).as_str().to_owned();
    let audit_id = "00000000-0000-4000-8000-0000000000a1";
    let at_time = T0 - 60;
    append(
        &audit,
        &format!(
            r#"{{"address":"192.0.2.5","audit_id":"{audit_id}","authorized":true,"credential_type":null,"event":"METHOD_CALL","id":"{}","method":"pool.snapshot.delete","schema":"spudguard.truenas-middleware.v1","server":"store-a","success":true,"time":{at_time},"username":"admin-a"}}"#,
            sha(&["spudguard.truenas-middleware.v1", "store-a", audit_id])
        ),
    );
    append(&audit, r#"{"schema":"spudguard.truenas-middleware.v2","id":"x"}"#);
    append(&audit, "not json");
    // Review finding F11: a call of a method the receiver may watch and this build does not know.
    let other_id = "00000000-0000-4000-8000-0000000000a2";
    append(
        &audit,
        &format!(
            r#"{{"address":"192.0.2.5","audit_id":"{other_id}","authorized":true,"credential_type":null,"event":"METHOD_CALL","id":"{}","method":"cronjob.create","schema":"spudguard.truenas-middleware.v1","server":"store-a","success":true,"time":{at_time},"username":"admin-a"}}"#,
            sha(&["spudguard.truenas-middleware.v1", "store-a", other_id])
        ),
    );
    let observed = T0 - 120;
    append(
        &settings,
        &format!(
            r#"{{"changes":[{{"field":"upnp","new":true,"old":false}}],"id":"{}","kind":"change","observed_at":{observed},"previous_observed_at":{},"schema":"spudguard.gateway-settings.v1","site_name":"default"}}"#,
            sha(&["spudguard.gateway-settings.v1", "change", "default", &observed.to_string()]),
            observed - 86_400
        ),
    );
    let mut live = s.open(0);
    for _ in 0..3 {
        live.poll(at(0)).unwrap();
    }
    let got = by_playbook(&s.state());
    assert_eq!(got.get("storage_delete").map(Vec::as_slice), Some(&["now".to_owned()][..]), "{got:?}");
    assert_eq!(got.get("gateway_settings_change").map(Vec::as_slice), Some(&["now".to_owned()][..]), "{got:?}");
    for o in outcomes(&s.state()).values() {
        assert_eq!((o.2.as_str(), o.3), ("feed_record", 1), "{o:?}");
    }
    let health = live.health(at(1)).unwrap();
    let m = &health["feeds"]["truenas_middleware"];
    assert_eq!((m["lines_read"].as_u64(), m["accepted"].as_u64(), m["findings"].as_u64()), (Some(4), Some(1), Some(1)), "{m:#}");
    assert_eq!(m["rejected"]["schema_version_unknown"], 1, "{m:#}");
    assert_eq!(m["rejected"]["record_json_invalid"], 1, "{m:#}");
    // F11: refused by the shared checker as before (a shape fault), and now counted apart, by name.
    assert_eq!(m["rejected"]["record_shape"], 1, "{m:#}");
    assert_eq!(m["methods_not_known"], 1, "{m:#}");
    assert_eq!(m["methods_not_known_by_name"], serde_json::json!({"cronjob.create": 1}), "{m:#}");
    assert_eq!(health["feeds"]["gateway_settings"]["stale_after_seconds"], 172_800);
    assert_eq!(health["record_feeds"]["recent_findings"].as_array().map(Vec::len), Some(2));
    // Nothing reached the queue: the hot queue holds no case.
    assert_eq!(health["hot_cases"], serde_json::json!({}), "{:#}", health["hot_cases"]);
    // Read again after a restart: the same findings, recorded once.
    drop(live);
    let mut live = s.open(10);
    live.poll(at(10)).unwrap();
    assert_eq!(outcomes(&s.state()).len(), 2);
}
