//! Each enrolled device from the manager's side: silence and the agent's own health record,
//! through the live loop, the health record and the stall checker's own parser. Synthetic
//! devices only; the health records are made by the agent's own report function.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_notify::{
    config::NotifyConfig,
    message::OutgoingMessage,
    outbox::{PublishOutcome, Transport},
};
use spud_proto::{Value, types::Timestamp};
use spudd::{
    agent_watch, gateway_listen,
    live::{Live, LiveOptions},
    follow::Start,
    site::SiteConfig,
    watch_health::{self, DeviceRef::Id, describe, describe_device, describe_device_ref},
};
use std::{
    cell::RefCell,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const BASE: i64 = 1_800_000_000;
/// Named by the site as host1 (agent 002).
const HOST1: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
/// Named by the site as host2 (agent 003); never delivers.
const HOST2: &str = "3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d";
/// Not named by the site.
const STRANGER: &str = "2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c";

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(BASE + n).unwrap()
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn privdir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn mkdir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    mode(path, bits);
    path.to_path_buf()
}

fn tail_record(n: i64) -> Vec<u8> {
    spud_wire::msg::EventRecord {
        source: "tail".into(),
        boot_id: None,
        cursor: None,
        observed_ms: n,
        received_ms: n,
        truncated: false,
        gap: false,
        body: Value::Object(spud_proto::map_of([("n", Value::from(n))])),
    }
    .canonical_bytes(16_384)
    .unwrap()
}

fn tail_line(device: &str, seq: i64) -> Vec<u8> {
    gateway_listen::export_line(device, 1, seq, "tail", &tail_record(seq)).unwrap()
}

/// What the agent's sink receives, as its spool turns it into a wire record.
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

/// An agent's own state, to make its health records with its own report function.
struct Agent {
    db: spud_store::Db,
    // Dropped last so `db` closes before the temporary directory unlinks it.
    _dir: tempfile::TempDir,
}

impl Agent {
    fn new() -> Self {
        let dir = privdir();
        let db = spud_agent::state::open_state(dir.path(), 1).unwrap();
        db.conn()
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,\
                 next_ms INTEGER NOT NULL DEFAULT 0,backoff_ms INTEGER NOT NULL DEFAULT 1000,\
                 status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
            )
            .unwrap();
        Self { _dir: dir, db }
    }
    fn source(&self, id: &str, status: &str) {
        self.db
            .conn()
            .execute(
                "INSERT INTO endpoint_sources(id,binding,status) VALUES(?1,'b',?2) ON CONFLICT(id) DO UPDATE SET status=excluded.status",
                [id, status],
            )
            .unwrap();
    }
    fn latch(&self) {
        spud_agent::state::latch(self.db.conn(), "source_incomplete", 1).unwrap();
    }
    fn latch_named(&self, name: &str, at_ms: i64) {
        spud_agent::state::latch(self.db.conn(), name, at_ms).unwrap();
    }
    /// One health record as its export line: rich (with sources) or the short heartbeat.
    fn report(&self, device: &str, seq: i64, rich: bool) -> Vec<u8> {
        self.report_with(device, seq, rich, &[])
    }
    /// The same with members of `data` set as given (what a sensor of another rule would say).
    fn report_with(&self, device: &str, seq: i64, rich: bool, extra: &[(&str, Value)]) -> Vec<u8> {
        let mut sink = Take::default();
        spud_agent::health::runtime_report(self.db.conn(), &mut sink, seq, rich, &"03".repeat(32)).unwrap();
        let event = sink.0.pop().unwrap();
        let mut body = event.to_value().unwrap();
        if let Value::Object(map) = &mut body
            && let Some(Value::Object(data)) = map.get_mut("data")
        {
            for (key, value) in extra {
                data.insert((*key).into(), value.clone());
            }
        }
        let record = spud_wire::msg::EventRecord {
            source: event.source().as_str().into(),
            boot_id: None,
            cursor: Some(event.id().as_str().into()),
            observed_ms: event.observed_ms(),
            received_ms: event.observed_ms(),
            truncated: false,
            gap: false,
            body,
        };
        gateway_listen::export_line(device, 1, seq, "health", &record.canonical_bytes(16_384).unwrap()).unwrap()
    }
}

/// A record whose source is `health` but whose content is not the agent's shape.
fn bogus_health_line(device: &str, seq: i64) -> Vec<u8> {
    let body = spud_proto::map_of([
        ("data", Value::Object(spud_proto::map_of([("fault_latched", Value::from("yes"))]))),
        ("source", Value::from("health")),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "health".into(),
        boot_id: None,
        cursor: None,
        observed_ms: seq,
        received_ms: seq,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    };
    gateway_listen::export_line(device, 1, seq, "health", &record.canonical_bytes(16_384).unwrap()).unwrap()
}

fn append(path: &Path, lines: &[Vec<u8>]) {
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    mode(path, 0o640);
    for line in lines {
        f.write_all(line).unwrap();
        f.write_all(b"\n").unwrap();
    }
    f.sync_all().unwrap();
}

struct Setup {
    dir: tempfile::TempDir,
    export: PathBuf,
    ack: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let dir = privdir();
        let state = mkdir(&dir.path().join("shadow-manager-test"), 0o700);
        fs::write(dir.path().join("alerts"), "").unwrap();
        let export = mkdir(&dir.path().join("gateway-export"), 0o750).join("export.jsonl");
        let ack = mkdir(&dir.path().join("manager-ack"), 0o750).join("consumer-ack.json");
        Self { dir, export, ack, state }
    }
    fn site_with(&self, extra: &str, devices: &[(String, String, String)]) -> SiteConfig {
        let mut text = format!(
            "{}\n[feeds.agents]\npath={:?}\nack={:?}\n{extra}",
            spudd::site::testing::EXAMPLE_TOML,
            self.export,
            self.ack
        );
        for (device, agent_id, name) in devices {
            text.push_str(&format!("[feeds.agents.devices.\"{device}\"]\nagent_id={agent_id:?}\nname={name:?}\n"));
        }
        SiteConfig::from_toml_str(&text).unwrap()
    }
    fn site(&self) -> SiteConfig {
        self.site_with(
            "",
            &[(HOST1.into(), "002".into(), "host1".into()), (HOST2.into(), "003".into(), "host2".into())],
        )
    }
    fn open<'a>(&self, site: &'a SiteConfig, n: i64) -> Live<'a> {
        let options = LiveOptions {
            source: self.dir.path().join("alerts"),
            state: self.state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        Live::open(options, site, site.collector_id(), at(n)).unwrap()
    }
}

#[derive(Default)]
struct Phone(RefCell<Vec<OutgoingMessage>>);
impl Transport for Phone {
    fn publish(&self, message: &OutgoingMessage) -> PublishOutcome {
        self.0.borrow_mut().push(message.clone());
        PublishOutcome::Accepted { message_id: None }
    }
}
impl Phone {
    fn bodies(&self) -> Vec<String> {
        self.0.borrow().iter().map(|m| String::from_utf8(m.body.clone()).unwrap()).collect()
    }
}

fn checker() -> watch_health::Config {
    watch_health::Config {
        notify: NotifyConfig::with_topic_file("/synthetic/topic"),
        state_file: "/synthetic/watch-state".into(),
        max_age_seconds: 180,
        repeat_seconds: 21600,
        max_bytes_behind: 16 * 1024 * 1024,
        daily_digest_hour: None,
    }
}

/// Poll, write the health record as upkeep does, and run the stall checker on that very file
/// with a state that goes through its own file form every time.
fn check(live: &mut Live<'_>, s: &Setup, state: &mut watch_health::State, n: i64, phone: &Phone) {
    check_with(&checker(), live, s, state, n, phone);
}

/// A checker whose phone service is a private server with names allowed (OD-7): the longest
/// device lines it can send.
fn checker_naming() -> watch_health::Config {
    let mut config = checker();
    config.notify.server = "https://ntfy.example.org".into();
    config.notify.brief_host_labels = true;
    config
}

fn check_with(config: &watch_health::Config, live: &mut Live<'_>, s: &Setup, state: &mut watch_health::State, n: i64, phone: &Phone) {
    live.poll(at(n)).unwrap();
    live.upkeep(at(n)).unwrap();
    let bytes = fs::read(spudd::live::health_path(&s.state)).unwrap();
    assert!(bytes.len() < 65_536, "the stall checker reads at most 64 KiB");
    watch_health::check(config, state, Some(&bytes), u64::try_from(BASE + n).unwrap(), phone).unwrap();
    *state = watch_health::decode_state(&watch_health::encode_state(state).unwrap()).expect("state reads back");
}

fn devices(live: &Live<'_>, n: i64) -> serde_json::Value {
    let bytes = serde_json::to_vec(&live.health(at(n)).unwrap()).unwrap();
    let health: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    health["agent_devices"].clone()
}

#[test]
fn the_setting_is_strict_and_without_the_input_there_is_nothing() {
    let s = Setup::new();
    for good in ["", "silent_after_seconds=300\n", "silent_after_seconds=604800\n", "silent_after_seconds=3600\n"] {
        s.site_with(good, &[]);
    }
    let base = format!("schema=1\n[feeds.agents]\npath={:?}\nack={:?}\n", s.export, s.ack);
    for bad in ["silent_after_seconds=299\n", "silent_after_seconds=604801\n", "silent_after_seconds=0\n", "silent_after_seconds=\"900\"\n", "silent_after_seconds=900.5\n", "silent_after_seconds=-1\n"] {
        assert!(SiteConfig::from_toml_str(&format!("{base}{bad}")).is_err(), "{bad}");
    }
    let site = s.site_with("silent_after_seconds=1200\n", &[]);
    let mut live = s.open(&site, 0);
    live.poll(at(0)).unwrap();
    assert_eq!(devices(&live, 0)["silent_after_seconds"], 1200);
    let plain = SiteConfig::from_toml_str(spudd::site::testing::EXAMPLE_TOML).unwrap();
    let other = Setup::new();
    let live = other.open(&plain, 0);
    assert_eq!(live.health(at(0)).unwrap()["agent_devices"], serde_json::Value::Null);
}

#[test]
fn a_named_device_that_goes_silent_is_named_once_and_its_return_is_back_to_normal() {
    let s = Setup::new();
    append(&s.export, &[tail_line(HOST1, 1), tail_line(STRANGER, 1)]);
    let site = s.site();
    let mut live = s.open(&site, 0);
    live.poll(at(0)).unwrap();
    let d = devices(&live, 100);
    assert_eq!(d["silent_after_seconds"], agent_watch::DEFAULT_SILENT_AFTER_SECONDS);
    assert_eq!(
        d["named"],
        serde_json::json!([
            {"agent_id": "002", "name": "host1", "delivered": true, "silent_seconds": 100, "named_seconds": 100,
             "health": {"seen": false}},
            {"agent_id": "003", "name": "host2", "delivered": false, "silent_seconds": null, "named_seconds": 100,
             "health": {"seen": false}},
        ])
    );
    assert_eq!(d["unnamed"], serde_json::json!({"devices": 1, "silent": 0}));

    let phone = Phone::default();
    let mut state = watch_health::State::default();
    for n in [300, 600, 899] {
        check(&mut live, &s, &mut state, n, &phone);
    }
    assert!(phone.bodies().is_empty(), "under the limit");
    // Over the limit on one check: waiting for the second.
    check(&mut live, &s, &mut state, 900, &phone);
    assert!(phone.bodies().is_empty());
    assert_eq!(devices(&live, 900)["unnamed"]["silent"], 1);
    check(&mut live, &s, &mut state, 1020, &phone);
    // host1 is silent; host2, named since the start, has never delivered: both in one message,
    // by site id, as the public server allows no names (OD-7).
    let silent = describe_device_ref("agent_silent", Id("002"), 1020, &[]);
    let never = describe_device_ref("agent_never_delivered", Id("003"), 1020, &[]);
    // The device the site does not name went silent too: counted, never named (ops review F7).
    let unnamed = describe("agent_unnamed_silent", 1);
    assert_eq!(phone.bodies(), vec![format!("{unnamed}\n{silent}\n{never}")]);
    assert_eq!(silent, "No records from sensor 002 for 17 minutes. [agent_silent 1020]");
    assert_eq!(never, "Sensor 003 has never delivered a record; it was named 17 minutes ago. [agent_silent 1020]");
    assert_eq!(describe_device("agent_silent", "host1", 1020, &[]), "No records from host1 for 17 minutes. [agent_silent 1020]");
    // One message for this silence, not one per check; the stranger is never named.
    for n in [1080, 1140, 3000] {
        check(&mut live, &s, &mut state, n, &phone);
    }
    assert_eq!(phone.bodies().len(), 1);
    assert!(!phone.bodies().iter().any(|b| b.contains(&STRANGER[..12])));
    // When it was first named survives a restart: host2 is not made to look newly named.
    live.close(at(3000)).unwrap();
    let mut live = s.open(&site, 3000);
    assert_eq!(devices(&live, 3000)["named"][1]["named_seconds"], 3000);
    // All three deliver: back to normal, once.
    append(&s.export, &[tail_line(HOST1, 2), tail_line(HOST2, 1), tail_line(STRANGER, 2)]);
    check(&mut live, &s, &mut state, 3060, &phone);
    check(&mut live, &s, &mut state, 3120, &phone);
    assert_eq!(phone.bodies().len(), 2);
    assert_eq!(phone.bodies()[1], describe("recovered", 1));
    assert_eq!(devices(&live, 3120)["named"][0]["silent_seconds"], 60);
    // The stored time survives a restart: a manager that was down does not make it look fresh.
    live.close(at(3120)).unwrap();
    let live = s.open(&site, 4000);
    assert_eq!(devices(&live, 4000)["named"][0]["silent_seconds"], 4000 - 3060);
}

/// A device the site file holds back on purpose shows its reason in health, and the stall checker
/// never calls it silent or never delivered; one that is not held is reported as before.
#[test]
fn a_device_held_back_on_purpose_shows_its_reason_and_is_never_called_silent() {
    let s = Setup::new();
    append(&s.export, &[tail_line(HOST1, 1)]);
    let mut text = format!("{}\n[feeds.agents]\npath={:?}\nack={:?}\n", spudd::site::testing::EXAMPLE_TOML, s.export, s.ack);
    text.push_str(&format!("[feeds.agents.devices.\"{HOST1}\"]\nagent_id=\"002\"\nname=\"host1\"\nheld=\"endpoint_resource_budget\"\n"));
    text.push_str(&format!("[feeds.agents.devices.\"{HOST2}\"]\nagent_id=\"003\"\nname=\"host2\"\nheld=\"endpoint_resource_budget\"\n"));
    let site = SiteConfig::from_toml_str(&text).unwrap();
    let bad = text.replace("held=\"endpoint_resource_budget\"\n[feeds.agents.devices.", "held=\"over budget\"\n[feeds.agents.devices.");
    assert!(format!("{:?}", SiteConfig::from_toml_str(&bad).unwrap_err()).contains("feed_agents_device_held"));
    let mut live = s.open(&site, 0);
    live.poll(at(0)).unwrap();
    let d = devices(&live, 100);
    assert_eq!(d["named"][0]["held"], "endpoint_resource_budget", "{d:#}");
    assert_eq!(d["named"][1]["held"], "endpoint_resource_budget");
    let phone = Phone::default();
    let mut state = watch_health::State::default();
    for n in [1000, 1060, 1120, 2000, 3000] {
        check(&mut live, &s, &mut state, n, &phone);
    }
    assert!(
        phone.bodies().iter().all(|b| !b.contains("host1") && !b.contains("host2") && !b.contains("002") && !b.contains("003")),
        "{:?}",
        phone.bodies()
    );
    // Not held: the shape older builds wrote, no `held` member.
    let plain = s.site();
    let other = Setup::new();
    let live = other.open(&plain, 0);
    assert!(devices(&live, 0)["named"][0].get("held").is_none());
}

#[test]
fn an_agent_that_reports_a_source_not_working_is_named_with_the_source_and_its_code() {
    let s = Setup::new();
    let agent = Agent::new();
    agent.source("journal", "journal_helper_exited");
    agent.source("tail", "ok");
    agent.source("audit", "new");
    agent.latch();
    append(&s.export, &[tail_line(HOST1, 1), agent.report(HOST1, 2, true), agent.report(HOST1, 3, false)]);
    let site = s.site();
    let mut live = s.open(&site, 0);
    let phone = Phone::default();
    let mut state = watch_health::State::default();
    check(&mut live, &s, &mut state, 0, &phone);
    let d = devices(&live, 0);
    // `fault_recovered` is the sensor's own word: absent from a sensor that does not send it, and
    // `false` from one that does (the condition is still latched).
    let mut shown = d["named"][0]["health"].clone();
    let recovered = shown.as_object_mut().unwrap().remove("fault_recovered");
    assert!(matches!(recovered, None | Some(serde_json::Value::Bool(false))), "{recovered:?}");
    // The same for each kind's flag: null from a sensor that does not say, else false.
    let flag = shown["fault_kinds"][0].as_array_mut().unwrap().pop().unwrap();
    assert!(matches!(flag, serde_json::Value::Null | serde_json::Value::Bool(false)), "{flag}");
    assert_eq!(
        shown,
        serde_json::json!({"seen": true, "age_seconds": 0, "fault_latched": true, "fault_latched_seconds": 0,
                           "fault_latch_change_seen": false, "sources_reported": true,
                           "failing_sources": [["journal", "journal_helper_exited"]], "failing_count": 1,
                           "sources_omitted": 0,
                           "fault_detail": {"latched": 1, "detail_current": true, "last_ms": 1, "cleared": 0,
                                            "newest": ["source_incomplete", 1, 1, 1, 0], "more": 0,
                                            "last_cleared": null, "listed_age_seconds": 0},
                           "rich_age_seconds": 0, "fault_kinds": [["source_incomplete", 1, 0]]})
    );
    assert_eq!(d["health_records"]["read"], 2);
    assert_eq!(d["health_records"]["malformed"], 0);
    assert!(phone.bodies().is_empty(), "on its second check, not its first");
    check(&mut live, &s, &mut state, 60, &phone);
    assert_eq!(
        phone.bodies(),
        vec!["Sensor 002 reports a source that is not working: journal (journal_helper_exited). [agent_source_failing 1]"]
    );
    // A malformed health record is counted and changes nothing.
    append(&s.export, &[bogus_health_line(HOST1, 4)]);
    check(&mut live, &s, &mut state, 120, &phone);
    let d = devices(&live, 120);
    assert_eq!(d["health_records"]["malformed"], 1);
    assert_eq!(d["named"][0]["health"]["failing_count"], 1);
    assert_eq!(phone.bodies().len(), 1);
    // Text from the device is reduced before it is shown anywhere.
    agent.source("<b>\u{202e}j", "bad code\n!");
    append(&s.export, &[agent.report(HOST1, 5, true)]);
    check(&mut live, &s, &mut state, 180, &phone);
    let d = devices(&live, 180);
    assert_eq!(d["named"][0]["health"]["failing_count"], 2);
    assert_eq!(
        d["named"][0]["health"]["failing_sources"],
        serde_json::json!([["?b??j", "bad?code??"], ["journal", "journal_helper_exited"]])
    );
    // The source is fixed: the next rich report clears it, and the checker says so once.
    agent.source("journal", "ok");
    agent.source("<b>\u{202e}j", "retired");
    append(&s.export, &[agent.report(HOST1, 6, true)]);
    check(&mut live, &s, &mut state, 240, &phone);
    check(&mut live, &s, &mut state, 300, &phone);
    assert_eq!(devices(&live, 300)["named"][0]["health"]["failing_count"], 0);
    assert_eq!(phone.bodies().last().unwrap(), &describe("recovered", 1));
    // A health record from a device the site does not name is read, never named.
    let stranger = Agent::new();
    stranger.source("journal", "journal_helper_exited");
    append(&s.export, &[stranger.report(STRANGER, 1, true)]);
    for n in [360, 420, 480] {
        check(&mut live, &s, &mut state, n, &phone);
    }
    assert!(phone.bodies().iter().all(|b| !b.contains("device-")), "{:?}", phone.bodies());
    assert_eq!(phone.bodies().len(), 2);
}

/// An old latch can be told from a new fault: the device's health says how long the latch has
/// been set as this manager saw it (from the first health record stored with it set), and whether
/// the manager saw it change or found it already set. A restart keeps the history; a latch that
/// clears and sets again starts again.
#[test]
fn a_latch_says_how_long_it_has_been_set_and_survives_a_restart() {
    let s = Setup::new();
    let clean = Agent::new();
    let faulty = Agent::new();
    faulty.latch();
    let site = s.site();
    let mut live = s.open(&site, 0);
    let (phone, mut state) = (Phone::default(), watch_health::State::default());
    let health = |live: &Live<'_>, n: i64| devices(live, n)["named"][0]["health"].clone();
    append(&s.export, &[clean.report(HOST1, 1, false)]);
    check(&mut live, &s, &mut state, 0, &phone);
    let h = health(&live, 0);
    assert_eq!((h["fault_latched"].clone(), h["fault_latched_seconds"].clone(), h["fault_latch_change_seen"].clone()), (false.into(), serde_json::Value::Null, serde_json::Value::Null));
    // The latch is set: seen to change.
    append(&s.export, &[faulty.report(HOST1, 2, false)]);
    check(&mut live, &s, &mut state, 100, &phone);
    let h = health(&live, 400);
    assert_eq!((h["fault_latched"].clone(), h["fault_latched_seconds"].clone(), h["fault_latch_change_seen"].clone()), (true.into(), 300.into(), true.into()));
    // More records with it set do not start the time again.
    append(&s.export, &[faulty.report(HOST1, 3, false)]);
    check(&mut live, &s, &mut state, 200, &phone);
    assert_eq!(health(&live, 400)["fault_latched_seconds"], 300);
    // A restart keeps it.
    live.close(at(400)).unwrap();
    let mut live = s.open(&site, 1000);
    check(&mut live, &s, &mut state, 1000, &phone);
    let h = health(&live, 1000);
    assert_eq!((h["fault_latched_seconds"].clone(), h["fault_latch_change_seen"].clone()), (900.into(), true.into()));
    // It clears, then a new fault sets it again: the time starts again.
    append(&s.export, &[clean.report(HOST1, 4, false)]);
    check(&mut live, &s, &mut state, 1100, &phone);
    assert_eq!(health(&live, 1100)["fault_latched_seconds"], serde_json::Value::Null);
    append(&s.export, &[faulty.report(HOST1, 5, false)]);
    check(&mut live, &s, &mut state, 1200, &phone);
    assert_eq!(health(&live, 1260)["fault_latched_seconds"], 60);
}

#[test]
fn reading_health_records_is_bounded_per_poll() {
    let s = Setup::new();
    let agent = Agent::new();
    agent.source("journal", "journal_helper_exited");
    let mut lines: Vec<Vec<u8>> = (1..=3000).map(|n| tail_line(HOST1, n)).collect();
    lines.push(agent.report(HOST1, 3001, true));
    append(&s.export, &lines);
    let site = s.site();
    let mut live = s.open(&site, 0);
    // The first poll looks back over what transport stored so far; every later one looks at no
    // more than its bound of newer records.
    live.poll(at(0)).unwrap();
    let first = devices(&live, 0)["health_records"]["scanned_through"].as_i64().unwrap();
    live.poll(at(0)).unwrap();
    let d = devices(&live, 0);
    assert_eq!(d["health_records"]["scanned_through"].as_i64(), Some(first + agent_watch::SCAN_PER_POLL));
    assert_eq!(d["named"][0]["health"]["seen"], false);
    for _ in 0..6 {
        live.poll(at(0)).unwrap();
    }
    let d = devices(&live, 0);
    assert_eq!(d["health_records"]["scanned_through"], 3001);
    assert_eq!(d["named"][0]["health"]["failing_count"], 1);
    // After a restart it looks back over the newest records and finds the report at once.
    live.close(at(0)).unwrap();
    let mut live = s.open(&site, 1);
    live.poll(at(1)).unwrap();
    let d = devices(&live, 1);
    assert_eq!(d["named"][0]["health"]["failing_count"], 1);
    assert_eq!(d["health_records"]["read"], 1);
}

/// Round 2k: 64 sensors of ordinary size (names and lists as a real site has them, a few latched,
/// none at every limit at once), with every member added on 2026-11-28, are not shortened.
#[test]
fn a_health_record_of_64_ordinary_sensors_is_not_shortened() {
    let s = Setup::new();
    let devices_named: Vec<(String, String, String)> = (0..64)
        .map(|i| {
            let device = spud_proto::digest::sha256_hex(format!("device-{i}").as_bytes()).as_str().to_owned();
            (device, format!("{}", 100 + i), format!("host-{i:02}.example.test"))
        })
        .collect();
    let plain = Agent::new();
    let latched = Agent::new();
    for agent in [&plain, &latched] {
        for id in ["journal", "tail", "audit", "fim", "health"] {
            agent.source(id, "ok");
        }
    }
    latched.latch_named("uplink_incomplete", (BASE + 50) * 1000);
    latched.latch_named("fim_loss", (BASE + 60) * 1000);
    let lines: Vec<Vec<u8>> = devices_named
        .iter()
        .enumerate()
        .map(|(i, (device, ..))| {
            if i % 8 == 0 {
                latched.report_with(device, 1, true, &[("fault_recovered", Value::Bool(false))])
            } else {
                plain.report(device, 1, true)
            }
        })
        .collect();
    append(&s.export, &lines);
    let site = s.site_with("cases=\"shadow\"\n", &devices_named);
    let mut live = s.open(&site, 0);
    let (phone, mut state) = (Phone::default(), watch_health::State::default());
    check(&mut live, &s, &mut state, 0, &phone);
    let bytes = serde_json::to_vec(&live.health(at(60)).unwrap()).unwrap();
    eprintln!("health record with 64 ordinary sensors: {} bytes", bytes.len());
    let full: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(full.get("health_shortened").is_none(), "{} bytes", bytes.len());
    let named = full["agent_devices"]["named"].as_array().unwrap();
    assert_eq!((named.len(), full["agent_devices"]["named_total"].as_u64()), (64, Some(64)));
    assert!(named.iter().all(|e| e["health"]["rich_age_seconds"].is_u64()));
    let with_kinds = named.iter().filter(|e| e["health"]["fault_kinds"].is_array() && e["health"]["fault_recovered"] == false).count();
    assert_eq!(with_kinds, 8);
}

#[test]
fn the_health_record_stays_under_what_the_checker_reads_with_every_device_at_its_limits() {
    let s = Setup::new();
    let devices_named: Vec<(String, String, String)> = (0..64)
        .map(|i| {
            let device = spud_proto::digest::sha256_hex(format!("device-{i}").as_bytes()).as_str().to_owned();
            (device, format!("{}", 100 + i), format!("ħøst{i}-{}", "ǅ".repeat(110)))
        })
        .collect();
    let agent = Agent::new();
    for k in 0..16 {
        agent.source(&format!("{k:02}{}", "s".repeat(200)), &format!("{}{k}", "e".repeat(200)));
    }
    agent.latch();
    // Every listed condition too, with codes from outside the fixed list as long as they come.
    for k in 0..12 {
        agent.latch_named(&format!("{k:02}{}", "c".repeat(60)), 1_800_000_000_000 + k);
    }
    // And a restart of every one announced, its file watch's loss inside the window: each shows
    // how many conditions the restart explains.
    agent.latch_named("fim_loss", (BASE + 100) * 1000);
    // And every one says a latched fault has not recovered (decided 2026-11-28, round 2k).
    let lines: Vec<Vec<u8>> = devices_named
        .iter()
        .map(|(device, ..)| agent.report_with(device, 1, true, &[("fault_recovered", Value::Bool(false))]))
        .collect();
    append(&s.export, &lines);
    let site = s.site_with("cases=\"shadow\"\n", &devices_named);
    let mut live = s.open(&site, 0);
    for (_, agent_id, _) in &devices_named {
        let request = spudd::announce_restart::Request { asset: agent_id, valid_seconds: 900, reason: &"r".repeat(200) };
        spudd::announce_restart::announce(&s.state, &request, BASE).unwrap();
    }
    let phone = Phone::default();
    let mut state = watch_health::State::default();
    check_with(&checker_naming(), &mut live, &s, &mut state, 0, &phone);
    check_with(&checker_naming(), &mut live, &s, &mut state, 60, &phone);
    let bytes = serde_json::to_vec(&live.health(at(60)).unwrap()).unwrap();
    eprintln!("health record with 64 devices at their limits: {} bytes", bytes.len());
    // 52 KiB before restart announcements; each device's `fault_restart` adds about 70 bytes; the
    // 2026-11-27 fix round's closing keys about 0.7 KiB; the 2026-11-28 members about 3.7 KiB plus
    // `fault_recovered` on every device. Decided (round 2k): this worst case may be shortened. What
    // must hold: within the writer's limit and the 64 KiB the stall checker reads, the marker says
    // what was cut, and nothing a device is judged by is cut.
    assert!(bytes.len() <= spudd::live::HEALTH_LIMIT_BYTES && bytes.len() <= 65_536, "{} bytes", bytes.len());
    let full: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    if let Some(cut) = full.get("health_shortened") {
        assert!(cut.get("still_over").is_none(), "{cut}");
        assert!(cut["members"].as_u64().unwrap() > 0, "{cut}");
        assert_eq!(
            full["agent_devices"]["named"].as_array().unwrap().iter().filter(|e| e["shortened"] == true).count() as u64,
            cut["devices"].as_u64().unwrap()
        );
    }
    // How many sensors are named, beside the list, whatever was cut (and the bound far smaller).
    assert_eq!(full["agent_devices"]["named_total"], 64);
    let mut cut = full.clone();
    spudd::live::shorten_health(&mut cut, 16 * 1024);
    assert_eq!((cut["agent_devices"]["named_total"].as_u64(), cut["agent_devices"]["named"].as_array().map(Vec::len)), (Some(64), Some(64)));
    for e in full["agent_devices"]["named"].as_array().unwrap() {
        assert_eq!((e["delivered"].as_bool(), e["silent_seconds"].is_u64()), (Some(true), true), "{e}");
        assert_eq!((e["health"]["fault_recovered"].as_bool(), e["health"]["failing_count"].is_u64()), (Some(false), true), "{e}");
        assert_eq!(e["health"]["fault_latched"], true, "{e}");
    }
    // Operations review F9: the same record bounded to far less is shortened by construction:
    // per-device detail goes from the last device back, every device keeps what the stall
    // checker and the console judge it by, and the marker counts what went.
    let mut small = full.clone();
    spudd::live::shorten_health(&mut small, 48 * 1024);
    let small_bytes = serde_json::to_vec(&small).unwrap();
    assert!(small_bytes.len() <= 48 * 1024, "{}", small_bytes.len());
    let marker = &small["health_shortened"];
    assert!(marker["devices"].as_u64().unwrap() > 0 && marker["members"].as_u64().unwrap() > 0, "{marker}");
    assert_eq!(marker["bytes_before"].as_u64(), Some(bytes.len() as u64));
    assert!(marker.get("still_over").is_none());
    let named = small["agent_devices"]["named"].as_array().unwrap();
    assert_eq!(named.len(), 64);
    assert_eq!(named.iter().filter(|e| e["shortened"] == true).count() as u64, small["agent_devices"]["shortened_devices"].as_u64().unwrap());
    // A bound even the essentials do not fit in says so.
    let mut tiny = full.clone();
    spudd::live::shorten_health(&mut tiny, 16 * 1024);
    assert_eq!(tiny["health_shortened"]["still_over"], true);
    for e in named {
        for key in ["agent_id", "name", "delivered", "silent_seconds"] {
            assert!(e.get(key).is_some(), "{key}: {e}");
        }
        for key in ["seen", "fault_latched", "failing_count", "sources_omitted"] {
            assert!(e["health"].get(key).is_some(), "{key}: {e}");
        }
    }
    let d = devices(&live, 60);
    assert_eq!(d["named"].as_array().unwrap().len(), 64);
    // The agent keeps its record within 4 KiB by leaving sources out and saying how many.
    let kept = d["named"][0]["health"]["failing_count"].as_u64().unwrap();
    assert!(kept > 2, "{kept}");
    // Every one has a latched condition (the newest the file watch's): the first 16 show it, the
    // rest are counted. Per-device detail of a shortened device may be gone; the rest is as before.
    let detailed = d["named"].as_array().unwrap().iter().filter(|e| e["health"]["fault_detail"]["newest"][0] == "fim_loss").count();
    assert!(detailed <= agent_watch::MAX_DETAILED_DEVICES, "{detailed}");
    assert_eq!(d["fault_detail_omitted"].as_u64(), Some(48));
    for entry in d["named"].as_array().unwrap() {
        assert_eq!(entry["health"]["failing_count"], kept);
        assert_eq!(entry["health"]["sources_omitted"], 16 - kept);
        assert!(entry["name"].as_str().unwrap().chars().count() <= agent_watch::MAX_NAME_CHARS);
        if entry["shortened"] != true {
            assert_eq!(entry["health"]["fault_restart"]["explained"], 1, "{}", entry["health"]["fault_restart"]);
            assert_eq!(entry["health"]["failing_sources"].as_array().unwrap().len(), agent_watch::MAX_LISTED_SOURCES);
        }
    }
    // The checker read it (no `health_invalid`). Every message stays within what the publisher
    // accepts; the devices that do not fit are counted and named on the following checks, each
    // exactly once. Names allowed: the longest lines there are.
    for n in (120..=600).step_by(60) {
        check_with(&checker_naming(), &mut live, &s, &mut state, n, &phone);
    }
    let bodies = phone.bodies();
    assert!(bodies.len() > 1);
    assert!(bodies.iter().all(|b| b.len() <= watch_health::MAX_MESSAGE_BYTES));
    let tail = format!(" and {} more. [agent_source_failing {kept}]", kept - 2);
    let lines: Vec<&str> = bodies.iter().flat_map(|b| b.lines()).filter(|l| !l.contains("[agent_more ")).collect();
    assert_eq!(lines.len(), 64);
    assert!(lines.iter().all(|l| l.ends_with(&tail)), "{lines:?}");
    for (_, _, name) in &devices_named {
        let shown = agent_watch::display_name(name, agent_watch::MAX_NAME_CHARS);
        assert_eq!(lines.iter().filter(|l| l.contains(&format!("on {shown} reports"))).count(), 1, "{shown}");
    }
    assert!(bodies[0].ends_with(&describe("agent_more", 64 - bodies[0].lines().count() as u64 + 1)));
}

/// Named holes (spud-agent 2026-11-27), as the sensor's own report function writes them: each
/// sensor's holes by root id and reason in its entry, for the first 16 sensors, at most 6 each;
/// the sensors grouped by the roots they lack, and counted per root. With 64 sensors each naming
/// 32 holes of different roots the record still fits what the stall checker reads, unshortened.
#[test]
fn named_holes_are_grouped_and_the_record_stays_bounded() {
    let s = Setup::new();
    let devices_named: Vec<(String, String, String)> = (0..64)
        .map(|i| {
            let device = spud_proto::digest::sha256_hex(format!("device-{i}").as_bytes()).as_str().to_owned();
            (device, format!("{}", 100 + i), format!("host-{i}"))
        })
        .collect();
    let agent = Agent::new();
    agent.source("journal", "ok");
    for k in 0..40u32 {
        let root = match k {
            0 => "root-ssh".to_owned(),
            1 => "cron-spool".to_owned(),
            _ => format!("x-{k:016x}"),
        };
        let reason = if k == 0 { "reader_missing" } else { "fim_watch_failed" };
        agent
            .db
            .conn()
            .execute(
                "INSERT INTO fim_watch_holes(root_id,rel,reason,since_ms) VALUES(?1,?2,?3,1)",
                spud_store::rusqlite::params![root, format!("folder-{k}").into_bytes(), reason],
            )
            .unwrap();
    }
    let lines: Vec<Vec<u8>> = devices_named.iter().map(|(device, ..)| agent.report(device, 1, true)).collect();
    append(&s.export, &lines);
    let site = s.site_with("cases=\"shadow\"\n", &devices_named);
    let mut live = s.open(&site, 0);
    let phone = Phone::default();
    let mut state = watch_health::State::default();
    check(&mut live, &s, &mut state, 0, &phone);
    check(&mut live, &s, &mut state, 60, &phone);
    let bytes = serde_json::to_vec(&live.health(at(60)).unwrap()).unwrap();
    eprintln!("health record with 64 sensors naming their holes: {} bytes", bytes.len());
    let full: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(full.get("health_shortened").is_none(), "{}", full["health_shortened"]);
    let d = &full["agent_devices"];
    let holes = &d["watch_holes"];
    assert_eq!(holes["sensors_naming"], 64, "{holes}");
    assert_eq!(holes["sensors_by_root"]["root-ssh"], 64, "{holes}");
    assert_eq!(holes["hole_detail_omitted"], 64 - agent_watch::MAX_HOLE_DETAIL_DEVICES as u64);
    let groups = holes["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1, "every sensor lacks the same roots: {holes}");
    assert_eq!(groups[0]["sensors"], 64);
    assert_eq!(groups[0]["roots"].as_array().unwrap().len(), agent_watch::MAX_GROUP_ROOTS);
    let shown: Vec<&serde_json::Value> = d["named"].as_array().unwrap().iter().filter(|e| e["health"].get("fim_hole_roots").is_some()).collect();
    assert_eq!(shown.len(), agent_watch::MAX_HOLE_DETAIL_DEVICES);
    let rows = shown[0]["health"]["fim_hole_roots"].as_array().unwrap();
    assert_eq!(rows.len(), agent_watch::MAX_HOLES_SHOWN);
    let named_count = rows.len() as u64 + shown[0]["health"]["fim_hole_roots_more"].as_u64().unwrap();
    assert!(named_count >= 6, "{named_count}");
    assert!(!String::from_utf8_lossy(&bytes).contains("folder-"), "a folder's text is never in the health record");
}

/// The sensor's fault detail, as its own report function writes it, is shown per device with the
/// condition named, since when, how often and how long it has been quiet; a sensor older than the
/// detail shows none and nothing else changes.
#[test]
fn the_sensor_fault_detail_is_shown_and_an_older_sensor_shows_none() {
    let s = Setup::new();
    let agent = Agent::new();
    agent.latch_named("journal_loss", 1_800_000_000_000);
    agent.latch_named("journal_loss", 1_800_000_060_000);
    agent.latch_named("a_condition_this_manager_does_not_know", 1_800_000_030_000);
    append(&s.export, &[agent.report(HOST1, 1, true), agent.report(HOST1, 2, false)]);
    let site = s.site();
    let mut live = s.open(&site, 0);
    let (phone, mut state) = (Phone::default(), watch_health::State::default());
    check(&mut live, &s, &mut state, 0, &phone);
    let d = devices(&live, 30);
    let detail = &d["named"][0]["health"]["fault_detail"];
    assert_eq!(detail["latched"], 2, "{detail}");
    assert_eq!(detail["last_ms"], 1_800_000_060_000i64);
    assert_eq!(detail["newest"], serde_json::json!(["journal_loss", 1_800_000_000_000i64, 1_800_000_060_000i64, 2, 0]));
    assert_eq!(detail["more"], 1, "the other condition is counted");
    assert_eq!(d["fault_clears_after_quiet_seconds"], agent_watch::LATCH_RETIRE_QUIET_SECONDS);
    assert_eq!(detail["listed_age_seconds"], 30);
    assert_eq!(d["health_records"]["detail_malformed"], 0);
    // The device's next record comes from an older sensor: no detail, the flag as before.
    let body = spud_proto::map_of([
        ("data", Value::Object(spud_proto::map_of([("fault_latched", Value::Bool(true))]))),
        ("source", Value::from("health")),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "health".into(),
        boot_id: None,
        cursor: None,
        observed_ms: 3,
        received_ms: 3,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    };
    append(&s.export, &[gateway_listen::export_line(HOST1, 1, 3, "health", &record.canonical_bytes(16_384).unwrap()).unwrap()]);
    check(&mut live, &s, &mut state, 60, &phone);
    let h = devices(&live, 60)["named"][0]["health"].clone();
    assert_eq!((h["fault_latched"].clone(), h["fault_detail"].clone()), (true.into(), serde_json::Value::Null));
}

/// A health record written by hand: `data` as given, sequence and time `seq`.
fn hand_health(device: &str, seq: i64, data: spud_proto::Map) -> Vec<u8> {
    let body = spud_proto::map_of([("data", Value::Object(data)), ("source", Value::from("health"))]);
    let record = spud_wire::msg::EventRecord {
        source: "health".into(),
        boot_id: None,
        cursor: None,
        observed_ms: seq,
        received_ms: seq,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    };
    gateway_listen::export_line(device, 1, seq, "health", &record.canonical_bytes(16_384).unwrap()).unwrap()
}

/// Added 2026-11-28: a sensor's entry says how old the rich record its facts come from is
/// (`rich_age_seconds`), its latched conditions in a form to show (`fault_kinds`: kind, times
/// seen, seconds quiet), and passes `fault_recovered` through when the sensor says it, read
/// leniently: absent on a sensor that does not say it, and a value of another shape never refuses
/// the record. When a latch is called latched does not change.
#[test]
fn a_sensor_entry_says_how_fresh_its_facts_are_its_fault_kinds_and_whether_it_recovered() {
    let s = Setup::new();
    let agent = Agent::new();
    agent.latch_named("uplink_incomplete", 1_800_000_000_000);
    agent.latch_named("uplink_incomplete", 1_800_000_010_000);
    agent.latch_named("fim_loss", 1_800_000_005_000);
    append(&s.export, &[agent.report(HOST1, 1, true)]);
    let site = s.site();
    let mut live = s.open(&site, 0);
    let (phone, mut state) = (Phone::default(), watch_health::State::default());
    check(&mut live, &s, &mut state, 0, &phone);
    let h = devices(&live, 30)["named"][0]["health"].clone();
    assert_eq!(h["fault_latched"], true, "{h}");
    assert_eq!(h["rich_age_seconds"], 30, "{h}");
    let kinds: Vec<serde_json::Value> = h["fault_kinds"].as_array().unwrap().iter().map(|k| serde_json::json!(k.as_array().unwrap()[..3])).collect();
    assert_eq!(kinds, vec![serde_json::json!(["fim_loss", 1, 30]), serde_json::json!(["uplink_incomplete", 2, 30])], "{h}");
    // Each kind's flag: null from a sensor that does not say, else false (nothing recovered here).
    assert!(h["fault_kinds"].as_array().unwrap().iter().all(|k| matches!(k[3], serde_json::Value::Null | serde_json::Value::Bool(false))), "{h}");
    // The sensor's own word, when it sends one, is passed through (nothing has recovered here).
    assert!(matches!(h.get("fault_recovered"), None | Some(serde_json::Value::Bool(false))), "{h}");
    // A short record that says it recovered: passed through; the facts' age stays the rich record's.
    let short = |seq: i64, recovered: Option<Value>, latched: bool| {
        let mut data = spud_proto::map_of([("fault_latched", Value::Bool(latched))]);
        if let Some(r) = recovered {
            data.insert("fault_recovered".into(), r);
        }
        hand_health(HOST1, seq, data)
    };
    append(&s.export, &[short(2, Some(Value::Bool(true)), true)]);
    check(&mut live, &s, &mut state, 60, &phone);
    let h = devices(&live, 60)["named"][0]["health"].clone();
    assert_eq!((h["fault_latched"].clone(), h["fault_recovered"].clone()), (true.into(), true.into()), "{h}");
    assert_eq!(h["rich_age_seconds"], 60, "{h}");
    // The newest record decides, present or absent: a later latched record that does not say it
    // leaves nothing standing (an earlier `true` is not carried over a new fault).
    append(&s.export, &[short(3, None, true)]);
    check(&mut live, &s, &mut state, 75, &phone);
    assert!(devices(&live, 75)["named"][0]["health"].get("fault_recovered").is_none());
    // Nor an earlier `false` after the sensor stopped saying it.
    append(&s.export, &[short(4, Some(Value::Bool(false)), true)]);
    check(&mut live, &s, &mut state, 80, &phone);
    assert_eq!(devices(&live, 80)["named"][0]["health"]["fault_recovered"], false);
    append(&s.export, &[short(5, None, true)]);
    check(&mut live, &s, &mut state, 85, &phone);
    assert!(devices(&live, 85)["named"][0]["health"].get("fault_recovered").is_none());
    // A value of another shape is not read and refuses nothing.
    append(&s.export, &[short(6, Some(Value::from("yes")), true)]);
    check(&mut live, &s, &mut state, 90, &phone);
    let d = devices(&live, 90);
    assert_eq!(d["health_records"]["malformed"], 0, "{d}");
    assert!(d["named"][0]["health"].get("fault_recovered").is_none(), "{d}");
    // Nothing latched and nothing said: neither member.
    append(&s.export, &[short(7, None, false)]);
    check(&mut live, &s, &mut state, 120, &phone);
    let h = devices(&live, 120)["named"][0]["health"].clone();
    assert_eq!(h["fault_latched"], false, "{h}");
    assert!(h.get("fault_recovered").is_none() && h.get("fault_kinds").is_none(), "{h}");
}

/// Added 2026-11-28: with more latched sensors than show their detail, those whose sensor says a
/// latched fault has not recovered are shown first, so they carry their kinds and causes.
#[test]
fn a_sensor_that_says_it_has_not_recovered_shows_its_detail_first() {
    let s = Setup::new();
    let n = agent_watch::MAX_DETAILED_DEVICES + 1;
    let named: Vec<(String, String, String)> = (0..n)
        .map(|i| {
            let device = spud_proto::digest::sha256_hex(format!("device-{i}").as_bytes()).as_str().to_owned();
            (device, format!("{}", 100 + i), format!("host-{i}"))
        })
        .collect();
    let agent = Agent::new();
    agent.latch_named("fim_loss", 1_800_000_000_000);
    let mut lines: Vec<Vec<u8>> = named.iter().map(|(device, ..)| agent.report(device, 1, true)).collect();
    // The last device in device order says, in a short record with its counts, that it has not
    // recovered.
    let last = named.iter().map(|(d, ..)| d.clone()).max().unwrap();
    let data = spud_proto::map_of([
        ("fault_latched", Value::Bool(true)),
        ("latched_count", Value::from(1)),
        ("latch_last_ms", Value::from(1_800_000_000_000i64)),
        ("latches_retired", Value::from(0)),
        ("fault_recovered", Value::Bool(false)),
    ]);
    lines.push(hand_health(&last, 2, data));
    append(&s.export, &lines);
    let site = s.site_with("", &named);
    let mut live = s.open(&site, 0);
    let (phone, mut state) = (Phone::default(), watch_health::State::default());
    check(&mut live, &s, &mut state, 0, &phone);
    let d = devices(&live, 10);
    let entries = d["named"].as_array().unwrap();
    let shown = |e: &serde_json::Value| !e["health"]["fault_detail"].is_null();
    assert_eq!(entries.iter().filter(|e| shown(e)).count(), agent_watch::MAX_DETAILED_DEVICES);
    assert_eq!(d["fault_detail_omitted"], 1);
    let last_entry = entries.iter().find(|e| e["health"]["fault_recovered"] == false).unwrap();
    assert!(shown(last_entry) && last_entry["health"]["fault_kinds"].is_array(), "{last_entry}");
}

/// A planned restart announced with `announce-restart`: the conditions a restart of the sensor
/// latches, first and last seen inside the window, are counted as explained per device; others,
/// another machine's, those seen again after the window and those the manager has no list of are
/// not. The sensor's own flag and detail are shown exactly as before.
#[test]
fn an_announced_restart_explains_its_own_conditions_and_nothing_else() {
    use spudd::announce_restart::{self, GRACE_SECONDS, Request};
    let s = Setup::new();
    let site = s.site();
    let mut live = s.open(&site, 0);
    let (phone, mut state) = (Phone::default(), watch_health::State::default());
    // Before anything is announced: host1 has its restart's conditions and they are not explained.
    let host1 = Agent::new();
    let ms = |t: i64| (BASE + t) * 1000;
    host1.latch_named("fim_loss", ms(20));
    host1.latch_named("source_loss", ms(20));
    host1.latch_named("uplink_incomplete", ms(25));
    host1.latch_named("uplink_incomplete", ms(40));
    append(&s.export, &[host1.report(HOST1, 1, true)]);
    check(&mut live, &s, &mut state, 50, &phone);
    let h = |live: &Live<'_>, n: i64| devices(live, n)["named"][0]["health"].clone();
    let restart = |live: &Live<'_>, n: i64| h(live, n)["fault_restart"].clone();
    assert_eq!(restart(&live, 50), serde_json::Value::Null, "absent: nothing explained");
    // Another machine's announcement explains nothing.
    let request = |asset| Request { asset, valid_seconds: 120, reason: "sensor upgrade" };
    announce_restart::announce(&s.state, &request("003"), BASE + 10).unwrap();
    check(&mut live, &s, &mut state, 60, &phone);
    assert_eq!(restart(&live, 60), serde_json::Value::Null);
    // Its own: all three, and the sensor's flag and detail as it reports them.
    announce_restart::announce(&s.state, &request("002"), BASE + 10).unwrap();
    check(&mut live, &s, &mut state, 70, &phone);
    assert_eq!(restart(&live, 70), serde_json::json!({"explained": 3, "not_explained": 0, "announced_at": BASE + 10}));
    let shown = h(&live, 70);
    assert_eq!((shown["fault_latched"].clone(), shown["fault_detail"]["latched"].clone()), (true.into(), 3.into()));
    let d = devices(&live, 70);
    assert_eq!(d["restart_announcements"], serde_json::json!({"live": 2, "held": 2, "grace_seconds": GRACE_SECONDS, "note_error": null}));
    // A condition no restart causes, on the same sensor: one not explained.
    host1.latch_named("journal_loss", ms(30));
    append(&s.export, &[host1.report(HOST1, 2, true)]);
    check(&mut live, &s, &mut state, 80, &phone);
    assert_eq!(restart(&live, 80), serde_json::json!({"explained": 3, "not_explained": 1, "announced_at": BASE + 10}));
    // A short record says a condition was seen after any the list holds: nothing explained until
    // the next rich record.
    host1.latch_named("fim_loss", ms(130 + GRACE_SECONDS + 5));
    append(&s.export, &[host1.report(HOST1, 3, false)]);
    check(&mut live, &s, &mut state, 90, &phone);
    assert_eq!(restart(&live, 90), serde_json::Value::Null);
    // The rich record: the file watch's loss came back after the window and its grace, so it and
    // the source loss beside it are faults again; the delivery failure is still explained.
    append(&s.export, &[host1.report(HOST1, 4, true)]);
    check(&mut live, &s, &mut state, 100, &phone);
    assert_eq!(restart(&live, 100), serde_json::json!({"explained": 1, "not_explained": 3, "announced_at": BASE + 10}));
    // A note that cannot be read explains nothing and says why.
    fs::write(s.state.join(announce_restart::FILE), b"{\"entries\":[],\"schema\":\"forged\"}").unwrap();
    check(&mut live, &s, &mut state, 110, &phone);
    assert_eq!(restart(&live, 110), serde_json::Value::Null);
    assert_eq!(devices(&live, 110)["restart_announcements"]["note_error"], "restart_announcements_invalid");
    // A sensor older than the detail: nothing to explain, shown as null.
    let older = Agent::new();
    older.latch();
    let body = spud_proto::map_of([
        ("data", Value::Object(spud_proto::map_of([("fault_latched", Value::Bool(true))]))),
        ("source", Value::from("health")),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "health".into(),
        boot_id: None,
        cursor: None,
        observed_ms: 5,
        received_ms: 5,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    };
    append(&s.export, &[gateway_listen::export_line(HOST1, 1, 5, "health", &record.canonical_bytes(16_384).unwrap()).unwrap()]);
    check(&mut live, &s, &mut state, 120, &phone);
    assert_eq!(restart(&live, 120), serde_json::Value::Null);
}

/// A held entry whose device id is mistyped (ops review F7): the real device delivers unnamed.
/// Health counts it in `id_check`, the stall checker says so by counts, and when the real device
/// later goes silent that is said too. A device named before its first delivery, with no
/// unnamed device, is no fault.
#[test]
fn a_held_entry_with_a_mistyped_id_is_reported_and_its_real_device_is_still_watched() {
    const TYPO: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2c";
    let s = Setup::new();
    append(&s.export, &[tail_line(HOST1, 1)]);
    let mut text = format!("{}\n[feeds.agents]\npath={:?}\nack={:?}\n", spudd::site::testing::EXAMPLE_TOML, s.export, s.ack);
    text.push_str(&format!("[feeds.agents.devices.\"{TYPO}\"]\nagent_id=\"002\"\nname=\"host1\"\nheld=\"endpoint_resource_budget\"\n"));
    let site = SiteConfig::from_toml_str(&text).unwrap();
    let mut live = s.open(&site, 0);
    let phone = Phone::default();
    let mut state = watch_health::State::default();
    check(&mut live, &s, &mut state, 0, &phone);
    let d = devices(&live, 0);
    assert_eq!(d["id_check"], serde_json::json!({"named_never_delivered": 1, "held_never_delivered": 1, "unnamed_devices": 1}), "{d:#}");
    check(&mut live, &s, &mut state, 60, &phone);
    assert_eq!(phone.bodies(), vec![describe("agent_id_mismatch", 1)]);
    // The real device goes silent: nobody names it, and it is still told.
    check(&mut live, &s, &mut state, 1000, &phone);
    check(&mut live, &s, &mut state, 1060, &phone);
    assert_eq!(phone.bodies().len(), 2, "{:?}", phone.bodies());
    assert_eq!(phone.bodies()[1], describe("agent_unnamed_silent", 1));
    assert!(phone.bodies().iter().all(|b| !b.contains("host1") && !b.contains("002")), "{:?}", phone.bodies());

    // Named before its first delivery, nothing unnamed: counted, nothing told about ids.
    let other = Setup::new();
    append(&other.export, &[]);
    let mut text = format!("{}\n[feeds.agents]\npath={:?}\nack={:?}\n", spudd::site::testing::EXAMPLE_TOML, other.export, other.ack);
    text.push_str(&format!("[feeds.agents.devices.\"{HOST1}\"]\nagent_id=\"002\"\nname=\"host1\"\nheld=\"endpoint_resource_budget\"\n"));
    let site = SiteConfig::from_toml_str(&text).unwrap();
    let mut live = other.open(&site, 0);
    let phone = Phone::default();
    let mut state = watch_health::State::default();
    for n in [0, 60, 1000, 1060] {
        check(&mut live, &other, &mut state, n, &phone);
    }
    assert_eq!(devices(&live, 1060)["id_check"]["held_never_delivered"], 1);
    assert!(phone.bodies().is_empty(), "{:?}", phone.bodies());
}
