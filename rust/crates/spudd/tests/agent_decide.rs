//! Cases from agent records: the deciding step after transport. Synthetic records only; the
//! projector is injected, because the real one returns "evidence only" until it is finished.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_ingest::agent_alert::{Asset, Projection};
use spud_proto::{Map, Rejected, Value, types::Timestamp};
use spudd::{
    agent_decide::{self, DecisionLine},
    agent_feed::{self, CrashPoint},
    gateway_listen,
    live::{Live, LiveOptions},
    live_backup::{BackupOptions, backup_live, read_manifest, restore_snapshot, verify_snapshot},
    follow::Start,
    site::SiteConfig,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const BASE: i64 = 1_800_000_000;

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

/// Named by the site as agent 002, the host the example site's routine session binding names.
const NAMED: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
/// Not named by the site.
const STRANGER: &str = "2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c";

/// What the synthetic projector makes of a record.
#[derive(Clone, Copy)]
enum Kind {
    /// A failed ssh password: rule 5760, an alert; eight from one address in 360 s: 5763.
    Fail,
    /// The example site's routine session login (account svc-exec from 192.0.2.10): rule 5715.
    Routine,
    /// A journal line no rule matches.
    Quiet,
    /// Evidence only, with the projector's code.
    Evidence,
    /// Refused by the projector.
    Bad,
}

impl Kind {
    fn code(self) -> &'static str {
        match self {
            Kind::Fail => "fail",
            Kind::Routine => "routine",
            Kind::Quiet => "quiet",
            Kind::Evidence => "evidence",
            Kind::Bad => "bad",
        }
    }
}

fn record(seq: i64, kind: Kind, observed_ms: i64) -> Vec<u8> {
    record_from(seq, kind, observed_ms, "journal")
}

/// The record as source `source` of the device delivers it.
fn record_from(seq: i64, kind: Kind, observed_ms: i64, source: &str) -> Vec<u8> {
    let body = spud_proto::map_of([
        ("event_id", Value::from(format!("evt-{seq}"))),
        ("kind", Value::from(kind.code())),
        ("observed_ms", Value::from(observed_ms)),
    ]);
    spud_wire::msg::EventRecord {
        source: source.into(),
        boot_id: None,
        cursor: None,
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    }
    .canonical_bytes(16_384)
    .unwrap()
}

/// A journal record whose own origin flags and helper class the native pack reads.
fn native_line(device: &str, seq: i64, kind: Kind, observed_ms: i64, identity: &str, class: &str) -> Vec<u8> {
    let data = spud_proto::strict::parse(
        format!(r#"{{"native_reader_origin":true,"selector":{{"identity":"{identity}","message_class":"{class}"}}}}"#).as_bytes(),
        &spud_proto::strict::Limits::EVENT,
    )
    .unwrap();
    let body = spud_proto::map_of([
        ("event_id", Value::from(format!("evt-{seq}"))),
        ("kind", Value::from(kind.code())),
        ("observed_ms", Value::from(observed_ms)),
        ("data", data),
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
    gateway_listen::export_line(device, 1, seq, "journal", &record).unwrap()
}

/// A failed ssh password (rule 5760) for account `user`.
fn fail_as(device: &str, seq: i64, observed_ms: i64, user: &str) -> Vec<u8> {
    let body = spud_proto::map_of([
        ("event_id", Value::from(format!("evt-{seq}"))),
        ("kind", Value::from(Kind::Fail.code())),
        ("observed_ms", Value::from(observed_ms)),
        ("user", Value::from(user)),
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
    gateway_listen::export_line(device, 1, seq, "journal", &record).unwrap()
}

fn line(device: &str, seq: i64, kind: Kind, observed_ms: i64) -> Vec<u8> {
    gateway_listen::export_line(device, 1, seq, "journal", &record(seq, kind, observed_ms)).unwrap()
}

/// The same record delivered by another source of the device (the envelope's source is what the
/// manager orders by).
fn line_from(device: &str, seq: i64, kind: Kind, observed_ms: i64, source: &str) -> Vec<u8> {
    gateway_listen::export_line(device, 1, seq, source, &record_from(seq, kind, observed_ms, source)).unwrap()
}

/// Lines `from..=to` of one device, observed one second apart from `BASE + first`.
fn lines(device: &str, from: i64, to: i64, kind: Kind, first: i64) -> Vec<Vec<u8>> {
    (from..=to).map(|n| line(device, n, kind, (BASE + first + n - from) * 1000)).collect()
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

/// A journal record in the shape the manager's rules and routine classification read.
fn project(asset: &Asset<'_>, event: &Value) -> Result<Projection, Rejected> {
    let kind = event.get("kind").and_then(Value::as_str).ok_or(Rejected::new("invalid_agent_event"))?;
    let message = match kind {
        "fail" => "Failed password for user1 from 192.0.2.10 port 22 ssh2",
        "routine" => "Accepted publickey for svc-exec from 192.0.2.10 port 22 ssh2",
        "quiet" => "Server listening on 0.0.0.0 port 22.",
        "evidence" => return Ok(Projection::EvidenceOnly("test_evidence")),
        _ => return Err(Rejected::new("invalid_agent_event")),
    };
    let observed = event.get("observed_ms").and_then(Value::as_i64).ok_or(Rejected::new("invalid_agent_event"))?;
    let data = match kind {
        "fail" => spud_proto::map_of([
            ("srcip", Value::from("192.0.2.10")),
            ("srcuser", Value::from(event.get("user").and_then(Value::as_str).unwrap_or("user1"))),
        ]),
        "routine" => spud_proto::map_of([("srcip", Value::from("192.0.2.10")), ("dstuser", Value::from("svc-exec"))]),
        _ => Map::new(),
    };
    let stamp = "Jan 15 08:00:00";
    let mut record = Map::new();
    record.insert("agent".into(), Value::Object(spud_proto::map_of([("id", Value::from(asset.id)), ("name", Value::from(asset.name))])));
    record.insert("manager".into(), Value::Object(spud_proto::map_of([("name", Value::from(asset.manager))])));
    record.insert("timestamp".into(), Value::from(observed / 1000));
    record.insert("id".into(), event.get("event_id").cloned().unwrap_or(Value::Null));
    record.insert("location".into(), Value::from("journald"));
    record.insert("full_log".into(), Value::from(format!("{stamp} {} sshd[123]: {message}", asset.name)));
    record.insert(
        "predecoder".into(),
        Value::Object(spud_proto::map_of([
            ("timestamp", Value::from(stamp)),
            ("hostname", Value::from(asset.name)),
            ("program_name", Value::from("sshd")),
        ])),
    );
    record.insert("decoder".into(), Value::Object(spud_proto::map_of([("name", Value::from("sshd"))])));
    record.insert("data".into(), Value::Object(data));
    Ok(Projection::Candidate(record))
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
    /// The example site with the agents input, `cases` set, and the named device.
    fn site(&self, cases: &str) -> SiteConfig {
        self.site_with(cases, "")
    }
    /// The same, with more `[feeds.agents]` settings.
    fn site_with(&self, cases: &str, extra: &str) -> SiteConfig {
        SiteConfig::from_toml_str(&self.site_text(cases, extra)).unwrap()
    }

    fn site_text(&self, cases: &str, extra: &str) -> String {
        // These tests pin the one-case-per-record path, so they run with `fold = false`; folding is
    // covered by `fold.rs`, `fold_day.rs`, `agent_end_to_end.rs`, `actions.rs` and the folding crash test here.
        let fold = if extra.contains("fold=") { "" } else { "fold=false\n" };
        format!(
            "{}\n[feeds.agents]\npath={:?}\nack={:?}\ncases={cases:?}\n{fold}{extra}[feeds.agents.devices.\"{NAMED}\"]\nagent_id=\"002\"\nname=\"node-a.example.test\"\n",
            spudd::site::testing::EXAMPLE_TOML,
            self.export,
            self.ack
        )
    }
    fn options(&self, state: &Path, headroom: u32) -> LiveOptions {
        LiveOptions {
            source: self.dir.path().join("alerts"),
            state: state.into(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: headroom,
            seal_batch_records: 3,
            pressure: None,
        }
    }
    fn open<'a>(&self, site: &'a SiteConfig, n: i64) -> Live<'a> {
        self.open_with(site, &self.state, n, 256)
    }
    fn open_with<'a>(&self, site: &'a SiteConfig, state: &Path, n: i64, headroom: u32) -> Live<'a> {
        Live::open(self.options(state, headroom), site, site.collector_id(), at(n)).unwrap().with_agent_projector(project)
    }
}

fn health(live: &Live<'_>, n: i64) -> serde_json::Value {
    let health = live.health(at(n)).unwrap();
    let bytes = serde_json::to_vec(&health).unwrap();
    assert!(bytes.len() < 65_536, "the stall checker reads at most 64 KiB");
    let again: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    again["agent_cases"].clone()
}

/// Seconds after which every record the engine holds has been released (the default window).
const SETTLE: i64 = agent_decide::DEFAULT_REORDER_SECONDS as i64 + 1;

/// Poll until nothing is left to do: at `n`, then once the reorder window has passed, so every
/// record held for reordering is decided too.
fn poll_until_idle(live: &mut Live<'_>, n: i64) {
    for _ in 0..20 {
        live.poll(at(n)).unwrap();
    }
    for _ in 0..20 {
        live.poll(at(n + SETTLE)).unwrap();
    }
}

/// Every decision, read through the export and its own parser.
fn decisions(state: &Path) -> Vec<DecisionLine> {
    let mut out = Vec::new();
    agent_decide::export_decisions(state, 0, 253_402_300_799, &mut out).unwrap();
    out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| agent_decide::parse_decision_line(l).unwrap()).collect()
}

fn outcomes(state: &Path) -> Vec<(i64, String)> {
    decisions(state).into_iter().map(|d| (d.record, d.outcome)).collect()
}

/// Bodies of every case in the hot queue.
fn queue_bodies(state: &Path) -> Vec<serde_json::Value> {
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let mut statement = db.conn().prepare("SELECT body FROM events ORDER BY created,id").unwrap();
    let rows: Vec<String> = statement.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    rows.iter().map(|b| serde_json::from_str(b).unwrap()).collect()
}

fn agent_cases(state: &Path) -> usize {
    queue_bodies(state).iter().filter(|b| b["manager_input"] == agent_decide::INPUT_NAME).count()
}

// ------------------------------------------------------------------ configuration

#[test]
fn the_setting_is_strict_and_off_changes_nothing() {
    let s = Setup::new();
    let base = format!("schema=1\n[feeds.agents]\npath={:?}\nack={:?}\n", s.export, s.ack);
    for good in [
        "",
        "cases=\"off\"\n",
        "cases=\"shadow\"\n",
        "cases=\"on\"\n",
        "reorder_seconds=0\n",
        "reorder_seconds=300\n",
    ] {
        SiteConfig::from_toml_str(&format!("{base}{good}")).unwrap();
    }
    let device = |body: &str| format!("{base}[feeds.agents.devices.\"{NAMED}\"]\n{body}");
    for good in ["agent_id=\"002\"\nname=\"host1\"\nprotected=true\n", "agent_id=\"002\"\nname=\"host1\"\nprotected=false\n"] {
        SiteConfig::from_toml_str(&device(good)).unwrap();
    }
    for bad in [
        format!("{base}cases=\"maybe\"\n"),
        format!("{base}cases=true\n"),
        format!("{base}reorder_seconds=301\n"),
        format!("{base}reorder_seconds=-1\n"),
        format!("{base}reorder_seconds=\"20\"\n"),
        format!("{base}reorder_seconds=2.5\n"),
        device("agent_id=\"002\"\nname=\"host1\"\nprotected=\"yes\"\n"),
        device("agent_id=\"002\"\nname=\"host1\"\nprotected=1\n"),
        device("agent_id=\"002\"\n"),
        device("agent_id=\"002\"\nname=\"host1\"\nextra=1\n"),
        device("agent_id=\"2\"\nname=\"host1\"\n"),
        device("agent_id=\"99999999\"\nname=\"host1\"\n"),
        device("agent_id=\"002\"\nname=\"\"\n"),
        format!("{base}[feeds.agents.devices.\"{}\"]\nagent_id=\"002\"\nname=\"host1\"\n", NAMED.to_uppercase()),
    ] {
        assert!(SiteConfig::from_toml_str(&bad).is_err(), "{bad}");
    }
    // Off: exactly as before. No step, no new table, no engine file.
    append(&s.export, &lines(NAMED, 1, 3, Kind::Fail, 0));
    let site = s.site("off");
    let mut live = s.open(&site, 0);
    poll_until_idle(&mut live, 0);
    assert_eq!(health(&live, 0), serde_json::json!({"mode": "off"}));
    live.close(at(0)).unwrap();
    assert!(!s.state.join(agent_decide::DETECT_DB).exists());
    assert_eq!(agent_cases(&s.state), 0);
    let mut out = Vec::new();
    let refused = agent_decide::export_decisions(&s.state, 0, BASE + 10, &mut out).unwrap_err();
    assert_eq!(refused.code(), "agent_decisions_absent");
    assert!(out.is_empty());
    assert_eq!(agent_feed::schema_version(&s.state).unwrap(), 1, "an older build can still open this store");
}

#[test]
fn the_agent_admission_budget_is_optional_and_strict() {
    let s = Setup::new();
    let base = format!("schema=1\n[feeds.agents]\npath={:?}\nack={:?}\n", s.export, s.ack);
    let site = SiteConfig::from_toml_str(&base).unwrap();
    let input = site.feeds().agents.as_ref().unwrap();
    assert_eq!(input.path, s.export);
    assert_eq!(input.ack, s.ack);
    assert_eq!(input.cases, agent_decide::CasesMode::Off);
    assert!(input.fold());
    assert_eq!(input.reorder_window(), agent_decide::DEFAULT_REORDER_SECONDS);
    assert_eq!(input.new_cases_per_window, None);

    for limit in [10, 15, 600] {
        let site = SiteConfig::from_toml_str(&format!("{base}new_cases_per_window={limit}")).unwrap();
        assert_eq!(site.feeds().agents.as_ref().unwrap().new_cases_per_window, Some(limit));
    }
    for limit in [-1, 9, 601] {
        let error = SiteConfig::from_toml_str(&format!("{base}new_cases_per_window={limit}")).err().unwrap();
        assert_eq!(error.code, "site_config_invalid");
        assert_eq!(error.detail.as_deref(), Some("feed_agents_new_cases_per_window"));
    }
    for limit in ["10.0", "\"10\"", "true"] {
        let error = SiteConfig::from_toml_str(&format!("{base}new_cases_per_window={limit}")).err().unwrap();
        assert_eq!(error.code, "site_config_parse");
        assert_eq!(error.detail, None);
    }
}

#[test]
fn waiting_cases_max_is_optional_and_strict() {
    let s = Setup::new();
    let base = format!("schema=1\n[feeds.agents]\npath={:?}\nack={:?}\n", s.export, s.ack);
    let site = SiteConfig::from_toml_str(&base).unwrap();
    assert_eq!(site.feeds().agents.as_ref().unwrap().waiting_cases_max, None);
    for limit in [256, 4096] {
        let site = SiteConfig::from_toml_str(&format!("{base}waiting_cases_max={limit}")).unwrap();
        assert_eq!(site.feeds().agents.as_ref().unwrap().waiting_cases_max, Some(limit));
    }
    for limit in [255, 4097] {
        let error = SiteConfig::from_toml_str(&format!("{base}waiting_cases_max={limit}")).err().unwrap();
        assert_eq!(error.code, "site_config_invalid");
        assert_eq!(error.detail.as_deref(), Some("feed_agents_waiting_cases_max"));
    }
    for limit in ["256.0", "\"256\""] {
        let error = SiteConfig::from_toml_str(&format!("{base}waiting_cases_max={limit}")).err().unwrap();
        assert_eq!(error.code, "site_config_parse");
        assert_eq!(error.detail, None);
    }
}

// ------------------------------------------------------------------ deciding

#[test]
fn shadow_decides_every_record_records_why_and_creates_nothing() {
    let s = Setup::new();
    let mut batch = vec![
        line(NAMED, 1, Kind::Evidence, (BASE + 1) * 1000),
        line(NAMED, 2, Kind::Bad, (BASE + 2) * 1000),
        line(NAMED, 3, Kind::Quiet, (BASE + 3) * 1000),
        line(NAMED, 4, Kind::Fail, (BASE + 4) * 1000),
        line(NAMED, 5, Kind::Routine, (BASE + 5) * 1000),
    ];
    // The same routine login from a device the site does not name is not routine.
    batch.push(line(STRANGER, 1, Kind::Routine, (BASE + 6) * 1000));
    append(&s.export, &batch);
    let site = s.site("shadow");
    let mut live = s.open(&site, 10);
    poll_until_idle(&mut live, 10);
    let found = decisions(&s.state);
    let summary: Vec<(&str, Option<&str>, Option<u32>, bool)> =
        found.iter().map(|d| (d.outcome.as_str(), d.code.as_deref(), d.rule_id, d.mapped)).collect();
    assert_eq!(
        summary,
        vec![
            ("evidence_only", Some("test_evidence"), None, true),
            ("evidence_only", Some("invalid_agent_event"), None, true),
            // The parent sshd rule matches at level 0, which never alerts.
            ("no_match", None, Some(5700), true),
            ("would_be_case", None, Some(5760), true),
            ("routine", None, Some(5715), true),
            ("would_be_case", None, Some(5715), false),
        ]
    );
    assert!(found.iter().all(|d| d.mode == "shadow" && d.admission.is_none()));
    assert_eq!(found[3].event_id.as_deref(), Some("evt-4"));
    assert_eq!(found[3].observed_ms, (BASE + 4) * 1000);
    assert_eq!(found[3].asset, "002");
    assert_eq!(found[5].asset, agent_decide::unmapped_asset_id(STRANGER));
    assert!(found[4].routine);
    assert_eq!(agent_cases(&s.state), 0, "shadow creates nothing");
    assert!(live.manager().notification_states().unwrap().is_empty());
    let h = health(&live, 10);
    assert_eq!(h["mode"], "shadow");
    assert_eq!((h["position"].as_i64(), h["undecided"].as_i64(), h["decided"].as_u64()), (Some(6), Some(0), Some(6)));
    assert_eq!(
        h["outcomes"],
        serde_json::json!({"evidence_only": 2, "no_match": 1, "routine": 1, "case": 0, "would_be_case": 2, "unclassified": 0})
    );
    assert_eq!(h["evidence_only_codes"], serde_json::json!({"test_evidence": 1, "invalid_agent_event": 1}));
    assert_eq!((h["unmapped_devices"].as_u64(), h["unmapped_records"].as_u64()), (Some(1), Some(1)));
    assert_eq!(h["holding"], false);
    assert_eq!(h["last_error"], serde_json::Value::Null);
    // The main input's counters are untouched.
    assert_eq!(live.health(at(10)).unwrap()["counters"].get("admitted"), None);
    // Each would-be case is decided by the closing step, once; none would close (each is a
    // first appearance, and the stranger's machine is not named).
    let closing = live.health(at(10)).unwrap()["closing"].clone();
    assert_eq!(closing["decided_today"], 2, "{closing}");
    assert_eq!(closing["never_holds_today"]["never_first_appearance"], 2, "{closing}");
    assert_eq!(closing["never_holds_today"]["never_unmapped_machine"], 1, "{closing}");
    // Routine matches are no case: counted per binding kind for the day, never decided.
    assert_eq!(h["routine_bindings_today"], serde_json::json!({"session": 1}));
}

/// Review 2026-11-27, decisions F1: "first appearance" is per new thing on the machine, not
/// only per machine and rule. A rule already seen there with an account not seen with it there
/// is a first appearance; the same account again is not.
#[test]
fn a_new_account_under_a_rule_already_seen_on_the_machine_is_a_first_appearance() {
    for cases in ["shadow", "on"] {
        let s = Setup::new();
        append(&s.export, &[
            fail_as(NAMED, 1, (BASE + 1) * 1000, "user1"),
            fail_as(NAMED, 2, (BASE + 100) * 1000, "user1"),
            fail_as(NAMED, 3, (BASE + 200) * 1000, "user2"),
        ]);
        let site = s.site(cases);
        let mut live = s.open(&site, 300);
        poll_until_idle(&mut live, 300);
        let closing = live.health(at(300 + SETTLE)).unwrap()["closing"].clone();
        if cases == "shadow" {
            // Decided when made: the first case (a new rule) and the third (a new account).
            assert_eq!(closing["decided_today"], 3, "{closing}");
            assert_eq!(closing["never_holds_today"]["never_first_appearance"], 2, "{closing}");
        }
        assert_eq!(closing["cases_with_new_part_today"], 2, "{closing}");
        // What each case brought, as kept for its end.
        let db = spud_store::open_ro(
            &spud_store::DbPath::new(s.state.join("shadow-queue.sqlite")).unwrap(),
            &spud_store::OpenOptions::read_only(),
        )
        .unwrap();
        let mut statement = db.conn().prepare("SELECT new_parts>0 FROM manager_case_novelty ORDER BY at,rowid").unwrap();
        let novel: Vec<bool> = statement.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        assert_eq!(novel, vec![true, false, true], "{cases}");
    }
}

/// (outcome, typed rule, named by, native code, native level).
type NativeRow = (String, Option<u32>, Option<String>, Option<String>, Option<u8>);

#[test]
fn the_native_finding_is_recorded_beside_a_typed_alert_and_names_the_case_without_one() {
    for cases in ["shadow", "on"] {
        let s = Setup::new();
        append(&s.export, &[
            // No typed alert; a verified account record: the native finding names the case.
            native_line(NAMED, 1, Kind::Quiet, (BASE + 1) * 1000, "verified", "account_added"),
            // A typed alert names the case; the native finding is recorded beside it.
            native_line(NAMED, 2, Kind::Fail, (BASE + 2) * 1000, "verified", "account_removed"),
            // A claim the helper did not verify: no native finding.
            native_line(NAMED, 3, Kind::Quiet, (BASE + 3) * 1000, "unverified_claim", "account_added"),
            // A device the site does not name is never verified.
            native_line(STRANGER, 1, Kind::Quiet, (BASE + 4) * 1000, "verified", "account_added"),
            // No record shape to make a case from: the finding is kept beside the decision.
            native_line(NAMED, 4, Kind::Evidence, (BASE + 5) * 1000, "verified", "account_added"),
        ]);
        let site = s.site(cases);
        let mut live = s.open(&site, 10);
        poll_until_idle(&mut live, 10);
        let made = if cases == "on" { "case" } else { "would_be_case" };
        let found: Vec<NativeRow> = decisions(&s.state)
            .into_iter()
            .map(|d| (d.outcome, d.rule_id, d.named_by, d.native_code, d.native_level))
            .collect();
        let account = Some("sg-account-change-v1".to_owned());
        assert_eq!(
            found,
            vec![
                (made.to_owned(), Some(5700), Some("native".to_owned()), account.clone(), Some(5)),
                (made.to_owned(), Some(5760), Some("typed".to_owned()), account.clone(), Some(5)),
                ("no_match".to_owned(), Some(5700), None, None, None),
                ("no_match".to_owned(), Some(5700), None, None, None),
                ("evidence_only".to_owned(), None, None, account.clone(), Some(5)),
            ],
            "{cases}"
        );
        let h = health(&live, 10);
        assert_eq!(h["native"], serde_json::json!({"findings": 3, "named": 1, "errors": 0, "unreadable_lines": 0}), "{cases}");
        if cases == "on" {
            // The case the native finding named carries its code, its plain words and its level.
            let bodies = queue_bodies(&s.state);
            let native = bodies.iter().find(|b| b["signature_id"] == "sg-account-change-v1").unwrap();
            let label = spud_detect::native_label(spud_detect::Rule::AccountChange);
            assert_eq!(native["signature"], label.description);
            assert_eq!(native["detector_severity"], "medium");
            assert_eq!(native["category"], label.groups.join(","));
            assert_eq!(bodies.iter().filter(|b| b["signature_id"] == "5760").count(), 1);
            // Each case is decided when it ends; a case named by a built-in rule's code is
            // decided like any other (a first appearance here, so it stays open).
            live.upkeep(at(11)).unwrap();
            let closing = live.health(at(11)).unwrap()["closing"].clone();
            assert_eq!(closing["decided_today"], 2, "{closing}");
            assert!(closing["not_decided_today"].as_object().unwrap().is_empty(), "{closing}");
            assert_eq!(closing["never_holds_today"]["never_first_appearance"], 2, "{closing}");
        }
    }
}

#[test]
fn on_makes_one_case_per_alert_with_its_own_source_name_and_the_site_routine_still_applies() {
    let s = Setup::new();
    append(&s.export, &[
        line(NAMED, 1, Kind::Fail, (BASE + 1) * 1000),
        line(NAMED, 2, Kind::Routine, (BASE + 2) * 1000),
        line(STRANGER, 1, Kind::Routine, (BASE + 3) * 1000),
    ]);
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    poll_until_idle(&mut live, 10);
    assert_eq!(
        outcomes(&s.state),
        vec![(1, "case".to_owned()), (2, "routine".to_owned()), (3, "case".to_owned())]
    );
    assert!(decisions(&s.state).iter().filter(|d| d.outcome == "case").all(|d| d.admission.as_deref() == Some("admitted")));
    let bodies = queue_bodies(&s.state);
    assert_eq!(bodies.len(), 2);
    for body in &bodies {
        assert_eq!(body["manager_input"], agent_decide::INPUT_NAME, "told apart from every other input");
        assert_eq!(body["source_format"], "wazuh-alert");
        assert_eq!(body["shadow_replay"], true);
    }
    assert_eq!(bodies[0]["signature_id"], "5760");
    assert!(bodies[0]["signature"].as_str().is_some_and(|t| !t.is_empty()));
    assert_eq!(bodies[1]["signature_id"], "5715");
    // Level 5 is not urgent: like the same case from the alert file, no notification row.
    assert!(live.manager().notification_states().unwrap().is_empty());
    let h = health(&live, 10);
    assert_eq!(h["admission"], serde_json::json!({"pending": 0, "pending_snapshots": 0, "pending_legacy": 0, "integrity_holds": 0, "admitted": 2, "duplicates": 0, "refused": 0}));
    // Storing a case decides nothing: its record facts are kept with it until it ends.
    let closing = live.health(at(10)).unwrap()["closing"].clone();
    assert_eq!((closing["decided_today"].as_u64(), closing["case_facts"]["rows"].as_u64()), (Some(0), Some(2)), "{closing}");
    // Upkeep finishes them (no model): each is decided once, at its end, with those facts.
    live.upkeep(at(11)).unwrap();
    let closing = live.health(at(11)).unwrap()["closing"].clone();
    let decided = closing["decided_today"].clone();
    assert_eq!(decided, 2, "{closing}");
    assert_eq!(closing["case_facts"]["rows"], 0, "{closing}");
    // The record's own facts reached the end: a journal line is no file change and no sensor
    // trouble, so neither is held as "not supplied".
    assert!(closing["never_holds_today"].get("never_about_the_sensors").is_none(), "{closing}");
    assert!(closing["never_holds_today"].get("never_keys_tasks_services_or_accounts").is_none(), "{closing}");
    assert_eq!(closing["never_holds_today"]["never_first_appearance"], 2, "{closing}");
    // A second upkeep decides nothing more.
    live.upkeep(at(11)).unwrap();
    assert_eq!(live.health(at(11)).unwrap()["closing"]["decided_today"], decided);
    live.close(at(11)).unwrap();
    let mut live = s.open(&site, 12);
    poll_until_idle(&mut live, 12);
    assert_eq!(agent_cases(&s.state), 2);
    assert_eq!(decisions(&s.state).len(), 3);
}

#[test]
fn a_poll_decides_at_most_its_bound_and_the_rest_follows() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 150, Kind::Quiet, 0));
    // No reordering, so every record read is decided in the poll that reads it.
    let site = s.site_with("shadow", "reorder_seconds=0\n");
    let mut live = s.open(&site, 200);
    live.poll(at(200)).unwrap();
    // Transport stored more than one batch; deciding took only its bound.
    let h = health(&live, 200);
    assert_eq!(h["position"].as_usize(), Some(agent_decide::DECIDE_PER_POLL));
    assert!(h["undecided"].as_i64().unwrap() > 0);
    poll_until_idle(&mut live, 200);
    let h = health(&live, 200);
    assert_eq!((h["position"].as_i64(), h["undecided"].as_i64()), (Some(150), Some(0)));
    let records: Vec<i64> = decisions(&s.state).into_iter().map(|d| d.record).collect();
    assert_eq!(records, (1..=150).collect::<Vec<_>>(), "in stored order, none skipped");
}

trait AsUsize {
    fn as_usize(&self) -> Option<usize>;
}
impl AsUsize for serde_json::Value {
    fn as_usize(&self) -> Option<usize> {
        self.as_u64().and_then(|n| usize::try_from(n).ok())
    }
}

#[test]
fn a_backlog_a_minute_apart_is_no_burst_and_a_real_burst_inside_a_backlog_still_is() {
    // The named device was away for an hour and delivers its backlog in one poll: eight
    // failures from one address, observed a minute apart. Counted at their own times, they are
    // no burst (rule 5763 wants eight within 360 seconds). Before event time they were counted
    // as if they happened together, and the burst rule fired on the eighth.
    let s = Setup::new();
    let spread: Vec<Vec<u8>> = (1..=8).map(|n| line(NAMED, n, Kind::Fail, (BASE - 3600 + 60 * (n - 1)) * 1000)).collect();
    append(&s.export, &spread);
    let site = s.site("shadow");
    let mut live = s.open(&site, 600);
    poll_until_idle(&mut live, 600);
    let found = decisions(&s.state);
    assert_eq!(found.len(), 8);
    assert!(found.iter().all(|d| d.outcome == "would_be_case" && !d.late && !d.ahead), "{found:?}");
    assert!(found.iter().all(|d| d.rule_id == Some(5760)), "no burst: {:?}", found.iter().map(|d| d.rule_id).collect::<Vec<_>>());
    // The same device's next backlog holds a real burst: eight failures a second apart, among
    // quiet lines. It is still a burst, and it fires on the eighth failure.
    let mut burst = vec![line(NAMED, 9, Kind::Quiet, (BASE - 1800) * 1000)];
    burst.extend((10..=17).map(|n| line(NAMED, n, Kind::Fail, (BASE - 1700 + n - 10) * 1000)));
    burst.push(line(NAMED, 18, Kind::Quiet, (BASE - 1600) * 1000));
    append(&s.export, &burst);
    poll_until_idle(&mut live, 700);
    let found = decisions(&s.state);
    assert_eq!(found.len(), 18);
    let rules: Vec<Option<u32>> = found[9..17].iter().map(|d| d.rule_id).collect();
    assert_eq!(rules.last().copied().flatten(), Some(5763), "{rules:?}");
    assert!(rules[..7].iter().all(|r| *r == Some(5760)), "{rules:?}");
    let h = health(&live, 700);
    assert_eq!((h["late_records"].as_u64(), h["ahead_records"].as_u64()), (Some(0), Some(0)));
    assert_eq!(h["event_time"]["reorder_seconds"], agent_decide::DEFAULT_REORDER_SECONDS);
    assert_eq!(h["event_time"]["held"], 0);
    assert_eq!(h["clock"].as_i64(), Some(BASE - 1600), "the newest event time judged");
}

#[test]
fn late_and_ahead_records_are_marked_per_decision_and_counted() {
    let s = Setup::new();
    // A device's clock runs on to +500; one record then arrives that it observed long before
    // (more than the window behind its newest): late, judged for its direct match only. A
    // record from the future is judged at the manager's clock and marked ahead. Another
    // device's clock never makes this device's records late.
    append(&s.export, &[
        line(NAMED, 1, Kind::Quiet, (BASE + 500) * 1000),
        line(NAMED, 2, Kind::Fail, (BASE + 10) * 1000),
        line(STRANGER, 1, Kind::Quiet, (BASE + 99_999) * 1000),
        line(STRANGER, 2, Kind::Fail, (BASE + 20) * 1000),
    ]);
    let site = s.site("shadow");
    let mut live = s.open(&site, 600);
    poll_until_idle(&mut live, 600);
    let found = decisions(&s.state);
    let marks: Vec<(i64, bool, bool)> = found.iter().map(|d| (d.record, d.late, d.ahead)).collect();
    assert_eq!(marks, vec![(1, false, false), (2, true, false), (3, false, true), (4, true, false)]);
    // A late failure still gets its own direct match.
    assert_eq!(found[1].rule_id, Some(5760));
    let h = health(&live, 600);
    assert_eq!((h["late_records"].as_u64(), h["ahead_records"].as_u64()), (Some(2), Some(1)));
    assert_eq!(h["event_time"]["late_events"], 2);
    assert_eq!(h["event_time"]["ahead_events"], 1);
    assert_eq!(h["event_time"]["forced_releases"], 0);
    assert_eq!(h["event_time"]["asset_evictions"], 0);
    assert!(h["clock"].as_i64().unwrap() <= BASE + 600 + SETTLE, "never ahead of the manager's clock");
    // The marks are in the export and survive a restart.
    live.close(at(700)).unwrap();
    let again = decisions(&s.state);
    assert_eq!(again, found);
}

#[test]
fn a_source_catching_up_in_order_is_counted_among_itself_however_far_another_source_is_ahead() {
    let s = Setup::new();
    // The device's file watch is at +500 (its records carry the time they were collected).
    // Its journal reader is catching up ten minutes behind, in order: eight failures from one
    // address a second apart. Against the device's newest record every one of them would be
    // late and never counted; against their own source they are a burst, and the burst rule
    // fires on the eighth.
    let mut input = vec![line_from(NAMED, 1, Kind::Quiet, (BASE + 500) * 1000, "fim")];
    input.extend((2..=9).map(|n| line(NAMED, n, Kind::Fail, (BASE - 100 + n) * 1000)));
    append(&s.export, &input);
    let site = s.site("shadow");
    let mut live = s.open(&site, 600);
    poll_until_idle(&mut live, 600);
    let found = decisions(&s.state);
    assert_eq!(found.len(), 9);
    assert!(found.iter().all(|d| !d.late && !d.ahead), "{found:?}");
    let rules: Vec<Option<u32>> = found[1..].iter().map(|d| d.rule_id).collect();
    assert!(rules[..7].iter().all(|r| *r == Some(5760)), "{rules:?}");
    assert_eq!(rules.last().copied().flatten(), Some(5763), "the burst is found: {rules:?}");
    let h = health(&live, 600);
    assert_eq!(h["late_records"].as_u64(), Some(0));
    assert_eq!(h["event_time"]["late_by_stream"]["journal"], 0);
    assert_eq!(h["event_time"]["late_by_stream"]["fim"], 0);
    assert!(h["event_time"]["counting_span_seconds"].as_u64().unwrap() >= 360);
    // Real disorder inside one source is still late: a journal record older than the journal's
    // own window behind its newest.
    append(&s.export, &[line(NAMED, 10, Kind::Fail, (BASE - 400) * 1000)]);
    poll_until_idle(&mut live, 700);
    let found = decisions(&s.state);
    assert!(found[9].late, "{:?}", found[9]);
    let h = health(&live, 700);
    assert_eq!(h["event_time"]["late_by_stream"]["journal"], 1);
    assert_eq!(h["event_time"]["late_by_stream"]["fim"], 0);
}

#[test]
fn a_record_held_for_reordering_keeps_the_position_below_it_and_is_decided_once_after_a_restart() {
    let s = Setup::new();
    // Record 1 is held until record 3, of the same device and more than the window newer,
    // releases it; record 3 is then held itself. Record 2, of another device, stays held.
    append(&s.export, &[
        line(NAMED, 1, Kind::Fail, (BASE + 1) * 1000),
        line(STRANGER, 1, Kind::Quiet, (BASE + 2) * 1000),
        line(NAMED, 2, Kind::Fail, (BASE + 40) * 1000),
    ]);
    let site = s.site("shadow");
    let mut live = s.open(&site, 50);
    live.poll(at(50)).unwrap();
    let h = health(&live, 50);
    assert_eq!(outcomes(&s.state), vec![(1, "would_be_case".to_owned())]);
    assert_eq!(h["position"], 1, "below the oldest held record");
    assert_eq!(h["event_time"]["held"], 2);
    assert_eq!(h["undecided"], 2);
    // A later record of the second device (4) releases its first one (2); records 3 and 4 are
    // held, so the position moves only to 2.
    append(&s.export, &[line(STRANGER, 2, Kind::Quiet, (BASE + 45) * 1000)]);
    live.poll(at(51)).unwrap();
    let h = health(&live, 51);
    assert_eq!(outcomes(&s.state), vec![(1, "would_be_case".to_owned()), (2, "no_match".to_owned())]);
    assert_eq!(h["position"], 2);
    assert_eq!(h["event_time"]["decided_beyond_position"], 0);
    assert_eq!(h["event_time"]["held"], 2);
    // A backup taken now, with records held, verifies.
    let report = backup_live(&s.state, &s.dir.path().join("b"), &BackupOptions::new(BASE + 52)).unwrap();
    verify_snapshot(&report.snapshot, true).unwrap();
    // A crash while two records are held: they are not in the engine's snapshot and have no
    // decision. After the restart they are submitted again and each is decided once.
    drop(live);
    let mut live = s.open(&site, 60);
    poll_until_idle(&mut live, 60);
    let found = outcomes(&s.state);
    assert_eq!(
        found,
        vec![(1, "would_be_case".to_owned()), (2, "no_match".to_owned()), (3, "would_be_case".to_owned()), (4, "no_match".to_owned())]
    );
    let h = health(&live, 60 + SETTLE);
    assert_eq!((h["position"].as_i64(), h["undecided"].as_i64(), h["decided"].as_u64()), (Some(4), Some(0), Some(4)));
    assert_eq!(h["event_time"]["ignored_results"], 0);
    let report = backup_live(&s.state, &s.dir.path().join("c"), &BackupOptions::new(BASE + 100)).unwrap();
    verify_snapshot(&report.snapshot, true).unwrap();
}

#[test]
fn records_released_ahead_of_a_held_one_commit_beyond_the_position_and_a_crash_there_loses_nothing() {
    for crash in [false, true] {
        let s = Setup::new();
        // The named device's record 1 is held; the stranger's records 2 and 3 are far apart, so
        // 3 releases 2. Record 2 is decided beyond the position, which stays at 0.
        append(&s.export, &[
            line(NAMED, 1, Kind::Fail, (BASE + 1) * 1000),
            line(STRANGER, 1, Kind::Fail, (BASE + 2) * 1000),
            line(STRANGER, 2, Kind::Quiet, (BASE + 60) * 1000),
        ]);
        let site = s.site("on");
        let mut live = s.open(&site, 70);
        if crash {
            agent_feed::arm_crash(CrashPoint::DecideAfterAdmit);
        }
        live.poll(at(70)).unwrap();
        let h = health(&live, 70);
        assert_eq!(outcomes(&s.state), vec![(2, "case".to_owned())], "crash={crash}");
        assert_eq!((h["position"].as_i64(), h["event_time"]["decided_beyond_position"].as_i64()), (Some(0), Some(1)));
        assert_eq!(agent_cases(&s.state), 1);
        drop(live);
        // Restarted: record 2 is not submitted again (it has its decision); 1 and 3 are.
        let mut live = s.open(&site, 80);
        poll_until_idle(&mut live, 80);
        assert_eq!(
            outcomes(&s.state),
            vec![(1, "case".to_owned()), (2, "case".to_owned()), (3, "no_match".to_owned())],
            "crash={crash}"
        );
        assert_eq!(agent_cases(&s.state), 2, "each case made once, crash={crash}");
        let admissions: Vec<Option<String>> =
            decisions(&s.state).into_iter().filter(|d| d.outcome == "case").map(|d| d.admission).collect();
        let second = if crash { "duplicate" } else { "admitted" };
        assert_eq!(admissions, vec![Some("admitted".to_owned()), Some(second.to_owned())], "crash={crash}");
        let h = health(&live, 80 + SETTLE);
        assert_eq!((h["position"].as_i64(), h["undecided"].as_i64()), (Some(3), Some(0)));
        let report = backup_live(&s.state, &s.dir.path().join("b"), &BackupOptions::new(BASE + 200)).unwrap();
        verify_snapshot(&report.snapshot, true).unwrap();
    }
}

/// Twenty distinct evidence-only codes, one per record number.
const CODES: [&str; 20] = [
    "c00", "c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08", "c09", "c10", "c11", "c12", "c13", "c14", "c15",
    "c16", "c17", "c18", "c19",
];

fn many_codes(_: &Asset<'_>, event: &Value) -> Result<Projection, Rejected> {
    let id = event.get("event_id").and_then(Value::as_str).unwrap_or("evt-0");
    let n: usize = id.trim_start_matches("evt-").parse().unwrap_or(0);
    Ok(Projection::EvidenceOnly(CODES[n % CODES.len()]))
}

#[test]
fn evidence_only_codes_are_counted_by_name_up_to_a_bound() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 40, Kind::Evidence, 0));
    let site = s.site("shadow");
    let mut live = s.open(&site, 100).with_agent_projector(many_codes);
    poll_until_idle(&mut live, 100);
    let codes = health(&live, 100)["evidence_only_codes"].as_object().unwrap().clone();
    assert_eq!(codes.len(), 17, "sixteen names and `other`: {codes:?}");
    assert_eq!(codes.values().map(|v| v.as_u64().unwrap()).sum::<u64>(), 40);
    assert!(codes.contains_key("other"));
    live.close(at(100)).unwrap();
    // After a restart the same names keep their counters and no new name is added.
    append(&s.export, &lines(NAMED, 41, 60, Kind::Evidence, 40));
    let mut live = s.open(&site, 101).with_agent_projector(many_codes);
    poll_until_idle(&mut live, 101);
    let again = health(&live, 101)["evidence_only_codes"].as_object().unwrap().clone();
    assert_eq!(again.len(), 17);
    assert_eq!(again.values().map(|v| v.as_u64().unwrap()).sum::<u64>(), 60);
}

type StoredSnapshot = (Option<String>, Option<i64>, Option<bool>);

fn stored_snapshot(s: &Setup, record: i64) -> StoredSnapshot {
    let conn = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
    conn.query_row(
        "SELECT pending_facts,pending_shape,pending_authenticated FROM agent_decisions WHERE record=?1",
        [record], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).unwrap()
}

#[test]
fn pending_facts_commit_with_direct_and_folded_decisions() {
    for fold in [false, true] {
        let s = Setup::new();
        append(&s.export, &lines(NAMED, 1, 2, Kind::Fail, 1));
        let site = s.site_with("on", if fold { "fold=true\n" } else { "fold=false\n" });
        let mut live = s.open(&site, 10);
        let stop = if fold {
            poll_until_idle(&mut live, 10);
            assert_eq!(decisions(&s.state)[0].admission.as_deref(), Some("open"));
            assert_eq!(stored_snapshot(&s, 1), (None, None, None));
            10 + SETTLE + spudd::fold::HOLD_SECONDS + 1
        } else {
            live.poll(at(10)).unwrap();
            10 + SETTLE
        };
        agent_feed::arm_crash(CrashPoint::DecideBeforeCommit);
        live.poll(at(stop)).unwrap();
        assert_eq!(health(&live, stop)["last_error"], "agent_test_crash");
        if fold {
            assert_eq!(decisions(&s.state)[0].admission.as_deref(), Some("open"));
            assert_eq!(stored_snapshot(&s, 1), (None, None, None));
        } else {
            assert!(decisions(&s.state).is_empty());
        }
        agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
        live.poll(at(stop + 1)).unwrap();
        assert_eq!(health(&live, stop + 1)["last_error"], "agent_test_crash");
        let ds = decisions(&s.state);
        assert_eq!(ds[0].admission.as_deref(), Some("pending"));
        let (facts, shape, authenticated) = stored_snapshot(&s, 1);
        assert_eq!(facts.as_deref(), Some(r#"{"announced":false,"message_too_long":false,"persistence_change":"no","sensor_problem":"no"}"#));
        assert!(shape.is_some());
        assert_eq!(authenticated, Some(true));
        if fold {
            assert_eq!(ds[1].admission.as_deref(), Some("folded"));
            assert_eq!(stored_snapshot(&s, 2), (None, None, None));
        } else {
            assert_eq!(stored_snapshot(&s, 2).2, Some(true));
        }
    }
}

#[test]
fn pending_facts_clear_only_on_terminal_settlement() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 2, Kind::Fail, 1));
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    live.poll(at(10)).unwrap();
    agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
    live.poll(at(10 + SETTLE)).unwrap();
    let conn = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
    let stored = stored_snapshot(&s, 1);
    assert_eq!(stored.2, Some(true));
    conn.execute("UPDATE agent_decisions SET admission='pending' WHERE record=1", []).unwrap();
    assert_eq!(stored_snapshot(&s, 1), stored);
    // The additive trigger also covers a writer that omits the three new columns.
    conn.execute("UPDATE agent_decisions SET admission='refused' WHERE record=1", []).unwrap();
    assert_eq!(stored_snapshot(&s, 1), (None, None, None));
    assert!(conn.query_row("SELECT body IS NOT NULL FROM agent_decisions WHERE record=1", [], |r| r.get::<_, bool>(0)).unwrap());
    live.poll(at(11 + SETTLE)).unwrap();
    assert_eq!(decisions(&s.state)[1].admission.as_deref(), Some("admitted"));
    assert_eq!(stored_snapshot(&s, 2), (None, None, None));
}

#[test]
#[ignore = "requires an independently built 4493a9da executable via SPUDD_ADMISSION_BASELINE"]
fn older_writer_opens_and_settles_additive_pending_rows() {
    let older = std::env::var_os("SPUDD_ADMISSION_BASELINE").unwrap();
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 1, Kind::Fail, 1));
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    live.poll(at(10)).unwrap();
    agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
    live.poll(at(10 + SETTLE)).unwrap();
    drop(live);
    assert_eq!(stored_snapshot(&s, 1).2, Some(true));

    let config = s.dir.path().join("site.toml");
    fs::write(&config, s.site_text("on", "reorder_seconds=0\n")).unwrap();
    mode(&config, 0o600);
    let run = |args: &[&str]| {
        let out = std::process::Command::new(&older).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        out.stdout
    };
    let state = s.state.to_str().unwrap();
    let read = || run(&["agent-decisions", "--state", state, "--from", "0", "--to", "253402300799"]);
    assert_eq!(agent_decide::parse_decision_line(read().split(|b| *b == b'\n').next().unwrap()).unwrap().admission.as_deref(), Some("pending"));
    // Give rollback exactly one ordinary slot. The old build settles record 1, then writes
    // two distinct pending decisions using its real projector and its own named-column SQL.
    let conn = hot_store(&s);
    let wall = spudd::rehearse::wall_now().unwrap() as f64;
    for n in 0..9 {
        conn.execute("INSERT INTO manager_feed_admissions VALUES(?1,?2,?3)",
            (format!("synthetic-{n}"), agent_decide::INPUT_NAME, wall)).unwrap();
    }
    append(&s.export, &[real_detection_line(2, 2), real_detection_line(3, 3)]);
    run(&["--site", config.to_str().unwrap(), "follow", "--state", state,
        "--source", s.dir.path().join("alerts").to_str().unwrap(), "--polls", "2", "--poll-ms", "100"]);
    assert_eq!(stored_snapshot(&s, 1), (None, None, None));
    let old_rows = decisions(&s.state);
    assert_eq!(old_rows[0].admission.as_deref(), Some("admitted"));
    for record in [2, 3] {
        assert_eq!(old_rows[record as usize - 1].admission.as_deref(), Some("pending"));
        assert_eq!(stored_snapshot(&s, record), (None, None, None));
    }
    assert_eq!(read().split(|b| *b == b'\n').filter(|line| !line.is_empty()).count(), 3);

    // Record 3 retains the body written by the old executable. Null its locator to represent
    // the still older layout, whose additive upgrade left both locator columns NULL.
    let evidence = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
    evidence.execute("UPDATE agent_decisions SET pending_named=NULL,pending_digest=NULL WHERE record=3", []).unwrap();
    conn.execute("DELETE FROM manager_feed_admissions", []).unwrap();
    conn.execute("UPDATE events SET created=?1", [at(10).as_f64()]).unwrap();
    let mut live = s.open(&site, 400);
    assert_eq!(health(&live, 400)["admission"]["pending_legacy"], 2);
    live.poll(at(400)).unwrap();
    assert_eq!(decisions(&s.state).len(), 3);
    assert_eq!(agent_cases(&s.state), 3);
    assert_eq!(unauthenticated_cases(&live, 400), 2);
    let kept: i64 = conn.query_row("SELECT record FROM manager_case_facts", [], |row| row.get(0)).unwrap();
    assert_eq!(kept, 2, "only the legacy case with a verified locator recovered closing facts");
    let count: i64 = conn.query_row("SELECT count(*) FROM manager_case_novelty", [], |row| row.get(0)).unwrap();
    assert_eq!(count, 2, "both cases admitted after rollback kept derived novelty");
}

fn real_detection_line(seq: i64, fixture_line: usize) -> Vec<u8> {
    let text = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl").lines().nth(fixture_line - 1).unwrap();
    let mut event = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let observed_ms = (BASE + seq) * 1000;
    event.as_object_mut().unwrap().insert("observed_ms".into(), observed_ms.into());
    let source = event.get("source").and_then(Value::as_str).unwrap().to_owned();
    let raw = spud_wire::msg::EventRecord {
        source: source.clone(),
        boot_id: None,
        cursor: None,
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: event,
    }.canonical_bytes(16_384).unwrap();
    gateway_listen::export_line(NAMED, 1, seq, &source, &raw).unwrap()
}

fn real_detection_line_at(seq: i64, fixture_line: usize, observed: i64) -> Vec<u8> {
    let text = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl").lines().nth(fixture_line - 1).unwrap();
    let mut event = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let observed_ms = (BASE + observed) * 1000;
    event.as_object_mut().unwrap().insert("observed_ms".into(), observed_ms.into());
    let source = event.get("source").and_then(Value::as_str).unwrap().to_owned();
    let raw = spud_wire::msg::EventRecord {
        source: source.clone(),
        boot_id: None,
        cursor: None,
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body: event,
    }.canonical_bytes(16_384).unwrap();
    gateway_listen::export_line(NAMED, 1, seq, &source, &raw).unwrap()
}

type HotFacts = (String, Option<i64>, Option<i64>, Option<String>, i64);

fn hot_store(s: &Setup) -> spud_store::rusqlite::Connection {
    spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap()
}

fn hot_facts(s: &Setup) -> Vec<HotFacts> {
    let conn = hot_store(s);
    let mut q = conn.prepare(
        "SELECT f.facts,f.record,f.shape,f.playbook,n.new_parts
         FROM manager_case_facts f CROSS JOIN manager_case_novelty n
         WHERE n.case_key=?1 AND f.case_id=?2",
    ).unwrap();
    // Match by the same typed case digest as the novelty writer. The per-case query also
    // verifies that each event has its own facts and novelty rows, even at the same time.
    let mut facts: Vec<_> = queue_bodies(&s.state).iter().filter(|b| b["manager_input"] == agent_decide::INPUT_NAME).map(|b| {
        let id = b["event_id"].as_str().unwrap();
        let hash = spud_proto::digest::sha256_hex(format!("case\n{id}").as_bytes());
        let key = u64::from_str_radix(&hash.as_str()[..16], 16).unwrap() as i64;
        q.query_row((key, id), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).unwrap()
    }).collect();
    facts.sort_by_key(|f: &HotFacts| f.1);
    facts
}

fn unauthenticated_cases(live: &Live<'_>, n: i64) -> u64 {
    live.health(at(n)).unwrap()["actions"]["classes"]["restrict_guest"]["not_proposed_today"]["record_not_authenticated"]
        .as_u64().unwrap_or(0)
}

#[test]
fn pending_facts_match_with_empty_or_evicted_caches() {
    fn run(reopen: bool, tail: bool, no_shape: bool, fold: bool, catalogue_off_at_decide: bool) -> (Vec<HotFacts>, u64) {
        let s = Setup::new();
        let source = if tail { "tail" } else { "journal" };
        append(&s.export, &[
            line_from(NAMED, 1, Kind::Fail, (BASE + 1) * 1000, source),
            line_from(NAMED, 2, Kind::Fail, (BASE + 2) * 1000, source),
        ]);
        let fold_setting = if fold { "fold=true\n" } else { "fold=false\n" };
        let site = s.site_with("on", fold_setting);
        let deciding_site = s.site_with("on", &format!("{fold_setting}[playbooks]\nmode=\"{}\"\n",
            if catalogue_off_at_decide { "off" } else { "shadow" }));
        let mut live = s.open(&deciding_site, 10);
        live.poll(at(10)).unwrap();
        let mut now = 10 + SETTLE;
        if fold {
            live.poll(at(now)).unwrap();
            now += spudd::fold::HOLD_SECONDS + 1;
        }
        agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
        live.poll(at(now)).unwrap();
        assert_eq!(health(&live, now)["last_error"], "agent_test_crash");
        assert_eq!(stored_snapshot(&s, 1).2, Some(!tail));
        let evidence = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
        if no_shape {
            evidence.execute("UPDATE agent_decisions SET pending_shape=NULL WHERE admission='pending'", []).unwrap();
        }
        if reopen || catalogue_off_at_decide {
            // Admit from the snapshot even when the originally retained naming digest no
            // longer matches the retained raw record. The snapshot is the authority.
            evidence.execute("UPDATE agent_records SET digest='unavailable'", []).unwrap();
            drop(live);
            live = s.open(&site, now + 1);
        }
        live.poll(at(now + 1)).unwrap();
        let facts = hot_facts(&s);
        assert_eq!(facts.len(), if fold { 1 } else { 2 });
        assert!(facts.iter().all(|(_, named, shape, details, _)| {
            named.is_some() && shape.is_none() == no_shape
                && details.as_deref() == Some(r#"{"cve":null,"file_change":false,"unit":null}"#)
        }));
        let mut novelty: Vec<_> = facts.iter().map(|f| f.4).collect();
        novelty.sort_unstable();
        assert_eq!(novelty, if fold { vec![2] } else { vec![0, 2] });
        let auth = unauthenticated_cases(&live, now + 1);
        assert_eq!(auth, if tail { facts.len() as u64 } else { 0 });
        (facts, auth)
    }
    for (tail, no_shape, fold) in [(false, false, false), (true, true, false), (false, false, true)] {
        assert_eq!(run(false, tail, no_shape, fold, false), run(true, tail, no_shape, fold, false));
    }
    assert_eq!(run(false, false, false, false, false), run(true, false, false, false, true),
        "admission-time details match even if the catalogue was off during deciding");
}

#[test]
fn legacy_missing_locator_never_authenticates() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 3, Kind::Fail, 1));
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    live.poll(at(10)).unwrap();
    agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
    live.poll(at(10 + SETTLE)).unwrap();
    drop(live);
    let evidence = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
    evidence.execute_batch(
        "UPDATE agent_decisions SET pending_facts=NULL,pending_shape=NULL,pending_authenticated=NULL;
         UPDATE agent_decisions SET pending_named=NULL,pending_digest=NULL WHERE record=1;
         UPDATE agent_decisions SET pending_digest='wrong' WHERE record=2;"
    ).unwrap();

    let mut live = s.open(&site, 40);
    assert_eq!(health(&live, 40)["admission"]["pending_legacy"], 3);
    live.poll(at(40)).unwrap();
    assert_eq!(agent_cases(&s.state), 3);
    assert_eq!(unauthenticated_cases(&live, 40), 3);
    let queue = hot_store(&s);
    let named: i64 = queue.query_row("SELECT record FROM manager_case_facts", [], |r| r.get(0)).unwrap();
    assert_eq!(named, 3);
    let count: i64 = queue.query_row("SELECT count(*) FROM manager_case_novelty", [], |r| r.get(0)).unwrap();
    assert_eq!(count, 3, "derive parts for legacy cases with and without a locator");
}

#[test]
fn malformed_pending_snapshot_holds_after_the_unclear_timeout() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 1, Kind::Fail, 1));
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    live.poll(at(10)).unwrap();
    agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
    live.poll(at(10 + SETTLE)).unwrap();
    let evidence = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
    evidence.execute("UPDATE agent_decisions SET pending_facts='{}' WHERE record=1", []).unwrap();
    for n in [40, 40 + 86400] {
        live.poll(at(n)).unwrap();
        let h = health(&live, n);
        assert_eq!(h["admission"]["integrity_holds"], 1);
        assert_eq!(h["admission"]["pending_legacy"], 0);
        assert_eq!(h["hold_reason"], "agent_admission_snapshot_invalid");
        assert_eq!(agent_cases(&s.state), 0);
        assert_eq!(decisions(&s.state)[0].admission.as_deref(), Some("pending"));
    }
}

#[test]
fn failed_hot_fact_write_rolls_back_case_and_keeps_pending() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 1, Kind::Fail, 1));
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    let queue = hot_store(&s);
    queue.execute_batch(
        "CREATE TRIGGER fail_case_facts BEFORE INSERT ON manager_case_facts
         BEGIN SELECT RAISE(ABORT,'test fault'); END;"
    ).unwrap();
    live.poll(at(10)).unwrap();
    for n in [10 + SETTLE, 40 + 86400] {
        live.poll(at(n)).unwrap();
        assert_eq!(health(&live, n)["hold_reason"], "agent_admission_handoff_store");
        assert_eq!(stored_snapshot(&s, 1).2, Some(true));
        assert_eq!(agent_cases(&s.state), 0);
        let count: i64 = queue.query_row("SELECT count(*) FROM manager_case_novelty", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0);
    }
    queue.execute_batch("DROP TRIGGER fail_case_facts").unwrap();
    live.poll(at(41 + 86400)).unwrap();
    assert_eq!(hot_facts(&s).len(), 1);
    assert_eq!(stored_snapshot(&s, 1), (None, None, None));
}

fn action_days(s: &Setup) -> Vec<(String, i64)> {
    let conn = hot_store(s);
    let mut q = conn.prepare("SELECT name,sum(value) FROM manager_action_days GROUP BY name ORDER BY name").unwrap();
    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
}

// ------------------------------------------------------------------ crash safety

#[test]
fn a_crash_at_each_point_neither_loses_a_case_nor_makes_one_twice() {
    let mut baseline = None;
    for point in [None, Some(CrashPoint::DecideBeforeCommit), Some(CrashPoint::DecideBeforeAdmit), Some(CrashPoint::DecideAfterAdmit)] {
        let s = Setup::new();
        append(&s.export, &[
            line(NAMED, 1, Kind::Fail, (BASE + 1) * 1000),
            line(NAMED, 2, Kind::Quiet, (BASE + 2) * 1000),
            line(NAMED, 3, Kind::Fail, (BASE + 3) * 1000),
        ]);
        let site = s.site("on");
        let mut live = s.open(&site, 10);
        // Read and held for reordering: nothing is decided yet, so nothing can be lost.
        live.poll(at(10)).unwrap();
        assert!(decisions(&s.state).is_empty());
        assert_eq!(health(&live, 10)["event_time"]["held"], 3);
        // The hold runs out: all three are decided in this poll, and it stops at the point.
        if let Some(point) = point {
            agent_feed::arm_crash(point);
        }
        live.poll(at(10 + SETTLE)).unwrap();
        if point.is_some() {
            assert_eq!(health(&live, 10 + SETTLE)["last_error"], "agent_test_crash", "{point:?}");
        }
        drop(live);
        let before = decisions(&s.state).len();
        match point {
            Some(CrashPoint::DecideBeforeCommit) => assert_eq!(before, 0, "nothing committed"),
            _ => assert_eq!(before, 3, "{point:?}"),
        }
        let cases_before = agent_cases(&s.state);
        assert_eq!(cases_before, if point.is_none() { 2 } else { usize::from(point == Some(CrashPoint::DecideAfterAdmit)) }, "{point:?}");
        // Restarted: every record decided once, every case made once.
        let mut live = s.open(&site, 40);
        poll_until_idle(&mut live, 40);
        assert_eq!(outcomes(&s.state), vec![(1, "case".into()), (2, "no_match".into()), (3, "case".into())], "{point:?}");
        assert_eq!(agent_cases(&s.state), 2, "{point:?}");
        let admissions: Vec<Option<String>> =
            decisions(&s.state).into_iter().filter(|d| d.outcome == "case").map(|d| d.admission).collect();
        let expected_first = if point == Some(CrashPoint::DecideAfterAdmit) { "duplicate" } else { "admitted" };
        assert_eq!(admissions, vec![Some(expected_first.to_owned()), Some("admitted".to_owned())], "{point:?}");
        assert_eq!(health(&live, 40 + SETTLE)["admission"]["pending"], 0);
        // The backup's own check agrees with the store after every crash.
        let actual = (hot_facts(&s), action_days(&s));
        if point.is_none() {
            assert!(!actual.0.is_empty() && !actual.1.is_empty());
            baseline = Some(actual);
        } else {
            assert_eq!(Some(&actual), baseline.as_ref(), "{point:?}");
        }
        let report = backup_live(&s.state, &s.dir.path().join("b"), &BackupOptions::new(BASE + 100)).unwrap();
        verify_snapshot(&report.snapshot, true).unwrap();
    }
}

/// The same crashes with folding on: the two failed logins of one connection (one process id)
/// are one case, made when their episode's hold runs out. After a crash at each point every
/// record is decided once, the case is made once, and the second record's row says `folded`.
#[test]
fn with_folding_a_crash_at_each_point_neither_loses_the_case_nor_makes_it_twice() {
    let mut baseline = None;
    for point in [None, Some(CrashPoint::DecideBeforeCommit), Some(CrashPoint::DecideBeforeAdmit), Some(CrashPoint::DecideAfterAdmit)] {
        let s = Setup::new();
        append(&s.export, &[
            line(NAMED, 1, Kind::Fail, (BASE + 1) * 1000),
            line(NAMED, 2, Kind::Quiet, (BASE + 2) * 1000),
            line(NAMED, 3, Kind::Fail, (BASE + 3) * 1000),
        ]);
        let site = s.site_with("on", "fold=true\n");
        let mut live = s.open(&site, 10);
        live.poll(at(10)).unwrap();
        if let Some(point) = point {
            agent_feed::arm_crash(point);
        }
        // Poll until the stop or, for the control, until the fold is admitted.
        let mut t = 10 + SETTLE;
        loop {
            live.poll(at(t)).unwrap();
            if health(&live, t)["last_error"] == "agent_test_crash" || (point.is_none() && agent_cases(&s.state) == 1) {
                break;
            }
            t += 10;
            assert!(t < 10 + SETTLE + 400, "{point:?}: {}", health(&live, t));
        }
        drop(live);
        let mut live = s.open(&site, t + 10);
        poll_until_idle(&mut live, t + 10);
        poll_until_idle(&mut live, t + 10 + spudd::fold::HOLD_SECONDS + 1);
        assert_eq!(outcomes(&s.state), vec![(1, "case".into()), (2, "no_match".into()), (3, "case".into())], "{point:?}");
        assert_eq!(agent_cases(&s.state), 1, "{point:?}");
        let admissions: Vec<Option<String>> =
            decisions(&s.state).into_iter().filter(|d| d.outcome == "case").map(|d| d.admission).collect();
        let first = if point == Some(CrashPoint::DecideAfterAdmit) { "duplicate" } else { "admitted" };
        assert_eq!(admissions, vec![Some(first.to_owned()), Some("folded".to_owned())], "{point:?}");
        let h = health(&live, t + 200);
        assert_eq!(h["admission"]["pending"], 0);
        assert_eq!(h["fold"]["open_episodes"], 0, "{h}");
        let actual = (hot_facts(&s), action_days(&s));
        if point.is_none() {
            assert!(!actual.0.is_empty() && !actual.1.is_empty());
            baseline = Some(actual);
        } else {
            assert_eq!(Some(&actual), baseline.as_ref(), "{point:?}");
        }
        let report = backup_live(&s.state, &s.dir.path().join("b"), &BackupOptions::new(BASE + 1000)).unwrap();
        verify_snapshot(&report.snapshot, true).unwrap();
    }
}

#[test]
fn urgent_ahead_replays_at_each_decider_crash_point() {
    let mut baseline = None;
    for point in [None, Some(CrashPoint::DecideBeforeCommit), Some(CrashPoint::DecideBeforeAdmit), Some(CrashPoint::DecideAfterAdmit)] {
        let s = Setup::new();
        let site = s.site_with("on", "reorder_seconds=0\n");
        let t = 6100;
        let first: Vec<_> = (1..=10).map(|n| line(NAMED, n, Kind::Fail, (BASE + n * 400) * 1000)).collect();
        append(&s.export, &first);
        let mut live = s.open(&site, t);
        live.poll(at(t)).unwrap();
        assert_eq!(agent_cases(&s.state), 10);
        let held: Vec<_> = (11..=17).map(|n| line(NAMED, n, Kind::Fail, (BASE + 5000 + n) * 1000)).collect();
        append(&s.export, &held);
        live.poll(at(t + 1)).unwrap();
        assert_eq!(health(&live, t + 1)["admission"]["pending"], 7);
        live.close(at(t + 1)).unwrap();
        let mut live = s.open(&site, t + 2);
        append(&s.export, &[line(NAMED, 18, Kind::Fail, (BASE + 5018) * 1000)]);
        if let Some(point) = point {
            // The blocked ordinary head is tried twice: before producing the high decision, and
            // again just before the urgent-ahead scan. Neither attempt reaches the after hook.
            agent_feed::arm_crash_after(point, if point == CrashPoint::DecideBeforeAdmit { 2 } else { 0 });
        }
        live.poll(at(t + 2)).unwrap();
        let before = decisions(&s.state);
        if let Some(point) = point {
            assert_eq!(health(&live, t + 2)["last_error"], "agent_test_crash");
            if point == CrashPoint::DecideBeforeCommit {
                assert_eq!(before.len(), 17);
            } else {
                assert_eq!(before[17].admission.as_deref(), Some("pending"));
                assert_eq!(stored_snapshot(&s, 18).2, Some(true));
            }
        }
        assert_eq!(agent_cases(&s.state), 10 + usize::from(point.is_none() || point == Some(CrashPoint::DecideAfterAdmit)));
        drop(live);
        let mut live = s.open(&site, t + 3);
        live.poll(at(t + 3)).unwrap();
        assert_eq!(agent_cases(&s.state), 11);
        assert_eq!(decisions(&s.state)[10].admission.as_deref(), Some("pending"));
        let high = &decisions(&s.state)[17];
        assert_eq!(high.rule_id, Some(5763));
        let expected = if point == Some(CrashPoint::DecideAfterAdmit) { "duplicate" } else { "admitted" };
        assert_eq!(high.admission.as_deref(), Some(expected));
        assert_eq!(stored_snapshot(&s, 18), (None, None, None));
        let got = (hot_facts(&s), action_days(&s));
        if point.is_none() {
            baseline = Some(got);
        } else {
            assert_eq!(Some(&got), baseline.as_ref(), "{point:?}");
        }
    }
}

#[test]
fn waiting_at_256_keeps_snapshots_and_holds_the_next_record() {
    let s = Setup::new();
    let site = s.site_with("on", "reorder_seconds=0\n");
    let end = 10 + 256;
    let batch: Vec<_> = (1..=end).map(|n| line(NAMED, n, Kind::Fail, (BASE + n * 400) * 1000)).collect();
    append(&s.export, &batch);
    let t = end * 400 + 1;
    let mut live = s.open(&site, t);
    for _ in 0..5 {
        live.poll(at(t)).unwrap();
    }
    let a = health(&live, t)["admission"].clone();
    assert_eq!(a["admitted"], 10);
    assert_eq!(a["pending"], 256);
    assert_eq!(a["pending_snapshots"], 256);
    assert_eq!(stored_snapshot(&s, 11).2, Some(true));
    drop(live);

    append(&s.export, &[line(NAMED, end + 1, Kind::Quiet, (BASE + t + 1) * 1000)]);
    let mut live = s.open(&site, t + 1);
    live.poll(at(t + 1)).unwrap();
    assert_eq!(decisions(&s.state).len(), end as usize);
    assert_eq!(health(&live, t + 1)["admission"], a);
    live.poll(at(t + 301)).unwrap();
    let h = health(&live, t + 301);
    assert_eq!((h["admission"]["admitted"].as_u64(), h["admission"]["pending_snapshots"].as_u64()), (Some(20), Some(246)));
    assert_eq!(decisions(&s.state).len(), end as usize + 1, "the producer resumes below the existing threshold");
    assert_eq!(stored_snapshot(&s, 11), (None, None, None));
    assert_eq!(hot_facts(&s).len(), 20);
}

fn make_waiting(s: &Setup, site: &SiteConfig, pending: i64) -> (i64, i64) {
    let end = 10 + pending;
    let batch: Vec<_> = (1..=end).map(|n| line(NAMED, n, Kind::Fail, (BASE + n * 400) * 1000)).collect();
    append(&s.export, &batch);
    let t = end * 400 + 1;
    let mut live = s.open(site, t);
    for _ in 0..(end as usize).div_ceil(agent_decide::DECIDE_PER_POLL) {
        live.poll(at(t)).unwrap();
    }
    let h = health(&live, t);
    assert_eq!(h["position"], end, "{h}");
    assert_eq!(h["admission"]["pending"], pending, "{h}");
    assert_eq!(h["admission"]["admitted"], 10);
    (end, t)
}

const SMALL_EVIDENCE: &str = "reorder_seconds=0\nmax_bytes=67108864\n";

#[test]
fn a_small_evidence_limit_stops_extra_deciding_until_the_window_reopens() {
    for (setting, extra_pending) in [("", 0), ("waiting_cases_max=4096\n", 1)] {
        let s = Setup::new();
        let roomy = s.site_with("on", &format!("reorder_seconds=0\n{setting}"));
        let (end, t) = make_waiting(&s, &roomy, 256);
        append(&s.export, &[line(NAMED, end + 1, Kind::Fail, (BASE + t + 1) * 1000)]);
        {
            let mut live = s.open(&roomy, t + 1);
            live.poll(at(t + 1)).unwrap();
            assert_eq!(health(&live, t + 1)["admission"]["pending"], 256 + extra_pending);
        }

        let small = s.site_with("on", &format!("{SMALL_EVIDENCE}{setting}"));
        let mut live = s.open(&small, t + 2);
        append(&s.export, &lines(NAMED, end + 2, end + 4, Kind::Quiet, t + 2));
        for stopped in 1..=2 {
            let now = t + 4 + stopped;
            live.poll(at(now)).unwrap();
            let h = live.health(at(now)).unwrap();
            let cases = &h["agent_cases"];
            assert_eq!(cases["admission"]["pending"], 256 + extra_pending);
            assert_eq!(cases["position"], end + extra_pending);
            assert_eq!(cases["undecided"], 4 - extra_pending);
            assert_eq!(cases["hold_reason"], "feed_window_limit");
            assert!(cases["last_error"].is_null(), "{cases}");
            let store = &h["feeds"]["agents"]["store"];
            let used = store["bytes"].as_u64().unwrap();
            let limit = store["max_bytes"].as_u64().unwrap();
            assert!(used < limit && used + 64 * 1024 * 1024 > limit, "{store}");
            let waiting = &h["input_waiting"]["agents"];
            if extra_pending == 0 {
                assert!(waiting.get("polls_stopped_for_evidence_room").is_none(), "{waiting}");
            } else {
                assert_eq!(waiting["polls_stopped_for_evidence_room"], stopped, "{waiting}");
            }
        }

        live.poll(at(t + 301)).unwrap();
        let h = health(&live, t + 301);
        assert_eq!(h["position"], end + 4);
        assert_eq!(h["undecided"], 0);
        assert_eq!(h["admission"]["admitted"], 20);
        assert!(h["last_error"].is_null(), "{h}");
        let found = decisions(&s.state);
        assert_eq!(found.iter().map(|d| d.record).collect::<Vec<_>>(), (1..=end + 4).collect::<Vec<_>>());
        assert!(found[..20].iter().all(|d| d.admission.as_deref() == Some("admitted")));
        assert_eq!(found[20].admission.as_deref(), Some("pending"));
        assert_eq!(stored_snapshot(&s, 11), (None, None, None));
    }
}

#[test]
fn configured_waiting_threshold_survives_restart_and_resumes_in_order() {
    let s = Setup::new();
    let site = s.site_with("on", "reorder_seconds=0\nwaiting_cases_max=320\n");
    let (end, t) = make_waiting(&s, &site, 319);
    let mut live = s.open(&site, t + 1);

    append(&s.export, &[line(NAMED, end + 1, Kind::Fail, (BASE + t + 1) * 1000)]);
    live.poll(at(t + 1)).unwrap();
    let full = live.health(at(t + 1)).unwrap();
    assert_eq!(full["agent_cases"]["position"], end + 1);
    assert_eq!(full["agent_cases"]["admission"]["pending"], 320);
    assert_eq!(full["input_waiting"]["agents"]["decides_while_waiting_up_to"], 320);

    append(&s.export, &lines(NAMED, end + 2, end + 4, Kind::Quiet, t + 2));
    live.poll(at(t + 4)).unwrap();
    let held = health(&live, t + 4);
    assert_eq!(held["hold_reason"], "feed_window_limit");
    assert_eq!(held["position"], end + 1);
    assert_eq!(held["undecided"], 3);
    assert_eq!(held["admission"]["pending"], 320);

    live.poll(at(t + 301)).unwrap();
    let resumed = health(&live, t + 301);
    assert_eq!(resumed["position"], end + 4);
    assert_eq!(resumed["admission"]["pending"], 310);
    let found = decisions(&s.state);
    assert_eq!(found.iter().map(|d| d.record).collect::<Vec<_>>(), (1..=end + 4).collect::<Vec<_>>());
    assert!(found[..20].iter().all(|d| d.admission.as_deref() == Some("admitted")));
    assert_eq!(found[20].admission.as_deref(), Some("pending"));
}

#[test]
fn configured_waiting_threshold_lets_a_high_case_pass_a_thousand_waiting_cases() {
    let s = Setup::new();
    let site = s.site_with("on", "reorder_seconds=0\nwaiting_cases_max=4096\n");
    let (end, t) = make_waiting(&s, &site, 1000);
    let phone = Phone::default();
    let mut live = s.open(&site, t + 1).with_publication_transport(Box::new(phone.clone()));

    append(&s.export, &lines(NAMED, end + 1, end + 8, Kind::Fail, t + 1));
    live.poll(at(t + 9)).unwrap();
    let found = decisions(&s.state);
    assert_eq!(found.len(), (end + 8) as usize);
    assert!(found[10..end as usize].iter().all(|d| d.admission.as_deref() == Some("pending")));
    let high = found.last().unwrap();
    assert_eq!(high.record, end + 8);
    assert_eq!(high.rule_id, Some(5763));
    assert_eq!(high.admission.as_deref(), Some("admitted"));
    assert_eq!(agent_cases(&s.state), 11);
    assert_eq!(live.health(at(t + 9)).unwrap()["input_waiting"]["agents"]["urgent_ahead_admitted"], 1);
    assert_eq!(rows(&live), [("high".into(), "pending".into(), 0)]);
    live.upkeep(at(t + 9)).unwrap();
    assert_eq!(phone.0.borrow().len(), 1);
    assert_eq!(live.health(at(t + 9)).unwrap()["notifications"]["sent"], 1);
}

#[test]
#[ignore = "requires the a468aef6 rollback executable via SPUDD_ADMISSION_BASELINE"]
fn older_writer_holds_deciding_until_the_waiting_backlog_drains() {
    let older = std::env::var_os("SPUDD_ADMISSION_BASELINE").unwrap();
    let s = Setup::new();
    let site = s.site_with("on", "reorder_seconds=0\nwaiting_cases_max=4096\n");
    let (end, _) = make_waiting(&s, &site, 270);
    let config = s.dir.path().join("site.toml");
    let configured = s.site_text("on", "reorder_seconds=0\nwaiting_cases_max=4096\n");
    let rollback = s.site_text("on", "reorder_seconds=0\n");
    let follow = |config_text: &str| {
        fs::write(&config, config_text).unwrap();
        mode(&config, 0o600);
        std::process::Command::new(&older).args([
            "--site", config.to_str().unwrap(), "follow", "--state", s.state.to_str().unwrap(),
            "--source", s.dir.path().join("alerts").to_str().unwrap(), "--polls", "1", "--poll-ms", "100",
        ]).output().unwrap()
    };
    let queue = hot_store(&s);
    let wall = spudd::rehearse::wall_now().unwrap() as f64;
    let advance_window = || {
        queue.execute("DELETE FROM manager_feed_admissions", []).unwrap();
        // The window counts hot events as well as ledger entries. The fixture's
        // synthetic manager clock and the older executable's wall clock differ.
        queue.execute("UPDATE events SET created=?1", [wall - 301.0]).unwrap();
    };
    advance_window();
    for n in 0..9 {
        queue.execute("INSERT INTO manager_feed_admissions VALUES(?1,?2,?3)",
            (format!("synthetic-{n}"), agent_decide::INPUT_NAME, wall)).unwrap();
    }
    append(&s.export, &[real_detection_line(end+1, 2)]);
    let bad = follow(&configured);
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("site_config_parse"), "{stderr}");
    assert_eq!(decisions(&s.state).len(), end as usize);
    assert_eq!(stored_snapshot(&s, 11).2, Some(true));

    let ran = follow(&rollback);
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
    let held = decisions(&s.state);
    assert_eq!(held.len(), end as usize);
    assert_eq!(held[10].admission.as_deref(), Some("admitted"));
    assert_eq!(stored_snapshot(&s, 11), (None, None, None));
    assert_eq!(held.iter().filter(|d| d.admission.as_deref() == Some("pending")).count(), 269);

    for _ in 0..2 {
        advance_window();
        let ran = follow(&rollback);
        assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
    }
    let resumed = decisions(&s.state);
    assert_eq!(resumed.len(), (end+1) as usize);
    assert_eq!(resumed.last().unwrap().record, end+1);
}

fn pad_pending_to_maximum(s: &Setup) {
    let evidence = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
    assert_eq!(evidence.execute(
        "UPDATE agent_decisions SET body=cast(body || printf('%*s', ?1-length(body), '') AS BLOB)
         WHERE admission='pending'", [spud_proto::strict::Limits::EVENT.max_bytes as i64],
    ).unwrap(), 255);
}

/// Give the two CLI processes deterministic clocks and the same unavailable executable
/// fingerprint. The health file can then be compared in full without normalizing any fields.
fn differential_environment(dir: &Path) -> PathBuf {
    let source = dir.join("clock.c");
    let library = dir.join("clock.so");
    fs::write(&source, r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int clock_gettime(clockid_t clock, struct timespec *out) {
    if (clock == CLOCK_REALTIME) {
        out->tv_sec = strtoll(getenv("SPUDD_FIXTURE_TIME"), NULL, 10);
        out->tv_nsec = 0;
        return 0;
    }
    if (clock == CLOCK_MONOTONIC) {
        static _Atomic unsigned long ticks;
        unsigned long tick = atomic_fetch_add_explicit(&ticks, 1, memory_order_relaxed);
        out->tv_sec = 1000 + tick / 100;
        out->tv_nsec = (tick % 100) * 10000000;
        return 0;
    }
    int (*next)(clockid_t, struct timespec *) = dlsym(RTLD_NEXT, "clock_gettime");
    return next(clock, out);
}

int open64(const char *path, int flags, ...) {
    if (strcmp(path, "/proc/self/exe") == 0) {
        errno = ENOENT;
        return -1;
    }
    int (*next)(const char *, int, ...) = dlsym(RTLD_NEXT, "open64");
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode_t mode = va_arg(args, mode_t);
        va_end(args);
        return next(path, flags, mode);
    }
    return next(path, flags);
}
"#).unwrap();
    let status = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-o"]).arg(&library).arg(&source).arg("-ldl")
        .status().unwrap();
    assert!(status.success());
    library
}

fn differential_rows(conn: &spud_store::rusqlite::Connection, query: &str)
    -> Vec<Vec<spud_store::rusqlite::types::Value>>
{
    let mut statement = conn.prepare(query).unwrap();
    let columns = statement.column_count();
    statement.query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
        .unwrap().collect::<std::result::Result<_, _>>().unwrap()
}

#[test]
#[ignore = "requires SPUDD_ADMISSION_BASELINE, the current Cargo executable and a system C compiler"]
fn waiting_default_and_256_match_the_older_executable() {
    let older = PathBuf::from(std::env::var_os("SPUDD_ADMISSION_BASELINE").unwrap());
    let newer = PathBuf::from(env!("CARGO_BIN_EXE_spudd"));
    let scratch = privdir();
    let environment = differential_environment(scratch.path());

    for scenario in ["urgent", "maximum", "dense", "held", "fold_close", "hot_room", "small_evidence"] {
        let old = Setup::new();
        let seed = Setup::new();
        let extra = match scenario {
            "held" => "",
            "small_evidence" => SMALL_EVIDENCE,
            "fold_close" => "fold=true\nreorder_seconds=0\n",
            _ => "reorder_seconds=0\n",
        };
        let seed_site = seed.site_with("on", extra);
        let (end, t) = match scenario {
            "held" => {
                drop(seed.open(&seed_site, 10));
                (0, 10)
            }
            "small_evidence" => {
                let (end, t) = make_waiting(&seed, &seed_site, 256);
                (end, t + 1)
            }
            "hot_room" => {
                let (end, t) = make_waiting(&seed, &seed_site, 1);
                (end, t+301)
            }
            "fold_close" => {
                append(&seed.export, &[real_detection_line(1, 4)]);
                let mut live = Live::open(
                    seed.options(&seed.state, 256), &seed_site, seed_site.collector_id(), at(10),
                ).unwrap();
                live.poll(at(10)).unwrap();
                assert_eq!(health(&live, 10)["fold"]["open_episodes"], 1);
                (1, 11)
            }
            _ => {
                let (end, t) = make_waiting(&seed, &seed_site, 255);
                if scenario == "maximum" {
                    pad_pending_to_maximum(&seed);
                }
                (end, t+1)
            }
        };

        // Hold simulated publication for this instant so the outbox row is compared before
        // upkeep claims it with a random notification batch ID.
        if scenario == "urgent" {
            hot_store(&seed).execute(
                "INSERT INTO notification_attempts(event_id,attempted) VALUES('prior-attempt',?1)",
                [at(t).as_f64()],
            ).unwrap();
        }
        if scenario == "hot_room" {
            hot_store(&seed).execute(
                "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<?2)
                 INSERT INTO events(id,body,body_digest,priority,created,updated,state)
                 SELECT 'fixture-'||n,'{}','fixture',0,?1,?1,'done' FROM ids",
                (at(t).as_f64(), spudd::runtime::LIVE_MAX_EVENTS - spudd::live::DEFAULT_HEADROOM_EVENTS - 10),
            ).unwrap();
        }
        let input = match scenario {
            "urgent" => vec![
                real_detection_line_at(end+1, 2, t-1),
                real_detection_line_at(end+2, 11, t-299),
            ],
            "maximum" => vec![real_detection_line_at(end+1, 2, t)],
            "small_evidence" => (end + 1..=end + 4).map(|n| real_detection_line_at(n, 2, t)).collect(),
            "dense" => (end+1..=end+70).map(|n| real_detection_line_at(n, 1, t - (n-end))).collect(),
            // One unmapped decision plus 255 held candidates in the first four polls.
            // The fifth poll has 64 new rows waiting behind the held records.
            "held" => std::iter::once(line(STRANGER, 1, Kind::Quiet, (BASE+t)*1000))
                .chain((1..=319).map(|n| real_detection_line_at(n, 4, t))).collect(),
            "fold_close" => vec![],
            "hot_room" => vec![real_detection_line_at(end+1, 2, t)],
            _ => unreachable!(),
        };
        append(&seed.export, &input);

        // Put the state creation marker on the fixture's current day, so neither process
        // starts unrelated asynchronous brief catch-up for days before this fixture began.
        fs::OpenOptions::new().write(true).open(seed.state.join("SHADOW-LIVE")).unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs((BASE+t) as u64))
            .unwrap();

        // Use identical paths in written health and restore the acknowledgement between runs.
        let config = seed.dir.path().join("site.toml");
        let ack_before = seed.ack.exists().then(|| fs::read(&seed.ack).unwrap());
        let state = seed.dir.path().join("shadow-manager-comparison");
        let run = |setup: &Setup, bin: &Path, settings: &str| {
            fs::write(&config, seed.site_text("on", settings)).unwrap();
            mode(&config, 0o600);
            mkdir(&state, 0o700);
            let status = std::process::Command::new("cp").arg("-a")
                .arg(seed.state.join(".")).arg(&state).status().unwrap();
            assert!(status.success());
            let polls = match scenario { "held" => "5", "dense" => "2", _ => "1" };
            let output = std::process::Command::new(bin)
                .env("LD_PRELOAD", &environment).env("SPUDD_FIXTURE_TIME", (BASE+t).to_string())
                .args(["--site"]).arg(&config).arg("follow")
                .arg("--state").arg(&state)
                .arg("--source").arg(seed.dir.path().join("alerts"))
                .args(["--polls", polls, "--poll-ms", "100"]).output().unwrap();
            assert!(output.status.success(), "{scenario}: {}", String::from_utf8_lossy(&output.stderr));
            let bytes = fs::read(spudd::live::health_path(&state)).unwrap();
            fs::remove_dir(&setup.state).unwrap();
            fs::rename(&state, &setup.state).unwrap();
            if let Some(ack) = &ack_before {
                fs::write(&seed.ack, ack).unwrap();
            } else if seed.ack.exists() {
                fs::remove_file(&seed.ack).unwrap();
            }
            bytes
        };

        let baseline_bytes = run(&old, &older, extra);
        let baseline: serde_json::Value = serde_json::from_slice(&baseline_bytes).unwrap();
        for setting in ["", "waiting_cases_max=256\n"] {
            let new = Setup::new();
            let revised_bytes = run(&new, &newer, &format!("{extra}{setting}"));
            for (file, query) in [
                (agent_feed::EVIDENCE_DB, "SELECT * FROM agent_decisions ORDER BY record"),
                (agent_feed::EVIDENCE_DB, "SELECT position FROM agent_decide_state"),
                (agent_feed::EVIDENCE_DB, "SELECT type,name,sql FROM sqlite_schema WHERE tbl_name='agent_decisions' ORDER BY name"),
                ("shadow-queue.sqlite", "SELECT * FROM manager_feed_admissions ORDER BY id"),
                ("shadow-queue.sqlite", "SELECT * FROM manager_feed_urgent ORDER BY id"),
                ("shadow-queue.sqlite", "SELECT * FROM events ORDER BY id"),
                ("shadow-queue.sqlite", "SELECT * FROM notifications ORDER BY event_id"),
            ] {
                let open = |s: &Setup| spud_store::rusqlite::Connection::open(s.state.join(file)).unwrap();
                let a = differential_rows(&open(&old), query);
                let b = differential_rows(&open(&new), query);
                assert_eq!(a.len(), b.len(), "{scenario} ({setting:?}): {query}");
                for (idx, (a, b)) in a.iter().zip(&b).enumerate() {
                    assert!(a == b, "{scenario} ({setting:?}): {query}, row {idx} differs");
                }
            }
            let revised: serde_json::Value = serde_json::from_slice(&revised_bytes).unwrap();
            assert_eq!(revised["agent_cases"], baseline["agent_cases"], "{scenario} ({setting:?}): agent_cases");
            if baseline_bytes != revised_bytes {
                for (field, expected) in baseline.as_object().unwrap() {
                    assert_eq!(revised.get(field), Some(expected), "{scenario} ({setting:?}): health {field}");
                }
                panic!("{scenario} ({setting:?}): full health differs");
            }
        }
        let baseline = &baseline["agent_cases"];
        match scenario {
            "urgent" => {
                assert_eq!(baseline["position"], end+2);
                assert_eq!(baseline["admission"]["admitted"], 11);
                let queue = hot_store(&old);
                let state: String = queue.query_row(
                    "SELECT state FROM notifications WHERE severity='high'", [], |r| r.get(0),
                ).unwrap();
                assert_eq!(state, "pending");
            }
            "maximum" => assert_eq!(baseline["admission"]["pending"], 256),
            "small_evidence" => {
                assert_eq!(baseline["admission"]["pending"], 256);
                assert_eq!(baseline["position"], end);
                assert_eq!(baseline["undecided"], 4);
                assert_eq!(baseline["hold_reason"], "feed_window_limit");
                assert!(baseline["last_error"].is_null());
            }
            "dense" => {
                assert_eq!(baseline["position"], end+64);
                assert_eq!(baseline["admission"]["pending"], 319);
            }
            "held" => {
                assert_eq!(baseline["event_time"]["held"], 319);
                assert_eq!(baseline["event_time"]["read_through"], 320);
                assert_eq!(baseline["admission"]["pending"], 0);
            }
            "fold_close" => {
                assert_eq!(baseline["fold"]["open_episodes"], 0);
                assert_eq!(decisions(&old.state)[0].admission.as_deref(), Some("admitted"));
            }
            "hot_room" => {
                assert_eq!(baseline["hold_reason"], "queue_capacity_no_events_accepted");
                assert_eq!(baseline["position"], end);
                assert_eq!(baseline["admission"]["pending"], 1);
                assert_eq!(decisions(&old.state).len(), end as usize);
                let refusals: i64 = hot_store(&old).query_row(
                    "SELECT value FROM counters WHERE name='overflow_batches'", [], |row| row.get(0),
                ).unwrap();
                assert!(refusals > 0, "admission attempted the pending head and the hot queue refused it");
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn closing_a_fold_saves_the_naming_member_and_high_singletons_save_their_own_facts() {
    let s = Setup::new();
    // The session opens before the accepted login names the episode. The level-10 audit event
    // is a case of its own immediately, regardless of the settling hold on the session.
    append(&s.export, &[real_detection_line(1, 4), real_detection_line(2, 1), real_detection_line(3, 11)]);
    let site = s.site_with("on", "fold=true\nreorder_seconds=0\n");
    let mut live = Live::open(s.options(&s.state, 256), &site, site.collector_id(), at(10)).unwrap();
    agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
    live.poll(at(10)).unwrap();
    let rows = decisions(&s.state);
    assert_eq!(rows[0].admission.as_deref(), Some("open"));
    assert_eq!(rows[1].admission.as_deref(), Some("folded"));
    assert_eq!(rows[2].admission.as_deref(), Some("pending"));
    assert_eq!(stored_snapshot(&s, 3).2, Some(true));
    live.poll(at(11)).unwrap();
    assert_eq!(hot_facts(&s)[0].1, Some(3));

    agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
    live.close(at(12)).unwrap();
    assert_eq!(decisions(&s.state)[0].admission.as_deref(), Some("pending"));
    let evidence = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
    let named: i64 = evidence.query_row("SELECT pending_named FROM agent_decisions WHERE record=1", [], |row| row.get(0)).unwrap();
    assert_eq!(named, 2);
    let before = stored_snapshot(&s, 1);
    assert_eq!(before.2, Some(true));
    // Model ageing of the separate naming record while the opener is pending.
    assert_eq!(evidence.execute("DELETE FROM agent_records WHERE id=?1", [named]).unwrap(), 1);
    let mut live = s.open(&site, 13);
    live.poll(at(13)).unwrap();
    let kept = hot_facts(&s);
    assert_eq!(kept.len(), 2);
    assert_eq!((Some(kept[0].0.clone()), kept[0].1, kept[0].2), (before.0, Some(named), before.1));
    assert_eq!(unauthenticated_cases(&live, 13), 0);
}

#[test]
fn a_forced_fold_writes_its_snapshot_with_the_pending_opener() {
    fn project_distinct_login(asset: &Asset<'_>, event: &Value) -> Result<Projection, Rejected> {
        let Projection::Candidate(mut projected) = project(asset, event)? else { unreachable!() };
        let record = event.get("observed_ms").and_then(Value::as_i64).unwrap() / 1000 - BASE;
        let address = std::net::Ipv4Addr::new(192, 0, 2, u8::try_from(record).unwrap()).to_string();
        let text = projected.get("full_log").and_then(Value::as_str).unwrap()
            .replace("192.0.2.10", &address)
            .replace("sshd[123]", &format!("sshd[{record}]"));
        projected.insert("full_log".into(), text.into());
        let data = projected.get_mut("data").and_then(Value::as_object_mut).unwrap();
        data.insert("srcip".into(), address.into());
        Ok(Projection::Candidate(projected))
    }

    let s = Setup::new();
    let site = s.site_with("on", "fold=true\nreorder_seconds=0\n");
    let cap = spudd::fold::MAX_OPEN_PER_MACHINE as i64;
    let batch: Vec<_> = (1..=cap).map(|n| fail_as(NAMED, n, (BASE + n) * 1000, &format!("synthetic-{n}"))).collect();
    append(&s.export, &batch);
    let t = cap + 2;
    let mut live = s.open(&site, t).with_agent_projector(project_distinct_login);
    live.poll(at(t)).unwrap();
    assert_eq!(health(&live, t)["fold"]["open_episodes"], cap);
    assert_eq!(stored_snapshot(&s, 1), (None, None, None));
    append(&s.export, &[fail_as(NAMED, cap + 1, (BASE + cap + 1) * 1000, "synthetic-extra")]);
    agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
    live.poll(at(t + 1)).unwrap();
    assert_eq!(health(&live, t + 1)["last_error"], "agent_test_crash");
    assert_eq!(decisions(&s.state)[0].admission.as_deref(), Some("pending"));
    assert_eq!(stored_snapshot(&s, 1).2, Some(true));
    let fold = health(&live, t + 1)["fold"].clone();
    assert_eq!(fold["open_episodes"], cap);
    assert_eq!(fold["since_start"]["forced_closes"], 1);
    drop(live);
    let mut live = s.open(&site, t + 2);
    live.poll(at(t + 2)).unwrap();
    assert_eq!(hot_facts(&s)[0].1, Some(1));
}

#[test]
fn receipt_retry_keeps_pending_facts_until_replay_settles() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 1, Kind::Fail, 1));
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    let queue = hot_store(&s);
    queue.execute_batch(
        "CREATE TRIGGER fail_receipt BEFORE INSERT ON manager_replay_sources
         BEGIN SELECT RAISE(ABORT,'test receipt fault'); END;"
    ).unwrap();
    live.poll(at(10)).unwrap();
    live.poll(at(10 + SETTLE)).unwrap();
    assert_eq!(agent_cases(&s.state), 1, "the hot case committed before the receipt");
    let before = (hot_facts(&s), action_days(&s));
    let snapshot = stored_snapshot(&s, 1);
    assert_eq!(snapshot.2, Some(true));
    assert_eq!(decisions(&s.state)[0].admission.as_deref(), Some("pending"));
    drop(live);
    let mut live = s.open(&site, 40);
    live.poll(at(40)).unwrap();
    assert_eq!(stored_snapshot(&s, 1), snapshot);
    queue.execute_batch("DROP TRIGGER fail_receipt").unwrap();
    live.poll(at(41)).unwrap();
    assert_eq!(decisions(&s.state)[0].admission.as_deref(), Some("duplicate"));
    assert_eq!(stored_snapshot(&s, 1), (None, None, None));
    assert_eq!((hot_facts(&s), action_days(&s)), before);
    let receipts: i64 = queue.query_row("SELECT count(*) FROM manager_replay_sources", [], |r| r.get(0)).unwrap();
    assert_eq!(receipts, 1);
}

#[test]
fn a_crash_after_the_closing_step_and_before_the_batch_commits_records_nothing_twice() {
    let s = Setup::new();
    append(&s.export, &[line(NAMED, 1, Kind::Fail, (BASE + 1) * 1000), line(NAMED, 2, Kind::Fail, (BASE + 2) * 1000)]);
    let site = s.site("shadow");
    let mut live = s.open(&site, 10);
    live.poll(at(10)).unwrap();
    // Released: the closing step decides both would-be cases in the queue, then the batch's
    // own commit stops.
    agent_feed::arm_crash(CrashPoint::DecideBeforeCommit);
    live.poll(at(10 + SETTLE)).unwrap();
    let closing = live.health(at(10 + SETTLE)).unwrap()["closing"].clone();
    assert_eq!(closing["decided_today"], 2);
    assert_eq!((closing["first_appearances_today"].as_u64(), closing["first_seen"]["pairs"].as_u64()), (Some(1), Some(1)));
    assert!(decisions(&s.state).is_empty());
    drop(live);
    // Restarted: the two records are decided again, once each; the first appearance and its
    // pair are not recorded twice. Only the day's decided count shows the repeat (documented).
    let mut live = s.open(&site, 40);
    poll_until_idle(&mut live, 40);
    assert_eq!(outcomes(&s.state), vec![(1, "would_be_case".to_owned()), (2, "would_be_case".to_owned())]);
    let closing = live.health(at(40 + SETTLE)).unwrap()["closing"].clone();
    assert_eq!((closing["first_appearances_today"].as_u64(), closing["first_seen"]["pairs"].as_u64()), (Some(1), Some(1)));
    assert_eq!(closing["decided_today"], 4);
    assert_eq!(closing["errors"], 0);
}

#[test]
fn engine_state_is_never_ahead_of_the_decisions_and_survives_a_clean_restart() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 4, Kind::Fail, 0));
    let site = s.site("shadow");
    let mut live = s.open(&site, 100);
    poll_until_idle(&mut live, 100);
    live.close(at(100)).unwrap();
    // Four more failures from the same address after a clean restart: the counting rule sees all
    // eight because the engine's state was saved with the decisions that cover it.
    append(&s.export, &lines(NAMED, 5, 8, Kind::Fail, 4));
    let mut live = s.open(&site, 101);
    poll_until_idle(&mut live, 101);
    let h = health(&live, 101);
    assert_eq!(h["detection_state"]["restored"], true);
    let last = decisions(&s.state).pop().unwrap();
    assert_eq!(last.rule_id, Some(5763));
    // A crash before the commit: the engine's snapshot is not saved for the lost batch.
    append(&s.export, &lines(NAMED, 9, 9, Kind::Fail, 9));
    live.poll(at(130)).unwrap();
    agent_feed::arm_crash(CrashPoint::DecideBeforeCommit);
    live.poll(at(130 + SETTLE)).unwrap();
    live.upkeep(at(200)).unwrap();
    assert_eq!(health(&live, 200)["holding"], true);
    drop(live);
    let mut live = s.open(&site, 201);
    poll_until_idle(&mut live, 201);
    assert_eq!(decisions(&s.state).len(), 9);
}

#[test]
fn a_full_queue_and_the_admission_budget_hold_the_place_and_lose_nothing() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 3, Kind::Fail, 0));
    let site = s.site("on");
    // Headroom that leaves no room for a batch: nothing is decided.
    let mut live = s.open_with(&site, &s.state, 10, spudd::runtime::LIVE_MAX_EVENTS - 1);
    poll_until_idle(&mut live, 10);
    let h = health(&live, 10);
    assert_eq!((h["position"].as_i64(), h["holding"].as_bool()), (Some(0), Some(true)));
    assert_eq!(h["hold_reason"], "queue_capacity_no_events_accepted");
    assert!(h["holds_since_start"].as_u64().unwrap() > 0);
    live.close(at(10)).unwrap();
    // Room again: all of it is decided.
    let mut live = s.open(&site, 11);
    poll_until_idle(&mut live, 11);
    assert_eq!(agent_cases(&s.state), 3);
    // The extra inputs' budget: at most ten new cases in 300 seconds. The eleventh case waits,
    // decided and pending, and nothing after it is decided until it is admitted.
    append(&s.export, &(4..=20).map(|n| line(NAMED, n, Kind::Fail, (BASE + 100 + n * 400) * 1000)).collect::<Vec<_>>());
    poll_until_idle(&mut live, 40);
    let h = health(&live, 40);
    // Ten ordinary cases and record 8, which the shipped rules make high (rule 5763): a high or
    // critical case has its own allowance and does not use up the ordinary ones' (task C1).
    assert_eq!(agent_cases(&s.state), 11, "{:?}", decisions(&s.state).iter().map(|d| (d.record, d.rule_id, d.rule_level, d.admission.clone())).collect::<Vec<_>>());
    assert_eq!(h["hold_reason"], "feed_window_limit");
    assert_eq!(h["admission"]["pending"].as_u64().map(|n| n > 0), Some(true));
    let decided_while_waiting = decisions(&s.state).len();
    poll_until_idle(&mut live, 70);
    assert_eq!(decisions(&s.state).len(), decided_while_waiting, "holds its place");
    // After the window, the rest goes in; nothing skipped, nothing twice.
    for step in 0..6 {
        poll_until_idle(&mut live, 400 + step * 301);
    }
    assert_eq!(decisions(&s.state).len(), 20);
    assert_eq!(agent_cases(&s.state), 20);
    let h = health(&live, 2400);
    assert_eq!(h["admission"]["admitted"], 20);
    assert_eq!(h["holding"], false);
}

#[test]
fn the_configured_agent_admission_budget_holds_the_next_ordinary_case() {
    let s = Setup::new();
    let site = s.site_with("on", "new_cases_per_window=15\n");
    let mut live = s.open(&site, 10);
    // Space failures far apart in event time so every case stays ordinary.
    let mut batch: Vec<_> = (1..=16).map(|n| line(NAMED, n, Kind::Fail, (BASE + n * 400) * 1000)).collect();
    batch.push(line(NAMED, 17, Kind::Quiet, (BASE + 6800) * 1000));
    append(&s.export, &batch);
    poll_until_idle(&mut live, 6900);

    let h = health(&live, 6900 + SETTLE);
    assert_eq!(agent_cases(&s.state), 15);
    assert_eq!(h["hold_reason"], "feed_window_limit");
    assert_eq!(h["admission"]["admitted"], 15);
    assert_eq!(h["admission"]["pending"], 1);
    assert_eq!(h["admission"]["new_cases_per_window"], 15);
    let found = decisions(&s.state);
    assert_eq!(found[15].record, 16);
    assert_eq!(found[15].admission.as_deref(), Some("pending"));
}

#[test]
fn the_configured_agent_admission_budget_leaves_the_urgent_allowance_at_thirty() {
    let s = Setup::new();
    let site = s.site_with("on", "new_cases_per_window=15\n");
    let mut live = s.open(&site, 10);
    let t = 2100;
    // Put the urgent lane one admission below its limit for this manager window.
    let queue = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    for n in 1..30 {
        queue.execute(
            "INSERT INTO manager_feed_urgent(id,format,admitted) VALUES(?1,?2,?3)",
            spud_store::rusqlite::params![format!("test-urgent-{n}"), agent_decide::INPUT_NAME, at(t).as_f64()],
        ).unwrap();
    }

    // Two separate bursts each make one high case and seven ordinary cases.
    let mut batch: Vec<_> = (1..=8).map(|n| line(NAMED, n, Kind::Fail, (BASE + n) * 1000)).collect();
    batch.extend((9..=16).map(|n| line(NAMED, n, Kind::Fail, (BASE + 1000 + n) * 1000)));
    batch.push(line(NAMED, 17, Kind::Quiet, (BASE + 2000) * 1000));
    append(&s.export, &batch);
    poll_until_idle(&mut live, t);

    let h = health(&live, t + SETTLE);
    assert_eq!(h["hold_reason"], "feed_urgent_window_limit");
    let found = decisions(&s.state);
    let high: Vec<_> = found.iter().filter(|d| d.rule_id == Some(5763))
        .map(|d| (d.record, d.admission.as_deref())).collect();
    assert_eq!(high, [(8, Some("admitted")), (16, Some("pending"))]);
    let urgent: i64 = queue.query_row(
        "SELECT count(*) FROM manager_feed_urgent WHERE format=?1",
        [agent_decide::INPUT_NAME],
        |r| r.get(0),
    ).unwrap();
    assert_eq!(urgent, 30);
}

/// Task C1: the sensors' own input gets the same "wait for room" treatment as every other input.
/// A high case behind ordinary ones that wait (here for the input's admission budget) goes ahead
/// into the share held back for high and critical cases, and the wait is in `input_waiting`.
#[test]
fn a_high_case_goes_ahead_of_ordinary_ones_waiting_and_the_wait_is_in_input_waiting() {
    let s = Setup::new();
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    // Ten ordinary failures use the input's budget for five minutes; then eight from one address
    // within seconds, whose eighth is the high rule 5763.
    let mut batch: Vec<Vec<u8>> = (1..=10).map(|n| line(NAMED, n, Kind::Fail, (BASE + n * 400) * 1000)).collect();
    batch.extend((11..=18).map(|n| line(NAMED, n, Kind::Fail, (BASE + 5000 + n) * 1000)));
    // A later quiet line moves the sensor's event clock past the burst's hold.
    batch.push(line(NAMED, 19, Kind::Quiet, (BASE + 6000) * 1000));
    append(&s.export, &batch);
    // Decided after the records' own time (and the reorder window), within one minute of the
    // manager's clock, so the budget's five minutes never pass.
    let t = 6100 + SETTLE;
    for at_s in [t, t + SETTLE, t + 2 * SETTLE] {
        for _ in 0..20 {
            live.poll(at(at_s)).unwrap();
        }
    }
    let t = t + 2 * SETTLE;
    let found = decisions(&s.state);
    let h = health(&live, t);
    assert!(found.iter().any(|d| d.rule_id == Some(5763)), "the burst made the high rule: {} decided, {h}", found.len());
    let bodies = queue_bodies(&s.state);
    let high: Vec<_> = found.iter().filter(|d| d.rule_id == Some(5763)).map(|d| (d.record, d.rule_level, d.admission.clone())).collect();
    assert_eq!(bodies.len(), 11, "ten ordinary cases and the high one: {high:?} {}", health(&live, t)["admission"]);
    assert!(bodies.iter().any(|b| b["detector_severity"] == "high"), "the high case went ahead");
    let full = live.health(at(t)).unwrap();
    let waiting = &full["input_waiting"]["agents"];
    assert_eq!(waiting["waiting"], true, "{full}");
    assert_eq!(waiting["urgent_ahead_admitted"], 1, "{waiting}");
    assert_eq!(waiting["highest_level"], "medium", "{waiting}");
    let id = bodies.iter().find(|b| b["detector_severity"] == "high").unwrap()["event_id"].as_str().unwrap();
    let queue = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    let (named, size): (i64, i64) = queue.query_row(
        "SELECT named,length(record_digest) FROM manager_feed_urgent WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)),
    ).unwrap();
    assert_eq!((named, size), (18, 32));
}

/// Task C1's gap (review 2026-11-27, manager item 3): a high record stored after ordinary cases
/// began to wait for room is still decided, and goes ahead; the ordinary ones keep waiting in
/// order, and nothing is skipped or decided twice.
#[test]
fn a_high_record_stored_while_ordinary_cases_wait_is_decided_and_goes_ahead() {
    let s = Setup::new();
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    // Twelve ordinary failures, far apart: ten use the input's budget, two wait. A later quiet
    // line lets the twelfth out of the reorder window.
    let mut first: Vec<Vec<u8>> = (1..=12).map(|n| line(NAMED, n, Kind::Fail, (BASE + n * 400) * 1000)).collect();
    first.push(line(NAMED, 13, Kind::Quiet, (BASE + 4900) * 1000));
    append(&s.export, &first);
    let t = 6100 + SETTLE;
    for _ in 0..20 {
        live.poll(at(t)).unwrap();
    }
    assert_eq!(queue_bodies(&s.state).len(), 10);
    assert_eq!(health(&live, t)["hold_reason"], "feed_window_limit");
    assert_eq!(
        health(&live, t)["admission"],
        serde_json::json!({"pending": 2, "pending_snapshots": 2, "pending_legacy": 0, "integrity_holds": 0, "admitted": 10, "duplicates": 0, "refused": 0}),
    );
    let before = decisions(&s.state).iter().filter(|d| d.record <= 12).count();
    assert_eq!(before, 12);
    // Then eight from one address within seconds, whose eighth is the high rule 5763, and a later
    // quiet line, all stored while the two wait.
    let mut batch: Vec<Vec<u8>> = (14..=21).map(|n| line(NAMED, n, Kind::Fail, (BASE + 5000 + n) * 1000)).collect();
    batch.push(line(NAMED, 22, Kind::Quiet, (BASE + 6000) * 1000));
    append(&s.export, &batch);
    for at_s in [t + 1, t + SETTLE, t + 2 * SETTLE] {
        for _ in 0..20 {
            live.poll(at(at_s)).unwrap();
        }
    }
    let t = t + 2 * SETTLE;
    let found = decisions(&s.state);
    assert!(found.len() >= 21, "decided while the two waited: {}", found.len());
    let records: std::collections::BTreeSet<i64> = found.iter().map(|d| d.record).collect();
    assert_eq!(records.len(), found.len(), "each once");
    assert!(found.iter().any(|d| d.rule_id == Some(5763)), "the burst made the high rule");
    let bodies = queue_bodies(&s.state);
    assert!(bodies.iter().any(|b| b["detector_severity"] == "high"), "the high case went ahead");
    let full = live.health(at(t)).unwrap();
    let waiting = &full["input_waiting"]["agents"];
    assert_eq!(waiting["waiting"], true, "{full}");
    assert_eq!(waiting["urgent_ahead_admitted"], 1, "{waiting}");
    assert_eq!(waiting["decides_while_waiting_up_to"], agent_decide::MAX_PENDING_WHILE_WAITING, "{waiting}");
    // The two first ordinary ones still wait, before the later ordinary ones.
    let pending: Vec<i64> = found.iter().filter(|d| d.admission.as_deref() == Some("pending")).map(|d| d.record).collect();
    assert_eq!(pending.first().copied(), Some(11), "{pending:?}");
    // After the window, every case goes in, nothing twice.
    for step in 0..8 {
        poll_until_idle(&mut live, t + 400 + step * 301);
    }
    let ids: std::collections::BTreeSet<String> = queue_bodies(&s.state).iter().map(|b| b["event_id"].as_str().unwrap().to_owned()).collect();
    assert_eq!(ids.len(), agent_cases(&s.state));
    assert!(decisions(&s.state).iter().all(|d| d.admission.as_deref() != Some("pending")));
}

// ------------------------------------------------------------------ storage

#[test]
fn backup_verify_restore_and_rehearsal_carry_the_decisions_and_the_engine_state() {
    let s = Setup::new();
    append(&s.export, &[line(NAMED, 1, Kind::Fail, (BASE + 1) * 1000), line(NAMED, 2, Kind::Quiet, (BASE + 2) * 1000)]);
    let site = s.site("on");
    let mut live = s.open(&site, 10);
    poll_until_idle(&mut live, 10);
    live.close(at(10)).unwrap();
    assert!(s.state.join(agent_decide::DETECT_DB).exists());
    let report = backup_live(&s.state, &s.dir.path().join("b"), &BackupOptions::new(BASE + 11)).unwrap();
    let manifest = read_manifest(&report.snapshot).unwrap();
    assert!(manifest.files.contains_key(agent_decide::DETECT_DB) && manifest.files.contains_key(agent_feed::EVIDENCE_DB));
    verify_snapshot(&report.snapshot, true).unwrap();
    let restored = s.dir.path().join("shadow-manager-restored");
    restore_snapshot(&report.snapshot, &restored).unwrap();
    assert_eq!(outcomes(&restored), outcomes(&s.state));
    // The restored state carries on from its own position.
    append(&s.export, &[line(NAMED, 3, Kind::Fail, (BASE + 3) * 1000)]);
    let mut again = s.open_with(&site, &restored, 12, 256);
    poll_until_idle(&mut again, 12);
    assert_eq!(outcomes(&restored).len(), 3);
    assert_eq!(agent_cases(&restored), 2);
    assert_eq!(health(&again, 12)["detection_state"]["restored"], true);
    again.close(at(12)).unwrap();
    // The upgrade rehearsal passes on a state with decisions in it.
    let scratch = mkdir(&s.dir.path().join("scratch"), 0o700);
    let rehearsal = spudd::rehearse::rehearse_upgrade(&s.state, &site, &scratch, 2, BASE + 20);
    assert_eq!(rehearsal.status, "ok", "{:?}", rehearsal.reason);
    // Operations review F2 (task C6): the stores the new build opens beside the queue with the
    // site's inputs are opened on the copy too, each with its own opener.
    assert_eq!(rehearsal.opened_with_inputs, [agent_feed::EVIDENCE_DB, spudd::actions::ACTIONS_FILE, agent_decide::DETECT_DB]);
    // A store this build cannot open fails the rehearsal loudly, naming it: here the sensor
    // input's rule-engine state, whose saved body no longer matches its digest (the running
    // manager would quietly start that engine cold). The live state is untouched.
    {
        let detect = s.state.join(agent_decide::DETECT_DB);
        let conn = spud_store::rusqlite::Connection::open(&detect).unwrap();
        conn.execute("UPDATE detect_state SET sha256=?1", [&"0".repeat(64)]).unwrap();
    }
    let scratch = mkdir(&s.dir.path().join("scratch-2"), 0o700);
    let rehearsal = spudd::rehearse::rehearse_upgrade(&s.state, &site, &scratch, 2, BASE + 30);
    assert_eq!((rehearsal.status, rehearsal.file.as_deref()), ("failed", Some(agent_decide::DETECT_DB)), "{rehearsal:?}");
    assert_eq!(rehearsal.reason, Some("state_digest_mismatch"), "{rehearsal:?}");
    // A copy whose decisions do not cover its position is refused by verify.
    let tampered = report.snapshot.join(agent_feed::EVIDENCE_DB);
    mode(&tampered, 0o600);
    let conn = spud_store::rusqlite::Connection::open(&tampered).unwrap();
    conn.execute("DELETE FROM agent_decisions WHERE record=2", []).unwrap();
    drop(conn);
    assert!(agent_feed::check_copy_at(&tampered).is_err());
}

#[test]
fn an_older_build_refuses_the_migrated_store_instead_of_misreading_it() {
    let s = Setup::new();
    append(&s.export, &lines(NAMED, 1, 2, Kind::Quiet, 0));
    let site = s.site("shadow");
    let mut live = s.open(&site, 10);
    poll_until_idle(&mut live, 10);
    live.close(at(10)).unwrap();
    assert_eq!(agent_feed::schema_version(&s.state).unwrap(), 3);
    assert_eq!(agent_feed::open_as_version_one(&s.state).unwrap_err().code(), "schema_too_new");
    // The build before event time (which knew version 2) refuses it too.
    assert_eq!(agent_feed::open_as_version(&s.state, 2).unwrap_err().code(), "schema_too_new");
    // This build with `cases = "off"` still opens it and leaves the decisions as they are.
    let off = s.site("off");
    let mut live = s.open(&off, 11);
    poll_until_idle(&mut live, 11);
    live.close(at(11)).unwrap();
    assert_eq!(decisions(&s.state).len(), 2);
}

// ------------------------------------------------------------------ export

/// Every file in a directory: name, length, modification time and bytes.
fn files(dir: &Path) -> std::collections::BTreeMap<String, (u64, i64, Vec<u8>)> {
    use std::os::unix::fs::MetadataExt;
    fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let meta = e.metadata().unwrap();
            let bytes = if meta.is_file() { fs::read(e.path()).unwrap() } else { Vec::new() };
            (e.file_name().into_string().unwrap(), (meta.len(), meta.mtime_nsec(), bytes))
        })
        .collect()
}

#[test]
fn the_export_writes_one_line_per_decision_in_its_window_and_refusals_touch_nothing() {
    let s = Setup::new();
    append(&s.export, &(1..=6).map(|n| line(NAMED, n, Kind::Fail, (BASE + n * 100) * 1000)).collect::<Vec<_>>());
    let site = s.site("shadow");
    let mut live = s.open(&site, 1000);
    poll_until_idle(&mut live, 1000);
    live.close(at(1000)).unwrap();
    let before = files(&s.state);
    let mut out = Vec::new();
    let n = agent_decide::export_decisions(&s.state, BASE + 200, BASE + 500, &mut out).unwrap();
    assert_eq!(n, 3);
    let lines: Vec<DecisionLine> =
        out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| agent_decide::parse_decision_line(l).unwrap()).collect();
    assert_eq!(lines.iter().map(|l| l.record).collect::<Vec<_>>(), vec![2, 3, 4]);
    assert_eq!(lines[0].decided_at, (BASE + 1000) as f64);
    assert_eq!(before, files(&s.state), "a read changes nothing");
    // Through the program itself, and its refusals.
    let bin = env!("CARGO_BIN_EXE_spudd");
    let run = |args: &[&str]| std::process::Command::new(bin).args(args).output().unwrap();
    let state = s.state.to_str().unwrap();
    let ok = run(&["agent-decisions", "--state", state, "--from", &(BASE + 200).to_string(), "--to", &(BASE + 500).to_string()]);
    assert!(ok.status.success());
    assert_eq!(ok.stdout, out);
    for args in [
        vec!["agent-decisions", "--state", state, "--from", "10", "--to", "5"],
        vec!["agent-decisions", "--state", "relative/shadow-manager-x", "--from", "0", "--to", "5"],
        vec!["agent-decisions", "--state", s.dir.path().to_str().unwrap(), "--from", "0", "--to", "5"],
        vec!["agent-decisions", "--state", state, "--from", "x", "--to", "5"],
    ] {
        let refused = run(&args);
        assert!(!refused.status.success(), "{args:?}");
        assert!(refused.stdout.is_empty(), "{args:?}");
    }
    assert_eq!(before, files(&s.state), "a refusal changes nothing");
}

/// An audit record from the sensor; `data` is its body's `data`.
fn audit_line(seq: i64, observed_ms: i64, data: Value) -> Vec<u8> {
    let body = spud_proto::map_of([
        ("data", data),
        ("event_id", Value::from(format!("evt-audit-{seq}"))),
        ("observed_ms", Value::from(observed_ms)),
        ("route", Value::from("retain_only")),
        ("schema", Value::from("spudguard.agent.event.v1")),
        ("source", Value::from("audit")),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "audit".into(),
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
    gateway_listen::export_line(NAMED, 1, seq, "audit", &record).unwrap()
}

fn summary_data(count: Value) -> Value {
    Value::Object(spud_proto::map_of([
        ("record", Value::from("coalesced_summary")),
        ("coalesce_set", Value::from("exec")),
        ("repeat_count", count),
        ("repeats_event_id", Value::from("evt-first")),
    ]))
}

/// A sensor's summary record of repeated audit events carries its count in the export, as a
/// version 8 line; every other line, a summary with a count that is not a whole number among
/// them, is written exactly as before.
#[test]
fn the_export_carries_the_count_of_a_summary_record_and_nothing_else_changes() {
    let s = Setup::new();
    let ms = |n: i64| (BASE + n * 10) * 1000;
    append(
        &s.export,
        &[
            line(NAMED, 1, Kind::Fail, ms(1)),
            audit_line(2, ms(2), summary_data(Value::from(41u64))),
            audit_line(3, ms(3), summary_data(Value::from("41"))),
            // The word alone, in a record that is no summary, carries nothing.
            audit_line(4, ms(4), Value::Object(spud_proto::map_of([("note", Value::from("coalesced_summary")), ("repeat_count", Value::from(7u64))]))),
            line(NAMED, 5, Kind::Quiet, ms(5)),
        ],
    );
    let site = s.site("shadow");
    let mut live = s.open(&site, 1000);
    poll_until_idle(&mut live, 1000);
    live.close(at(1000)).unwrap();
    let mut out = Vec::new();
    assert_eq!(agent_decide::export_decisions(&s.state, BASE, BASE + 1000, &mut out).unwrap(), 5);
    let raw: Vec<&[u8]> = out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).collect();
    let parsed: Vec<DecisionLine> = raw.iter().map(|l| agent_decide::parse_decision_line(l).unwrap()).collect();
    assert_eq!(parsed.iter().map(|l| l.repeat_count).collect::<Vec<_>>(), vec![None, Some(41), None, None, None]);
    assert_eq!(parsed[1].schema, agent_decide::DECISION_SCHEMA_V8);
    for (i, (bytes, line)) in raw.iter().zip(&parsed).enumerate() {
        if i == 1 {
            assert!(String::from_utf8_lossy(bytes).ends_with(",\"repeat_count\":41}"));
            continue;
        }
        // Byte for byte the line of the build before: version 3, the same members in the same order.
        assert_eq!(line.schema, agent_decide::DECISION_SCHEMA, "line {i}");
        assert!(!String::from_utf8_lossy(bytes).contains("repeat_count"), "line {i}");
        assert_eq!(serde_json::to_vec(line).unwrap(), *bytes, "line {i}");
    }
    // A version 7 reader refuses the new line: its schema is not one it knows, and a line that
    // claims an older version but carries the count is refused here too.
    let claimed = DecisionLine { schema: agent_decide::DECISION_SCHEMA.into(), ..parsed[1].clone() };
    assert!(agent_decide::parse_decision_line(&serde_json::to_vec(&claimed).unwrap()).is_err());
    let empty = DecisionLine { repeat_count: None, ..parsed[1].clone() };
    assert!(agent_decide::parse_decision_line(&serde_json::to_vec(&empty).unwrap()).is_err());
}

fn summary_of(event_id: &str, count: u64) -> Value {
    Value::Object(spud_proto::map_of([
        ("record", Value::from("coalesced_summary")),
        ("coalesce_set", Value::from("exec")),
        ("repeat_count", Value::from(count)),
        ("repeats_event_id", Value::from(event_id)),
    ]))
}

/// A summary's line names the rule and level its full event's own decision had, and that event's
/// record, when that event is still stored (same device) and was decided with a rule; otherwise the
/// line carries only the count. Every other line is byte for byte what it was.
#[test]
fn a_summary_line_names_the_rule_its_full_event_matched_when_that_event_is_still_there() {
    let s = Setup::new();
    let ms = |n: i64| (BASE + n * 10) * 1000;
    append(
        &s.export,
        &[
            // The full event (`evt-1`), matched by a rule.
            line(NAMED, 1, Kind::Fail, ms(1)),
            // An evidence-only event, decided without a rule.
            line(NAMED, 2, Kind::Evidence, ms(2)),
            audit_line(3, ms(3), summary_of("evt-1", 12)),
            audit_line(4, ms(4), summary_of("evt-2", 5)),
            audit_line(5, ms(5), summary_of("evt-not-stored", 3)),
            line(NAMED, 6, Kind::Quiet, ms(6)),
        ],
    );
    let site = s.site("shadow");
    let mut live = s.open(&site, 1000);
    poll_until_idle(&mut live, 1000);
    live.close(at(1000)).unwrap();
    let mut out = Vec::new();
    assert_eq!(agent_decide::export_decisions(&s.state, BASE, BASE + 1000, &mut out).unwrap(), 6);
    let raw: Vec<&[u8]> = out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).collect();
    let parsed: Vec<DecisionLine> = raw.iter().map(|l| agent_decide::parse_decision_line(l).unwrap()).collect();
    let full = &parsed[0];
    assert!(full.rule_id.is_some(), "{full:?}");
    // Found, decided with a rule: named.
    let found = &parsed[2];
    assert_eq!(found.schema, agent_decide::DECISION_SCHEMA_V8);
    assert_eq!(found.repeat_count, Some(12));
    assert_eq!((found.repeat_of_record, found.repeat_of_rule, found.repeat_of_level), (Some(full.record), full.rule_id, full.rule_level));
    let text = String::from_utf8_lossy(raw[2]);
    assert!(text.contains("\"repeat_of_record\""), "{text}");
    // Found but decided without a rule, and not stored at all: the count only.
    for i in [3, 4] {
        let l = &parsed[i];
        assert_eq!(l.schema, agent_decide::DECISION_SCHEMA_V8, "line {i}");
        assert!(l.repeat_count.is_some(), "line {i}");
        assert_eq!((l.repeat_of_record, l.repeat_of_rule, l.repeat_of_level), (None, None, None), "line {i}");
        assert!(!String::from_utf8_lossy(raw[i]).contains("repeat_of"), "line {i}");
    }
    assert_eq!(parsed[1].rule_id, None);
    // Every line that is not a summary is byte for byte the line of the build before.
    for i in [0, 1, 5] {
        assert_eq!(parsed[i].schema, agent_decide::DECISION_SCHEMA, "line {i}");
        assert!(!String::from_utf8_lossy(raw[i]).contains("repeat"), "line {i}");
        assert_eq!(serde_json::to_vec(&parsed[i]).unwrap(), raw[i], "line {i}");
    }
}

/// Hold the evidence store locked against every reader for `hold`, the way a writer that takes the
/// whole file does, from another thread; returns once the lock is held.
fn lock_store(state: &Path, hold: std::time::Duration) -> std::thread::JoinHandle<()> {
    let path = state.join(agent_feed::EVIDENCE_DB);
    let (tx, rx) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        let conn = spud_store::rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE;").unwrap();
        tx.send(()).unwrap();
        std::thread::sleep(hold);
        conn.execute_batch("ROLLBACK").unwrap();
    });
    rx.recv().unwrap();
    writer
}

/// The export waits for a busy store and tries again, and reports `database_busy` only once its
/// wait has passed; nothing is written before that.
#[test]
fn the_export_waits_for_a_busy_store_and_reports_busy_only_after_its_wait() {
    let s = Setup::new();
    append(&s.export, &(1..=6).map(|n| line(NAMED, n, Kind::Fail, (BASE + n * 100) * 1000)).collect::<Vec<_>>());
    let site = s.site("shadow");
    let mut live = s.open(&site, 1000);
    poll_until_idle(&mut live, 1000);
    live.close(at(1000)).unwrap();
    let mut quiet = Vec::new();
    assert_eq!(agent_decide::export_decisions(&s.state, BASE, BASE + 1000, &mut quiet).unwrap(), 6);
    // A writer holds the store for 1.5 s: far longer than one try's 500 ms busy timeout.
    let hold = std::time::Duration::from_millis(1500);
    let started = std::time::Instant::now();
    let writer = lock_store(&s.state, hold);
    let mut out = Vec::new();
    assert_eq!(agent_decide::export_decisions(&s.state, BASE, BASE + 1000, &mut out).unwrap(), 6);
    assert!(started.elapsed() >= std::time::Duration::from_millis(1000), "it waited for the writer");
    assert_eq!(out, quiet, "the same lines as with no writer");
    writer.join().unwrap();
    // A writer that holds longer than the wait: busy, and nothing written.
    let writer = lock_store(&s.state, std::time::Duration::from_secs(4));
    let mut out = Vec::new();
    let error = agent_decide::export_decisions_waiting(&s.state, BASE, BASE + 1000, &mut out, std::time::Duration::from_secs(1))
        .unwrap_err();
    assert_eq!(error.code(), "database_busy");
    assert!(out.is_empty());
    writer.join().unwrap();
}

// ------------------------------------------------------------------ notifications

/// A phone that accepts every message and keeps it.
#[derive(Clone, Default)]
struct Phone(std::rc::Rc<std::cell::RefCell<Vec<spud_notify::message::OutgoingMessage>>>);
impl spud_notify::outbox::Transport for Phone {
    fn publish(&self, message: &spud_notify::message::OutgoingMessage) -> spud_notify::outbox::PublishOutcome {
        self.0.borrow_mut().push(message.clone());
        spud_notify::outbox::PublishOutcome::Accepted { message_id: None }
    }
}

/// Notification rows: `(event_id, severity, state, attempts)`.
fn outbox(live: &Live<'_>) -> Vec<(String, String, String, i64)> {
    let value = live.manager().outbox(100).unwrap();
    value
        .get("records")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|r| {
            (
                r.get("event_id").and_then(Value::as_str).unwrap().to_owned(),
                r.get("severity").and_then(Value::as_str).unwrap().to_owned(),
                r.get("state").and_then(Value::as_str).unwrap().to_owned(),
                r.get("attempts").and_then(Value::as_i64).unwrap(),
            )
        })
        .collect()
}

/// The rows without their event ids, which differ between inputs by design.
fn rows(live: &Live<'_>) -> Vec<(String, String, i64)> {
    let mut rows: Vec<_> = outbox(live).into_iter().map(|(_, severity, state, attempts)| (severity, state, attempts)).collect();
    rows.sort();
    rows
}

/// Message bodies with the case reference (characters 4..20 of the event id) masked.
fn bodies(phone: &Phone, live: &Live<'_>) -> Vec<(String, String)> {
    let refs: Vec<String> = outbox(live).into_iter().filter_map(|(id, ..)| id.get(4..20).map(str::to_owned)).collect();
    phone
        .0
        .borrow()
        .iter()
        .map(|m| {
            let mut body = String::from_utf8(m.body.clone()).unwrap();
            for r in &refs {
                body = body.replace(r.as_str(), "REF");
            }
            (m.title.to_owned(), body)
        })
        .collect()
}

/// The alert-file line for the same record and rule an agent case was made from.
fn alert_line(seq: i64, observed_ms: i64, rule_id: u32, level: u8) -> Vec<u8> {
    let body = spud_proto::map_of([
        ("event_id", Value::from(format!("evt-{seq}"))),
        ("kind", Value::from("fail")),
        ("observed_ms", Value::from(observed_ms)),
    ]);
    let asset = Asset { id: "002", name: "node-a.example.test", manager: "manager-a" };
    let Projection::Candidate(mut record) = project(&asset, &Value::Object(body)).unwrap() else { panic!() };
    let description = spud_detect::rule_label(rule_id)
        .map(|l| l.description.to_owned())
        .unwrap_or_else(|| format!("Rule {rule_id} matched."));
    let groups = spud_detect::rule_label(rule_id).map(|l| l.groups.iter().map(|g| Value::from(*g)).collect()).unwrap_or_default();
    record.insert(
        "rule".into(),
        Value::Object(spud_proto::map_of([
            ("id", Value::from(rule_id.to_string())),
            ("level", Value::from(i64::from(level))),
            ("description", Value::from(description)),
            ("groups", Value::Array(groups)),
        ])),
    );
    spud_proto::canonical::to_vec(&Value::Object(record))
}

fn append_raw(path: &Path, lines: &[Vec<u8>]) {
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for line in lines {
        f.write_all(line).unwrap();
        f.write_all(b"\n").unwrap();
    }
    f.sync_all().unwrap();
}

/// Eight failures from one address in eight seconds: seven level-5 cases and the level-10 one
/// (rule 5763), which is urgent.
fn eight_failures() -> Vec<Vec<u8>> {
    lines(NAMED, 1, 8, Kind::Fail, 1)
}

#[test]
fn on_queues_the_same_notification_rows_and_messages_as_the_alert_file_and_shadow_none() {
    // From agent records, with publication configured.
    let s = Setup::new();
    append(&s.export, &eight_failures());
    let site = s.site("on");
    let phone = Phone::default();
    let mut live = s.open(&site, 10).with_publication_transport(Box::new(phone.clone()));
    poll_until_idle(&mut live, 10);
    let cases: Vec<DecisionLine> = decisions(&s.state).into_iter().filter(|d| d.outcome == "case").collect();
    assert_eq!(cases.len(), 8);
    assert_eq!(cases.last().and_then(|d| d.rule_id), Some(5763));
    let from_agents = rows(&live);
    assert_eq!(from_agents, vec![("high".to_owned(), "pending".to_owned(), 0)], "one urgent case, one row");
    live.upkeep(at(11)).unwrap();
    assert_eq!(phone.0.borrow().len(), 1);
    let agent_messages = bodies(&phone, &live);
    let agent_rows_after = rows(&live);
    assert_eq!(live.health(at(11)).unwrap()["notifications"]["sent"], 1);

    // The same records and rules from the alert file.
    let f = Setup::new();
    let lines: Vec<Vec<u8>> = cases
        .iter()
        .enumerate()
        .map(|(i, d)| alert_line(i as i64 + 1, d.observed_ms, d.rule_id.unwrap(), d.rule_level.unwrap()))
        .collect();
    append_raw(&f.dir.path().join("alerts"), &lines);
    let off = f.site("off");
    let file_phone = Phone::default();
    let mut file = f.open(&off, 10).with_publication_transport(Box::new(file_phone.clone()));
    poll_until_idle(&mut file, 10);
    assert_eq!(rows(&file), from_agents, "the same rows before publication");
    file.upkeep(at(11)).unwrap();
    assert_eq!(rows(&file), agent_rows_after, "and after it");
    assert_eq!(bodies(&file_phone, &file), agent_messages, "the same message");
    assert!(agent_messages.iter().all(|(title, _)| title.starts_with("[shadow]")));

    // Shadow, with the same publication configured: no case, no row, no message.
    let q = Setup::new();
    append(&q.export, &eight_failures());
    let shadow = q.site("shadow");
    let quiet = Phone::default();
    let mut live = q.open(&shadow, 10).with_publication_transport(Box::new(quiet.clone()));
    poll_until_idle(&mut live, 10);
    live.upkeep(at(11)).unwrap();
    assert_eq!(decisions(&q.state).iter().filter(|d| d.outcome == "would_be_case").count(), 8);
    assert!(outbox(&live).is_empty());
    assert!(quiet.0.borrow().is_empty());
}

#[test]
fn a_crash_between_admission_and_the_notification_neither_loses_nor_duplicates_it() {
    for point in [CrashPoint::DecideBeforeCommit, CrashPoint::DecideBeforeAdmit, CrashPoint::DecideAfterAdmit] {
        // The seven level-5 cases first; the stop then falls on the urgent eighth itself.
        let s = Setup::new();
        let all = eight_failures();
        append(&s.export, &all[..7]);
        let site = s.site("on");
        let mut live = s.open(&site, 10);
        poll_until_idle(&mut live, 10);
        assert_eq!((agent_cases(&s.state), outbox(&live).len()), (7, 0));
        // A clean stop saves the engine's counts, so the eighth is still 5763 after a crash
        // before its decision commits (a crash loses up to 256 records' counts by design).
        live.close(at(10)).unwrap();
        let mut live = s.open(&site, 10);
        append(&s.export, &all[7..]);
        live.poll(at(40)).unwrap();
        agent_feed::arm_crash(point);
        live.poll(at(40 + SETTLE)).unwrap();
        assert_eq!(health(&live, 40 + SETTLE)["last_error"], "agent_test_crash", "{point:?}");
        let committed = outbox(&live).len();
        assert_eq!(committed, usize::from(point == CrashPoint::DecideAfterAdmit), "case and row together: {point:?}");
        assert_eq!(agent_cases(&s.state), 7 + committed, "{point:?}");
        let queue = || spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
        let source_count = || queue().query_row("SELECT count(*) FROM manager_feed_urgent WHERE named IS NOT NULL", [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(source_count(), committed as i64, "{point:?}");
        drop(live);
        // Restarted: one row for the one urgent case, whatever was committed before the stop.
        let phone = Phone::default();
        let mut live = s.open(&site, 70).with_publication_transport(Box::new(phone.clone()));
        poll_until_idle(&mut live, 70);
        assert_eq!(agent_cases(&s.state), 8, "{point:?}");
        assert_eq!(rows(&live), vec![("high".to_owned(), "pending".to_owned(), 0)], "{point:?}");
        live.upkeep(at(100)).unwrap();
        assert_eq!(phone.0.borrow().len(), 1, "{point:?}");
        // A third start finds nothing more to do.
        drop(live);
        let mut live = s.open(&site, 101);
        poll_until_idle(&mut live, 101);
        assert_eq!(outbox(&live).len(), 1, "{point:?}");
        let id = outbox(&live)[0].0.clone();
        drop(live);
        let conn = queue();
        // Simulate finishing and advice expiry independently of the urgent ledger.
        for table in ["manager_case_facts", "manager_review_advice"] {
            let exists: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name=?1)", [table], |r| r.get(0)).unwrap();
            if exists { conn.execute(&format!("DELETE FROM {table}"), []).unwrap(); }
        }
        let (named, digest): (i64, String) = conn.query_row(
            "SELECT named,lower(hex(record_digest)) FROM manager_feed_urgent WHERE id=?1 AND format='agent-records'", [&id], |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(named, 8);
        let evidence = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
        let bytes: Vec<u8> = evidence.query_row("SELECT record FROM agent_records WHERE id=?1", [named], |r| r.get(0)).unwrap();
        assert_eq!(digest, spud_proto::digest::sha256_hex(&bytes).as_str());
        conn.execute("DELETE FROM manager_feed_urgent WHERE id=?1", [&id]).unwrap();
        assert_eq!(source_count(), 0);
        // The rollback build's explicit three-column insert on the upgraded schema.
        conn.execute("INSERT INTO manager_feed_urgent(id,format,admitted) VALUES('rollback','agent-records',1)", []).unwrap();
        assert_eq!(source_count(), 0);
    }
    // Stopped with the urgent case decided under `on` but not admitted, then started under
    // `shadow`: the case is admitted, and the setting at admission says no notification.
    let s = Setup::new();
    append(&s.export, &eight_failures());
    let on = s.site("on");
    let mut live = s.open(&on, 10);
    live.poll(at(10)).unwrap();
    agent_feed::arm_crash(CrashPoint::DecideBeforeAdmit);
    live.poll(at(10 + SETTLE)).unwrap();
    drop(live);
    // Recreate the previous release's pending columns and three-column urgent writer.
    {
        let evidence = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
        evidence.execute_batch("ALTER TABLE agent_decisions DROP COLUMN pending_named;
            ALTER TABLE agent_decisions DROP COLUMN pending_digest;").unwrap();
        let queue = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
        queue.execute_batch("ALTER TABLE manager_feed_urgent DROP COLUMN named; ALTER TABLE manager_feed_urgent DROP COLUMN record_digest;").unwrap();
        queue.execute("INSERT INTO manager_feed_urgent VALUES('older','agent-records',?1)", [at(10).as_f64()]).unwrap();
    }
    let shadow = s.site("shadow");
    let mut live = s.open(&shadow, 40);
    poll_until_idle(&mut live, 40);
    assert_eq!(agent_cases(&s.state), 8);
    assert!(outbox(&live).is_empty());
    let queue = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    assert_eq!(queue.query_row("SELECT count(*) FROM manager_feed_urgent", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
    assert_eq!(queue.query_row("SELECT count(*) FROM manager_feed_urgent WHERE named IS NOT NULL", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
}

// ------------------------------------------------------------------ the machine's address

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");

/// The fixture's root shell without a session (record 10), running the routine sysstat
/// command instead, as the real projector reads it.
fn sysstat_line(device: &str, seq: i64, observed_ms: i64) -> Vec<u8> {
    let text = FIXTURE.lines().nth(9).unwrap();
    let mut event: serde_json::Value = serde_json::from_str(text).unwrap();
    let data = &mut event["data"];
    data["argv"]["args"] = serde_json::json!(["/bin/sh", "/usr/lib/sysstat/sa1", "1", "1"]);
    data["argv"]["count"] = 4.into();
    data["argv"]["shown"] = 4.into();
    data["argc"] = 4.into();
    data["process"]["comm"] = "sa1".into();
    data["paths"][0]["name"] = "/usr/lib/sysstat/sa1".into();
    data["executable"]["file"] = "/usr/lib/sysstat/sa1".into();
    event["observed_ms"] = observed_ms.into();
    event["event_id"] = format!("evt-sysstat-{seq}").into();
    let body = Value::try_from(event).unwrap();
    let record = spud_wire::msg::EventRecord {
        source: "audit".into(),
        boot_id: None,
        cursor: None,
        observed_ms,
        received_ms: observed_ms,
        truncated: false,
        gap: false,
        body,
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(device, 1, seq, "audit", &record).unwrap()
}

/// An audit binding that names an address matches only when the device table gives the
/// machine that address; a binding without one stops matching when it is given (more cases,
/// never fewer). Without `address` nothing changes.
#[test]
fn the_machine_address_lets_an_audit_binding_that_names_one_match() {
    for (host, agent_id, address, routine) in [
        ("app-b.example.test", "017", None, false),
        ("app-b.example.test", "017", Some("192.0.2.75"), true),
        ("app-b.example.test", "017", Some("192.0.2.99"), false),
        ("manager.example.test", "000", None, true),
        ("manager.example.test", "000", Some("192.0.2.5"), false),
    ] {
        let s = Setup::new();
        append(&s.export, &[sysstat_line(NAMED, 1, (BASE + 1) * 1000)]);
        let extra = address.map(|a| format!("address={a:?}\n")).unwrap_or_default();
        let text = format!(
            "{}\n[feeds.agents]\npath={:?}\nack={:?}\ncases=\"shadow\"\n[feeds.agents.devices.\"{NAMED}\"]\nagent_id={agent_id:?}\nname={host:?}\n{extra}",
            spudd::site::testing::EXAMPLE_TOML,
            s.export,
            s.ack
        );
        let site = SiteConfig::from_toml_str(&text).unwrap();
        // The real projector, as production wires it.
        let mut live = Live::open(s.options(&s.state, 256), &site, site.collector_id(), at(10)).unwrap();
        poll_until_idle(&mut live, 10);
        let found = decisions(&s.state);
        assert_eq!(found.len(), 1, "{host} {address:?}");
        let d = &found[0];
        assert_eq!(d.rule_id, Some(100743), "{host} {address:?}: {d:?}");
        let want = if routine { "routine" } else { "would_be_case" };
        assert_eq!(d.outcome, want, "{host} {address:?}: {d:?}");
        if routine {
            assert_eq!(health(&live, 10)["routine_bindings_today"]["audit_host"], 1);
        }
    }
}


// ------------------------------------------------------------------ which binding matched

/// Routine matches are counted per kind under its own name and per binding identifier; the
/// report lists every binding of the site, those that never matched too.
#[test]
fn each_binding_is_counted_by_its_identifier_and_the_report_lists_every_one() {
    let s = Setup::new();
    append(&s.export, &[
        line(NAMED, 1, Kind::Routine, (BASE + 1) * 1000),
        line(NAMED, 2, Kind::Routine, (BASE + 2) * 1000),
        line(NAMED, 3, Kind::Fail, (BASE + 3) * 1000),
    ]);
    let site = s.site("shadow");
    let mut live = s.open(&site, 10);
    poll_until_idle(&mut live, 10);
    let h = health(&live, 10);
    assert_eq!(h["routine_bindings_today"], serde_json::json!({"session": 2}));
    let all = spud_ingest::binding_id::list_bindings(site.routine());
    assert!(all.len() > 1);
    assert_eq!(h["routine_bindings"], serde_json::json!({"count": all.len(), "unmatched_7_days": all.len() - 1}));
    let mut out = Vec::new();
    let n = agent_decide::report_bindings(&s.state, &site, 7, BASE + 10, &mut out).unwrap();
    assert_eq!(n as usize, all.len());
    let lines: Vec<agent_decide::BindingLine> =
        out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).unwrap()).collect();
    let matched: Vec<&agent_decide::BindingLine> = lines.iter().filter(|l| l.last_days > 0).collect();
    assert_eq!(matched.len(), 1);
    assert_eq!((matched[0].kind.as_str(), matched[0].today, matched[0].last_days), ("session", 2, 2));
    assert_eq!(matched[0].agent_id.as_deref(), Some("002"));
    assert!(lines.iter().all(|l| l.in_site && l.days == 7 && l.binding.len() == 16));
    // The identifier holds no account or address.
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("svc-exec") && !text.contains("192.0.2.10"), "{text}");
    // A week later it has not matched in the last day; the window is bounded.
    let mut out = Vec::new();
    agent_decide::report_bindings(&s.state, &site, 1, BASE + 10 + 8 * 86_400, &mut out).unwrap();
    assert!(!String::from_utf8(out).unwrap().contains("\"last_days\":2"));
    for bad in [0, 36] {
        assert!(agent_decide::report_bindings(&s.state, &site, bad, BASE, &mut Vec::new()).is_err());
    }
}

// ------------------------------------------------------------------ announced file changes

/// The fixture's watched-file change (record 13), with the new content hash given.
fn file_change_line(seq: i64, new_sha256: &str, observed_ms: i64) -> Vec<u8> {
    let text = FIXTURE.lines().nth(12).unwrap();
    let mut event: serde_json::Value = serde_json::from_str(text).unwrap();
    event["data"]["new"]["sha256"] = new_sha256.into();
    event["observed_ms"] = observed_ms.into();
    event["event_id"] = format!("evt-change-{seq}").into();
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
    gateway_listen::export_line(NAMED, 1, seq, "fim", &record).unwrap()
}

/// The fixture's watched-file change (record 13), edited by `edit`.
fn file_change_edited(seq: i64, observed_ms: i64, edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let text = FIXTURE.lines().nth(12).unwrap();
    let mut event: serde_json::Value = serde_json::from_str(text).unwrap();
    edit(&mut event);
    event["observed_ms"] = observed_ms.into();
    event["event_id"] = format!("evt-change-{seq}").into();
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
    gateway_listen::export_line(NAMED, 1, seq, "fim", &record).unwrap()
}

/// The shapes a correctly announced replacement can take in the agent's records, and what the
/// manager makes of each: a record observed inside the window but stored after it (delivered
/// late) is still announced; a removal, a file the agent did not hash (too large) and a
/// metadata change that kept the old content are mismatches with their own reason; a dated
/// copy at another path has no marker at all.
#[test]
fn the_ways_a_correct_announcement_can_end_as_a_mismatch_are_named() {
    const NEW: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";
    const OLD: &str = "2bb264bf86e6547af86ce050ef56c3c569dea500d3f3512f528584aabc7f62d1";
    let s = Setup::new();
    let site = s.site("shadow");
    let mut live = Live::open(s.options(&s.state, 256), &site, site.collector_id(), at(10)).unwrap();
    live.poll(at(10)).unwrap();
    let request = spudd::announce::Request {
        asset: "002",
        path: "/srv/example/watched/app.conf",
        sha256: NEW,
        valid_seconds: 600,
        reason: "upgrade of the watched app",
    };
    spudd::announce::announce(&s.state, &request, BASE + 10).unwrap();
    append(
        &s.export,
        &[
            // A hard link made as a dated copy: the path's link count changed, so the agent
            // sends no hash for it, and its old content is still there.
            file_change_edited(1, (BASE + 20) * 1000, |e| {
                e["data"]["new"]["sha256"] = serde_json::Value::Null;
                e["data"]["new"]["hash_status"] = "metadata_only".into();
                e["data"]["new"]["nlink"] = 2.into();
            }),
            // A metadata change that kept the old content.
            file_change_edited(2, (BASE + 21) * 1000, |e| {
                e["data"]["new"]["sha256"] = OLD.into();
                e["data"]["new"]["mode"] = 33261.into();
            }),
            // The old file removed before the new one was written.
            file_change_edited(3, (BASE + 22) * 1000, |e| {
                e["data"]["new"] = serde_json::Value::Null;
                e["data"]["change"] = "deleted".into();
                e["data"]["state"] = "absent".into();
            }),
            // The new file, too large for the agent to hash.
            file_change_edited(4, (BASE + 23) * 1000, |e| {
                e["data"]["new"]["sha256"] = serde_json::Value::Null;
                e["data"]["new"]["hash_status"] = "oversize".into();
                e["data"]["new"]["size"] = 15_000_000.into();
            }),
            // A dated copy of the old file at another path: no announcement names it.
            file_change_edited(5, (BASE + 24) * 1000, |e| {
                e["data"]["path"]["value"] = "app.conf.2026-11-11".into();
                e["data"]["path"]["bytes"] = 19.into();
            }),
        ],
    );
    poll_until_idle(&mut live, 30);
    // Observed inside the window, stored by the manager after it (it was away): announced.
    append(&s.export, &[file_change_line(6, NEW, (BASE + 25) * 1000)]);
    poll_until_idle(&mut live, 700);
    let found = decisions(&s.state);
    type Mark<'a> = (i64, Option<&'a str>, Option<&'a str>, Option<&'a str>);
    let marks: Vec<Mark<'_>> = found
        .iter()
        .map(|d| {
            (
                d.record,
                d.announcement.as_deref(),
                d.announcement_mismatch.as_deref(),
                d.announcement_hash_status.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        marks,
        vec![
            (1, Some("announcement_mismatch"), Some("no_content_hash"), Some("metadata_only")),
            (2, Some("announcement_mismatch"), Some("content_unchanged"), None),
            (3, Some("announcement_mismatch"), Some("removed"), None),
            (4, Some("announcement_mismatch"), Some("no_content_hash"), Some("oversize")),
            (5, None, None, None),
            (6, Some("announced"), None, None),
        ],
        "{found:?}"
    );
    let h = health(&live, 700);
    let by = &h["announcements"]["mismatch_by_reason"];
    assert_eq!((by["no_content_hash"].as_u64(), by["content_unchanged"].as_u64(), by["removed"].as_u64()), (Some(2), Some(1), Some(1)), "{h}");
    // Today's marks apart, as the daily brief counts them: the one the sensor sends no content for
    // on purpose could not be compared; the file too large to hash, the metadata change and the
    // removal are not explained. The three counts add up to today's mismatch marks.
    let a = &h["announcements"];
    assert_eq!(
        (a["unresolved"].as_u64(), a["not_comparable"].as_u64(), a["removals_completed"].as_u64()),
        (Some(3), Some(1), Some(0)),
        "{h}"
    );
    // Listed newest first: machine, path as display text, reason code, seconds ago.
    let listed = a["unresolved_list"].as_array().unwrap();
    assert_eq!(listed.len(), 3, "{h}");
    let rows: Vec<(&str, &str, &str)> =
        listed.iter().map(|r| (r[0].as_str().unwrap(), r[1].as_str().unwrap(), r[2].as_str().unwrap())).collect();
    assert_eq!(
        rows,
        vec![
            ("node-a.example.test", "/srv/example/watched/app.conf", "no_content_hash"),
            ("node-a.example.test", "/srv/example/watched/app.conf", "removed"),
            ("node-a.example.test", "/srv/example/watched/app.conf", "content_unchanged"),
        ]
    );
    assert!(listed.iter().all(|r| r[3].as_u64().is_some_and(|s| s < 86_400)), "{h}");
}

/// A marker table an older build made (without the reason code columns) is opened, its rows
/// kept, and its mismatches exported without a reason code.
#[test]
fn an_older_marker_table_is_extended_and_its_rows_are_kept() {
    let s = Setup::new();
    let site = s.site("shadow");
    let live = Live::open(s.options(&s.state, 256), &site, site.collector_id(), at(10)).unwrap();
    drop(live);
    {
        let conn = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
        conn.execute_batch(
            "DROP TABLE agent_announced; CREATE TABLE agent_announced(record INTEGER PRIMARY KEY, \
             marker TEXT NOT NULL CHECK(marker IN ('announced','announcement_mismatch')), reason TEXT, day INTEGER NOT NULL); \
             INSERT INTO agent_announced VALUES(41,'announcement_mismatch',NULL,0);",
        )
        .unwrap();
    }
    let live = Live::open(s.options(&s.state, 256), &site, site.collector_id(), at(11)).unwrap();
    drop(live);
    let conn = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
    let row: (String, Option<String>, Option<String>) = conn
        .query_row("SELECT marker,mismatch,hash_status FROM agent_announced WHERE record=41", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(row, ("announcement_mismatch".to_owned(), None, None));
}

/// A change announced beforehand is decided as its usual rule and level with the marker
/// `announced`, counted apart and not a first appearance; another hash, or the window passed,
/// is decided as usual and marked `announcement_mismatch`.
#[test]
fn an_announced_file_change_is_decided_as_usual_and_marked() {
    const NEW: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";
    let s = Setup::new();
    let site = s.site("shadow");
    let mut live = Live::open(s.options(&s.state, 256), &site, site.collector_id(), at(10)).unwrap();
    live.poll(at(10)).unwrap();
    let request = spudd::announce::Request {
        asset: "002",
        path: "/srv/example/watched/app.conf",
        sha256: NEW,
        valid_seconds: 600,
        reason: "upgrade of the watched app",
    };
    assert_eq!(spudd::announce::announce(&s.state, &request, BASE + 10).unwrap(), 1);
    append(&s.export, &[file_change_line(1, NEW, (BASE + 11) * 1000), file_change_line(2, &"e".repeat(64), (BASE + 12) * 1000)]);
    poll_until_idle(&mut live, 20);
    // Past the window: the same change again is a mismatch.
    append(&s.export, &[file_change_line(3, NEW, (BASE + 700) * 1000)]);
    poll_until_idle(&mut live, 700);
    let found = decisions(&s.state);
    assert_eq!(found.len(), 3);
    for d in &found {
        assert_eq!((d.outcome.as_str(), d.rule_id, d.rule_level), ("would_be_case", Some(550), Some(7)), "{d:?}");
    }
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(s.state.join(agent_feed::EVIDENCE_DB)).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let mut statement =
        db.conn().prepare("SELECT record,marker,reason,mismatch FROM agent_announced ORDER BY record").unwrap();
    let marks: Vec<(i64, String, Option<String>, Option<String>)> =
        statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().map(Result::unwrap).collect();
    let why = Some("upgrade of the watched app".to_owned());
    assert_eq!(
        marks,
        vec![
            (1, "announced".to_owned(), why.clone(), None),
            (2, "announcement_mismatch".to_owned(), why.clone(), Some("other_content".to_owned())),
            (3, "announcement_mismatch".to_owned(), why.clone(), Some("outside_window".to_owned())),
        ]
    );
    // The marks are in the decision export.
    let exported: Vec<(Option<String>, Option<String>, Option<String>)> = found
        .iter()
        .map(|d| (d.announcement.clone(), d.announcement_mismatch.clone(), d.announcement_reason.clone()))
        .collect();
    assert_eq!(
        exported,
        vec![
            (Some("announced".to_owned()), None, why.clone()),
            (Some("announcement_mismatch".to_owned()), Some("other_content".to_owned()), why.clone()),
            (Some("announcement_mismatch".to_owned()), Some("outside_window".to_owned()), why),
        ]
    );
    let h = health(&live, 700);
    assert_eq!(h["announcements"]["announced"], 1);
    assert_eq!(h["announcements"]["mismatch"], 2);
    assert_eq!(h["announcements"]["mismatch_by_reason"]["other_content"], 1, "{h}");
    assert_eq!(h["announcements"]["mismatch_by_reason"]["outside_window"], 1, "{h}");
    assert_eq!(h["announcements"]["mismatch_by_reason"]["no_content_hash"], 0, "{h}");
    assert_eq!(h["announcements"]["live"], 0, "its window has ended");
    // The announced one is no first appearance for closing (without the note it would be: it
    // is the first case of its rule on the machine), so none of the three is held as one. A
    // change to a watched file is still held for what it is.
    let closing = live.health(at(700)).unwrap()["closing"].clone();
    assert_eq!(closing["decided_today"], 3, "{closing}");
    assert!(closing["never_holds_today"].get("never_first_appearance").is_none(), "{closing}");
    assert_eq!(closing["never_holds_today"]["never_keys_tasks_services_or_accounts"], 3, "{closing}");
}

/// What the agent now says about a file change (`settled`, `replaces`). A removal followed
/// within the agent's window by the announced replacement (`remove_then_add`) is paired with it:
/// the removal stays a `removed` mismatch, the replacement stays `announced` and names the
/// removal's record, and health counts the pair apart. Nothing about any rule or level changes
/// (the same records without the announcement are decided the same). A removal nobody completes,
/// one the agent does not link, one completed with other content, and an open file with other
/// content stay mismatches. The pairing survives a restart between the two records.
#[test]
fn an_announced_replacement_done_as_remove_then_add_completes_its_removal() {
    const NEW: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE.lines().nth(12).unwrap()).unwrap();
    let old = fixture["data"]["old"]["sha256"].clone();
    let removal = |seq: i64, at: i64| {
        file_change_edited(seq, at * 1000, |e| {
            e["data"]["new"] = serde_json::Value::Null;
            e["data"]["change"] = "deleted".into();
            e["data"]["state"] = "absent".into();
            e["data"]["settled"] = "quiet".into();
            e["data"]["replaces"] = serde_json::Value::Null;
        })
    };
    let addition = |seq: i64, at: i64, sha: &str, how: &str, removed: i64, settled: &str| {
        let (old, sha, how) = (old.clone(), sha.to_owned(), how.to_owned());
        file_change_edited(seq, at * 1000, move |e| {
            e["data"]["old"] = serde_json::Value::Null;
            e["data"]["new"]["sha256"] = sha.into();
            e["data"]["settled"] = settled.into();
            e["data"]["replaces"] = serde_json::json!({"how": how, "sha256": old, "inode": 5, "removed_ms": removed * 1000});
        })
    };
    let lines = || -> Vec<Vec<u8>> {
        vec![
            removal(1, BASE + 20),
            // The announced replacement of record 1, 4 s later.
            addition(2, BASE + 24, NEW, "remove_then_add", BASE + 20, "closed"),
            // A removal nothing completes.
            removal(3, BASE + 40),
            // Linked to a removal time that is not record 3's: not its replacement.
            addition(4, BASE + 44, NEW, "remove_then_add", BASE + 43, "closed"),
            // The agent says this one was a rename: no removal is meant.
            addition(5, BASE + 46, NEW, "rename", BASE + 40, "closed"),
            // A removal followed by other content, and the same by an open file.
            removal(6, BASE + 60),
            addition(7, BASE + 63, &"e".repeat(64), "remove_then_add", BASE + 60, "closed"),
            addition(8, BASE + 64, &"f".repeat(64), "remove_then_add", BASE + 60, "open"),
        ]
    };
    let run = |announce: bool, restart: bool| {
        let s = Setup::new();
        let site = s.site("shadow");
        let mut live = Live::open(s.options(&s.state, 256), &site, site.collector_id(), at(10)).unwrap();
        live.poll(at(10)).unwrap();
        if announce {
            let request = spudd::announce::Request {
                asset: "002",
                path: "/srv/example/watched/app.conf",
                sha256: NEW,
                valid_seconds: 600,
                reason: "upgrade of the watched app",
            };
            spudd::announce::announce(&s.state, &request, BASE + 10).unwrap();
        }
        let all = lines();
        append(&s.export, &all[..1]);
        poll_until_idle(&mut live, 20);
        let mut live = if restart {
            drop(live);
            Live::open(s.options(&s.state, 256), &site, site.collector_id(), at(21)).unwrap()
        } else {
            live
        };
        append(&s.export, &all[1..]);
        poll_until_idle(&mut live, 30);
        poll_until_idle(&mut live, 700);
        let found = decisions(&s.state);
        let h = health(&live, 700);
        let mut raw = Vec::new();
        agent_decide::export_decisions(&s.state, 0, 253_402_300_799, &mut raw).unwrap();
        (found, h, String::from_utf8(raw).unwrap())
    };
    let (plain, _, _) = run(false, false);
    for restart in [false, true] {
        let (found, h, raw) = run(true, restart);
        assert_eq!(found.len(), 8, "{found:?}");
        // Rule, level and outcome are exactly those of the same records with no announcement.
        let shape = |d: &DecisionLine| (d.record, d.outcome.clone(), d.rule_id, d.rule_level);
        assert_eq!(found.iter().map(shape).collect::<Vec<_>>(), plain.iter().map(shape).collect::<Vec<_>>());
        type Mark<'a> = (i64, Option<&'a str>, Option<&'a str>, Option<i64>);
        let marks: Vec<Mark<'_>> = found
            .iter()
            .map(|d| (d.record, d.announcement.as_deref(), d.announcement_mismatch.as_deref(), d.announcement_completes))
            .collect();
        assert_eq!(
            marks,
            vec![
                (1, Some("announcement_mismatch"), Some("removed"), None),
                (2, Some("announced"), None, Some(1)),
                (3, Some("announcement_mismatch"), Some("removed"), None),
                (4, Some("announced"), None, None),
                (5, Some("announced"), None, None),
                (6, Some("announcement_mismatch"), Some("removed"), None),
                (7, Some("announcement_mismatch"), Some("other_content"), None),
                (8, Some("announcement_mismatch"), Some("still_being_written"), None),
            ],
            "restart {restart}: {found:?}"
        );
        // Only the lines that carry something new are version 4.
        let schemas: Vec<&str> = raw.lines().map(|l| if l.contains("\"spudguard.agent-decision.v4\"") { "v4" } else { "v3" }).collect();
        assert_eq!(schemas, vec!["v3", "v4", "v3", "v3", "v3", "v3", "v3", "v4"]);
        let a = &h["announcements"];
        assert_eq!((a["announced"].as_u64(), a["mismatch"].as_u64()), (Some(3), Some(5)), "{h}");
        assert_eq!((a["removal_completed"].as_u64(), a["mismatch_not_completed"].as_u64()), (Some(1), Some(4)), "{h}");
        assert_eq!(a["mismatch_by_reason"]["removed"], 3, "{h}");
        assert_eq!(a["mismatch_by_reason"]["still_being_written"], 1, "{h}");
        // Today apart: the completed removal is explained; two removals nothing completed, other
        // content and an open file are not.
        assert_eq!(
            (a["unresolved"].as_u64(), a["not_comparable"].as_u64(), a["removals_completed"].as_u64()),
            (Some(4), Some(0), Some(1)),
            "{h}"
        );
        let codes: Vec<&str> = a["unresolved_list"].as_array().unwrap().iter().map(|r| r[2].as_str().unwrap()).collect();
        assert_eq!(codes, vec!["still_being_written", "other_content", "removed", "removed"], "{h}");
    }
}

/// A burst of 2,000 records from one device within one second, as the audit source delivers
/// after a window closes. Reports the reorder buffer at its peak: the records the engine
/// holds and their stored bytes. Without the burst hold the engine's per-device bound
/// (`spud_detect::REORDER_EVENTS_PER_ASSET`, 128 records) released 1,872 of them early; with
/// the hold (on, as long as the window) the whole burst waits for its turn, well inside the
/// hard bound of `spud_detect::BURST_EVENTS_PER_ASSET`: nothing is released early, none is
/// late, and every one is decided exactly once.
#[test]
fn a_burst_of_two_thousand_records_in_one_second_is_judged_in_order() {
    const BURST: i64 = 2000;
    let s = Setup::new();
    let second = BASE + 100;
    let burst: Vec<Vec<u8>> =
        (1..=BURST).map(|n| line(NAMED, n, Kind::Quiet, second * 1000 + (n * 999) / BURST)).collect();
    append(&s.export, &burst);
    let site = s.site("shadow");
    let mut live = s.open(&site, 200);
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(s.state.join(agent_feed::EVIDENCE_DB)).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let (mut peak_held, mut peak_bytes) = (0u64, 0i64);
    // At most 64 records are decided a poll: 2,000 are all read well within 60 polls.
    for _ in 0..60 {
        live.poll(at(200)).unwrap();
        let h = health(&live, 200);
        let held = h["event_time"]["held"].as_u64().unwrap();
        if held >= peak_held {
            peak_held = held;
            // Stored bytes of the records the engine holds: read, not yet decided.
            peak_bytes = db
                .conn()
                .query_row(
                    "SELECT coalesce(sum(length(r.record)),0) FROM agent_records r WHERE r.id>?1 AND r.id<=?2 \
                     AND NOT EXISTS(SELECT 1 FROM agent_decisions d WHERE d.record=r.id)",
                    [h["position"].as_i64().unwrap(), h["event_time"]["read_through"].as_i64().unwrap()],
                    |r| r.get(0),
                )
                .unwrap();
        }
    }
    poll_until_idle(&mut live, 200);
    let h = health(&live, 200 + SETTLE);
    let found = decisions(&s.state);
    assert_eq!(found.iter().map(|d| d.record).collect::<Vec<_>>(), (1..=BURST).collect::<Vec<_>>(), "each once");
    assert!(found.iter().all(|d| !d.late && !d.forced), "none late and none released early");
    eprintln!("burst of {BURST} in one second: peak held {peak_held} records, {peak_bytes} stored bytes");
    assert_eq!(peak_held, u64::try_from(BURST).unwrap(), "the whole burst waited for its turn");
    assert!(usize::try_from(peak_held).unwrap() <= spud_detect::BURST_EVENTS_PER_ASSET);
    assert_eq!(h["forced_records"], 0);
    assert_eq!(h["late_records"], 0);
    let e = &h["event_time"];
    assert_eq!((e["released_early"].as_u64(), e["order_lost"].as_u64()), (Some(0), Some(0)), "{e}");
    assert_eq!(e["burst_hold_seconds"].as_u64(), Some(agent_decide::DEFAULT_REORDER_SECONDS));
    assert_eq!(e["held"], 0);
}

/// Over the burst hold's hard bound for one machine the oldest records are still released
/// early (`released_early`, harmless while the source keeps its order: none of them is late),
/// and a straggler older than one already let go, but inside the window of the machine's newest
/// record, is judged without its place in the order: `late`, and counted in `order_lost`.
#[test]
fn over_the_hard_bound_a_straggler_behind_an_early_release_counts_as_order_lost() {
    let hard = i64::try_from(spud_detect::BURST_EVENTS_PER_ASSET).unwrap();
    let burst = hard + 40;
    let s = Setup::new();
    let second = BASE + 100;
    let mut all: Vec<Vec<u8>> = (1..=burst).map(|n| line(NAMED, n, Kind::Quiet, second * 1000 + (n * 999) / burst)).collect();
    // Inside the window of the newest record, older than the ones let go early.
    all.push(line(NAMED, burst + 1, Kind::Quiet, (second - 1) * 1000));
    append(&s.export, &all);
    let site = s.site("shadow");
    let mut live = s.open(&site, 200);
    // At most 64 records are read a poll: every record is read within these polls at one time.
    for _ in 0..(burst / 64 + 4) {
        live.poll(at(200)).unwrap();
    }
    poll_until_idle(&mut live, 200);
    let h = health(&live, 200 + SETTLE);
    let found = decisions(&s.state);
    assert_eq!(found.len(), usize::try_from(burst + 1).unwrap(), "each once");
    let early = found.iter().filter(|d| d.forced).count();
    assert_eq!(early, 40, "only what went over the hard bound");
    assert!(found.iter().filter(|d| d.record <= burst).all(|d| !d.late), "the burst kept its own order");
    let straggler = found.iter().find(|d| d.record == burst + 1).unwrap();
    assert!(straggler.late);
    let e = &h["event_time"];
    assert_eq!((e["released_early"].as_u64(), e["order_lost"].as_u64()), (Some(40), Some(1)), "{e}");
    assert_eq!(h["late_records"], 1);
}

/// A symbolic link announced with its target (`announce-change --link-target`): the agent sends
/// the target's hash and no content hash, and the record is `announced`. A link to another
/// target, a regular file where the link was announced, and a link at a path announced by
/// content hash are mismatches with the reasons they always had.
#[test]
fn a_link_announced_with_its_target_is_announced_and_nothing_else_is() {
    const NEW: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";
    const TARGET: &str = "/etc/systemd/system/example.service";
    let target_hash = |t: &str| spud_proto::digest::sha256_hex(t.as_bytes()).as_str().to_owned();
    let s = Setup::new();
    let site = s.site("shadow");
    let mut live = Live::open(s.options(&s.state, 256), &site, site.collector_id(), at(10)).unwrap();
    live.poll(at(10)).unwrap();
    let link = spudd::announce::LinkRequest {
        asset: "002",
        path: "/srv/example/watched/example.service",
        link_target: TARGET,
        valid_seconds: 600,
        reason: "enable at boot",
    };
    spudd::announce::announce_link(&s.state, &link, BASE + 10).unwrap();
    let other = spudd::announce::LinkRequest { path: "/srv/example/watched/other.service", ..link.clone() };
    spudd::announce::announce_link(&s.state, &other, BASE + 10).unwrap();
    let content = spudd::announce::Request {
        asset: "002",
        path: "/srv/example/watched/app.conf",
        sha256: NEW,
        valid_seconds: 600,
        reason: "upgrade",
    };
    spudd::announce::announce(&s.state, &content, BASE + 10).unwrap();
    let as_link = |name: &'static str, target: String| {
        move |e: &mut serde_json::Value| {
            e["data"]["change"] = "added".into();
            e["data"]["old"] = serde_json::Value::Null;
            e["data"]["new"]["kind"] = "symlink".into();
            e["data"]["new"]["sha256"] = serde_json::Value::Null;
            e["data"]["new"]["hash_status"] = "link".into();
            e["data"]["new"]["link_sha256"] = target.into();
            e["data"]["path"]["value"] = name.into();
            e["data"]["path"]["bytes"] = name.len().into();
        }
    };
    append(
        &s.export,
        &[
            file_change_edited(1, (BASE + 20) * 1000, as_link("example.service", target_hash(TARGET))),
            file_change_edited(2, (BASE + 21) * 1000, as_link("other.service", target_hash("/etc/systemd/system/elsewhere.service"))),
            // A regular file where the link was announced.
            file_change_edited(3, (BASE + 22) * 1000, |e| {
                e["data"]["path"]["value"] = "example.service".into();
                e["data"]["path"]["bytes"] = 15.into();
            }),
            // A link where a file was announced by content hash.
            file_change_edited(4, (BASE + 23) * 1000, as_link("app.conf", target_hash(TARGET))),
        ],
    );
    poll_until_idle(&mut live, 30);
    let found = decisions(&s.state);
    type Mark<'a> = (i64, Option<&'a str>, Option<&'a str>, Option<&'a str>, Option<&'a str>);
    let marks: Vec<Mark<'_>> = found
        .iter()
        .map(|d| {
            (
                d.record,
                d.announcement.as_deref(),
                d.announcement_mismatch.as_deref(),
                d.announcement_hash_status.as_deref(),
                d.announcement_reason.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        marks,
        vec![
            (1, Some("announced"), None, None, Some("enable at boot")),
            (2, Some("announcement_mismatch"), Some("no_content_hash"), Some("link"), Some("enable at boot")),
            (3, Some("announcement_mismatch"), Some("other_content"), None, Some("enable at boot")),
            (4, Some("announcement_mismatch"), Some("no_content_hash"), Some("link"), Some("upgrade")),
        ],
        "{found:?}"
    );
}

/// The command takes exactly one of `--sha256` and `--link-target`, and refuses a hostile target
/// before it writes anything.
#[test]
fn announce_change_takes_a_content_hash_or_a_link_target_but_not_both() {
    const NEW: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";
    let s = Setup::new();
    // The marker a running manager's state directory has.
    fs::write(s.state.join("SHADOW-LIVE"), b"").unwrap();
    let state = s.state.to_str().unwrap();
    let run = |extra: &[&str]| {
        let mut args = vec!["announce-change", "--state", state, "--asset", "002", "--path", "/etc/x.wants/y.service"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--valid-seconds", "300", "--reason", "enable at boot"]);
        std::process::Command::new(env!("CARGO_BIN_EXE_spudd")).args(&args).output().unwrap()
    };
    let note = s.state.join(spudd::announce::FILE);
    for refused in [vec![], vec!["--sha256", NEW, "--link-target", "/etc/y.service"], vec!["--link-target", "y.service"], vec!["--link-target", "/a\u{1b}b"]] {
        let out = run(&refused);
        assert!(!out.status.success(), "{refused:?}");
        assert!(!note.exists(), "{refused:?}");
    }
    let out = run(&["--link-target", "/etc/y.service"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(printed, serde_json::json!({"announced": true, "live_announcements": 1, "link": true}));
    let out = run(&["--sha256", NEW]);
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(printed, serde_json::json!({"announced": true, "live_announcements": 2}));
}

/// Review 2026-11-27, decisions F7: the baseline's first time is the record's own time, but never
/// more than two weeks before the manager stored it: a record whose machine says it was observed
/// 90 days ago shows no 90-day history.
#[test]
fn the_baseline_never_counts_a_record_earlier_than_its_storing_allows() {
    let s = Setup::new();
    append(&s.export, &[line(NAMED, 1, Kind::Fail, (BASE - 90 * 86_400) * 1000), line(NAMED, 2, Kind::Fail, (BASE + 5) * 1000)]);
    let site = s.site("shadow");
    let mut live = s.open(&site, 10);
    poll_until_idle(&mut live, 10);
    drop(live);
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(s.state.join("agent-evidence.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let (first, last, seen): (i64, i64, i64) = db
        .conn()
        .query_row("SELECT min(first),max(last),sum(seen) FROM agent_shape_seen", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap();
    let outcomes: Vec<(i64, String)> = decisions(&s.state).into_iter().map(|d| (d.record, d.outcome)).collect();
    assert_eq!(outcomes, [(1, "would_be_case".to_owned()), (2, "would_be_case".to_owned())]);
    assert_eq!(seen, 2, "{first} {last}");
    assert_eq!(first, BASE + 10 - 14 * 86_400, "first {first}, stored at {}", BASE + 10);
    assert_eq!(last, BASE + 5);
}
