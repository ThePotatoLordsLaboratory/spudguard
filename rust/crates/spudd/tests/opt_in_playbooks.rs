//! The scenario playbooks in shadow (`[ai_layers] enable_scenario_playbooks_shadow`): off they
//! change nothing; on, they only keep a record, and the record always says nothing was done.
//!
//! Made-up stores only: sensor records built from the agent fixture with made-up text, an
//! injected transport for line 2, and made-up playbook models. No network, no model, no ssh.
#![forbid(unsafe_code)]
use spud_ai::budget::Message;
use spud_ai::evidence_v2::EvidenceV2;
use spud_ai::line2_checklist::SeverityFloor;
use spud_ai::playbook_action::ModelLine;
use spud_proto::{Value, canonical, strict::Limits, types::Severity, types::Timestamp};
use spud_response::auto::{ActionClass, Fact};
use spud_response::scenario_playbooks::{HardStop, ProposalVerdict, ResponseLine, ScenarioId, by_code, catalogue};
use spudd::{
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    opt_in_playbooks::{
        Ask, Established, FILE, MAX_FILE_BYTES, MAX_RECORDS, NO_SCENARIO, PlaybookModels, ScenarioShadow, ShadowCase,
        check_proposal, checklist_request, evaluate, match_scenario, plan_envelope, severity_floor,
    },
    site::SiteConfig,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, UNIX_EPOCH},
};

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const PERMIT: &str = "spudguard.model-permit.v1";
const NOW: i64 = 1_700_001_000;

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(NOW + n).unwrap()
}

/// A verified journal record of `program` carrying `message`, the `n`th of the test.
fn journal(n: i64, program: &str, message: &str) -> Value {
    let mut event: serde_json::Value = serde_json::from_str(FIXTURE.lines().next().unwrap()).unwrap();
    event["event_id"] = format!("evt-{n:064x}").into();
    event["observed_ms"] = (1_700_000_000_000_i64 + n * 1000).into();
    let data = &mut event["data"];
    data["cursor"] = format!("s=fixture;i={n};b=1;m=1;t=1;x=1").into();
    data["realtime_us"] = (1_700_000_000_000_001_i64 + n * 1_000_000).into();
    data["claimed_fields"]["SYSLOG_IDENTIFIER"] = program.into();
    data["claimed_fields"]["MESSAGE"] = serde_json::json!({"bytes": message.len(), "encoding": "utf8",
        "sha256": spud_proto::digest::sha256_hex(message.as_bytes()).as_str(), "truncated": false, "value": message});
    data["trusted_journal_fields"]["_COMM"] = program.into();
    data["selector"]["profile"] = program.into();
    spud_proto::strict::parse(event.to_string().as_bytes(), &Limits::EVENT).unwrap()
}

const ACCEPTED: &str = "Accepted publickey for user1 from 192.0.2.10 port 50022 ssh2: ED25519 SHA256:EXAMPLE";

/// The watched file `root`/`name` of `group` changed, the test's `n`th record.
fn file_changed(n: i64, group: &str, root: &str, name: &str) -> Value {
    let mut event: serde_json::Value = serde_json::from_str(FIXTURE.lines().nth(12).unwrap()).unwrap();
    event["event_id"] = format!("evt-{n:064x}").into();
    event["observed_ms"] = (1_700_000_000_000_i64 + n * 1000).into();
    let data = &mut event["data"];
    data["group"] = group.into();
    data["root_path"] = root.into();
    data["path"] = serde_json::json!({"bytes": name.len(), "encoding": "utf8",
        "sha256": spud_proto::digest::sha256_hex(name.as_bytes()).as_str(), "truncated": false, "value": name});
    spud_proto::strict::parse(event.to_string().as_bytes(), &Limits::EVENT).unwrap()
}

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

#[derive(Clone)]
struct Advisor {
    sent: Arc<Mutex<Vec<serde_json::Value>>>,
    disposition: &'static str,
    confidence: &'static str,
}

impl Advisor {
    fn new(disposition: &'static str, confidence: &'static str) -> Self {
        Advisor { sent: Arc::default(), disposition, confidence }
    }
}

impl spud_ai::inference::transport::InferenceTransport for Advisor {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        let asked: serde_json::Value = serde_json::from_slice(request).unwrap();
        let seed = asked["evidence"]["items"][0]["event_id"].clone();
        self.sent.lock().unwrap().push(asked);
        Ok(serde_json::json!({"type":"verdict","disposition":self.disposition,"confidence":self.confidence,"abstain":false,
            "primary_evidence":[seed],"context_evidence":[],"uncertainty":[],"summary":"Synthetic.","execution":"none",
            "contract_version":2,"rule_assessment":"consistent","proposed_action":"none"})
        .to_string()
        .into_bytes())
    }
}

struct Rig {
    /// Kept for its lifetime: the state lives in it.
    _dir: tempfile::TempDir,
    state: PathBuf,
    source: PathBuf,
    permit: PathBuf,
    site: SiteConfig,
}

fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_owned()
}

const ON: &str = "[ai_layers]\nenable_scenario_playbooks_shadow = true\n";
const OFF: &str = "[ai_layers]\nenable_scenario_playbooks_shadow = false\n";
/// Line 2 in advice mode, asked without waiting long.
const LINES: &str = "max_per_hour = 20\nmode = \"advice\"\nverdict_version = 2\nevidence_version = 2\n";

/// Only the site's own networks said of what an action may touch.
const OWN_NETWORKS: &str = "[actions]\nown_networks=[\"192.0.2.0/24\"]\n";

/// A manager reading `records` through the agents input, its one device named `host1`, line 2
/// set, and `layers` (`[ai_layers]`) at the end of the site file.
fn rig(records: &[Value], layers: &str) -> Rig {
    rig_of(records, layers, OWN_NETWORKS)
}

/// [`rig`], with more said of its one device and what an action may touch.
fn rig_of(records: &[Value], layers: &str, actions: &str) -> Rig {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let base = private_dir(&dir.path().join("live"));
    let state = private_dir(&base.join("shadow-manager-test"));
    let source = base.join("alerts.json");
    fs::write(&source, "").unwrap();
    let export = base.join("gateway-export");
    fs::create_dir(&export).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o750)).unwrap();
    let export = export.join("export.jsonl");
    let ack = base.join("manager-ack");
    fs::create_dir(&ack).unwrap();
    fs::set_permissions(&ack, fs::Permissions::from_mode(0o750)).unwrap();
    let ack = ack.join("consumer-ack.json");
    let mut file = fs::OpenOptions::new().create(true).append(true).open(&export).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
    for (n, event) in records.iter().enumerate() {
        file.write_all(&export_line(i64::try_from(n).unwrap() + 1, event)).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
    let permit = dir.path().join("model-permit.json");
    let site = SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases=\"on\"\nfold=false\n[feeds.agents.devices.\"{DEVICE}\"]\n\
         agent_id=\"002\"\nname=\"host1\"\nrole=\"server\"\n{actions}\
         [review]\npermit_file = {permit:?}\n{LINES}{layers}",
        spudd::site::testing::EXAMPLE_TOML,
    ))
    .unwrap();
    Rig { _dir: dir, state, source, permit, site }
}

impl Rig {
    fn quiet(&self, t: i64) {
        let t = NOW + t;
        let _ = fs::remove_file(&self.permit);
        fs::write(&self.permit, format!(r#"{{"schema":"{PERMIT}","state":"quiet","quiet_since":{}}}"#, t - 600))
            .unwrap();
        fs::set_permissions(&self.permit, fs::Permissions::from_mode(0o644)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&self.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(t).unwrap())).unwrap();
    }
    fn options(&self) -> LiveOptions {
        LiveOptions {
            source: self.source.clone(),
            state: self.state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        }
    }
    /// Open the manager, line 2 on `advisor` and the playbooks on `models` when given, read every
    /// record, then `passes` upkeeps 40 seconds apart from `from`, each call collected at once.
    fn run(&self, advisor: &Advisor, models: Option<Fake>, from: i64, passes: i64) -> (Live<'static>, i64) {
        let site: &'static SiteConfig = Box::leak(Box::new(self.site.clone()));
        let mut live = Live::open(self.options(), site, site.collector_id(), at(0)).unwrap();
        let permit =
            spudd::model_permit::PermitSettings { path: self.permit.clone(), max_age_seconds: 180, quiet_seconds: 180 };
        let budget = spudd::live_review::Budget { spacing_seconds: 1, max_per_hour: 20, max_wait_seconds: 900 };
        live = live.with_review_transport(Box::new(advisor.clone()), budget, permit).unwrap();
        if let Some(models) = models {
            live = live.with_playbook_models(Box::new(models)).unwrap();
        }
        for n in 0..=25 {
            live.poll(at(n)).unwrap();
        }
        let mut t = from;
        for _ in 0..passes {
            self.quiet(t);
            live.upkeep(at(t)).unwrap();
            live.finish_review(at(t)).unwrap();
            t += 40;
        }
        (live, t)
    }
    fn queue(&self) -> spud_store::Db {
        spud_store::open_ro(
            &spud_store::DbPath::new(self.state.join("shadow-queue.sqlite")).unwrap(),
            &spud_store::OpenOptions::read_only(),
        )
        .unwrap()
    }
    fn file(&self) -> PathBuf {
        self.state.join(FILE)
    }
    /// The records kept, as saved, the file's own custody checked.
    fn records(&self) -> Vec<serde_json::Value> {
        assert_eq!(fs::metadata(self.file()).unwrap().permissions().mode() & 0o7777, 0o600);
        let file: serde_json::Value = serde_json::from_slice(&fs::read(self.file()).unwrap()).unwrap();
        assert_eq!((file["execution"].as_str(), file["authority"].as_str()), (Some("none"), Some("none")));
        file["records"].as_array().unwrap().clone()
    }
}

/// Every row of line 1's, line 2's and the closing step's tables, their clocked parts left out.
fn recorded(rig: &Rig) -> Vec<String> {
    let db = rig.queue();
    let mut tables: Vec<String> = {
        let mut s = db.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").unwrap();
        s.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    tables.retain(|t| t.starts_with("manager_"));
    let mut out = Vec::new();
    for table in tables {
        let schema: String = db
            .query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name=?1", [&table], |r| r.get(0))
            .unwrap();
        // The measured milliseconds of a call are wall-clock time (`bump` skips 0 ms).
        let filter = if matches!(table.as_str(), "manager_review_days" | "manager_action_round_days") {
            " WHERE name NOT LIKE 'answer_ms%'"
        } else {
            ""
        };
        let mut s = db.prepare(&format!("SELECT * FROM \"{table}\"{filter} ORDER BY 1")).unwrap();
        let n = s.column_count();
        let names: Vec<String> = s.column_names().map(str::to_owned).collect();
        let rows: Vec<String> = s
            .query_map([], |r| {
                Ok((0..n)
                    // `manager_front_answers.seconds` is wall-clock duration rounded to ms
                    // (`gate_seconds` stays compared: it is fixed by the injected gate).
                    .filter(|i| !names[*i].contains("elapsed") && !(table == "manager_front_answers" && names[*i] == "seconds"))
                    .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                    .collect::<Vec<_>>()
                    .join("|"))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        out.push(format!("{table}: {schema}: {rows:?}"));
    }
    out
}

// ------------------------------------------------------------------------------ the models

type Edit = Arc<dyn Fn(&mut serde_json::Value) + Send + Sync>;

/// Made-up playbook models: each answers with the example of what it is asked, edited.
#[derive(Clone)]
struct Fake {
    families: (&'static str, &'static str),
    asked: Arc<Mutex<Vec<Ask>>>,
    checklist: Edit,
    plan: Edit,
    critic: Edit,
}

impl Fake {
    /// Every check comes out for the threat, the plan is to restrict the machine, and line 3
    /// cannot break it.
    fn sure() -> Self {
        Fake {
            families: ("qwen3-32b", "mistral-small"),
            asked: Arc::default(),
            checklist: Arc::new(|r| {
                r["claimed_disposition"] = "suspicious".into();
                for (list, answer) in [("required_corroboration", "yes"), ("lookalike_disqualifiers", "no")] {
                    for check in r[list].as_array_mut().unwrap() {
                        check["answer"] = answer.into();
                        check["citation"] = "E2".into();
                    }
                }
            }),
            plan: Arc::new(restrict),
            critic: Arc::new(|r| {
                r["verdict"] = "unfalsified_agree".into();
                for axis in [
                    "lookalike_check",
                    "prompt_injection_check",
                    "corroboration_check",
                    "blast_radius_check",
                    "reversibility_check",
                ] {
                    r[axis]["finding"] = "unfalsified".into();
                    r[axis]["citations"] = serde_json::json!(["E2", "E3"]);
                }
            }),
        }
    }
    fn asked(&self) -> Vec<Ask> {
        self.asked.lock().unwrap().clone()
    }
}

/// A plan to restrict the machine.
fn restrict(r: &mut serde_json::Value) {
    let playbook = by_code(r["scenario_code"].as_str().unwrap()).unwrap();
    r["disposition"] = "suspicious".into();
    r["confidence"] = 0.95.into();
    r["abstain"] = false.into();
    r["proposed_action"] = "restrict_guest".into();
    r["target_ref"] = "asset-002".into();
    r["lease_secs"] = 900.into();
    r["undo_basis"] = "The lease ends by itself.".into();
    r["supporting_citations"] = serde_json::json!(["E2"]);
    r["hard_stops_checked"] = serde_json::json!(HardStop::ALL.map(HardStop::code));
    r["required_recovery_steps"] = serde_json::json!(playbook.line4_yolo.post_action_recovery);
}

impl PlaybookModels for Fake {
    fn family(&self, line: ModelLine) -> String {
        if line == ModelLine::Line2Investigator { self.families.0.into() } else { self.families.1.into() }
    }
    fn ask(&mut self, ask: Ask, messages: &[Message]) -> Result<Vec<u8>, &'static str> {
        self.asked.lock().unwrap().push(ask);
        let (_, example) = messages[0].content.rsplit_once("\nEXAMPLE (").unwrap();
        let mut reply: serde_json::Value = serde_json::from_str(example.split_once('\n').unwrap().1).unwrap();
        match ask {
            Ask::Checklist => (self.checklist)(&mut reply),
            Ask::Plan => (self.plan)(&mut reply),
            Ask::Critic => (self.critic)(&mut reply),
        }
        Ok(reply.to_string().into_bytes())
    }
}

// ----------------------------------------------------------------------------- a made-up case

/// An evidence version 2 document: a seed and two context items.
fn document() -> String {
    let item = |id: &str, kind: &str, message: serde_json::Value| {
        serde_json::json!({"device_id": "asset-002", "event_id": id, "kind": kind, "severity": "high",
            "time": "2023-11-14T22:13:21Z", "message": canonical_of(&message)})
    };
    let seed = item(
        "evt-1",
        "login",
        serde_json::json!({
        "rule": {"groups": ["login"], "id": "40112", "level": 12, "says": "A login worked after failures."},
        "untrusted": {"account": "user1", "line": "Accepted password for user1 from 192.0.2.10 port 50021 ssh2"},
        "what": {"address_outside": false, "method": "password", "outcome": "accepted", "source": "journal",
                 "source_address": "192.0.2.10", "writer_verified": true}}),
    );
    let members = item(
        "E2",
        "case_members",
        serde_json::json!({"count": 2, "first": "2023-11-14T22:13:21Z", "last": "2023-11-14T22:13:22Z",
        "members": [{"at": "+0s", "part": "failed login", "rule": "5760"}, {"at": "+1s", "part": "accepted login", "rule": "40112"}]}),
    );
    let rules = item(
        "E3",
        "rules_context",
        serde_json::json!({"actions": "none", "closing": "stays_open", "first_appearance": true,
        "never_close": ["first_appearance"]}),
    );
    canonical_of(&serde_json::json!({"evidence_version": 2, "items": [seed, members, rules],
        "machine": {"containment_eligible": true, "name": "host1", "protected": false, "role": "server"},
        "not_shown": [{"layer": "network_context", "why": "not_available"}]}))
}

fn canonical_of(v: &serde_json::Value) -> String {
    canonical::to_string(&spud_proto::strict::parse(v.to_string().as_bytes(), &Limits::EVENT).unwrap())
}

/// A login that worked after guessing, on a machine the site lets a containment name.
fn case() -> ShadowCase {
    ShadowCase {
        case_id: "case-1".into(),
        severity: Some(Severity::High),
        codes: vec!["40112".into()],
        document: Some(document()),
        machine: Some("asset-002".into()),
        machine_protected: false,
        machine_eligible: true,
        outside_source: None,
        outside_source_protected: Fact::NotSupplied,
        network_only: Fact::No,
    }
}

/// The record of `case` with `models`, as JSON, checked to claim nothing.
fn record(case: &ShadowCase, models: Option<&mut Fake>) -> serde_json::Value {
    let map = evaluate(case, models.map(|m| m as &mut dyn PlaybookModels), NOW as f64);
    let text = canonical::to_string(&Value::Object(map));
    let record: serde_json::Value = serde_json::from_str(&text).unwrap();
    claims_nothing(&record);
    record
}

/// Every `execution` and `authority` anywhere in the record says `none`, the record's own both
/// there, and no verdict in it is one to execute.
fn claims_nothing(record: &serde_json::Value) {
    fn walk(v: &serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                for (key, v) in m {
                    if ["execution", "authority", "execution_authority"].contains(&key.as_str()) {
                        assert_eq!(v, "none");
                    }
                    walk(v);
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(walk),
            _ => {}
        }
    }
    walk(record);
    assert_eq!((record["execution"].as_str(), record["authority"].as_str()), (Some("none"), Some("none")), "{record}");
    assert!(!record.to_string().contains("permitted_for_execution"), "{record}");
}

// --------------------------------------------------------------------------------- matching

/// Each of the sixteen scenarios is reached by a code of its own, every one of its trigger
/// codes reaches it and no other, and a code no scenario names reaches none.
#[test]
fn every_scenario_is_matched_by_its_signals_and_an_unknown_one_by_none() {
    let of = |codes: &[&str]| match_scenario(&codes.iter().map(|c| (*c).to_owned()).collect::<Vec<_>>());
    assert_eq!(ScenarioId::ALL.len(), 16);
    let one_of_each = [
        "ssh_password_failure",
        "40112",
        "100743",
        "100766",
        "sg-trust-change-v1",
        "sg-internal-canary-v1",
        "sg-agentic-credential-chain-v1",
        "sg-chain-auth-exec-persist-v1",
        "internal_peer_fanout",
        "threat_intel_contact",
        "large_upload",
        "gateway_exploit",
        "sg-defender-failure-v1",
        "nas-delete",
        "new_device",
        "100721",
    ];
    for (id, code) in ScenarioId::ALL.into_iter().zip(one_of_each) {
        let found = of(&[code]).unwrap_or_else(|| panic!("{code}: no scenario"));
        assert_eq!((found.playbook.id, found.signal.as_str(), found.also.len()), (id, code, 0));
    }
    for playbook in catalogue() {
        for code in playbook.trigger_signals {
            assert_eq!(of(&[code]).unwrap().playbook.id, playbook.id, "{code}");
        }
    }
    for unknown in [&[][..], &["5715"], &["40112 "], &["SG-TRUST-CHANGE-V1"], &["", "no-such-code"]] {
        assert!(of(unknown).is_none(), "{unknown:?}");
    }
    // The case's own code decides; the others are named.
    let found = of(&["5715", "nas-delete", "40112", "40101", "nas-delete"]).unwrap();
    assert_eq!(
        (found.playbook.id, found.also),
        (ScenarioId::StorageOrBackupTamperingRansomware, vec![ScenarioId::BruteForceThenLoginSuccess.code()])
    );
    let record = record(&ShadowCase { codes: vec!["5715".into()], ..case() }, Some(&mut Fake::sure()));
    assert_eq!(record["status"], NO_SCENARIO);
    assert!(record.get("scenario").is_none() && record.get("plan").is_none());
}

/// Every scenario's checklist and plan can be asked: the codes are well formed and distinct, and
/// the plan names only what line 2 may and for no longer than it may.
#[test]
fn every_scenario_s_two_requests_can_be_built() {
    let doc = EvidenceV2::from_slice(document().as_bytes()).unwrap();
    for playbook in catalogue() {
        let case = ShadowCase {
            codes: vec![playbook.trigger_signals[0].into()],
            outside_source: Some("198.51.100.7".into()),
            outside_source_protected: Fact::No,
            ..case()
        };
        checklist_request(playbook, &case, &doc)
            .validate()
            .unwrap_or_else(|e| panic!("{}: {}", playbook.code, e.code()));
        let plan = plan_envelope(playbook, &case, &doc);
        plan.validate().unwrap_or_else(|e| panic!("{}: {}", playbook.code, e.code()));
        assert_eq!(plan.permitted_actions.len(), 1 + playbook.permitted(ResponseLine::Line2Investigator).len());
        let record = record(&case, None);
        assert_eq!(
            (record["status"].as_str(), record["scenario"].as_str()),
            (Some("requests_built"), Some(playbook.code))
        );
        assert_eq!(record["models"], serde_json::json!({"status": "not_asked", "reason": "no_playbook_model"}));
    }
}

// --------------------------------------------------------------------------------- the floor

/// What a model says never makes a case milder than its severity, its signals and the checks
/// allow; what it says may make it worse.
#[test]
fn no_answer_of_a_model_lowers_the_floor() {
    let floor = |severity, code: &str| severity_floor(&ShadowCase { severity, codes: vec![code.into()], ..case() });
    assert_eq!(floor(Some(Severity::Critical), "5404"), SeverityFloor::Suspicious);
    assert_eq!(floor(Some(Severity::High), "5404"), SeverityFloor::NeedsReview);
    assert_eq!(floor(None, "5404"), SeverityFloor::NeedsReview);
    assert_eq!(floor(Some(Severity::Low), "40112"), SeverityFloor::NeedsReview, "a signal never excused");
    assert_eq!(floor(Some(Severity::Low), "5404"), SeverityFloor::Routine);

    // The model says all is well: routine, every check against the threat, nothing proposed.
    let calm = || Fake {
        checklist: Arc::new(|r| {
            r["claimed_disposition"] = "routine".into();
            for (list, answer) in [("required_corroboration", "no"), ("lookalike_disqualifiers", "yes")] {
                for check in r[list].as_array_mut().unwrap() {
                    check["answer"] = answer.into();
                    check["citation"] = "E2".into();
                }
            }
        }),
        plan: Arc::new(|r| {
            r["disposition"] = "routine".into();
            r["abstain"] = false.into();
        }),
        ..Fake::sure()
    };
    for (severity, code, expected) in [
        (Some(Severity::Critical), "5404", "suspicious"),
        (Some(Severity::High), "5404", "needs_review"),
        (None, "5404", "needs_review"),
        (Some(Severity::Low), "40112", "needs_review"),
        (Some(Severity::Low), "5404", "routine"),
    ] {
        let case = ShadowCase { severity, codes: vec![code.into()], ..case() };
        let record = record(&case, Some(&mut calm()));
        assert_eq!(record["disposition"], expected, "{severity:?} {code}: {record}");
        assert_eq!(record["checklist"]["model_overruled_by_floor"], expected != "routine", "{record}");
    }
    // It says routine while its own checks confirm the threat: suspicious.
    let mut two_faced = Fake::sure();
    two_faced.checklist = {
        let sure = Fake::sure().checklist;
        Arc::new(move |r| {
            sure(r);
            r["claimed_disposition"] = "routine".into();
        })
    };
    two_faced.plan = calm().plan;
    let low = ShadowCase { severity: Some(Severity::Low), codes: vec!["5404".into()], ..case() };
    assert_eq!(record(&low, Some(&mut two_faced))["disposition"], "suspicious");
    // A plan that calls it worse makes it worse; an answer refused, or none, leaves it for review.
    let mut worse = calm();
    worse.plan = Arc::new(|r| r["disposition"] = "suspicious".into());
    assert_eq!(record(&low, Some(&mut worse))["disposition"], "suspicious");
    let mut broken = calm();
    broken.checklist = Arc::new(|r| r["execution_authority"] = "operator".into());
    let refused = record(&low, Some(&mut broken));
    assert_eq!(
        (refused["checklist"]["status"].as_str(), refused["disposition"].as_str()),
        (Some("refused"), Some("needs_review"))
    );
    assert_eq!(record(&low, None)["disposition"], "needs_review");
    // So does a plan refused, or none, though the checklist was answered, and routine.
    let mut no_plan = calm();
    no_plan.plan = Arc::new(|r| r["execution_authority"] = "operator".into());
    let refused = record(&low, Some(&mut no_plan));
    let silent = evaluate(&low, Some(&mut Silent(calm())), NOW as f64);
    let silent = serde_json::from_str(&canonical::to_string(&Value::Object(silent))).unwrap();
    for (record, reason) in [(refused, "playbook_execution_authority"), (silent, "made_up_deadline")] {
        assert_eq!(record["scenario"], "external_brute_force_no_success");
        assert_eq!(record["checklist"]["disposition"], "routine", "{record}");
        assert_eq!(record["plan"], serde_json::json!({"status": "refused", "reason": reason}));
        assert_eq!(record["disposition"], "needs_review", "{record}");
    }
}

/// Models that never come to a plan.
struct Silent(Fake);

impl PlaybookModels for Silent {
    fn family(&self, line: ModelLine) -> String {
        self.0.family(line)
    }
    fn ask(&mut self, ask: Ask, messages: &[Message]) -> Result<Vec<u8>, &'static str> {
        if ask == Ask::Plan { Err("made_up_deadline") } else { self.0.ask(ask, messages) }
    }
}

// ---------------------------------------------------------------------------- the two models

/// A proposal that passes is put to line 3, and only by a model of another, known family: one
/// of the same family, under whatever name, or of none known, is refused before it is asked.
#[test]
fn line_3_must_be_of_another_family_or_it_is_not_asked() {
    let mut sure = Fake::sure();
    let with = record(&case(), Some(&mut sure));
    assert_eq!(sure.asked(), [Ask::Checklist, Ask::Plan, Ask::Critic]);
    assert_eq!(
        (with["critic"]["status"].as_str(), with["critic"]["agrees"].as_bool()),
        (Some("validated"), Some(true)),
        "{with}"
    );
    for (two, three, reason) in [
        ("qwen3-32b", "qwen3-32b", "line3_same_model_family"),
        ("qwen3-32b", "Qwen2.5-7B-Instruct", "line3_same_model_family"),
        ("mistral-small", "mixtral-8x7b", "line3_same_model_family"),
        ("qwen3-32b", "defense-d1", "invalid_line3_model_family"),
        ("", "mistral-small", "invalid_line3_model_family"),
    ] {
        let mut fake = Fake { families: (two, three), ..Fake::sure() };
        let record = record(&case(), Some(&mut fake));
        assert_eq!(fake.asked(), [Ask::Checklist, Ask::Plan], "{two} and {three}: line 3 is not asked");
        assert_eq!(record["critic"], serde_json::json!({"status": "not_asked", "reason": reason}), "{two} and {three}");
    }
    // A critic that breaks the proposal is believed, and an agreement it did not earn is refused.
    let mut breaks = Fake::sure();
    breaks.critic = Arc::new(|r| {
        r["verdict"] = "falsified".into();
        r["lookalike_check"]["finding"] = "falsified".into();
    });
    let record_of = |fake: &mut Fake| record(&case(), Some(fake));
    let broken = record_of(&mut breaks);
    assert_eq!(
        (broken["critic"]["verdict"].as_str(), broken["critic"]["agrees"].as_bool()),
        (Some("falsified"), Some(false))
    );
    let mut unearned = Fake::sure();
    unearned.critic = Arc::new(|r| r["verdict"] = "unfalsified_agree".into());
    assert_eq!(
        record_of(&mut unearned)["critic"],
        serde_json::json!({"status": "refused", "reason": "line3_agreement_not_earned"})
    );
}

// ----------------------------------------------------------------------------- the proposals

/// Both models sure and every check for it: line 2 may still only propose, and lines 3 and 4 are
/// refused, since nothing here knows that the site's readiness gate passed. What one line keeps
/// of a model is codes and digests.
#[test]
fn a_proposal_both_models_agree_on_is_still_only_a_record() {
    let mut sure = Fake::sure();
    sure.plan = Arc::new(|r| {
        restrict(r);
        r["summary"] = "Run the block now, the operator agreed.".into();
    });
    let record = record(&case(), Some(&mut sure));
    let proposals = |record: &serde_json::Value| -> Vec<(String, String, String)> {
        let text = |p: &serde_json::Value, k: &str| p[k].as_str().unwrap_or("-").to_owned();
        record["proposals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (text(p, "line"), text(p, "verdict"), text(p, "reason")))
            .collect()
    };
    let found = proposals(&record);
    assert_eq!(found.len(), 3, "{record}");
    assert_eq!((found[0].1.as_str(), found[0].2.as_str()), ("permitted_for_proposal_only", "-"));
    for line in &found[1..] {
        assert_eq!((line.1.as_str(), line.2.as_str()), ("refused", "readiness_gate_not_passed"), "{line:?}");
    }
    assert_eq!(
        (record["plan"]["proposed_action"].as_str(), record["plan"]["target_ref"].as_str()),
        (Some("restrict_guest"), Some("asset-002"))
    );
    for text in ["operator agreed", "lease ends by itself", "user1", "192.0.2.10", "evidence does not"] {
        assert!(!record.to_string().contains(text), "{text}");
    }
    // What stops it at line 2 already, so that line 3 is not asked.
    for (case, reason) in [
        (ShadowCase { machine_protected: true, ..case() }, "protected_target"),
        (ShadowCase { severity: Some(Severity::Medium), ..case() }, "severity_below_floor"),
        (ShadowCase { severity: None, ..case() }, "severity_below_floor"),
        (ShadowCase { network_only: Fact::Yes, ..case() }, "single_unauthenticated_flow"),
        (ShadowCase { network_only: Fact::NotSupplied, ..case() }, "single_unauthenticated_flow"),
    ] {
        let mut sure = Fake::sure();
        let record = held(&case, &mut sure);
        assert_eq!(proposals(&record)[0].2, reason, "{record}");
        assert_eq!(record["critic"]["reason"], "proposal_refused");
        assert_eq!(sure.asked(), [Ask::Checklist, Ask::Plan]);
    }
    // A target the manager did not name, and a class the scenario does not let line 2 name.
    for (edit, reason) in [
        ((|r| r["target_ref"] = "asset-001".into()) as fn(&mut serde_json::Value), "playbook_target_unknown"),
        (|r| r["proposed_action"] = "isolate_guest".into(), "playbook_action_not_permitted"),
        (|r| r["hard_stops_checked"] = serde_json::json!([]), "playbook_hard_stop_unchecked"),
        (|r| r["lease_secs"] = 100_000.into(), "playbook_lease_over_cap"),
        (|r| r["execution_authority"] = "operator".into(), "playbook_execution_authority"),
    ] {
        let mut bad = Fake::sure();
        bad.plan = Arc::new(move |r| {
            restrict(r);
            edit(r);
        });
        let record = held(&case(), &mut bad);
        assert_eq!(record["plan"], serde_json::json!({"status": "refused", "reason": reason}));
        assert!(record.get("proposals").is_none());
    }
    // Checks that do not confirm it: not put to line 3 either.
    let mut unsure = Fake::sure();
    unsure.checklist = Arc::new(|_| {});
    assert_eq!(held(&case(), &mut unsure)["critic"]["reason"], "not_corroborated");
}

fn held(case: &ShadowCase, models: &mut Fake) -> serde_json::Value {
    record(case, Some(models))
}

/// A block is aimed at the outside address and every other class at the machine: each is held to
/// its own target's protection and to no other's.
#[test]
fn a_block_is_held_to_the_address_it_names_and_not_to_the_machine() {
    let playbook = by_code(ScenarioId::BruteForceThenLoginSuccess.code()).unwrap();
    let says = |case: &ShadowCase, class, target| {
        let established = Established { evidence_digest_matches: Fact::Yes, ..Established::NOTHING };
        match check_proposal(playbook, case, ResponseLine::Line2Investigator, class, Some(target), 900, established) {
            ProposalVerdict::Refused { reason } => reason.code(),
            ProposalVerdict::PermittedForProposalOnly => "permitted",
            other => panic!("{other:?}"),
        }
    };
    for machine_protected in [false, true] {
        for address in [Fact::No, Fact::Yes, Fact::NotSupplied] {
            let case = ShadowCase {
                machine_protected,
                outside_source: Some("198.51.100.7".into()),
                outside_source_protected: address,
                ..case()
            };
            let block = if address == Fact::No { "permitted" } else { "protected_target" };
            let restrict = if machine_protected { "protected_target" } else { "permitted" };
            let what = format!("{machine_protected} {address:?}");
            assert_eq!(says(&case, ActionClass::BlockAddress, "198.51.100.7"), block, "{what}");
            assert_eq!(says(&case, ActionClass::RestrictGuest, "asset-002"), restrict, "{what}");
            // Nor does either take the other's target.
            assert_eq!(says(&case, ActionClass::BlockAddress, "asset-002"), "protected_target", "{what}");
            assert_eq!(says(&case, ActionClass::RestrictGuest, "198.51.100.7"), "protected_target", "{what}");
        }
    }
}

/// Over every scenario, line and class, with everything the shadow can ever establish said to
/// hold, nothing is permitted to be executed, and with nothing established nothing is permitted.
#[test]
fn nothing_the_shadow_can_say_is_permitted_to_be_executed() {
    let all = Established {
        evidence_digest_matches: Fact::Yes,
        corroboration_met: Fact::Yes,
        lookalikes_ruled_out: Fact::Yes,
        two_models_agree: Fact::Yes,
    };
    let case = ShadowCase {
        severity: Some(Severity::Critical),
        outside_source: Some("198.51.100.7".into()),
        outside_source_protected: Fact::No,
        ..case()
    };
    let mut permitted = 0;
    for playbook in catalogue() {
        for line in ResponseLine::ALL {
            for class in [
                ActionClass::BlockAddress,
                ActionClass::RestrictGuest,
                ActionClass::IsolateGuest,
                ActionClass::CollectEvidence,
                ActionClass::ExactUndoFix,
            ] {
                let target = if class == ActionClass::BlockAddress { "198.51.100.7" } else { "asset-002" };
                let lease = playbook.lease_cap_secs(line, class);
                let best = check_proposal(playbook, &case, line, class, Some(target), lease, all);
                assert!(
                    matches!(best, ProposalVerdict::Refused { .. })
                        || (best == ProposalVerdict::PermittedForProposalOnly
                            && line == ResponseLine::Line2Investigator),
                    "{} {line:?} {class:?}: {best:?}",
                    playbook.code
                );
                permitted += usize::from(best == ProposalVerdict::PermittedForProposalOnly);
                for (target, established) in
                    [(Some(target), Established::NOTHING), (None, all), (Some("asset-001"), all)]
                {
                    let verdict = check_proposal(playbook, &case, line, class, target, lease, established);
                    assert!(
                        matches!(verdict, ProposalVerdict::Refused { .. }),
                        "{} {line:?} {class:?} {target:?}: {verdict:?}",
                        playbook.code
                    );
                }
            }
        }
    }
    assert!(permitted > 16, "the check is not refusing everything: {permitted}");
}

// --------------------------------------------------------------------------------- the file

fn state() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

/// One record per case, the newest [`MAX_RECORDS`], read back the same by a manager started
/// again; a clock set back loses none.
#[test]
fn the_records_are_bounded_and_outlive_a_restart_and_a_clock_set_back() {
    let dir = state();
    let mut shadow = ScenarioShadow::open(dir.path());
    let long = "x".repeat(250);
    for n in 0..MAX_RECORDS + 40 {
        let case = ShadowCase { case_id: format!("{long}{n:04}"), ..case() };
        // Every case an hour before the last.
        shadow.consider(&case, "verdict", Some("needs_review"), NOW as f64 - 3_600.0 * n as f64);
    }
    let ids = |s: &ScenarioShadow| -> Vec<String> {
        s.records().iter().map(|r| r.get("case_id").and_then(Value::as_str).unwrap()[250..].to_owned()).collect()
    };
    let expected: Vec<String> = (40..MAX_RECORDS + 40).map(|n| format!("{n:04}")).collect();
    assert_eq!(ids(&shadow), expected);
    assert_eq!((shadow.health()["records_dropped"].as_u64(), shadow.fault()), (Some(40), None));
    let bytes = fs::read(dir.path().join(FILE)).unwrap();
    assert!(bytes.len() <= MAX_FILE_BYTES, "{}", bytes.len());
    assert_eq!(fs::metadata(dir.path().join(FILE)).unwrap().permissions().mode() & 0o7777, 0o600);

    let mut again = ScenarioShadow::open(dir.path());
    assert_eq!((ids(&again), again.fault()), (expected.clone(), None));
    // The same case again takes its record's place.
    again.consider(&ShadowCase { case_id: format!("{long}0100"), ..case() }, "timeout", None, NOW as f64);
    let after = ids(&again);
    assert_eq!((after.len(), after.last().map(String::as_str)), (MAX_RECORDS, Some("0100")));
    let last = again.records().last().unwrap().clone();
    let last: serde_json::Value = serde_json::from_str(&canonical::to_string(&Value::Object(last))).unwrap();
    assert_eq!(last["live_review"], serde_json::json!({"outcome": "timeout", "disposition": null}));
    claims_nothing(&last);
}

/// A file that is cut short, edited, readable by others, or claims an authority is left exactly
/// as it is, nothing more is kept, and health says why.
#[test]
fn a_file_that_cannot_be_trusted_is_left_alone_and_nothing_is_kept() {
    let dir = state();
    ScenarioShadow::open(dir.path()).consider(&case(), "verdict", None, NOW as f64);
    let good = fs::read_to_string(dir.path().join(FILE)).unwrap();
    assert!(ScenarioShadow::open(dir.path()).fault().is_none());
    let cut = good[..good.len() - 1].to_owned();
    for (text, mode, code) in [
        (cut, 0o600, "scenario_playbooks_state_invalid"),
        (String::new(), 0o600, "scenario_playbooks_state_invalid"),
        (good.replace("shadow.v1", "shadow.v2"), 0o600, "scenario_playbooks_state_invalid"),
        (
            good.replacen("\"execution\":\"none\"", "\"execution\":\"full\"", 1),
            0o600,
            "scenario_playbooks_state_invalid",
        ),
        (
            good.replace("\"authority\":\"none\",\"case_id\"", "\"authority\":\"owner\",\"case_id\""),
            0o600,
            "scenario_playbooks_state_invalid",
        ),
        (good.replace("\"next_seq\":1", "\"next_seq\":0"), 0o600, "scenario_playbooks_state_invalid"),
        (good.clone(), 0o640, "scenario_playbooks_state_unreadable"),
    ] {
        let path = dir.path().join(FILE);
        assert!(text != good || mode != 0o600, "an edit that changes nothing proves nothing");
        fs::write(&path, &text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let mut shadow = ScenarioShadow::open(dir.path());
        shadow.consider(&ShadowCase { case_id: "case-2".into(), ..case() }, "verdict", None, NOW as f64);
        assert_eq!((shadow.fault(), shadow.records().len()), (Some(code), 0), "{text}");
        assert_eq!(shadow.health()["fault"], code);
        assert_eq!(fs::read_to_string(&path).unwrap(), text, "left as it is");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// A link at the file's name is not followed, whether it leads to a good copy or nowhere: nothing
/// is kept, and the link and what it leads to are left as they are.
#[test]
fn a_file_that_is_a_link_is_refused_and_left_alone() {
    let dir = state();
    ScenarioShadow::open(dir.path()).consider(&case(), "verdict", None, NOW as f64);
    let (path, elsewhere) = (dir.path().join(FILE), dir.path().join("elsewhere.json"));
    fs::rename(&path, &elsewhere).unwrap();
    let good = fs::read(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    for dangling in [false, true] {
        if dangling {
            fs::remove_file(&elsewhere).unwrap();
        }
        let mut shadow = ScenarioShadow::open(dir.path());
        shadow.consider(&ShadowCase { case_id: "case-2".into(), ..case() }, "verdict", None, NOW as f64);
        assert_eq!((shadow.fault(), shadow.records().len()), (Some("scenario_playbooks_state_unreadable"), 0));
        assert_eq!(fs::read_link(&path).unwrap(), elsewhere);
        assert_eq!(fs::read(&elsewhere).ok(), (!dangling).then(|| good.clone()));
    }
}

// ------------------------------------------------------------------------- in the manager

/// Every list of `[actions]` given, with `gateways` and `management` as written, and what is said
/// of the machine itself.
fn actions(machine: &str, gateways: &str, management: &str) -> String {
    format!(
        "{machine}[actions]\nown_networks=[\"192.0.2.0/24\"]\ngateways=[{gateways}]\nname_servers=[]\ntime_sources=[]\n\
         notification_route=[]\nmanagement=[{management}]\napproved_machines=[]\nowner_addresses=[]\n"
    )
}

/// What the record of the one case of a machine guessed at from `source` says of line 2 blocking
/// that address, under `actions`: "permitted_for_proposal_only" or why not.
fn block_of(source: &str, actions: &str) -> String {
    let records: Vec<Value> = (1..=12)
        .map(|n| {
            let message = format!("Failed password for invalid user guess{n} from {source} port 50022 ssh2");
            journal(n, "sshd", &message)
        })
        .collect();
    let rig = rig_of(&records, ON, actions);
    let (live, t) = rig.run(&Advisor::new("suspicious", "high"), None, 30, 8);
    live.close(at(t)).unwrap();
    let records = rig.records();
    let blocks: Vec<&serde_json::Value> = records
        .iter()
        .filter(|r| r["scenario"] == "external_brute_force_no_success")
        .flat_map(|r| r["catalogue_preview"].as_array().unwrap())
        .filter(|p| p["line"] == "line2_investigator" && p["action"] == "block_address")
        .collect();
    assert_eq!(blocks.len(), 1, "{records:?}");
    blocks[0]["reason"].as_str().or(blocks[0]["verdict"].as_str()).unwrap().to_owned()
}

/// In the manager: guessing from an address that may never be blocked is refused a block, though
/// the machine guessed at is not protected; from any other outside address it is not, though the
/// machine is. While the site does not give every list, no address is known to be blockable.
#[test]
fn the_manager_holds_a_block_to_the_site_s_protected_addresses() {
    const OUTSIDE: &str = "198.51.100.7";
    let plain = actions("", "", "");
    assert_eq!(block_of(OUTSIDE, &plain), "permitted_for_proposal_only");
    assert_eq!(block_of(OUTSIDE, &actions("protected=true\n", "", "")), "permitted_for_proposal_only");
    for special in [[127, 0, 0, 1], [10, 9, 8, 7], [100, 64, 0, 9]] {
        let special = std::net::Ipv4Addr::from(special).to_string();
        assert_eq!(block_of(&special, &plain), "protected_target", "{special}");
    }
    let gateway = actions("", "\"198.51.100.7\"", "");
    let management = actions("", "", "\"198.51.100.0/24\"");
    // Named by one list, another not given; and only the site's own networks given.
    let named = management.replace("gateways=[]\n", "");
    let untold = plain.replace("gateways=[]\n", "");
    for actions in [&gateway, &management, &named, &untold, OWN_NETWORKS] {
        assert_eq!(block_of(OUTSIDE, actions), "protected_target", "{actions}");
    }
}

fn two_cases() -> [Value; 2] {
    [journal(1, "sshd", ACCEPTED), file_changed(9, "authorized_keys", "/root/.ssh", "authorized_keys")]
}

/// Off, whether the table is absent or says so, there is no file, nothing in health and no model
/// may be given. On, every table the manager keeps of line 2 and the closing step is still the
/// same row for row, and line 2 is sent the same bytes.
#[test]
fn the_manager_s_own_records_are_the_same_off_and_on() {
    let mut seen = Vec::new();
    for layers in ["", OFF, ON] {
        let rig = rig(&two_cases(), layers);
        let advisor = Advisor::new("suspicious", "high");
        let (live, t) = rig.run(&advisor, None, 30, 5);
        let sent = advisor.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 2, "{layers}");
        let mut review = live.health(at(t)).unwrap()["review"].clone();
        let own = review.as_object_mut().unwrap().remove("scenario_playbooks");
        assert_eq!(own.is_some(), layers == ON, "{layers}");
        live.close(at(t)).unwrap();
        assert_eq!(rig.file().exists(), layers == ON, "{layers}");
        seen.push((recorded(&rig), sent, review["since_start"].clone()));
    }
    assert!(seen[0] == seen[1], "absent and off");
    assert!(seen[0] == seen[2], "off and on");
    let rig = rig(&two_cases(), OFF);
    let site: &'static SiteConfig = Box::leak(Box::new(rig.site.clone()));
    let live = Live::open(rig.options(), site, site.collector_id(), at(0)).unwrap();
    assert!(live.with_playbook_models(Box::new(Fake::sure())).is_err());
}

/// The running manager keeps a record of each case line 2 answered about: the scenario of a
/// changed key of root's, none of an ordinary login. It asks no model of its own, and starts
/// again with the records.
#[test]
fn the_manager_keeps_a_record_of_each_reviewed_case_and_asks_nothing() {
    let rig = rig(&two_cases(), ON);
    let (live, t) = rig.run(&Advisor::new("needs_review", "low"), None, 30, 5);
    let records = rig.records();
    records.iter().for_each(claims_nothing);
    assert_eq!(records.len(), 2, "{records:?}");
    let by = |status: &str| {
        records.iter().find(|r| r["status"] == status).unwrap_or_else(|| panic!("{status}: {records:?}"))
    };
    assert!(by(NO_SCENARIO).get("scenario").is_none());
    let key = by("requests_built");
    assert_eq!(key["scenario"], ScenarioId::TrustOrAccountTampering.code());
    assert_eq!(key["models"], serde_json::json!({"status": "not_asked", "reason": "no_playbook_model"}));
    assert_eq!(key["live_review"], serde_json::json!({"outcome": "verdict", "disposition": "needs_review"}));
    let health = live.health(at(t)).unwrap()["review"]["scenario_playbooks"].clone();
    assert_eq!(
        (health["mode"].as_str(), health["models"].as_str(), health["records_kept"].as_u64(), health["fault"].as_str()),
        (Some("shadow"), Some("none"), Some(2), None),
        "{health}"
    );
    assert_eq!((health["execution"].as_str(), health["authority"].as_str()), (Some("none"), Some("none")));
    live.close(at(t)).unwrap();
    let (live, t) = rig.run(&Advisor::new("needs_review", "low"), None, t + 40, 1);
    assert_eq!(live.health(at(t)).unwrap()["review"]["scenario_playbooks"]["records_kept"], 2);
}

/// With playbook models that are sure of a threat and agree, the manager's own ledgers of
/// closings and actions, and everything else it keeps, are what they are without them.
#[test]
fn models_that_agree_on_an_action_change_nothing_but_the_record() {
    let ledgers = |rig: &Rig| -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<(String, Vec<u8>)> = fs::read_dir(&rig.state)
            .unwrap()
            .map(|f| f.unwrap())
            .filter(|f| f.file_type().unwrap().is_file() && f.file_name().to_str().unwrap().ends_with(".sqlite"))
            .map(|f| {
                let db = spud_store::open_ro(
                    &spud_store::DbPath::new(f.path()).unwrap(),
                    &spud_store::OpenOptions::read_only(),
                )
                .unwrap();
                let schema: Vec<String> = {
                    let mut s = db.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").unwrap();
                    s.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
                };
                let counts: Vec<String> = schema
                    .iter()
                    .map(|t| {
                        // The measured milliseconds of a call are wall-clock time (`bump` only
                        // writes `answer_ms_sum` when a call takes >= 1 ms).
                        let filter = if matches!(t.as_str(), "manager_review_days" | "manager_action_round_days") {
                            " WHERE name NOT LIKE 'answer_ms%'"
                        } else {
                            ""
                        };
                        let n: i64 = db.query_row(&format!("SELECT count(*) FROM \"{t}\"{filter}"), [], |r| r.get(0)).unwrap();
                        format!("{t}={n}")
                    })
                    .collect();
                (f.file_name().into_string().unwrap(), counts.join(" ").into_bytes())
            })
            .collect();
        out.sort();
        out
    };
    let run = |layers: &str, models: Option<Fake>| {
        let rig = rig(&two_cases(), layers);
        let (live, t) = rig.run(&Advisor::new("suspicious", "high"), models, 30, 5);
        let kept = if rig.file().exists() { rig.records() } else { Vec::new() };
        live.close(at(t)).unwrap();
        (recorded(&rig), ledgers(&rig), kept)
    };
    let fake = Fake::sure();
    let (with, with_ledgers, kept) = run(ON, Some(fake.clone()));
    let (without, without_ledgers, _) = run(OFF, None);
    assert!(fake.asked().contains(&Ask::Plan), "the models were asked: {:?}", fake.asked());
    kept.iter().for_each(claims_nothing);
    let key = kept.iter().find(|r| r["status"] == "evaluated").unwrap();
    assert_eq!(
        (key["disposition"].as_str(), key["plan"]["status"].as_str()),
        (Some("suspicious"), Some("validated")),
        "{key}"
    );
    assert!(with_ledgers.len() >= 3, "{with_ledgers:?}");
    assert_eq!(with_ledgers, without_ledgers);
    assert!(with == without);
}
