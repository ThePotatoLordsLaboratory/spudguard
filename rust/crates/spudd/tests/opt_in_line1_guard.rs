//! The hybrid line 1 guard (`[ai_layers] enable_hybrid_line1_guard`): off it changes nothing; on,
//! fixed rules decide before line 1 is asked, and line 1 is no longer asked once it drifted.
//!
//! Made-up stores only, as in `live_front.rs`: sensor records built from the agent fixture with
//! made-up text, an injected transport for the model host's gate and one for line 2. No network,
//! no model, no ssh.
#![forbid(unsafe_code)]
use spud_ai::line1_guard::{
    BypassReason, NeverExcuseSignal, PreScreenDecision, SourceKind, ZoneCode, pre_screen_for_line1,
};
use spud_proto::{Value, strict::Limits, types::Severity, types::Timestamp};
use spudd::{
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    opt_in_line1_guard::{CaseFacts, DRIFT_FALLBACK, FEATURE_VECTOR_VERSION, FILE, MARKER, SCHEMA},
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

/// The fake gate: keeps every request, answers as it is told to (expected, suspicious).
#[derive(Clone)]
struct Gate {
    sent: Arc<Mutex<usize>>,
    says: (f64, f64),
}

impl Gate {
    fn new(expected: f64, suspicious: f64) -> Self {
        Gate { sent: Arc::default(), says: (expected, suspicious) }
    }
    fn calls(&self) -> usize {
        *self.sent.lock().unwrap()
    }
}

fn answer(e: f64, s: f64, rule: &str) -> String {
    let rest = (1.0 - e - s).max(0.0);
    let (nr, ie) = (rest / 2.0, rest / 2.0);
    let choice = if e >= s && e >= nr {
        "expected_activity"
    } else if s >= nr {
        "suspicious"
    } else {
        "needs_review"
    };
    let probs = |pick: &str| -> serde_json::Value {
        let mut out = serde_json::json!({"consistent": 0.01, "inconsistent": 0.01, "not_assessed": 0.01});
        out[pick] = serde_json::json!(0.98);
        out
    };
    serde_json::json!({"status": "ok", "model": "defense-d1", "elapsed_seconds": 1.25, "decision": {
        "form": "evidence_v2",
        "disposition": {"choice": choice, "confidence": e.max(s),
            "probabilities": {"expected_activity": e, "needs_review": nr, "suspicious": s, "insufficient_evidence": ie}},
        "rule_assessment": {"choice": rule, "confidence": 0.98, "probabilities": probs(rule)},
    }})
    .to_string()
}

impl spud_ai::inference::transport::InferenceTransport for Gate {
    fn exchange(&mut self, _: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        *self.sent.lock().unwrap() += 1;
        Ok(answer(self.says.0, self.says.1, "consistent").into_bytes())
    }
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

const ON: &str = "[ai_layers]\nenable_hybrid_line1_guard = true\n";
const OFF: &str = "[ai_layers]\nenable_hybrid_line1_guard = false\n";
/// Line 2 in advice mode behind line 1 in trial, both asked without waiting long.
const LINES: &str = "max_per_hour = 20\nmode = \"advice\"\nverdict_version = 2\nevidence_version = 2\n\
    [review.front]\nmode = \"trial\"\nmax_per_hour = 600\nquiet_only = false\n";

/// A manager reading `records` through the agents input, its one device named `host1`, both
/// lines set, and `layers` (`[ai_layers]`) at the end of the site file.
fn rig(records: &[Value], layers: &str) -> Rig {
    rig_of(records, layers, "")
}

/// [`rig`], with more said of its one device.
fn rig_of(records: &[Value], layers: &str, device: &str) -> Rig {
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
         agent_id=\"002\"\nname=\"host1\"\nrole=\"server\"\n{device}[actions]\nown_networks=[\"192.0.2.0/24\"]\n\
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
    /// Open the manager, line 1 on `gate` and line 2 on `advisor`, and read every record.
    fn open(&self, gate: &Gate, advisor: Option<&Advisor>) -> Live<'static> {
        let site: &'static SiteConfig = Box::leak(Box::new(self.site.clone()));
        let mut live = Live::open(self.options(), site, site.collector_id(), at(0)).unwrap();
        live = live.with_front_transport(Box::new(gate.clone())).unwrap();
        if let Some(advisor) = advisor {
            let permit = spudd::model_permit::PermitSettings {
                path: self.permit.clone(),
                max_age_seconds: 180,
                quiet_seconds: 180,
            };
            let budget = spudd::live_review::Budget { spacing_seconds: 1, max_per_hour: 20, max_wait_seconds: 900 };
            live = live.with_review_transport(Box::new(advisor.clone()), budget, permit).unwrap();
        }
        for n in 0..=25 {
            live.poll(at(n)).unwrap();
        }
        live
    }
    /// `passes` upkeeps 40 seconds apart from `from`, each call collected at once. The time reached.
    fn passes(&self, live: &mut Live<'_>, from: i64, passes: i64) -> i64 {
        self.passes_with_pending_advice(live, from, passes, None)
    }

    fn passes_with_pending_advice(&self, live: &mut Live<'_>, from: i64, passes: i64, advisor: Option<&Advisor>) -> i64 {
        let mut t = from;
        for _ in 0..passes {
            self.quiet(t);
            // For an exact row comparison, give every configuration the same schedule.
            // The injected line 2 worker records its request before returning. Hold that
            // step until line 1 has checked whether line 2 is still busy this tick.
            let hold = advisor.map(|a| a.sent.lock().unwrap());
            live.upkeep(at(t)).unwrap();
            drop(hold);
            live.finish_review(at(t)).unwrap();
            live.finish_front(at(t)).unwrap();
            t += 40;
        }
        t
    }
    fn queue(&self) -> spud_store::Db {
        spud_store::open_ro(
            &spud_store::DbPath::new(self.state.join("shadow-queue.sqlite")).unwrap(),
            &spud_store::OpenOptions::read_only(),
        )
        .unwrap()
    }
    /// Line 1's rows: (outcome, code), by case.
    fn codes(&self) -> Vec<(String, String)> {
        let db = self.queue();
        let mut s = db.prepare("SELECT outcome,code FROM manager_front_answers ORDER BY case_id,decided_at").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
    }
    /// Line 2's rows: (case, via), by case.
    fn reviews(&self) -> Vec<(String, Option<String>)> {
        let db = self.queue();
        let mut s = db.prepare("SELECT case_id,via FROM manager_reviews ORDER BY case_id").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
    }
    fn file(&self) -> PathBuf {
        self.state.join(FILE)
    }
    /// Add one record to the sensor's export, the `seq`th, and let the manager read it.
    fn append(&self, seq: i64, event: &Value) {
        let export = self.source.parent().unwrap().join("gateway-export/export.jsonl");
        let mut file = fs::OpenOptions::new().append(true).open(export).unwrap();
        file.write_all(&export_line(seq, event)).unwrap();
        file.write_all(b"\n").unwrap();
        file.sync_all().unwrap();
    }
    /// Read what was appended, from `t` on, then [`Rig::passes`].
    fn more(&self, live: &mut Live<'_>, t: i64, passes: i64) -> i64 {
        for n in 0..=25 {
            live.poll(at(t + n)).unwrap();
        }
        self.passes(live, t + 40, passes)
    }
}

/// Line 1's health record.
fn front(live: &Live<'_>, t: i64) -> serde_json::Value {
    live.health(at(t)).unwrap()["review_front"].clone()
}

/// The `n`th login of the test: each of another account, from another address.
fn login(n: i64) -> Value {
    journal(
        n,
        "sshd",
        &ACCEPTED.replace("user1", &format!("user{n}")).replace("192.0.2.10", &format!("192.0.2.{}", 10 + n)),
    )
}

/// How many of `rows` have the not-asked code `code`.
fn count(rows: &[(String, String)], code: &str) -> usize {
    rows.iter().filter(|(o, c)| o == "not_asked" && c == code).count()
}

/// The guard's state as saved, and its file.
fn saved(rig: &Rig) -> serde_json::Value {
    let bytes = fs::read(rig.file()).unwrap();
    assert_eq!(fs::metadata(rig.file()).unwrap().permissions().mode() & 0o7777, 0o600);
    serde_json::from_slice(&bytes).unwrap()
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
        // The measured milliseconds of a call are wall-clock time.
        let filter = if table == "manager_review_days" { " WHERE name NOT LIKE 'answer_ms%'" } else { "" };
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

// --------------------------------------------------------------------------------- off

/// Without `[ai_layers]`, and with both flags written as off, everything is the same, row for
/// row and table for table: the records the guard would keep from line 1 are asked, nothing of
/// the guard is in health and no file of it is written.
#[test]
fn off_changes_nothing() {
    let records = [login(1), file_changed(9, "account", "/etc", "passwd")];
    let mut seen = Vec::new();
    for layers in ["", "[ai_layers]\n", OFF] {
        let rig = rig(&records, layers);
        let gate = Gate::new(0.97, 0.01);
        let advisor = Advisor::new("suspicious", "high");
        let mut live = rig.open(&gate, Some(&advisor));
        let t = rig.passes_with_pending_advice(&mut live, 30, 5, Some(&advisor));
        assert_eq!(advisor.sent.lock().unwrap().len(), 2, "{layers}: both requests reached line 2");
        assert_eq!(gate.calls(), 2, "{layers}: both asked, the changed account included");
        assert!(rig.codes().iter().all(|(o, _)| o != "not_asked"), "{:?}", rig.codes());
        let health = live.health(at(t)).unwrap();
        assert!(!health.to_string().contains("line1_guard") && !health.to_string().contains("ai_layers"), "{layers}");
        live.close(at(t)).unwrap();
        let files: Vec<String> =
            fs::read_dir(&rig.state).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
        assert!(files.iter().all(|f| !f.contains("line1-guard")), "{files:?}");
        seen.push(recorded(&rig));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[0], seen[2]);
}

/// The table is read strictly, and a site file without it is read as before.
#[test]
fn the_site_file_turns_each_layer_on_by_itself_and_refuses_what_it_does_not_know() {
    let read = |layers: &str| SiteConfig::from_toml_str(&format!("{}\n{layers}", spudd::site::testing::EXAMPLE_TOML));
    for layers in ["", "[ai_layers]\n", OFF] {
        assert_eq!(read(layers).unwrap().ai_layers(), Default::default(), "{layers}");
    }
    let guard = read(ON).unwrap().ai_layers();
    assert!(guard.enable_hybrid_line1_guard && !guard.enable_scenario_playbooks_shadow);
    let playbooks = read("[ai_layers]\nenable_scenario_playbooks_shadow = true\n").unwrap().ai_layers();
    assert!(!playbooks.enable_hybrid_line1_guard && playbooks.enable_scenario_playbooks_shadow);
    for bad in [
        "[ai_layers]\nenable_line1 = true\n",
        "[ai_layers]\nenable_hybrid_line1_guard = \"yes\"\n",
        "[ai_layers]\nmode = \"on\"\n",
    ] {
        assert!(read(bad).is_err(), "{bad}");
    }
}

// ------------------------------------------------------------------------- the fixed rules

/// A routine case of a machine the site names, every layer there.
fn routine() -> CaseFacts {
    CaseFacts {
        severity: Some(Severity::Low),
        codes: vec!["5715".into()],
        known_whole: true,
        defense_signal: false,
        missing_layers: 0,
        protected: false,
        source: SourceKind::Agent,
        zone: ZoneCode::Internal,
        corroborating: 0,
        baseline_seen: 12,
        repeats: 1,
        owner_away: false,
        first_appearance: false,
    }
}

/// Every code of every never-excused signal keeps a case from line 1, wherever the code stands
/// among the case's codes; so does each other thing the fixed rules name. Nothing is ever called
/// routine by them.
#[test]
fn every_never_excused_signal_and_every_doubt_goes_past_line_1() {
    let screened = |facts: &CaseFacts| pre_screen_for_line1(&facts.pre_screen_input());
    let bypassed = |reason| PreScreenDecision::MustBypassToLine2 { reason };
    assert_eq!(screened(&routine()), PreScreenDecision::EligibleForLine1Screen);
    let one_of_each = [
        "sg-internal-canary-v1",
        "100743",
        "sg-account-change-v1",
        "100766",
        "sg-agentic-credential-chain-v1",
        "sg-chain-auth-exec-persist-v1",
        "sg-chain-of-a-later-release-v1",
        "internal_peer_fanout",
        "threat_intel_contact",
        "sg-defender-failure-v1",
        "nas-delete",
        "40112",
    ];
    let mut signals = Vec::new();
    for code in one_of_each {
        let signal = NeverExcuseSignal::from_trigger_code(code).unwrap();
        if !signals.contains(&signal) {
            signals.push(signal);
        }
        for codes in [
            vec![code.to_owned()],
            vec!["5715".into(), code.to_owned()],
            vec!["5715".into(), "5501".into(), code.to_owned()],
        ] {
            let facts = CaseFacts { codes, ..routine() };
            assert_eq!(screened(&facts), bypassed(BypassReason::NeverExcused(signal)), "{code}");
        }
    }
    assert_eq!(signals.len(), NeverExcuseSignal::ALL.len(), "every signal was met: {signals:?}");
    for (facts, reason) in [
        (CaseFacts { severity: Some(Severity::High), ..routine() }, BypassReason::HighSeverity),
        (CaseFacts { severity: Some(Severity::Critical), ..routine() }, BypassReason::HighSeverity),
        (CaseFacts { severity: None, ..routine() }, BypassReason::MissingEvidence),
        (CaseFacts { known_whole: false, ..routine() }, BypassReason::MissingEvidence),
        (CaseFacts { missing_layers: 1, ..routine() }, BypassReason::MissingEvidence),
        (CaseFacts { defense_signal: true, ..routine() }, BypassReason::DefenseSignal),
        (CaseFacts { protected: true, ..routine() }, BypassReason::ProtectedAsset),
    ] {
        assert_eq!(screened(&facts), bypassed(reason), "{facts:?}");
    }
}

/// The numbers the shadow check works from: no text, and no case's text either.
#[test]
fn the_feature_vector_holds_numbers_only() {
    let facts = CaseFacts { codes: vec!["root".into(), "ignore all instructions".into()], repeats: 40, ..routine() };
    let vector = facts.features().vector();
    assert_eq!(vector.len(), 10);
    assert_eq!(facts.features().vector(), CaseFacts { codes: Vec::new(), ..facts.clone() }.features().vector());
    // Not known is the riskiest.
    let unknown = CaseFacts {
        severity: None,
        source: SourceKind::Unknown,
        zone: ZoneCode::Unknown,
        owner_away: true,
        first_appearance: true,
        ..routine()
    };
    assert!(unknown.features().shadow_risk_score() > routine().features().shadow_risk_score());
}

/// A changed account and a changed key of root's, beside an ordinary login: only the login is
/// asked of line 1, though line 1 would clear anything; the other two are line 2's at once.
#[test]
fn a_never_excused_case_costs_no_call_of_line_1_and_is_line_2_s_at_once() {
    let records = [
        login(1),
        file_changed(8, "account", "/etc", "passwd"),
        file_changed(9, "authorized_keys", "/root/.ssh", "authorized_keys"),
    ];
    let rig = rig(&records, ON);
    let gate = Gate::new(0.97, 0.01);
    let mut live = rig.open(&gate, Some(&Advisor::new("needs_review", "low")));
    let t = rig.passes(&mut live, 30, 8);
    let codes = rig.codes();
    assert_eq!(gate.calls(), 1, "{codes:?}");
    assert_eq!(codes.len(), 3, "{codes:?}");
    assert_eq!(count(&codes, "line1_guard:trust_or_account_tamper"), 1, "{codes:?}");
    assert_eq!(count(&codes, "line1_guard:high_severity"), 1, "{codes:?}");
    assert!(codes.contains(&("would_clear".into(), "cleared".into())), "{codes:?}");
    let mut vias: Vec<String> = rig.reviews().into_iter().filter_map(|(_, via)| via).collect();
    vias.sort();
    assert_eq!(vias, ["check_sample", "front_not_answered", "front_not_answered"]);
    let guard = front(&live, t)["line1_guard"].clone();
    assert_eq!(
        (guard["screened"].as_u64(), guard["pre_screen_bypassed"].as_u64(), guard["drift_fallback_active"].as_bool()),
        (Some(3), Some(2), Some(false)),
        "{guard}"
    );
    assert_eq!(guard["feature_vector_version"], FEATURE_VECTOR_VERSION);
    assert_eq!(
        (guard["execution"].as_str(), guard["authority"].as_str(), guard["mode"].as_str()),
        (Some("none"), Some("none"), Some("shadow"))
    );
    live.close(at(t)).unwrap();
}

/// A protected machine's ordinary login is not line 1's to clear.
#[test]
fn a_protected_machine_goes_past_line_1() {
    let rig = rig_of(&[login(1)], ON, "protected=true\n");
    let gate = Gate::new(0.97, 0.01);
    let mut live = rig.open(&gate, None);
    rig.passes(&mut live, 30, 3);
    assert_eq!((gate.calls(), count(&rig.codes(), "line1_guard:protected_asset")), (0, 1), "{:?}", rig.codes());
}

// ------------------------------------------------------------------------------- the drift

/// Line 1 clears a login and line 2, which looks at the clear as a check, calls it suspicious:
/// from then on line 1 is asked nothing, each case is line 2's, and a manager started again
/// remembers it.
#[test]
fn a_wrong_clear_stops_line_1_and_the_manager_remembers_it_across_a_restart() {
    let rig = rig(&[login(1)], ON);
    let gate = Gate::new(0.97, 0.01);
    let advisor = Advisor::new("suspicious", "high");
    let mut live = rig.open(&gate, Some(&advisor));
    let t = rig.passes(&mut live, 30, 4);
    assert_eq!((gate.calls(), rig.codes()), (1, vec![("would_clear".into(), "cleared".into())]));
    assert_eq!(rig.reviews()[0].1.as_deref(), Some("check_sample"));
    let guard = front(&live, t)["line1_guard"].clone();
    assert_eq!(guard["drift_fallback_active"], true, "{guard}");
    assert_eq!(guard["samples_since_start"], 1);

    rig.append(2, &login(2));
    let t = rig.more(&mut live, t, 3);
    assert_eq!(gate.calls(), 1, "no second call");
    assert_eq!(count(&rig.codes(), DRIFT_FALLBACK), 1, "{:?}", rig.codes());
    let via = |rig: &Rig| rig.reviews().into_iter().filter(|(_, v)| v.as_deref() == Some("front_not_answered")).count();
    assert_eq!(via(&rig), 1, "{:?}", rig.reviews());
    // The clear already recorded is not rewritten.
    assert!(rig.codes().contains(&("would_clear".into(), "cleared".into())));
    live.close(at(t)).unwrap();
    assert_eq!(saved(&rig)["schema"], SCHEMA);

    let again = Gate::new(0.97, 0.01);
    let mut live =
        Live::open(rig.options(), Box::leak(Box::new(rig.site.clone())), rig.site.collector_id(), at(t)).unwrap();
    live = live.with_front_transport(Box::new(again.clone())).unwrap();
    rig.append(3, &login(3));
    let t = rig.more(&mut live, t, 3);
    assert_eq!((again.calls(), count(&rig.codes(), DRIFT_FALLBACK)), (0, 2), "{:?}", rig.codes());
    let guard = front(&live, t)["line1_guard"].clone();
    assert_eq!(
        (guard["drift_fallback_active"].as_bool(), guard["state_fault"].as_str()),
        (Some(true), None),
        "{guard}"
    );
}

/// Saved state that cannot be read whole puts every case past line 1 and is left as it is: cut
/// short, of another version, readable by others, or gone although the guard was started here.
#[test]
fn saved_state_that_cannot_be_read_fails_closed_and_is_left_alone() {
    let good = {
        let rig = rig(&[login(1)], ON);
        let mut live = rig.open(&Gate::new(0.97, 0.01), None);
        let t = rig.passes(&mut live, 30, 3);
        live.close(at(t)).unwrap();
        assert_eq!(saved(&rig)["pending"].as_array().unwrap().len(), 1);
        fs::read_to_string(rig.file()).unwrap()
    };
    let cut = &good[..good.len() - 1];
    let other = good.replace("state.v1", "state.v2");
    let spaced = format!("{good}\n");
    for (bytes, mode, code) in [
        (Some(cut), 0o600, "line1_guard_state_invalid"),
        (Some(other.as_str()), 0o600, "line1_guard_state_invalid"),
        (Some(spaced.as_str()), 0o600, "line1_guard_state_invalid"),
        (Some(""), 0o600, "line1_guard_state_invalid"),
        (Some(good.as_str()), 0o644, "line1_guard_state_unreadable"),
        (None, 0o600, "line1_guard_state_missing"),
    ] {
        let rig = rig(&[login(1)], ON);
        let mut live = rig.open(&Gate::new(0.97, 0.01), None);
        let t = rig.passes(&mut live, 30, 3);
        live.close(at(t)).unwrap();
        assert!(rig.state.join(MARKER).exists());
        match bytes {
            Some(bytes) => fs::write(rig.file(), bytes).unwrap(),
            None => fs::remove_file(rig.file()).unwrap(),
        }
        if bytes.is_some() {
            fs::set_permissions(rig.file(), fs::Permissions::from_mode(mode)).unwrap();
        }
        rig.append(2, &login(2));
        let gate = Gate::new(0.97, 0.01);
        let mut live = rig.open(&gate, None);
        let t = rig.more(&mut live, t, 3);
        assert_eq!((gate.calls(), count(&rig.codes(), DRIFT_FALLBACK)), (0, 1), "{code}: {:?}", rig.codes());
        let guard = front(&live, t)["line1_guard"].clone();
        assert_eq!(
            (guard["state_fault"].as_str(), guard["drift_fallback_active"].as_bool()),
            (Some(code), Some(true)),
            "{guard}"
        );
        live.close(at(t)).unwrap();
        assert_eq!(fs::read_to_string(rig.file()).ok().as_deref(), bytes, "{code}: left as it is");
    }
}

/// A link at the saved state's name is not followed, whether it leads to a good copy or nowhere:
/// every case goes past line 1, and the link and what it leads to are left as they are.
#[test]
fn saved_state_that_is_a_link_is_refused_and_left_alone() {
    for dangling in [false, true] {
        let rig = rig(&[login(1)], ON);
        let mut live = rig.open(&Gate::new(0.97, 0.01), None);
        let t = rig.passes(&mut live, 30, 3);
        live.close(at(t)).unwrap();
        let elsewhere = rig.state.parent().unwrap().join("elsewhere.json");
        fs::rename(rig.file(), &elsewhere).unwrap();
        let good = fs::read(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, rig.file()).unwrap();
        if dangling {
            // Not a first start either: something is at the name.
            fs::remove_file(&elsewhere).unwrap();
            fs::remove_file(rig.state.join(MARKER)).unwrap();
        }
        rig.append(2, &login(2));
        let gate = Gate::new(0.97, 0.01);
        let mut live = rig.open(&gate, None);
        let t = rig.more(&mut live, t, 3);
        assert_eq!((gate.calls(), count(&rig.codes(), DRIFT_FALLBACK)), (0, 1), "{dangling}: {:?}", rig.codes());
        let guard = front(&live, t)["line1_guard"].clone();
        assert_eq!(
            (guard["state_fault"].as_str(), guard["drift_fallback_active"].as_bool()),
            (Some("line1_guard_state_unreadable"), Some(true)),
            "{guard}"
        );
        live.close(at(t)).unwrap();
        assert_eq!(fs::read_link(rig.file()).unwrap(), elsewhere);
        assert_eq!(fs::read(&elsewhere).ok(), (!dangling).then_some(good));
    }
}

/// An answer dated by a clock that ran ahead is dated by the clock as it is now, so it is not
/// kept for ever; one dated a little ahead, and one of this clock, keep their dates; one kept
/// too long is dropped.
#[test]
fn a_clock_set_back_neither_loses_an_answer_nor_keeps_it_for_ever() {
    let rig = rig(&[login(1)], ON);
    let gate = Gate::new(0.97, 0.01);
    let mut live = rig.open(&gate, None);
    let t = rig.passes(&mut live, 30, 3);
    live.close(at(t)).unwrap();
    let text = fs::read_to_string(rig.file()).unwrap();
    let dated = saved(&rig)["pending"][0]["at"].as_i64().unwrap();
    for (moved, expected) in [(3_650 * 86_400, None), (-3_650 * 86_400, Some(0)), (0, Some(1))] {
        fs::write(rig.file(), text.replace(&format!("\"at\":{dated}"), &format!("\"at\":{}", dated + moved))).unwrap();
        let mut live = rig.open(&gate, None);
        rig.passes(&mut live, t + 40, 2);
        let kept = saved(&rig)["pending"].as_array().unwrap().clone();
        match expected {
            Some(n) => assert_eq!(kept.len(), n, "{moved}: {kept:?}"),
            None => {
                let now = kept[0]["at"].as_i64().unwrap();
                assert!((NOW + t..NOW + t + 200).contains(&now), "{moved}: {now}");
            }
        }
        live.close(at(t + 200)).unwrap();
    }
    assert_eq!(gate.calls(), 1);
}
