//! Line 1, the front line, in trial (`[review.front] mode = "trial"`): the manager asks a fake
//! decision gate about every case the closing step decided and the rules alone would not close,
//! records the answer and what line 1 would have done, and changes nothing else.
//!
//! Made-up stores only: sensor records built from the agent fixture with made-up text, an
//! injected transport standing in for the model host's gate. No network, no model, no ssh.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_proto::{Value, strict::Limits, types::Timestamp};
use spudd::{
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
    sync::{Arc, Mutex},
    time::{Duration, UNIX_EPOCH},
};

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const PERMIT: &str = "spudguard.model-permit.v1";
const NOW: i64 = 1_700_001_000;
const DAY: i64 = 86_400;

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(NOW + n).unwrap()
}

// ---------------------------------------------------------------------------- the records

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

/// Logins from different ports: each its own case.
fn logins(n: i64) -> Vec<Value> {
    (1..=n).map(|k| journal(k, "sshd", &ACCEPTED.replace("50022", &format!("500{:02}", 20 + k)))).collect()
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

// ------------------------------------------------------------------------------- the gate

/// What the fake gate does with the `n`th call (from 0): an answer, a refusal by the gate, or a
/// transport failure with this code.
#[derive(Clone, Debug)]
enum Reply {
    /// `expected_activity`, `suspicious` and the rule reading's choice.
    Answer(f64, f64, &'static str),
    /// `{"status":"unavailable","reason":..}`.
    Refuse(&'static str),
    /// The transport fails with this code.
    Fail(&'static str),
    /// Bytes that are not an answer.
    Garbage,
}

type Script = Arc<dyn Fn(usize) -> Reply + Send + Sync>;

/// An injected gate: keeps every request it is sent and answers by its script.
#[derive(Clone)]
struct Gate {
    sent: Arc<Mutex<Vec<serde_json::Value>>>,
    /// The exact bytes of each request, in order.
    raw: Arc<Mutex<Vec<Vec<u8>>>>,
    script: Script,
}

impl Gate {
    fn answering(e: f64, s: f64, rule: &'static str) -> Self {
        Self::scripted(move |_| Reply::Answer(e, s, rule))
    }
    fn scripted(script: impl Fn(usize) -> Reply + Send + Sync + 'static) -> Self {
        Gate { sent: Arc::default(), raw: Arc::default(), script: Arc::new(script) }
    }
    fn calls(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
    fn requests(&self) -> Vec<serde_json::Value> {
        self.sent.lock().unwrap().clone()
    }
}

fn answer(e: f64, s: f64, rule: &str) -> String {
    let rest = (1.0 - e - s).max(0.0);
    let (nr, ie) = (rest / 2.0, rest / 2.0);
    let choice = if e >= s && e >= nr { "expected_activity" } else if s >= nr { "suspicious" } else { "needs_review" };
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
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        let n = {
            let mut sent = self.sent.lock().unwrap();
            sent.push(serde_json::from_slice(request).unwrap());
            self.raw.lock().unwrap().push(request.to_vec());
            sent.len() - 1
        };
        match (self.script)(n) {
            Reply::Answer(e, s, rule) => Ok(answer(e, s, rule).into_bytes()),
            Reply::Refuse(reason) => Ok(serde_json::json!({"status": "unavailable", "reason": reason}).to_string().into_bytes()),
            Reply::Fail(code) => Err(spud_ai::error::AiError::rejected(code)),
            Reply::Garbage => Ok(b"{\"status\":\"ok\",\"model\":\"defense-d1\"}".to_vec()),
        }
    }
}

// --------------------------------------------------------------------------------- the rig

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

/// A manager reading `records` through the agents input (`cases` as given), its one device named
/// `host1`, the reviewer (line 2) off, and this text after `[review]` (where `[review.front]`
/// goes).
fn rig(records: &[Value], cases: &str, review: &str) -> Rig {
    rig_fold(records, cases, review, false)
}

/// [`rig`], folding related records into one case when `fold`.
fn rig_fold(records: &[Value], cases: &str, review: &str, fold: bool) -> Rig {
    rig_site(records, cases, review, fold, &|_| String::new())
}

/// [`rig_fold`] with more of the site file: `extra` is given the rig's folder for its inputs'
/// files and returns the site text to add.
fn rig_site(records: &[Value], cases: &str, review: &str, fold: bool, extra: &dyn Fn(&Path) -> String) -> Rig {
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
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases=\"{cases}\"\nfold={fold}\n[feeds.agents.devices.\"{DEVICE}\"]\n\
         agent_id=\"002\"\nname=\"host1\"\nrole=\"server\"\n{}\n[actions]\nown_networks=[\"192.0.2.0/24\"]\n\
         [review]\npermit_file = {permit:?}\n{review}",
        spudd::site::testing::EXAMPLE_TOML,
        extra(&base),
    ))
    .unwrap();
    Rig { _dir: dir, state, source, permit, site }
}

const FRONT: &str = "[review.front]\nmode = \"trial\"\n";
/// The running site's own explicit values: asked without waiting for the permit, 600 an hour
/// (a site that says nothing gets quiet only and 20 an hour).
const FRONT_ASKS: &str = "[review.front]\nmode = \"trial\"\nmax_per_hour = 600\nquiet_only = false\n";

impl Rig {
    fn quiet(&self, t: i64) {
        let t = NOW + t;
        let _ = fs::remove_file(&self.permit);
        fs::write(&self.permit, format!(r#"{{"schema":"{PERMIT}","state":"quiet","quiet_since":{}}}"#, t - 600)).unwrap();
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
    /// Open the manager, line 1 on the injected gate when `gate` is given, and read every record.
    fn open(&self, gate: Option<&Gate>) -> Live<'static> {
        self.open_both(gate, None)
    }
    /// [`Rig::open`], the reviewer (line 2) on the injected model `reviewer` when given.
    fn open_both(&self, gate: Option<&Gate>, reviewer: Option<&Reviewer>) -> Live<'static> {
        let site: &'static SiteConfig = Box::leak(Box::new(self.site.clone()));
        let mut live = Live::open(self.options(), site, site.collector_id(), at(0)).unwrap();
        if let Some(gate) = gate {
            live = live.with_front_transport(Box::new(gate.clone())).unwrap();
        }
        if let Some(reviewer) = reviewer {
            let permit = spudd::model_permit::PermitSettings { path: self.permit.clone(), max_age_seconds: 180, quiet_seconds: 180 };
            let budget = spudd::live_review::Budget { spacing_seconds: 1, max_per_hour: 20, max_wait_seconds: 900 };
            live = live.with_review_transport(Box::new(reviewer.clone()), budget, permit).unwrap();
        }
        for n in 0..=25 {
            live.poll(at(n)).unwrap();
        }
        live
    }
    /// Open with the command line's model settings and no injected gate.
    fn open_with(&self, review: Option<spudd::live_review::ReviewConfig>) -> Live<'static> {
        let site: &'static SiteConfig = Box::leak(Box::new(self.site.clone()));
        Live::open(LiveOptions { review, ..self.options() }, site, site.collector_id(), at(0)).unwrap()
    }
    /// One upkeep every 40 seconds from `from`, `passes` times, the host quiet when `quiet`, each
    /// line 1 call collected at once. Returns the time reached.
    fn passes(&self, live: &mut Live<'_>, from: i64, passes: i64, quiet: bool) -> i64 {
        let mut t = from;
        for _ in 0..passes {
            if quiet {
                self.quiet(t);
            }
            live.upkeep(at(t)).unwrap();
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
    fn reader(&self) -> spudd::live_console::LiveReader {
        spudd::live_console::LiveReader::open(&self.state, spudd::live_console::Budget::default()).unwrap()
    }
    /// Line 1's rows: (case, outcome, code, tries), by case.
    fn rows(&self) -> Vec<(String, String, String, i64)> {
        let db = self.queue();
        let mut s = db
            .prepare("SELECT case_id,outcome,code,tries FROM manager_front_answers ORDER BY case_id,decided_at")
            .unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().map(Result::unwrap).collect()
    }
    fn codes(&self) -> Vec<(String, String)> {
        self.rows().into_iter().map(|(_, o, c, _)| (o, c)).collect()
    }
}

/// Every row of every table of the closing and action ledgers and the closing step's own tables,
/// and every case's end in the queue, as text: what line 1 must never change.
fn decided(state: &Path) -> Vec<String> {
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let mut out = Vec::new();
    let mut dump = |conn: &spud_store::rusqlite::Connection, schema: &str, skip: &dyn Fn(&str) -> bool| {
        let tables: Vec<String> = conn
            .prepare(&format!("SELECT name FROM {schema}.sqlite_master WHERE type='table' ORDER BY name"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for table in tables.iter().filter(|t| !skip(t)) {
            // The reviewer's measured call milliseconds are wall-clock time, not a decision.
            let filter = if table == "manager_review_days" { " WHERE name NOT LIKE 'answer_ms%'" } else { "" };
            let mut s = conn.prepare(&format!("SELECT * FROM {schema}.\"{table}\"{filter} ORDER BY 1")).unwrap();
            let n = s.column_count();
            let rows: Vec<String> = s
                .query_map([], |r| {
                    Ok((0..n).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect::<Vec<_>>().join("|"))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            out.push(format!("{schema}.{table}: {rows:?}"));
        }
    };
    dump(&db, "main", &|t: &str| t.starts_with("manager_front_") || t == "counters" || t.starts_with("sqlite_"));
    // The ledgers' real file names (the closing step's and the action step's stores). A run with the
    // closing step on must have its ledger, so a misnamed or missing file cannot pass silently.
    let mut ledgers = 0;
    for (file, alias) in [("case-closings.sqlite", "closings"), ("case-actions.sqlite", "actions")] {
        let path = state.join(file);
        if path.exists() {
            db.execute_batch(&format!("ATTACH DATABASE 'file:{}?mode=ro' AS {alias}", path.display())).unwrap();
            dump(&db, alias, &|t: &str| t.starts_with("sqlite_"));
            ledgers += 1;
        }
    }
    assert!(ledgers > 0, "no closing or action ledger in {}", state.display());
    out
}

fn health(live: &Live<'_>, t: i64) -> serde_json::Value {
    live.health(at(t)).unwrap()
}

// -------------------------------------------------------------------------------- the tests

/// Whatever the cases, the fixture's logins are low and their documents fit.
#[test]
fn a_case_is_asked_and_recorded_as_would_clear_and_nothing_else_changes() {
    let records = logins(3);
    let with = rig(&records, "shadow", FRONT_ASKS);
    let without = rig(&records, "shadow", "");
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut a = with.open(Some(&gate));
    let mut b = without.open(None);
    with.passes(&mut a, 30, 6, true);
    without.passes(&mut b, 30, 6, true);
    assert_eq!(gate.calls(), 3, "each case asked once");
    for request in gate.requests() {
        let keys: Vec<&String> = request.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["form", "kind", "model", "state", "version"]);
        assert_eq!((request["form"].as_str(), request["kind"].as_str(), request["model"].as_str()), (Some("evidence_v2"), Some("decision"), Some("defense-d1")));
        let state: serde_json::Value = serde_json::from_str(request["state"].as_str().unwrap()).unwrap();
        assert_eq!(state["machine"]["name"], "host1");
        assert!(request["state"].as_str().unwrap().len() <= spud_ai::front_line::STATE_MAX_CHARS);
    }
    assert_eq!(with.codes(), vec![("would_clear".to_owned(), "cleared".to_owned()); 3]);
    // Every stored probability, both questions.
    let db = with.queue();
    let row: (f64, f64, f64, f64, f64, f64, f64, f64, f64, String, i64, String) = db
        .query_row(
            "SELECT d_expected_activity,d_needs_review,d_suspicious,d_insufficient_evidence,d_confidence,r_consistent,\
             r_inconsistent,r_not_assessed,r_confidence,thresholds_version,evidence_version,model FROM manager_front_answers LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?)),
        )
        .unwrap();
    assert_eq!((row.0, row.2, row.5, row.6, row.8), (0.97, 0.01, 0.98, 0.01, 0.98));
    assert!((row.1 - 0.01).abs() < 1e-9 && (row.3 - 0.01).abs() < 1e-9 && (row.4 - 0.97).abs() < 1e-9 && row.7 == 0.01);
    assert_eq!((row.9.as_str(), row.10, row.11.as_str()), ("line1-2026-11-27-start", 2, "defense-d1"));
    drop(db);
    // Nothing else changed: the closing and action ledgers, the closing step's tables, every
    // case's end, are row for row what the run without line 1 wrote.
    assert_eq!(decided(&with.state), decided(&without.state));
    let h = health(&a, 300);
    assert_eq!(h["review_front"]["today"]["would_clear"], 3, "{}", h["review_front"]);
    assert_eq!(h["review_front"]["since_start"]["asked"], 3);
    assert!(health(&b, 300).get("review_front").is_none(), "absent without the table");
    a.close(at(400)).unwrap();
    b.close(at(400)).unwrap();
}

/// The reviewer (line 2) as an injected model: a version 2 "needs review" verdict citing the
/// seed, every request kept.
#[derive(Clone, Default)]
struct Reviewer {
    sent: Arc<Mutex<Vec<serde_json::Value>>>,
}

impl spud_ai::inference::transport::InferenceTransport for Reviewer {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        let asked: serde_json::Value = serde_json::from_slice(request).unwrap();
        let seed = asked["evidence"]["items"][0]["event_id"].clone();
        self.sent.lock().unwrap().push(asked);
        Ok(serde_json::json!({"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,
            "primary_evidence":[seed],"context_evidence":[],"uncertainty":[],"summary":"Synthetic.","execution":"none",
            "contract_version":2,"rule_assessment":"consistent","proposed_action":"none"})
        .to_string()
        .into_bytes())
    }
}

#[test]
fn with_the_reviewer_on_its_order_and_its_answers_are_as_without_line_1() {
    let review = "max_per_hour = 20\nverdict_version = 2\nevidence_version = 2\n";
    let records = logins(4);
    let with = rig(&records, "shadow", &format!("{review}{FRONT_ASKS}"));
    let without = rig(&records, "shadow", review);
    let run = |r: &Rig, gate: Option<&Gate>| {
        let reviewer = Reviewer::default();
        let mut live = r.open_both(gate, Some(&reviewer));
        let mut t = 30;
        for _ in 0..10 {
            r.quiet(t);
            live.upkeep(at(t)).unwrap();
            live.finish_review(at(t)).unwrap();
            live.finish_front(at(t)).unwrap();
            t += 40;
        }
        let seeds: Vec<String> =
            reviewer.sent.lock().unwrap().iter().map(|a| a["evidence"]["items"][0]["event_id"].as_str().unwrap().to_owned()).collect();
        let h = health(&live, t);
        live.close(at(t)).unwrap();
        (seeds, h)
    };
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let (asked_with, h_with) = run(&with, Some(&gate));
    let (asked_without, h_without) = run(&without, None);
    assert_eq!(asked_with.len(), 4, "line 2 asked every case");
    assert_eq!(asked_with, asked_without, "in the same order");
    assert_eq!(gate.calls(), 4, "and line 1 every case too");
    assert_eq!(h_with["review"]["counts"], h_without["review"]["counts"]);
    // Everything the reviewer counted today, but the measured milliseconds of its calls.
    let today = |h: &serde_json::Value| {
        let mut t = h["review"]["today"].clone();
        let map = t.as_object_mut().unwrap();
        assert!(map.remove("answer_ms_mean").is_some() && map.remove("answer_ms_longest").is_some());
        t
    };
    assert_eq!(today(&h_with), today(&h_without));
    assert_eq!(decided(&with.state), decided(&without.state), "the same ledgers, row for row");
}

#[test]
fn a_site_file_without_the_table_has_no_line_1_at_all() {
    let rig = rig(&logins(2), "shadow", "");
    let mut live = rig.open(None);
    rig.passes(&mut live, 30, 4, true);
    let h = health(&live, 300);
    assert!(h.get("review_front").is_none());
    live.close(at(400)).unwrap();
    let db = rig.queue();
    let n: i64 = db.query_row("SELECT count(*) FROM sqlite_master WHERE name LIKE 'manager_front%'", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0, "no table is created");
    // The brief says nothing of a front line.
    let day = (NOW + 300).div_euclid(DAY);
    let mut out = Vec::new();
    spudd::daily_brief::run(&rig.state, &rig.site, Some(&spudd::brief_days::date(day)), spudd::daily_brief::Form::Json, None, ((day + 2) * DAY) as f64, &mut out).unwrap();
    let brief: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert!(brief["deciding_without_a_person"].get("front").is_none(), "{}", brief["deciding_without_a_person"]);
    // And the reader has nothing to say about any case.
    use spud_console::live::{LiveReading, LiveSource};
    assert_eq!(rig.reader().case_front(&format!("evt-{:064x}", 1)), LiveReading::Available(None));
}

#[test]
fn passed_on_with_each_reason() {
    for (reply, code) in [
        (Reply::Answer(0.90, 0.01, "consistent"), "passed_on:below_expected_bound"),
        (Reply::Answer(0.95, 0.05, "consistent"), "passed_on:suspicious_bound"),
        (Reply::Answer(0.97, 0.01, "inconsistent"), "passed_on:rule_not_consistent"),
        (Reply::Answer(0.97, 0.01, "not_assessed"), "passed_on:rule_not_consistent"),
    ] {
        let rig = rig(&logins(1), "shadow", FRONT_ASKS);
        let gate = Gate::scripted(move |_| reply.clone());
        let mut live = rig.open(Some(&gate));
        rig.passes(&mut live, 30, 3, true);
        assert_eq!(rig.codes(), vec![("passed_on".to_owned(), code.to_owned())], "{code}");
        assert_eq!(health(&live, 200)["review_front"]["today"]["passed_on"], 1);
    }
    // A case above low (a watched file changed): line 1 may not clear it however sure it is.
    let rig = rig(&[file_changed(1)], "shadow", FRONT_ASKS);
    let gate = Gate::answering(0.99, 0.0, "consistent");
    let mut live = rig.open(Some(&gate));
    rig.passes(&mut live, 30, 3, true);
    assert_eq!(gate.calls(), 1);
    let state: serde_json::Value = serde_json::from_str(gate.requests()[0]["state"].as_str().unwrap()).unwrap();
    assert_ne!(state["items"][0]["severity"], "low");
    assert_eq!(rig.codes(), vec![("passed_on".to_owned(), "passed_on:severity".to_owned())]);
}

#[tokio::test]
async fn a_finished_front_answer_is_recorded_without_another_upkeep_or_call() {
    let rig = rig(&logins(2), "shadow", FRONT_ASKS);
    let (release, wait) = std::sync::mpsc::channel();
    let wait = Mutex::new(wait);
    let gate = Gate::scripted(move |_| {
        wait.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
        Reply::Answer(0.97, 0.01, "consistent")
    });
    let mut live = rig.open(Some(&gate));
    rig.quiet(30);
    live.upkeep(at(30)).unwrap();

    // A normal poll deadline can win while inference is still running. Cancelling the wait
    // must leave the answer available to the next wait.
    tokio::select! { biased;
        () = live.wait_for_front_answer() => panic!("the blocked call reported completion"),
        () = std::future::ready(()) => {}
    }
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), live.wait_for_front_answer()).await.unwrap();
    live.collect_front_answer(at(31)).unwrap();

    let db = rig.queue();
    let row: (f64, f64, f64, String) = db.query_row(
        "SELECT asked_at,answered_at,decided_at,outcome FROM manager_front_answers",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ).unwrap();
    assert_eq!(row, (at(30).as_f64(), at(31).as_f64(), at(31).as_f64(), "would_clear".into()));
    let charged: i64 = db.query_row("SELECT count(*) FROM manager_front_calls", [], |r| r.get(0)).unwrap();
    let waiting: i64 = db.query_row("SELECT count(*) FROM manager_front_waiting", [], |r| r.get(0)).unwrap();
    assert_eq!((gate.calls(), charged, waiting), (1, 1, 1));
}

/// A successful trial result on the embedding transport cannot create a pinned-gate receipt.
#[test]
fn case_receipt_requires_an_authenticated_gate_even_for_a_successful_forward() {
    let section = format!("{FRONT_ASKS}capture_case_receipts = true\n");
    let rig = rig(&logins(1), "shadow", &section);
    let gate = Gate::answering(0.90, 0.01, "consistent");
    let mut live = rig.open(Some(&gate));
    rig.passes(&mut live, 30, 3, true);
    assert_eq!(rig.codes(), vec![("passed_on".into(), "passed_on:below_expected_bound".into())]);
    let receipts: i64 = rig.queue().query_row("SELECT count(case_receipt) FROM manager_front_answers", [], |r| r.get(0)).unwrap();
    assert_eq!(receipts, 0);
    assert_eq!(health(&live, 200)["review_front"]["case_receipts"]["line2_playbook_escalation"], "off");
}

/// A watched file changed, the test's `n`th record.
fn file_changed(n: i64) -> Value {
    let mut e: serde_json::Value = serde_json::from_str(FIXTURE.lines().nth(12).unwrap()).unwrap();
    e["event_id"] = format!("evt-{n:064x}").into();
    e["observed_ms"] = (1_700_000_000_000_i64 + n * 1000).into();
    spud_proto::strict::parse(e.to_string().as_bytes(), &Limits::EVENT).unwrap()
}

#[test]
fn each_not_asked_code_is_counted_and_costs_no_call() {
    use spud_console::live::{LiveReading, LiveSource};
    // kind_not_built: a case from the alert file (not from our own sensors) and a record of a
    // kind the evidence builder refuses.
    let promiscuous: Value = spud_proto::strict::parse(FIXTURE.lines().nth(11).unwrap().as_bytes(), &Limits::EVENT).unwrap();
    let rig_k = rig(&[promiscuous], "shadow", FRONT_ASKS);
    let line = serde_json::json!({"timestamp":NOW,"agent":{"id":"123","name":"example.test"},
        "rule":{"id":"100601","level":9,"description":"Synthetic signal"},"data":{}});
    fs::write(&rig_k.source, format!("{line}\n")).unwrap();
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig_k.open(Some(&gate));
    rig_k.passes(&mut live, 30, 3, true);
    assert_eq!(gate.calls(), 0);
    let codes = rig_k.codes();
    assert!(!codes.is_empty() && codes.iter().all(|c| c == &("not_asked".to_owned(), "kind_not_built".to_owned())), "{codes:?}");
    let h = health(&live, 200);
    assert_eq!(h["review_front"]["today"]["not_asked"]["kind_not_built"].as_u64(), Some(codes.len() as u64));
    assert_eq!(h["review_front"]["today"]["asked"], 0);
    let (id, _, _, _) = rig_k.rows().remove(0);
    let LiveReading::Available(Some(a)) = rig_k.reader().case_front(&id) else { panic!("reader") };
    assert_eq!((a.not_asked.as_deref(), a.outcome.as_str(), a.model.as_str()), (Some("kind_not_built"), "", ""), "only the reason");

    // budget: one call in any hour; the rest are not asked.
    let rig_b = rig(&logins(3), "shadow", "[review.front]\nmode = \"trial\"\nmax_per_hour = 1\nquiet_only = false\n");
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig_b.open(Some(&gate));
    rig_b.passes(&mut live, 30, 4, true);
    assert_eq!(gate.calls(), 1);
    let mut codes = rig_b.codes();
    codes.sort();
    assert_eq!(codes, [("not_asked", "budget"), ("not_asked", "budget"), ("would_clear", "cleared")].map(|(a, b)| (a.to_owned(), b.to_owned())));
    assert_eq!(health(&live, 200)["review_front"]["today"]["not_asked"]["budget"], 2);

    // permit: with `quiet_only = false` (the running site's setting) line 1 does not wait for the
    // quiet-host permit (it asks another model than the reviewer): with no permit at all both
    // cases are asked.
    let rig_n = rig(&logins(2), "shadow", FRONT_ASKS);
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig_n.open(Some(&gate));
    rig_n.passes(&mut live, 30, 3, false);
    assert_eq!(gate.calls(), 2);
    assert_eq!(rig_n.codes(), vec![("would_clear".to_owned(), "cleared".to_owned()); 2]);
    // With `quiet_only = true` the permit is obeyed: the host is not quiet, nothing is asked.
    let rig_p = rig(&logins(2), "shadow", &format!("{FRONT}quiet_only = true\n"));
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig_p.open(Some(&gate));
    rig_p.passes(&mut live, 30, 3, false);
    assert_eq!(gate.calls(), 0);
    assert_eq!(rig_p.codes(), vec![("not_asked".to_owned(), "permit".to_owned()); 2]);
    // A site file that says nothing about it gets the careful value: the permit is obeyed.
    let rig_d = rig(&logins(2), "shadow", FRONT);
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig_d.open(Some(&gate));
    rig_d.passes(&mut live, 30, 3, false);
    assert_eq!(gate.calls(), 0);
    assert_eq!(rig_d.codes(), vec![("not_asked".to_owned(), "permit".to_owned()); 2]);
    // Quiet, it asks.
    let rig_q = rig(&logins(1), "shadow", &format!("{FRONT}quiet_only = true\n"));
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig_q.open(Some(&gate));
    rig_q.passes(&mut live, 30, 3, true);
    assert_eq!(gate.calls(), 1);

    // rules_closed: queue cases first ended more than a day after they were stored: the second
    // login (no longer a first appearance) is closed by the rules ("unreviewed after a day")
    // and is not asked; the first stays open and is asked.
    let rig_r = rig(&logins(2), "on", FRONT_ASKS);
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig_r.open(Some(&gate));
    rig_r.passes(&mut live, DAY + 100, 3, true);
    let mut codes = rig_r.codes();
    codes.sort();
    assert_eq!(codes, [("not_asked", "rules_closed"), ("would_clear", "cleared")].map(|(a, b)| (a.to_owned(), b.to_owned())));
    assert_eq!(gate.calls(), 1);
    // A queue case that ends at once is asked.
    let rig_q = rig(&logins(1), "on", FRONT_ASKS);
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig_q.open(Some(&gate));
    rig_q.passes(&mut live, 30, 3, true);
    assert_eq!(gate.calls(), 1);
    assert_eq!(rig_q.codes(), vec![("would_clear".to_owned(), "cleared".to_owned())]);
}

#[test]
fn refusals_are_counted_by_the_gate_s_names_and_a_full_or_busy_gate_is_tried_three_times() {
    for (reply, code) in [
        (Reply::Refuse("context_budget"), "context_budget"),
        (Reply::Refuse("request_schema"), "request_schema"),
        (Reply::Refuse("decision_response"), "decision_response"),
        (Reply::Refuse("backend_unavailable"), "backend_unavailable"),
        (Reply::Refuse("inference_deadline"), "inference_deadline"),
        (Reply::Fail("inference_deadline"), "inference_deadline"),
        (Reply::Fail("inference_transport_failed"), "backend_unavailable"),
        (Reply::Garbage, "answer_invalid"),
        (Reply::Answer(1.5, 0.0, "consistent"), "answer_invalid"),
    ] {
        let rig = rig(&logins(1), "shadow", FRONT_ASKS);
        let gate = Gate::scripted(move |_| reply.clone());
        let mut live = rig.open(Some(&gate));
        rig.passes(&mut live, 30, 3, true);
        assert_eq!(gate.calls(), 1, "{code}: never tried again");
        assert_eq!(rig.rows().into_iter().map(|(_, o, c, n)| (o, c, n)).collect::<Vec<_>>(), vec![("refused".to_owned(), code.to_owned(), 1)]);
        let h = health(&live, 200);
        assert_eq!(h["review_front"]["today"]["refused"][code], 1, "{code}");
        assert_eq!(h["review_front"]["today"]["asked"], 1);
    }
    // Turned away as full, busy or rate limited: tried again a minute later, three tries in all.
    for (reason, code) in [("admission_limit", "admission_limit"), ("busy", "busy"), ("rate_limit", "rate_limited")] {
        let rig = rig(&logins(1), "shadow", FRONT_ASKS);
        let gate = Gate::scripted(move |_| Reply::Refuse(reason));
        let mut live = rig.open(Some(&gate));
        rig.passes(&mut live, 30, 10, true);
        assert_eq!(gate.calls(), 3, "{code}");
        assert_eq!(rig.rows().into_iter().map(|(_, o, c, n)| (o, c, n)).collect::<Vec<_>>(), vec![("refused".to_owned(), code.to_owned(), 3)]);
        assert_eq!(health(&live, 500)["review_front"]["today"]["refused"][code], 1, "counted once, as refused");
    }
    // Busy once, then answers: after the refusal line 1 asks nothing for a minute (standing
    // back), then the case is asked again: one answer, two tries, nothing refused.
    let rig = rig(&logins(2), "shadow", FRONT_ASKS);
    let gate = Gate::scripted(|n| if n == 0 { Reply::Fail("inference_busy") } else { Reply::Answer(0.97, 0.01, "consistent") });
    let mut live = rig.open(Some(&gate));
    rig.passes(&mut live, 30, 1, true);
    assert_eq!(gate.calls(), 1);
    assert_eq!(health(&live, 31)["review_front"]["state"], "standing_back");
    rig.passes(&mut live, 70, 1, true);
    assert_eq!(gate.calls(), 1, "nothing asked within the minute, not even the other case");
    rig.passes(&mut live, 110, 4, true);
    assert_eq!(gate.calls(), 3);
    assert_eq!(health(&live, 300)["review_front"]["state"], "on");
    let rows: Vec<_> = rig.rows().into_iter().map(|(_, o, c, n)| (o, c, n)).collect();
    assert!(rows.contains(&("would_clear".to_owned(), "cleared".to_owned(), 2)), "{rows:?}");
    assert_eq!(rows.len(), 2);
    let h = health(&live, 300);
    assert_eq!(h["review_front"]["today"]["refused"]["busy"], 0);
}

#[test]
fn the_same_document_is_not_asked_twice_and_a_changed_one_is() {
    let rig = rig(&logins(1), "shadow", FRONT_ASKS);
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig.open(Some(&gate));
    // The waiting row as the closing step offered it, before line 1 asks.
    let db = rig.queue();
    let offered: (String, String, String, Option<i64>) = db
        .query_row("SELECT case_id,body,facts,named FROM manager_front_waiting WHERE pre IS NULL", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap();
    drop(db);
    assert!(offered.3.is_some(), "the record that names it is kept with the offer");
    let t = rig.passes(&mut live, 30, 2, true);
    assert_eq!(gate.calls(), 1);
    let offer = |body: &str, at: i64| {
        let db = spud_store::rusqlite::Connection::open(rig.state.join("shadow-queue.sqlite")).unwrap();
        db.execute(
            "INSERT INTO manager_front_waiting(case_id,source,agent,level,at,observed,opened,offered,body,facts,named,pre,tries,not_before) \
             VALUES(?1,'would_be',1,3,?2,0,?2,?2,?3,?4,?5,NULL,0,0)",
            spud_store::rusqlite::params![offered.0, (NOW + at) as f64, body, offered.2, offered.3],
        )
        .unwrap();
    };
    // Offered again unchanged: its answer stands.
    offer(&offered.1, t);
    let t = rig.passes(&mut live, t, 2, true);
    assert_eq!(gate.calls(), 1, "the same document is not asked again");
    assert_eq!(rig.rows().len(), 1);
    // Offered again with a changed document (a later time): asked again.
    let mut changed: serde_json::Value = serde_json::from_str(&offered.1).unwrap();
    changed["observed_at"] = serde_json::json!(changed["observed_at"].as_f64().unwrap() + 30.0);
    offer(&spud_proto::canonical::to_string(&spud_proto::strict::parse(changed.to_string().as_bytes(), &Limits::EVENT).unwrap()), t);
    rig.passes(&mut live, t, 2, true);
    assert_eq!(gate.calls(), 2, "a changed document is asked again");
    let rows = rig.rows();
    assert_eq!(rows.len(), 2, "one row per case and fingerprint: {rows:?}");
}

#[test]
fn thresholds_and_model_settings_that_cannot_be_used_are_faults_and_the_manager_runs_on() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let conf = private_dir(&dir.path().join("conf"));
    let write = |name: &str, text: &str| {
        let path = conf.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let looser = write("looser.json", r#"{"version":"v-loose","min_expected_activity":0.90,"max_suspicious":0.05}"#);
    let broken = write("broken.json", "{not json");
    let stricter = write("stricter.json", r#"{"version":"v-strict","min_expected_activity":0.97,"max_suspicious":0.02}"#);
    let missing = conf.join("missing.json");
    for (path, fault) in [(&looser, "thresholds_invalid"), (&broken, "thresholds_invalid"), (&missing, "thresholds_missing")] {
        let rig = rig(&logins(1), "shadow", &format!("{FRONT_ASKS}thresholds_file = {path:?}\n"));
        let mut live = rig.open_with(None);
        live.poll(at(1)).unwrap();
        live.upkeep(at(30)).unwrap();
        let h = health(&live, 30);
        assert_eq!((h["review_front"]["state"].as_str(), h["review_front"]["fault"].as_str()), (Some("fault"), Some(fault)), "{path:?}");
        assert!(h["review_front"]["thresholds_version"].is_null());
        // Line 1 is offered nothing.
        assert!(rig.with_front_tables_empty());
        live.close(at(40)).unwrap();
    }
    // A valid stricter file but no model service on the command line.
    let rig_s = rig(&logins(1), "shadow", &format!("{FRONT_ASKS}thresholds_file = {stricter:?}\n"));
    let mut live = rig_s.open_with(None);
    live.upkeep(at(30)).unwrap();
    let h = health(&live, 30);
    assert_eq!(h["review_front"]["fault"], "no_model_service");
    assert_eq!(h["review_front"]["thresholds_version"], "v-strict");
    assert_eq!(h["review_front"]["bounds"], serde_json::json!({"expected_at_least": 0.97, "suspicious_below": 0.02, "rule": "consistent", "rule_consistent_at_least": 0.9, "context_clean_at_least": null}));
    live.close(at(40)).unwrap();
    // The injected gate answers with the stricter bounds in force.
    let gate = Gate::answering(0.96, 0.01, "consistent");
    let rig_t = rig(&logins(1), "shadow", &format!("{FRONT_ASKS}thresholds_file = {stricter:?}\n"));
    let mut live = rig_t.open(Some(&gate));
    rig_t.passes(&mut live, 30, 3, true);
    assert_eq!(rig_t.codes(), vec![("passed_on".to_owned(), "passed_on:below_expected_bound".to_owned())]);
    // A models file with no `screen` profile: the model settings cannot be used.
    let models = write("models.toml", "[fallback]\ninvestigate = [\"m1\"]\n[[profiles]]\nid = \"m1\"\nroles = [\"investigate\"]\ntransport = \"ssh_gate\"\n\
        context_tokens = 4096\noutput_tokens = 640\ntokenizer = \"conservative\"\nprompt_format = \"chat\"\nconstrained_json = true\n\
        concurrency = 1\ntimeout_seconds = 30\nconnect_timeout_seconds = 8\n");
    let rig_m = rig(&logins(1), "shadow", FRONT_ASKS);
    let config = spudd::live_review::ReviewConfig {
        models,
        ssh_gate: None,
        qualifications: None,
        fixture_set: "none".into(),
        budget: spudd::live_review::Budget::default(),
    };
    let mut live = rig_m.open_with(Some(config));
    live.upkeep(at(30)).unwrap();
    let h = health(&live, 30);
    assert_eq!((h["review_front"]["state"].as_str(), h["review_front"]["fault"].as_str()), (Some("fault"), Some("model_settings_invalid")));
    // The reviewer (line 2) is untouched: it has no budget, so it is off as before.
    assert_eq!(h["review"]["state"], "off");
    live.close(at(40)).unwrap();
}

impl Rig {
    /// No case was kept for line 1 (a line 1 in fault is offered nothing).
    fn with_front_tables_empty(&self) -> bool {
        let db = self.queue();
        let exists: bool =
            db.query_row("SELECT count(*)>0 FROM sqlite_master WHERE name='manager_front_waiting'", [], |r| r.get(0)).unwrap();
        !exists || db.query_row("SELECT count(*)=0 FROM manager_front_waiting", [], |r| r.get::<_, bool>(0)).unwrap()
    }
}

#[test]
fn the_health_member_has_exactly_the_shape_the_console_reads() {
    let rig = rig(&logins(2), "shadow", FRONT_ASKS);
    let gate = Gate::scripted(|n| if n == 0 { Reply::Answer(0.97, 0.01, "consistent") } else { Reply::Answer(0.5, 0.2, "consistent") });
    let mut live = rig.open(Some(&gate));
    rig.passes(&mut live, 30, 4, true);
    let h = health(&live, 200);
    let f = &h["review_front"];
    let keys = |v: &serde_json::Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(
        keys(f),
        ["bounds", "budget_per_hour", "fault", "last_answer_at", "mode", "model", "since_start", "state", "state_since", "thresholds_version", "today"]
    );
    assert_eq!((f["mode"].as_str(), f["state"].as_str(), f["model"].as_str()), (Some("trial"), Some("on"), Some("defense-d1")));
    assert!(f["fault"].is_null());
    assert!(f["state_since"].is_u64(), "seconds since 1970: {}", f["state_since"]);
    assert!(f["last_answer_at"].is_u64() && f["last_answer_at"].as_u64().unwrap() >= u64::try_from(NOW).unwrap());
    assert_eq!(f["thresholds_version"], "line1-2026-11-27-start");
    assert_eq!(f["bounds"], serde_json::json!({"expected_at_least": 0.95, "suspicious_below": 0.05, "rule": "consistent", "rule_consistent_at_least": 0.9, "context_clean_at_least": null}));
    assert_eq!(f["budget_per_hour"], 600);
    assert_eq!(keys(&f["today"]), ["asked", "median_seconds", "not_asked", "passed_on", "refused", "would_clear"]);
    assert_eq!(keys(&f["since_start"]), ["asked", "not_asked", "passed_on", "refused", "would_clear"]);
    for span in ["today", "since_start"] {
        let s = &f[span];
        assert_eq!((s["asked"].as_u64(), s["would_clear"].as_u64(), s["passed_on"].as_u64()), (Some(2), Some(1), Some(1)), "{span}");
        assert_eq!(keys(&s["not_asked"]), ["budget", "kind_not_built", "permit", "rules_closed", "state_over_limit"], "{span}");
        assert_eq!(
            keys(&s["refused"]),
            ["admission_limit", "answer_invalid", "backend_unavailable", "busy", "context_budget", "decision_response", "inference_deadline", "rate_limited", "request_schema"],
            "{span}"
        );
        assert!(s["not_asked"].as_object().unwrap().values().chain(s["refused"].as_object().unwrap().values()).all(|n| n == 0));
    }
    assert!(f["today"]["median_seconds"].as_f64().is_some_and(|s| s >= 0.0));
    // The console reads it (its state time is read as RFC 3339 text only: see the hand-back).
    use spud_console::front_line::FrontLineReading;
    let FrontLineReading::Reported(read) = FrontLineReading::from_health(&h) else { panic!("{f}") };
    assert_eq!((read.state.as_str(), read.in_trial(), read.budget_per_hour), ("on", true, Some(600)));
    assert_eq!(read.today.as_ref().unwrap().asked, Some(2));
    assert_eq!(read.since_start.as_ref().unwrap().would_clear, Some(1));
    assert!(read.last_answer_at.is_some());
    live.close(at(300)).unwrap();
}

#[test]
fn an_older_console_reading_the_health_record_is_not_disturbed() {
    let rig = rig(&logins(1), "shadow", FRONT_ASKS);
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig.open(Some(&gate));
    rig.passes(&mut live, 30, 3, true);
    let h = health(&live, 200);
    let mut older = h.clone();
    older.as_object_mut().unwrap().remove("review_front");
    use spud_console::live::ReviewReading;
    assert_eq!(ReviewReading::from_health(&h), ReviewReading::from_health(&older));
    let mut a = spud_console::live::Overview::from_health(&h, (NOW + 200) as f64);
    let b = spud_console::live::Overview::from_health(&older, (NOW + 200) as f64);
    assert!(matches!(a.front, spud_console::front_line::FrontLineReading::Reported(_)));
    a.front = b.front.clone();
    assert_eq!(format!("{a:?}"), format!("{b:?}"), "everything else read the same");
    live.close(at(300)).unwrap();
}

#[test]
fn the_reader_gives_the_case_s_answer_and_the_newest_briefs() {
    use spud_console::live::{LiveReading, LiveSource};
    let rig = rig(&logins(1), "shadow", FRONT_ASKS);
    let gate = Gate::answering(0.97, 0.01, "consistent");
    let mut live = rig.open(Some(&gate));
    rig.passes(&mut live, 30, 3, true);
    let (id, _, _, _) = rig.rows().remove(0);
    let LiveReading::Available(Some(a)) = rig.reader().case_front(&id) else { panic!("reader") };
    assert_eq!((a.outcome.as_str(), a.reason.as_str(), a.model.as_str()), ("would_clear", "cleared", "defense-d1"));
    assert_eq!(a.thresholds_version, "line1-2026-11-27-start");
    assert!(a.asked_at.ends_with('Z') && a.asked_at.starts_with("2023-11-14T"), "{}", a.asked_at);
    assert_eq!(a.disposition.choice, "expected_activity");
    assert_eq!(a.disposition.probabilities.len(), 4);
    assert_eq!(a.disposition.probabilities["expected_activity"], 0.97);
    assert_eq!(a.rule_assessment.probabilities.len(), 3);
    assert_eq!((a.rule_assessment.choice.as_str(), a.rule_assessment.confidence), ("consistent", Some(0.98)));
    assert_eq!(a.evidence_sha256.len(), 64);
    assert!(a.not_asked.is_none() && a.seconds.is_some());
    // The console's own probability check accepts them.
    assert!(spud_console::front_line::probabilities(&a.disposition, &spud_console::front_line::DISPOSITION_LABELS).is_some());
    assert_eq!(rig.reader().case_front("evt-unknown"), LiveReading::Available(None));
    live.close(at(300)).unwrap();
    // Briefs: none yet, then nine days written: the newest seven, newest first, each checked;
    // one that cannot be read keeps its place.
    assert_eq!(rig.reader().briefs(7), LiveReading::Unavailable("brief_not_supplied"));
    let first = (NOW + 300).div_euclid(DAY);
    let view = spudd::daily_brief::SiteView::of(&rig.site);
    for day in first..first + 9 {
        spudd::daily_brief::write_day(&rig.state, &view, day, ((day + 1) * DAY) as f64, None).unwrap();
    }
    let bad = rig.state.join("briefs").join(format!("{}.json", spudd::brief_days::date(first + 7)));
    fs::write(&bad, b"{not json").unwrap();
    let LiveReading::Available(briefs) = rig.reader().briefs(10) else { panic!("briefs") };
    assert_eq!(briefs.len(), 7, "at most seven");
    let days: Vec<Option<&str>> = briefs.iter().map(|b| b["day"].as_str()).collect();
    let want: Vec<Option<String>> = (first + 2..first + 9).rev().map(|d| (d != first + 7).then(|| spudd::brief_days::date(d))).collect();
    assert_eq!(days, want.iter().map(Option::as_deref).collect::<Vec<_>>());
    assert!(briefs[1].is_null(), "the unreadable one keeps its place");
    let LiveReading::Available(two) = rig.reader().briefs(2) else { panic!("briefs") };
    assert_eq!(two.len(), 2);
    // The first day's brief has the front line's line, codes and counts only.
    let mut out = Vec::new();
    spudd::daily_brief::run(&rig.state, &rig.site, Some(&spudd::brief_days::date(first)), spudd::daily_brief::Form::Text, None, ((first + 2) * DAY) as f64, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("- Front line (trial, clears nothing): 1 asked, 1 would have cleared, 0 passed on; not asked 0 (none); refused 0 (none)."),
        "{text}"
    );
}

#[test]
fn mode_clear_and_unknown_settings_are_refused_by_the_site_file() {
    let refused = |extra: &str| {
        let rig_text = format!("{}\n[review]\n{extra}", spudd::site::testing::EXAMPLE_TOML);
        SiteConfig::from_toml_str(&rig_text).err().map(|e| e.to_string())
    };
    assert_eq!(
        refused("[review.front]\nmode = \"clear\"\n").as_deref(),
        Some("site_config_invalid (review.front.mode: clear_needs_a_line_1_receipt_and_is_not_built)")
    );
    assert!(refused("[review.front]\nmode = \"trial\"\nmax_per_hour = 0\n").is_some());
    assert!(refused("[review.front]\nmode = \"trial\"\nmax_per_hour = 3601\n").is_some());
    assert!(refused("[review.front]\nmode = \"trial\"\nunknown = 1\n").is_some());
    assert!(refused("[review.front]\n").is_some(), "the mode is required");
    assert!(refused("[review.front]\nmode = \"trial\"\n").is_none());
    assert!(refused("").is_none());
}

// ------------------------------------------------------------- the inputs not our own sensors

const UNIFI: &str = include_str!("fixtures/feeds/unifi-cef-v1-ok.json");
const NAS: &str = include_str!("fixtures/feeds/truenas-audit-v1-ok.json");

/// The gateway, storage and flow inputs, each with one line, as site text.
fn three_inputs(base: &Path) -> String {
    let mut j: serde_json::Value = serde_json::from_str(UNIFI).unwrap();
    j["observed_at"] = serde_json::json!((NOW - 50) as f64);
    let mut v = spud_proto::strict::parse(j.to_string().as_bytes(), &Limits::EVENT).unwrap();
    let m = v.as_object_mut().unwrap();
    m.remove("event_id");
    let id = spud_proto::digest::event_id_for(m);
    m.insert("event_id".into(), id.as_str().into());
    let gateway = String::from_utf8(spud_proto::canonical::to_vec(&v)).unwrap();
    let (unifi, nas, flow) = (base.join("unifi.jsonl"), base.join("nas.jsonl"), base.join("flow-alerts.jsonl"));
    fs::write(&unifi, format!("{gateway}\n")).unwrap();
    fs::write(&nas, format!("{}\n", NAS.trim_end())).unwrap();
    let alert = format!(
        r#"{{"defense_flow_type":"threat_intel_contact","dstip":"203.0.113.9","dstport":445,"list":"drop_network","observed_at":{}.0,"src_network":"LAN","srcip":"192.0.2.10"}}"#,
        NOW - 40
    );
    fs::write(&flow, format!("{alert}\n")).unwrap();
    format!(
        "[feeds.unifi]\npath={unifi:?}\n[feeds.truenas]\npath={nas:?}\nendpoints=['nas-a.example.test']\n[feeds.flow]\npath={flow:?}\n"
    )
}

#[test]
fn flow_gateway_and_storage_cases_are_asked_and_only_the_old_system_s_alert_is_not_built() {
    let rig = rig_site(&logins(1), "shadow", FRONT_ASKS, false, &three_inputs);
    // A case from the old system's alert file: still of a kind line 1 is not shown.
    let line = serde_json::json!({"timestamp":NOW,"agent":{"id":"123","name":"example.test"},
        "rule":{"id":"100601","level":9,"description":"Synthetic signal"},"data":{}});
    fs::write(&rig.source, format!("{line}\n")).unwrap();
    let gate = Gate::answering(0.2, 0.7, "consistent");
    let mut live = rig.open(Some(&gate));
    rig.passes(&mut live, 30, 14, true);
    // Every case offered, by where it came from: the old rule (a flow alert or any case not
    // from our own sensors was not built) against what line 1 did now.
    let db = rig.queue();
    let mut s = db
        .prepare(
            "SELECT a.case_id,a.outcome,a.code,coalesce(json_extract(e.body,'$.source_format'),'') FROM manager_front_answers a \
             LEFT JOIN events e ON e.id=a.case_id ORDER BY a.case_id",
        )
        .unwrap();
    let offered: Vec<(String, String, String, String)> =
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().map(Result::unwrap).collect();
    let formats = ["unifi-cef-v1", "truenas-audit-v1", "spud-flow-alert-v1"];
    let not_ours = offered.iter().filter(|(_, _, _, f)| !f.is_empty() && f != "spud-agent-v1").count();
    let before = offered.iter().filter(|(_, _, _, f)| formats.contains(&f.as_str())).count() + 1;
    let after = offered.iter().filter(|(_, o, c, _)| o == "not_asked" && c == "kind_not_built").count();
    assert_eq!((before, after), (4, 1), "{offered:?}");
    assert!(not_ours >= 4, "{offered:?}");
    for format in formats {
        let row = offered.iter().find(|(_, _, _, f)| f == format).unwrap_or_else(|| panic!("{format}: {offered:?}"));
        assert!(row.1 == "would_clear" || row.1 == "passed_on", "{format} was asked: {row:?}");
    }
    // What the gate was shown for each: its own kind, no free text.
    let kinds: Vec<String> = gate
        .requests()
        .iter()
        .map(|r| {
            let state: serde_json::Value = serde_json::from_str(r["state"].as_str().unwrap()).unwrap();
            assert!(state["items"][0]["facts"].get("untrusted").is_none() || state["items"][0]["kind"] == "login", "{state}");
            state["items"][0]["kind"].as_str().unwrap().to_owned()
        })
        .collect();
    for kind in ["flow_alert", "gateway_event", "storage_audit", "login"] {
        assert!(kinds.iter().any(|k| k == kind), "{kind}: {kinds:?}");
    }
    let h = health(&live, 700);
    assert_eq!(h["review_front"]["today"]["not_asked"]["kind_not_built"].as_u64(), Some(1), "{}", h["review_front"]);
    live.close(at(700)).unwrap();
}

// ------------------------------------------------------------- line 2 in advice mode (trial)

/// Line 2 as an injected model answering every request with `disposition` and `confidence`
/// (verdict version 2, citing the seed), every request kept.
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
    fn calls(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
    /// The seed of every request, in the order asked.
    fn seeds(&self) -> Vec<String> {
        self.sent.lock().unwrap().iter().map(|a| a["evidence"]["items"][0]["event_id"].as_str().unwrap().to_owned()).collect()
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

const ADVICE: &str = "max_per_hour = 20\nmode = \"advice\"\nverdict_version = 2\nevidence_version = 2\n";

impl Rig {
    /// Open the manager, line 1 on `gate` and line 2 on `advisor` when given, read every record,
    /// then `passes` upkeeps 40 seconds apart from 30 (the host quiet when `quiet`), each call
    /// collected at once. Returns the manager and the time reached.
    fn run_lines(&self, gate: Option<&Gate>, advisor: Option<&Advisor>, passes: i64, quiet: bool) -> (Live<'static>, i64) {
        let site: &'static SiteConfig = Box::leak(Box::new(self.site.clone()));
        let mut live = Live::open(self.options(), site, site.collector_id(), at(0)).unwrap();
        if let Some(gate) = gate {
            live = live.with_front_transport(Box::new(gate.clone())).unwrap();
        }
        if let Some(advisor) = advisor {
            let permit = spudd::model_permit::PermitSettings { path: self.permit.clone(), max_age_seconds: 180, quiet_seconds: 180 };
            let budget = spudd::live_review::Budget { spacing_seconds: 1, max_per_hour: 20, max_wait_seconds: 900 };
            live = live.with_review_transport(Box::new(advisor.clone()), budget, permit).unwrap();
        }
        for n in 0..=25 {
            live.poll(at(n)).unwrap();
        }
        let mut t = 30;
        for _ in 0..passes {
            if quiet {
                self.quiet(t);
            }
            live.upkeep(at(t)).unwrap();
            live.finish_review(at(t)).unwrap();
            live.finish_front(at(t)).unwrap();
            t += 40;
        }
        (live, t)
    }
    /// Line 2's review rows: (case, advice, via, outcome), by case.
    fn advice_rows(&self) -> Vec<(String, Option<i64>, Option<String>, String)> {
        let db = self.queue();
        let mut s = db.prepare("SELECT case_id,advice,via,outcome FROM manager_reviews ORDER BY case_id").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().map(Result::unwrap).collect()
    }
}

/// Every row of the closing and action ledgers, the closing step's own tables and every other
/// table of the hot queue but line 1's and line 2's own records, every case's end included: what
/// line 2 in advice mode must never change.
fn ledgers(state: &Path) -> Vec<String> {
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let mut out = Vec::new();
    let mut dump = |conn: &spud_store::rusqlite::Connection, schema: &str, skip: &dyn Fn(&str) -> bool| {
        let tables: Vec<String> = conn
            .prepare(&format!("SELECT name FROM {schema}.sqlite_master WHERE type='table' ORDER BY name"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for table in tables.iter().filter(|t| !skip(t)) {
            let mut s = conn.prepare(&format!("SELECT * FROM {schema}.\"{table}\" ORDER BY 1")).unwrap();
            let n = s.column_count();
            let rows: Vec<String> = s
                .query_map([], |r| Ok((0..n).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect::<Vec<_>>().join("|")))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            out.push(format!("{schema}.{table}: {rows:?}"));
        }
    };
    let lines = |t: &str| {
        t.starts_with("manager_front_") || t.starts_with("manager_review") || t == "live_review_calls" || t == "counters" || t.starts_with("sqlite_")
    };
    dump(&db, "main", &lines);
    for (file, alias) in [(spudd::closing::LEDGER_FILE, "closings"), (spudd::actions::ACTIONS_FILE, "actions")] {
        let path = state.join(file);
        assert!(path.exists(), "{file}");
        db.execute_batch(&format!("ATTACH DATABASE 'file:{}?mode=ro' AS {alias}", path.display())).unwrap();
        dump(&db, alias, &|t: &str| t.starts_with("sqlite_"));
    }
    out
}

/// The same input three ways: no line 2; line 2 in advice mode with a sure "expected" answer
/// (the answer that feeds `model_expected` when it counts); line 2 in advice mode behind line 1
/// with a sure "suspicious" answer. The closing and action ledgers, the closing step's tables and
/// every case's end are row for row the same, and so are the closing and action members of
/// health. The same sure "expected" answer from a model asked as qualified does reach closing:
/// the comparison would see it.
#[test]
fn advice_answers_never_change_a_ledger_and_a_qualified_answer_would() {
    for cases in ["shadow", "on"] {
        let records = logins(4);
        let none = rig(&records, cases, "");
        let plain = rig(&records, cases, ADVICE);
        let behind = rig(&records, cases, &format!("{ADVICE}{FRONT_ASKS}"));
        let counted = rig(&records, cases, "max_per_hour = 20\nverdict_version = 2\nevidence_version = 2\n");
        let sure = Advisor::new("expected_activity", "high");
        let (a, t) = none.run_lines(None, None, 14, true);
        let (b, _) = plain.run_lines(None, Some(&sure), 14, true);
        let alarmed = Advisor::new("suspicious", "high");
        let gate = Gate::answering(0.5, 0.3, "consistent");
        let (c, _) = behind.run_lines(Some(&gate), Some(&alarmed), 14, true);
        let qualified = Advisor::new("expected_activity", "high");
        let (d, _) = counted.run_lines(None, Some(&qualified), 14, true);
        assert_eq!((sure.calls(), alarmed.calls(), qualified.calls()), (4, 4, 4), "{cases}: every case asked once");
        assert_eq!(gate.calls(), 4, "{cases}: line 1 asked every case");
        for (rig, via) in [(&plain, None), (&behind, Some("passed_on".to_owned()))] {
            let rows = rig.advice_rows();
            assert_eq!(rows.len(), 4);
            assert!(rows.iter().all(|r| r.1 == Some(1) && r.2 == via && r.3 == "verdict"), "{cases}: {rows:?}");
        }
        let base = ledgers(&none.state);
        assert_eq!(ledgers(&plain.state), base, "{cases}: advice changed nothing");
        assert_eq!(ledgers(&behind.state), base, "{cases}: advice behind line 1 changed nothing");
        assert_ne!(ledgers(&counted.state), base, "{cases}: a qualified answer reaches closing, and the comparison sees it");
        let (ha, hb, hc) = (health(&a, t), health(&b, t), health(&c, t));
        for member in ["closing", "actions"] {
            assert_eq!(hb[member], ha[member], "{cases}: {member}");
            assert_eq!(hc[member], ha[member], "{cases}: {member}");
        }
        assert_eq!((hb["review"]["mode"].as_str(), hb["review"]["qualified"].as_bool()), (Some("advice"), Some(false)));
        assert_eq!(hb["review"]["state"], "active");
        assert_eq!(hb["review"]["advice"]["calls"], 4, "{}", hb["review"]);
        assert!(hb["review"].get("from_front").is_none(), "only behind line 1");
        let hd = health(&d, t);
        assert!(hd["review"].get("mode").is_none() && hd["review"].get("qualified").is_none(), "qualified: health as before");
        for live in [a, b, c, d] {
            live.close(at(t)).unwrap();
        }
    }
}

/// Without `[review.front]` line 2 in advice mode asks the cases a qualified line 2 asks, in the
/// same order.
#[test]
fn advice_without_line_1_asks_the_cases_of_today_in_today_s_order() {
    for cases in ["shadow", "on"] {
        let records: Vec<Value> = logins(3).into_iter().chain([file_changed(4), file_changed(5)]).collect();
        let advice = rig(&records, cases, ADVICE);
        let today = rig(&records, cases, "max_per_hour = 20\nverdict_version = 2\nevidence_version = 2\n");
        let (x, y) = (Advisor::new("needs_review", "medium"), Advisor::new("needs_review", "medium"));
        let (a, t) = advice.run_lines(None, Some(&x), 12, true);
        let (b, _) = today.run_lines(None, Some(&y), 12, true);
        assert_eq!(x.calls(), 5, "{cases}");
        assert_eq!(x.seeds(), y.seeds(), "{cases}: the same cases in the same order");
        a.close(at(t)).unwrap();
        b.close(at(t)).unwrap();
    }
}

/// Every guard of line 2 holds in advice mode: no call without the quiet-host permit, and no
/// more calls than the hour's budget.
#[test]
fn the_permit_and_the_budget_still_stop_advice_calls() {
    let records = logins(4);
    let r = rig(&records, "shadow", ADVICE);
    let advisor = Advisor::new("needs_review", "medium");
    // No permit at all: nothing is asked, and each pass counts why.
    let (mut live, t) = r.run_lines(None, Some(&advisor), 8, false);
    assert_eq!(advisor.calls(), 0);
    let h = health(&live, t);
    assert!(h["review"]["skips_since_start"].as_object().unwrap().keys().any(|k| k.starts_with("permit")), "{}", h["review"]);
    assert_eq!(h["review"]["advice"]["waiting"], 4, "the ended cases wait for a permit");
    // A busy host: still nothing.
    let mut u = t;
    for _ in 0..3 {
        let _ = fs::remove_file(&r.permit);
        fs::write(&r.permit, format!(r#"{{"schema":"{PERMIT}","state":"busy","quiet_since":null}}"#)).unwrap();
        fs::set_permissions(&r.permit, fs::Permissions::from_mode(0o644)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&r.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(NOW + u).unwrap())).unwrap();
        live.upkeep(at(u)).unwrap();
        live.finish_review(at(u)).unwrap();
        u += 40;
    }
    assert_eq!(advisor.calls(), 0);
    // Quiet: the cases are asked.
    for _ in 0..6 {
        r.quiet(u);
        live.upkeep(at(u)).unwrap();
        live.finish_review(at(u)).unwrap();
        u += 40;
    }
    assert_eq!(advisor.calls(), 4);
    live.close(at(u)).unwrap();
    // A budget of two calls an hour: two cases asked, whatever waits.
    let small = rig(&records, "shadow", "max_per_hour = 2\nmode = \"advice\"\nverdict_version = 2\nevidence_version = 2\n");
    let site: &'static SiteConfig = Box::leak(Box::new(small.site.clone()));
    let mut live = Live::open(small.options(), site, site.collector_id(), at(0)).unwrap();
    let permit = spudd::model_permit::PermitSettings { path: small.permit.clone(), max_age_seconds: 180, quiet_seconds: 180 };
    let budget = spudd::live_review::Budget { spacing_seconds: 1, max_per_hour: 2, max_wait_seconds: 900 };
    let capped = Advisor::new("needs_review", "medium");
    live = live.with_review_transport(Box::new(capped.clone()), budget, permit).unwrap();
    for n in 0..=25 {
        live.poll(at(n)).unwrap();
    }
    let mut t = 30;
    for _ in 0..10 {
        small.quiet(t);
        live.upkeep(at(t)).unwrap();
        live.finish_review(at(t)).unwrap();
        t += 40;
    }
    assert_eq!(capped.calls(), 2);
    assert!(health(&live, t)["review"]["skips_since_start"]["budget_used"].as_u64().unwrap() > 0);
    live.close(at(t)).unwrap();
}

/// Enabling the local playbook cannot promote advisory answers from an injected model service.
#[test]
fn case_playbook_keeps_the_ordinary_advice_path_without_an_authenticated_forward() {
    let settings = format!("{ADVICE}case_playbook = true\n{FRONT_ASKS}capture_case_receipts = true\n");
    let r = rig(&logins(2), "shadow", &settings);
    let gate = Gate::scripted(|i| if i == 0 { Reply::Answer(0.97,0.01,"consistent") } else { Reply::Answer(0.5,0.3,"consistent") });
    let advisor = Advisor::new("suspicious","high");
    let (live,t) = r.run_lines(Some(&gate), Some(&advisor), 8, true);
    assert_eq!(advisor.calls(),2);
    let db = r.queue();
    let receipts: i64 = db.query_row("SELECT count(playbook_receipt) FROM manager_front_answers",[],|r| r.get(0)).unwrap();
    assert_eq!(receipts,0);
    let vias = r.advice_rows().into_iter().filter_map(|r|r.2).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(vias, ["check_sample".to_string(),"passed_on".to_string()].into());
    live.close(at(t)).unwrap();
}

/// A made-up day behind line 1: line 1 clears some cases and passes the others on; line 2 asks
/// what was passed on and the first clear as the check sample, and the counts add up.
#[test]
fn behind_line_1_line_2_asks_what_was_passed_on_and_the_check_sample_and_the_counts_add_up() {
    let records = logins(6);
    let r = rig(&records, "shadow", &format!("{ADVICE}{FRONT_ASKS}"));
    // Line 1's calls alternate: would clear, passed on.
    let gate = Gate::scripted(|n| if n % 2 == 0 { Reply::Answer(0.97, 0.01, "consistent") } else { Reply::Answer(0.5, 0.3, "consistent") });
    let advisor = Advisor::new("needs_review", "medium");
    let (live, t) = r.run_lines(Some(&gate), Some(&advisor), 16, true);
    assert_eq!(gate.calls(), 6);
    let h = health(&live, t);
    let (front, from) = (&h["review_front"]["today"], &h["review"]["from_front"]);
    let n = |v: &serde_json::Value| v.as_u64().unwrap();
    assert_eq!((n(&front["would_clear"]), n(&front["passed_on"])), (3, 3), "{front}");
    // Line 1: asked = would clear + passed on (nothing was refused this day).
    assert_eq!(n(&front["asked"]), n(&front["would_clear"]) + n(&front["passed_on"]));
    // Line 2: what line 1 passed on, the check sample, and nothing without an answer.
    assert_eq!(
        (n(&from["passed_on"]), n(&from["check_sample"]), n(&from["front_not_answered"]), n(&from["would_clear_not_checked"])),
        (3, 1, 0, 2),
        "{from}"
    );
    assert_eq!(n(&from["passed_on"]), n(&front["passed_on"]));
    assert_eq!(n(&from["check_sample"]) + n(&from["would_clear_not_checked"]), n(&front["would_clear"]));
    let candidates = n(&from["passed_on"]) + n(&from["check_sample"]) + n(&from["front_not_answered"]);
    assert_eq!(advisor.calls() as u64, candidates, "line 2 asked each candidate once");
    assert_eq!(n(&h["review"]["advice"]["calls"]), candidates);
    // Each review row says why line 2 took it; line 1's other clears were never asked.
    let rows = r.advice_rows();
    let mut vias: Vec<&str> = rows.iter().map(|r| r.2.as_deref().unwrap()).collect();
    vias.sort_unstable();
    assert_eq!(vias, ["check_sample", "passed_on", "passed_on", "passed_on"]);
    let cleared: Vec<String> = r.rows().into_iter().filter(|x| x.1 == "would_clear").map(|x| x.0).collect();
    let asked: Vec<&String> = rows.iter().map(|r| &r.0).collect();
    assert_eq!(cleared.iter().filter(|c| asked.contains(c)).count(), 1, "one clear checked");
    // The brief says line 2 is advice with no power, and gives the counts.
    let day = (NOW + t).div_euclid(DAY);
    let mut out = Vec::new();
    spudd::daily_brief::run(&r.state, &r.site, Some(&spudd::brief_days::date(day)), spudd::daily_brief::Form::Text, None, ((day + 2) * DAY) as f64, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("Model reviews (advice, no power): 4 asked"), "{text}");
    assert!(text.contains("Second line behind the front line: 3 passed on, 1 as the check of the front line's clears, 0 without a front-line answer; 2 clears left to the front line."), "{text}");
    live.close(at(t)).unwrap();
}

/// Behind line 1, a case line 1 gives no answer for is taken anyway: line 1 in fault takes every
/// case at once; a case line 1 did not ask for its own reason (its budget) is taken too.
#[test]
fn behind_line_1_cases_without_its_answer_are_taken_as_front_not_answered() {
    let records = logins(3);
    // Line 1 in fault (its thresholds file is missing).
    let faulted = rig(&records, "shadow", &format!("{ADVICE}{FRONT_ASKS}thresholds_file = \"/nonexistent/example/line1.json\"\n"));
    let advisor = Advisor::new("needs_review", "medium");
    let (live, t) = faulted.run_lines(None, Some(&advisor), 6, true);
    let h = health(&live, t);
    assert_eq!(h["review_front"]["state"], "fault", "{}", h["review_front"]);
    assert_eq!(h["review"]["from_front"]["front_not_answered"], 3, "{}", h["review"]);
    assert_eq!(advisor.calls(), 3);
    live.close(at(t)).unwrap();
    // Line 1 with a budget of one call an hour: one case answered (passed on), the others not
    // asked for line 1's own reason.
    let budget = rig(&records, "shadow", &format!("{ADVICE}{FRONT}max_per_hour = 1\nquiet_only = false\n"));
    let gate = Gate::answering(0.5, 0.3, "consistent");
    let advisor = Advisor::new("needs_review", "medium");
    let (live, t) = budget.run_lines(Some(&gate), Some(&advisor), 8, true);
    let h = health(&live, t);
    assert_eq!(gate.calls(), 1);
    assert_eq!(h["review_front"]["today"]["not_asked"]["budget"], 2, "{}", h["review_front"]);
    let from = &h["review"]["from_front"];
    assert_eq!((from["passed_on"].as_u64(), from["front_not_answered"].as_u64()), (Some(1), Some(2)), "{from}");
    assert_eq!(advisor.calls(), 3);
    live.close(at(t)).unwrap();
}

/// A running system keeps starting as it is configured today: line 1 in trial on the shipped
/// decision-model profile (the models file is the shipped one), over the SSH gate, with no
/// receipt file and no receipt. Since spud-ai's change (review 2026-11-27, F3) a shipped profile
/// is no longer qualified without a receipt; line 1 in trial needs none, so it is on, not in
/// fault. Nothing is called here (the gate is never reached in this test).
#[test]
fn line_1_starts_in_trial_on_the_shipped_profile_with_no_receipt() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let conf = private_dir(&dir.path().join("conf"));
    let write = |name: &str, text: &str| {
        let path = conf.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let models = write("models.toml", spud_ai::profiles::DEFAULTS);
    let key = conf.join("gate-key");
    let pins = conf.join("gate-known-hosts");
    let gate = write("gate.toml", &format!("host = \"192.0.2.20\"\nuser = \"spudguard\"\nidentity_file = {key:?}\nknown_hosts_file = {pins:?}\n"));
    let rig = rig(&logins(1), "shadow", FRONT_ASKS);
    let config = spudd::live_review::ReviewConfig {
        models,
        ssh_gate: Some(gate),
        qualifications: None,
        fixture_set: "none".into(),
        budget: spudd::live_review::Budget::default(),
    };
    let mut live = rig.open_with(Some(config));
    live.upkeep(at(30)).unwrap();
    let h = health(&live, 30);
    let f = &h["review_front"];
    assert!(f["fault"].is_null(), "{f}");
    assert_ne!(f["state"].as_str(), Some("fault"), "{f}");
    assert_eq!((f["mode"].as_str(), f["model"].as_str()), (Some("trial"), Some("defense-d1")), "{f}");
    assert_eq!(f["thresholds_version"], spud_ai::front_line::START_THRESHOLDS_VERSION);
    live.close(at(40)).unwrap();
}

// ------------------------------------------------------------------ case receipts (the route)

const RECEIPTS: &str = "capture_case_receipts = true\nnot_screened_min_severity = \"low\"\ncase_receipt_keep_hours = 24\n";

/// Not-screened receipts of the state: (drop reason, outcome, source), oldest first. Each receipt
/// has exactly the keys the case route's reader expects, and its drop reason is the row's.
fn unscreened(rig: &Rig) -> Vec<(String, String, String)> {
    let db = rig.queue();
    let mut s = db.prepare("SELECT drop_reason,case_receipt FROM manager_front_unscreened ORDER BY seq").unwrap();
    let rows: Vec<(String, String)> = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect();
    rows.into_iter()
        .map(|(reason, text)| {
            let body: serde_json::Value = serde_json::from_str(&text).unwrap();
            let keys: Vec<&str> = body.as_object().unwrap().keys().map(String::as_str).collect();
            assert_eq!(keys, ["case", "drop_reason", "id", "line", "outcome", "schema", "source"], "{body}");
            assert_eq!((body["schema"].as_i64(), body["line"].as_str()), (Some(1), Some("line1")));
            assert_eq!(body["drop_reason"].as_str(), Some(reason.as_str()));
            (reason, body["outcome"].as_str().unwrap().to_owned(), body["source"].as_str().unwrap().to_owned())
        })
        .collect()
}

/// The receipt settings change nothing line 1 sends: the same cases ask the gate with the same
/// bytes, and are recorded the same. With the keys, the injected gate stands for the pinned one,
/// so the receipt code really runs (K10).
#[test]
fn case_receipt_settings_leave_every_request_byte_unchanged() {
    let run = |extra: &str| {
        let rig = rig(&logins(3), "shadow", &format!("{FRONT_ASKS}{extra}"));
        let gate = Gate::answering(0.5, 0.3, "consistent");
        let mut live = rig.open(Some(&gate));
        if !extra.is_empty() {
            live = live.front_as_pinned_gate();
        }
        rig.passes(&mut live, 30, 4, true);
        let codes = rig.codes();
        live.close(at(400)).unwrap();
        let raw = gate.raw.lock().unwrap().clone();
        (raw, codes, rig.forward_receipts())
    };
    let (plain, plain_codes, none) = run("");
    let (with, with_codes, kept) = run(RECEIPTS);
    assert_eq!(plain.len(), 3);
    assert_eq!(plain, with, "request bytes");
    assert_eq!(plain_codes, with_codes);
    assert_eq!((none, kept), (0, 3), "the receipt code ran with the keys");
}

impl Rig {
    /// Forward receipts held (0 without the column).
    fn forward_receipts(&self) -> i64 {
        let db = self.queue();
        let column: bool = db
            .query_row("SELECT count(*)>0 FROM pragma_table_info('manager_front_answers') WHERE name='case_receipt'", [], |r| r.get(0))
            .unwrap();
        if !column {
            return 0;
        }
        db.query_row("SELECT count(*) FROM manager_front_answers WHERE case_receipt IS NOT NULL", [], |r| r.get(0)).unwrap()
    }
    /// Append `records` to the agents export after the `first`-numbered line, and read them.
    fn append(&self, live: &mut Live<'_>, first: i64, records: &[Value], t: i64) {
        let export = self.state.parent().unwrap().join("gateway-export/export.jsonl");
        let mut file = fs::OpenOptions::new().append(true).open(&export).unwrap();
        for (n, event) in records.iter().enumerate() {
            file.write_all(&export_line(first + i64::try_from(n).unwrap(), event)).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.sync_all().unwrap();
        for n in 0..=60 {
            live.poll(at(t + n)).unwrap();
        }
    }
    /// A raw writer on the queue (the manager's own connection is idle between passes).
    fn writer(&self) -> spud_store::rusqlite::Connection {
        spud_store::rusqlite::Connection::open(self.state.join("shadow-queue.sqlite")).unwrap()
    }
    fn evicted(&self, name: &str) -> i64 {
        let db = self.queue();
        db.query_row("SELECT coalesce(max(value),0) FROM manager_queue_evicted WHERE name=?1", [name], |r| r.get(0)).unwrap_or(0)
    }
}

/// K10, the refusal scenario: quiet only with the permit toggling, more than 32 cases dropped in
/// one pass, and one case past the waiting limit. With the keys (and the receipt code running as
/// over the pinned gate) the request bytes, the cases asked and every code are as without them.
#[test]
fn a_refusal_pass_with_receipts_asks_and_records_exactly_as_without_them() {
    let run = |extra: &str| {
        // One case offered at the start; 40 more a day later.
        let rig = rig(&logins(1), "shadow", &format!("[review.front]\nmode = \"trial\"\nmax_per_hour = 600\nquiet_only = true\n{extra}"));
        let gate = Gate::answering(0.5, 0.3, "consistent");
        let mut live = rig.open(Some(&gate));
        if !extra.is_empty() {
            live = live.front_as_pinned_gate();
        }
        let late: Vec<Value> =
            (1..=40).map(|k| journal(DAY - 1000 + k, "sshd", &ACCEPTED.replace("50022", &format!("5{:04}", 100 + k)))).collect();
        rig.append(&mut live, 2, &late, DAY - 1000);
        // Quiet: the first case is past the waiting limit and dropped, and one late case asked.
        rig.quiet(DAY + 30);
        live.upkeep(at(DAY + 30)).unwrap();
        live.finish_front(at(DAY + 30)).unwrap();
        // Not quiet: every other case is dropped for the permit.
        let _ = fs::remove_file(&rig.permit);
        live.upkeep(at(DAY + 70)).unwrap();
        live.finish_front(at(DAY + 70)).unwrap();
        rig.quiet(DAY + 110);
        live.upkeep(at(DAY + 110)).unwrap();
        live.finish_front(at(DAY + 110)).unwrap();
        let h = health(&live, DAY + 110);
        let mut rows = rig.rows();
        rows.sort();
        live.close(at(DAY + 200)).unwrap();
        let raw = gate.raw.lock().unwrap().clone();
        let receipts = if extra.is_empty() { Vec::new() } else { unscreened(&rig) };
        (raw, rows, receipts, rig.forward_receipts(), h)
    };
    let (plain, plain_rows, _, _, _) = run("");
    let (with, with_rows, receipts, forward, h) = run(RECEIPTS);
    assert_eq!(plain.len(), 1, "one case asked");
    assert_eq!(plain, with, "request bytes");
    assert_eq!(plain_rows, with_rows, "the cases asked and every code");
    let count = |code: &str| plain_rows.iter().filter(|r| r.2 == code).count();
    assert_eq!((plain_rows.len(), count("budget"), count("permit")), (41, 1, 39), "{plain_rows:?}");
    // With the keys: the case past the limit and the first 32 permit drops have receipts; the
    // other 7 were dropped without one, counted as deferred.
    let reasons = |reason: &str| receipts.iter().filter(|r| r.0 == reason).count();
    assert_eq!((reasons("waiting_too_old"), reasons("permit"), receipts.len()), (1, 32, 33), "{receipts:?}");
    assert_eq!(h["review_front"]["case_receipts"]["unscreened_deferred_today"], 7);
    assert_eq!(forward, 1, "the asked case's forward receipt");
}

/// K7: 33 cases past the waiting limit with a usable gate: all are dropped as before (code
/// `budget`), the first 32 with a not-screened receipt, the 33rd without one and never asked.
#[test]
fn thirty_three_expired_cases_drop_as_before_and_the_33rd_has_no_receipt() {
    let rig = rig(&logins(33), "shadow", &format!("{FRONT_ASKS}{RECEIPTS}"));
    let gate = Gate::answering(0.5, 0.3, "consistent");
    let mut live = rig.open(Some(&gate)).front_as_pinned_gate();
    rig.quiet(DAY + 30);
    live.upkeep(at(DAY + 30)).unwrap();
    live.finish_front(at(DAY + 30)).unwrap();
    rig.passes(&mut live, DAY + 70, 2, true);
    assert_eq!(gate.calls(), 0, "no case was asked");
    assert_eq!(rig.codes(), vec![("not_asked".to_owned(), "budget".to_owned()); 33]);
    let receipts = unscreened(&rig);
    assert_eq!(receipts, vec![("waiting_too_old".to_owned(), "not_screened".to_owned(), "front_drop".to_owned()); 32]);
    assert!(rig.with_front_tables_empty(), "no case is left waiting");
    assert_eq!(health(&live, DAY + 150)["review_front"]["case_receipts"]["unscreened_deferred_today"], 1);
    live.close(at(DAY + 200)).unwrap();
}

/// K7: admission at each capacity boundary. One place left in the not-screened table admits one
/// receipt; staging one short of its bound admits; staging at its bound admits none. A refusal
/// is counted, and every case is dropped as before.
#[test]
fn not_screened_admission_at_each_capacity_boundary() {
    // (not-screened rows, staged rows, receipts admitted of the three dropped)
    for (held, staged, admitted) in [(127, 0, 1), (0, 255, 3), (0, 256, 0)] {
        let rig = rig(&logins(4), "shadow", &format!("[review.front]\nmode = \"trial\"\nmax_per_hour = 1\nquiet_only = false\n{RECEIPTS}"));
        let gate = Gate::answering(0.97, 0.01, "consistent");
        let mut live = rig.open(Some(&gate));
        // The archive cannot be written: staging stays where it is put.
        private_dir(&rig.state.join("case-receipts.archive.jsonl"));
        let w = rig.writer();
        for n in 0..held {
            w.execute(
                "INSERT INTO manager_front_unscreened(case_id,fingerprint,decided_at,drop_reason,case_receipt) VALUES(?1,'rev',?2,'budget','{}')",
                spud_store::rusqlite::params![format!("held-{n}"), (NOW + 30) as f64],
            )
            .unwrap();
        }
        for n in 0..staged {
            w.execute(
                "INSERT INTO manager_front_receipt_archive(kind,case_id,fingerprint,decided_at,case_receipt) VALUES('forward',?1,'rev',0,'{}')",
                [format!("staged-{n}")],
            )
            .unwrap();
        }
        drop(w);
        rig.passes(&mut live, 30, 4, false);
        assert_eq!(gate.calls(), 1);
        let new: i64 = rig
            .queue()
            .query_row("SELECT count(*) FROM manager_front_unscreened WHERE case_id NOT LIKE 'held-%' AND drop_reason='budget'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(new, admitted, "held {held}, staged {staged}");
        assert_eq!(rig.evicted("front_unscreened_admission"), 3 - admitted);
        let mut codes = rig.codes();
        codes.sort();
        assert_eq!(codes.iter().filter(|c| c.1 == "budget").count(), 3);
        let h = health(&live, 200);
        assert_eq!(h["review_front"]["case_receipts"]["staged"].as_i64(), Some(staged));
        assert!(h["review_front"]["case_receipts"]["archive_fault"].is_string() || staged == 0);
        live.close(at(400)).unwrap();
    }
}

/// A case dropped unasked gets a not-screened receipt only with the setting, with its reason; a
/// line 1 in fault is then offered the cases to keep one for each, and without it is offered
/// nothing, as before.
#[test]
fn a_case_dropped_unasked_gets_a_not_screened_receipt_only_with_the_setting() {
    for (extra, kept) in [("capture_case_receipts = true\n", 0), (RECEIPTS, 2)] {
        let rig = rig(&logins(3), "shadow", &format!("[review.front]\nmode = \"trial\"\nmax_per_hour = 1\nquiet_only = false\n{extra}"));
        let gate = Gate::answering(0.97, 0.01, "consistent");
        let mut live = rig.open(Some(&gate));
        rig.passes(&mut live, 30, 4, true);
        assert_eq!(gate.calls(), 1);
        let rows = unscreened(&rig);
        assert_eq!(rows.len(), kept, "{rows:?}");
        assert!(rows.iter().all(|r| r == &("budget".to_owned(), "not_screened".to_owned(), "front_drop".to_owned())), "{rows:?}");
        let mut codes = rig.codes();
        codes.sort();
        assert_eq!(codes, [("not_asked", "budget"), ("not_asked", "budget"), ("would_clear", "cleared")].map(|(a, b)| (a.to_owned(), b.to_owned())));
        let h = health(&live, 200);
        assert_eq!(h["review_front"]["case_receipts"]["not_screened_min_severity"], if kept > 0 { "low".into() } else { serde_json::Value::Null });
        assert!(h.get("fxbot_worker").is_none(), "the worker is off without its switch");
        live.close(at(400)).unwrap();
    }
    // In fault (no model service): with the setting, each case is dropped as front_fault and kept.
    let rig_f = rig(&logins(2), "shadow", &format!("{FRONT_ASKS}{RECEIPTS}"));
    let mut live = rig_f.open_with(None);
    for n in 0..=25 {
        live.poll(at(n)).unwrap();
    }
    live.upkeep(at(30)).unwrap();
    let h = health(&live, 30);
    assert_eq!(h["review_front"]["fault"], "no_model_service");
    assert_eq!(unscreened(&rig_f), vec![("front_fault".to_owned(), "not_screened".to_owned(), "front_drop".to_owned()); 2]);
    assert_eq!(rig_f.codes(), vec![("not_asked".to_owned(), "front_fault".to_owned()); 2]);
    live.close(at(40)).unwrap();
    let rig_n = rig(&logins(2), "shadow", &format!("{FRONT_ASKS}capture_case_receipts = true\n"));
    let mut live = rig_n.open_with(None);
    for n in 0..=25 {
        live.poll(at(n)).unwrap();
    }
    live.upkeep(at(30)).unwrap();
    assert!(rig_n.with_front_tables_empty());
    live.close(at(40)).unwrap();
}

// ------------------------------------------------------------------ request bytes fixture

/// A transport that keeps the exact bytes of each request and answers as `inner` does.
#[derive(Clone)]
struct Bytes<T> {
    inner: T,
    raw: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl<T: spud_ai::inference::transport::InferenceTransport + Clone + Send> spud_ai::inference::transport::InferenceTransport for Bytes<T> {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        self.raw.lock().unwrap().push(request.to_vec());
        self.inner.exchange(request)
    }
}

/// The request-bytes fixture: one synthetic run with line 1 and line 2 on. Only with
/// `SPUDD_REQUEST_DUMP` set (otherwise it does nothing): the exact bytes of every line-1 and
/// line-2 request are written to that file, the site text in `SPUDD_REQUEST_EXTRA` added after
/// `[review.front]`. The same test built from an older commit writes the same file when what the
/// models are asked did not change.
#[test]
fn request_bytes_fixture() {
    let Some(out) = std::env::var_os("SPUDD_REQUEST_DUMP") else { return };
    let extra = std::env::var("SPUDD_REQUEST_EXTRA").unwrap_or_default();
    let review = "max_per_hour = 20\nverdict_version = 2\nevidence_version = 2\n";
    let r = rig(&logins(4), "shadow", &format!("{review}{FRONT_ASKS}{extra}"));
    let front = Bytes { inner: Gate::answering(0.5, 0.3, "consistent"), raw: Arc::default() };
    let line2 = Bytes { inner: Reviewer::default(), raw: Arc::default() };
    let site: &'static SiteConfig = Box::leak(Box::new(r.site.clone()));
    let mut live = Live::open(r.options(), site, site.collector_id(), at(0)).unwrap();
    live = live.with_front_transport(Box::new(front.clone())).unwrap();
    if !extra.is_empty() {
        // The receipt code runs as over the pinned gate (K10).
        live = live.front_as_pinned_gate();
    }
    let permit = spudd::model_permit::PermitSettings { path: r.permit.clone(), max_age_seconds: 180, quiet_seconds: 180 };
    let budget = spudd::live_review::Budget { spacing_seconds: 1, max_per_hour: 20, max_wait_seconds: 900 };
    live = live.with_review_transport(Box::new(line2.clone()), budget, permit).unwrap();
    for n in 0..=25 {
        live.poll(at(n)).unwrap();
    }
    let mut t = 30;
    for _ in 0..10 {
        r.quiet(t);
        live.upkeep(at(t)).unwrap();
        live.finish_review(at(t)).unwrap();
        live.finish_front(at(t)).unwrap();
        t += 40;
    }
    live.close(at(t)).unwrap();
    let mut file = Vec::new();
    for (line, raw) in [("line1", &front.raw), ("line2", &line2.raw)] {
        let raw = raw.lock().unwrap();
        assert!(!raw.is_empty(), "{line} was asked");
        for request in raw.iter() {
            file.extend_from_slice(format!("{line} {}\n", request.len()).as_bytes());
            file.extend_from_slice(request);
            file.push(b'\n');
        }
    }
    fs::write(out, file).unwrap();
}
