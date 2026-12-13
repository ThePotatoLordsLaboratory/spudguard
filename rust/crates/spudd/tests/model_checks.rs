//! The model lines' daily check cases (`[review.canary]`, `[review.front.canary]`) in the running
//! manager: asked through each line's own client and request builder, inside its guards and only
//! while the quiet-host permit grants it, and kept apart: no real request, no count of real
//! reviews and no decision changes.
//!
//! Made-up stores only: sensor records built from the agent fixture with made-up text, a check set
//! of copies of the model library's own probe case, injected transports standing in for the model
//! services. No network, no model, no ssh.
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
const PROBE: &str = include_str!("../../spud-ai/config/receipt-probe-v2.json");
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const PERMIT: &str = "spudguard.model-permit.v1";
/// 22:30 UTC.
const NOW: i64 = 1_700_001_000;

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(NOW + n).unwrap()
}

// ---------------------------------------------------------------------------- the records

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

// --------------------------------------------------------------------------- the check set

/// The probe case's seed: every check case shows it.
fn probe_seed() -> String {
    let top: serde_json::Value = serde_json::from_str(PROBE).unwrap();
    top["cases"][0]["seed"].as_str().map_or_else(|| top["cases"][0]["evidence"]["items"][0]["event_id"].as_str().unwrap().to_owned(), str::to_owned)
}

/// `n` copies of the probe case (`needs_review`, `inconsistent`, `none`), ids `case-1`..; the second
/// expects `expected_activity` and `consistent`.
fn set_text(n: usize) -> String {
    let mut top: serde_json::Value = serde_json::from_str(PROBE).unwrap();
    let case = top["cases"][0].clone();
    let cases: Vec<serde_json::Value> = (1..=n)
        .map(|k| {
            let mut c = case.clone();
            c["id"] = format!("case-{k}").into();
            if k == 2 {
                c["expect"] = serde_json::json!({"disposition": "expected_activity", "rule_assessment": "consistent", "proposals": ["none"]});
                c.as_object_mut().unwrap().remove("target");
            }
            c
        })
        .collect();
    top["cases"] = cases.into();
    top.to_string()
}

// ---------------------------------------------------------------------- the model services

/// Line 2: a version 2 verdict citing the first item, `needs_review`, `inconsistent` for a check
/// case and `consistent` for a real one, `none`; or busy for a check case while `busy` says so.
#[derive(Clone, Default)]
struct Reviewer {
    sent: Arc<Mutex<Vec<serde_json::Value>>>,
    busy: Arc<Mutex<bool>>,
}

impl Reviewer {
    fn checks(&self, seed: &str) -> usize {
        self.sent.lock().unwrap().iter().filter(|a| a["evidence"]["items"][0]["event_id"] == seed).count()
    }
    fn real(&self, seed: &str) -> Vec<serde_json::Value> {
        self.sent.lock().unwrap().iter().filter(|a| a["evidence"]["items"][0]["event_id"] != seed).cloned().collect()
    }
}

impl spud_ai::inference::transport::InferenceTransport for Reviewer {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        let asked: serde_json::Value = serde_json::from_slice(request).unwrap();
        let seed = asked["evidence"]["items"][0]["event_id"].clone();
        let check = seed.as_str() == Some(probe_seed().as_str());
        self.sent.lock().unwrap().push(asked);
        if check && *self.busy.lock().unwrap() {
            return Err(spud_ai::error::AiError::rejected("inference_busy"));
        }
        let rule = if check { "inconsistent" } else { "consistent" };
        Ok(serde_json::json!({"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,
            "primary_evidence":[seed],"context_evidence":[],"uncertainty":[],"summary":"Synthetic.","execution":"none",
            "contract_version":2,"rule_assessment":rule,"proposed_action":"none"})
        .to_string()
        .into_bytes())
    }
}

/// Line 1: a decision gate answering expected with high probability; a check case is refused as
/// busy while `busy` says so.
#[derive(Clone, Default)]
struct Gate {
    sent: Arc<Mutex<Vec<serde_json::Value>>>,
    busy: Arc<Mutex<bool>>,
}

impl Gate {
    /// A check case's state: the probe's made-up machine (a real case's is `host1`).
    fn is_check(request: &serde_json::Value) -> bool {
        request["state"].as_str().is_some_and(|s| s.contains("\"name\":\"guest-14\""))
    }
    fn checks(&self) -> usize {
        self.sent.lock().unwrap().iter().filter(|r| Self::is_check(r)).count()
    }
    fn order(&self) -> String {
        self.sent.lock().unwrap().iter().map(|r| if Self::is_check(r) { 'C' } else { 'R' }).collect()
    }
    fn real(&self) -> Vec<serde_json::Value> {
        self.sent.lock().unwrap().iter().filter(|r| !Self::is_check(r)).cloned().collect()
    }
}

impl spud_ai::inference::transport::InferenceTransport for Gate {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        let asked: serde_json::Value = serde_json::from_slice(request).unwrap();
        let check = Self::is_check(&asked);
        self.sent.lock().unwrap().push(asked);
        if check && *self.busy.lock().unwrap() {
            return Ok(serde_json::json!({"status": "unavailable", "reason": "busy"}).to_string().into_bytes());
        }
        let p = serde_json::json!({"expected_activity": 0.97, "needs_review": 0.01, "suspicious": 0.01, "insufficient_evidence": 0.01});
        Ok(serde_json::json!({"status": "ok", "model": "defense-d1", "elapsed_seconds": 1.25, "decision": {
            "form": "evidence_v2",
            "disposition": {"choice": "expected_activity", "confidence": 0.97, "probabilities": p},
            "rule_assessment": {"choice": "consistent", "confidence": 0.98,
                "probabilities": {"consistent": 0.98, "inconsistent": 0.01, "not_assessed": 0.01}},
        }})
        .to_string()
        .into_bytes())
    }
}

// --------------------------------------------------------------------------------- the rig

/// A kept check row: (line, case, answer, right, wrong, tries).
type Kept = (String, String, Option<String>, Option<bool>, Option<String>, i64);

struct Rig {
    _dir: tempfile::TempDir,
    state: PathBuf,
    source: PathBuf,
    permit: PathBuf,
    site: SiteConfig,
    site_text: String,
}

fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_owned()
}

/// A manager reading `records` as would-be cases, its one device named `host1`, a check set of
/// `cases` cases at `<base>/checks.json`, and `review` after `[review] permit_file` (`{set}` in it
/// is the set file's path).
fn rig(records: &[Value], cases: usize, review: &str) -> Rig {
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
    let set = base.join("checks.json");
    fs::write(&set, set_text(cases)).unwrap();
    fs::set_permissions(&set, fs::Permissions::from_mode(0o600)).unwrap();
    let permit = dir.path().join("model-permit.json");
    let review = review.replace("{set}", set.to_str().unwrap());
    let site_text = format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases=\"shadow\"\nfold=false\n[feeds.agents.devices.\"{DEVICE}\"]\n\
         agent_id=\"002\"\nname=\"host1\"\nrole=\"server\"\n\n[actions]\nown_networks=[\"192.0.2.0/24\"]\n\
         [review]\npermit_file = {permit:?}\n{review}",
        spudd::site::testing::EXAMPLE_TOML,
    );
    let site = SiteConfig::from_toml_str(&site_text).unwrap();
    Rig { _dir: dir, state, source, permit, site, site_text }
}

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
    fn open(&self, gate: Option<&Gate>, reviewer: Option<&Reviewer>) -> Live<'static> {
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
    /// One upkeep every 40 seconds from `from`, `passes` times, the host quiet when `quiet`, each
    /// call collected at once. Returns the time reached.
    fn passes(&self, live: &mut Live<'_>, from: i64, passes: i64, quiet: bool) -> i64 {
        let mut t = from;
        for _ in 0..passes {
            if quiet {
                self.quiet(t);
            }
            live.upkeep(at(t)).unwrap();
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
    /// The kept check rows: (line, case, answer, right, wrong, tries), in order.
    fn checks(&self) -> Vec<Kept> {
        let db = self.queue();
        let mut s = db.prepare("SELECT line,case_id,answer,right,wrong,tries FROM manager_model_checks ORDER BY line,position").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))).unwrap().map(Result::unwrap).collect()
    }
    fn count(&self, sql: &str) -> i64 {
        self.queue().query_row(sql, [], |r| r.get(0)).unwrap()
    }
}

/// Every row of every table of the hot queue and of the closing and action ledgers, as text,
/// leaving out only what the check cases write by design: their own tables, their places in the
/// budget's rows (`live_review_calls`, `manager_front_calls`, counted separately in the tests) and
/// their `check_calls` day counts; and the measured milliseconds of real calls (wall-clock time).
fn everything_else(state: &Path) -> Vec<String> {
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join("shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let mut out = Vec::new();
    let mut dump = |conn: &spud_store::rusqlite::Connection, schema: &str| {
        let tables: Vec<String> = conn
            .prepare(&format!("SELECT name FROM {schema}.sqlite_master WHERE type='table' ORDER BY name"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let skip = |t: &str| {
            t.starts_with("manager_model_check") || t == "live_review_calls" || t == "manager_front_calls" || t == "counters" || t.starts_with("sqlite_")
        };
        for table in tables.iter().filter(|t| !skip(t)) {
            let filter = match table.as_str() {
                "manager_review_days" | "manager_front_days" => " WHERE name NOT LIKE 'answer_ms%' AND name<>'check_calls'",
                _ => "",
            };
            let mut s = conn.prepare(&format!("SELECT * FROM {schema}.\"{table}\"{filter} ORDER BY 1")).unwrap();
            let n = s.column_count();
            let names: Vec<String> = (0..n).map(|i| s.column_name(i).unwrap().to_owned()).collect();
            let rows: Vec<String> = s
                .query_map([], |r| {
                    Ok((0..n)
                        // The front line's measured seconds are wall-clock time, not a decision.
                        .filter(|i| !(table == "manager_front_answers" && names[*i] == "seconds"))
                        .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                        .collect::<Vec<_>>()
                        .join("|"))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            out.push(format!("{schema}.{table}: {rows:?}"));
        }
    };
    dump(&db, "main");
    for (file, alias) in [("case-closings.sqlite", "closings"), ("case-actions.sqlite", "actions")] {
        let path = state.join(file);
        if path.exists() {
            db.execute_batch(&format!("ATTACH DATABASE 'file:{}?mode=ro' AS {alias}", path.display())).unwrap();
            dump(&db, alias);
        }
    }
    out
}

/// The parts of the line's health that count real cases, without measured times.
fn real_counts(h: &serde_json::Value, line: &str) -> serde_json::Value {
    let mut out = h[line].clone();
    let map = out.as_object_mut().unwrap();
    for key in ["check_cases", "last_call_at", "skips_since_start", "permit", "state_since", "calls_last_hour", "last_answer_at"] {
        map.remove(key);
    }
    if let Some(today) = map.get_mut("today").and_then(serde_json::Value::as_object_mut) {
        today.remove("answer_ms_mean");
        today.remove("answer_ms_longest");
        today.remove("median_seconds");
    }
    out
}

const SECOND: &str = "max_per_hour = 20\nverdict_version = 2\nevidence_version = 2\n";
/// Before the hour (the test runs from 22:30 UTC): real cases first.
const SECOND_CHECKS: &str = "[review.canary]\nset_file = \"{set}\"\nafter_hour_utc = 23\n";
const FRONT: &str = "[review.front]\nmode = \"trial\"\nmax_per_hour = 600\nquiet_only = false\n";

// -------------------------------------------------------------------------------- the tests

/// The second line: with and without its check cases, every real request is the same, byte for
/// byte and in the same order, and so is every row of every store but the checks' own, and the
/// reviewer's counts of real reviews. The checks are asked after the real cases (before their
/// hour), each once, judged, and their calls take places in the shared budget and are counted
/// apart.
#[test]
fn the_second_line_s_checks_change_no_real_request_no_count_and_no_decision() {
    let records = logins(4);
    let with = rig(&records, 3, &format!("{SECOND}{SECOND_CHECKS}"));
    let without = rig(&records, 3, SECOND);
    let run = |r: &Rig| {
        let reviewer = Reviewer::default();
        let mut live = r.open(None, Some(&reviewer));
        let t = r.passes(&mut live, 30, 12, true);
        let h = live.health(at(t)).unwrap();
        live.close(at(t)).unwrap();
        (reviewer, h)
    };
    let seed = probe_seed();
    let (a, ha) = run(&with);
    let (b, hb) = run(&without);
    assert_eq!(a.real(&seed).len(), 4, "every real case asked");
    assert_eq!(a.real(&seed), b.real(&seed), "the same real requests, in the same order");
    assert_eq!(b.checks(&seed), 0);
    assert_eq!(a.checks(&seed), 3, "each check case asked once");
    // The real cases first: the first four requests are the real ones.
    let order: Vec<bool> = a.sent.lock().unwrap().iter().map(|x| x["evidence"]["items"][0]["event_id"] == seed.as_str()).collect();
    assert_eq!(order, [false, false, false, false, true, true, true]);
    assert_eq!(everything_else(&with.state), everything_else(&without.state), "no other row anywhere");
    assert_eq!(real_counts(&ha, "review"), real_counts(&hb, "review"), "the counts of real reviews");
    // Judged by the library's judge: case 2 expects another disposition.
    let kept = with.checks();
    let answers: Vec<(&str, Option<bool>, Option<&str>)> = kept.iter().map(|k| (k.1.as_str(), k.3, k.4.as_deref())).collect();
    assert_eq!(answers, [("case-1", Some(true), None), ("case-2", Some(false), Some("disposition")), ("case-3", Some(true), None)]);
    assert!(kept.iter().all(|k| k.0 == "second" && k.2.as_deref() == Some("needs_review:inconsistent:none")));
    // Never a review row, a document kept for the console, or a case.
    assert_eq!(with.count("SELECT count(*) FROM manager_reviews"), without.count("SELECT count(*) FROM manager_reviews"));
    assert_eq!(with.count(&format!("SELECT count(*) FROM manager_reviews WHERE case_id LIKE '%{}%'", &seed[4..20])), 0);
    // Their places in the shared budget, and their own day count.
    assert_eq!(with.count("SELECT count(*) FROM live_review_calls"), without.count("SELECT count(*) FROM live_review_calls") + 3);
    assert_eq!(with.count("SELECT value FROM manager_review_days WHERE name='check_calls'"), 3);
    assert_eq!(with.count("SELECT count(*) FROM manager_review_days WHERE name='check_calls'") + without.count("SELECT count(*) FROM manager_review_days WHERE name='check_calls'"), 1);
    // Health: the new member only.
    let checks = &ha["review"]["check_cases"];
    assert_eq!((checks["today"]["asked"].as_u64(), checks["today"]["right"].as_u64(), checks["today"]["wrong"].as_u64()), (Some(3), Some(2), Some(1)));
    assert!(checks["set_id"].as_str().unwrap().starts_with("ev2-"));
    assert_eq!(checks["wrong_two_days_running"], false);
    assert!(hb["review"].get("check_cases").is_none(), "absent without the section");
    assert_eq!(without.count("SELECT count(*) FROM sqlite_master WHERE name LIKE 'manager_model_check%'"), 0, "no table without it");
}

/// The front line asks real cases without the permit (`quiet_only = false`); its check cases
/// wait for the permit all the same, and say so; with the permit they are asked. With and without
/// them every real request and every other row is the same.
#[test]
fn the_front_line_s_checks_wait_for_the_permit_whatever_quiet_only_says() {
    let records = logins(3);
    let with = rig(&records, 2, &format!("{FRONT}[review.front.canary]\nset_file = \"{{set}}\"\nafter_hour_utc = 23\n"));
    let without = rig(&records, 2, FRONT);
    let (ga, gb) = (Gate::default(), Gate::default());
    let mut a = with.open(Some(&ga), None);
    let mut b = without.open(Some(&gb), None);
    let t = with.passes(&mut a, 30, 6, false);
    without.passes(&mut b, 30, 6, false);
    assert_eq!(ga.real().len(), 3, "real cases asked without the permit");
    assert_eq!(ga.checks(), 0, "the checks wait for it");
    let h = a.health(at(t)).unwrap();
    let today = &h["review_front"]["check_cases"]["today"];
    assert_eq!((today["asked"].as_u64(), today["why_not_asked"].as_str(), today["permit_granted"].as_bool()), (Some(0), Some("host_never_quiet"), Some(false)));
    let t2 = with.passes(&mut a, t, 4, true);
    without.passes(&mut b, t, 4, true);
    assert_eq!(ga.checks(), 2, "asked once the host is quiet");
    assert_eq!(ga.real(), gb.real(), "the same real requests");
    let kept = with.checks();
    // The probe case is `high`: the clearing rule passes it on, which is right for case 1 and
    // wrong for case 2 (it expects a clear).
    let answers: Vec<(&str, Option<&str>, Option<&str>)> = kept.iter().map(|k| (k.1.as_str(), k.2.as_deref(), k.4.as_deref())).collect();
    assert_eq!(answers, [
        ("case-1", Some("expected_activity:consistent:passed_on:severity"), None),
        ("case-2", Some("expected_activity:consistent:passed_on:severity"), Some("not_cleared")),
    ]);
    assert_eq!(with.count("SELECT count(*) FROM manager_front_calls"), without.count("SELECT count(*) FROM manager_front_calls") + 2);
    assert_eq!(with.count("SELECT value FROM manager_front_days WHERE name='check_calls'"), 2);
    let (ha, hb) = (a.health(at(t2)).unwrap(), b.health(at(t2)).unwrap());
    assert_eq!(real_counts(&ha, "review_front"), real_counts(&hb, "review_front"), "the counts of real cases");
    assert!(hb["review_front"].get("check_cases").is_none(), "absent without the section");
    a.close(at(t2)).unwrap();
    b.close(at(t2)).unwrap();
    assert_eq!(everything_else(&with.state), everything_else(&without.state), "no other row anywhere");
}

/// A busy reply is not an answer: the case stays open, is tried again ten minutes later, three
/// times in all; the day then says the model was busy.
#[test]
fn a_busy_check_is_tried_again_later_and_three_times_at_most() {
    let with = rig(&logins(1), 1, &format!("{FRONT}[review.front.canary]\nset_file = \"{{set}}\"\nafter_hour_utc = 23\n"));
    let gate = Gate::default();
    *gate.busy.lock().unwrap() = true;
    let mut live = with.open(Some(&gate), None);
    let t = with.passes(&mut live, 30, 10, true);
    assert_eq!(gate.checks(), 1, "once, then it waits");
    let t = with.passes(&mut live, t, 20, true);
    assert_eq!(gate.checks(), 2, "again ten minutes later");
    let t = with.passes(&mut live, t, 40, true);
    assert_eq!(gate.checks(), 3, "three times in all");
    let kept = with.checks();
    assert_eq!((kept[0].2.as_deref(), kept[0].5), (None, 3), "no answer kept");
    let h = live.health(at(t)).unwrap();
    assert_eq!(h["review_front"]["check_cases"]["today"]["why_not_asked"], "turned_away");
    // Line 1's own state is untouched: no failures, not standing back, nothing refused.
    assert_eq!(h["review_front"]["state"], "on");
    assert_eq!(h["review_front"]["since_start"]["refused"]["busy"], 0);
    live.close(at(t)).unwrap();
}

/// The second line: a busy check reply leaves the case open and spaces the next call at least a
/// minute, as a busy real reply does; nothing of the reviewer's own state changes.
#[test]
fn a_busy_second_line_check_spaces_the_next_call_and_changes_no_reviewer_state() {
    let with = rig(&logins(1), 1, &format!("{SECOND}{SECOND_CHECKS}"));
    let reviewer = Reviewer::default();
    *reviewer.busy.lock().unwrap() = true;
    let mut live = with.open(None, Some(&reviewer));
    let seed = probe_seed();
    let t = with.passes(&mut live, 30, 4, true);
    assert_eq!((reviewer.real(&seed).len(), reviewer.checks(&seed)), (1, 1));
    let spacing: f64 = with.queue().query_row("SELECT max(next_at)-max(at) FROM live_review_calls", [], |r| r.get(0)).unwrap();
    assert!(spacing >= 60.0, "{spacing}");
    let h = live.health(at(t)).unwrap();
    assert_eq!((h["review"]["failures_in_a_row"].as_u64(), h["review"]["state"].as_str()), (Some(0), Some("active")));
    assert_eq!(h["review"]["counts"]["busy"], 0, "a check is not counted as a real review");
    *reviewer.busy.lock().unwrap() = false;
    let t = with.passes(&mut live, t, 20, true);
    assert_eq!(reviewer.checks(&seed), 2, "tried again later, and answered");
    assert_eq!(with.checks()[0].3, Some(true));
    live.close(at(t)).unwrap();
}

/// From the hour on, a check case goes ahead of waiting real cases, but never twice in a row: the
/// two take turns.
#[test]
fn after_the_hour_check_and_real_calls_take_turns() {
    let with = rig(&logins(4), 3, &format!("{FRONT}[review.front.canary]\nset_file = \"{{set}}\"\nafter_hour_utc = 22\n"));
    let gate = Gate::default();
    let mut live = with.open(Some(&gate), None);
    let t = with.passes(&mut live, 30, 10, true);
    assert_eq!(gate.order(), "CRCRCRR");
    live.close(at(t)).unwrap();
}

/// A set the manager cannot use refuses the start with a fixed code.
#[test]
fn a_set_with_too_many_cases_refuses_the_start() {
    let r = rig(&logins(1), 7, &format!("{SECOND}{SECOND_CHECKS}"));
    let site: &'static SiteConfig = Box::leak(Box::new(r.site.clone()));
    let error = Live::open(r.options(), site, site.collector_id(), at(0)).err().unwrap();
    assert_eq!(error.code(), "check_set_too_many_cases");
}


/// Reload the site mid-day. Yesterday's deployed canary identity is pinned by the previous
/// build's offline check of PROBE. The first call on the next UTC day carries the new
/// instruction, and its stored set and shape describe exactly that instruction.
#[test]
fn canary_instruction_change_preserves_the_day_and_labels_the_next_request() {
    use spud_ai::evidence_v2::InstructionVersion;
    let mut rig = rig(&[], 1, &format!("{SECOND}{SECOND_CHECKS}"));
    let file = rig.site.review().canary.as_ref().unwrap().set_file.as_ref().unwrap();
    fs::write(file, PROBE).unwrap();
    let old = "ev2-e9eec3569abef21faec6cf472eecaecfd7a5e8f907fc46d229ba8272797faf65";
    let set = spud_ai::verdict_eval::load_set(PROBE.as_bytes()).unwrap().with_instruction(InstructionVersion::V2).unwrap();
    let (new, shape) = spud_ai::qualify::canary_identity(&set);
    let reviewer = Reviewer::default();
    let mut live = rig.open(None, Some(&reviewer));
    let t = rig.passes(&mut live, 30, 2, true);
    assert_eq!(live.health(at(t)).unwrap()["review"]["check_cases"]["set_id"], old);
    live.close(at(t)).unwrap();
    rig.site = SiteConfig::from_toml_str(&rig.site_text.replace(SECOND, &format!("{SECOND}instruction_version = 2\n"))).unwrap();
    let mut live = rig.open(None, Some(&reviewer));
    let t = rig.passes(&mut live, t + 5, 2, true);
    let health = live.health(at(t)).unwrap();
    let checks = &health["review"]["check_cases"];
    assert_eq!(checks["set_id"], old);
    assert_eq!(checks["next_day_set_id"], new);
    assert_eq!(checks["today"]["right"], 1);
    assert_eq!(reviewer.checks(&probe_seed()), 1);
    let t = rig.passes(&mut live, t + 86400, 2, true);
    let checks = live.health(at(t)).unwrap()["review"]["check_cases"].clone();
    assert_eq!(checks["set_id"], new);
    assert_eq!(checks["yesterday"]["set_id"], old);
    assert!(checks.get("next_day_set_id").is_none());
    let (stored_id, stored_shape): (String, String) = rig.queue()
        .query_row("SELECT set_id,shape FROM manager_model_checks ORDER BY day DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((stored_id, stored_shape), (new, shape));
    let sent = reviewer.sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["instruction"], InstructionVersion::V1.text());
    assert_eq!(sent[1]["instruction"], InstructionVersion::V2.text());
    live.close(at(t)).unwrap();
}
