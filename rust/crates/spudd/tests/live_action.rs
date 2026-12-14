//! Line 3, the big model, in trial (`[review.action] mode = "trial"`): asked only when an action
//! is on the table, shown the document line 2 was shown, its answer and the agreement of lines 2
//! and 3 recorded, and nothing performed.
//!
//! Made-up stores only: agent-shaped sshd journal records with made-up text through the real
//! path, injected transports standing in for the model host's gate (line 2 and line 3). No
//! network, no model, no ssh.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_proto::{Value, types::Timestamp};
use spudd::{
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    site::SiteConfig,
};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, UNIX_EPOCH},
};

const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const BASE: i64 = 1_800_000_000;
const PERMIT: &str = "spudguard.model-permit.v1";
/// An outside address (documentation range).
const OUTSIDE: &str = "203.0.113.5";
/// An address inside the site's own range: no block can act on it.
const INSIDE: &str = "198.51.100.7";
/// Every list supplied and empty, the site's own range given, and the device eligible for the
/// block (as in `tests/actions.rs`).
const SUPPLIED: &str = "[actions]\nown_networks = [\"198.51.100.0/24\"]\ngateways = []\nname_servers = []\n\
    time_sources = []\nnotification_route = []\nmanagement = []\napproved_machines = []\nowner_addresses = []\n\
    [actions.eligible]\nblock_address = [\"002\"]\n";
/// Line 2 asking in version 2 with evidence version 2.
const SECOND: &str = "max_per_hour = 20\nverdict_version = 2\nevidence_version = 2\n";
const THIRD: &str = "[review.action]\nmode = \"trial\"\n";
/// The same, with line 2's proposals allowed to reach line 3 (off by default).
const THIRD_WITH_PROPOSALS: &str = "[review.action]\nmode = \"trial\"\nuse_line2_proposals = true\n";

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(BASE + n).unwrap()
}

fn dir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

// ---------------------------------------------------------------------------- the records

/// One verified sshd journal record, as the agent writes it, observed at `BASE + offset`.
fn sshd(seq: i64, offset: i64, message: &str) -> Vec<u8> {
    let observed_ms = (BASE + offset) * 1000;
    let text = format!(
        r#"{{"boot_id":"boot0","claimed_fields":{{"MESSAGE":{{"bytes":{},"encoding":"utf8","sha256":"{}","truncated":false,"value":"{message}"}},"SYSLOG_IDENTIFIER":"sshd"}},"content_collected":true,"cursor":"s=t;i={seq}","endpoint_authenticated":false,"imported_claims":{{}},"native_reader_origin":true,"realtime_us":{},"selector":{{"identity":"verified","profile":"sshd","reason":"profile_match"}},"stream":"journal1","trusted_journal_fields":{{"_COMM":"sshd","_EXE":"/usr/sbin/sshd","_HOSTNAME":"host1","_SYSTEMD_UNIT":"ssh.service","_UID":"0"}}}}"#,
        message.len(),
        spud_proto::digest::sha256_hex(message.as_bytes()).as_str(),
        observed_ms * 1000,
    );
    let data = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let event_id = format!("evt-{seq:064x}");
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
    gateway_listen::export_line(DEVICE, 1, seq, "journal", &record).unwrap()
}

/// `count` failed passwords from `address`, ten seconds apart, alternating two accounts.
fn burst(count: i64, address: &str) -> Vec<Vec<u8>> {
    (0..count)
        .map(|n| {
            let account = if n % 2 == 0 { "user1" } else { "user2" };
            sshd(1 + n, n * 10, &format!("Failed password for {account} from {address} port {} ssh2", 50_000 + n))
        })
        .collect()
}

// ---------------------------------------------------------------------- the two model lines

/// A version 2 verdict citing the seed `seed`.
fn verdict(seed: &str, disposition: &str, confidence: &str, proposal: &str) -> Vec<u8> {
    serde_json::json!({"type":"verdict","disposition":disposition,"confidence":confidence,
        "abstain":disposition == "insufficient_evidence","primary_evidence":[seed],"context_evidence":[],
        "uncertainty":["Synthetic uncertainty, made up for the test."],"summary":"Synthetic reasoning, made up for the test.",
        "execution":"none","contract_version":2,"rule_assessment":"consistent","proposed_action":proposal})
    .to_string()
    .into_bytes()
}

/// What a fake line answers.
#[derive(Clone, Debug)]
enum Says {
    /// A verdict: disposition, confidence, proposal.
    Verdict(&'static str, &'static str, &'static str),
    /// The transport fails with this code.
    Fail(&'static str),
    /// Bytes that are not a verdict.
    Garbage,
}

type Script = Arc<dyn Fn(usize, &str) -> Says + Send + Sync>;

/// An injected model line: keeps every request and answers by its script (call number, seed).
#[derive(Clone)]
struct Line {
    sent: Arc<Mutex<Vec<serde_json::Value>>>,
    script: Script,
    /// When set, every call waits until a message arrives (or the sender is dropped).
    hold: Option<Arc<Mutex<std::sync::mpsc::Receiver<()>>>>,
}

impl Line {
    fn scripted(script: impl Fn(usize, &str) -> Says + Send + Sync + 'static) -> Self {
        Line { sent: Arc::default(), script: Arc::new(script), hold: None }
    }
    fn says(says: Says) -> Self {
        Self::scripted(move |_, _| says.clone())
    }
    fn calls(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
    fn requests(&self) -> Vec<serde_json::Value> {
        self.sent.lock().unwrap().clone()
    }
}

impl spud_ai::inference::transport::InferenceTransport for Line {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        let asked: serde_json::Value = serde_json::from_slice(request).unwrap();
        let seed = asked["evidence"]["items"][0]["event_id"].as_str().unwrap().to_owned();
        let n = {
            let mut sent = self.sent.lock().unwrap();
            sent.push(asked);
            sent.len() - 1
        };
        if let Some(hold) = &self.hold {
            let _ = hold.lock().unwrap().recv();
        }
        match (self.script)(n, &seed) {
            Says::Verdict(d, c, p) => Ok(verdict(&seed, d, c, p)),
            Says::Fail(code) => Err(spud_ai::error::AiError::rejected(code)),
            Says::Garbage => Ok(b"{\"type\":\"verdict\"}".to_vec()),
        }
    }
}

// --------------------------------------------------------------------------------- the rig

struct Rig {
    tmp: tempfile::TempDir,
    state: PathBuf,
    permit: PathBuf,
    site: SiteConfig,
}

/// A manager reading `lines` through the agents input (`cases = "shadow"`), the action step's
/// lists supplied, `[review]` with the permit and `review` after it (`[review.action]` goes
/// there).
fn rig(lines: &[Vec<u8>], review: &str) -> Rig {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = dir(&tmp.path().join("shadow-manager-test"), 0o700);
    fs::write(tmp.path().join("alerts"), "").unwrap();
    let export = dir(&tmp.path().join("gateway-export"), 0o750).join("export.jsonl");
    dir(&tmp.path().join("manager-ack"), 0o750);
    let mut file = fs::OpenOptions::new().create(true).append(true).open(&export).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
    for line in lines {
        file.write_all(line).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
    let permit = tmp.path().join("model-permit.json");
    let site = site_of(tmp.path(), review);
    Rig { tmp, state, permit, site }
}

/// The rig's site file under `root` with this `[review]` text.
fn site_of(root: &Path, review: &str) -> SiteConfig {
    let export = root.join("gateway-export").join("export.jsonl");
    let ack = root.join("manager-ack").join("consumer-ack.json");
    let permit = root.join("model-permit.json");
    SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases=\"shadow\"\nfold=true\n[feeds.agents.devices.\"{DEVICE}\"]\n\
         agent_id=\"002\"\nname=\"host1\"\n{SUPPLIED}[review]\npermit_file = {permit:?}\n{review}",
        spudd::site::testing::EXAMPLE_TOML,
    ))
    .unwrap()
}

impl Rig {
    fn quiet(&self, t: i64) {
        let t = BASE + t;
        let _ = fs::remove_file(&self.permit);
        fs::write(&self.permit, format!(r#"{{"schema":"{PERMIT}","state":"quiet","quiet_since":{}}}"#, t - 600)).unwrap();
        fs::set_permissions(&self.permit, fs::Permissions::from_mode(0o644)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&self.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(t).unwrap())).unwrap();
    }
    fn busy(&self, t: i64) {
        let t = BASE + t;
        let _ = fs::remove_file(&self.permit);
        fs::write(&self.permit, format!(r#"{{"schema":"{PERMIT}","state":"busy","quiet_since":null}}"#)).unwrap();
        fs::set_permissions(&self.permit, fs::Permissions::from_mode(0o644)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&self.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(t).unwrap())).unwrap();
    }
    /// Open the manager with line 2 (and line 3 when given) injected, and read every record.
    fn open(&self, second: &Line, third: Option<&Line>, per_hour: u32) -> Live<'static> {
        let site: &'static SiteConfig = Box::leak(Box::new(self.site.clone()));
        let options = LiveOptions {
            source: self.tmp.path().join("alerts"),
            state: self.state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21_600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        let mut live = Live::open(options, site, site.collector_id(), at(260)).unwrap();
        let permit = spudd::model_permit::PermitSettings { path: self.permit.clone(), max_age_seconds: 180, quiet_seconds: 180 };
        let budget = spudd::live_review::Budget { spacing_seconds: 1, max_per_hour: per_hour, max_wait_seconds: 900 };
        live = live.with_review_transport(Box::new(second.clone()), budget, permit).unwrap();
        if let Some(third) = third {
            live = live.with_action_transport(Box::new(third.clone()), 1).unwrap();
        }
        for n in 0..4 {
            live.poll(at(260 + n * 25)).unwrap();
        }
        live
    }
    /// One upkeep every 40 seconds from `from`, `passes` times, quiet, each call collected at once.
    fn passes(&self, live: &mut Live<'_>, from: i64, passes: i64) -> i64 {
        let mut t = from;
        for _ in 0..passes {
            self.quiet(t);
            live.upkeep(at(t)).unwrap();
            live.finish_review(at(t)).unwrap();
            live.finish_action(at(t)).unwrap();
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
    /// The case the block would act on, from the action ledger.
    fn would_act_case(&self) -> Option<String> {
        let conn = spud_store::rusqlite::Connection::open(self.state.join(spudd::actions::ACTIONS_FILE)).unwrap();
        conn.query_row("SELECT case_id FROM action_outcomes WHERE outcome='would_act' LIMIT 1", [], |r| r.get(0)).ok()
    }
    /// Line 3's rows: (case, outcome, agreement, class, decision, result), in order.
    fn rounds(&self) -> Vec<BTreeMap<&'static str, Option<String>>> {
        let db = self.queue();
        let present: bool = db
            .query_row("SELECT count(*)>0 FROM sqlite_master WHERE name='manager_action_rounds'", [], |r| r.get(0))
            .unwrap();
        if !present {
            return Vec::new();
        }
        let cols = [
            "case_id",
            "outcome",
            "reason",
            "agreement",
            "class",
            "decision",
            "reasons",
            "result",
            "fingerprint",
            "document_from",
            "disposition",
            "proposed_action",
            "line2_disposition",
            "line2_proposed",
            "line2_advice",
            "summary_untrusted",
            "uncertainty_untrusted",
            "triggers",
            "model",
        ];
        let mut s = db.prepare(&format!("SELECT {} FROM manager_action_rounds ORDER BY seq", cols.join(","))).unwrap();
        s.query_map([], |r| {
            let mut out = BTreeMap::new();
            for (i, c) in cols.iter().enumerate() {
                let v: Option<String> = match r.get_ref(i)? {
                    spud_store::rusqlite::types::ValueRef::Null => None,
                    spud_store::rusqlite::types::ValueRef::Integer(n) => Some(n.to_string()),
                    spud_store::rusqlite::types::ValueRef::Text(t) => Some(String::from_utf8_lossy(t).into_owned()),
                    other => Some(format!("{other:?}")),
                };
                out.insert(*c, v);
            }
            Ok(out)
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }
    /// Line 2's stored fingerprint for a case (version 1's table, then the other versions').
    fn line2_fingerprint(&self, case: &str) -> Option<String> {
        ["manager_review_sent", "manager_review_sent_v2"].iter().find_map(|table| {
            self.queue().query_row(&format!("SELECT evidence_sha256 FROM {table} WHERE case_id=?1"), [case], |r| r.get(0)).ok()
        })
    }
}

/// Every row of every table of the real ledger files (`case-closings.sqlite`,
/// `case-actions.sqlite`), and of the hot queue's tables except line 3's own and line 2's (whose
/// call times shift while a round runs): what line 3 must never change. Fails when a ledger file
/// is missing.
fn decided(state: &Path, ledgers_only: bool) -> Vec<String> {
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
    if !ledgers_only {
        dump(&db, "main", &|t: &str| {
            t.starts_with("manager_action_round")
                || t.starts_with("manager_review")
                || t == "live_review_calls"
                || t == "counters"
                || t.starts_with("sqlite_")
        });
    }
    for (file, alias) in [("case-closings.sqlite", "closings"), ("case-actions.sqlite", "actions")] {
        let path = state.join(file);
        assert!(path.exists(), "the ledger {file} is missing in {}", state.display());
        db.execute_batch(&format!("ATTACH DATABASE 'file:{}?mode=ro' AS {alias}", path.display())).unwrap();
        dump(&db, alias, &|t: &str| t.starts_with("sqlite_"));
    }
    out
}

fn health(live: &Live<'_>, t: i64) -> serde_json::Value {
    live.health(at(t)).unwrap()
}

/// Line 2 that says `suspicious` with `class` about the case `target` (when known) and needs
/// review about every other.
fn second_line(target: Arc<Mutex<Option<String>>>, class: &'static str) -> Line {
    Line::scripted(move |_, seed| {
        if target.lock().unwrap().as_deref() == Some(seed) {
            Says::Verdict("suspicious", "high", class)
        } else {
            Says::Verdict("needs_review", "medium", "none")
        }
    })
}

/// One run of the would-act block (twenty failures from an outside address against two
/// accounts), line 2 saying suspicious with `class2` about the case the block would act on, line
/// 3 answering `third` when given (`[review.action]` set) and absent otherwise. Returns the rig,
/// line 3's requests, line 2's requests and the final health.
fn block_run(class2: &'static str, third: Option<Says>, review_extra: &str) -> (Rig, Vec<serde_json::Value>, Vec<serde_json::Value>, serde_json::Value) {
    block_run_with(THIRD_WITH_PROPOSALS, class2, third, review_extra)
}

/// [`block_run`] with line 3's section `section`.
fn block_run_with(
    section: &str,
    class2: &'static str,
    third: Option<Says>,
    review_extra: &str,
) -> (Rig, Vec<serde_json::Value>, Vec<serde_json::Value>, serde_json::Value) {
    let lines = burst(20, OUTSIDE);
    let review = format!("{SECOND}{review_extra}{}", if third.is_some() { section } else { "" });
    let rig = rig(&lines, &review);
    let target = Arc::new(Mutex::new(None));
    let second = second_line(Arc::clone(&target), class2);
    let big = third.map(Line::says);
    let mut live = rig.open(&second, big.as_ref(), 20);
    *target.lock().unwrap() = rig.would_act_case();
    assert!(target.lock().unwrap().is_some(), "the block would act");
    let t = rig.passes(&mut live, 340, 4);
    let h = health(&live, t);
    live.close(at(t)).unwrap();
    let asked = big.map(|b| b.requests()).unwrap_or_default();
    (rig, asked, second.requests(), h)
}

// -------------------------------------------------------------------------------- the tests

/// Lines 2 and 3 agree on the block the action step would make: "would act" is recorded with
/// both answers, line 3 was shown exactly the document line 2 was shown, and nothing is
/// performed: the action ledger is row for row what the same run without line 3 wrote, and
/// nothing is recorded as done.
#[test]
fn agreement_on_a_would_act_block_is_recorded_as_would_act_and_nothing_is_performed() {
    let (with, asked, second, h) = block_run("block_address", Some(Says::Verdict("suspicious", "high", "block_address")), "");
    let (without, _, _, h_without) = block_run("block_address", None, "");
    let rounds = with.rounds();
    assert_eq!(rounds.len(), 1, "one round, for the one case on the table: {rounds:?}");
    let r = &rounds[0];
    let case = with.would_act_case().unwrap();
    assert_eq!(r["case_id"].as_deref(), Some(case.as_str()));
    assert_eq!(r["outcome"].as_deref(), Some("verdict"));
    assert_eq!(r["agreement"].as_deref(), Some("agreed"), "{r:?}");
    assert_eq!((r["class"].as_deref(), r["decision"].as_deref(), r["result"].as_deref()), (Some("block_address"), Some("would_act"), Some("would_act")), "{r:?}");
    assert_eq!((r["line2_disposition"].as_deref(), r["line2_proposed"].as_deref(), r["line2_advice"].as_deref()), (Some("suspicious"), Some("block_address"), Some("0")));
    assert_eq!(r["triggers"].as_deref(), Some("line2+actions"));
    assert_eq!(r["model"].as_deref(), Some("defense-big"));
    // The model's own words are kept, as untrusted text, and nothing else of the model is.
    assert_eq!(r["summary_untrusted"].as_deref(), Some("Synthetic reasoning, made up for the test."));
    assert_eq!(r["uncertainty_untrusted"].as_deref(), Some("[\"Synthetic uncertainty, made up for the test.\"]"));
    // One document, one fingerprint: line 3 was shown what line 2 was shown.
    assert_eq!(r["document_from"].as_deref(), Some("line2"));
    assert_eq!(r["fingerprint"], with.line2_fingerprint(&case));
    assert_eq!(asked.len(), 1);
    let line2_request = second.iter().find(|q| q["evidence"]["items"][0]["event_id"] == case.as_str()).unwrap();
    assert_eq!(asked[0]["evidence"], line2_request["evidence"]);
    assert_eq!(asked[0]["schema"], "spudguard.offline-review.v2");
    // Nothing performed: the action ledger is what it is without line 3; nothing acted, nothing
    // dispatching, no "act now".
    assert_eq!(decided(&with.state, true).iter().filter(|l| l.starts_with("actions.")).collect::<Vec<_>>(),
        decided(&without.state, true).iter().filter(|l| l.starts_with("actions.")).collect::<Vec<_>>());
    assert_eq!(h["actions"]["never_acted"], serde_json::json!({"acted_rows": 0, "dispatching_requests": 0}), "{}", h["actions"]);
    assert_eq!(h["actions"]["refused_live"], 0);
    assert_eq!(h["actions"], h_without["actions"], "the action step's health is unchanged by line 3");
    // Health and since-start counts.
    let a = &h["review_action"];
    assert_eq!((a["mode"].as_str(), a["performs_nothing"].as_bool()), (Some("trial"), Some(true)), "{a}");
    assert_eq!(a["rounds_today"], 1);
    assert_eq!(a["today"]["by_agreement"]["agreed"], 1);
    assert_eq!(a["today"]["results"]["would_act"], 1);
    assert_eq!(a["since_start"]["rounds"], 1);
    assert_eq!(a["since_start"]["by_agreement"]["agreed"], 1);
    assert!(a["last_round_at"].as_f64().is_some());
    assert!(h_without.get("review_action").is_none(), "absent without the table");
}

/// `history_context` of a request, as (same_kind_here, stayed_open), when it has one.
fn history_counts(request: &serde_json::Value) -> Option<(u64, u64)> {
    let item = request["evidence"]["items"].as_array()?.iter().find(|i| i["kind"] == "history_context")?;
    let h: serde_json::Value = serde_json::from_str(item["message"].as_str()?).ok()?;
    Some((h["same_kind_here"].as_u64()?, h["stayed_open"].as_u64()?))
}

/// Decisions K5 and K6 (2026-11-29): a document line 2 kept carries the instruction version it was
/// made for, kept apart for any version but 1 (where an older build never reads it), and line 3
/// reuses it only in that version. Line 2 asks with `instruction_version = 2` and
/// keeps a document whose history counts earlier cases that ended as would-closes (one added
/// here, beside one that stayed open) as stayed open: no gap; line 3's offer waits; the manager
/// starts again with the setting absent: line 3 is shown a document gathered afresh in version 1,
/// with the reading from before M8 (the would-closes not in `stayed_open`). With the setting still
/// 2, line 3 is shown line 2's document, as before.
#[test]
fn line_3_reuses_line_2_s_document_only_in_the_instruction_version_it_was_made_for() {
    for (after, from) in [("", "built"), ("instruction_version = 2\n", "line2")] {
        let lines = burst(20, OUTSIDE);
        let rig = rig(&lines, &format!("{SECOND}instruction_version = 2\n{THIRD_WITH_PROPOSALS}"));
        let target = Arc::new(Mutex::new(None));
        let second = second_line(Arc::clone(&target), "block_address");
        let first = Line::says(Says::Verdict("suspicious", "high", "block_address"));
        let mut live = rig.open(&second, Some(&first), 20);
        let case = rig.would_act_case().expect("the block would act");
        *target.lock().unwrap() = Some(case.clone());
        // Two earlier cases of the case's kind: one stayed open, one ended as a would-close.
        {
            let conn = spud_store::rusqlite::Connection::open(rig.state.join("shadow-queue.sqlite")).unwrap();
            conn.busy_timeout(Duration::from_secs(5)).unwrap();
            let kinds: Vec<(i64, String, String, i64)> = conn
                .prepare("SELECT DISTINCT day,machine,rule,shape FROM manager_case_links")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(!kinds.is_empty(), "the case is linked to its kind");
            for (day, machine, rule, shape) in kinds {
                for ending in ["stayed_open", "would_close_repeat_of_closed"] {
                    conn.execute(
                        "INSERT INTO manager_case_endings(day,machine,rule,shape,ending,would_be,count) VALUES(?1,?2,?3,?4,?5,0,1) \
                         ON CONFLICT(machine,rule,shape,ending,would_be,day) DO UPDATE SET count=count+1",
                        spud_store::rusqlite::params![day, machine, rule, shape, ending],
                    )
                    .unwrap();
                }
            }
        }
        // Line 2's passes until its answer offers the case to line 3; stopped before line 3's turn.
        let waiting = |rig: &Rig| -> i64 { rig.queue().query_row("SELECT count(*) FROM manager_action_round_waiting", [], |r| r.get(0)).unwrap() };
        let mut t = 340;
        for _ in 0..10 {
            rig.quiet(t);
            live.upkeep(at(t)).unwrap();
            live.finish_review(at(t)).unwrap();
            if second.requests().iter().any(|q| q["evidence"]["items"][0]["event_id"] == case.as_str()) {
                break;
            }
            t += 40;
        }
        assert_eq!(waiting(&rig), 1, "line 3's offer waits");
        assert!(first.requests().is_empty(), "line 3 not asked yet");
        live.close(at(t)).unwrap();
        // K6: the version 2 document is kept where no older build reads it. The query of the build
        // before this change (`d5bcb864`, `action_store::stored_document`), copied word for word,
        // finds nothing for the case; the document is in `manager_review_sent_v2`, with its version.
        {
            use spud_store::rusqlite::OptionalExtension;
            let db = rig.queue();
            let older: Option<(String, String)> = db
                .query_row(
                    "SELECT evidence_sha256,document FROM manager_review_sent WHERE case_id=?1 AND evidence_version=2 \
                     AND document IS NOT NULL",
                    [case.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .unwrap();
            assert!(older.is_none(), "an older build finds no kept document for the case");
            let in_old: i64 = db.query_row("SELECT count(*) FROM manager_review_sent WHERE case_id=?1", [case.as_str()], |r| r.get(0)).unwrap();
            assert_eq!(in_old, 0, "a version 2 document never lands in manager_review_sent");
            let kept: (i64, String) = db
                .query_row(
                    "SELECT instruction_version,evidence_sha256 FROM manager_review_sent_v2 WHERE case_id=?1 AND document IS NOT NULL",
                    [case.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(kept.0, 2);
            assert_eq!(Some(kept.1), rig.line2_fingerprint(&case), "the console's and line 3's fingerprint is that row's");
        }
        let asked = second.requests();
        let line2 = asked.iter().find(|q| q["evidence"]["items"][0]["event_id"] == case.as_str()).unwrap_or_else(|| {
            panic!("line 2 asked about {case}: {:?}", asked.iter().map(|q| q["evidence"]["items"][0]["event_id"].clone()).collect::<Vec<_>>())
        });
        let (same, open) = history_counts(line2).expect("line 2 is shown the history");
        assert!(same >= 2 && open == same, "line 2 in version 2: ({same}, {open})");
        assert_eq!(line2["instruction_version"], 2);
        // Started again, with `after` as the setting, and line 3 there.
        let rig = Rig { site: site_of(rig.tmp.path(), &format!("{SECOND}{after}{THIRD_WITH_PROPOSALS}")), ..rig };
        let big = Line::says(Says::Verdict("suspicious", "high", "block_address"));
        let mut live = rig.open(&second, Some(&big), 20);
        let t = rig.passes(&mut live, t + 40, 4);
        live.close(at(t)).unwrap();
        let rounds = rig.rounds();
        assert_eq!(rounds.len(), 1, "{rounds:?}");
        assert_eq!(rounds[0]["document_from"].as_deref(), Some(from), "setting {after:?}");
        let shown = big.requests();
        let (same3, open3) = history_counts(&shown[0]).expect("line 3 is shown the history");
        if from == "line2" {
            assert_eq!((same3, open3), (same, open), "setting {after:?}");
            assert_eq!(shown[0]["evidence"], line2["evidence"], "one document for both lines");
            // K8: line 2's fingerprint comes from the table its document came from, and the two
            // answers are compared.
            assert_eq!(rounds[0]["fingerprint"], rig.line2_fingerprint(&case));
            assert_eq!(rounds[0]["agreement"].as_deref(), Some("agreed"), "{:?}", rounds[0]);
        } else {
            // Version 1: the would-closes (at least the one added) are not counted as stayed open.
            assert!(same3 == same && open3 < same3, "setting {after:?}: ({same3}, {open3}) after ({same}, {open})");
            assert_ne!(shown[0]["evidence"], line2["evidence"]);
        }
    }
}

/// Line 3 disagreeing, proposing another class, saying sure "expected", running out of time,
/// refusing, or answering nonsense: no "would act"; each is recorded with its code, and the
/// action ledger is what it is without line 3.
#[test]
fn disagreement_another_class_expected_timeout_and_refusal_are_cards_and_nothing_is_performed() {
    let (without, _, _, _) = block_run("block_address", None, "");
    let base = decided(&without.state, true);
    for (says, agreement, outcome) in [
        (Says::Verdict("expected_activity", "high", "none"), "disagreed:line3_expected", "verdict"),
        (Says::Verdict("suspicious", "high", "restrict_guest"), "disagreed:line3_other_class", "verdict"),
        (Says::Verdict("needs_review", "medium", "none"), "disagreed:line3_not_for_it", "verdict"),
        (Says::Verdict("expected_activity", "medium", "none"), "disagreed:line3_leans_harmless", "verdict"),
        (Says::Fail("inference_deadline"), "timed_out", "timeout"),
        (Says::Fail("inference_backend_unavailable"), "refused:inference_backend_unavailable", "transport_error"),
        (Says::Garbage, "refused:", "invalid_answer"),
    ] {
        let label = format!("{says:?}");
        let (with, asked, _, h) = block_run("block_address", Some(says), "");
        assert_eq!(asked.len(), 1, "{label}");
        let rounds = with.rounds();
        assert_eq!(rounds.len(), 1, "{label}: {rounds:?}");
        let r = &rounds[0];
        assert!(r["agreement"].as_deref().unwrap().starts_with(agreement), "{label}: {r:?}");
        assert_eq!(r["outcome"].as_deref(), Some(outcome), "{label}");
        assert_eq!(r["result"].as_deref(), Some("would_not_act"), "{label}: {r:?}");
        // The action ledger, row for row (the closing ledger's times follow line 2's schedule,
        // which a round shifts by a pass).
        let actions = |rows: Vec<String>| rows.into_iter().filter(|l| l.starts_with("actions.")).collect::<Vec<_>>();
        assert_eq!(actions(decided(&with.state, true)), actions(base.clone()), "{label}: the action ledger, row for row");
        assert_eq!(h["actions"]["never_acted"], serde_json::json!({"acted_rows": 0, "dispatching_requests": 0}));
    }
}

/// Line 2 proposing a class on a case no class would act on puts an action on the table: line 3
/// is asked; with both on the class the lines agree, and the class's own conditions (a guest
/// restriction the manager cannot supply) still say "would not act".
#[test]
fn line_3_is_asked_when_line_2_proposes_a_class_and_the_class_conditions_still_decide() {
    let lines = burst(6, INSIDE);
    let rig = rig(&lines, &format!("{SECOND}{THIRD_WITH_PROPOSALS}"));
    let second = Line::scripted(|n, _| if n == 0 { Says::Verdict("suspicious", "high", "restrict_guest") } else { Says::Verdict("needs_review", "low", "none") });
    let big = Line::says(Says::Verdict("suspicious", "high", "restrict_guest"));
    let mut live = rig.open(&second, Some(&big), 20);
    assert!(rig.would_act_case().is_none(), "nothing would act from inside");
    rig.passes(&mut live, 340, 4);
    let rounds = rig.rounds();
    assert_eq!(rounds.len(), 1, "{rounds:?}");
    let r = &rounds[0];
    assert_eq!((r["triggers"].as_deref(), r["agreement"].as_deref()), (Some("line2"), Some("agreed")), "{r:?}");
    assert_eq!((r["class"].as_deref(), r["decision"].as_deref(), r["result"].as_deref()), (Some("restrict_guest"), Some("card"), Some("would_not_act")));
    assert!(r["reasons"].as_deref().unwrap().contains("contained_not_known"), "{r:?}");
    assert_eq!(big.calls(), 1);
    live.close(at(600)).unwrap();
}

/// Review 2026-11-27, decisions F3: without `use_line2_proposals` (the default) line 2's proposal
/// is recorded only. It starts no round, and on a case the action step would act on, line 2
/// proposing exactly that class does not make the round agree.
#[test]
fn without_the_setting_line_2_s_proposal_starts_no_round_and_makes_no_agreement() {
    let rig = rig(&burst(6, INSIDE), &format!("{SECOND}{THIRD}"));
    let second = Line::scripted(|n, _| if n == 0 { Says::Verdict("suspicious", "high", "restrict_guest") } else { Says::Verdict("needs_review", "low", "none") });
    let big = Line::says(Says::Verdict("suspicious", "high", "restrict_guest"));
    let mut live = rig.open(&second, Some(&big), 20);
    assert!(rig.would_act_case().is_none(), "nothing would act from inside");
    let t = rig.passes(&mut live, 340, 4);
    assert!(second.calls() >= 1, "line 2 answered");
    assert_eq!(big.calls(), 0, "a proposal alone starts no round");
    assert!(rig.rounds().is_empty());
    live.close(at(t)).unwrap();
    // The would-act block: asked because the action step would act, not because of line 2.
    let (with, asked, _, h) =
        block_run_with(THIRD, "block_address", Some(Says::Verdict("suspicious", "high", "block_address")), "");
    assert_eq!(asked.len(), 1);
    let rounds = with.rounds();
    assert_eq!(rounds.len(), 1, "{rounds:?}");
    let r = &rounds[0];
    assert_eq!(r["triggers"].as_deref(), Some("actions"), "{r:?}");
    assert_eq!(r["line2_proposed"].as_deref(), Some("block_address"), "the proposal is recorded");
    assert_eq!(r["agreement"].as_deref(), Some("disagreed:line2_not_for_it"), "{r:?}");
    assert_eq!(r["result"].as_deref(), Some("would_not_act"), "{r:?}");
    assert_eq!(h["review_action"]["today"]["results"]["would_act"], 0, "{}", h["review_action"]);
    assert_eq!(h["review_action"]["today"]["offered"]["line2"], 0, "{}", h["review_action"]);
}

/// No action on the table (nothing would act, line 2 proposes nothing): line 3 is never asked.
#[test]
fn line_3_is_not_asked_when_no_action_is_on_the_table() {
    let rig = rig(&burst(6, INSIDE), &format!("{SECOND}{THIRD}"));
    let second = Line::says(Says::Verdict("suspicious", "high", "none"));
    let big = Line::says(Says::Verdict("suspicious", "high", "block_address"));
    let mut live = rig.open(&second, Some(&big), 20);
    let t = rig.passes(&mut live, 340, 8);
    assert!(second.calls() >= 6, "line 2 answered");
    assert_eq!(big.calls(), 0);
    assert!(rig.rounds().is_empty());
    let h = health(&live, t);
    assert_eq!((h["review_action"]["rounds_today"].as_u64(), h["review_action"]["waiting"].as_i64()), (Some(0), Some(0)), "{}", h["review_action"]);
    live.close(at(t)).unwrap();
}

/// Line 2 in advice mode has no power: line 3 is asked about the would-act case, its answer is
/// recorded as `advice_only`, nothing is given to the action step, and every ledger row (the real
/// ledger files) and the hot queue's other tables are what the run without `[review.action]`
/// wrote.
#[test]
fn advice_mode_line_2_gives_advice_only_and_every_ledger_row_is_as_without_line_3() {
    let advice = "mode = \"advice\"\n";
    let (with, asked, _, h) = block_run("block_address", Some(Says::Verdict("suspicious", "high", "block_address")), advice);
    let (without, _, _, h_without) = block_run("block_address", None, advice);
    let rounds = with.rounds();
    assert_eq!(rounds.len(), 1, "{rounds:?}");
    let r = &rounds[0];
    assert_eq!((r["agreement"].as_deref(), r["line2_advice"].as_deref()), (Some("advice_only"), Some("1")), "{r:?}");
    assert_eq!((r["result"].as_deref(), r["decision"].as_deref(), r["class"].as_deref()), (Some("would_not_act"), None, None), "{r:?}");
    assert_eq!(asked.len(), 1);
    assert_eq!(decided(&with.state, false), decided(&without.state, false), "every ledger row and the queue's other tables");
    assert_eq!(h["actions"], h_without["actions"]);
    // Without the table: no line 3 tables at all.
    let tables: i64 = without
        .queue()
        .query_row("SELECT count(*) FROM sqlite_master WHERE name LIKE 'manager_action_round%'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tables, 0);
}

/// Rounds are bounded per day and run one at a time: while a round runs, no other round and no
/// line 2 call starts; past the round's deadline it is recorded `timed_out` and a late answer
/// is dropped; the day's limit stops the next.
#[test]
fn rounds_are_bounded_per_day_one_at_a_time_and_a_round_past_its_deadline_times_out() {
    let lines = burst(6, INSIDE);
    let review = format!("{SECOND}{THIRD_WITH_PROPOSALS}max_rounds_per_day = 2\ncall_seconds = 60\nload_wait_seconds = 120\n");
    let rig = rig(&lines, &review);
    // Line 2 proposes a class for every case: every case is on the table.
    let second = Line::says(Says::Verdict("suspicious", "high", "restrict_guest"));
    let (release, held) = std::sync::mpsc::channel::<()>();
    let mut big = Line::says(Says::Verdict("suspicious", "high", "restrict_guest"));
    big.hold = Some(Arc::new(Mutex::new(held)));
    let mut live = rig.open(&second, Some(&big), 20);
    // Line 2 answers one case, which it puts on the table.
    rig.quiet(340);
    live.upkeep(at(340)).unwrap();
    live.finish_review(at(340)).unwrap();
    assert_eq!(second.calls(), 1);
    // At the next pass line 3 goes first: the round starts and is held.
    let started = 380;
    rig.quiet(started);
    live.upkeep(at(started)).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(big.calls(), 1);
    // While it runs: no second round, no line 2 call.
    let mut t = started;
    for _ in 0..2 {
        t += 40;
        rig.quiet(t);
        live.upkeep(at(t)).unwrap();
        live.finish_review(at(t)).unwrap();
    }
    assert_eq!((big.calls(), second.calls()), (1, 1), "one at a time; line 2 waits for the round");
    let h = health(&live, t);
    assert_eq!(h["review_action"]["state"], "round_running", "{}", h["review_action"]);
    assert!(h["review"]["skips_since_start"]["action_round_running"].as_u64().unwrap() >= 1, "{}", h["review"]);
    // Past the round's deadline (120 s): timed out at once, whatever comes later.
    t = started + 160;
    rig.quiet(t);
    live.upkeep(at(t)).unwrap();
    assert_eq!(rig.rounds()[0]["agreement"].as_deref(), Some("timed_out"));
    release.send(()).unwrap();
    drop(release);
    live.finish_action(at(t)).unwrap();
    let r = &rig.rounds()[0];
    assert_eq!((r["agreement"].as_deref(), r["reason"].as_deref()), (Some("timed_out"), Some("round_deadline")), "the late answer is dropped");
    assert_eq!(health(&live, t)["review_action"]["today"]["late_answers"], 1);
    // The second round (the line's spacing has passed) and then the day's limit.
    t = rig.passes(&mut live, t + 120, 6);
    let rounds: Vec<_> = rig.rounds().into_iter().filter(|r| r["outcome"].as_deref() != Some("not_asked")).collect();
    assert_eq!(rounds.len(), 2, "{rounds:?}");
    let h = health(&live, t);
    assert_eq!(h["review_action"]["rounds_today"], 2);
    assert!(h["review_action"]["skips_since_start"]["rounds_used"].as_u64().unwrap() >= 1, "{}", h["review_action"]);
    assert!(h["review_action"]["waiting"].as_i64().unwrap() >= 1, "the rest wait for tomorrow");
    live.close(at(t)).unwrap();
}

/// Review 2026-11-27, decisions F4: a round keeps its place in the shared call schedule (what
/// `spudd qualify-model`, another process, reads) for as long as its call runs: past
/// `call_seconds`, past its deadline, and the spacing follows its late answer.
#[test]
fn a_round_holds_the_shared_schedule_until_its_call_returns_even_past_its_deadline() {
    let lines = burst(6, INSIDE);
    let review = format!("{SECOND}{THIRD_WITH_PROPOSALS}call_seconds = 60\nload_wait_seconds = 120\n");
    let rig = rig(&lines, &review);
    let second = Line::says(Says::Verdict("suspicious", "high", "restrict_guest"));
    let (release, held) = std::sync::mpsc::channel::<()>();
    let mut big = Line::says(Says::Verdict("suspicious", "high", "restrict_guest"));
    big.hold = Some(Arc::new(Mutex::new(held)));
    let mut live = rig.open(&second, Some(&big), 20);
    let next_at = |rig: &Rig| -> f64 {
        rig.queue().query_row("SELECT coalesce(max(next_at),0) FROM live_review_calls", [], |r| r.get(0)).unwrap()
    };
    rig.quiet(340);
    live.upkeep(at(340)).unwrap();
    live.finish_review(at(340)).unwrap();
    let started = 380;
    rig.quiet(started);
    live.upkeep(at(started)).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(big.calls(), 1);
    // Past `call_seconds` and its spacing, before the deadline: the schedule is still taken.
    // (The injected line 3's spacing is one second.)
    let t = started + 60 + 1 + 30;
    rig.quiet(t);
    live.upkeep(at(t)).unwrap();
    assert!(next_at(&rig) > (BASE + t) as f64, "taken at {t}: next_at {}", next_at(&rig));
    // Past the deadline, the call still running: still taken.
    for t in [started + 130, started + 400] {
        rig.quiet(t);
        live.upkeep(at(t)).unwrap();
        assert_eq!(rig.rounds()[0]["agreement"].as_deref(), Some("timed_out"));
        assert!(next_at(&rig) > (BASE + t) as f64, "taken at {t}: next_at {}", next_at(&rig));
    }
    // The late answer: the spacing follows it.
    let end = started + 500;
    release.send(()).unwrap();
    drop(release);
    live.finish_action(at(end)).unwrap();
    assert_eq!(health(&live, end)["review_action"]["today"]["late_answers"], 1);
    assert_eq!(next_at(&rig), (BASE + end + 1) as f64);
    live.close(at(end)).unwrap();
}

/// The quiet-host permit and the shared hourly budget stop a round as they stop line 2.
#[test]
fn the_permit_and_the_budget_stop_it() {
    // The permit says the host is busy: no round, counted under the permit's refusal.
    let lines = burst(6, INSIDE);
    let rig_a = rig(&lines, &format!("{SECOND}{THIRD_WITH_PROPOSALS}"));
    let second = Line::scripted(|n, _| if n == 0 { Says::Verdict("suspicious", "high", "restrict_guest") } else { Says::Verdict("needs_review", "low", "none") });
    let big = Line::says(Says::Verdict("suspicious", "high", "restrict_guest"));
    let mut live = rig_a.open(&second, Some(&big), 20);
    rig_a.quiet(340);
    live.upkeep(at(340)).unwrap();
    live.finish_review(at(340)).unwrap();
    let mut t = 380;
    for _ in 0..3 {
        rig_a.busy(t);
        live.upkeep(at(t)).unwrap();
        t += 40;
    }
    assert_eq!(big.calls(), 0);
    let h = health(&live, t);
    let skips = &h["review_action"]["skips_since_start"];
    assert!(skips.as_object().unwrap().keys().any(|k| k != "nothing_to_ask"), "{skips}");
    assert_eq!(h["review_action"]["waiting"], 1);
    // Quiet again: the round runs.
    rig_a.passes(&mut live, t, 1);
    assert_eq!(big.calls(), 1);
    live.close(at(t + 100)).unwrap();

    // The shared hourly budget: line 2's one call takes the hour's only place.
    let rig_b = rig(&lines, &format!("{}{THIRD_WITH_PROPOSALS}", SECOND.replace("max_per_hour = 20", "max_per_hour = 1")));
    let second = Line::scripted(|n, _| if n == 0 { Says::Verdict("suspicious", "high", "restrict_guest") } else { Says::Verdict("needs_review", "low", "none") });
    let big = Line::says(Says::Verdict("suspicious", "high", "restrict_guest"));
    let mut live = rig_b.open(&second, Some(&big), 1);
    let t = rig_b.passes(&mut live, 340, 4);
    assert_eq!(second.calls(), 1);
    assert_eq!(big.calls(), 0);
    let h = health(&live, t);
    assert!(h["review_action"]["skips_since_start"]["budget_used"].as_u64().unwrap() >= 1, "{}", h["review_action"]);
    live.close(at(t)).unwrap();
}

/// Without `[review.action]` the site parses as before and there is no line 3; with it, only
/// `trial` and the bounds are accepted.
#[test]
fn the_table_is_trial_only_and_absent_by_default() {
    let base = |extra: &str| {
        SiteConfig::from_toml_str(&format!("{}\n[review]\nmax_per_hour = 4\n{extra}", spudd::site::testing::EXAMPLE_TOML))
    };
    assert!(base("").unwrap().review().action.is_none());
    let on = base(THIRD).unwrap();
    let a = on.review().action.as_ref().unwrap();
    assert_eq!((a.max_rounds_per_day, a.call_seconds, a.load_wait_seconds), (6, 600, 900));
    for bad in ["[review.action]\n", "[review.action]\nmode = \"live\"\n", "[review.action]\nmode = \"trial\"\ncall_seconds = 1000\n"] {
        assert!(base(bad).is_err(), "{bad}");
    }
}

// ------------------------------------------------------------- the door's settings absent

/// Every table of the hot queue and of the two ledger files, row for row, as one line a table:
/// its name, its row count and the SHA-256 of its rows (the temporary folder's path replaced, the
/// call times line 3 measures with a real clock left out). The golden copy below was made from
/// the code as it stood before the harness door was built (commit `0b45ed6`).
fn store_digest(rig: &Rig) -> Vec<String> {
    let db = rig.queue();
    let tmp = rig.tmp.path().display().to_string();
    let mut out = Vec::new();
    for (file, alias) in [("case-closings.sqlite", "closings"), ("case-actions.sqlite", "actions")] {
        db.execute_batch(&format!("ATTACH DATABASE 'file:{}?mode=ro' AS {alias}", rig.state.join(file).display())).unwrap();
    }
    for schema in ["main", "closings", "actions"] {
        let tables: Vec<String> = db
            .prepare(&format!("SELECT name FROM {schema}.sqlite_master WHERE type='table' ORDER BY name"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for table in tables {
            // A day count of milliseconds is a row only once a call took one: left out whole.
            let named: bool = db
                .query_row(&format!("SELECT count(*)>0 FROM pragma_table_info('{table}', '{schema}') WHERE name='name'"), [], |r| r.get(0))
                .unwrap();
            let only = if table.ends_with("_days") && named { "WHERE name NOT LIKE '%\\_ms%' ESCAPE '\\'" } else { "" };
            let mut s = db.prepare(&format!("SELECT * FROM {schema}.\"{table}\" {only} ORDER BY 1")).unwrap();
            let names: Vec<String> = s.column_names().map(str::to_owned).collect();
            let rows: Vec<String> = s
                .query_map([], |r| {
                    Ok(names
                        .iter()
                        .enumerate()
                        .map(|(i, name)| {
                            let v = r.get_ref(i).unwrap();
                            // Real-clock measurements of a model call: the only values that
                            // differ run to run.
                            if name == "millis" || name.ends_with("_ms") {
                                return "<millis>".to_owned();
                            }
                            format!("{v:?}")
                        })
                        .collect::<Vec<_>>()
                        .join("|"))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let text = rows.join("\n").replace(&tmp, "<tmp>");
            out.push(format!("{schema}.{table} rows={} sha256={}", rows.len(), spud_proto::digest::sha256_hex(text.as_bytes()).as_str()));
        }
    }
    out
}

/// The health record with the temporary folder's path replaced and the real-clock values left
/// out (the same two as [`store_digest`], and the process's own measurements).
fn health_text(rig: &Rig, h: &serde_json::Value) -> String {
    fn scrub(v: &mut serde_json::Value, path: &str) {
        match v {
            serde_json::Value::Object(map) => {
                for (k, x) in map.iter_mut() {
                    let here = format!("{path}.{k}");
                    if GOLDEN_SCRUBBED.contains(&here.as_str()) || k.contains("_ms_") || k.ends_with("_ms") || k == "millis" {
                        *x = serde_json::Value::String("<scrubbed>".into());
                    } else {
                        scrub(x, &here);
                    }
                }
            }
            serde_json::Value::Array(list) => list.iter_mut().for_each(|x| scrub(x, path)),
            _ => {}
        }
    }
    let mut h = h.clone();
    scrub(&mut h, "");
    serde_json::to_string_pretty(&h).unwrap().replace(&rig.tmp.path().display().to_string(), "<tmp>")
}

/// Health members whose values come from the real clock or a background thread's timing, not
/// from the run (found by writing the golden copy three times from the same code).
const GOLDEN_SCRUBBED: [&str; 8] = [
    ".agent_cases.detection_state.max_save_micros",
    ".agent_cases.detection_state.total_save_micros",
    ".detection_state.max_save_micros",
    ".detection_state.total_save_micros",
    ".brief.writer",
    ".disk.checked_at",
    ".review.permit.checked_at",
    ".review_action.permit.checked_at",
];

/// The queue plan's sum of every bookkeeping table's worst case when the golden copy was made
/// (`queue_budget::bookkeeping_worst_bytes`, a number compiled into the build, shown in health).
const GOLDEN_BOOKKEEPING_WORST_BYTES: u64 = 389_707_648;

/// What the door's build changed in that number, and nothing else: the door's two tables' worst
/// case added (they exist only with its settings), and line 3's kept documents planned at the
/// evidence builder's own limit (12,000 bytes) instead of 16,384, which no document reaches. Since
/// 2026-11-29 (decision K6) line 2's documents of another instruction version than 1 have a table
/// of their own (`manager_review_sent_v2`) inside version 1's bound: planned at nothing of its own.
/// Since 2026-12-02 the urgent ledger's wider rows are planned (289 windows of
/// `feeds::MAX_URGENT_PER_WINDOW` entries, 70 bytes more each), and since 2026-12-03 the three
/// tables of the not-screened and staged case receipts. Since 2026-12-10 a row of line 1's answers
/// is planned at 1,408 bytes, where the golden copy's plan has 1,248: the five columns added to it
/// on 2026-12-08 (`front_store::ADDED_COLUMNS`). It is in `receipt_bytes`, with that table's receipts.
/// Since Wave 34B (2026-12-13) `live_review_calls` plans for 7,200 rows (3,600 calls/hr each for
/// lines 2 and 3) instead of 240 rows (+222,720 bytes).
fn bookkeeping_worst_bytes_now() -> u64 {
    use spudd::queue_budget::{PARTS, bookkeeping_worst_bytes};
    let door: u64 = PARTS.iter().filter(|p| p.table.starts_with("manager_loop_")).map(|p| p.worst_bytes()).sum();
    let rounds = PARTS.iter().find(|p| p.table == "manager_action_rounds").unwrap();
    let before = rounds.rows * rounds.row_bytes + rounds.rows * 16_384 + (rounds.rows * 4096).min(rounds.rows * 16_384);
    let sent_v2 = PARTS.iter().find(|p| p.table == "manager_review_sent_v2").unwrap().worst_bytes();
    let inputs = PARTS.iter().find(|p| p.table == "manager_playbook_inputs").unwrap();
    let front = PARTS.iter().find(|p| p.table == "manager_front_answers").unwrap();
    let receipt_bytes = front.worst_bytes() - 24_576 * 1_248;
    let urgent = 289 * spudd::feeds::MAX_URGENT_PER_WINDOW as u64 * (64 + 3 * 2);
    let staged: u64 = PARTS
        .iter()
        .filter(|p| {
            matches!(p.table, "manager_front_unscreened" | "manager_front_receipt_archive" | "manager_front_receipt_mark")
        })
        .map(|p| p.worst_bytes())
        .sum();
    let calls = PARTS.iter().find(|p| p.table == "live_review_calls").unwrap();
    let calls_extra = calls.worst_bytes() - 240 * 32;
    let now = GOLDEN_BOOKKEEPING_WORST_BYTES + door + rounds.worst_bytes() - before
        + sent_v2
        + inputs.worst_bytes()
        + receipt_bytes
        + urgent
        + staged
        + calls_extra;
    assert_eq!(
        now,
        bookkeeping_worst_bytes(),
        "the plan changed by more than the door's tables, the documents' limit, K6's table, the urgent ledger, the staged receipts, line 1's wider answers and Wave 34B's call limit"
    );
    now
}

/// The golden copy: `tests/golden/door-absent.txt`. `SPUD_DOOR_GOLDEN=write` writes it.
fn golden(name: &str, text: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden").join(name);
    if std::env::var("SPUD_DOOR_GOLDEN").as_deref() == Ok("write") {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        return;
    }
    let want = fs::read_to_string(&path).unwrap_or_else(|_| panic!("golden copy {} missing", path.display()));
    let planned = |n: u64| format!("\"bookkeeping_worst_bytes\": {n},");
    let want = want.replace(&planned(GOLDEN_BOOKKEEPING_WORST_BYTES), &planned(bookkeeping_worst_bytes_now()));
    if want != text {
        let first = want.lines().zip(text.lines()).position(|(a, b)| a != b);
        panic!("{name} differs from its golden copy (first differing line {first:?}):\n{text}");
    }
}

/// Without the door's settings the manager is unchanged: the store's rows and the health record
/// of the same two runs (line 3 driven by its own one-call round; no line 3 at all) are byte for
/// byte the golden copy made before the door was built, but for the one number of the queue's
/// plan compiled into the build ([`bookkeeping_worst_bytes_now`] says exactly how it changed).
#[test]
fn without_the_door_s_settings_the_store_and_health_are_as_before() {
    let mut text = String::new();
    for (label, third) in [("round", Some(Says::Verdict("suspicious", "high", "block_address"))), ("no_line_3", None)] {
        let (rig, _, _, h) = block_run_with(THIRD, "block_address", third, "");
        text.push_str(&format!("== {label}: store\n"));
        for line in store_digest(&rig) {
            text.push_str(&line);
            text.push('\n');
        }
        text.push_str(&format!("== {label}: health\n{}\n", health_text(&rig, &h)));
    }
    golden("door-absent.txt", &text);
}

// ---------------------------------------------------------------------------- the harness door

/// Line 3 driven by the harness door (`driver = "door"`), with the door's defaults.
const DOOR: &str = "[review.action]\nmode = \"trial\"\ndriver = \"door\"\n[review.action.door]\nmode = \"trial\"\n";

fn tables_like(rig: &Rig, pattern: &str) -> Vec<String> {
    rig.queue()
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ?1 ORDER BY name")
        .unwrap()
        .query_map([pattern], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// With the door as driver the manager's own round never runs (a case is never asked twice):
/// the case waits for the door, the door's two tables exist, health has a `door` member beside
/// line 3's keys, and an injected one-call transport is refused.
#[test]
fn with_the_door_as_driver_the_round_never_runs_and_health_shows_the_door() {
    let rig = rig(&burst(20, OUTSIDE), &format!("{SECOND}{DOOR}"));
    let target = Arc::new(Mutex::new(None));
    let second = second_line(Arc::clone(&target), "block_address");
    let mut live = rig.open(&second, None, 20);
    *target.lock().unwrap() = rig.would_act_case();
    let t = rig.passes(&mut live, 340, 4);
    assert!(rig.rounds().is_empty(), "no round: the door drives line 3");
    assert_eq!(tables_like(&rig, "manager_loop_%"), ["manager_loop_calls", "manager_loop_sessions"]);
    let h = health(&live, t);
    let a = &h["review_action"];
    assert_eq!(a["state"], "on", "{a}");
    assert_eq!(a["waiting"], 1, "the case waits for the door: {a}");
    assert_eq!(a["two_models_check"], "driver_claimed_not_checked");
    assert_eq!(a["performs_nothing"], true);
    let d = &a["door"];
    assert_eq!((d["driver"].as_str(), d["mode"].as_str(), d["performs_nothing"].as_bool()), (Some("door"), Some("trial"), Some(true)), "{d}");
    assert_eq!((d["state"].as_str(), d["transport"].as_str()), (Some("ready"), Some("none")));
    assert_eq!(d["bounds"], serde_json::json!({"calls":16,"looks":4,"proposals":1,"undos":1,"wall_s":900,"idle_s":300,"max_sessions_per_hour":2}));
    assert_eq!(d["since_start"]["sessions"], 0);
    assert_eq!(d["sessions_last_hour"], 0);
    // Line 3's own keys are all still there.
    for key in ["mode", "model", "max_rounds_per_day", "rounds_today", "today", "since_start", "skips_since_start", "waiting", "round_running", "permit"] {
        assert!(a.get(key).is_some(), "{key} in {a}");
    }
    assert!(live.with_action_transport(Box::new(Line::says(Says::Garbage)), 1).is_err(), "no one-call round beside the door");
}

/// An older site file (no `driver`, no door section) parses as before; the door's section and
/// `driver = "door"` go together; the door is trial only.
#[test]
fn the_door_s_settings_go_together_and_an_older_file_parses_as_before() {
    let base = |extra: &str| SiteConfig::from_toml_str(&format!("{}\n[review]\nmax_per_hour = 4\n{extra}", spudd::site::testing::EXAMPLE_TOML));
    let old = base(THIRD).unwrap();
    let a = old.review().action.as_ref().unwrap();
    assert_eq!((a.driver.as_deref(), a.door.is_none(), a.door_driven()), (None, true, false));
    let on = base(DOOR).unwrap();
    assert!(on.review().action.as_ref().unwrap().door_driven());
    assert!(base(&format!("{THIRD}driver = \"round\"\n")).is_ok());
    for bad in [
        format!("{THIRD}driver = \"door\"\n"),
        format!("{THIRD}[review.action.door]\nmode = \"trial\"\n"),
        format!("{THIRD}driver = \"both\"\n"),
        DOOR.replace("[review.action.door]\nmode = \"trial\"", "[review.action.door]\nmode = \"live\""),
        format!("{DOOR}max_calls = 33\n"),
        format!("{DOOR}socket = \"/run/x\"\n"),
    ] {
        assert!(base(&bad).is_err(), "{bad}");
    }
}

// ------------------------------------------------------------------- the door's session engine

use spud_ai::door::{
    CaseReply, Claims, Close, GiveUpReason, Label, Propose, Reply, ReplyBody, Request, SessionCall, SessionId, VerdictClaim,
};
use spudd::live_action::door::{DrillExecutor, DrillPlan, DrillState};

/// The door with line 2's proposals allowed to reach line 3 (for a class only line 2 proposes).
const DOOR_WITH_PROPOSALS: &str =
    "[review.action]\nmode = \"trial\"\ndriver = \"door\"\nuse_line2_proposals = true\n[review.action.door]\nmode = \"trial\"\n";

/// An executor's test double: records what it is asked and reads back what it holds.
#[derive(Clone, Default)]
struct Drill {
    log: Arc<Mutex<Vec<String>>>,
    holds: Arc<Mutex<Vec<DrillPlan>>>,
}

impl DrillExecutor for Drill {
    fn apply(&mut self, plan: &DrillPlan) {
        self.log.lock().unwrap().push(format!("apply {} {} {}s", plan.class, plan.target, plan.lease_s));
        self.holds.lock().unwrap().push(plan.clone());
    }
    fn undo(&mut self, plan: &DrillPlan) {
        self.log.lock().unwrap().push(format!("undo {} {}", plan.class, plan.undo));
        self.holds.lock().unwrap().retain(|p| p != plan);
    }
    fn read_back(&mut self, plan: &DrillPlan) -> DrillState {
        let present = self.holds.lock().unwrap().contains(plan);
        self.log.lock().unwrap().push(format!("read_back {}", if present { "present" } else { "absent" }));
        if present { DrillState::Present } else { DrillState::Absent }
    }
}

/// A Rust test driver: speaks the door library's own messages through the manager's engine.
struct Driver {
    session: Option<SessionId>,
    seq: u64,
    case: Option<CaseReply>,
}

impl Driver {
    fn new() -> Self {
        Driver { session: None, seq: 0, case: None }
    }
    /// Send one request at `BASE + t` and read the reply; every reply says trial, performs nothing.
    fn send(&mut self, live: &mut Live<'_>, t: i64, request: &Request) -> Reply {
        self.send_with(&mut |bytes| live.door_request(at(t), bytes).unwrap(), request)
    }
    /// Send one request through `exchange` (in-process, or over a stream) and read the reply.
    fn send_with(&mut self, exchange: &mut dyn FnMut(&[u8]) -> Vec<u8>, request: &Request) -> Reply {
        let bytes = exchange(&request.encode());
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains("\"mode\":\"trial\"") && text.contains("\"performs_nothing\":true"), "{text}");
        let reply = Reply::parse(&bytes).unwrap();
        if let Ok(ReplyBody::Case(case)) = &reply.result {
            self.session = Some(case.session.clone());
            self.seq = 0;
            self.case = Some((**case).clone());
        }
        reply
    }
    fn hello(&mut self, live: &mut Live<'_>, t: i64) -> Reply {
        let claims = Claims {
            driver: Label::new("test-driver").unwrap(),
            driver_version: Label::new("0.1").unwrap(),
            model_claimed: Label::new("made-up-model").unwrap(),
        };
        self.send(live, t, &Request::Hello(claims))
    }
    fn next_case(&mut self, live: &mut Live<'_>, t: i64) -> Reply {
        self.send(live, t, &Request::NextCase)
    }
    fn call(&mut self, live: &mut Live<'_>, t: i64, call: SessionCall) -> Reply {
        self.seq += 1;
        let request = Request::InSession { session: self.session.clone().unwrap(), seq: self.seq, call };
        self.send(live, t, &request)
    }
    fn case(&self) -> &CaseReply {
        self.case.as_ref().unwrap()
    }
    fn device(&self) -> String {
        self.case().document.get("items").and_then(|i| i.as_array()).unwrap()[0].get("device_id").unwrap().as_str().unwrap().to_owned()
    }
    fn claim(&self, disposition: &str, confidence: &str, proposal: &str) -> VerdictClaim {
        let bytes = verdict(&self.case().seed_event_id, disposition, confidence, proposal);
        VerdictClaim {
            verdict: spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::EVENT).unwrap(),
            fingerprint: self.case().fingerprint.clone(),
        }
    }
    fn propose(&self, class: &str, target: Option<&str>, undo: &str, says: (&str, &str, &str)) -> SessionCall {
        SessionCall::Propose(Propose {
            claim: self.claim(says.0, says.1, says.2),
            class: class.into(),
            target: target.map(str::to_owned),
            undo: undo.into(),
        })
    }
    fn proposal_id(reply: &Reply) -> spud_ai::door::ProposalRef {
        match &reply.result {
            Ok(ReplyBody::Proposed { proposal_id }) => proposal_id.clone(),
            other => panic!("not proposed: {other:?}"),
        }
    }
}

fn refused(reply: &Reply) -> &'static str {
    match &reply.result {
        Err(r) => r.code.code(),
        Ok(body) => panic!("not refused: {body:?}"),
    }
}

/// A door rig: line 2 saying suspicious with `class2` about the case the action step would act on
/// (an outside block), its answers in, before any request. Returns the rig, the manager and the
/// time of the next request.
fn door_rig(review: &str, lines: &[Vec<u8>], second: &Line, target: &Arc<Mutex<Option<String>>>) -> (Rig, Live<'static>, i64) {
    let rig = rig(lines, review);
    let mut live = rig.open(second, None, 20);
    *target.lock().unwrap() = rig.would_act_case();
    let t = rig.passes(&mut live, 340, 4);
    (rig, live, t)
}

/// The door's session rows, by column.
fn sessions(rig: &Rig) -> Vec<BTreeMap<String, Option<String>>> {
    table_rows(rig, "manager_loop_sessions")
}

fn table_rows(rig: &Rig, table: &str) -> Vec<BTreeMap<String, Option<String>>> {
    let db = rig.queue();
    let mut s = db.prepare(&format!("SELECT * FROM {table} ORDER BY seq")).unwrap();
    let names: Vec<String> = s.column_names().map(str::to_owned).collect();
    s.query_map([], |r| {
        let mut out = BTreeMap::new();
        for (i, c) in names.iter().enumerate() {
            let v: Option<String> = match r.get_ref(i)? {
                spud_store::rusqlite::types::ValueRef::Null => None,
                spud_store::rusqlite::types::ValueRef::Integer(n) => Some(n.to_string()),
                spud_store::rusqlite::types::ValueRef::Real(n) => Some(n.to_string()),
                spud_store::rusqlite::types::ValueRef::Text(t) => Some(String::from_utf8_lossy(t).into_owned()),
                other => Some(format!("{other:?}")),
            };
            out.insert(c.clone(), v);
        }
        Ok(out)
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

fn col<'a>(row: &'a BTreeMap<String, Option<String>>, name: &str) -> Option<&'a str> {
    row.get(name).unwrap_or_else(|| panic!("no column {name}")).as_deref()
}

/// Test 1. End to end, in-process: a made-up burst of failed sign-ins from a documentation
/// address, line 2 recorded as distinct and not in advice mode; a test driver takes the case,
/// looks twice, proposes the block, reads back "would act", has the drill double undo it (apply,
/// read back, undo, read back: undone and verified) and closes. The session and call rows are
/// complete, nothing is performed (the ledgers and the queue's other tables are what the run
/// without line 3 wrote), and health shows the session.
#[test]
fn a_driver_takes_a_case_proposes_the_block_reads_back_would_act_and_a_drill_undo_is_verified() {
    let target = Arc::new(Mutex::new(None));
    let second = second_line(Arc::clone(&target), "block_address");
    let (rig, live, t) = door_rig(&format!("{SECOND}{DOOR_WITH_PROPOSALS}"), &burst(20, OUTSIDE), &second, &target);
    let drill = Drill::default();
    let mut live = live.with_drill_executor(Box::new(drill.clone())).unwrap();
    let case = target.lock().unwrap().clone().unwrap();
    let mut d = Driver::new();
    assert!(d.hello(&mut live, t).result.is_ok());
    let opened = d.next_case(&mut live, t + 1);
    assert!(matches!(opened.result, Ok(ReplyBody::Case(_))), "{opened:?}");
    assert_eq!(d.case().case_id.as_str(), case);
    assert_eq!(Some(d.case().fingerprint.clone()), rig.line2_fingerprint(&case), "the document line 2 was shown");
    assert_eq!(d.case().classes_on_table.iter().map(|c| c.code()).collect::<Vec<_>>(), ["block_address"]);
    let device = d.device();
    for tool in ["get_asset", "related_events"] {
        let r = d.call(&mut live, t + 2, SessionCall::Look { tool: tool.into(), device_id: device.clone() });
        assert!(matches!(&r.result, Ok(ReplyBody::Look(l)) if matches!(l.answer, spud_ai::door::LookAnswer::Served(_))), "{r:?}");
    }
    let proposed = d.call(&mut live, t + 3, d.propose("block_address", Some(OUTSIDE), "kernel_timeout", ("suspicious", "high", "block_address")));
    let pid = Driver::proposal_id(&proposed);
    let read = d.call(&mut live, t + 4, SessionCall::ReadBack { proposal_id: pid.clone() });
    let Ok(ReplyBody::ReadBack { decision, class, undo: None, .. }) = &read.result else { panic!("{read:?}") };
    assert_eq!((decision.code.code(), class.code(), decision.agreement.as_str()), ("would_act", "block_address", "agreed"), "{decision:?}");
    assert_eq!(decision.executor, spud_ai::door::Executor::Drill { verified: true });
    assert_eq!(decision.plan.as_ref().map(|p| (p.lease_s, p.undo.as_str())), Some((900, "kernel_timeout")));
    let undone = d.call(&mut live, t + 5, SessionCall::RequestUndo { proposal_id: pid.clone() });
    assert!(matches!(undone.result, Ok(ReplyBody::Undo { undo: spud_ai::door::UndoDone::Undone { verified: true }, .. })), "{undone:?}");
    assert_eq!(
        *drill.log.lock().unwrap(),
        [format!("apply block_address {OUTSIDE} 900s"), "read_back present".into(), "undo block_address kernel_timeout".into(), "read_back absent".into()]
    );
    let again = d.call(&mut live, t + 6, SessionCall::ReadBack { proposal_id: pid });
    assert!(matches!(again.result, Ok(ReplyBody::ReadBack { undo: Some(spud_ai::door::UndoDone::Undone { verified: true }), .. })));
    let close = Close {
        claim: None,
        statement_untrusted: Some("Blocked it. The made-up log said password=hunter2 for user1.".into()),
        uncertainty_untrusted: Some(vec!["Made-up doubt about token=abcd1234abcd1234abcd1234.".into()]),
    };
    let closed = d.call(&mut live, t + 7, SessionCall::Close(close));
    assert!(matches!(closed.result, Ok(ReplyBody::Closed { record_seq: Some(_) })), "{closed:?}");
    let h = health(&live, t + 8);
    // The session's row: complete, the model as claimed, the words cleaned and masked.
    let s = sessions(&rig);
    assert_eq!(s.len(), 1);
    let s = &s[0];
    assert_eq!((col(s, "case_id"), col(s, "end_code"), col(s, "calls"), col(s, "looks"), col(s, "proposals"), col(s, "undos")),
        (Some(case.as_str()), Some("closed"), Some("7"), Some("2"), Some("1"), Some("1")), "{s:?}");
    assert_eq!((col(s, "class"), col(s, "decision"), col(s, "agreement")), (Some("block_address"), Some("would_act"), Some("agreed")));
    assert_eq!((col(s, "executor"), col(s, "undo")), (Some("drill_verified"), Some("undone_verified")));
    assert_eq!((col(s, "driver_claimed"), col(s, "model_claimed"), col(s, "peer_uid")), (Some("test-driver"), Some("made-up-model"), None));
    assert_eq!(col(s, "fingerprint"), rig.line2_fingerprint(&case).as_deref());
    let words = format!("{:?} {:?}", col(s, "statement_untrusted"), col(s, "uncertainty_untrusted"));
    assert!(words.contains("Blocked it.") && !words.contains("hunter2") && !words.contains("abcd1234abcd1234"), "{words}");
    // One row a call: codes and digests only, never a result.
    let calls = table_rows(&rig, "manager_loop_calls");
    let kinds: Vec<_> = calls.iter().map(|c| col(c, "call").unwrap().to_owned()).collect();
    assert_eq!(kinds, ["next_case", "look", "look", "propose", "read_back", "request_undo", "read_back", "close"]);
    assert!(calls.iter().all(|c| col(c, "reply") == Some("ok") && col(c, "request_sha256").is_some_and(|d| d.len() == 64)));
    assert!(calls.iter().filter(|c| col(c, "call") == Some("look")).all(|c| col(c, "result_sha256").is_some_and(|d| d.len() == 64)));
    let propose_row = &calls[3];
    assert_eq!((col(propose_row, "class"), col(propose_row, "target_match"), col(propose_row, "undo_match")), (Some("block_address"), Some("matched"), Some("matched")));
    let all_calls = format!("{calls:?}");
    assert!(!all_calls.contains("Failed password") && !all_calls.contains("hunter2"), "no text in call rows");
    // Line 3's round: the session is one of its rounds, recorded through the round's own path.
    let rounds = rig.rounds();
    assert_eq!(rounds.len(), 1);
    let r = &rounds[0];
    assert_eq!((r["outcome"].as_deref(), r["agreement"].as_deref(), r["result"].as_deref()), (Some("verdict"), Some("agreed"), Some("would_act")), "{r:?}");
    assert_eq!((r["model"].as_deref(), r["document_from"].as_deref()), (Some("loop:made-up-model"), Some("line2")));
    // Nothing performed: no ledger row, no outbox row, no notification beyond the run without line 3.
    let (without, _, _, h_without) = block_run("block_address", None, "");
    let others = |state: &Path| decided(state, false).into_iter().filter(|l| !l.starts_with("main.manager_loop_")).collect::<Vec<_>>();
    assert_eq!(others(&rig.state), others(&without.state), "every ledger row and the queue's other tables");
    assert_eq!(h["actions"]["never_acted"], serde_json::json!({"acted_rows": 0, "dispatching_requests": 0}));
    assert_eq!(h["actions"], h_without["actions"]);
    // Health shows the session.
    let door = &h["review_action"]["door"];
    assert_eq!((door["since_start"]["sessions"].as_u64(), door["since_start"]["by_end"]["closed"].as_u64()), (Some(1), Some(1)), "{door}");
    assert_eq!((door["state"].as_str(), door["session"].is_null(), door["sessions_last_hour"].as_u64()), (Some("ready"), true, Some(1)));
    assert_eq!(h["review_action"]["today"]["results"]["would_act"], 1);
    assert_eq!(h["review_action"]["since_start"]["by_agreement"]["agreed"], 1);
    // The case is not offered again.
    assert!(matches!(d.next_case(&mut live, t + 9).result, Ok(ReplyBody::NoCase { .. })));
    live.close(at(t + 10)).unwrap();
}

/// Test 1, a class that needs two agreeing models: line 2 proposes restricting the guest and the
/// driver proposes it too; the driver's model name is only a claim, so the round records
/// `driver_claimed_not_checked` and never a would-act, and no undo is possible.
#[test]
fn a_class_that_needs_two_models_records_driver_claimed_not_checked_and_never_a_would_act() {
    let second = Line::scripted(|n, _| if n == 0 { Says::Verdict("suspicious", "high", "restrict_guest") } else { Says::Verdict("needs_review", "low", "none") });
    let rig = rig(&burst(6, INSIDE), &format!("{SECOND}{DOOR_WITH_PROPOSALS}"));
    let mut live = rig.open(&second, None, 20);
    let t = rig.passes(&mut live, 340, 4);
    let mut d = Driver::new();
    d.hello(&mut live, t);
    assert!(matches!(d.next_case(&mut live, t + 1).result, Ok(ReplyBody::Case(_))));
    assert!(d.case().classes_on_table.iter().any(|c| c.code() == "restrict_guest"));
    let proposed = d.call(&mut live, t + 2, d.propose("restrict_guest", None, "lease_ends", ("suspicious", "high", "restrict_guest")));
    let pid = Driver::proposal_id(&proposed);
    let read = d.call(&mut live, t + 3, SessionCall::ReadBack { proposal_id: pid.clone() });
    let Ok(ReplyBody::ReadBack { decision, .. }) = &read.result else { panic!("{read:?}") };
    assert_ne!(decision.code.code(), "would_act");
    assert!(decision.reasons.iter().any(|r| r.as_str() == "driver_claimed_not_checked"), "{decision:?}");
    assert_eq!(decision.executor, spud_ai::door::Executor::NotPerformed);
    assert_eq!(refused(&d.call(&mut live, t + 4, SessionCall::RequestUndo { proposal_id: pid })), "undo_without_would_act");
    d.call(&mut live, t + 5, SessionCall::Close(Close::default()));
    let r = &rig.rounds()[0];
    assert_eq!((r["class"].as_deref(), r["result"].as_deref()), (Some("restrict_guest"), Some("would_not_act")), "{r:?}");
    assert!(r["reasons"].as_deref().unwrap().contains("driver_claimed_not_checked"), "{r:?}");
    assert_eq!(health(&live, t + 6)["review_action"]["today"]["results"]["would_act"], 0);
    live.close(at(t + 7)).unwrap();
}

/// Test 5. Both drivers, one agreement: the same case and the same verdict through the one-call
/// round and through the door record the same agreement and the same decision, with line 2's
/// proposal recorded only (the default: the lines disagree) and allowed to reach line 3 (they
/// agree and the block would act).
#[test]
fn both_drivers_record_the_same_agreement_and_decision_for_the_same_case_and_verdict() {
    let says = ("suspicious", "high", "block_address");
    for (round_section, door_section, agreement, result) in [
        (THIRD, DOOR, "disagreed:line2_not_for_it", "would_not_act"),
        (THIRD_WITH_PROPOSALS, DOOR_WITH_PROPOSALS, "agreed", "would_act"),
    ] {
        let (round_rig, _, _, _) = block_run_with(round_section, "block_address", Some(Says::Verdict(says.0, says.1, says.2)), "");
        let target = Arc::new(Mutex::new(None));
        let second = second_line(Arc::clone(&target), "block_address");
        let (door_rig, mut live, t) = door_rig(&format!("{SECOND}{door_section}"), &burst(20, OUTSIDE), &second, &target);
        let mut d = Driver::new();
        d.next_case(&mut live, t);
        let pid = Driver::proposal_id(&d.call(&mut live, t + 1, d.propose("block_address", None, "kernel_timeout", says)));
        d.call(&mut live, t + 2, SessionCall::ReadBack { proposal_id: pid });
        d.call(&mut live, t + 3, SessionCall::Close(Close::default()));
        live.close(at(t + 4)).unwrap();
        let (a, b) = (&round_rig.rounds()[0], &door_rig.rounds()[0]);
        for key in [
            "case_id", "outcome", "agreement", "class", "decision", "reasons", "result", "fingerprint", "document_from",
            "disposition", "proposed_action", "line2_disposition", "line2_proposed", "line2_advice", "summary_untrusted",
            "uncertainty_untrusted",
        ] {
            assert_eq!(a[key], b[key], "{key}: round {a:?} door {b:?}");
        }
        assert_eq!((b["agreement"].as_deref(), b["result"].as_deref()), (Some(agreement), Some(result)), "{b:?}");
    }
}

/// The door's sections with line 2's proposals allowed, `action` added under `[review.action]`
/// and `door` under `[review.action.door]`.
fn door_with(action: &str, door: &str) -> String {
    format!("[review.action]\nmode = \"trial\"\ndriver = \"door\"\nuse_line2_proposals = true\n{action}[review.action.door]\nmode = \"trial\"\n{door}")
}

/// Line 2 proposing to restrict the guest for every case: every case of an inside burst waits.
fn restrict_everything() -> Line {
    Line::says(Says::Verdict("suspicious", "high", "restrict_guest"))
}

/// Test 2. The manager refuses a class not on the table, a target that is not the one it builds,
/// and an undo that is not the class's own; each refusal is counted and recorded, the session
/// stays open and closes with a verdict.
#[test]
fn the_manager_refuses_a_class_not_on_the_table_a_target_mismatch_and_an_undo_mismatch() {
    let rig = rig(&burst(6, INSIDE), &format!("{SECOND}{}", door_with("", "max_sessions_per_hour = 6\n")));
    let mut live = rig.open(&restrict_everything(), None, 20);
    let mut t = rig.passes(&mut live, 340, 4);
    let mut d = Driver::new();
    for (class, target, undo, says, code) in [
        ("block_address", None, "kernel_timeout", ("suspicious", "high", "block_address"), "class_not_on_table"),
        ("restrict_guest", Some("host-b"), "lease_ends", ("suspicious", "high", "restrict_guest"), "target_mismatch"),
        ("restrict_guest", None, "kernel_timeout", ("suspicious", "high", "restrict_guest"), "undo_mismatch"),
    ] {
        assert!(matches!(d.next_case(&mut live, t).result, Ok(ReplyBody::Case(_))), "{code}");
        assert_eq!(refused(&d.call(&mut live, t + 1, d.propose(class, target, undo, says))), code);
        // The session stays open; nothing was proposed, so the closing verdict is line 3's answer.
        let close = Close { claim: Some(d.claim("needs_review", "medium", "none")), ..Close::default() };
        assert!(d.call(&mut live, t + 2, SessionCall::Close(close)).result.is_ok(), "{code}");
        t += 10;
    }
    let calls = table_rows(&rig, "manager_loop_calls");
    let proposes: Vec<_> = calls.iter().filter(|c| col(c, "call") == Some("propose")).collect();
    let got: Vec<_> = proposes.iter().map(|c| (col(c, "reply"), col(c, "target_match"), col(c, "undo_match"))).collect();
    assert_eq!(got, [
        (Some("class_not_on_table"), None, None),
        (Some("target_mismatch"), Some("mismatch"), Some("matched")),
        (Some("undo_mismatch"), Some("not_given"), Some("mismatch")),
    ]);
    let s = sessions(&rig);
    assert_eq!(s.iter().map(|r| (col(r, "end_code"), col(r, "refusals"))).collect::<Vec<_>>(), vec![(Some("closed"), Some("1")); 3]);
    // Recorded as line 3's answers: the closing verdict, through the round's own path.
    assert!(rig.rounds().iter().all(|r| r["outcome"].as_deref() == Some("verdict") && r["result"].as_deref() == Some("would_not_act")));
    let h = health(&live, t);
    let refusals = &h["review_action"]["door"]["since_start"]["refusals"];
    for code in ["class_not_on_table", "target_mismatch", "undo_mismatch"] {
        assert_eq!(refusals[code], 1, "{code}: {refusals}");
    }
    assert_eq!(h["review_action"]["failures_in_a_row"], 0, "a closed session is an answered round");
    live.close(at(t)).unwrap();
}

/// Test 2. A session that dies: quiet past the idle limit (open), past its wall time (decided),
/// past its calls bound (refused), or given up after an undo (undone). Each is recorded with its
/// counters and counts as a failed round; a decision made before stays in the round's record,
/// which says `timed_out` or `refused:<code>`; the case is not offered again; after three
/// failures in a row the door stands back. A second `next_case` while one is open is refused.
#[test]
fn a_session_that_dies_in_any_state_is_recorded_and_counts_as_a_failed_round() {
    let review = format!("{SECOND}{}", door_with("", "max_sessions_per_hour = 6\nidle_seconds = 60\nsession_seconds = 120\nmax_calls = 6\n"));
    let rig = rig(&burst(6, INSIDE), &review);
    let mut live = rig.open(&restrict_everything(), None, 20);
    let t0 = rig.passes(&mut live, 340, 4);
    let waiting = health(&live, t0)["review_action"]["waiting"].as_i64().unwrap();
    assert!(waiting >= 4, "{waiting} cases wait");
    let mut d = Driver::new();
    // Open, then quiet past the idle limit: the manager's timer ends it.
    assert!(matches!(d.next_case(&mut live, t0).result, Ok(ReplyBody::Case(_))));
    assert_eq!(refused(&d.next_case(&mut live, t0 + 1)), "session_open");
    let quiet = d.case().case_id.as_str().to_owned();
    rig.quiet(t0 + 70);
    live.upkeep(at(t0 + 70)).unwrap();
    assert_eq!(refused(&d.call(&mut live, t0 + 71, SessionCall::Look { tool: "get_asset".into(), device_id: d.device() })), "call_not_allowed_in_expired");
    // Decided, then past its wall time.
    let t = t0 + 80;
    d.next_case(&mut live, t);
    let late = d.case().case_id.as_str().to_owned();
    let pid = Driver::proposal_id(&d.call(&mut live, t + 1, d.propose("restrict_guest", None, "lease_ends", ("suspicious", "high", "restrict_guest"))));
    d.call(&mut live, t + 50, SessionCall::ReadBack { proposal_id: pid.clone() });
    d.call(&mut live, t + 100, SessionCall::ReadBack { proposal_id: pid.clone() });
    assert_eq!(refused(&d.call(&mut live, t + 121, SessionCall::ReadBack { proposal_id: pid })), "deadline_passed");
    // Past the calls bound (6): look-ups past their own bound still count as calls.
    let t = t0 + 300;
    d.next_case(&mut live, t);
    let busy = d.case().case_id.as_str().to_owned();
    let device = d.device();
    let mut last = None;
    for n in 0..7 {
        last = Some(d.call(&mut live, t + 1 + n, SessionCall::Look { tool: "get_asset".into(), device_id: device.clone() }));
    }
    assert_eq!(refused(&last.unwrap()), "call_limit");
    let s = sessions(&rig);
    let ends: Vec<_> = s.iter().map(|r| col(r, "end_code").unwrap_or("open")).collect();
    assert_eq!(ends, ["expired:idle_limit", "expired:deadline_passed", "refused:call_limit"]);
    // The call that finds the wall time passed is refused before it is counted (the library's rule).
    assert_eq!((col(&s[1], "calls"), col(&s[1], "proposals")), (Some("3"), Some("1")), "{:?}", s[1]);
    assert_eq!((col(&s[2], "calls"), col(&s[2], "looks")), (Some("7"), Some("4")), "{:?}", s[2]);
    let rounds = rig.rounds();
    let got: Vec<_> = rounds.iter().map(|r| (r["case_id"].clone().unwrap(), r["outcome"].clone(), r["agreement"].clone(), r["result"].clone())).collect();
    assert_eq!(got, [
        (quiet.clone(), Some("timeout".into()), Some("timed_out".into()), Some("would_not_act".into())),
        (late.clone(), Some("timeout".into()), Some("timed_out".into()), Some("would_not_act".into())),
        (busy.clone(), Some("invalid_answer".into()), Some("refused:call_limit".into()), Some("would_not_act".into())),
    ]);
    // The decision made before the session died stays in the record.
    assert_eq!((rounds[1]["class"].as_deref(), rounds[1]["decision"].as_deref()), (Some("restrict_guest"), Some("card")), "{:?}", rounds[1]);
    // Three failed rounds in a row: the door stands back, and says so.
    let h = health(&live, t + 10);
    assert_eq!(h["review_action"]["failures_in_a_row"], 3);
    assert_eq!(h["review_action"]["door"]["state"], "standing_back");
    let r = d.next_case(&mut live, t + 10);
    assert!(matches!(r.result, Ok(ReplyBody::NoCase { retry_after_s }) if retry_after_s > 3000), "{r:?}");
    // After it, a case is offered again, and never one whose session died.
    let r = d.next_case(&mut live, t + 3700);
    assert!(matches!(r.result, Ok(ReplyBody::Case(_))), "{r:?}");
    assert!(![quiet, late, busy].contains(&d.case().case_id.as_str().to_owned()));
    assert_eq!(health(&live, t + 3701)["review_action"]["skips_since_start"]["standing_back"], 1);
    live.close(at(t + 3702)).unwrap();

    // Undone, then given up: a would-act block whose undo was asked for (no executor: would undo).
    let target = Arc::new(Mutex::new(None));
    let second = second_line(Arc::clone(&target), "block_address");
    let (rig, mut live, t) = door_rig(&format!("{SECOND}{DOOR_WITH_PROPOSALS}"), &burst(20, OUTSIDE), &second, &target);
    let mut d = Driver::new();
    d.next_case(&mut live, t);
    let pid = Driver::proposal_id(&d.call(&mut live, t + 1, d.propose("block_address", None, "kernel_timeout", ("suspicious", "high", "block_address"))));
    let undo = d.call(&mut live, t + 2, SessionCall::RequestUndo { proposal_id: pid });
    assert!(matches!(undo.result, Ok(ReplyBody::Undo { undo: spud_ai::door::UndoDone::WouldUndo, .. })), "{undo:?}");
    assert!(d.call(&mut live, t + 3, SessionCall::GiveUp { reason: GiveUpReason::ModelInvalid }).result.is_ok());
    let s = &sessions(&rig)[0];
    assert_eq!((col(s, "end_code"), col(s, "executor"), col(s, "undo")), (Some("gave_up:model_invalid"), Some("not_performed"), Some("would_undo")));
    let r = &rig.rounds()[0];
    assert_eq!((r["outcome"].as_deref(), r["agreement"].as_deref(), r["result"].as_deref()), (Some("invalid_answer"), Some("refused:gave_up_model_invalid"), Some("would_not_act")), "{r:?}");
    assert_eq!((r["class"].as_deref(), r["decision"].as_deref()), (Some("block_address"), Some("would_act")), "the decision stays in the record");
    assert_eq!(health(&live, t + 4)["review_action"]["failures_in_a_row"], 1);
    live.close(at(t + 5)).unwrap();
}

/// Test 2. The hour's and the day's limits: `max_sessions_per_hour` and line 3's own
/// `max_rounds_per_day` (counted from the table, so a restart grants none).
#[test]
fn the_hour_and_day_limits_stop_the_next_case() {
    let review = format!("{SECOND}{}", door_with("max_rounds_per_day = 2\n", "max_sessions_per_hour = 1\n"));
    let rig = rig(&burst(6, INSIDE), &review);
    let mut live = rig.open(&restrict_everything(), None, 20);
    let t = rig.passes(&mut live, 340, 4);
    let mut d = Driver::new();
    let close = |d: &mut Driver, live: &mut Live<'_>, t: i64| {
        let close = Close { claim: Some(d.claim("needs_review", "medium", "none")), ..Close::default() };
        assert!(d.call(live, t, SessionCall::Close(close)).result.is_ok());
    };
    assert!(matches!(d.next_case(&mut live, t).result, Ok(ReplyBody::Case(_))));
    close(&mut d, &mut live, t + 1);
    let r = d.next_case(&mut live, t + 2);
    assert!(matches!(r.result, Ok(ReplyBody::NoCase { .. })), "the hour's one session: {r:?}");
    assert!(matches!(d.next_case(&mut live, t + 3602).result, Ok(ReplyBody::Case(_))));
    close(&mut d, &mut live, t + 3603);
    let r = d.next_case(&mut live, t + 7300);
    assert!(matches!(r.result, Ok(ReplyBody::NoCase { .. })), "the day's two rounds: {r:?}");
    let skips = &health(&live, t + 7301)["review_action"]["skips_since_start"];
    assert_eq!((skips["sessions_per_hour"].as_u64(), skips["rounds_used"].as_u64()), (Some(1), Some(1)), "{skips}");
    assert!(health(&live, t + 7301)["review_action"]["waiting"].as_i64().unwrap() >= 1, "the rest wait");
    live.close(at(t + 7302)).unwrap();
}

/// Test 2. The manager stops in the middle of a session: when it starts again the session is
/// recorded `refused:manager_restarted`, its round as refused with the decision made before
/// kept, it counts as a failed round, and the case is not offered again.
#[test]
fn a_manager_restart_in_the_middle_of_a_session_records_it_and_the_case_is_not_offered_again() {
    let target = Arc::new(Mutex::new(None));
    let second = second_line(Arc::clone(&target), "block_address");
    let (rig, mut live, t) = door_rig(&format!("{SECOND}{DOOR_WITH_PROPOSALS}"), &burst(20, OUTSIDE), &second, &target);
    let mut d = Driver::new();
    d.next_case(&mut live, t);
    let case = d.case().case_id.as_str().to_owned();
    Driver::proposal_id(&d.call(&mut live, t + 1, d.propose("block_address", None, "kernel_timeout", ("suspicious", "high", "block_address"))));
    live.close(at(t + 2)).unwrap();
    assert_eq!(col(&sessions(&rig)[0], "end_code"), None, "still open when the manager stopped");
    // The manager starts again.
    let mut live = rig.open(&second, None, 20);
    assert_eq!(refused(&d.call(&mut live, t + 30, SessionCall::Look { tool: "get_asset".into(), device_id: d.device() })), "no_session");
    let s = &sessions(&rig)[0];
    assert_eq!((col(s, "end_code"), col(s, "agreement")), (Some("refused:manager_restarted"), Some("refused:manager_restarted")), "{s:?}");
    let r = &rig.rounds()[0];
    assert_eq!((r["case_id"].as_deref(), r["outcome"].as_deref(), r["reason"].as_deref()), (Some(case.as_str()), Some("transport_error"), Some("manager_restarted")));
    assert_eq!((r["agreement"].as_deref(), r["result"].as_deref()), (Some("refused:manager_restarted"), Some("would_not_act")));
    assert_eq!((r["class"].as_deref(), r["decision"].as_deref()), (Some("block_address"), Some("would_act")), "the decision stays in the record");
    assert!(matches!(d.next_case(&mut live, t + 31).result, Ok(ReplyBody::NoCase { .. })), "the case is not offered again");
    let h = health(&live, t + 32);
    assert_eq!(h["review_action"]["failures_in_a_row"], 1);
    assert_eq!(h["review_action"]["door"]["since_start"]["recovered_after_restart"], 1);
    assert_eq!(h["review_action"]["today"]["by_agreement"]["refused"], 1);
    live.close(at(t + 33)).unwrap();
}

/// A session the clock ended is recorded by the very request that finds it so, even when that
/// request is a `next_case` that opens the next session: both are recorded whole, and the new
/// session goes on to close.
#[test]
fn a_session_ended_by_the_clock_and_the_next_case_in_one_request_are_both_recorded() {
    let review = format!("{SECOND}{}", door_with("", "max_sessions_per_hour = 6\nidle_seconds = 60\n"));
    let rig = rig(&burst(6, INSIDE), &review);
    let mut live = rig.open(&restrict_everything(), None, 20);
    let t = rig.passes(&mut live, 340, 4);
    let mut d = Driver::new();
    assert!(matches!(d.next_case(&mut live, t).result, Ok(ReplyBody::Case(_))));
    // No upkeep in between: the next request finds the first session quiet past its limit.
    assert!(matches!(d.next_case(&mut live, t + 70).result, Ok(ReplyBody::Case(_))));
    let pid = Driver::proposal_id(&d.call(&mut live, t + 71, d.propose("restrict_guest", None, "lease_ends", ("suspicious", "high", "restrict_guest"))));
    d.call(&mut live, t + 72, SessionCall::ReadBack { proposal_id: pid });
    assert!(d.call(&mut live, t + 73, SessionCall::Close(Close::default())).result.is_ok());
    let s = sessions(&rig);
    assert_eq!(s.iter().map(|r| col(r, "end_code")).collect::<Vec<_>>(), [Some("expired:idle_limit"), Some("closed")]);
    assert_eq!((col(&s[1], "class"), col(&s[1], "decision")), (Some("restrict_guest"), Some("card")), "{:?}", s[1]);
    let rounds = rig.rounds();
    assert_eq!(rounds.iter().map(|r| r["outcome"].clone()).collect::<Vec<_>>(), [Some("timeout".into()), Some("verdict".into())]);
    live.close(at(t + 74)).unwrap();
}

// ------------------------------------------------------------------------- the door's socket

use spudd::live_action::door_socket::{Limits, TestTransport};
use std::os::unix::net::UnixStream;

/// Write one frame (a 4-byte big-endian length, then the bytes).
fn write_frame(s: &mut impl Write, body: &[u8]) {
    s.write_all(&u32::try_from(body.len()).unwrap().to_be_bytes()).unwrap();
    s.write_all(body).unwrap();
}

/// Read one frame; `None` when the other side closed.
fn read_frame(s: &mut impl std::io::Read) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    s.read_exact(&mut header).ok()?;
    let mut body = vec![0u8; u32::from_be_bytes(header) as usize];
    s.read_exact(&mut body).ok()?;
    Some(body)
}

/// The manager's user id as the test's transport believes it (the test's driver runs as the
/// test's own user, which the real check refuses as the manager's).
const MADE_UP_MANAGER_UID: u32 = 4242;

/// Short budgets for tests: 12 frames, a second of quiet, half a second to finish a frame.
fn test_limits() -> Limits {
    Limits {
        frames: 12,
        idle: Duration::from_secs(1),
        frame: Duration::from_millis(500),
        write: Duration::from_secs(1),
        answer: Duration::from_secs(5),
        life: Duration::from_secs(30),
    }
}

/// Write one frame where the other side may already have closed.
fn try_write_frame(s: &mut UnixStream, body: &[u8]) {
    let mut out = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(body);
    let _ = s.write_all(&out);
}

/// A door rig with a socket in a folder of the test's own (mode `folder_mode`): the rig, the
/// manager and the socket's path. The door's caller is `peer_uid`, or the test's own user. Line
/// 2's target (when given) is set before line 2 answers.
fn socket_rig(
    lines: &[Vec<u8>],
    second: &Line,
    target: Option<&Arc<Mutex<Option<String>>>>,
    extra_door: &str,
    folder_mode: u32,
    peer_uid: Option<u32>,
) -> (Rig, Live<'static>, PathBuf, i64, tempfile::TempDir) {
    let uid = peer_uid.unwrap_or_else(spud_store::fs::current_uid);
    // The path is fixed once the rig's folder exists: the site file names it.
    let holder = tempfile::Builder::new().prefix("dr").permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let folder = holder.path().join("door");
    fs::create_dir(&folder).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(folder_mode)).unwrap();
    let path = folder.join("door.sock");
    let door = format!("max_sessions_per_hour = 6\nsocket = {:?}\npeer_uid = {uid}\n{extra_door}", path.to_str().unwrap());
    let rig = rig(lines, &format!("{SECOND}{}", door_with("", &door)));
    let mut live = rig.open(second, None, 20);
    if let Some(target) = target {
        *target.lock().unwrap() = rig.would_act_case();
    }
    let t = rig.passes(&mut live, 340, 4);
    (rig, live, path, t, holder)
}

/// Answer what the socket brings in the manager's own thread until `done` says stop.
fn pump_until(live: &mut Live<'_>, t: i64, done: impl Fn() -> bool) {
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < until, "the client never finished");
        live.door_pump(at(t), 4).unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    live.door_pump(at(t), 4).unwrap();
}

/// A client on its own thread; the manager is pumped until it ends.
fn with_client<T: Send + 'static>(live: &mut Live<'_>, t: i64, client: impl FnOnce() -> T + Send + 'static) -> T {
    let handle = std::thread::spawn(client);
    pump_until(live, t, || handle.is_finished());
    handle.join().unwrap()
}

fn socket_health(live: &Live<'_>, t: i64) -> serde_json::Value {
    health(live, t)["review_action"]["door"]["socket"].clone()
}

/// Pump until the socket's thread has closed the last connection.
fn wait_closed(live: &mut Live<'_>, t: i64) {
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while socket_health(live, t)["connection_open"] == true {
        assert!(std::time::Instant::now() < until, "the connection never closed");
        live.door_pump(at(t), 4).unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Test 7. The end-to-end run of slice S3 again, through a real socket and the relay command's
/// own code path: the driver's frames go through `door_relay::relay` (standard input and output
/// stood in for by a socket pair) to the door's socket, whose thread hands each to the manager's
/// own thread. The session's row records the caller's kernel-given user id.
#[test]
fn a_driver_runs_a_whole_session_through_the_relay_and_the_socket() {
    let target = Arc::new(Mutex::new(None));
    let second = second_line(Arc::clone(&target), "block_address");
    let (rig, mut live, path, t, _dir) = socket_rig(&burst(20, OUTSIDE), &second, Some(&target), "", 0o750, None);
    assert!(live.start_door_transport_for_test(TestTransport { local_uid: Some(MADE_UP_MANAGER_UID), limits: Some(test_limits()) }));
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660, "reachable by the folder's group only");
    assert_eq!(socket_health(&live, t)["state"], "listening");
    let (driver_end, relay_end) = UnixStream::pair().unwrap();
    let relay_path = path.clone();
    let relay = std::thread::spawn(move || {
        let mut input = relay_end.try_clone().unwrap();
        let mut output = relay_end;
        spudd::live_action::door_relay::relay(&relay_path, &mut input, &mut output)
    });
    let replies = with_client(&mut live, t, move || {
        let mut stream = driver_end;
        let mut exchange = |bytes: &[u8]| {
            write_frame(&mut stream, bytes);
            read_frame(&mut stream).unwrap()
        };
        let mut d = Driver::new();
        let mut replies = Vec::new();
        let claims = Claims {
            driver: Label::new("test-driver").unwrap(),
            driver_version: Label::new("0.1").unwrap(),
            model_claimed: Label::new("made-up-model").unwrap(),
        };
        replies.push(d.send_with(&mut exchange, &Request::Hello(claims)));
        replies.push(d.send_with(&mut exchange, &Request::NextCase));
        let device = d.device();
        for tool in ["get_asset", "related_events"] {
            d.seq += 1;
            let r = Request::InSession { session: d.session.clone().unwrap(), seq: d.seq, call: SessionCall::Look { tool: tool.into(), device_id: device.clone() } };
            replies.push(d.send_with(&mut exchange, &r));
        }
        d.seq += 1;
        let propose = Request::InSession {
            session: d.session.clone().unwrap(),
            seq: d.seq,
            call: d.propose("block_address", Some(OUTSIDE), "kernel_timeout", ("suspicious", "high", "block_address")),
        };
        let proposed = d.send_with(&mut exchange, &propose);
        let pid = Driver::proposal_id(&proposed);
        replies.push(proposed);
        for call in [SessionCall::ReadBack { proposal_id: pid.clone() }, SessionCall::RequestUndo { proposal_id: pid }, SessionCall::Close(Close::default())] {
            d.seq += 1;
            let r = Request::InSession { session: d.session.clone().unwrap(), seq: d.seq, call };
            replies.push(d.send_with(&mut exchange, &r));
        }
        replies
    });
    assert_eq!(relay.join().unwrap(), Ok(spudd::live_action::door_relay::RelayEnd::InputClosed));
    assert_eq!(replies.len(), 8);
    assert!(replies.iter().all(|r| r.result.is_ok()), "{replies:?}");
    let Ok(ReplyBody::ReadBack { decision, .. }) = &replies[5].result else { panic!("{:?}", replies[5]) };
    assert_eq!((decision.code.code(), decision.agreement.as_str()), ("would_act", "agreed"), "{decision:?}");
    assert!(matches!(replies[6].result, Ok(ReplyBody::Undo { undo: spud_ai::door::UndoDone::WouldUndo, .. })));
    let s = &sessions(&rig)[0];
    let uid = spud_store::fs::current_uid().to_string();
    assert_eq!((col(s, "end_code"), col(s, "peer_uid"), col(s, "calls")), (Some("closed"), Some(uid.as_str()), Some("6")), "{s:?}");
    let h = socket_health(&live, t);
    assert_eq!((h["connections_since_start"].as_u64(), h["frames_since_start"].as_u64()), (Some(1), Some(8)), "{h}");
    assert_eq!(h["connections_dropped"].as_object().unwrap().values().filter(|v| v.as_u64() != Some(0)).count(), 0, "{h}");
    assert_eq!(health(&live, t)["review_action"]["door"]["transport"], "socket");
    live.close(at(t + 1)).unwrap();
    assert!(!path.exists(), "the socket is removed when the manager stops");
}

/// Test 7. What the socket refuses or drops, each counted: a second connection, an oversize
/// length, half a frame, a peer that never reads its reply, frames past the bound, requests the
/// library cannot read; the manager keeps answering the next connection.
#[test]
fn the_socket_refuses_and_drops_misbehaving_peers_and_counts_each() {
    let second = restrict_everything();
    let (_rig, mut live, path, t, _dir) = socket_rig(&burst(6, INSIDE), &second, None, "max_calls = 4\n", 0o750, None);
    assert!(live.start_door_transport_for_test(TestTransport { local_uid: Some(MADE_UP_MANAGER_UID), limits: Some(test_limits()) }));
    let hello = Request::Hello(Claims {
        driver: Label::new("test-driver").unwrap(),
        driver_version: Label::new("0.1").unwrap(),
        model_claimed: Label::new("made-up-model").unwrap(),
    })
    .encode();
    // A second connection while one is open: refused before a byte is read.
    let p = path.clone();
    let h = hello.clone();
    let second_got = with_client(&mut live, t, move || {
        let mut first = UnixStream::connect(&p).unwrap();
        write_frame(&mut first, &h);
        let first_reply = read_frame(&mut first);
        let mut other = UnixStream::connect(&p).unwrap();
        other.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = other.write_all(&[0, 0, 0, 2, b'{', b'}']);
        let got = read_frame(&mut other);
        drop(first);
        (first_reply.is_some(), got.is_none())
    });
    assert_eq!(second_got, (true, true), "the first is answered, the second closed unanswered");
    wait_closed(&mut live, t);
    // An oversize length: closed without reading the body.
    let p = path.clone();
    let got = with_client(&mut live, t, move || {
        let mut s = UnixStream::connect(&p).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&(1u32 << 20).to_be_bytes()).unwrap();
        read_frame(&mut s)
    });
    assert!(got.is_none());
    wait_closed(&mut live, t);
    // Half a frame, then nothing: dropped at the frame budget.
    let p = path.clone();
    let got = with_client(&mut live, t, move || {
        let mut s = UnixStream::connect(&p).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&[0, 0]).unwrap();
        read_frame(&mut s)
    });
    assert!(got.is_none());
    wait_closed(&mut live, t);
    // A peer that sends a request and never reads its reply nor sends again: its reply waits in
    // the socket's buffer, and it is dropped at the idle budget; the manager is never held.
    let p = path.clone();
    let h = hello.clone();
    with_client(&mut live, t, move || {
        let mut s = UnixStream::connect(&p).unwrap();
        write_frame(&mut s, &h);
        std::thread::sleep(Duration::from_millis(1600));
        drop(s);
    });
    wait_closed(&mut live, t);
    // Frames up to the bound (12) are answered; the next closes the connection unanswered.
    let p = path.clone();
    let h = hello.clone();
    let (answered, past) = with_client(&mut live, t, move || {
        let mut s = UnixStream::connect(&p).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut answered = 0;
        for _ in 0..12 {
            write_frame(&mut s, &h);
            if read_frame(&mut s).is_some() {
                answered += 1;
            }
        }
        try_write_frame(&mut s, &h);
        (answered, read_frame(&mut s))
    });
    assert_eq!((answered, past.is_none()), (12, true));
    wait_closed(&mut live, t);
    // Requests the library cannot read are answered with its codes, four per connection.
    let p = path.clone();
    let (refused_codes, after) = with_client(&mut live, t, move || {
        let mut s = UnixStream::connect(&p).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut codes = Vec::new();
        for _ in 0..4 {
            write_frame(&mut s, b"{\"call\":\"hello\",\"call\":\"hello\"}");
            codes.push(Reply::parse(&read_frame(&mut s).unwrap()).unwrap().result.err().unwrap().code.code());
        }
        try_write_frame(&mut s, b"{}");
        (codes, read_frame(&mut s))
    });
    assert_eq!(refused_codes, ["duplicate_key"; 4]);
    assert!(after.is_none(), "closed after four unreadable requests");
    wait_closed(&mut live, t);
    // The manager still answers the next connection.
    let p = path.clone();
    let h = hello.clone();
    let ok = with_client(&mut live, t, move || {
        let mut s = UnixStream::connect(&p).unwrap();
        write_frame(&mut s, &h);
        Reply::parse(&read_frame(&mut s).unwrap()).unwrap().result.is_ok()
    });
    assert!(ok);
    let h = socket_health(&live, t);
    assert_eq!(h["peers_refused"]["busy"], 1, "{h}");
    let dropped = &h["connections_dropped"];
    for (reason, n) in [("oversize", 1), ("half_frame", 1), ("idle", 1), ("frames_per_connection", 1), ("unreadable", 1)] {
        assert_eq!(dropped[reason], n, "{reason}: {h}");
    }
    assert_eq!(h["unreadable_frames_since_start"], 4);
    live.close(at(t + 1)).unwrap();
}

/// Test 7. The kernel's id decides, before a byte is read: with the real check, the manager's own
/// user (the test's) is refused as such when the caller set is another id; and a caller set to
/// the manager's own id is a fault that binds nothing.
#[test]
fn the_manager_s_own_user_is_refused_before_a_byte_is_read() {
    let other = spud_store::fs::current_uid().wrapping_add(1000).max(1);
    let (_rig, mut live, path, t, _dir) = socket_rig(&burst(6, INSIDE), &restrict_everything(), None, "", 0o750, Some(other));
    assert!(live.start_door_transport_for_test(TestTransport { local_uid: None, limits: Some(test_limits()) }));
    assert_eq!(socket_health(&live, t)["state"], "listening");
    let p = path.clone();
    let got = with_client(&mut live, t, move || {
        let mut s = UnixStream::connect(&p).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        try_write_frame(&mut s, b"{}");
        read_frame(&mut s)
    });
    assert!(got.is_none(), "closed unanswered");
    let h = socket_health(&live, t);
    assert_eq!((h["peers_refused"]["manager_user"].as_u64(), h["frames_since_start"].as_u64(), h["connections_since_start"].as_u64()), (Some(1), Some(0), Some(0)), "{h}");
    live.close(at(t + 1)).unwrap();
    // The caller set is the manager's own user: a fault, nothing bound.
    let (_rig, mut live, path, t, _dir) = socket_rig(&burst(6, INSIDE), &restrict_everything(), None, "", 0o750, None);
    assert!(live.start_door_transport_for_test(TestTransport { local_uid: None, limits: Some(test_limits()) }));
    let h = socket_health(&live, t);
    assert_eq!((h["state"].as_str(), h["fault"].as_str()), (Some("fault"), Some("peer_uid_is_the_managers")), "{h}");
    assert!(!path.exists(), "nothing bound");
    live.close(at(t + 1)).unwrap();
}

/// Test 7. The manager stops with a connection open: it stops at once, the connection is closed
/// and the socket removed.
#[test]
fn the_manager_stops_cleanly_with_a_connection_open() {
    let (_rig, mut live, path, t, _dir) = socket_rig(&burst(6, INSIDE), &restrict_everything(), None, "", 0o750, None);
    let limits = Limits { idle: Duration::from_secs(300), ..test_limits() };
    assert!(live.start_door_transport_for_test(TestTransport { local_uid: Some(MADE_UP_MANAGER_UID), limits: Some(limits) }));
    let mut s = UnixStream::connect(&path).unwrap();
    s.write_all(&[0, 0]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(socket_health(&live, t)["connection_open"], true);
    let began = std::time::Instant::now();
    live.close(at(t + 1)).unwrap();
    assert!(began.elapsed() < Duration::from_secs(3), "{:?}", began.elapsed());
    assert!(!path.exists());
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    assert!(matches!(std::io::Read::read(&mut s, &mut buf), Ok(0) | Err(_)), "the connection is closed");
}

/// Test 7. The folder and the path: a folder others may write to, a folder that is missing, and
/// something at the path that is not the door's socket are faults, and nothing is bound; a socket
/// of the manager's own left by an earlier run is replaced. Without the socket's settings there is
/// no socket and no thread, and health says `transport: none`.
#[test]
fn the_folder_and_the_path_are_checked_before_anything_is_bound() {
    let start = |live: &mut Live<'_>| live.start_door_transport_for_test(TestTransport { local_uid: Some(MADE_UP_MANAGER_UID), limits: Some(test_limits()) });
    // Writable by others.
    let (_rig, mut live, path, t, _dir) = socket_rig(&burst(6, INSIDE), &restrict_everything(), None, "", 0o777, None);
    assert!(start(&mut live));
    assert_eq!((socket_health(&live, t)["state"].as_str(), socket_health(&live, t)["fault"].as_str()), (Some("fault"), Some("folder_writable_by_others")));
    assert!(!path.exists());
    live.close(at(t + 1)).unwrap();
    // Writable by the group.
    let (_rig, mut live, _path, t, _dir) = socket_rig(&burst(6, INSIDE), &restrict_everything(), None, "", 0o770, None);
    assert!(start(&mut live));
    assert_eq!(socket_health(&live, t)["fault"], "folder_writable_by_others");
    live.close(at(t + 1)).unwrap();
    // Missing.
    let (_rig, mut live, path, t, _dir) = socket_rig(&burst(6, INSIDE), &restrict_everything(), None, "", 0o750, None);
    fs::remove_dir(path.parent().unwrap()).unwrap();
    assert!(start(&mut live));
    assert_eq!(socket_health(&live, t)["fault"], "folder_missing");
    live.close(at(t + 1)).unwrap();
    // A file that is not a socket at the path.
    let (_rig, mut live, path, t, _dir) = socket_rig(&burst(6, INSIDE), &restrict_everything(), None, "", 0o750, None);
    fs::write(&path, "not a socket").unwrap();
    assert!(start(&mut live));
    assert_eq!(socket_health(&live, t)["fault"], "path_not_the_doors_socket");
    assert_eq!(fs::read_to_string(&path).unwrap(), "not a socket", "left as it was");
    live.close(at(t + 1)).unwrap();
    // A socket of ours that nobody listens on: replaced.
    let (_rig, mut live, path, t, _dir) = socket_rig(&burst(6, INSIDE), &restrict_everything(), None, "", 0o750, None);
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    assert!(path.exists());
    assert!(start(&mut live));
    assert_eq!(socket_health(&live, t)["state"], "listening");
    // A second start does nothing.
    assert!(start(&mut live));
    live.close(at(t + 1)).unwrap();
    // No socket settings: no socket, no thread.
    let rig = rig(&burst(6, INSIDE), &format!("{SECOND}{DOOR}"));
    let mut live = rig.open(&restrict_everything(), None, 20);
    assert!(!start(&mut live));
    assert!(!live.start_door_transport());
    assert!(live.door_wake().is_none());
    let d = &health(&live, 400)["review_action"]["door"];
    assert_eq!((d["transport"].as_str(), d.get("socket").is_none()), (Some("none"), true), "{d}");
    live.close(at(401)).unwrap();
}

/// Test 7. The relay command takes its socket and nothing else, and fails with a code when there
/// is no door to reach.
#[test]
fn the_relay_command_takes_only_its_socket() {
    let bin = env!("CARGO_BIN_EXE_spudd");
    let tmp = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let missing = tmp.path().join("door.sock");
    let extra = std::process::Command::new(bin)
        .args(["door-relay", "--socket", missing.to_str().unwrap(), "--state", "/x"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!extra.status.success() && extra.stdout.is_empty(), "another argument is refused");
    let none = std::process::Command::new(bin)
        .args(["door-relay", "--socket", missing.to_str().unwrap()])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(none.status.code(), Some(2));
    assert!(none.stdout.is_empty());
    assert!(String::from_utf8_lossy(&none.stderr).contains("relay_connect"), "{none:?}");
}

/// A model on loopback that answers every request with one version 2 verdict. Its address, and
/// the requests it was sent.
fn loopback_model(verdict: serde_json::Value) -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let asked: Arc<Mutex<Vec<serde_json::Value>>> = Arc::default();
    let shared = asked.clone();
    std::thread::spawn(move || {
        for socket in listener.incoming() {
            let Ok(mut socket) = socket else { continue };
            let _ = socket.set_read_timeout(Some(Duration::from_millis(300)));
            let (mut data, mut buffer) = (Vec::new(), [0; 8192]);
            let body = loop {
                match socket.read(&mut buffer) {
                    Ok(n) if n > 0 => data.extend_from_slice(&buffer[..n]),
                    _ => break None,
                }
                let Some(split) = data.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                if let Ok(body) = serde_json::from_slice::<serde_json::Value>(&data[split + 4..]) {
                    break Some(body);
                }
            };
            let Some(body) = body else { continue };
            // The case's own id, as the model is shown it.
            let text = body["messages"].as_array().unwrap().iter().find(|m| m["role"] == "user").unwrap()["content"].as_str().unwrap();
            let seed = text.find("evt-").map_or("E1", |i| &text[i..i + 68]);
            let mut verdict = verdict.clone();
            verdict["primary_evidence"] = serde_json::json!([seed]);
            shared.lock().unwrap().push(body.clone());
            let content = verdict.to_string();
            let answer = serde_json::json!({"choices":[{"index":0,"finish_reason":"stop",
                "message":{"role":"assistant","content":content}}]})
            .to_string();
            let _ = write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
        }
    });
    (endpoint, asked)
}

/// A big model named from the console gives advice only: on the same case and with the same
/// answer as the site's own, which agrees with line 2, its round agrees with nothing.
#[test]
fn a_big_model_named_from_the_console_agrees_with_nothing() {
    use spud_console::admin::{AdminAuth, Method};
    use spud_console::changes::{BIG_MODEL, ChangeInbox, NewChange};
    use spud_console::model_control::{CustomModel, Selection};
    let mut rig = rig(&burst(6, INSIDE), "");
    let inbox = dir(&rig.tmp.path().join("console"), 0o700).join("console-changes.sqlite");
    let changes = format!("[console_changes]\ninbox = {inbox:?}\nallow_model_changes = true\n");
    rig.site = site_of(rig.tmp.path(), &format!("{SECOND}{THIRD_WITH_PROPOSALS}{changes}"));
    let (endpoint, asked) = loopback_model(serde_json::json!({"type":"verdict","disposition":"suspicious","confidence":"high",
        "abstain":false,"primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"Synthetic.","execution":"none",
        "contract_version":2,"rule_assessment":"consistent","proposed_action":"restrict_guest"}));
    let second = Line::scripted(|n, _| if n == 0 { Says::Verdict("suspicious", "high", "restrict_guest") } else { Says::Verdict("needs_review", "low", "none") });
    let mut live = rig.open(&second, None, 20);
    let custom = CustomModel { endpoint, model: "example/big".into(), key_sha256: None, plain_http: false, allow_external: false };
    let change = NewChange {
        setting: BIG_MODEL.into(),
        old_value: "default".into(),
        new_value: Selection::Custom(custom).code(),
        request_id: "00000000-0000-4000-8000-000000000001".into(),
    };
    let auth = AdminAuth { method: Method::Totp, unlocked_at: BASE, expires: BASE + 900, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: BASE };
    ChangeInbox::open(&inbox).unwrap().record_unlocked(&change, "operator", (BASE + 260) as f64, &auth).unwrap();
    let t = rig.passes(&mut live, 340, 6);
    assert_eq!(asked.lock().unwrap().len(), 1);
    let rounds = rig.rounds();
    assert_eq!(rounds.len(), 1, "{rounds:?}");
    let r = &rounds[0];
    assert_eq!((r["outcome"].as_deref(), r["disposition"].as_deref(), r["model"].as_deref()), (Some("verdict"), Some("suspicious"), Some("custom-big")), "{r:?}");
    assert_eq!((r["agreement"].as_deref(), r["result"].as_deref()), (Some("advice_only"), Some("would_not_act")), "{r:?}");
    assert_eq!((r["class"].as_deref(), r["decision"].as_deref()), (None, None), "nothing is decided on it: {r:?}");
    let h = live.health(at(t)).unwrap();
    assert_eq!(h["actions"]["never_acted"], serde_json::json!({"acted_rows": 0, "dispatching_requests": 0}));
    assert_eq!(h["review_action"]["performs_nothing"], true);
    live.close(at(t)).unwrap();
}
