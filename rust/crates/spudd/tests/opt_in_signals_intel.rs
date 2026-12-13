//! What the owner can turn on besides `[detection]`'s cases: the reviewer's defense signals
//! (`rules_context.signals`) and the offline threat briefs of `[intel]`.
//!
//! Safe by construction: every record and bundle is synthetic and stays in a private temporary
//! directory, addresses are the documentation ranges (RFC 5737, RFC 3849), CVE ids are of the
//! year 2099. Agent records travel the manager's real path, as in `opt_in_detection.rs`, and
//! every document is the one the real export writes.
#![forbid(unsafe_code)]
use serde_json::{Value as Json, json};
use spud_ai::{
    evidence_v2::{EvidenceScope, EvidenceV2, EvidenceVersion, review_messages_for, review_request_ev2, signals},
    front_line::{self, Clearing, PassReason},
};
use spud_intel::{
    FeedAdmission, IntelConfig, IntelEngine, IntelLookup,
    bundle_writer::{BundleMetadata, BundleRecord, write_threat_brief_bundle},
    context::{Authority, Band},
    engine::FeedState,
    manifest::{FeedSchema, Provenance, Redistribution, RetrievalMethod},
    threat_brief::{AdvisoryClass, AlertContext, MatchBasis, PortClass},
};
use spud_proto::{Map, Value, strict::Limits, types::Timestamp};
use spudd::{
    agent_decide,
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    opt_in_intel::{EARLY_FEED, IntelSection, OFFICIAL_FEED, OfflineIntel},
    opt_in_signals::{ProvidedSignals, RULE_ID_MAX, flow_deviation},
    review_export::{self, ExportOptions, ExportReport},
    settings_snapshot,
    site::SiteConfig,
};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const NOW: i64 = 1_800_000_300;
/// The first record of a burst; everything below is before `NOW`.
const T: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const ATTACKER: &str = "198.51.100.66";
const PEER: &str = "2001:db8::66";

const CANARY: &str = "sg-internal-canary-v1";
const RECON: &str = "sg-agentic-recon-burst-v1";
const STEPS: &str = "sg-chain-auth-exec-persist-v1";
const PROBE: &str = "sg-agentic-control-plane-probe-v1";

const ABSENT: &str = "";
const BOTH_OFF: &str = "[detection]\nenable_agentic_correlation=false\nenable_internal_canary_alerts=false\n";
const BOTH_ON: &str = "[detection]\nenable_agentic_correlation=true\nenable_internal_canary_alerts=true\n";
const CHAINS_ONLY: &str = "[detection]\nenable_cross_source_chains=true\n";
const AGENTIC_ONLY: &str = "[detection]\nenable_agentic_correlation=true\n";
const CANARY_ONLY: &str = "[detection]\nenable_internal_canary_alerts=true\n";

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(NOW + n).unwrap()
}
fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}
fn dir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    mode(path, bits);
    path.to_path_buf()
}
fn sha(bytes: &[u8]) -> String {
    spud_proto::digest::sha256_hex(bytes).as_str().to_owned()
}
fn map(value: &Json) -> Map {
    let parsed = spud_proto::strict::parse(value.to_string().as_bytes(), &Limits::EVENT).unwrap();
    parsed.as_object().unwrap().clone()
}

// --- records (the shapes of opt_in_detection.rs) --------------------------------------------

fn event(source: &str, seconds: i64, data: Json) -> Json {
    json!({"schema": spud_ingest::agent_alert::EVENT_SCHEMA, "source": source, "data": data, "event_id": "evt-filled-in-later",
           "observed_ms": (T + seconds) * 1000, "route": "alert"})
}
fn journal(seconds: i64, program: &str, message: &str) -> Json {
    event(
        "journal",
        seconds,
        json!({"boot_id": "boot0", "claimed_fields": {
            "MESSAGE": {"bytes": message.len(), "encoding": "utf8", "sha256": sha(message.as_bytes()), "truncated": false, "value": message},
            "SYSLOG_IDENTIFIER": program},
          "content_collected": true, "cursor": "s=fixture;i=1;b=1;m=1;t=1;x=1", "endpoint_authenticated": false,
          "imported_claims": {}, "native_reader_origin": true, "realtime_us": (T + seconds) * 1_000_000,
          "selector": {"identity": "verified", "profile": program, "reason": "profile_match"}, "stream": "journal1",
          "trusted_journal_fields": {"_COMM": program, "_EXE": format!("/usr/sbin/{program}"), "_HOSTNAME": "host1", "_UID": "0"}}),
    )
}
fn web(seconds: i64, url: &str, status: u16) -> Json {
    let line =
        format!("{ATTACKER} - - [15/Jan/2027:08:00:00 +0000] \"GET {url} HTTP/1.1\" {status} 0 \"-\" \"probe/1\"");
    event(
        "tail",
        seconds,
        json!({"collector_id": "tail1", "content_collected": true, "device": 64768, "epoch": 1, "inode": 2002,
          "line": {"bytes": line.len(), "encoding": "utf8", "sha256": sha(line.as_bytes()), "truncated": false, "value": line},
          "line_sha256": sha(line.as_bytes()), "offset": seconds * 200, "path": "/srv/example/log/app/access.log"}),
    )
}
fn honeyfile_read(seconds: i64) -> Json {
    event(
        "canary",
        seconds,
        json!({"canary_kind": "honeyfile_touch", "canary_id": "hf-1", "label": "old_notes", "touch": "open", "observer": "audit",
          "actor": {"exe": "/home/alice/private/cat", "comm": "cat", "pid": 501, "uid": 1000, "euid": 1000, "auid": null}, "success": true,
          "benign_excluded": false, "exclusion": null, "suppressed_before": 0, "occurrence": format!("boot0:{}.123:12", T + seconds)}),
    )
}
fn decoy_connect(seconds: i64) -> Json {
    event(
        "canary",
        seconds,
        json!({"canary_kind": "decoy_port_connect", "canary_id": "port-1", "label": "old_admin", "srcip": PEER, "srcport": 40000,
          "dstip": "fd00::5", "dstport": 2222, "connections": 3, "benign_excluded": false, "exclusion": null,
          "suppressed_before": 7, "occurrence": format!("r:{seconds}")}),
    )
}
/// Guessed accounts in the journal and probed paths in the web log, within seconds.
fn recon_burst() -> Vec<Json> {
    let mut out = Vec::new();
    for (i, user) in ["deploy", "svc-ci", "backup", "oracle", "guest"].iter().enumerate() {
        out.push(journal(i as i64 * 2, "sshd", &format!("Invalid user {user} from {ATTACKER} port 40000")));
    }
    for (i, url) in ["/.env", "/.git/config", "/cgi-bin/test.cgi", "/wp-admin/setup", "/phpmyadmin/", "/manager/html"]
        .iter()
        .enumerate()
    {
        out.push(web(i as i64 * 2 + 1, url, 404));
    }
    out
}
/// Consoles of six kinds asked for within seconds. No typed rule has a word about a redirect, so
/// the finding names the case.
fn console_probe() -> Vec<Json> {
    ["/manager/html", "/actuator/env", "/console/", "/v1/sys/seal", "/jenkins/script", "/wp-admin/setup.php"]
        .iter()
        .enumerate()
        .map(|(i, url)| web(i as i64 * 2, url, 302))
        .collect()
}
/// Eight failed logins, one that works, then a shell of the web server's account.
fn break_in() -> Vec<Json> {
    let mut out: Vec<Json> = (0..8)
        .map(|i| journal(i * 4, "sshd", &format!("Failed password for user1 from {ATTACKER} port 40000 ssh2")))
        .collect();
    out.push(journal(40, "sshd", &format!("Accepted password for user1 from {ATTACKER} port 40000 ssh2")));
    out.push(event(
        "audit",
        100,
        json!({"args_complete": true, "arguments_redacted": true, "assembly_complete": true, "boot_id": "boot0",
          "collector_id": "audit1", "completion": "eoe", "epoch": 1, "native_origin_verified": false,
          "executable": {"content_hashed": false, "file": "/usr/bin/dash", "path": "/usr/bin/dash", "path_matches_comm": true},
          "process": {"arch": "c000003e", "auid": 4_294_967_295u32, "comm": "dash", "egid": 33, "euid": 33, "exit": 0, "gid": 33,
            "key": "defense_exec", "pid": 4100, "ppid": 1, "ses": 4_294_967_295u32, "success": true, "syscall": 59,
            "tty": "(none)", "uid": 33},
          "record_types": ["EOE", "EXECVE", "SYSCALL"], "records": 3, "serial": "400"}),
    ));
    out
}
/// A watched file of `root` changed.
fn file_change(seconds: i64, group: &str, root: &str, name: &str) -> Json {
    let side = |mtime: i64, fill: char| {
        json!({"size": 100, "mode": 0o100600, "uid": 0, "gid": 0, "inode": 77, "device": 64768,
               "mtime_ns": mtime * 1_000_000_000, "sha256": fill.to_string().repeat(64)})
    };
    event(
        "fim",
        seconds,
        json!({"kind": "fim_extended", "group": group, "root_id": format!("{group}-1"), "root_path": root, "change": "modified",
          "path": {"encoding": "utf8", "truncated": false, "value": name}, "initial_baseline": false,
          "old": side(T - DAY, 'a'), "new": side(T + seconds, 'b')}),
    )
}
fn login(seconds: i64) -> Json {
    journal(seconds, "sshd", "Accepted publickey for robin from 192.0.2.10 port 50122 ssh2")
}

// --- the manager ------------------------------------------------------------------------------

struct Rig {
    tmp: tempfile::TempDir,
    state: PathBuf,
    exports: PathBuf,
}
impl Rig {
    /// A fresh manager that has decided `events` in trial, so that a case is kept as its decision
    /// row alone; its health record.
    fn decided(events: &[Json], cases: &str, sections: &str) -> (Self, Json) {
        let tmp = tempfile::tempdir().unwrap();
        mode(tmp.path(), 0o700);
        let state = dir(&tmp.path().join("shadow-manager-test"), 0o700);
        fs::write(tmp.path().join("alerts"), "").unwrap();
        dir(&tmp.path().join("gateway-export"), 0o750);
        dir(&tmp.path().join("manager-ack"), 0o750);
        let exports = dir(&tmp.path().join("exports"), 0o700);
        let rig = Self { tmp, state, exports };
        let mut file = fs::OpenOptions::new().create(true).append(true).open(rig.feed()).unwrap();
        mode(&rig.feed(), 0o640);
        for (i, e) in events.iter().enumerate() {
            let seq = i as i64 + 1;
            let mut e = e.clone();
            e["event_id"] = json!(format!("evt-{seq:064x}"));
            let source = e["source"].as_str().unwrap();
            let observed_ms = e["observed_ms"].as_i64().unwrap();
            let record = spud_wire::msg::EventRecord {
                source: source.into(),
                boot_id: None,
                cursor: e["event_id"].as_str().map(str::to_owned),
                observed_ms,
                received_ms: observed_ms,
                truncated: false,
                gap: false,
                body: Value::Object(map(&e)),
            }
            .canonical_bytes(16_384)
            .unwrap();
            file.write_all(&gateway_listen::export_line(DEVICE, 1, seq, source, &record).unwrap()).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.sync_all().unwrap();
        let site = rig.site(cases, sections);
        let mut live = Live::open(rig.options(), &site, site.collector_id(), at(0)).unwrap();
        let end = i64::try_from(agent_decide::DEFAULT_REORDER_SECONDS).unwrap() + 5;
        for n in 0..=end {
            live.poll(at(n)).unwrap();
        }
        let health = live.health(at(end)).unwrap();
        live.close(at(end)).unwrap();
        (rig, health)
    }
    fn options(&self) -> LiveOptions {
        LiveOptions {
            source: self.tmp.path().join("alerts"),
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
    fn feed(&self) -> PathBuf {
        self.tmp.path().join("gateway-export").join("export.jsonl")
    }
    fn site(&self, cases: &str, sections: &str) -> SiteConfig {
        let ack = self.tmp.path().join("manager-ack").join("consumer-ack.json");
        SiteConfig::from_toml_str(&format!(
            "{}\n[feeds.agents]\npath={:?}\nack={ack:?}\ncases={cases:?}\nfold=false\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n{sections}",
            spudd::site::testing::EXAMPLE_TOML,
            self.feed(),
        ))
        .unwrap()
    }
    /// The export's report and its file, byte for byte.
    fn export(&self, sections: &str, signals: Option<&ProvidedSignals>) -> (ExportReport, Vec<u8>) {
        let site = self.site("shadow", sections);
        let out = self.exports.join(format!("cases-{}.json", fs::read_dir(&self.exports).unwrap().count()));
        let options = ExportOptions {
            max: 50,
            days: 14,
            per_rule: 20,
            per_machine: 50,
            per_shape: 20,
            now: NOW + 100,
            evidence_version: Some(EvidenceVersion::V2),
        };
        let report = match signals {
            None => review_export::export_review_cases(&self.state, &site, &out, &options),
            Some(s) => review_export::export_review_cases_with_signals(&self.state, &site, &out, &options, s),
        }
        .unwrap();
        (report, fs::read(out).unwrap())
    }
    /// The decided cases, and the stored state of the rule engine.
    fn outcome(&self) -> (Vec<u8>, Vec<String>, Vec<u8>) {
        let db = |name: &str| {
            let path = spud_store::DbPath::new(self.state.join(name)).unwrap();
            spud_store::open_ro(&path, &spud_store::OpenOptions::read_only()).unwrap()
        };
        let mut decisions = Vec::new();
        agent_decide::export_decisions(&self.state, 0, 253_402_300_799, &mut decisions).unwrap();
        let queue = db("shadow-queue.sqlite");
        let mut s = queue.conn().prepare("SELECT body||state FROM events ORDER BY created,id").unwrap();
        let cases = s.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        let engine = db(agent_decide::DETECT_DB);
        let saved = engine
            .conn()
            .query_row("SELECT CAST(body AS BLOB) FROM detect_state WHERE id=1", [], |r| r.get(0))
            .unwrap();
        (decisions, cases, saved)
    }
}

/// One exported case: its event id, rule code and document (read back by the library, which checks
/// every rule of it again).
struct Case {
    seed: String,
    code: String,
    doc: EvidenceV2,
}
impl Case {
    /// The message of the first item of `kind`.
    fn item(&self, kind: &str) -> Json {
        let data: Json = serde_json::from_slice(&spud_proto::canonical::to_vec(self.doc.data())).unwrap();
        let items = data["items"].as_array().unwrap();
        let item = items.iter().find(|i| i["kind"] == kind).unwrap_or_else(|| panic!("no {kind} in {data}"));
        serde_json::from_str(item["message"].as_str().unwrap()).unwrap()
    }
    fn signals(&self) -> Json {
        self.item("rules_context")["signals"].clone()
    }
    fn text(&self) -> String {
        spud_proto::canonical::to_string(self.doc.data())
    }
}
fn cases(file: &[u8]) -> Vec<Case> {
    let file: Json = serde_json::from_slice(file).unwrap();
    file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            seed: c["seed"].as_str().unwrap().into(),
            code: c["known"]["rule_code"].as_str().unwrap().into(),
            doc: EvidenceV2::from_slice(c["evidence"].to_string().as_bytes()).unwrap(),
        })
        .collect()
}
fn coded<'a>(cases: &'a [Case], code: &str) -> Vec<&'a Case> {
    cases.iter().filter(|c| c.code == code).collect()
}
fn skipped(report: &ExportReport) -> u64 {
    report.skipped.values().sum()
}

/// The request the model would get: the library takes it, and the signals are in it only as data of
/// an untrusted result that may be cited as context and nothing else.
fn framed(case: &Case) {
    let request = spud_proto::canonical::to_string(&review_request_ev2(&case.doc));
    let messages = review_messages_for(&request, case.doc.seed_id()).unwrap();
    let [system, seed, results] = messages.as_slice() else { panic!("{} messages", messages.len()) };
    for before in [system, seed] {
        assert!(!before.content.contains("\"signals") && !before.content.contains("\\\"signals"), "{}", before.content);
    }
    let results: Json = serde_json::from_str(&results.content).unwrap();
    let items = results["untrusted_tool_result"].as_array().unwrap();
    let rules = items.iter().find(|i| i["kind"] == "rules_context").unwrap();
    assert!(rules["message"].as_str().unwrap().contains("\"signals\""));
    let scope = EvidenceScope::of(&case.doc).scope;
    assert!(scope.context_only.contains(rules["event_id"].as_str().unwrap()));
}
/// Line 1 as sure as it can be that a case is expected.
fn line_one(doc: &EvidenceV2) -> Clearing {
    let answer = json!({"status": "ok", "model": "m", "elapsed_seconds": 1, "decision": {
        "form": "evidence_v2",
        "disposition": {"choice": "expected_activity", "confidence": 0.97,
            "probabilities": {"expected_activity": 0.97, "needs_review": 0.01, "suspicious": 0.01, "insufficient_evidence": 0.01}},
        "rule_assessment": {"choice": "consistent", "confidence": 0.98,
            "probabilities": {"consistent": 0.98, "inconsistent": 0.01, "not_assessed": 0.01}}}});
    let answer = front_line::parse_answer(&Value::try_from(answer).unwrap(), "m").unwrap();
    front_line::clear_case(doc, &answer, &Default::default()).unwrap()
}

/// The same document at the lowest severity line 1 may clear, with its signals or without them.
fn lowest(doc: &EvidenceV2, signals: bool) -> EvidenceV2 {
    let mut data: Json = serde_json::from_slice(&spud_proto::canonical::to_vec(doc.data())).unwrap();
    for item in data["items"].as_array_mut().unwrap() {
        item["severity"] = json!("low");
        if item["kind"] == "rules_context" && !signals {
            let mut message: Json = serde_json::from_str(item["message"].as_str().unwrap()).unwrap();
            assert!(message.as_object_mut().unwrap().remove("signals").is_some());
            item["message"] = json!(String::from_utf8(spud_proto::canonical::to_vec(&Value::try_from(message).unwrap())).unwrap());
        }
    }
    EvidenceV2::from_slice(data.to_string().as_bytes()).unwrap()
}

// --- signals ----------------------------------------------------------------------------------

#[test]
fn a_touched_canary_is_shown_with_its_signal() {
    for sections in [CANARY_ONLY, BOTH_ON] {
        let (rig, _) = Rig::decided(&[honeyfile_read(0), decoy_connect(5)], "shadow", sections);
        let (report, file) = rig.export(sections, None);
        assert_eq!((report.selected, skipped(&report)), (2, 0), "{}", report.line());
        let cases = cases(&file);
        assert_eq!(coded(&cases, CANARY).len(), 2);
        for case in &cases {
            let canary = case.signals()["canary"].clone();
            assert_eq!(
                (&canary["weight"], &canary["authority"]),
                (&json!("strong_internal_indicator"), &json!("none"))
            );
            assert_eq!(canary["benign_excluded"], false);
            let seed = case.item("log_line");
            assert_eq!(seed["rule"]["id"], CANARY);
            assert_eq!(seed["rule"]["says"], spud_detect::canary::CANARY_DESCRIPTION);
            assert_eq!(seed["what"]["decoder"], "spud-canary");
            // No path, and no action.
            for word in ["/home", "private", "would_isolate", "would_block"] {
                assert!(!case.text().contains(word), "{word}: {}", case.text());
            }
            assert_eq!(case.signals().as_object().unwrap().len(), 1);
            assert!(!line_one(&case.doc).cleared());
            framed(case);
        }
        let find = |kind: &str| cases.iter().find(|c| c.signals()["canary"]["kind"] == kind).unwrap();
        let file = find("honeyfile_touch").signals()["canary"].clone();
        assert_eq!(file["touch"], "open");
        // What a person or a program chose is marked untrusted, the program without its folder.
        assert_eq!(file["untrusted"], json!({"canary_id": "hf-1", "label": "old_notes", "program": "cat"}));
        let port = find("decoy_port_connect");
        assert_eq!(port.signals()["canary"]["connections"], 3);
        assert_eq!(port.item("log_line")["what"]["address"], PEER);
    }
}

/// The steps of an intrusion on one machine, whichever way the chain is told: it raises a change
/// of the account files (in trial and live), and is said after the words of a change the native
/// pack rates as high (a live case). Line 1 clears neither, however sure it is.
#[test]
fn a_cross_source_chain_is_never_cleared_by_line_one() {
    let with = |change: Json| {
        let mut events = break_in();
        events.push(change);
        events
    };
    let raised = with(file_change(200, "account", "/etc", "shadow"));
    let beside = with(file_change(200, "authorized_keys", "/root/.ssh", "authorized_keys"));
    let all_on = format!("{BOTH_ON}enable_cross_source_chains=true\nenable_ingest_burst_rollup=true\n");
    for (events, mode) in [(&raised, "shadow"), (&raised, "on"), (&beside, "on")] {
        for sections in [CHAINS_ONLY, &all_on] {
            let (rig, health) = Rig::decided(events, mode, sections);
            assert_eq!(health["agent_cases"]["opt_in_detection"]["findings"][STEPS], 1, "{health}");
            let (report, file) = rig.export(sections, None);
            assert_eq!(skipped(&report), 0, "{}", report.line());
            let all = cases(&file);
            let told: Vec<&Case> = all
                .iter()
                .filter(|c| {
                    let recon = c.signals()["recon"].clone();
                    recon["kind"] == "lateral_chain" && recon["window_seconds"] == spud_detect::chain::CHAIN_SECONDS
                })
                .collect();
            assert_eq!(told.len(), 1, "{mode} {sections}");
            let recon = told[0].signals()["recon"].clone();
            assert_eq!((&recon["authority"], &recon["assurance"]), (&json!("none"), &json!(signals::UNAUTHENTICATED_FLOW)));
            // Nothing the finding does not say, and no address.
            for made_up in ["targets", "services", "ports", "stages", "untrusted"] {
                assert!(recon.get(made_up).is_none(), "{made_up}");
            }
            assert!(!line_one(&told[0].doc).cleared());
            framed(told[0]);
            // Its severity is enough to keep line 1 off it. So is the signal alone: the same case
            // at the lowest severity is cleared without the signal and never with it.
            assert_eq!(line_one(&lowest(&told[0].doc, true)), Clearing::PassedOn(PassReason::ContextGuard));
            assert_eq!(line_one(&lowest(&told[0].doc, false)), Clearing::Cleared);
        }
        // With the detector off again nothing says so, whatever the case's words are.
        let (rig, _) = Rig::decided(events, mode, CHAINS_ONLY);
        for off in [ABSENT, AGENTIC_ONLY] {
            let (_, file) = rig.export(off, None);
            for case in cases(&file) {
                let recon = case.signals()["recon"].clone();
                assert_ne!(recon["window_seconds"], json!(spud_detect::chain::CHAIN_SECONDS), "{off}");
            }
        }
    }
}

/// A chain's words go whole at the end of a case's 240 characters, and leave room before them for
/// those of another of these findings, which the case is known by.
#[test]
fn the_words_of_a_chain_fit_a_case() {
    let others = spud_detect::agentic::AGENTIC_RULES.iter().map(|r| r.label().description);
    let others = others.chain([spud_detect::canary::CANARY_DESCRIPTION]).map(str::len).max().unwrap();
    for rule in spud_detect::chain::CHAIN_RULES {
        assert!(others + 1 + rule.label().description.len() <= 240, "{}", rule.code());
    }
}

/// One list of incident kinds: what models may propose, what an answer may name and what must be
/// true before an incident is over, code for code in one order.
#[test]
fn the_scenarios_of_every_crate_are_the_same_sixteen() {
    use spud_response::scenario_playbooks::{ScenarioId, by_code, catalogue};
    let listed: Vec<&str> = ScenarioId::ALL.iter().map(|s| s.code()).collect();
    let answers = spud_ai::playbook_action::SCENARIO_CODES.to_vec();
    let recovery: Vec<&str> =
        spud_remediate::recovery::SCENARIO_RECOVERY_TEMPLATES.iter().map(|t| t.scenario_code).collect();
    assert_eq!(listed.len(), 16);
    assert_eq!(listed.iter().collect::<std::collections::BTreeSet<_>>().len(), 16, "no code twice");
    assert_eq!(listed, answers);
    assert_eq!(listed, recovery);
    assert_eq!(listed, catalogue().iter().map(|s| s.id.code()).collect::<Vec<_>>());
    // And each is found by its code in the two crates that look one up.
    for (id, code) in ScenarioId::ALL.iter().zip(&listed) {
        assert_eq!(by_code(code).map(|p| p.id), Some(*id));
        assert_eq!(spud_remediate::recovery::scenario_recovery_template(code).unwrap().scenario_code, *code);
    }
}

#[test]
fn a_correlation_finding_is_shown_as_reconnaissance() {
    for (events, code, kind) in
        [(recon_burst(), RECON, "multi_surface_recon"), (console_probe(), PROBE, "management_surface_probe")]
    {
        let (rig, _) = Rig::decided(&events, "shadow", AGENTIC_ONLY);
        let (_, file) = rig.export(AGENTIC_ONLY, None);
        let all = cases(&file);
        let signalled: Vec<&Case> = all.iter().filter(|c| !c.signals().is_null()).collect();
        assert!(!signalled.is_empty(), "{code}");
        let recon: Vec<&&Case> = signalled.iter().filter(|c| c.signals()["recon"]["kind"] == kind).collect();
        assert_eq!(recon.len(), 1, "{code}");
        let named = coded(&all, code);
        assert_eq!(named.len(), 1, "{code}");
        // The longer of the two codes is no rule id: it is shown without its version.
        let shown = named[0].item("log_line")["rule"]["id"].as_str().unwrap().to_owned();
        assert_eq!(shown, if code == PROBE { "sg-agentic-control-plane-probe" } else { code });
        assert!(shown.len() <= RULE_ID_MAX);
        let recon = recon[0].signals()["recon"].clone();
        // The correlator counts flow records too, and what it counted is gone: never claimed as
        // a sensor's, no count made up.
        assert_eq!(recon["assurance"], signals::UNAUTHENTICATED_FLOW);
        assert_eq!((&recon["authority"], &recon["window_seconds"]), (&json!("none"), &json!(30)));
        for made_up in ["targets", "services", "ports", "stages", "untrusted"] {
            assert!(recon.get(made_up).is_none(), "{made_up}");
        }
        for case in &signalled {
            assert!(!line_one(&case.doc).cleared());
            framed(case);
        }
    }
    assert!(PROBE.len() > RULE_ID_MAX);
    // A chain that raises a typed alert's case: the rule stays the alert's, and the chain is said.
    let mut chain: Vec<Json> = (0..8)
        .map(|i| journal(i * 4, "sshd", &format!("Failed password for user1 from {ATTACKER} port 40000 ssh2")))
        .collect();
    chain.push(journal(40, "sshd", &format!("Accepted password for user1 from {ATTACKER} port 40000 ssh2")));
    chain.push(journal(60, "su", "FAILED SU (to root) user1 on pts/0"));
    let (rig, _) = Rig::decided(&chain, "shadow", AGENTIC_ONLY);
    let all = cases(&rig.export(AGENTIC_ONLY, None).1);
    let raised: Vec<&Case> = all.iter().filter(|c| c.signals()["recon"]["kind"] == "lateral_chain").collect();
    let [case] = raised.as_slice() else { panic!("{:?}", all.iter().map(Case::text).collect::<Vec<_>>()) };
    assert_eq!(case.code, "5302");
    assert_eq!(case.signals()["recon"]["window_seconds"], 180);
    assert!(!line_one(&case.doc).cleared());
    framed(case);
}

/// With the flags off nothing changes: not for the cases, not for cases found while a flag was on.
#[test]
fn off_exports_what_it_always_did() {
    let mut events = recon_burst();
    events.extend([honeyfile_read(100), login(120)]);
    // Decided with both on, exported with both off: the canary has no kind, no case a signal.
    let (rig, _) = Rig::decided(&events, "shadow", BOTH_ON);
    let (report, plain) = rig.export(ABSENT, None);
    assert_eq!(report.skipped.get("kind_not_built"), Some(&1), "{}", report.line());
    assert_eq!(rig.export(BOTH_OFF, None).1, plain);
    assert_eq!(rig.export(BOTH_OFF, Some(&ProvidedSignals::default())).1, plain, "none provided is none");
    let text = String::from_utf8(plain.clone()).unwrap();
    for word in ["signals", "assurance", "authority"] {
        assert!(!text.contains(word), "{word}");
    }
    // Turned on, every other case's document is the same.
    let (on, off) = (cases(&rig.export(BOTH_ON, None).1), cases(&plain));
    let shown: BTreeMap<&str, &Case> = on.iter().map(|c| (c.seed.as_str(), c)).collect();
    assert_eq!(on.len(), off.len() + 1, "and the canary is the one case more");
    let same = off.iter().filter(|c| shown[c.seed.as_str()].text() == c.text()).count();
    assert_eq!(same, off.len() - 1, "all but the burst's");
    // Never turned on.
    let (rig, _) = Rig::decided(&events, "shadow", ABSENT);
    assert_eq!(rig.export(ABSENT, None).1, rig.export(BOTH_OFF, None).1);
}

/// The collector's deviation, as it writes one.
fn deviation() -> Json {
    json!({"schema": "spud-flow-deviation-v1", "device": "192.0.2.44", "device_kind": "unmanaged_lan", "label": "hall camera",
        "character": "quiet_iot", "severity": "medium", "score": 6, "reasons": ["internal_peer_fanout", "management_port_sweep"],
        "correlation": "internal_sweep_on_management_ports", "evidence": [
            {"reason": "internal_peer_fanout", "key": "new_inside_peers_per_hour", "observed": "64 or more", "baseline": "p95=1"},
            {"reason": "management_port_sweep", "key": "new_management_services_per_hour",
             "observed": "5 services (TCP 22,445,3389,5900,8006) on 16 or more inside addresses", "baseline": "none"}],
        "evidence_omitted": 0, "authority": "none"})
}

#[test]
fn a_provided_flow_signal_is_a_lead_that_line_one_never_clears() {
    let (rig, _) = Rig::decided(&[login(0)], "shadow", ABSENT);
    let before = cases(&rig.export(ABSENT, None).1);
    let [plain] = before.as_slice() else { panic!("one login") };
    assert_eq!(line_one(&plain.doc), Clearing::Cleared, "a routine login line 1 may clear");

    let flow = flow_deviation(&map(&deviation())).unwrap();
    let mut provided = ProvidedSignals::default();
    provided.add(&plain.seed, signals::DefenseSignals { flow: Some(flow), ..Default::default() }).unwrap();
    provided
        .add(
            "evt-of-no-case",
            signals::DefenseSignals {
                recon: Some(signals::ReconSignal::new(signals::ReconKind::MultiSurface)),
                ..Default::default()
            },
        )
        .unwrap();
    let after = cases(&rig.export(ABSENT, Some(&provided)).1);
    let [with] = after.as_slice() else { panic!("one login") };
    let flow = with.signals()["flow"].clone();
    assert_eq!((&flow["assurance"], &flow["authority"]), (&json!("unauthenticated_network_flow"), &json!("none")));
    // The 34 characters a rule id cannot hold are a deviation's name, and the rule is the login's.
    let long = "internal_sweep_on_management_ports";
    assert!(long.len() > RULE_ID_MAX && flow["deviations"].as_array().unwrap().contains(&json!(long)));
    assert_eq!(with.item("login")["rule"], plain.item("login")["rule"]);
    assert_eq!(flow["untrusted"], json!({"device_label": "hall camera"}));
    let mut rules = with.item("rules_context");
    rules.as_object_mut().unwrap().remove("signals");
    assert_eq!(rules, plain.item("rules_context"), "nothing else of it changed");
    framed(with);
    assert_eq!(line_one(&with.doc), Clearing::PassedOn(PassReason::ContextGuard));
}

#[test]
fn provided_signals_are_bounded_and_checked() {
    use signals::{CanaryKind, CanarySignal, DefenseSignals, FlowSignal, ReconKind, ReconSignal};
    let code = |key: &str, value: Json| {
        let mut d = deviation();
        d[key] = value;
        flow_deviation(&map(&d)).unwrap_err().code()
    };
    assert_eq!(code("schema", json!("something-else")), "flow_deviation_schema");
    assert_eq!(code("authority", json!("block")), "flow_deviation_schema");
    let mut none = deviation();
    none["reasons"] = json!(["new_dns_resolver"]);
    none["correlation"] = Json::Null;
    assert_eq!(flow_deviation(&map(&none)).unwrap_err().code(), "flow_deviation_none");
    assert_eq!(code("label", json!("x".repeat(257))), "provided_signal_size");

    let mut p = ProvidedSignals::default();
    let recon = || DefenseSignals { recon: Some(ReconSignal::new(ReconKind::LateralChain)), ..Default::default() };
    assert_eq!(p.add("evt-1", DefenseSignals::default()).unwrap_err().code(), "provided_signal_empty");
    assert_eq!(p.add("evt 1", recon()).unwrap_err().code(), "provided_signal_case");
    let empty_flow = DefenseSignals { flow: Some(FlowSignal::default()), ..Default::default() };
    assert_eq!(p.add("evt-1", empty_flow).unwrap_err().code(), "flow_deviation_none");
    let mut many = ReconSignal::new(ReconKind::MultiSurface);
    many.target_names = vec!["a".into(); 65];
    assert_eq!(
        p.add("evt-1", DefenseSignals { recon: Some(many), ..Default::default() }).unwrap_err().code(),
        "provided_signal_size"
    );
    for i in 0..256 {
        p.add(&format!("evt-{i}"), recon()).unwrap();
    }
    assert_eq!(p.add("evt-256", recon()).unwrap_err().code(), "provided_signal_count");
    p.add("evt-0", recon()).unwrap();

    // A caller cannot claim that a sensor saw it, nor hide a touched canary behind a benign one.
    let (rig, _) = Rig::decided(&[honeyfile_read(0)], "shadow", CANARY_ONLY);
    let seed = cases(&rig.export(CANARY_ONLY, None).1).pop().unwrap().seed;
    let mut claimed = ReconSignal::new(ReconKind::LateralChain);
    claimed.endpoint_records = true;
    let mut benign = CanarySignal::new(CanaryKind::HoneyfileTouch);
    benign.benign_excluded = true;
    let mut p = ProvidedSignals::default();
    p.add(&seed, DefenseSignals { canary: Some(benign), recon: Some(claimed), flow: None }).unwrap();
    let shown = cases(&rig.export(CANARY_ONLY, Some(&p)).1).pop().unwrap().signals();
    assert_eq!(shown["recon"]["assurance"], signals::UNAUTHENTICATED_FLOW);
    assert_eq!(shown["canary"]["weight"], "strong_internal_indicator");
}

// --- offline threat briefs --------------------------------------------------------------------

const KEV: &str = "official_kev";
const EARLY: &str = "early_signal_unverified";

fn record(id: &str, class: &str) -> Json {
    json!({"id": id, "class": class, "source": "synthetic-source", "cves": ["CVE-2099-0001"], "products": ["examplehttpd"],
           "services": ["http"], "port_classes": ["web"], "summary": "Request parsing flaw in version 2.4.1."})
}

/// A private folder of bundles.
struct Briefs(tempfile::TempDir);
impl Briefs {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        mode(tmp.path(), 0o700);
        Self(tmp)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, bytes).unwrap();
        mode(&path, 0o600);
        path
    }
    /// A bundle of `records` of feed `feed`, retrieved at [`T`] and good for a day.
    fn bundle(&self, name: &str, feed: &str, schema: &str, records: &[Json]) -> PathBuf {
        self.bundle_with(name, feed, schema, records, |_| {})
    }
    fn bundle_with(
        &self,
        name: &str,
        feed: &str,
        schema: &str,
        records: &[Json],
        change: impl Fn(&mut Json),
    ) -> PathBuf {
        let body = json!({"schema": "spudguard.threat_brief.v1", "retrieved_at": T, "expires_at": T + DAY, "records": records}).to_string();
        self.write(&format!("{name}.data"), body.as_bytes());
        let mut manifest = json!({"schema": "spudguard.intel.manifest.v1", "feed_id": feed, "source": "synthetic-source",
            "version": "v1", "licence": "CC0-1.0", "terms_revision": "rev1", "attribution": null, "redistribution": "internal_only",
            "refresh_secs": DAY, "data_schema": schema, "published_at": T, "max_age_secs": DAY, "max_bytes": 1 << 20,
            "max_records": 1000, "bytes": body.len(), "records": records.len(), "sha256": sha(body.as_bytes()),
            "provenance": {"retrieved_at": T, "method": "fixture", "origin": "fixture/synthetic", "retrieved_by": "test-suite"}});
        change(&mut manifest);
        self.write(&format!("{name}.manifest"), manifest.to_string().as_bytes())
    }
    fn official(&self, records: &[Json]) -> PathBuf {
        self.bundle("official", OFFICIAL_FEED, "threat_brief_v1", records)
    }
    fn early(&self, records: &[Json]) -> PathBuf {
        self.bundle("early", EARLY_FEED, "early_signal_v1", records)
    }
}
fn only_official(path: PathBuf) -> IntelSection {
    IntelSection { threat_brief_manifest: Some(path), ..Default::default() }
}
fn only_early(path: PathBuf) -> IntelSection {
    IntelSection { early_signal_manifest: Some(path), ..Default::default() }
}
fn open(section: &IntelSection) -> Box<OfflineIntel> {
    OfflineIntel::open(section, NOW).expect("configured")
}
/// Why the one bundle of `section` was refused; nothing of it matches then.
fn refusal(section: &IntelSection) -> &'static str {
    let intel = open(section);
    let found = intel.correlate_case_advisories(&about(), NOW);
    assert!(found.hits.is_empty());
    assert_eq!(found.snapshots.len(), 1, "said to be missing, not left unsaid");
    assert_eq!(found.snapshots[0].state, FeedState::Missing);
    let refused = intel.refused();
    let [(_, code)] = refused.as_slice() else { panic!("one refusal: {refused:?}") };
    code
}
/// A case about the synthetic CVE, on a web port.
fn about() -> Map {
    map(&json!({"event_id": "evt-1", "signature": "Scanner: CVE-2099-0001 affects examplehttpd", "dst_port": 443,
        "detector_severity": "low", "action": null}))
}

#[test]
fn official_and_early_bundles_stay_apart() {
    let b = Briefs::new();
    let mut kev = record("KEV-1", KEV);
    kev["severity"] = json!("critical");
    let section = IntelSection {
        threat_brief_manifest: Some(b.official(&[kev])),
        early_signal_manifest: Some(b.early(&[record("EARLY-1", EARLY)])),
        ..Default::default()
    };
    let intel = open(&section);
    assert_eq!(intel.refused(), []);
    let case = about();
    let found = intel.correlate_case_advisories(&case, NOW);
    assert_eq!(case, about(), "the case is only read");
    let [kev, early] = found.hits.as_slice() else { panic!("two hits: {found:?}") };
    assert_eq!((kev.record_id.as_str(), kev.class, kev.known_exploited), ("KEV-1", AdvisoryClass::OfficialKev, true));
    assert_eq!((kev.feed.feed_id.as_str(), early.feed.feed_id.as_str()), (OFFICIAL_FEED, EARLY_FEED));
    assert_eq!(kev.basis, [MatchBasis::CveId, MatchBasis::PortClass]);
    assert!(early.unverified && !early.known_exploited && early.severity.is_none());
    assert!(early.untrusted_summary.starts_with("unverified: ") && early.confidence < kev.confidence);
    for hit in &found.hits {
        assert_eq!(hit.authority, Authority::None);
        assert!(!hit.grants_authority() && !hit.stale);
    }
    assert!(found.authority == Authority::None && !found.grants_authority());

    // A case that names neither a CVE nor a port it can be asked about matches nothing.
    let other = map(&json!({"signature": "CVE-20990001 CVE-2099 xCVE-2099-0001 CVE-2099-0002", "dst_port": 49_152}));
    assert!(intel.correlate_case_advisories(&other, NOW).hits.is_empty());
    // The port alone is a weak match and says so.
    let weak = intel.correlate_case_advisories(&map(&json!({"dst_port": 8443})), NOW);
    assert!(weak.hits.iter().all(|h| h.basis == [MatchBasis::PortClass] && h.band == Band::Low));

    // Neither bundle can speak as the other: not by its records, nor in the other's place.
    assert_eq!(refusal(&only_early(b.early(&[record("X", KEV)]))), "unverified_claim");
    assert_eq!(refusal(&only_early(b.official(&[record("X", KEV)]))), "feed_id_mismatch");
    assert_eq!(
        refusal(&only_early(b.bundle("posing", EARLY_FEED, "threat_brief_v1", &[record("X", KEV)]))),
        "feed_schema_mismatch"
    );
}

#[test]
fn a_bundle_out_of_custody_is_refused() {
    let records = [record("KEV-1", KEV)];
    let fresh = || {
        let b = Briefs::new();
        let path = b.official(&records);
        (b, path)
    };
    let (_b, path) = fresh();
    assert_eq!(open(&only_official(path)).refused(), []);

    for bits in [0o644, 0o640, 0o604, 0o660] {
        let (b, path) = fresh();
        mode(&path, bits);
        assert_eq!(refusal(&only_official(path.clone())), "file_permissions", "manifest {bits:o}");
        mode(&path, 0o600);
        mode(&b.path("official.data"), bits);
        assert_eq!(refusal(&only_official(path)), "file_permissions", "body {bits:o}");
    }
    for bits in [0o750, 0o705, 0o755] {
        let (b, path) = fresh();
        mode(b.0.path(), bits);
        let code = refusal(&only_official(path));
        mode(b.0.path(), 0o700);
        assert_eq!(code, "directory_permissions", "folder {bits:o}");
    }
    // Never through a link, of either kind, nor from what is no file.
    for name in ["official.manifest", "official.data"] {
        for hard in [false, true] {
            let (b, path) = fresh();
            let real = b.path("real");
            fs::rename(b.path(name), &real).unwrap();
            if hard { fs::hard_link(&real, b.path(name)) } else { std::os::unix::fs::symlink(&real, b.path(name)) }
                .unwrap();
            let code = refusal(&only_official(path));
            assert_eq!(code, if hard { "file_hard_linked" } else { "symbolic_path_refused" }, "{name}");
        }
        let (b, path) = fresh();
        fs::remove_file(b.path(name)).unwrap();
        assert!(!refusal(&only_official(path.clone())).is_empty());
        dir(&b.path(name), 0o700);
        assert!(!refusal(&only_official(path)).is_empty());
    }
    // A section that did not come from the site file is held to the same form.
    let (b, _) = fresh();
    let around = b.0.path().join("x").join("..").join("official.manifest");
    dir(&b.path("x"), 0o700);
    assert_eq!(refusal(&only_official(around)), "intel_section_invalid");
}

#[test]
fn a_tampered_bundle_is_refused() {
    let records = [record("KEV-1", KEV)];
    let b = Briefs::new();
    let path = b.official(&records);
    let body = fs::read(b.path("official.data")).unwrap();
    let changed = String::from_utf8(body.clone()).unwrap().replace("2099-0001", "2099-0002");
    b.write("official.data", changed.as_bytes());
    assert_eq!(refusal(&only_official(path.clone())), "digest_mismatch");
    b.write("official.data", &[&body[..], b" "].concat());
    assert_eq!(refusal(&only_official(path)), "size_mismatch");

    let with = |change: &dyn Fn(&mut Json)| {
        refusal(&only_official(b.bundle_with("made", OFFICIAL_FEED, "threat_brief_v1", &records, change)))
    };
    assert_eq!(with(&|m| m["records"] = json!(2)), "record_count_mismatch");
    assert_eq!(with(&|m| m["max_age_secs"] = json!(32 * DAY)), "limits_exceed_admission");
    assert_eq!(with(&|m| m["max_bytes"] = json!(4 << 20)), "limits_exceed_admission");
    assert_eq!(with(&|m| m["max_age_secs"] = json!(DAY / 2)), "bad_expiry", "the body says it lasts longer");
    assert_eq!(with(&|m| m["provenance"]["retrieved_at"] = json!(T + 1)), "timestamp_inconsistent");
    assert_eq!(with(&|m| m["published_at"] = json!(NOW + DAY)), "timestamp_inconsistent");
    assert_eq!(with(&|m| m["unknown"] = json!(1)), "invalid_schema");

    // One refused bundle does not cost the other.
    let section = IntelSection {
        threat_brief_manifest: Some(
            b.bundle_with("made", OFFICIAL_FEED, "threat_brief_v1", &records, |m| m["sha256"] = json!("0".repeat(64))),
        ),
        early_signal_manifest: Some(b.early(&[record("EARLY-1", EARLY)])),
        ..Default::default()
    };
    let intel = open(&section);
    assert_eq!(intel.refused(), [("threat_brief_manifest", "digest_mismatch")]);
    let found = intel.correlate_case_advisories(&about(), NOW);
    assert_eq!(found.hits.len(), 1);
    assert!(found.hits[0].unverified);
}

#[test]
fn an_old_bundle_says_it_is_old() {
    let b = Briefs::new();
    let section = only_official(b.official(&[record("KEV-1", KEV)]));
    // Read while fresh, and read again when already old: the same answer.
    for opened in [NOW, T + DAY + 1] {
        let intel = OfflineIntel::open(&section, opened).unwrap();
        assert_eq!(intel.refused(), []);
        let fresh = intel.correlate_case_advisories(&about(), T + DAY);
        assert!(!fresh.stale_snapshot && !fresh.hits[0].stale);
        let stale = intel.correlate_case_advisories(&about(), T + DAY + 1);
        assert!(stale.stale_snapshot && !stale.expired_snapshot && stale.hits[0].stale);
        assert!(stale.hits[0].confidence < fresh.hits[0].confidence);
        assert_eq!(stale.hits[0].authority, Authority::None);
        let expired = intel.correlate_case_advisories(&about(), T + 2 * DAY + 1);
        assert!(expired.expired_snapshot && expired.hits.is_empty());
        assert_eq!(expired.snapshots[0].state, FeedState::Expired);
    }
}

#[test]
fn the_section_is_strict_and_absent_unless_set() {
    let site = |text: &str| SiteConfig::from_toml_str(&format!("{}\n{text}", spudd::site::testing::EXAMPLE_TOML));
    for text in ["", "[intel]\n"] {
        let section = site(text).unwrap().intel().clone();
        assert_eq!(section, IntelSection::default());
        assert!(OfflineIntel::open(&section, NOW).is_none());
    }
    let key = |path: &str| site(&format!("[intel]\nthreat_brief_manifest={path:?}\n"));
    assert!(key("/srv/example/brief.manifest").unwrap().intel().is_configured());
    for bad in [
        "brief.manifest",
        "/srv/example/../brief.manifest",
        "./x",
        "",
        "/",
        "/srv/example/brief.data",
        &format!("/{}", "x".repeat(1024)),
    ] {
        let error = key(bad).unwrap_err();
        assert_eq!(error.code, "site_config_invalid", "{bad}");
        assert!(error.detail.unwrap().starts_with("intel.threat_brief_manifest: "), "{bad}");
    }
    let both = "[intel]\nthreat_brief_manifest=\"/srv/a.manifest\"\nearly_signal_manifest=\"/srv/a.json\"\n";
    assert_eq!(site(both).unwrap_err().detail.as_deref(), Some("intel.early_signal_manifest: same_bundle"));
    for bad in
        ["[intel]\nurl=\"https://example.test\"\n", "[intel]\nenabled=true\n", "[intel]\nthreat_brief_manifest=1\n"]
    {
        assert!(site(bad).is_err(), "{bad}");
    }
}

/// Configured or not, good or not, the manager decides the same; only its health record and the
/// settings file say more, and never where a bundle is kept or what is in it.
#[test]
fn a_brief_changes_no_decision_and_is_named_without_its_path() {
    let mut events = recon_burst();
    events.push(honeyfile_read(100));
    let good = Briefs::new();
    let path = good.official(&[record("KEV-1", KEV)]);
    let (plain, plain_health) = Rig::decided(&events, "on", BOTH_ON);
    assert!(plain_health.get("intel").is_none());
    let place = good.0.path().to_str().unwrap().to_owned();
    for (path, refused) in
        [(path, json!({})), (good.path("gone.manifest"), json!({"threat_brief_manifest": "db_missing"}))]
    {
        let sections = format!("{BOTH_ON}[intel]\nthreat_brief_manifest={path:?}\n");
        let (rig, health) = Rig::decided(&events, "on", &sections);
        assert_eq!(rig.outcome(), plain.outcome());
        let held = refused == json!({});
        assert_eq!(health["intel"]["authority"], "none");
        assert_eq!(health["intel"]["refused"], refused);
        assert_eq!(health["intel"]["feeds"][OFFICIAL_FEED]["state"], if held { "fresh" } else { "missing" });
        assert!(!health.to_string().contains(&place) && !health["intel"].to_string().contains("KEV-1"));
        let mut rest = health.as_object().unwrap().clone();
        rest.remove("intel");
        let keys = |m: &serde_json::Map<String, Json>| m.keys().cloned().collect::<Vec<_>>();
        assert_eq!(keys(&rest), keys(plain_health.as_object().unwrap()));
        assert_eq!(rig.export(&sections, None).0, plain.export(BOTH_ON, None).0);

        let written = |sections: &str| {
            settings_snapshot::content(&settings_snapshot::snapshot(&rig.site("on", sections), &Default::default()))
                .to_string()
        };
        assert!(written(&sections).contains("[intel] threat_brief_manifest"));
        // (The sensors' own feed is named by its path, as before; the bundles' folder is another.)
        assert!(!written(&sections).contains(&place));
        assert!(!written(BOTH_ON).contains("intel"));
    }
}

// --- a newer bundle, without a restart ---------------------------------------------------------

impl Briefs {
    /// The bundle of `feed`, as the library's own writer makes it, published at `at`.
    fn publish(&self, feed: &str, at: i64, records: &[BundleRecord]) -> PathBuf {
        self.publish_from("synthetic-source", feed, at, records)
    }
    fn publish_from(&self, source: &str, feed: &str, at: i64, records: &[BundleRecord]) -> PathBuf {
        let (stem, data_schema) = if feed == OFFICIAL_FEED {
            ("official", FeedSchema::ThreatBriefV1)
        } else {
            ("early", FeedSchema::EarlySignalV1)
        };
        let metadata = BundleMetadata {
            feed_id: feed.into(),
            source: source.into(),
            version: format!("v{at}"),
            licence: "CC0-1.0".into(),
            terms_revision: "rev1".into(),
            attribution: None,
            redistribution: Redistribution::InternalOnly,
            refresh_secs: 86_400,
            data_schema,
            published_at: at,
            max_age_secs: 86_400,
            provenance: Provenance {
                retrieved_at: at,
                method: RetrievalMethod::Fixture,
                origin: "fixture/synthetic".into(),
                retrieved_by: "test-suite".into(),
            },
        };
        write_threat_brief_bundle(self.0.path(), stem, &metadata, records, at).unwrap().manifest_path
    }
}
/// A record about the synthetic CVE, on web ports.
fn advisory(id: &str, class: AdvisoryClass) -> BundleRecord {
    BundleRecord {
        id: id.into(),
        class,
        source: "synthetic-source".into(),
        cves: vec!["CVE-2099-0001".into()],
        products: vec!["examplehttpd".into()],
        services: vec!["http".into()],
        port_classes: vec![PortClass::Web],
        severity: None,
        summary: "Request parsing flaw in version 2.4.1.".into(),
    }
}
fn kev(id: &str) -> BundleRecord {
    advisory(id, AdvisoryClass::OfficialKev)
}
fn chatter(id: &str) -> BundleRecord {
    advisory(id, AdvisoryClass::EarlySignalUnverified)
}
/// The records that match the synthetic case, and whether each is said to be stale.
fn hits(intel: &OfflineIntel, now: i64) -> Vec<(String, bool)> {
    let found = intel.correlate_case_advisories(&about(), now);
    assert!(found.authority == Authority::None && !found.grants_authority());
    for hit in &found.hits {
        assert_eq!(hit.authority, Authority::None);
    }
    found.hits.into_iter().map(|h| (h.record_id, h.stale)).collect()
}
fn fresh(id: &str) -> (String, bool) {
    (id.into(), false)
}
fn stale(id: &str) -> (String, bool) {
    (id.into(), true)
}

#[test]
fn a_newer_bundle_is_taken_up_without_a_restart() {
    let b = Briefs::new();
    let section = only_official(b.publish(OFFICIAL_FEED, T, &[kev("KEV-1")]));
    let intel = open(&section);
    assert_eq!(hits(&intel, NOW), [fresh("KEV-1")]);

    b.publish(OFFICIAL_FEED, T + 100, &[kev("KEV-2"), kev("KEV-3")]);
    assert_eq!(hits(&intel, NOW), [fresh("KEV-1")], "only when told to look");
    for _ in 0..2 {
        intel.maybe_reload(NOW);
        assert_eq!(hits(&intel, NOW), [fresh("KEV-2"), fresh("KEV-3")]);
        assert_eq!(intel.refused(), []);
    }

    // An older one is no replacement, and neither is one under other terms than those admitted.
    b.publish(OFFICIAL_FEED, T + 50, &[kev("KEV-OLD")]);
    intel.maybe_reload(NOW);
    assert_eq!(intel.refused(), [("threat_brief_manifest", "timestamp_rollback")]);
    assert_eq!(hits(&intel, NOW), [stale("KEV-2"), stale("KEV-3")]);
    b.publish_from("another-source", OFFICIAL_FEED, T + 200, &[kev("KEV-OTHER")]);
    intel.maybe_reload(NOW);
    assert_eq!(intel.refused(), [("threat_brief_manifest", "source_mismatch")]);
    assert_eq!(hits(&intel, NOW), [stale("KEV-2"), stale("KEV-3")]);

    b.publish(OFFICIAL_FEED, T + 200, &[kev("KEV-4")]);
    intel.maybe_reload(NOW);
    assert_eq!(intel.refused(), []);
    assert_eq!(hits(&intel, NOW), [fresh("KEV-4")]);
}

#[test]
fn a_spoiled_bundle_keeps_the_last_good_one_and_says_why() {
    let b = Briefs::new();
    let section = IntelSection {
        threat_brief_manifest: Some(b.publish(OFFICIAL_FEED, T, &[kev("KEV-1")])),
        early_signal_manifest: Some(b.publish(EARLY_FEED, T, &[chatter("EARLY-1")])),
        ..Default::default()
    };
    let intel = open(&section);
    assert_eq!(hits(&intel, NOW), [fresh("KEV-1"), fresh("EARLY-1")]);
    let before = intel.correlate_case_advisories(&about(), NOW).hits[0].confidence;

    // Each way to spoil the official bundle, newer than the one held, and the code that names it.
    let data = b.path("official.data");
    let manifest = b.path("official.manifest");
    let body = |change: &dyn Fn(String) -> String| {
        let text = change(fs::read_to_string(&data).unwrap());
        b.write("official.data", text.as_bytes());
    };
    let ways: [(&str, &dyn Fn()); 6] = [
        ("digest_mismatch", &|| body(&|t| t.replace("2099-0001", "2099-0002"))),
        // (The writer allows a body no more than its own size.)
        ("body_too_large", &|| body(&|t| t + " ")),
        ("db_missing", &|| fs::remove_file(&data).unwrap()),
        ("file_permissions", &|| mode(&data, 0o640)),
        ("file_permissions", &|| mode(&manifest, 0o604)),
        ("symbolic_path_refused", &|| {
            fs::rename(&manifest, b.path("real")).unwrap();
            std::os::unix::fs::symlink(b.path("real"), &manifest).unwrap();
        }),
    ];
    for (n, (code, spoil)) in ways.into_iter().enumerate() {
        for path in [&data, &manifest] {
            let _ = fs::remove_file(path);
        }
        b.publish(OFFICIAL_FEED, T + 1 + n as i64, &[kev("KEV-BAD")]);
        spoil();
        for _ in 0..2 {
            intel.maybe_reload(NOW);
            assert_eq!(intel.refused(), [("threat_brief_manifest", code)]);
            // The other bundle is none the worse.
            assert_eq!(hits(&intel, NOW), [stale("KEV-1"), fresh("EARLY-1")], "{code}");
        }
        let found = intel.correlate_case_advisories(&about(), NOW);
        assert!(found.stale_snapshot && !found.expired_snapshot);
        assert!(found.hits[0].confidence < before && found.hits[0].band == Band::Low);
        assert!(found.snapshots[1].last_known_good && !found.snapshots[0].last_known_good);
    }
    // And the other one still takes up a newer bundle while this one is in trouble.
    b.publish(EARLY_FEED, T + 100, &[chatter("EARLY-2")]);
    intel.maybe_reload(NOW);
    assert_eq!(hits(&intel, NOW), [stale("KEV-1"), fresh("EARLY-2")]);

    // Kept, not refreshed: it expires when it would have.
    intel.maybe_reload(T + 2 * DAY + 1);
    assert!(hits(&intel, T + 2 * DAY + 1).iter().all(|(id, _)| id != "KEV-1"));

    for path in [&data, &manifest] {
        let _ = fs::remove_file(path);
    }
    b.publish(OFFICIAL_FEED, T + 200, &[kev("KEV-2")]);
    intel.maybe_reload(NOW);
    assert_eq!(intel.refused(), []);
    assert_eq!(hits(&intel, NOW), [fresh("KEV-2"), fresh("EARLY-2")]);
}

#[test]
fn a_bundle_that_was_missing_at_start_is_taken_up_when_it_appears() {
    let b = Briefs::new();
    let section = IntelSection {
        threat_brief_manifest: Some(b.path("official.manifest")),
        early_signal_manifest: Some(b.publish(EARLY_FEED, T, &[chatter("EARLY-1")])),
        ..Default::default()
    };
    let intel = open(&section);
    let missing = |code: &str| {
        assert_eq!(intel.refused(), [("threat_brief_manifest", code)]);
        assert_eq!(hits(&intel, NOW), [fresh("EARLY-1")]);
        let states: Vec<_> = intel
            .correlate_case_advisories(&about(), NOW)
            .snapshots
            .into_iter()
            .map(|s| (s.feed_id, s.state, s.last_known_good))
            .collect();
        assert_eq!(
            states,
            [(EARLY_FEED.into(), FeedState::Fresh, false), (OFFICIAL_FEED.into(), FeedState::Missing, false)]
        );
    };
    missing("db_missing");
    intel.maybe_reload(NOW);
    missing("db_missing");
    // Not yet a manifest, then one whose body is wrong, then one of the other feed.
    b.write("official.manifest", b"{}");
    intel.maybe_reload(NOW);
    let [(_, not_a_manifest)] = intel.refused()[..] else { panic!("one refusal") };
    missing(not_a_manifest);
    let path = b.publish(OFFICIAL_FEED, T, &[kev("KEV-BAD")]);
    b.write("official.data", b"{}");
    intel.maybe_reload(NOW);
    missing("size_mismatch");
    b.bundle("official", EARLY_FEED, "early_signal_v1", &[record("X", EARLY)]);
    intel.maybe_reload(NOW);
    missing("feed_id_mismatch");

    // The other bundle goes bad while this one is missing: taking this one up does not cost it.
    b.write("early.data", b"{}");
    // From another source than the one refused before: that of the first bundle held is admitted.
    assert_eq!(b.publish_from("another-source", OFFICIAL_FEED, T + 100, &[kev("KEV-1")]), path);
    intel.maybe_reload(NOW);
    assert_eq!(intel.refused(), [("early_signal_manifest", "size_mismatch")]);
    assert_eq!(hits(&intel, NOW), [fresh("KEV-1"), stale("EARLY-1")]);
    b.publish_from("another-source", OFFICIAL_FEED, T + 200, &[kev("KEV-2")]);
    intel.maybe_reload(NOW);
    assert_eq!(hits(&intel, NOW), [fresh("KEV-2"), stale("EARLY-1")], "and kept up to date from then on");
}

/// Two bundles looked after one by one answer as one engine that holds both.
#[test]
fn both_bundles_answer_as_one_engine() {
    let b = Briefs::new();
    let (mut official, mut early) = (Vec::new(), Vec::new());
    for n in 0..6 {
        let mut strong = kev(&format!("KEV-{n}"));
        strong.severity = [None, Some(spud_intel::advisory::Severity::High)][n % 2];
        let mut weak = advisory(&format!("VENDOR-{n}"), AdvisoryClass::OfficialAdvisory);
        weak.cves = vec!["CVE-2099-0002".into()];
        if n > 2 {
            weak.port_classes.clear();
        }
        official.extend([strong, weak]);
        early.push(chatter(&format!("EARLY-{n}")));
    }
    let section = IntelSection {
        threat_brief_manifest: Some(b.publish(OFFICIAL_FEED, T, &official)),
        early_signal_manifest: Some(b.publish(EARLY_FEED, T + 100, &early)),
        ..Default::default()
    };
    let intel = open(&section);
    let admission = |feed: &str, data_schema| FeedAdmission {
        feed_id: feed.into(),
        source: "synthetic-source".into(),
        licence: "CC0-1.0".into(),
        terms_revision: "rev1".into(),
        data_schema,
        max_age_secs: 86_400,
        max_bytes: 1 << 20,
        max_records: 1000,
        base_confidence: 80,
        review_receipt: "test".into(),
    };
    let mut engine = IntelEngine::new(&IntelConfig {
        enabled: true,
        feeds: vec![admission(OFFICIAL_FEED, FeedSchema::ThreatBriefV1), admission(EARLY_FEED, FeedSchema::EarlySignalV1)],
    })
    .unwrap();
    for (feed, stem) in [(OFFICIAL_FEED, "official"), (EARLY_FEED, "early")] {
        let file = |ext: &str| fs::read(b.path(&format!("{stem}.{ext}"))).unwrap();
        engine.restore(feed, 1, &file("manifest"), &file("data"), NOW).unwrap();
    }
    let alerts = [
        AlertContext::default(),
        AlertContext::default().with_cve_id("CVE-2099-0001").unwrap(),
        AlertContext::default().with_cve_id("CVE-2099-0002").unwrap().with_port_class(PortClass::Web),
        AlertContext::default().with_port_class(PortClass::Web),
    ];
    // Both fresh, one stale, both stale, one expired, both expired.
    for now in [NOW, T + DAY + 50, T + DAY + 101, T + 2 * DAY + 50, T + 2 * DAY + 101] {
        for alert in &alerts {
            assert_eq!(intel.correlate(alert, now), engine.advisories(alert, now), "{alert:?} at {now}");
        }
    }
    let full = intel.correlate(&alerts[2], NOW);
    assert_eq!((full.hits.len(), full.omitted), (8, 10), "the cap is on both together");
    assert!(full.hits.iter().all(|h| !h.unverified), "and chatter cannot push an official record past it");
}

/// The running manager takes a bundle up in its upkeep. Without `[intel]` paths it looks at none.
#[test]
fn the_running_manager_takes_up_a_bundle_and_without_the_keys_looks_at_none() {
    for text in ["", "[intel]\n"] {
        let b = Briefs::new();
        b.publish(OFFICIAL_FEED, T, &[kev("KEV-1")]);
        let (_rig, health) = Rig::decided(&[], "shadow", text);
        assert!(health.get("intel").is_none());
    }
    let posture = IntelSection { posture_pack: Some("/srv/example/pack.json".into()), ..Default::default() };
    assert!(OfflineIntel::open(&posture, NOW).is_none());

    let b = Briefs::new();
    let sections = format!("[intel]\nthreat_brief_manifest={:?}\n", b.path("official.manifest"));
    let (rig, _) = Rig::decided(&[], "shadow", &sections);
    let site = rig.site("shadow", &sections);
    let mut live = Live::open(rig.options(), &site, site.collector_id(), at(100)).unwrap();
    let mut upkeep = |seconds: i64| -> Json {
        live.upkeep(at(seconds)).unwrap();
        let health = fs::read(spudd::live::health_path(&rig.state)).unwrap();
        serde_json::from_slice::<Json>(&health).unwrap()["intel"].clone()
    };
    let says = |state: &str, records: Option<u64>, at: Option<i64>, refused: Json| {
        json!({"feeds": {OFFICIAL_FEED: {"state": state, "records": records, "retrieved_at": at}},
               "refused": refused, "authority": "none"})
    };
    assert_eq!(upkeep(130), says("missing", None, None, json!({"threat_brief_manifest": "db_missing"})));
    b.publish(OFFICIAL_FEED, T, &[kev("KEV-1")]);
    assert_eq!(upkeep(160), says("fresh", Some(1), Some(T), json!({})));
    b.publish(OFFICIAL_FEED, T + 100, &[kev("KEV-1"), kev("KEV-2")]);
    assert_eq!(upkeep(190), says("fresh", Some(2), Some(T + 100), json!({})));
    b.write("official.data", b"{}");
    assert_eq!(
        upkeep(220),
        says("fresh", Some(2), Some(T + 100), json!({"threat_brief_manifest": "size_mismatch"}))
    );
}
