//! Evidence version 2 in the manager (`[review] evidence_version = 2`): the reviewer is shown real
//! facts for logins, sessions and privilege changes, gathered from the record that names the case
//! (`LIVE-ARCHITECTURE.md`, "What the reviewer is shown (evidence version 2)", build slice 2).
//!
//! Made-up stores only: sensor records built from the agent fixture with made-up text, an
//! injected model that keeps every request it is sent. No network, no model.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_proto::{Value, strict::Limits, types::Timestamp};
use spudd::{
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    live_review::Budget,
    model_permit::PermitSettings,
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
const FAILED: &str = "Failed password for invalid user P@ss w0rd! from 198.51.100.7 port 4022 ssh2";
const SESSION: &str = "pam_unix(sshd:session): session opened for user user1(uid=1000) by (uid=0)";
const SUDO_PASSWORD: &str =
    "user1 : TTY=pts/0 ; PWD=/srv/example/work ; USER=root ; COMMAND=/usr/bin/mysql -u admin --password=hunter2hunter2 db1";
const SUDO_QUOTES: &str = "user1 : TTY=pts/1 ; PWD=/srv/example ; USER=root ; COMMAND=/usr/bin/sh -c 'echo topsecretvalue'";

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

// ------------------------------------------------------------------------------- the model

/// An injected model: keeps every request it is sent, refuses verdict version 2 when told to,
/// and answers a valid verdict of the request's version citing the seed (and, when told to,
/// `E2` as context).
#[derive(Clone, Default)]
struct Model {
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    refuse_v2: bool,
    cite_context: bool,
    /// Answer "expected activity", sure, instead of "needs review".
    expected: bool,
    /// Cite the `case_members` item, when there is one, beside the seed as primary evidence.
    cite_members: bool,
}

impl spud_ai::inference::transport::InferenceTransport for Model {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        self.sent.lock().unwrap().push(request.to_vec());
        let version = spud_ai::verdict_v2::request_version(request);
        if self.refuse_v2 && version == spud_proto::types::ContractVersion::V2 {
            return Err(spud_ai::error::AiError::rejected("inference_contract_unsupported"));
        }
        let asked: serde_json::Value = serde_json::from_slice(request).unwrap();
        let mut v = serde_json::json!({"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,
            "primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"Synthetic.","execution":"none"});
        if self.expected {
            v["disposition"] = "expected_activity".into();
            v["confidence"] = "high".into();
        }
        if asked["evidence"]["evidence_version"] == 2 {
            let items = asked["evidence"]["items"].as_array().unwrap();
            v["primary_evidence"] = serde_json::json!([items[0]["event_id"]]);
            if self.cite_context && items.len() > 1 {
                v["context_evidence"] = serde_json::json!([items[1]["event_id"]]);
            }
            if self.cite_members
                && let Some(members) = items.iter().find(|i| i["kind"] == "case_members")
            {
                v["primary_evidence"] = serde_json::json!([items[0]["event_id"], members["event_id"]]);
            }
        }
        if version == spud_proto::types::ContractVersion::V2 {
            v["contract_version"] = 2.into();
            v["rule_assessment"] = "consistent".into();
            v["proposed_action"] = "none".into();
        }
        Ok(v.to_string().into_bytes())
    }
}

impl Model {
    fn requests(&self) -> Vec<serde_json::Value> {
        self.sent.lock().unwrap().iter().map(|r| serde_json::from_slice(r).unwrap()).collect()
    }
    fn raw(&self) -> String {
        self.sent.lock().unwrap().iter().map(|r| String::from_utf8(r.clone()).unwrap()).collect::<Vec<_>>().join("\n")
    }
}

// --------------------------------------------------------------------------------- the rig

struct Rig {
    dir: tempfile::TempDir,
    state: PathBuf,
    source: PathBuf,
    permit: PathBuf,
    site: SiteConfig,
    model: Model,
}

fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_owned()
}

/// A manager reading `records` through the agents input (`cases = "shadow"`, no folding), its
/// one device named `host1` with role `server`, with this `[review]` extra.
fn rig(records: &[Value], review: &str, model: Model) -> Rig {
    rig_folding(records, review, model, false)
}

/// [`rig`], folding related records into one case when `fold`.
fn rig_folding(records: &[Value], review: &str, model: Model, fold: bool) -> Rig {
    rig_named(records, review, model, fold, ("002", "host1"))
}

/// [`rig_folding`] with the device's agent id and name.
fn rig_named(records: &[Value], review: &str, model: Model, fold: bool, (agent, name): (&str, &str)) -> Rig {
    rig_cases(records, review, model, fold, (agent, name), "shadow")
}

/// [`rig_named`] with `[feeds.agents] cases` set to `cases`.
fn rig_cases(records: &[Value], review: &str, model: Model, fold: bool, (agent, name): (&str, &str), cases: &str) -> Rig {
    rig_site(records, review, model, fold, (agent, name), cases, &|_| String::new())
}

/// [`rig_cases`] with more of the site file: `extra` is given the rig's folder for its inputs'
/// files and returns the site text to add.
fn rig_site(
    records: &[Value],
    review: &str,
    model: Model,
    fold: bool,
    (agent, name): (&str, &str),
    cases: &str,
    extra: &dyn Fn(&Path) -> String,
) -> Rig {
    rig_device(records, review, model, fold, (agent, name), cases, "role=\"server\"\n", extra)
}

/// [`rig_site`] with the device's own lines (`role`, `address`) given as `device`.
#[allow(clippy::too_many_arguments)]
fn rig_device(
    records: &[Value],
    review: &str,
    model: Model,
    fold: bool,
    (agent, name): (&str, &str),
    cases: &str,
    device: &str,
    extra: &dyn Fn(&Path) -> String,
) -> Rig {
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
         agent_id=\"{agent}\"\nname=\"{name}\"\n{device}{}\n[actions]\nown_networks=[\"192.0.2.0/24\"]\n\
         [review]\nmax_per_hour = 20\npermit_file = {permit:?}\n{review}",
        spudd::site::testing::EXAMPLE_TOML,
        extra(&base),
    ))
    .unwrap();
    Rig { dir, state, source, permit, site, model }
}

impl Rig {
    /// Append `records` to the gateway's export, numbered from `first`.
    fn append(&self, records: &[Value], first: i64) {
        let export = self.dir.path().join("live").join("gateway-export").join("export.jsonl");
        let mut file = fs::OpenOptions::new().append(true).open(&export).unwrap();
        for (n, event) in records.iter().enumerate() {
            file.write_all(&export_line(first + i64::try_from(n).unwrap(), event)).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.sync_all().unwrap();
    }
    fn quiet(&self, t: i64) {
        let t = NOW + t;
        let _ = fs::remove_file(&self.permit);
        fs::write(&self.permit, format!(r#"{{"schema":"{PERMIT}","state":"quiet","quiet_since":{}}}"#, t - 600)).unwrap();
        fs::set_permissions(&self.permit, fs::Permissions::from_mode(0o644)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&self.permit).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::try_from(t).unwrap())).unwrap();
    }
    /// Open the manager with the injected model and read every record.
    fn open(&self) -> Live<'static> {
        let options = LiveOptions {
            source: self.source.clone(),
            state: self.state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        let site: &'static SiteConfig = Box::leak(Box::new(self.site.clone()));
        let permit = PermitSettings { path: self.permit.clone(), max_age_seconds: 180, quiet_seconds: 180 };
        let mut live = Live::open(options, site, site.collector_id(), at(0))
            .unwrap()
            .with_review_transport(Box::new(self.model.clone()), Budget { spacing_seconds: 1, max_per_hour: 20, max_wait_seconds: 900 }, permit)
            .unwrap();
        for n in 0..=25 {
            live.poll(at(n)).unwrap();
        }
        live
    }
    /// One review pass every 40 seconds from `from`, `passes` times. Returns the time reached.
    fn review(&self, live: &mut Live<'_>, from: i64, passes: i64) -> i64 {
        let mut t = from;
        for _ in 0..passes {
            self.quiet(t);
            live.upkeep(at(t)).unwrap();
            live.finish_review(at(t)).unwrap();
            t += 40;
        }
        t
    }
    /// Open the manager with no model reviewer (review off: no would-be case is kept) and read
    /// every record, then poll once more at `until`.
    fn open_without_review(&self, until: i64) -> Live<'static> {
        let options = LiveOptions {
            source: self.source.clone(),
            state: self.state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        let site: &'static SiteConfig = Box::leak(Box::new(self.site.clone()));
        let mut live = Live::open(options, site, site.collector_id(), at(0)).unwrap();
        for n in 0..=25 {
            live.poll(at(n)).unwrap();
        }
        live.poll(at(until)).unwrap();
        live
    }
    fn queue(&self) -> spud_store::Db {
        spud_store::open_ro(
            &spud_store::DbPath::new(self.state.join("shadow-queue.sqlite")).unwrap(),
            &spud_store::OpenOptions::read_only(),
        )
        .unwrap()
    }
    fn export(&self, name: &str, version: Option<u8>, now: i64) -> (spudd::review_export::ExportReport, serde_json::Value) {
        self.export_shaped(name, version, now, 3)
    }
    fn export_shaped(
        &self,
        name: &str,
        version: Option<u8>,
        now: i64,
        per_shape: u32,
    ) -> (spudd::review_export::ExportReport, serde_json::Value) {
        let out_dir = self.dir.path().join("exports");
        if !out_dir.exists() {
            private_dir(&out_dir);
        }
        let out = out_dir.join(name);
        let options = spudd::review_export::ExportOptions {
            max: 50,
            days: 14,
            per_rule: 8,
            per_machine: 60,
            per_shape,
            now: NOW + now,
            evidence_version: version.and_then(|n| spud_ai::evidence_v2::EvidenceVersion::from_number(i64::from(n))),
        };
        let report = spudd::review_export::export_review_cases(&self.state, &self.site, &out, &options).unwrap();
        (report, serde_json::from_slice(&fs::read(out).unwrap()).unwrap())
    }
}

/// The seed item's message of a version 2 request, opened.
fn seed(request: &serde_json::Value) -> serde_json::Value {
    serde_json::from_str(request["evidence"]["items"][0]["message"].as_str().unwrap()).unwrap()
}

/// A document with its `history_context` message left out: that layer is read as it is now, so
/// it changes as earlier cases end and are answered.
fn masked(doc: &serde_json::Value) -> serde_json::Value {
    let mut doc = doc.clone();
    for item in doc["items"].as_array_mut().unwrap() {
        if item["kind"] == "history_context" {
            item["message"] = "-".into();
        }
    }
    doc
}

/// Every string of `value` outside members named `untrusted`.
fn outside_untrusted(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(items) => items.iter().for_each(|v| outside_untrusted(v, out)),
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                if k != "untrusted" {
                    outside_untrusted(v, out);
                }
            }
        }
        _ => {}
    }
}

/// Nothing written on the watched machine is outside `untrusted` in any item of the document,
/// and the document's machine and not_shown hold only the site's words and codes.
fn no_free_text_outside_untrusted(request: &serde_json::Value, words: &[&str]) {
    let mut strings = Vec::new();
    for item in request["evidence"]["items"].as_array().unwrap() {
        let message: serde_json::Value = serde_json::from_str(item["message"].as_str().unwrap()).unwrap();
        outside_untrusted(&message, &mut strings);
        for key in ["event_id", "device_id", "time", "severity", "kind"] {
            strings.push(item[key].as_str().unwrap().to_owned());
        }
    }
    outside_untrusted(&request["evidence"]["machine"], &mut strings);
    outside_untrusted(&request["evidence"]["not_shown"], &mut strings);
    for word in words {
        assert!(!strings.iter().any(|s| s.contains(word)), "{word} outside untrusted: {strings:?}");
    }
}

fn not_shown(request: &serde_json::Value) -> Vec<(String, String)> {
    request["evidence"]["not_shown"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["layer"].as_str().unwrap().to_owned(), n["why"].as_str().unwrap().to_owned()))
        .collect()
}

const V2: &str = "verdict_version = 2\nevidence_version = 2\n";

// -------------------------------------------------------------------------------- the tests

#[test]
fn logins_sessions_and_sudo_show_their_facts_in_the_right_members_and_the_export_shows_the_same() {
    let records = [
        journal(1, "sshd", ACCEPTED),
        journal(2, "sshd", FAILED),
        journal(3, "sshd", SESSION),
        journal(4, "sudo", SUDO_PASSWORD),
        journal(5, "sudo", SUDO_QUOTES),
    ];
    let rig = rig(&records, V2, Model { cite_context: true, ..Model::default() });
    let mut live = rig.open();
    // Exported before the cases are asked (they wait as would-be cases): the same stores.
    let (report, exported) = rig.export("v2.json", Some(2), 26);
    assert_eq!(report.selected, 5, "{}", report.line());
    let (_, exported_v1) = rig.export("v1.json", Some(1), 26);
    rig.review(&mut live, 26, 8);
    let requests = rig.model.requests();
    assert_eq!(requests.len(), 5, "each case asked once");
    let raw = rig.model.raw();
    for secret in ["hunter2", "topsecretvalue", "P@ss", "w0rd"] {
        assert!(!raw.contains(secret), "{secret} reached the request");
    }
    let by_kind = |pick: &dyn Fn(&serde_json::Value) -> bool| -> serde_json::Value {
        requests.iter().find(|r| pick(&seed(r))).cloned().unwrap_or_else(|| panic!("no such request"))
    };
    for request in &requests {
        assert_eq!(request["schema"], "spudguard.offline-review.v2");
        assert!(request.get("response_format").is_none(), "the transport attaches the schema");
        let doc = &request["evidence"];
        assert_eq!(doc["evidence_version"], 2);
        assert_eq!(doc["machine"], serde_json::json!({"containment_eligible":false,"name":"host1","protected":false,"role":"server"}));
        let items = doc["items"].as_array().unwrap();
        assert_eq!(items[0]["device_id"], "asset-002");
        assert_eq!(items.last().unwrap()["kind"], "rules_context", "{doc}");
        // Around it in time: shown, from the deciding step's rows of the same machine. A site
        // without a network sensor or a flow input: the network is not available, as before.
        // A case of one record has no members.
        let named = not_shown(request);
        assert!(named.contains(&("network_context".to_owned(), "not_available".to_owned())), "{named:?}");
        assert!(!named.iter().any(|(l, _)| l.starts_with("nearby_context")), "{named:?}");
        assert_eq!(item(doc, "nearby_context").unwrap()["window"], "-15m..+0s", "{doc}");
        assert!(!named.iter().any(|(l, _)| l == "case_members"), "{named:?}");
        assert!(item(doc, "case_members").is_none(), "one record, no members");
        no_free_text_outside_untrusted(request, &["user1", "/srv/example", "mysql", "/usr/bin", "pts/", "admin", "Accepted", "COMMAND"]);
        // The line never carries the syslog header (time, host, program, process id).
        if let Some(line) = seed(request)["untrusted"]["line"].as_str() {
            assert!(!line.contains("host1") && !line.starts_with("Nov") && !line.contains("sshd["), "{line}");
        }
        // The same document as the export wrote for this case.
        let case = exported["cases"].as_array().unwrap().iter().find(|c| c["seed"] == items[0]["event_id"]).unwrap();
        // `history_context` is as of when it is read: the model's answers to earlier cases come in
        // between the export and the later requests.
        assert_eq!(masked(&case["evidence"]), masked(doc), "the export holds what live review sends");
        let v1 = exported_v1["cases"].as_array().unwrap().iter().find(|c| c["seed"] == items[0]["event_id"]).unwrap();
        assert!(v1["evidence"]["events"].is_array() && v1["evidence"].get("evidence_version").is_none(), "version 1 shape");
    }
    assert_eq!(exported["options"]["evidence_version"], 2);
    // What the gate (and the HTTP path, built the same way) makes of each request: the system
    // line, the seed beside the shown request, and the context items in a third message, within
    // the model's budget by the crate's own estimate.
    let guard = spud_ai::budget::PromptGuard::new(&spud_ai::budget::CHAR_ESTIMATE, spud_ai::budget::TokenBudget::default());
    for raw in rig.model.sent.lock().unwrap().iter() {
        let text = String::from_utf8(raw.clone()).unwrap();
        let request: serde_json::Value = serde_json::from_str(&text).unwrap();
        let seed_id = request["evidence"]["items"][0]["event_id"].as_str().unwrap();
        let messages = spud_ai::evidence_v2::review_messages_for(&text, seed_id).unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].content, spud_ai::evidence_v2::GATE_SYSTEM_EV2);
        let size = guard.check(&messages).unwrap();
        let spare = guard.prompt_tokens_available() - size.tokens;
        assert!(spare >= spud_ai::evidence_v2::MIN_SPARE_TOKENS);
        let kind = request["evidence"]["items"][0]["kind"].as_str().unwrap();
        let document = spud_proto::canonical::to_string(&spud_proto::strict::parse(serde_json::to_string(&request["evidence"]).unwrap().as_bytes(), &Limits::EVENT).unwrap());
        eprintln!(
            "EXAMPLE {kind}: document {} characters; prompt {} characters, about {} tokens ({spare} to spare)\n{document}",
            document.len(),
            size.total_chars,
            size.tokens,
        );
    }

    // An accepted SSH login.
    let accepted = by_kind(&|s| s["what"]["outcome"] == "accepted");
    let s = seed(&accepted);
    assert_eq!(accepted["evidence"]["items"][0]["kind"], "login");
    assert_eq!(s["what"]["method"], "publickey");
    assert_eq!(s["what"]["source_address"], "192.0.2.10");
    assert_eq!(s["what"]["address_outside"], false, "inside the site's own networks");
    assert_eq!(s["what"]["source"], "journal");
    assert_eq!(s["what"]["writer_verified"], true);
    assert_eq!(s["untrusted"]["account"], "user1");
    assert_eq!(s["untrusted"]["line"], ACCEPTED);
    assert_eq!(s["rule"]["id"], "5715");
    assert_eq!(s["rule"]["says"], "Someone logged in successfully over SSH.");
    let rules: serde_json::Value =
        serde_json::from_str(accepted["evidence"]["items"].as_array().unwrap().last().unwrap()["message"].as_str().unwrap()).unwrap();
    assert_eq!(rules["first_appearance"], true, "{rules}");
    assert_eq!(rules["closing"], "stays_open");
    assert!(rules["never_close"].as_array().unwrap().contains(&"first_appearance".into()), "{rules}");
    assert!(rules["actions"].is_string());

    // A failed login whose account is not an account name: neither the account nor the line
    // shows it.
    let failed = by_kind(&|s| s["what"]["outcome"] == "invalid_user");
    let s = seed(&failed);
    assert_eq!(s["what"]["method"], "password");
    assert_eq!(s["what"]["source_address"], "198.51.100.7");
    assert_eq!(s["what"]["address_outside"], true);
    assert_eq!(s["untrusted"]["account"], "(not an account name, 10 characters)");
    assert_eq!(
        s["untrusted"]["line"],
        "Failed password for invalid user (not an account name, 10 characters) from 198.51.100.7 port 4022 ssh2"
    );

    // A session line.
    let session = by_kind(&|s| s["what"]["outcome"] == "session_opened");
    let s = seed(&session);
    assert_eq!(session["evidence"]["items"][0]["kind"], "login");
    assert_eq!(s["untrusted"]["account"], "user1");
    assert_eq!(s["untrusted"]["line"], SESSION);

    // A sudo command with a password flag: the pattern policy removed the value, in the
    // command and in the line.
    let sudo = by_kind(&|s| s["untrusted"]["command"].as_str().is_some_and(|c| c.contains("mysql")));
    let s = seed(&sudo);
    assert_eq!(sudo["evidence"]["items"][0]["kind"], "privilege_change");
    assert_eq!(s["what"], serde_json::json!({"outcome":"command_run","parts_removed":1,"program":"sudo","source":"journal","writer_verified":true}));
    assert_eq!(s["untrusted"]["command"], "/usr/bin/mysql -u admin --password=[REDACTED] db1");
    assert_eq!(s["untrusted"]["account"], "user1");
    assert_eq!(s["untrusted"]["run_as"], "root");
    assert_eq!(s["untrusted"]["cwd"], "/srv/example/work");
    assert_eq!(s["untrusted"]["tty"], "pts/0");
    assert_eq!(
        s["untrusted"]["line"],
        "user1 : TTY=pts/0 ; PWD=/srv/example/work ; USER=root ; COMMAND=/usr/bin/mysql -u admin --password=[REDACTED] db1"
    );

    // A sudo command with quotes: the strict policy.
    let quoted = by_kind(&|s| s["untrusted"]["command"].as_str().is_some_and(|c| c.starts_with("/usr/bin/sh")));
    let s = seed(&quoted);
    assert_eq!(s["untrusted"]["command"], "/usr/bin/sh -c [REDACTED:code] [REDACTED]");
    assert!(s["what"]["parts_removed"].as_u64().unwrap() >= 1);
    assert!(s["untrusted"]["line"].as_str().unwrap().ends_with("COMMAND=/usr/bin/sh -c [REDACTED:code] [REDACTED]"));

    // The last record's case: the four cases before it on the machine, oldest first, each read
    // from its own record (codes outside `untrusted`, the account inside it, a password-like
    // account replaced), and the two logins before it with their sources.
    let nearby = item(&quoted["evidence"], "nearby_context").unwrap();
    let others = nearby["other_cases"].as_array().unwrap();
    assert_eq!(others.len(), 4, "{nearby}");
    assert_eq!(others[0]["at"], "-4s", "{nearby}");
    assert_eq!(others[0]["what"], serde_json::json!({"address_outside":false,"method":"publickey","outcome":"accepted","source_address":"192.0.2.10"}));
    assert_eq!(others[0]["untrusted"]["account"], "user1");
    assert_eq!(others[1]["what"]["outcome"], "invalid_user");
    assert_eq!(others[1]["untrusted"]["account"], "(not an account name, 10 characters)");
    assert_eq!(others[3]["what"], serde_json::json!({"outcome":"command_run","program":"sudo"}));
    assert_eq!(nearby["logins"]["accepted"], 1, "{nearby}");
    assert_eq!(nearby["logins"]["failed"], 1, "{nearby}");
    assert_eq!(nearby["logins"]["sources"], serde_json::json!(["192.0.2.10", "198.51.100.7"]), "{nearby}");
    // The first record's case has nothing before it.
    let first = item(&accepted["evidence"], "nearby_context").unwrap();
    assert_eq!(first, serde_json::json!({"window":"-15m..+0s","logins":{"accepted":0,"failed":0,"sources":[]}}));

    // Each review's provenance: the evidence version, the document's fingerprint, the items,
    // the case's own ids and the dropped layers; the row keeps the evidence version.
    let db = rig.queue();
    let versions: Vec<(Option<i64>, Option<i64>)> = db
        .prepare("SELECT version,evidence_version FROM manager_reviews ORDER BY asked_at")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(versions, vec![(Some(2), Some(2)); 5]);
    let health = live.health(at(400)).unwrap();
    let review = &health["review"];
    assert_eq!(review["evidence_version"], serde_json::json!({"asked": 2, "now": 2}), "{review}");
    assert_eq!(review["today"]["asked_in_evidence_version"], serde_json::json!({"1": 0, "2": 5}));
    live.close(at(400)).unwrap();
}

#[test]
fn a_review_keeps_its_provenance_and_cites_its_own_ids() {
    let rig = rig(&[journal(1, "sshd", ACCEPTED)], V2, Model { cite_context: true, ..Model::default() });
    let mut live = rig.open();
    rig.review(&mut live, 26, 2);
    let request = &rig.model.requests()[0];
    let seed_id = request["evidence"]["items"][0]["event_id"].as_str().unwrap().to_owned();
    // A would-be case: its review result is kept by the decision export, not the queue; the
    // review row says what it was asked in.
    let db = rig.queue();
    let row: (String, Option<i64>) =
        db.query_row("SELECT outcome,evidence_version FROM manager_reviews WHERE case_id=?1", [&seed_id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(row, ("verdict".to_owned(), Some(2)));
    live.close(at(200)).unwrap();
}

#[test]
fn a_case_made_before_the_record_number_existed_shows_no_text_and_says_so() {
    let rig = rig(&[journal(1, "sshd", ACCEPTED)], V2, Model::default());
    let mut live = rig.open();
    // As a row an older build wrote: no number of the record that names the case.
    let conn = spud_store::rusqlite::Connection::open(rig.state.join("shadow-queue.sqlite")).unwrap();
    assert_eq!(conn.execute("UPDATE manager_review_would_be SET named=NULL, record=NULL", []).unwrap(), 1);
    drop(conn);
    rig.review(&mut live, 26, 2);
    let request = &rig.model.requests()[0];
    let s = seed(request);
    assert_eq!(request["evidence"]["items"][0]["kind"], "login");
    assert_eq!(s["what"]["outcome"], "accepted", "from the rule alone");
    assert_eq!(s["what"]["source_address"], "192.0.2.10", "the address the case itself names");
    assert!(s.get("untrusted").is_none(), "{s}");
    assert!(not_shown(request).contains(&("line".to_owned(), "not_kept".to_owned())), "{:?}", not_shown(request));
    live.close(at(200)).unwrap();
}

#[test]
fn a_kind_not_built_yet_is_not_asked_costs_nothing_and_is_counted() {
    // A case from the alert file (the old system's alert) and a promiscuous-mode record seen
    // without its system call (it says nothing of success, which a program start needs).
    let promiscuous: Value = spud_proto::strict::parse(FIXTURE.lines().nth(11).unwrap().as_bytes(), &Limits::EVENT).unwrap();
    let rig = rig(&[promiscuous], V2, Model::default());
    let line = serde_json::json!({"timestamp":NOW,"agent":{"id":"123","name":"example.test"},
        "rule":{"id":"100601","level":9,"description":"Synthetic signal"},"data":{}});
    fs::write(&rig.source, format!("{line}\n")).unwrap();
    let mut live = rig.open();
    let (report, _) = rig.export("not-built.json", Some(2), 26);
    assert!(report.skipped.get("kind_not_built").copied().unwrap_or(0) >= 1, "{}", report.line());
    let sensor = &report.split.as_ref().unwrap().sensor_born;
    assert_eq!((sensor.candidates, sensor.skipped.get("kind_not_built")), (1, Some(&1)), "{}", report.line());
    assert!(report.line().contains("\"kind_not_built\""), "the export names it: {}", report.line());
    rig.review(&mut live, 26, 3);
    assert!(rig.model.requests().is_empty(), "never asked");
    let health = live.health(at(200)).unwrap();
    let review = &health["review"];
    let not_built = review["counts"]["evidence_kind_not_built"].as_u64().unwrap();
    assert!(not_built >= 1, "{review}");
    assert_eq!(review["today"]["not_asked"]["evidence_refused"]["kind_not_built"].as_u64().unwrap(), not_built);
    assert_eq!(review["calls_last_hour"], 0, "no place in the budget");
    assert_eq!(review["failures_in_a_row"], 0, "not a failure");
    // The alert-file case ended as without a model, with the reason.
    let db = rig.queue();
    let reason: String = db
        .query_row("SELECT json_extract(result,'$.reason') FROM events WHERE state='incomplete' LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(reason, "evidence_refused:kind_not_built");
    live.close(at(200)).unwrap();
    // The brief says so.
    let day = (NOW + 200).div_euclid(86_400);
    let mut out = Vec::new();
    spudd::daily_brief::run(&rig.state, &rig.site, Some(&spudd::brief_days::date(day)), spudd::daily_brief::Form::Text, None, ((day + 2) * 86_400) as f64, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("cases of a kind it does not show yet were not asked."), "{text}");
}

#[test]
fn the_day_s_fallback_to_verdict_version_1_also_falls_back_to_evidence_version_1() {
    let records: Vec<Value> = (1..=4).map(|n| journal(n, "sshd", &ACCEPTED.replace("50022", &format!("5002{n}")))).collect();
    let rig = rig(&records, V2, Model { refuse_v2: true, ..Model::default() });
    let mut live = rig.open();
    rig.review(&mut live, 26, 6);
    let requests = rig.model.requests();
    assert_eq!(requests.len(), 4);
    let shown: Vec<i64> = rig
        .model
        .sent
        .lock()
        .unwrap()
        .iter()
        .map(|r| spud_ai::evidence_v2::request_evidence_version(r).unwrap().number())
        .collect();
    assert_eq!(shown, [2, 2, 2, 1], "three refusals, then version 1 evidence in version 1");
    assert_eq!(requests[3]["schema"], "spudguard.offline-review.v1");
    let db = rig.queue();
    let rows: Vec<(Option<i64>, Option<i64>)> = db
        .prepare("SELECT version,evidence_version FROM manager_reviews ORDER BY asked_at")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows, [(Some(2), Some(2)), (Some(2), Some(2)), (Some(2), Some(2)), (Some(1), Some(1))]);
    let review = live.health(at(300)).unwrap()["review"].clone();
    assert_eq!(review["evidence_version"], serde_json::json!({"asked": 2, "now": 1}));
    live.close(at(300)).unwrap();
}

#[test]
fn version_1_requests_stay_byte_for_byte_with_the_key_absent_or_one() {
    let mut sent = Vec::new();
    for review in ["verdict_version = 2\n", "verdict_version = 2\nevidence_version = 1\n"] {
        let rig = rig(&[journal(1, "sshd", ACCEPTED)], review, Model::default());
        let mut live = rig.open();
        rig.review(&mut live, 26, 2);
        let raw = rig.model.sent.lock().unwrap()[0].clone();
        assert_eq!(spud_ai::evidence_v2::request_evidence_version(&raw).unwrap().number(), 1);
        sent.push(raw);
        live.close(at(200)).unwrap();
    }
    assert_eq!(sent[0], sent[1]);
}

/// The instruction version (round 7 of 2026-11-29, default off): `[review] instruction_version`
/// absent or 1 leaves the second line's request byte for byte as before (pinned against the
/// library's version-1 request builder, `review_request_ev2`, unchanged); 2 names the version in the
/// request and carries its text (the provenance's `request_sha256` pins those bytes).
#[test]
fn the_instruction_version_absent_or_one_keeps_the_request_byte_for_byte_and_two_names_itself() {
    use spud_ai::evidence_v2::{InstructionVersion, request_instruction_version};
    let mut sent = Vec::new();
    for review in [V2.to_owned(), format!("{V2}instruction_version = 1\n"), format!("{V2}instruction_version = 2\n")] {
        let rig = rig(&[journal(1, "sshd", ACCEPTED)], &review, Model::default());
        let mut live = rig.open();
        rig.review(&mut live, 26, 2);
        sent.push(rig.model.sent.lock().unwrap()[0].clone());
        live.close(at(200)).unwrap();
    }
    assert_eq!(sent[0], sent[1], "absent and 1: the same bytes");
    assert_eq!(request_instruction_version(&sent[0]).unwrap(), InstructionVersion::V1);
    assert!(!String::from_utf8_lossy(&sent[0]).contains("instruction_version"), "version 1 names no version");
    let v1: serde_json::Value = serde_json::from_slice(&sent[0]).unwrap();
    assert_eq!(v1["instruction"], spud_ai::evidence_v2::REVIEW_INSTRUCTION_EV2, "version 1's own text");
    // Exactly the request the library's version-1 builder, unchanged since before, makes of the
    // document sent.
    let doc = spud_ai::evidence_v2::EvidenceV2::from_slice(serde_json::to_string(&v1["evidence"]).unwrap().as_bytes()).unwrap();
    assert_eq!(sent[0], spud_proto::canonical::to_vec(&spud_ai::evidence_v2::review_request_ev2(&doc)), "version 1 byte for byte");
    assert_ne!(sent[2], sent[0]);
    assert_eq!(request_instruction_version(&sent[2]).unwrap(), InstructionVersion::V2);
    let v2: serde_json::Value = serde_json::from_slice(&sent[2]).unwrap();
    assert_eq!((v2["instruction_version"].as_i64(), v2["instruction"].as_str()), (Some(2), Some(InstructionVersion::V2.text())));
    assert_eq!(v2["evidence"], v1["evidence"], "the same document, fitted to the same budget");
}

/// The twelve sudo runs an hour apart, then the case, reviewed and two days of upkeep: every
/// request the second line was sent (in order) and the case's exported document as canonical
/// text. Earlier cases of the kind ended as would-closes, so the history carries them.
fn history_scenario(review: &str) -> (Vec<Vec<u8>>, String) {
    let start = NOW - 13 * 3600;
    let mut records: Vec<Value> = (0..12).map(|k| journal_at(k + 1, "sudo", BUILD, start + k * 3600)).collect();
    let case = NOW - 60;
    records.push(journal_at(13, "sudo", BUILD, case));
    let rig = rig(&records, review, Model { expected: true, ..Model::default() });
    let mut live = rig.open();
    let t = rig.review(&mut live, 26, 14);
    for d in [1, 2] {
        live.upkeep(at(t + d * DAY + 100)).unwrap();
    }
    live.close(at(t + 2 * DAY + 300)).unwrap();
    let sent = rig.model.sent.lock().unwrap().clone();
    let file = rig.export_all("history.json", t + 2 * DAY + 300);
    let doc = spud_proto::canonical::to_string(
        &spud_proto::strict::parse(serde_json::to_string(&case_at(&file, case)).unwrap().as_bytes(), &Limits::EVENT).unwrap(),
    );
    (sent, doc)
}

/// Each request's `history_context` as (same_kind_here, stayed_open), where it has one.
fn history_counts(sent: &[Vec<u8>]) -> Vec<(u64, u64)> {
    sent.iter()
        .filter_map(|r| {
            let v: serde_json::Value = serde_json::from_slice(r).unwrap();
            let item = v["evidence"]["items"].as_array().unwrap().iter().find(|i| i["kind"] == "history_context")?.clone();
            let h: serde_json::Value = serde_json::from_str(item["message"].as_str().unwrap()).unwrap();
            Some((h["same_kind_here"].as_u64().unwrap(), h["stayed_open"].as_u64().unwrap()))
        })
        .collect()
}

/// K1 (2026-11-29): with `instruction_version` absent or 1, requests whose history carries
/// would-close endings are the bytes the code before M8 made. The expected digests were taken by
/// running this same scenario on the tree of `c9595345^` (8909247f), twice, with the same result:
/// 13 requests, 11 of them with `stayed_open` below `same_kind_here`; the SHA-256 of the requests
/// joined by line feeds, and of the case's exported document.
#[test]
fn version_1_requests_with_would_close_history_are_the_bytes_made_before_m8() {
    const REQUESTS_SHA256: &str = "a6147060b589830f6eaff17b13aab3f9146c846d77b667770bfcf782baf005dc";
    const DOCUMENT_SHA256: &str = "5928007531eda831b6becdb19a995f51b54a32f7a91b562228880f45277caba5";
    for review in [V2.to_owned(), format!("{V2}instruction_version = 1\n")] {
        let (sent, doc) = history_scenario(&review);
        let gaps = history_counts(&sent).iter().filter(|(same, open)| open < same).count();
        assert_eq!((sent.len(), gaps), (13, 11), "{review}");
        assert_eq!(spud_proto::digest::sha256_hex(&sent.join(&b'\n')).as_str(), REQUESTS_SHA256, "{review}");
        assert_eq!(spud_proto::digest::sha256_hex(doc.as_bytes()).as_str(), DOCUMENT_SHA256, "{review}");
    }
    // Version 2: the same cases, each would-close ending counted as stayed open (M8, K2).
    let (sent, doc) = history_scenario(&format!("{V2}instruction_version = 2\n"));
    let counts = history_counts(&sent);
    assert_eq!(counts.len(), 13);
    assert!(counts.iter().all(|(same, open)| same == open), "{counts:?}");
    assert!(counts.iter().any(|(same, _)| *same > 0));
    assert!(doc.contains(r#"\"same_kind_here\":11,\"stayed_open\":11"#), "{doc}");
}

/// `[review] instruction_version`: 1 or 2, and 2 only with evidence version 2.
#[test]
fn the_site_file_refuses_an_instruction_version_it_does_not_know_or_without_evidence_version_2() {
    let base = spudd::site::testing::EXAMPLE_TOML;
    for (review, code) in [
        ("verdict_version = 2\nevidence_version = 2\ninstruction_version = 3\n", "review.instruction_version: out_of_range"),
        ("verdict_version = 2\nevidence_version = 2\ninstruction_version = 0\n", "review.instruction_version: out_of_range"),
        ("verdict_version = 2\ninstruction_version = 2\n", "review.instruction_version: needs_evidence_version_2"),
    ] {
        let error = SiteConfig::from_toml_str(&format!("{base}\n[review]\n{review}")).unwrap_err();
        assert!(format!("{error:?}").contains(code), "{error:?}");
    }
    for review in ["instruction_version = 1\n", "verdict_version = 2\nevidence_version = 2\ninstruction_version = 2\n"] {
        assert!(SiteConfig::from_toml_str(&format!("{base}\n[review]\n{review}")).is_ok(), "{review}");
    }
}

#[test]
fn the_site_file_refuses_evidence_version_2_without_verdict_version_2_and_an_unknown_role() {
    let base = spudd::site::testing::EXAMPLE_TOML;
    for (review, code) in [
        ("evidence_version = 2\n", "review.evidence_version: needs_verdict_version_2"),
        ("verdict_version = 1\nevidence_version = 2\n", "review.evidence_version: needs_verdict_version_2"),
        ("verdict_version = 2\nevidence_version = 3\n", "review.evidence_version: out_of_range"),
    ] {
        let error = SiteConfig::from_toml_str(&format!("{base}\n[review]\n{review}")).unwrap_err();
        assert!(format!("{error:?}").contains(code), "{error:?}");
    }
    assert!(SiteConfig::from_toml_str(&format!("{base}\n[review]\nverdict_version = 2\nevidence_version = 2\n")).is_ok());
    let device = |role: &str| {
        format!(
            "{base}\n[feeds.agents]\npath=\"/srv/example/export.jsonl\"\nack=\"/srv/example/ack/consumer-ack.json\"\n\
             [feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\nrole=\"{role}\"\n"
        )
    };
    for role in ["workstation", "server", "guest", "hypervisor", "storage", "gateway", "manager"] {
        assert!(SiteConfig::from_toml_str(&device(role)).is_ok(), "{role}");
    }
    let error = SiteConfig::from_toml_str(&device("printer")).unwrap_err();
    assert!(format!("{error:?}").contains("feed_agents_device_role"), "{error:?}");
}

/// A state an older build wrote: `manager_case_facts` without `record`, `manager_reviews` without
/// `evidence_version`, `manager_review_would_be` without `named`. The upgrade rehearsal passes on
/// it, and this build adds the columns in place, keeps the old rows, and reads an old row's
/// missing number as "not kept".
#[test]
fn an_upgrade_rehearsal_from_the_previous_schema_passes_and_the_columns_are_added() {
    let rig = rig(&[journal(1, "sshd", ACCEPTED)], V2, Model::default());
    let live = rig.open();
    live.close(at(30)).unwrap();
    let conn = spud_store::rusqlite::Connection::open(rig.state.join("shadow-queue.sqlite")).unwrap();
    conn.execute_batch(
        "ALTER TABLE manager_case_facts RENAME TO new_case_facts;\
         CREATE TABLE manager_case_facts(case_id TEXT PRIMARY KEY, facts TEXT NOT NULL, at REAL NOT NULL);\
         INSERT INTO manager_case_facts(case_id,facts,at) SELECT case_id,facts,at FROM new_case_facts;\
         INSERT INTO manager_case_facts(case_id,facts,at) VALUES('evt-old','{}',1);\
         DROP TABLE new_case_facts;\
         CREATE INDEX manager_case_facts_at ON manager_case_facts(at);\
         ALTER TABLE manager_reviews DROP COLUMN evidence_version;\
         ALTER TABLE manager_review_would_be RENAME TO new_would_be;\
         CREATE TABLE manager_review_would_be(case_id TEXT PRIMARY KEY, record INTEGER, level INTEGER NOT NULL, \
         at REAL NOT NULL, observed REAL NOT NULL, body TEXT NOT NULL, facts TEXT NOT NULL);\
         INSERT INTO manager_review_would_be SELECT case_id,record,level,at,observed,body,facts FROM new_would_be;\
         DROP TABLE new_would_be;\
         CREATE INDEX manager_review_would_be_at ON manager_review_would_be(at);",
    )
    .unwrap();
    let columns = |table: &str| -> Vec<String> {
        let mut statement = conn.prepare("SELECT name FROM pragma_table_info(?1)").unwrap();
        statement.query_map([table], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    assert!(!columns("manager_case_facts").contains(&"record".to_owned()));
    let would_be: i64 = conn.query_row("SELECT count(*) FROM manager_review_would_be", [], |r| r.get(0)).unwrap();
    assert_eq!(would_be, 1, "the case still waits, as an older build kept it");
    // The rehearsal opens a copy with this build.
    let scratch = private_dir(&rig.dir.path().join("scratch"));
    let rehearsal = spudd::rehearse::rehearse_upgrade(&rig.state, &rig.site, &scratch, 2, NOW + 40);
    assert_eq!(rehearsal.status, "ok", "{:?}", rehearsal.reason);
    assert!(!columns("manager_case_facts").contains(&"record".to_owned()), "the rehearsal changed only its copy");
    // This build on the state itself: the columns are added and the old rows kept.
    let mut live = rig.open();
    for (table, column) in [("manager_case_facts", "record"), ("manager_reviews", "evidence_version"), ("manager_review_would_be", "named")] {
        assert!(columns(table).contains(&column.to_owned()), "{table}.{column}");
    }
    let old: Option<i64> = conn.query_row("SELECT record FROM manager_case_facts WHERE case_id='evt-old'", [], |r| r.get(0)).unwrap();
    assert_eq!(old, None);
    // The would-be case an older build kept is asked; its record (not folded) still names it.
    rig.review(&mut live, 50, 2);
    let request = &rig.model.requests()[0];
    assert_eq!(seed(request)["untrusted"]["line"], ACCEPTED);
    live.close(at(200)).unwrap();
}

// ------------------------------------------------- export of cases from our own sensors

/// A login the example site's integration binding makes routine on its manager (agent 000).
const ROUTINE: &str = "Accepted publickey for svc-sync-a from 192.0.2.10 port 22 ssh2";

/// Names, modes and contents of everything under `root`, as one digest.
fn tree_digest(root: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    let mut all = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut entries = Vec::new();
    while let Some(here) = stack.pop() {
        for entry in fs::read_dir(&here).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                stack.push(path.clone());
            }
            let bytes = if meta.is_dir() { Vec::new() } else { fs::read(&path).unwrap() };
            entries.push((path.strip_prefix(root).unwrap().to_string_lossy().into_owned(), meta.mode(), bytes));
        }
    }
    entries.sort();
    for (name, mode, bytes) in entries {
        all.extend_from_slice(format!("{name}\0{mode:o}\0{}\0", bytes.len()).as_bytes());
        all.extend_from_slice(&bytes);
    }
    spud_proto::digest::sha256_hex(&all).as_str().to_owned()
}

/// `(record, outcome)` of every decision row.
fn decisions(state: &Path) -> Vec<(i64, String)> {
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join("agent-evidence.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    db.prepare("SELECT record,outcome FROM agent_decisions ORDER BY record")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn would_be_rows(rig: &Rig) -> i64 {
    let db = rig.queue();
    let table: i64 =
        db.query_row("SELECT count(*) FROM sqlite_master WHERE name='manager_review_would_be'", [], |r| r.get(0)).unwrap();
    if table == 0 {
        return 0;
    }
    db.query_row("SELECT count(*) FROM manager_review_would_be", [], |r| r.get(0)).unwrap()
}

fn exported(file: &serde_json::Value) -> &Vec<serde_json::Value> {
    file["cases"].as_array().unwrap()
}

/// A manager in `shadow` with review off keeps no would-be case: its cases are exported from the
/// decision rows, with the documents live review sends for the same cases.
#[test]
fn sensor_cases_are_exported_from_their_decision_rows_with_the_documents_live_review_sends() {
    let fim: Value = spud_proto::strict::parse(FIXTURE.lines().nth(12).unwrap().as_bytes(), &Limits::EVENT).unwrap();
    let records = [journal(1, "sshd", ACCEPTED), journal(2, "sudo", SUDO_PASSWORD), fim, journal(4, "sshd", ROUTINE)];

    // The device is the machine the example site's integration binding names.
    let named = |model| rig_named(&records, V2, model, false, ("000", "manager.example.test"));
    // The same records with a reviewer: the cases wait as would-be cases and are asked.
    let reviewed = named(Model::default());
    let mut live = reviewed.open();
    assert_eq!(would_be_rows(&reviewed), 3, "login, sudo and the file change wait");
    reviewed.review(&mut live, 26, 6);
    let requests = reviewed.model.requests();
    assert_eq!(requests.len(), 3, "the file change is asked too");
    live.close(at(300)).unwrap();

    // Review off: nothing is kept for a reviewer.
    let quiet = named(Model::default());
    let live = quiet.open_without_review(26);
    live.close(at(27)).unwrap();
    assert_eq!(would_be_rows(&quiet), 0);
    let outcomes = decisions(&quiet.state);
    let routine: Vec<i64> = outcomes.iter().filter(|(_, o)| o == "routine").map(|(r, _)| *r).collect();
    assert_eq!(routine.len(), 1, "{outcomes:?}");
    assert_eq!(outcomes.iter().filter(|(_, o)| o == "would_be_case").count(), 3, "{outcomes:?}");

    let before = tree_digest(&quiet.state);
    let (report, file) = quiet.export("sensor.json", Some(2), 26);
    assert_eq!(tree_digest(&quiet.state), before, "the state directory is untouched");
    let line = report.line();
    eprintln!("EXAMPLE LINE {line}");
    assert_eq!(report.selected, 3, "{line}");
    let split = report.split.as_ref().unwrap();
    assert_eq!(split.sensor_born.candidates, 3, "{line}");
    assert_eq!(split.sensor_born.selected, 3, "{line}");
    assert_eq!(split.sensor_born.skipped.get("kind_not_built"), None, "{line}");
    assert_eq!(split.imported.candidates, 0, "{line}");
    assert_eq!(file["counts"]["sensor_born"]["skipped"]["kind_not_built"], 0);
    assert_eq!(file["counts"]["sensor_born"]["selected"], 3);
    assert_eq!(file["options"]["per_shape"], 3);
    for private in ["manager.example", "user1", "192.0.2", "evt-", "/srv/example", "mysql"] {
        assert!(!line.contains(private), "{line}");
    }

    // Each exported document is the one live review sent for the same case.
    for case in exported(&file) {
        let seed = case["seed"].as_str().unwrap();
        let sent = requests.iter().find(|r| r["evidence"]["items"][0]["event_id"] == seed).unwrap_or_else(|| panic!("{seed}"));
        assert_eq!(case["evidence"], sent["evidence"], "the export holds what live review sends");
        let known = &case["known"];
        assert_eq!(known["stored"], "decision");
        let decided = &known["decided"];
        assert_eq!(decided["decision"], "would_make_case");
        assert_eq!(decided["mode"], "shadow");
        assert_eq!(decided["named_by"], "typed");
        assert_eq!(decided["records"], 1);
        assert!(decided["fold_role"].is_null(), "no folding in this manager");
        assert!(!routine.contains(&decided["record"].as_i64().unwrap()), "a routine match is no case");
    }

    // Version 1 is today's export: nothing of the new path in it.
    let (v1_report, v1) = quiet.export("sensor-v1.json", Some(1), 26);
    assert!(v1_report.split.is_none());
    let keys = |v: &serde_json::Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&v1["counts"]), ["candidates", "closed", "held_by_machine", "held_by_rule", "open", "selected", "skipped"]);
    assert_eq!(keys(&v1["options"]), ["days", "evidence_version", "max", "now", "per_machine", "per_rule", "since"]);
    assert!(!v1_report.line().contains("sensor_born"));
    assert_eq!(tree_digest(&quiet.state), before, "the state directory is untouched");
}

/// A case folded from several records is exported once, named by the record live review names
/// it by, with the document live review builds from its would-be row.
#[test]
fn a_folded_case_is_exported_once_named_as_live_review_names_it() {
    let records = [journal(1, "sshd", ACCEPTED), journal(2, "sshd", SESSION)];
    // With a reviewer: the episode is made after its hold, then waits as a would-be case.
    let reviewed = rig_folding(&records, V2, Model::default(), true);
    let mut live = reviewed.open();
    live.poll(at(400)).unwrap();
    live.close(at(401)).unwrap();
    assert_eq!(would_be_rows(&reviewed), 1, "one case of two records");
    let quiet = rig_folding(&records, V2, Model::default(), true);
    let live = quiet.open_without_review(400);
    live.close(at(401)).unwrap();
    assert_eq!(would_be_rows(&quiet), 0);

    let (report, file) = quiet.export("folded.json", Some(2), 401);
    let line = report.line();
    let split = report.split.as_ref().unwrap();
    assert_eq!(split.folded_into_a_case, 1, "{line}");
    assert_eq!(split.sensor_born.candidates, 1, "{line}");
    assert_eq!(report.selected, 1, "{line}");
    let case = &exported(&file)[0];
    let decided = &case["known"]["decided"];
    assert_eq!(decided["fold_role"], "opened");
    assert_eq!(decided["fold_kind"], "login");
    assert_eq!(decided["records"], 2);
    assert_eq!(case["known"]["repeats"], 2);
    // Named by the accepted login, as the folding step names it.
    let seed: serde_json::Value = serde_json::from_str(case["evidence"]["items"][0]["message"].as_str().unwrap()).unwrap();
    assert_eq!(seed["what"]["outcome"], "accepted", "{seed}");

    // The same case from its would-be row (a reviewer was there): the same id and document.
    let (_, with_row) = reviewed.export("folded-row.json", Some(2), 401);
    let row_case = exported(&with_row).iter().find(|c| c["seed"] == case["seed"]).expect("the same case id");
    assert_eq!(row_case["evidence"], case["evidence"]);
    assert_eq!(row_case["known"]["stored"], "would_be");
    assert_eq!(row_case["known"]["decided"], *decided, "joined to its decision rows");
    assert_eq!(exported(&with_row).len(), 1, "exported once");
}

/// Repeats of one shape are held to `--per-shape`; a decision whose record is no longer kept is
/// counted, not exported.
#[test]
fn the_shape_share_holds_and_a_record_no_longer_kept_is_counted() {
    let records: Vec<Value> = (1..=5).map(|n| journal(n, "sshd", &ACCEPTED.replace("50022", &format!("5002{n}")))).collect();
    let quiet = rig(&records, V2, Model::default());
    let live = quiet.open_without_review(26);
    live.close(at(27)).unwrap();
    let (report, file) = quiet.export_shaped("shaped.json", Some(2), 26, 3);
    let split = report.split.as_ref().unwrap();
    assert_eq!(report.selected, 3, "{}", report.line());
    assert_eq!(split.held_by_shape, 2, "{}", report.line());
    assert_eq!(file["counts"]["held_by_shape"], 2);
    let (report, _) = quiet.export_shaped("unshaped.json", Some(2), 26, 10);
    assert_eq!(report.selected, 5, "{}", report.line());
    let error = {
        let out = quiet.dir.path().join("exports").join("zero.json");
        let options = spudd::review_export::ExportOptions {
            max: 50,
            days: 14,
            per_rule: 8,
            per_machine: 60,
            per_shape: 0,
            now: NOW + 26,
            evidence_version: None,
        };
        spudd::review_export::export_review_cases(&quiet.state, &quiet.site, &out, &options).unwrap_err()
    };
    assert_eq!(error.code(), "export_share_invalid");

    // The first record leaves every store.
    let conn = spud_store::rusqlite::Connection::open(quiet.state.join("agent-evidence.sqlite")).unwrap();
    assert_eq!(conn.execute("DELETE FROM agent_records WHERE id=(SELECT min(record) FROM agent_decisions)", []).unwrap(), 1);
    drop(conn);
    let (report, _) = quiet.export_shaped("gone.json", Some(2), 26, 10);
    let split = report.split.as_ref().unwrap();
    assert_eq!(split.sensor_born.skipped.get("record_not_kept"), Some(&1), "{}", report.line());
    assert_eq!(report.selected, 4);
    assert!(report.line().contains("\"record_not_kept\":1"), "{}", report.line());
}

// ------------------------------------------------- what is normal there (build slice 5)

/// [`journal`] observed at `secs` (unix seconds) instead of the test's own clock.
fn journal_at(n: i64, program: &str, message: &str, secs: i64) -> Value {
    let mut event: serde_json::Value = serde_json::from_str(&spud_proto::canonical::to_string(&journal(n, program, message))).unwrap();
    event["observed_ms"] = (secs * 1000).into();
    event["data"]["realtime_us"] = (secs * 1_000_000 + 1).into();
    spud_proto::strict::parse(event.to_string().as_bytes(), &Limits::EVENT).unwrap()
}

const BUILD: &str = "user1 : TTY=pts/0 ; PWD=/srv/build ; USER=root ; COMMAND=/usr/bin/apt-get update";
const DAY: i64 = 86_400;

impl Rig {
    /// Every case the export can find, in evidence version 2.
    fn export_all(&self, name: &str, now: i64) -> serde_json::Value {
        let out_dir = self.dir.path().join("exports");
        if !out_dir.exists() {
            private_dir(&out_dir);
        }
        let out = out_dir.join(name);
        let options = spudd::review_export::ExportOptions {
            max: 2000,
            days: 14,
            per_rule: 2000,
            per_machine: 2000,
            per_shape: 2000,
            now: NOW + now,
            evidence_version: Some(spud_ai::evidence_v2::EvidenceVersion::V2),
        };
        spudd::review_export::export_review_cases(&self.state, &self.site, &out, &options).unwrap();
        serde_json::from_slice(&fs::read(out).unwrap()).unwrap()
    }
    /// The manager opened at `from` and polled `polls` times, one second apart, with no reviewer.
    fn open_polling(&self, from: i64, polls: i64) -> Live<'static> {
        let options = LiveOptions {
            source: self.source.clone(),
            state: self.state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        let site: &'static SiteConfig = Box::leak(Box::new(self.site.clone()));
        let mut live = Live::open(options, site, site.collector_id(), at(from)).unwrap();
        for n in 0..polls {
            live.poll(at(from + n)).unwrap();
        }
        live
    }
    fn evidence(&self) -> spud_store::rusqlite::Connection {
        spud_store::rusqlite::Connection::open(self.state.join("agent-evidence.sqlite")).unwrap()
    }
}

/// The case document whose seed was observed at `secs`.
fn case_at(file: &serde_json::Value, secs: i64) -> serde_json::Value {
    let time = spud_ai::evidence_v2::iso_time(secs).unwrap();
    exported(file)
        .iter()
        .find(|c| c["evidence"]["items"][0]["time"] == time.as_str())
        .unwrap_or_else(|| panic!("no case at {time}"))["evidence"]
        .clone()
}

/// An item of a document, opened.
fn item(doc: &serde_json::Value, kind: &str) -> Option<serde_json::Value> {
    doc["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == kind)
        .map(|i| serde_json::from_str(i["message"].as_str().unwrap()).unwrap())
}

fn day(secs: i64) -> String {
    spud_ai::evidence_v2::iso_day(secs).unwrap()
}

/// Every document fits the gate's 4,096-token profile with at least 400 tokens to spare.
fn fits(doc: &serde_json::Value) -> (usize, usize) {
    let text = serde_json::to_string(doc).unwrap();
    let parsed = spud_ai::evidence_v2::EvidenceV2::from_slice(text.as_bytes()).unwrap();
    let guard = spud_ai::budget::PromptGuard::new(&spud_ai::budget::CHAR_ESTIMATE, spud_ai::budget::TokenBudget::default());
    let fitted = spud_ai::evidence_v2::fit(&parsed, &guard).unwrap();
    assert!(fitted.spare >= spud_ai::evidence_v2::MIN_SPARE_TOKENS, "{}", fitted.spare);
    assert!(fitted.dropped.is_empty(), "nothing left out: {:?}", fitted.dropped);
    (fitted.size.tokens, fitted.spare)
}

/// Thirty runs of the same sudo command over ten days at three hours of the day, then the case;
/// then a case of an account never seen there running the same command.
fn routine_records() -> (Vec<Value>, i64, i64, i64) {
    let start = NOW - 10 * DAY - (NOW - 10 * DAY).rem_euclid(DAY) + 7 * 3600 + 900;
    let mut records: Vec<Value> = (0..30).map(|k| journal_at(k + 1, "sudo", BUILD, start + k * 8 * 3600)).collect();
    let case = NOW - 100;
    records.push(journal_at(31, "sudo", BUILD, case));
    let stranger = NOW - 50;
    records.push(journal_at(32, "sudo", &BUILD.replace("user1", "user9"), stranger));
    (records, start, case, stranger)
}

#[test]
fn a_routine_sudo_shows_its_counts_without_the_case_and_a_new_account_shows_zero() {
    let (records, start, case, stranger) = routine_records();
    let rig = rig(&records, V2, Model::default());
    let mut live = rig.open();
    let file = rig.export_all("baseline.json", 26);
    assert_eq!(exported(&file).len(), 32);
    let doc = case_at(&file, case);
    let _ = fits(&doc);
    let b = item(&doc, "baseline_context").expect("shown");
    // The first run of sudo by an account fires the rule for a first time (5403), another
    // shape: the combination counts the twenty-nine runs of rule 5402 before the case.
    let first_doc = case_at(&file, start);
    let first_seed: serde_json::Value = serde_json::from_str(first_doc["items"][0]["message"].as_str().unwrap()).unwrap();
    assert_eq!(first_seed["rule"]["id"], "5403", "{first_seed}");
    let last = start + 29 * 8 * 3600;
    let hour = |t: i64| t.div_euclid(3600).rem_euclid(24);
    let mut hours = vec![hour(start), hour(start + 8 * 3600), hour(start + 16 * 3600)];
    hours.sort_unstable();
    assert_eq!(
        b["same_combination"],
        serde_json::json!({"first": day(start + 8 * 3600), "hours_utc": hours, "last": day(last), "routine": 0, "seen": 29}),
        "the runs before it, not the case itself"
    );
    for part in ["account", "run_as", "program", "command"] {
        assert_eq!(b["each_part"][part], serde_json::json!({"first": day(start), "seen": 30}), "{part}");
    }
    assert_eq!(b["near_binding"], serde_json::Value::Null, "no binding on this machine");
    assert_eq!(b["announced"], serde_json::Value::Null);
    // Nothing the watched machine wrote is in the layer: digests are never shown either.
    let text = serde_json::to_string(&b).unwrap();
    for word in ["user1", "apt-get", "/srv/build", "root"] {
        assert!(!text.contains(word), "{word} in {text}");
    }
    // The first case of all shows nothing seen before it, and no part either.
    let first = item(&case_at(&file, start), "baseline_context").unwrap();
    assert_eq!(first["same_combination"], serde_json::json!({"seen": 0}));

    // A never-seen account: zero for it and for the combination, the machine's other parts
    // counted (the thirty and the case before it).
    let doc = case_at(&file, stranger);
    let _ = fits(&doc);
    let b = item(&doc, "baseline_context").unwrap();
    assert_eq!(b["same_combination"], serde_json::json!({"seen": 0}));
    assert_eq!(b["each_part"]["account"], serde_json::json!({"seen": 0}));
    for part in ["run_as", "program", "command"] {
        assert_eq!(b["each_part"][part], serde_json::json!({"first": day(start), "seen": 31}), "{part}");
    }

    // Live review sends exactly what the export holds, for every case it asks.
    rig.review(&mut live, 26, 6);
    let requests = rig.model.requests();
    assert!(requests.len() >= 5);
    for request in &requests {
        let id = &request["evidence"]["items"][0]["event_id"];
        let case = exported(&file).iter().find(|c| c["seed"] == *id).unwrap();
        assert_eq!(masked(&case["evidence"]), masked(&request["evidence"]), "live review sends what the export holds");
        assert!(!not_shown(request).iter().any(|(l, _)| l == "baseline_context"), "{:?}", not_shown(request));
    }
    // With the same stores, the export holds exactly what the last request sent, history too (the
    // case's own answer, which came after, is never counted).
    let after = rig.export_all("after.json", 400);
    let last = requests.last().unwrap();
    let case = exported(&after).iter().find(|c| c["seed"] == last["evidence"]["items"][0]["event_id"]).unwrap();
    assert_eq!(case["evidence"], last["evidence"]);
    // Health: the tables' sizes, nothing past the bounds, the fill not needed on a new store.
    let health = live.health(at(400)).unwrap();
    let baseline = &health["agent_cases"]["baseline"];
    assert_eq!(baseline["fill"]["state"], "complete", "{baseline}");
    // Rule 5403 for each of the two accounts, rule 5402 for the first.
    assert_eq!(baseline["shape_rows"], 3, "{baseline}");
    assert_eq!(baseline["evicted"], serde_json::json!({"shape": 0, "part": 0, "before": 0}));
    assert_eq!(baseline["max_rows"], 65_536);
    live.close(at(400)).unwrap();
}

#[test]
fn a_near_miss_of_a_routine_binding_names_what_differed_and_never_the_binding_s_values() {
    // The example site approves one sudo status command for its administrator on agent 021.
    let line = "exadmin : TTY=pts/0 ; PWD=/srv/example/admin ; USER=root ; COMMAND=/usr/bin/apt-get update";
    let records = [journal_at(1, "sudo", line, NOW - 120), journal_at(2, "sudo", line, NOW - 60)];
    let rig = rig_named(&records, V2, Model::default(), false, ("021", "nas-a.example.test"));
    let live = rig.open();
    let file = rig.export_all("near.json", 26);
    // The first run is rule 5403 (a first time), which the approval does not cover either.
    let first = item(&case_at(&file, NOW - 120), "baseline_context").unwrap();
    assert_eq!(first["near_binding"]["differs"], serde_json::json!(["rule", "command"]));
    let doc = &case_at(&file, NOW - 60);
    let _ = fits(doc);
    let b = item(doc, "baseline_context").unwrap();
    assert_eq!(
        b["near_binding"],
        serde_json::json!({"differs": ["command"], "kind": "admin_sudo", "matched": ["machine", "rule", "program", "account", "run_as"]})
    );
    let text = serde_json::to_string(&b).unwrap();
    for value in ["opctl", "/opt/example", "exadmin", "status"] {
        assert!(!text.contains(value), "{value} in {text}");
    }
    live.close(at(30)).unwrap();
}

/// The tables filled once from what is stored reach the counts live counting reached, and the
/// documents are the same; a restart in the middle of the fill continues where it stopped. The
/// state without the tables is what the previous build left: its upgrade rehearsal passes.
#[test]
fn the_fill_from_stored_rows_reaches_the_live_counts_and_continues_after_a_restart() {
    // More decision rows than one step of the fill takes.
    let step = i64::try_from(spudd::baseline::FILL_PER_POLL).unwrap();
    let n = step * 2 + 40;
    let start = NOW - 5 * DAY;
    let mut records: Vec<Value> = (0..n)
        .map(|k| {
            let account = if k % 3 == 0 { "user2" } else { "user1" };
            journal_at(k + 1, "sudo", &BUILD.replace("user1", account), start + k * 600)
        })
        .collect();
    records.push(journal_at(n + 1, "sudo", BUILD, NOW - 30));
    let rig = rig(&records, V2, Model::default());
    let live = rig.open_without_review(60);
    live.close(at(61)).unwrap();
    let counts = |rig: &Rig| -> Vec<(String, i64, i64, i64, i64, i64)> {
        let conn = rig.evidence();
        let mut out: Vec<(String, i64, i64, i64, i64, i64)> = conn
            .prepare(
                "SELECT 'shape',sum(seen),min(first),max(last),sum(routine),sum(hours) FROM agent_shape_seen GROUP BY machine,shape \
                 UNION ALL SELECT part,sum(seen),min(first),max(last),0,0 FROM agent_part_seen GROUP BY machine,part,value",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        out.sort();
        out
    };
    type Before = (i64, String, i64, i64, Option<i64>, Option<i64>, i64);
    let befores = |rig: &Rig| -> Vec<Before> {
        rig.evidence()
            .prepare("SELECT record,part,value,seen,first,last,hours FROM agent_seen_before ORDER BY record,part")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let live_counts = counts(&rig);
    let live_befores = befores(&rig);
    assert!(live_counts.iter().any(|c| c.0 == "shape" && c.1 > step), "{live_counts:?}");
    let reference = rig.export_all("live.json", 100);

    // The previous build's state: no count tables.
    rig.evidence()
        .execute_batch("DROP TABLE agent_shape_seen; DROP TABLE agent_part_seen; DROP TABLE agent_seen_before; DROP TABLE agent_seen_fill;")
        .unwrap();
    let scratch = private_dir(&rig.dir.path().join("scratch"));
    let rehearsal = spudd::rehearse::rehearse_upgrade(&rig.state, &rig.site, &scratch, 2, NOW + 90);
    assert_eq!(rehearsal.status, "ok", "{:?}", rehearsal.reason);
    let tables: i64 = rig
        .evidence()
        .query_row("SELECT count(*) FROM sqlite_master WHERE name='agent_shape_seen'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tables, 0, "the rehearsal changed only its copy");

    // This build opens it: one step of the fill, then a stop.
    let live = rig.open_polling(100, 1);
    let health = live.health(at(100)).unwrap();
    let fill = &health["agent_cases"]["baseline"]["fill"];
    assert_eq!(fill["state"], "counting", "{fill}");
    assert_eq!(fill["position"], step, "{fill}");
    // While it counts, no document shows a baseline: it is named as being counted.
    let partial = rig.export_all("partial.json", 101);
    let doc = case_at(&partial, NOW - 30);
    assert!(item(&doc, "baseline_context").is_none());
    assert!(doc["not_shown"].as_array().unwrap().contains(&serde_json::json!({"layer": "baseline_context", "why": "being_counted"})));
    live.close(at(101)).unwrap();

    // After the restart it continues and completes.
    let live = rig.open_polling(200, 4);
    let health = live.health(at(204)).unwrap();
    let fill = &health["agent_cases"]["baseline"]["fill"];
    assert_eq!(fill["state"], "complete", "{fill}");
    assert_eq!(fill["counted"], n + 1, "{fill}");
    live.close(at(205)).unwrap();
    assert_eq!(counts(&rig), live_counts, "the same counts as live counting reached");
    assert_eq!(befores(&rig), live_befores, "the same snapshots");
    let filled = rig.export_all("filled.json", 100);
    for case in exported(&reference) {
        let again = exported(&filled).iter().find(|c| c["seed"] == case["seed"]).unwrap();
        assert_eq!(again["evidence"], case["evidence"]);
    }
}

// ------------------------------------------------- how earlier cases ended (build slice 6)

/// Twelve runs of the same sudo command an hour apart, then the case; the model reviews them, a
/// day passes, the owner reviews two of the would-close outcomes in their sample.
#[test]
fn endings_of_earlier_cases_are_counted_by_class_with_the_owner_s_sample_review() {
    let start = NOW - 13 * 3600;
    let mut records: Vec<Value> = (0..12).map(|k| journal_at(k + 1, "sudo", BUILD, start + k * 3600)).collect();
    let case = NOW - 60;
    records.push(journal_at(13, "sudo", BUILD, case));
    let rig = rig(&records, V2, Model { expected: true, ..Model::default() });
    let mut live = rig.open();
    let t = rig.review(&mut live, 26, 14);
    for d in [1, 2] {
        live.upkeep(at(t + d * DAY + 100)).unwrap();
    }
    let health = live.health(at(t + 2 * DAY + 200)).unwrap();
    let history = &health["closing"]["history"];
    assert_eq!(history["fill"]["state"], "complete", "{history}");
    assert_eq!(history["link_rows"], 13, "every case decided is linked, the one under review too");
    live.close(at(t + 2 * DAY + 300)).unwrap();
    // The owner's sample review of three earlier would-close outcomes: agreed, disagreed, and
    // one reopened.
    let ledger = spud_store::rusqlite::Connection::open(rig.state.join("case-closings.sqlite")).unwrap();
    let repeats: Vec<i64> = ledger
        .prepare("SELECT seq FROM auto_outcomes WHERE class='repeat_of_closed' ORDER BY seq LIMIT 3")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(repeats.len(), 3);
    let day = (NOW + t).div_euclid(DAY);
    ledger.execute("UPDATE auto_outcomes SET review='agree',reviewed_at=?2,review_day=?3 WHERE seq=?1", [repeats[0], NOW + t, day]).unwrap();
    ledger.execute("UPDATE auto_outcomes SET review='disagree',reviewed_at=?2,review_day=?3 WHERE seq=?1", [repeats[1], NOW + t, day]).unwrap();
    ledger.execute("UPDATE auto_outcomes SET reopened_at=?2,reopen_reason='owner' WHERE seq=?1", [repeats[2], NOW + t]).unwrap();
    drop(ledger);
    let file = rig.export_all("history.json", t + 2 * DAY + 300);
    let doc = case_at(&file, case);
    let (tokens, spare) = fits(&doc);
    // Twelve cases of this shape ended before (the first run is another rule): eleven, never
    // the case itself, which ended too. They are would-be cases of a manager in trial, so every
    // ending is a trial ending: `trial`. The model's own eleven answers ("expected") and the
    // system's ten would-closes are not shown (review 2026-11-27, decisions F2): only plain counts
    // and what a person confirmed. In version 1 (here) as before M8; in version 2 the ten
    // would-closes count as stayed open (`version_1_requests_with_would_close_history_...`).
    assert_eq!(
        item(&doc, "history_context").unwrap(),
        serde_json::json!({"model": {}, "owner_agreed": 1, "owner_disagreed": 1, "reopened": 1,
            "same_kind_here": 11, "stayed_open": 1, "trial": true, "window_days": 90, "would_close": {}})
    );
    // The first run, another shape, has seen none of these.
    let first = item(&case_at(&file, start), "history_context").unwrap();
    assert_eq!(first["same_kind_here"], 0);
    assert_eq!(first["model"], serde_json::json!({}));
    let text = serde_json::to_string(&doc).unwrap();
    eprintln!("EXAMPLE sudo with both layers: document {} characters, prompt about {tokens} tokens ({spare} to spare)", text.len());
    eprintln!("EXAMPLE {}", spud_proto::canonical::to_string(&spud_proto::strict::parse(serde_json::to_string(&doc).unwrap().as_bytes(), &Limits::EVENT).unwrap()));
}

/// The review rows an older build wrote are put to their shapes once, where the count tables kept
/// the record; their would-close outcomes become endings; a stop in the middle continues. The state
/// without the endings tables and columns is what the previous build left: its upgrade rehearsal
/// passes and the older layout is upgraded in place.
#[test]
fn the_history_fill_puts_old_review_rows_to_their_shapes_and_the_rehearsal_passes() {
    let start = NOW - 13 * 3600;
    let records: Vec<Value> = (0..8).map(|k| journal_at(k + 1, "sudo", BUILD, start + k * 3600)).collect();
    let rig = rig(&records, V2, Model { expected: true, ..Model::default() });
    let mut live = rig.open();
    let t = rig.review(&mut live, 26, 10);
    live.close(at(t)).unwrap();
    let reference = rig.export_all("history-live.json", t + 10);
    let queue = || spud_store::rusqlite::Connection::open(rig.state.join("shadow-queue.sqlite")).unwrap();
    let shaped = |q: &spud_store::rusqlite::Connection| -> i64 {
        q.query_row("SELECT count(*) FROM manager_reviews WHERE shape IS NOT NULL", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(shaped(&queue()), 8);
    // The previous build's layout: no endings tables, no kind columns.
    queue()
        .execute_batch(
            "DROP TABLE manager_case_endings; DROP TABLE manager_case_links; DROP TABLE manager_history_fill;\
             DROP INDEX manager_reviews_kind; ALTER TABLE manager_reviews DROP COLUMN machine;\
             ALTER TABLE manager_reviews DROP COLUMN rule; ALTER TABLE manager_reviews DROP COLUMN shape;\
             ALTER TABLE manager_case_facts DROP COLUMN shape;",
        )
        .unwrap();
    let scratch = private_dir(&rig.dir.path().join("scratch"));
    let rehearsal = spudd::rehearse::rehearse_upgrade(&rig.state, &rig.site, &scratch, 2, NOW + t + 20);
    assert_eq!(rehearsal.status, "ok", "{:?}", rehearsal.reason);
    let tables: i64 = queue().query_row("SELECT count(*) FROM sqlite_master WHERE name='manager_case_endings'", [], |r| r.get(0)).unwrap();
    assert_eq!(tables, 0, "the rehearsal changed only its copy");
    // This build: the columns and tables are added in place and the fill puts the rows to shapes.
    let live = rig.open_polling(t + 30, 3);
    let health = live.health(at(t + 33)).unwrap();
    let fill = &health["closing"]["history"]["fill"];
    assert_eq!(fill["state"], "complete", "{fill}");
    assert_eq!(fill["counted"], 8, "{fill}");
    live.close(at(t + 34)).unwrap();
    assert_eq!(shaped(&queue()), 8);
    let endings: i64 = queue().query_row("SELECT coalesce(sum(count),0) FROM manager_case_endings", [], |r| r.get(0)).unwrap();
    let would_close: i64 = spud_store::rusqlite::Connection::open(rig.state.join("case-closings.sqlite"))
        .unwrap()
        .query_row("SELECT count(*) FROM auto_outcomes WHERE outcome='would_close'", [], |r| r.get(0))
        .unwrap();
    assert!(would_close > 0);
    assert_eq!(endings, would_close, "every would-close outcome of a reviewed case is an ending again; stayed-open ones are not recovered");
    // The model's answers by kind are what live recording had.
    let filled = rig.export_all("history-filled.json", t + 10);
    for case in exported(&reference) {
        let again = exported(&filled).iter().find(|c| c["seed"] == case["seed"]).unwrap();
        let (a, b) = (item(&case["evidence"], "history_context").unwrap(), item(&again["evidence"], "history_context").unwrap());
        assert_eq!(a["model"], b["model"]);
        assert_eq!(a["would_close"], b["would_close"]);
    }
}

// ------------------------------------ case members and the other sensor kinds (build slice 4)

/// The fixture's record `line`, as the test's `n`th record (its own event id and time).
fn fixture(line: usize, n: i64) -> serde_json::Value {
    let mut event: serde_json::Value = serde_json::from_str(FIXTURE.lines().nth(line).unwrap()).unwrap();
    event["event_id"] = format!("evt-{n:064x}").into();
    event["observed_ms"] = (1_700_000_000_000_i64 + n * 1000).into();
    event
}

fn strict(event: &serde_json::Value) -> Value {
    spud_proto::strict::parse(event.to_string().as_bytes(), &Limits::EVENT).unwrap()
}

/// A text field as the sensor sends one.
fn text_field(text: &str) -> serde_json::Value {
    serde_json::json!({"bytes": text.len(), "encoding": "utf8",
        "sha256": spud_proto::digest::sha256_hex(text.as_bytes()).as_str(), "truncated": false, "value": text})
}

/// A program start from the audit reader (root ran a shell with no login session and no
/// terminal: rule 100743), with `args` as the sensor sent them, `redacted` of them removed by its
/// strict policy.
fn audit_exec(n: i64, args: &[&str], redacted: u64) -> Value {
    let mut e = fixture(9, n);
    e["data"]["serial"] = (400 + n).to_string().into();
    let argv = &mut e["data"]["argv"];
    argv["args"] = serde_json::json!(args);
    argv["count"] = args.len().into();
    argv["shown"] = args.len().into();
    argv["redacted"] = redacted.into();
    e["data"]["argc"] = args.len().into();
    e["data"]["redaction"]["redacted_args"] = redacted.into();
    strict(&e)
}

const OLD_SHA: &str = "2bb264bf86e6547af86ce050ef56c3c569dea500d3f3512f528584aabc7f62d1";
const NEW_SHA: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";

/// A watched file changed (rule 550): `root`/`rel` of the sensor's watch `group`, its content
/// from [`OLD_SHA`] to `new_sha` and 10 to 12 bytes, observed at `ms`.
fn file_changed(n: i64, group: &str, root: &str, rel: &str, new_sha: &str, ms: i64) -> Value {
    let mut e = fixture(12, n);
    e["observed_ms"] = ms.into();
    let data = &mut e["data"];
    data["group"] = group.into();
    data["root_path"] = root.into();
    data["path"] = text_field(rel);
    data["new"]["sha256"] = new_sha.into();
    data["new"]["size"] = 12.into();
    data["new"]["inode"] = (5000 + n).into();
    data["old"]["inode"] = (5000 + n).into();
    strict(&e)
}

/// A line of the tailed file `path` (a source set to send its text).
fn tailed(n: i64, path: &str, line: &str) -> Value {
    let mut e = fixture(8, n);
    e["data"]["line"] = text_field(line);
    e["data"]["line_sha256"] = spud_proto::digest::sha256_hex(line.as_bytes()).as_str().into();
    e["data"]["path"] = path.into();
    e["data"]["offset"] = (n * 1000).into();
    strict(&e)
}

/// A line of a tailed file whose source does not send its text: metadata only, retain-only.
fn tailed_without_text(n: i64, path: &str) -> Value {
    let mut e = fixture(8, n);
    e["route"] = "retain_only".into();
    e["data"]["content_collected"] = false.into();
    e["data"]["line"] = serde_json::Value::Null;
    e["data"].as_object_mut().unwrap().remove("line");
    e["data"]["path"] = path.into();
    e["data"]["offset"] = (n * 1000).into();
    strict(&e)
}

const WEB_LOG: &str = "/var/log/example/web/access.log";
const WEB_LINE: &str = r#"192.0.2.10 - - [14/Nov/2023:22:13:23 +0000] "GET /app/download?file=report.pdf&token=s3cr3tvalue123#frag HTTP/1.1" 404 512 "-" "agent1""#;

/// The opened message of the item of `kind` of a request.
fn opened(request: &serde_json::Value, kind: &str) -> Option<serde_json::Value> {
    item(&request["evidence"], kind)
}

fn print_example(label: &str, request: &serde_json::Value) {
    let text = serde_json::to_string(request).unwrap();
    let seed_id = request["evidence"]["items"][0]["event_id"].as_str().unwrap();
    let messages = spud_ai::evidence_v2::review_messages_for(&text, seed_id).unwrap();
    let guard = spud_ai::budget::PromptGuard::new(&spud_ai::budget::CHAR_ESTIMATE, spud_ai::budget::TokenBudget::default());
    let size = guard.check(&messages).unwrap();
    let document = spud_proto::canonical::to_string(&strict(&request["evidence"]));
    // The crate's estimate: characters / 3.2, rounded up.
    let doc_tokens = (document.len() * 10).div_ceil(32);
    eprintln!(
        "EXAMPLE {label}: document {} characters (about {doc_tokens} tokens); prompt {} characters, about {} tokens ({} to spare)\n{document}",
        document.len(),
        size.total_chars,
        size.tokens,
        guard.prompt_tokens_available() - size.tokens,
    );
}

#[test]
fn program_starts_file_changes_and_tailed_lines_show_their_facts_in_the_right_members_and_the_export_shows_the_same() {
    let records = [
        audit_exec(1, &["dash", "/srv/example/bin/job.sh", "--token", "[REDACTED]"], 1),
        file_changed(2, "systemd", "/etc/systemd/system", "update-helper.service", NEW_SHA, 1_700_000_002_000),
        tailed(3, WEB_LOG, WEB_LINE),
        // A journal sudo line whose text the sensor left out: the unreadable-line finding.
        strict(&fixture(5, 4)),
        tailed_without_text(5, WEB_LOG),
        // Promiscuous mode with its system call (success known), and without it (not known).
        strict(&fixture(10, 6)),
        strict(&fixture(11, 7)),
    ];
    let rig = rig(&records, V2, Model { cite_context: true, ..Model::default() });
    let mut live = rig.open();
    let (report, exported) = rig.export("kinds.json", Some(2), 26);
    let line = report.line();
    rig.review(&mut live, 26, 10);
    let requests = rig.model.requests();
    let kinds: Vec<&str> = requests.iter().map(|r| r["evidence"]["items"][0]["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds.len(), 5, "{kinds:?}");
    for kind in ["program_start", "file_change", "log_line"] {
        assert!(kinds.contains(&kind), "{kinds:?}");
    }
    // The promiscuous-mode record without its system call says nothing of success: not asked,
    // counted in live review and in the export alike.
    assert_eq!(report.selected, 5, "{line}");
    assert_eq!(report.split.as_ref().unwrap().sensor_born.skipped.get("kind_not_built"), Some(&1), "{line}");
    let health = live.health(at(500)).unwrap();
    assert_eq!(health["review"]["counts"]["evidence_kind_not_built"], 1, "{}", health["review"]);
    let raw = rig.model.raw();
    for secret in ["s3cr3tvalue", "token=", "#frag", OLD_SHA, NEW_SHA] {
        assert!(!raw.contains(secret), "{secret} reached the request");
    }
    for request in &requests {
        no_free_text_outside_untrusted(
            request,
            &["/usr/bin/dash", "job.sh", "/srv/example", "update-helper", "/etc/systemd", "/app/download", "access.log", "agent1"],
        );
        let doc = &request["evidence"];
        fits(doc);
        let case = exported["cases"].as_array().unwrap().iter().find(|c| c["seed"] == doc["items"][0]["event_id"]).unwrap();
        assert_eq!(masked(&case["evidence"]), masked(doc), "the export holds what live review sends");
        assert!(opened(request, "case_members").is_none(), "no folding here");
    }
    let by = |pick: &dyn Fn(&serde_json::Value) -> bool| -> serde_json::Value {
        requests.iter().find(|r| pick(r)).cloned().unwrap_or_else(|| panic!("no such request"))
    };

    // A program start: the call's outcome, ids and counts under `what`, every text under
    // `untrusted`, the argument the sensor redacted still redacted.
    let start = by(&|r| seed(r)["untrusted"]["comm"] == "dash");
    print_example("program_start", &start);
    let s = seed(&start);
    assert_eq!(s["rule"]["id"], "100743");
    assert_eq!(
        s["what"],
        serde_json::json!({"args_complete":3,"args_redacted":1,"auid":4_294_967_295_u64,"euid":0,"exit":0,
            "key":"defense_exec","pid":4100,"ppid":1,"record_types":["cwd","eoe","execve","path","proctitle","syscall"],"session":4_294_967_295_u64,
            "source":"audit","success":true,"uid":0,"writer_verified":false})
    );
    assert_eq!(
        s["untrusted"],
        serde_json::json!({"args":["dash","/srv/example/bin/job.sh","--token","[REDACTED]"],"comm":"dash","cwd":"/",
            "exe":"/usr/bin/dash","tty":"(none)"})
    );
    // Promiscuous mode seen with its system call: a program start too.
    let promiscuous = by(&|r| seed(r)["untrusted"]["comm"] == "tcpdump");
    assert_eq!(seed(&promiscuous)["what"]["success"], true);
    assert_eq!(seed(&promiscuous)["rule"]["id"], "80710");

    // A file change: sizes, modes, owner ids and the group under `what`, never a hash; the
    // path and watched root under `untrusted`.
    let change = by(&|r| r["evidence"]["items"][0]["kind"] == "file_change");
    print_example("file_change", &change);
    let s = seed(&change);
    assert_eq!(s["rule"]["id"], "100766", "a unit file in the system's service folder");
    assert_eq!(
        s["what"],
        serde_json::json!({"change":"modified","changed":["size","sha256"],"content_hashed":true,"group":"systemd",
            "mode_after":"rw-r--r--","mode_before":"rw-r--r--","owner_uid_after":1000,"owner_uid_before":1000,
            "size_after":12,"size_before":10,"source":"file_watch"})
    );
    assert_eq!(s["untrusted"], serde_json::json!({"path":"/etc/systemd/system/update-helper.service","root":"/etc/systemd/system"}));
    let baseline = opened(&change, "baseline_context").unwrap();
    let parts = baseline["each_part"].as_object().unwrap();
    assert_eq!(parts["path"], serde_json::json!({"seen":0}), "{baseline}");
    assert_eq!(parts["folder"], serde_json::json!({"seen":0}), "{baseline}");
    assert!(baseline["announced"].is_null(), "no announcement");

    // A tailed web line: the URL loses its query and fragment, also inside the line.
    let web = by(&|r| r["evidence"]["items"][0]["kind"] == "log_line" && seed(r)["what"]["decoder"] == "web-accesslog");
    print_example("log_line", &web);
    let s = seed(&web);
    assert_eq!(
        s["what"],
        serde_json::json!({"address":"192.0.2.10","decoder":"web-accesslog","method":"GET","source":"tail","status":404,"writer_verified":false})
    );
    assert_eq!(s["untrusted"]["file"], WEB_LOG);
    assert_eq!(s["untrusted"]["url"], "/app/download");
    let shown = s["untrusted"]["line"].as_str().unwrap();
    // Since spud-ai cc5e46b untrusted text shows ' for " (and / for a backslash).
    assert!(shown.contains("'GET /app/download HTTP/1.1' 404"), "{shown}");

    // The journal line the sensor could not read: a line with no text, said so.
    let unread = by(&|r| seed(r)["what"]["decoder"] == "journald");
    let s = seed(&unread);
    assert_eq!(s["rule"]["id"], spud_detect::UNREADABLE_LINE_CODE);
    assert_eq!(s["what"], serde_json::json!({"decoder":"journald","source":"journal","text_omitted":true,"writer_verified":true}));
    assert!(s.get("untrusted").is_none());
    assert!(not_shown(&unread).contains(&("line".to_owned(), "sensor_sent_no_text".to_owned())));

    // A line of a source that does not send its text never becomes a case, so nothing asks it.
    let decided = decisions(&rig.state);
    assert_eq!(decided.iter().find(|(r, _)| *r == 5).map(|(_, o)| o.as_str()), Some("evidence_only"), "{decided:?}");
    live.close(at(500)).unwrap();
}

#[test]
fn an_announced_change_a_folded_login_and_a_folded_burst_show_their_members_within_the_bounds() {
    let app = "/opt/example/app";
    let burst_root = "/srv/example/shared reports";
    let mut records = vec![
        journal(1, "sshd", ACCEPTED),
        journal(2, "sshd", SESSION),
        file_changed(3, "custom", app, "bin/app-server", NEW_SHA, 1_700_000_003_000),
    ];
    // Several hundred files with long paths under one folder, one every 200 ms.
    let burst = 300;
    for k in 0..burst {
        let rel = format!(
            "Quarterly Archive 2026/Subfolder for the yearly review/Region North East {k:03}/\
             Detailed inventory sheet for the north east warehouse number {k:03}.conf"
        );
        records.push(file_changed(10 + k, "custom", burst_root, &rel, NEW_SHA, 1_700_000_100_000 + k * 200));
    }
    // The announced file changed again later in the window, to another content than announced.
    records.push(file_changed(4, "custom", app, "bin/app-server", &OLD_SHA.replace('2', "3"), 1_700_000_300_000));
    // The manager runs before the owner announces the change and before the records arrive.
    let rig = rig_cases(&[], V2, Model { cite_members: true, ..Model::default() }, true, ("002", "host1"), "on");
    let mut live = rig.open();
    let request = spudd::announce::Request {
        asset: "002",
        path: "/opt/example/app/bin/app-server",
        sha256: NEW_SHA,
        valid_seconds: 900,
        reason: "upgrade app server to the new build",
    };
    spudd::announce::announce(&rig.state, &request, 1_700_000_000).unwrap();
    rig.append(&records, 1);
    for t in 26..=60 {
        live.poll(at(t)).unwrap();
    }
    live.poll(at(400)).unwrap();
    let (report, exported) = rig.export("members.json", Some(2), 401);
    rig.review(&mut live, 401, 12);
    let requests = rig.model.requests();
    assert!(!requests.is_empty(), "{}", report.line());
    for request in &requests {
        let doc = &request["evidence"];
        fits(doc);
        no_free_text_outside_untrusted(request, &["user1", "Quarterly", "/srv/example", "/opt/example", "upgrade app"]);
        let case = exported["cases"].as_array().unwrap().iter().find(|c| c["seed"] == doc["items"][0]["event_id"]);
        let case = case.unwrap_or_else(|| panic!("exported: {}", report.line()));
        assert_eq!(masked(&case["evidence"]), masked(doc), "the export holds what live review sends");
    }

    // The announced change: the marker, the window and whether the new content is the one
    // announced, the owner's reason under `untrusted`.
    let announced: Vec<serde_json::Value> = requests
        .iter()
        .filter(|r| seed(r)["untrusted"]["path"] == "/opt/example/app/bin/app-server")
        .map(|r| opened(r, "baseline_context").unwrap()["announced"].clone())
        .collect();
    assert_eq!(announced.len(), 2, "{announced:?}");
    // With its day since spud-ai 306c70e.
    let window = format!(
        "{}..{}",
        spud_ai::evidence_v2::iso_time(1_700_000_000).unwrap(),
        spud_ai::evidence_v2::iso_time(1_700_000_900).unwrap()
    );
    assert!(
        announced.contains(&serde_json::json!({"marker":"announced","new_hash_matches":true,
            "untrusted":{"owner_reason":"upgrade app server to the new build"},"window":window})),
        "{announced:?}"
    );
    assert!(announced.iter().any(|a| a["marker"] == "announcement_mismatch" && a["new_hash_matches"] == false), "{announced:?}");
    let first = requests.iter().find(|r| opened(r, "baseline_context").unwrap()["announced"]["marker"] == "announced").unwrap();
    print_example("file_change announced", first);
    let parts = opened(first, "baseline_context").unwrap()["each_part"].clone();
    assert_eq!(parts["path"]["seen"], 0, "{parts}");
    assert_eq!(parts["folder"]["seen"], 0, "{parts}");

    // The folded login: both lines, in time order.
    let login = requests.iter().find(|r| r["evidence"]["items"][0]["kind"] == "login").unwrap();
    let members = opened(login, "case_members").unwrap();
    assert_eq!(members["count"], 2, "{members}");
    assert_eq!(
        members["members"],
        serde_json::json!([{"at":"+0s","part":"accepted login","rule":"5715"},{"at":"+1s","part":"session opened","rule":"5501"}])
    );
    assert_eq!(login["evidence"]["items"][1]["kind"], "case_members", "the first context item");

    // The burst: asked; at most six members listed with their paths, then how many more.
    let bursts: Vec<&serde_json::Value> =
        requests.iter().filter(|r| opened(r, "case_members").is_some_and(|m| m["count"].as_u64().unwrap() > 6)).collect();
    assert!(!bursts.is_empty(), "a burst is asked");
    let total: u64 = bursts.iter().map(|r| opened(r, "case_members").unwrap()["count"].as_u64().unwrap()).sum();
    assert_eq!(total, u64::try_from(burst).unwrap(), "every file of the burst is in a case's count");
    let biggest = bursts.iter().max_by_key(|r| opened(r, "case_members").unwrap()["count"].as_u64().unwrap()).unwrap();
    print_example("file_change burst", biggest);
    let m = opened(biggest, "case_members").unwrap();
    let listed = m["members"].as_array().unwrap();
    assert_eq!(listed.len(), 6);
    assert_eq!(m["more"].as_u64().unwrap(), m["count"].as_u64().unwrap() - 6);
    assert_eq!(m["announced"], 0);
    for one in listed {
        assert_eq!((one["part"].as_str(), one["rule"].as_str()), (Some("file change"), Some("550")), "{one}");
        let path = one["untrusted"]["path"].as_str().unwrap();
        assert!(path.starts_with("/srv/example/shared reports/Quarterly Archive 2026/"), "{path}");
        assert!(path.len() <= 160);
    }
    assert!(m["cut"] == true, "the long paths are cut to the bound: {m}");

    // With a tighter budget the members after the third are left out first, then each part,
    // then the history; the seed and the rules never. (Every budget is tried: leaving out the two
    // parts saves fewer than eight tokens.)
    // The layers around it in time go before them (checked on the whole document below); this
    // part checks the document without them, as it was before they were built.
    let mut without: serde_json::Value = biggest["evidence"].clone();
    {
        let items = without["items"].as_array_mut().unwrap();
        items.retain(|i| i["kind"] != "nearby_context" && i["kind"] != "network_context");
        for (n, one) in items.iter_mut().enumerate().skip(1) {
            one["event_id"] = format!("E{}", n + 1).into();
        }
    }
    let text = serde_json::to_string(&without).unwrap();
    let doc = spud_ai::evidence_v2::EvidenceV2::from_slice(text.as_bytes()).unwrap();
    let estimate = spud_ai::budget::CHAR_ESTIMATE;
    let mut longest = Vec::new();
    for context in (1_500_u32..=4_096).rev() {
        let budget = spud_ai::budget::TokenBudget { context_tokens: context, ..spud_ai::budget::TokenBudget::default() };
        let guard = spud_ai::budget::PromptGuard::new(&estimate, budget);
        let Ok(fitted) = spud_ai::evidence_v2::fit(&doc, &guard) else { break };
        if fitted.dropped.len() > longest.len() {
            longest.clone_from(&fitted.dropped);
            if fitted.dropped.first() == Some(&spud_ai::evidence_v2::Layer::LaterMembers) && fitted.dropped.len() == 1 {
                let data: serde_json::Value = serde_json::from_str(&spud_proto::canonical::to_string(fitted.evidence.data())).unwrap();
                let kept: serde_json::Value = serde_json::from_str(data["items"][1]["message"].as_str().unwrap()).unwrap();
                assert_eq!(kept["members"].as_array().unwrap().len(), 3, "{kept}");
                assert_eq!(kept["more"].as_u64().unwrap(), m["count"].as_u64().unwrap() - 3);
            }
        }
    }
    use spud_ai::evidence_v2::Layer;
    // The library's order since its budget change (spud-ai 35f4a2f: the watched machine's text is
    // shortened first, trusted context left out last), of the layers this document has (a file
    // change has no line).
    let has = |kind: &str| item(&biggest["evidence"], kind).is_some();
    let each_part = item(&biggest["evidence"], "baseline_context").is_some_and(|b| b.get("each_part").is_some());
    let mut order = vec![Layer::LaterMembers];
    if each_part {
        order.push(Layer::EachPart);
    }
    if has("history_context") {
        order.push(Layer::HistoryContext);
    }
    assert_eq!(longest, order, "left out in the design's order");
    // The whole document as sent: the layers around it in time first, then the same order, as far
    // as the budget goes before nothing fits.
    let whole = spud_ai::evidence_v2::EvidenceV2::from_slice(serde_json::to_string(&biggest["evidence"]).unwrap().as_bytes()).unwrap();
    let mut design = Vec::new();
    if has("network_context") {
        design.push(Layer::NetworkContext);
    }
    let nearby = item(&biggest["evidence"], "nearby_context").unwrap();
    assert!(nearby.get("logins").is_some(), "{nearby}");
    design.push(Layer::LaterMembers);
    if each_part {
        design.push(Layer::EachPart);
    }
    // Nearby cases, then its logins (the whole item named once both are gone), then history.
    if nearby.get("other_cases").is_some() {
        design.push(Layer::NearbyCases);
    }
    design.push(Layer::NearbyContext);
    if has("history_context") {
        design.push(Layer::HistoryContext);
    }
    let mut longest = Vec::new();
    for context in (1_000_u32..=4_096).rev() {
        let budget = spud_ai::budget::TokenBudget { context_tokens: context, ..spud_ai::budget::TokenBudget::default() };
        let guard = spud_ai::budget::PromptGuard::new(&estimate, budget);
        let Ok(fitted) = spud_ai::evidence_v2::fit(&whole, &guard) else { break };
        assert_eq!(fitted.dropped.as_slice(), design.get(..fitted.dropped.len()).unwrap(), "at {context}");
        if fitted.dropped.len() > longest.len() {
            longest.clone_from(&fitted.dropped);
        }
    }
    assert!(longest.len() >= design.len() - 1, "every layer but at most the last is left out before nothing fits: {longest:?}");

    // A reply citing a member's id cites the case's own evidence: the review keeps it among
    // the case's own ids, which the closing step reads as citing the case.
    let db = rig.queue();
    let results: Vec<String> = db
        .prepare("SELECT result FROM events WHERE json_extract(result,'$.review_attempt.evidence_version')=2")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let cited: Vec<serde_json::Value> = results
        .iter()
        .map(|r| serde_json::from_str::<serde_json::Value>(r).unwrap())
        .filter(|r| r["verdict"]["primary_evidence"].as_array().is_some_and(|p| p.len() == 2))
        .collect();
    assert!(!cited.is_empty(), "a reply cited the members: {results:?}");
    for result in &cited {
        let own = result["review_attempt"]["own_ids"].as_array().unwrap();
        for id in result["verdict"]["primary_evidence"].as_array().unwrap() {
            assert!(own.contains(id), "{id} is the case's own: {result}");
        }
    }
    live.close(at(2000)).unwrap();
}

/// Each reason a decision cannot be made into its case again is counted under its own name;
/// a row an older build wrote with only its rule is made again from that rule; a case named by
/// the unreadable-line finding is made again as live review sees it.
#[test]
fn every_cause_of_a_case_not_made_again_is_counted_under_its_own_name() {
    let records = [journal(1, "sshd", ACCEPTED), strict(&fixture(5, 2)), journal(3, "sudo", SUDO_PASSWORD)];
    let reviewed = rig(&records, V2, Model::default());
    let mut live = reviewed.open();
    reviewed.review(&mut live, 26, 6);
    let sent = reviewed.model.requests();
    assert_eq!(sent.len(), 3);
    live.close(at(300)).unwrap();

    let quiet = rig(&records, V2, Model::default());
    quiet.open_without_review(26).close(at(27)).unwrap();
    let (report, file) = quiet.export("all.json", Some(2), 26);
    assert_eq!(report.selected, 3, "the unreadable line is made again too: {}", report.line());
    for case in exported(&file) {
        let live_doc = sent.iter().find(|r| r["evidence"]["items"][0]["event_id"] == case["seed"]).unwrap();
        assert_eq!(masked(&case["evidence"]), masked(&live_doc["evidence"]));
    }
    let set = |sql: &str| {
        let conn = quiet.evidence();
        conn.execute_batch(sql).unwrap();
    };
    let skipped = |name: &str| {
        let (report, _) = quiet.export(name, Some(2), 26);
        let line = report.line();
        (report.selected, report.split.unwrap().sensor_born.skipped, line)
    };
    // An older build's row: no opinion recorded, its rule still there.
    set("UPDATE agent_decisions SET named_by=NULL WHERE record=1");
    let (selected, by, line) = skipped("older-with-rule.json");
    assert_eq!(selected, 3, "{line}");
    assert!(by.is_empty(), "{line}");
    // ... and without its rule.
    set("UPDATE agent_decisions SET rule_id=NULL, rule_level=NULL WHERE record=1");
    let (_, by, line) = skipped("older.json");
    assert_eq!(by.get("evidence_refused:case_not_rebuilt.older_build"), Some(&1), "{line}");
    assert!(line.contains("\"evidence_refused:case_not_rebuilt.older_build\":1"), "{line}");
    // Typed, but no rule.
    set("UPDATE agent_decisions SET named_by='typed' WHERE record=1");
    let (_, by, line) = skipped("rule-missing.json");
    assert_eq!(by.get("evidence_refused:case_not_rebuilt.rule_missing"), Some(&1), "{line}");
    // Named by a finding this build does not find again.
    set("UPDATE agent_decisions SET native_code='sg-retired-finding-v1' WHERE record=2");
    let (_, by, line) = skipped("finding.json");
    assert_eq!(by.get("evidence_refused:case_not_rebuilt.finding_not_found"), Some(&1), "{line}");
    assert_eq!(by.get("evidence_refused:case_not_rebuilt.rule_missing"), Some(&1), "{line}");
    for cause in spudd::agent_decide::CASE_NOT_REBUILT {
        assert!(cause.starts_with("case_not_rebuilt."), "{cause}");
    }
}

// ------------------------------------------------------------- the inputs not our own sensors

const UNIFI: &str = include_str!("fixtures/feeds/unifi-cef-v1-ok.json");
const NAS: &str = include_str!("fixtures/feeds/truenas-audit-v1-ok.json");

/// A gateway event of the fixture's shape at this test's time, its id made again.
fn gateway_event() -> String {
    let mut j: serde_json::Value = serde_json::from_str(UNIFI).unwrap();
    j["observed_at"] = serde_json::json!((NOW - 50) as f64);
    let mut v = spud_proto::strict::parse(j.to_string().as_bytes(), &Limits::EVENT).unwrap();
    let m = v.as_object_mut().unwrap();
    m.remove("event_id");
    let id = spud_proto::digest::event_id_for(m);
    m.insert("event_id".into(), id.as_str().into());
    String::from_utf8(spud_proto::canonical::to_vec(&v)).unwrap()
}

/// The gateway, storage and flow inputs, each with one line, as site text.
fn three_inputs(base: &Path) -> String {
    let unifi = base.join("unifi.jsonl");
    let nas = base.join("nas.jsonl");
    let flow = base.join("flow-alerts.jsonl");
    fs::write(&unifi, format!("{}\n", gateway_event())).unwrap();
    fs::write(&nas, format!("{}\n", NAS.trim_end())).unwrap();
    // A flow alert about the accepted login's source address, a second before that login.
    let alert = format!(
        r#"{{"defense_flow_type":"threat_intel_contact","dstip":"203.0.113.9","dstport":445,"list":"drop_network","observed_at":{}.0,"src_network":"LAN","srcip":"192.0.2.10"}}"#,
        NOW - 1000
    );
    fs::write(&flow, format!("{alert}\n")).unwrap();
    format!(
        "[feeds.unifi]\npath={unifi:?}\n[feeds.truenas]\npath={nas:?}\nendpoints=['nas-a.example.test']\n[feeds.flow]\npath={flow:?}\n"
    )
}

fn seeds(model: &Model) -> Vec<(String, String)> {
    model
        .requests()
        .iter()
        .map(|r| {
            let item = &r["evidence"]["items"][0];
            (item["event_id"].as_str().unwrap().to_owned(), item["kind"].as_str().unwrap().to_owned())
        })
        .collect()
}

#[test]
fn gateway_and_storage_cases_are_asked_with_their_own_seeds_and_line_2_s_other_rules_hold() {
    let records = [journal(1, "sshd", ACCEPTED), journal(2, "sshd", FAILED)];
    // Without the three inputs.
    let plain = rig(&records, V2, Model::default());
    let mut live = plain.open();
    plain.review(&mut live, 26, 6);
    let before = seeds(&plain.model);
    assert_eq!(before.len(), 2);
    live.close(at(400)).unwrap();
    // With them: the same sensor cases first, in the same order, then the flow, gateway and
    // storage cases, each in its own kind (Wave 39D reviews flow alerts with full network telemetry).
    let rig = rig_site(&records, V2, Model::default(), false, ("002", "host1"), "shadow", &three_inputs);
    let mut live = rig.open();
    rig.review(&mut live, 26, 10);
    let after = seeds(&rig.model);
    assert_eq!(after.get(..2), Some(before.as_slice()), "{after:?}");
    let mut rest: Vec<&str> = after[2..].iter().map(|(_, k)| k.as_str()).collect();
    rest.sort_unstable();
    assert_eq!(rest, ["flow_alert", "gateway_event", "storage_audit"], "{after:?}");
    let requests = rig.model.requests();
    let by_kind = |kind: &str| requests.iter().find(|r| r["evidence"]["items"][0]["kind"] == kind).unwrap().clone();
    let flow = by_kind("flow_alert");
    let f = seed(&flow);
    assert_eq!(f["what"]["type"], "threat_intel_contact");
    assert_eq!(f["what"]["source_address"], "192.0.2.10");
    assert_eq!(f["what"]["destination_address"], "203.0.113.9");
    assert_eq!(f["what"]["port"], 445);
    assert!(f.get("untrusted").is_none(), "{f}");
    assert_eq!(flow["evidence"]["machine"]["name"], "network");
    let flow_peers = item(&flow["evidence"], "explain_context").unwrap()["network_peers"].as_array().unwrap().clone();
    assert_eq!(flow_peers.len(), 2, "{flow_peers:?}");
    let gateway = by_kind("gateway_event");
    let g = seed(&gateway);
    assert_eq!(g["what"]["class"], "0");
    assert_eq!(g["what"]["name"], "unclassified_unifi_event");
    assert_eq!(g["what"]["source_address"], "192.0.2.1");
    assert!(g.get("untrusted").is_none(), "{g}");
    assert_eq!(gateway["evidence"]["machine"]["name"], "gateway");
    assert_eq!(gateway["evidence"]["machine"]["protected"], true);
    let storage = by_kind("storage_audit");
    assert_eq!(seed(&storage)["what"], serde_json::json!({"endpoint":"nas-a.example.test","event":"ESCALATION","service":"SYSTEM","success":false}));
    for request in [&flow, &gateway, &storage] {
        no_free_text_outside_untrusted(request, &["TrueNAS", "limitations", "Source-filtered", "unauthenticated", "drop_network"]);
    }
    // The sensor cases now see the flow input: one alert names the accepted login's source.
    let login = requests.iter().find(|r| seed(r)["what"]["outcome"] == "accepted").unwrap();
    assert_eq!(item(&login["evidence"], "network_context").unwrap()["records"], serde_json::json!({"flow_alerts": 1}));
    let failed = requests.iter().find(|r| seed(r)["what"]["outcome"] == "invalid_user").unwrap();
    assert_eq!(item(&failed["evidence"], "network_context").unwrap()["records"], serde_json::json!({"flow_alerts": 0}));
    let health = live.health(at(500)).unwrap();
    assert_eq!(health["review"]["counts"]["evidence_kind_not_built"], 0, "{}", health["review"]);
    live.close(at(500)).unwrap();
}

/// A sudo line whose user-chosen text lets it be read two ways (spud-ingest 3631965): the fields
/// the readings disagree on are left out and named in `sudo_ambiguous`, so a binding that compares
/// them never closes the record as routine, even when one reading is exactly the approved
/// command. The same command written plainly is routine.
#[test]
fn a_sudo_line_read_two_ways_is_never_routine_for_a_binding_that_compares_its_fields() {
    // The example site approves this one command for its administrator on agent 021.
    let approved = "/usr/bin/python3 -ISB /opt/example/opctl status";
    let first = "exadmin : TTY=pts/0 ; PWD=/home/example ; USER=root ; COMMAND=/usr/bin/id";
    let exact = format!("exadmin : TTY=pts/0 ; PWD=/home/example ; USER=root ; COMMAND={approved}");
    // One reading: the folder is `/home/example ; USER=root ; COMMAND=<approved>` and the command
    // is exactly the approved one; the other reads a longer command. The command is ambiguous.
    let forged = format!("exadmin : TTY=pts/0 ; PWD=/home/example ; USER=root ; COMMAND={approved} ; USER=root ; COMMAND={approved}");
    // Sudo lines with their process id, as journald gives it (the binding reads it from the header).
    let with_pid = |n: i64, line: &str, at: i64| {
        let mut e: serde_json::Value = serde_json::from_str(&spud_proto::canonical::to_string(&journal_at(n, "sudo", line, at))).unwrap();
        e["data"]["trusted_journal_fields"]["_PID"] = format!("{}", 4200 + n).into();
        e["data"]["trusted_journal_fields"]["_HOSTNAME"] = "nas-a.example.test".into();
        strict(&e)
    };
    let records = [with_pid(1, first, NOW - 180), with_pid(2, &exact, NOW - 120), with_pid(3, &forged, NOW - 60)];
    // The decoder says so: the command is left out and named.
    let asset = spud_ingest::agent_alert::Asset { id: "021", name: "nas-a.example.test", manager: "m" };
    let projected = match spud_ingest::agent_alert::project(&asset, &records[2]).unwrap() {
        spud_ingest::agent_alert::Projection::Candidate(m) => m,
        _ => panic!("the sudo line is a rule candidate"),
    };
    let data = projected.get("data").and_then(Value::as_object).unwrap();
    assert!(data.get("command").is_none(), "{data:?}");
    assert!(data.get("sudo_ambiguous").and_then(Value::as_str).is_some_and(|a| a.contains("command")), "{data:?}");
    let rig = rig_named(&records, V2, Model::default(), false, ("021", "nas-a.example.test"));
    let live = rig.open_without_review(26);
    live.close(at(27)).unwrap();
    let outcomes = decisions(&rig.state);
    let of = |record: i64| outcomes.iter().find(|(r, _)| *r == record).map(|(_, o)| o.clone()).unwrap_or_default();
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(rig.state.join("agent-evidence.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let rules: Vec<(i64, Option<i64>, Option<i64>)> = db
        .prepare("SELECT record,rule_id,rule_level FROM agent_decisions ORDER BY record")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(of(2), "routine", "the approved command written plainly: {outcomes:?} {rules:?}");
    assert_ne!(of(3), "routine", "read two ways: {outcomes:?}");
    assert!(!of(3).is_empty(), "decided: {outcomes:?}");
}

/// A tailed line the sensor masked (spud-agent 1487713) carries `text_masked`: the manager stores
/// the record with it as sent, decides it as it decides the same line without it, and the line's
/// decoded facts are the same.
#[test]
fn a_masked_tailed_line_is_stored_with_its_count_and_decided_as_before() {
    let line = r#"192.0.2.10 - - [14/Nov/2023:22:13:23 +0000] "GET /login?user=user1&password=[REDACTED] HTTP/1.1" 404 512 "-" "agent1""#;
    let plain = tailed(1, WEB_LOG, line);
    let mut masked: serde_json::Value = serde_json::from_str(&spud_proto::canonical::to_string(&tailed(2, WEB_LOG, line))).unwrap();
    masked["data"]["text_masked"] = 1.into();
    let masked = strict(&masked);
    let asset = spud_ingest::agent_alert::Asset { id: "002", name: "host1", manager: "m" };
    let data = |v: &Value| match spud_ingest::agent_alert::project(&asset, v).unwrap() {
        spud_ingest::agent_alert::Projection::Candidate(m) => m.get("data").cloned(),
        _ => None,
    };
    assert!(data(&plain).is_some());
    assert_eq!(data(&plain), data(&masked), "the same decoded facts");
    let rig = rig_named(&[plain, masked], V2, Model::default(), false, ("002", "host1"));
    let live = rig.open_without_review(26);
    live.close(at(27)).unwrap();
    let outcomes = decisions(&rig.state);
    assert_eq!(outcomes.len(), 2, "{outcomes:?}");
    assert_eq!(outcomes[0].1, outcomes[1].1, "decided alike: {outcomes:?}");
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(rig.state.join("agent-evidence.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let stored: Vec<Vec<u8>> =
        db.prepare("SELECT record FROM agent_records ORDER BY id").unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    assert_eq!(stored.len(), 2);
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    assert!(!text(&stored[0]).contains("text_masked"));
    assert!(text(&stored[1]).contains("\"text_masked\":1"), "{}", text(&stored[1]));
}

// ------------------------------------------------------------------ the shape the exam knows

/// The manager's documents against the reviewer exam's shape tables
/// (`spud_ai::evidence_v2::shape`): the exam (`verdict-ev2-live`) is checked against the same
/// tables, so the two cannot drift apart silently (review register M2).
///
/// **When this fails** after a change to what the manager gathers (a new member of a seed, a new
/// layer or layer combination, a new seed kind, other fixed words): the reviewer's exam no longer
/// shows what the reviewer is sent. Bring `spud_ai::evidence_v2::shape` along (its tables say
/// what the manager sends), then the exam (`spud-ai` `verdict_eval::ev2_live`: cases in the new
/// form, the set file regenerated), and measure the model on the new exam before such a build is
/// deployed. Do not loosen this test to make it pass.
mod shape {
    use super::*;
    use spud_ai::evidence_v2::{EvidenceV2, shape};
    use std::collections::{BTreeMap, BTreeSet};

    /// Disagreements with the exam's tables, kept here by name with their reason; each must still
    /// happen, so a fix removes it. Version 1 documents (`instruction_version` absent or 1): the
    /// history's `stayed_open` leaves out the would-close endings that `same_kind_here` counts
    /// (`history_stayed_open_differs`), as before M8 and on purpose: M8 is part of the request
    /// change and is measured with version 2 (decision K1, 2026-11-29), so version 1 requests stay
    /// byte for byte as they were. The exam stands for version 2.
    pub(super) const KNOWN_V1: &[&str] = &["history_stayed_open_differs"];
    /// Version 2 documents: none (M8: a would-close ending counts as stayed open, `src/history.rs`,
    /// `shown_in`).
    pub(super) const KNOWN_V2: &[&str] = &[];

    /// What the manager produced: each document's seed kind, its layers (without
    /// `explain_context`), whether it was explained, and its seed's members.
    #[derive(Default)]
    pub(super) struct Produced {
        pub combinations: BTreeMap<String, BTreeSet<(Vec<String>, bool)>>,
        pub members: BTreeMap<String, BTreeSet<String>>,
        pub problems: BTreeSet<String>,
        pub documents: usize,
        /// The forms seen: `trial`, `announced`, `near_binding`, `case_members`, `bare`.
        pub forms: BTreeSet<&'static str>,
    }

    impl Produced {
        /// Check one document the manager made, a request's `evidence` or an exported case's.
        pub fn add(&mut self, doc: &serde_json::Value) {
            let doc = EvidenceV2::from_slice(serde_json::to_string(doc).unwrap().as_bytes()).unwrap();
            self.documents += 1;
            let kind = doc.seed_kind().unwrap().code().to_owned();
            for p in shape::check_shape(&doc) {
                self.problems.insert(p);
            }
            let kinds: Vec<String> = doc.items()[1..].iter().map(|i| i.kind.clone()).collect();
            let text = spud_proto::canonical::to_string(doc.data());
            for (form, mark) in [
                ("trial", r#"\"trial\":true"#),
                ("announced", r#"\"marker\":\"announced\""#),
                ("near_binding", r#"\"near_binding\":{"#),
                ("case_members", r#""kind":"case_members""#),
            ] {
                if text.contains(mark) {
                    self.forms.insert(form);
                }
            }
            if kinds.is_empty() {
                self.forms.insert("bare");
            }
            let explained = kinds.iter().any(|k| k == "explain_context");
            let layers = kinds.into_iter().filter(|k| k != "explain_context").collect();
            self.combinations.entry(kind.clone()).or_default().insert((layers, explained));
            let items = doc.data().get("items").and_then(Value::as_array).unwrap();
            let seed: serde_json::Value = serde_json::from_str(items[0].get("message").and_then(Value::as_str).unwrap()).unwrap();
            let members = self.members.entry(kind).or_default();
            for part in ["what", "untrusted"] {
                for k in seed.get(part).and_then(serde_json::Value::as_object).into_iter().flat_map(|m| m.keys()) {
                    members.insert(format!("{part}.{k}"));
                }
            }
        }
        pub fn requests(&mut self, model: &Model) {
            for r in model.requests() {
                self.add(&r["evidence"]);
            }
        }
        pub fn export(&mut self, file: &serde_json::Value) {
            for case in exported(file) {
                self.add(&case["evidence"]);
            }
        }
        /// Every layer combination and seed member produced is one the tables hold.
        pub fn check(&self, known: &[&str]) {
            eprintln!("shape: {} documents", self.documents);
            for (kind, combos) in &self.combinations {
                for (layers, explained) in combos {
                    eprintln!("shape: {kind} {layers:?} explained={explained}");
                }
            }
            for (kind, members) in &self.members {
                eprintln!("shape: {kind} members {members:?}");
            }
            // A disagreement the manager's side looks wrong on, kept here by name until it is
            // decided; each must still happen, so a fix removes it from this list.
            for k in known {
                assert!(self.problems.contains(*k), "{k} no longer happens: take it out of the known list");
            }
            let unknown: Vec<&String> = self.problems.iter().filter(|p| !known.contains(&p.as_str())).collect();
            assert!(unknown.is_empty(), "documents the exam's tables do not know: {unknown:?}");
            // Every kind and form this test is meant to show was made.
            for k in shape::KINDS {
                assert!(self.combinations.contains_key(k.kind), "no {} document", k.kind);
                if k.explained {
                    assert!(self.combinations[k.kind].iter().any(|(_, e)| *e), "no {} explained", k.kind);
                }
            }
            for form in ["trial", "announced", "near_binding", "case_members", "bare"] {
                assert!(self.forms.contains(form), "no document with {form}");
            }
            for (kind, combos) in &self.combinations {
                let held = shape::kind(kind).unwrap_or_else(|| panic!("seed kind {kind} not in the tables"));
                for (layers, explained) in combos {
                    let layers: Vec<&str> = layers.iter().map(String::as_str).collect();
                    assert!(held.combinations.contains(&layers.as_slice()), "{kind}: {layers:?}");
                    assert!(!explained || held.explained, "{kind}: explained");
                }
                for m in &self.members[kind] {
                    let (part, k) = m.split_once('.').unwrap();
                    let list = if part == "what" { held.what } else { held.untrusted };
                    assert!(list.contains(&k), "{kind}: {m}");
                }
            }
        }
    }
}

/// A site like a running one: the machine has no role (a sensor's machine has none in the site
/// today), the network sensor and the flow, gateway and storage inputs are on, and the gateway's
/// and the storage appliance's context files are read.
fn rig_like_a_site(records: &[Value], model: Model, fold: bool, cases: &str, extra: &dyn Fn(&Path) -> String) -> Rig {
    rig_like_a_site_in(V2, records, model, fold, cases, extra)
}

/// [`rig_like_a_site`] with this `[review]` text.
fn rig_like_a_site_in(review: &str, records: &[Value], model: Model, fold: bool, cases: &str, extra: &dyn Fn(&Path) -> String) -> Rig {
    rig_device(records, review, model, fold, ("002", "host1"), cases, "address=\"192.0.2.50\"\n", extra)
}

/// One network sensor record of `kind` between the machine (192.0.2.50) and `remote`, emitted at
/// `emitted` seconds, as the sensor writes it.
fn net_record(kind: &str, remote: &str, emitted: f64, n: u64) -> String {
    use spud_netsensor::record::{Body, ConnBody, DnsBody, HttpBody, HttpMethod, Record, ServiceSet, TlsBody, Transport};
    let body = match kind {
        "conn" => Body::Conn(ConnBody {
            duration: Some(1.5),
            orig_bytes: Some(100),
            resp_bytes: Some(2000),
            orig_pkts: Some(4),
            resp_pkts: Some(5),
            conn_state: None,
            service: ServiceSet::SSL,
            missed_bytes: Some(0),
        }),
        "dns" => Body::Dns(DnsBody { qtype: Some(1), rcode: Some(0), rejected: false }),
        "tls" => Body::Tls(TlsBody { version: Some(0x0304), cipher: Some(0x1301), resumed: false, established: true }),
        _ => Body::Http(HttpBody { method: Some(HttpMethod::Get), status_code: Some(200), request_body_len: 0, response_body_len: 512 }),
    };
    let record = Record {
        ts_ns: ((emitted - 2.0) * 1e9) as u64,
        uid: format!("C{n}abc"),
        orig_h: "192.0.2.50".parse().unwrap(),
        orig_p: 40_000,
        resp_h: remote.parse().unwrap(),
        resp_p: if kind == "dns" { 53 } else { 443 },
        transport: if kind == "dns" { Transport::Udp } else { Transport::Tcp },
        body,
    };
    String::from_utf8(record.to_canonical(emitted).unwrap()).unwrap()
}

/// The network sensor's file (records of every kind around the test's records), the gateway,
/// storage and flow inputs, and the two context files: a who-did-it row for the storage event and
/// the gateway's own title for its unnamed class.
fn every_input(base: &Path) -> String {
    let net = base.join("net-records.jsonl");
    let mut lines = Vec::new();
    for (k, kind) in ["conn", "dns", "http", "tls"].iter().enumerate() {
        for t in [1_699_999_900.0, 1_700_000_005.0, (NOW - 120) as f64] {
            lines.push(net_record(kind, "198.51.100.20", t, (k as u64) * 10 + (t as u64 % 7)));
        }
    }
    fs::write(&net, lines.join("\n") + "\n").unwrap();
    let gateway: serde_json::Value = serde_json::from_str(&gateway_event()).unwrap();
    let storage: serde_json::Value = serde_json::from_str(NAS).unwrap();
    let audit = base.join("audit-context.jsonl");
    let storage_id = storage["event_id"].as_str().unwrap();
    let server = "nas-a.example.test";
    let row = serde_json::json!({
        "schema": spud_ingest::event_context::TRUENAS_AUDIT_CONTEXT_SCHEMA,
        "id": spud_ingest::event_context::audit_context_id(server, storage_id), "server": server, "service": "SYSTEM",
        "event_id": storage_id, "audit_id": "00000000-0000-4000-8000-0000000000a1", "time": 1000, "success": false,
        "state": "ok", "select": "detail", "username": "svc-backup", "user_id": 3001, "action": "/usr/local/sbin/replicate",
        "action_note": "arguments_dropped", "session": "41", "address": "192.0.2.40",
    });
    fs::write(&audit, format!("{row}\n")).unwrap();
    let gateway_id = gateway["event_id"].as_str().unwrap();
    let title = serde_json::json!({
        "schema": spud_ingest::event_context::GATEWAY_EVENT_CONTEXT_SCHEMA,
        "id": spud_ingest::event_context::gateway_context_id(gateway_id), "event_id": gateway_id,
        "class": gateway["signature_id"], "direction": null, "direction_reason": null, "class_title": "Client roamed between access points",
        "extension_keys": ["src"],
    });
    let context = base.join("gateway-context.jsonl");
    fs::write(&context, format!("{title}\n")).unwrap();
    format!(
        "{}[feeds.netsensor]\npath={net:?}\nagent_id=\"002\"\n[feeds.truenas_audit_context]\npath={audit:?}\n[feeds.gateway_context]\npath={context:?}\n",
        three_inputs(base)
    )
}

/// A file change whose record carries the file's own answer from the package database, so the
/// manager can explain it.
fn file_changed_from_package(n: i64, ms: i64) -> Value {
    let mut e: serde_json::Value =
        serde_json::from_str(&spud_proto::canonical::to_string(&file_changed(n, "pam", "/etc/pam.d", "common-auth", NEW_SHA, ms))).unwrap();
    e["data"]["owner_package"] = "libpam-runtime".into();
    e["data"]["matches_package"] = true.into();
    e["data"]["package_check"] = "compared".into();
    strict(&e)
}

/// Every seed kind the manager shows a reviewer, in the forms it really makes them, from its own
/// gathering code on made-up stores: what it sends the reviewer and what the export writes are
/// forms the exam's tables know. See [`shape`] for what to do when this fails.
#[test]
fn every_document_the_manager_makes_is_a_form_the_reviewer_s_exam_knows() {
    // The exam stands for version 2; version 1 keeps its one known difference (`KNOWN_V1`).
    produce(V2).check(shape::KNOWN_V1);
    produce(&format!("{V2}instruction_version = 2\n")).check(shape::KNOWN_V2);
}

/// Every document the manager makes for the exam's shape test, with this `[review]` text.
fn produce(review: &str) -> shape::Produced {
    let mut produced = shape::Produced::default();

    // Every kind on one machine, every input on: logins and a session, a sudo line, a program
    // start, a file change the package database explains, a tailed line, a tailed line the
    // source sends no text for, a journal line the sensor could not read; the gateway, storage
    // and flow inputs.
    let records = [
        journal(1, "sshd", ACCEPTED),
        journal(2, "sshd", FAILED),
        journal(3, "sshd", SESSION),
        journal(4, "sudo", SUDO_PASSWORD),
        audit_exec(5, &["dash", "/srv/example/bin/job.sh", "--token", "[REDACTED]"], 1),
        file_changed_from_package(6, 1_700_000_006_000),
        file_changed(7, "systemd", "/etc/systemd/system", "update-helper.service", NEW_SHA, 1_700_000_007_000),
        tailed(8, WEB_LOG, WEB_LINE),
        tailed_without_text(9, WEB_LOG),
        strict(&fixture(5, 10)),
    ];
    let rig = rig_like_a_site_in(review, &records, Model::default(), false, "shadow", &every_input);
    let mut live = rig.open();
    let t = rig.review(&mut live, 26, 20);
    produced.requests(&rig.model);
    produced.export(&rig.export_all("every.json", t));
    live.close(at(t + 10)).unwrap();

    // Folded cases (a login and its session, a burst of file changes) and an announced change.
    let app = "/opt/example/app";
    let mut records = vec![
        journal(1, "sshd", ACCEPTED),
        journal(2, "sshd", SESSION),
        file_changed(3, "custom", app, "bin/app-server", NEW_SHA, 1_700_000_003_000),
    ];
    for k in 0..20 {
        records.push(file_changed(10 + k, "custom", "/srv/example/shared", &format!("sheet-{k:03}.conf"), NEW_SHA, 1_700_000_100_000 + k * 200));
    }
    records.push(file_changed(4, "custom", app, "bin/app-server", &OLD_SHA.replace('2', "3"), 1_700_000_300_000));
    let rig = rig_like_a_site_in(review, &[], Model { cite_members: true, ..Model::default() }, true, "shadow", &every_input);
    let mut live = rig.open();
    let request = spudd::announce::Request {
        asset: "002",
        path: "/opt/example/app/bin/app-server",
        sha256: NEW_SHA,
        valid_seconds: 900,
        reason: "upgrade app server to the new build",
    };
    spudd::announce::announce(&rig.state, &request, 1_700_000_000).unwrap();
    rig.append(&records, 1);
    for t in 26..=60 {
        live.poll(at(t)).unwrap();
    }
    live.poll(at(400)).unwrap();
    produced.export(&rig.export_all("folded.json", 401));
    rig.review(&mut live, 401, 12);
    produced.requests(&rig.model);
    live.close(at(1000)).unwrap();

    // A near routine binding: the example site approves one sudo command for its administrator on
    // agent 021; another command of that administrator is near it. The gateway, storage and flow
    // inputs without their context files and without the network sensor: a storage event is a
    // bare seed.
    let line = "exadmin : TTY=pts/0 ; PWD=/srv/example/admin ; USER=root ; COMMAND=/usr/bin/apt-get update";
    let records = [journal_at(1, "sudo", line, NOW - 120), journal_at(2, "sudo", line, NOW - 60)];
    let rig = rig_device(&records, review, Model::default(), false, ("021", "nas-a.example.test"), "shadow", "", &three_inputs);
    let mut live = rig.open();
    let t = rig.review(&mut live, 26, 8);
    produced.requests(&rig.model);
    produced.export(&rig.export_all("near.json", t));
    live.close(at(t + 10)).unwrap();

    // Earlier cases of the same kind that ended (in trial): a sudo command run every hour.
    let start = NOW - 13 * 3600;
    let mut records: Vec<Value> = (0..12).map(|k| journal_at(k + 1, "sudo", BUILD, start + k * 3600)).collect();
    records.push(journal_at(13, "sudo", BUILD, NOW - 60));
    let rig = rig_like_a_site_in(review, &records, Model { expected: true, ..Model::default() }, false, "shadow", &|_| String::new());
    let mut live = rig.open();
    let t = rig.review(&mut live, 26, 14);
    for d in [1, 2] {
        live.upkeep(at(t + d * DAY + 100)).unwrap();
    }
    live.close(at(t + 2 * DAY + 300)).unwrap();
    produced.requests(&rig.model);
    produced.export(&rig.export_all("history.json", t + 2 * DAY + 300));

    // A program start with an audit SOCKADDR peer on its own (Wave 39D): fits inside the 4k
    // budget with `explain_context` intact even under instruction version 2.
    let mut sock_exec: serde_json::Value =
        serde_json::from_str(&spud_proto::canonical::to_string(&audit_exec(1, &["curl", "https://example.invalid"], 0))).unwrap();
    sock_exec["data"]["sockaddr"] = serde_json::json!({"addr_family": "ipv4", "remote_ip": "198.51.100.20", "remote_port": 443});
    let rig = rig_like_a_site_in(review, &[strict(&sock_exec)], Model::default(), false, "shadow", &|_| String::new());
    let mut live = rig.open();
    let t = rig.review(&mut live, 26, 4);
    produced.requests(&rig.model);
    produced.export(&rig.export_all("program-sockaddr.json", t));
    live.close(at(t + 10)).unwrap();

    produced
}

/// An exported case carries exactly the document the reviewer is sent, `explain_context`
/// included: a file change the package database explains and one it does not, a storage event
/// with its who-did-it row and a gateway event with its class's title. When the context store
/// cannot be read, both drop the layer (named not available) and keep the case.
#[test]
fn an_exported_case_carries_the_explanation_the_reviewer_is_shown() {
    let records = [
        file_changed_from_package(1, 1_700_000_001_000),
        file_changed(2, "systemd", "/etc/systemd/system", "update-helper.service", NEW_SHA, 1_700_000_002_000),
    ];
    let rig = rig_like_a_site(&records, Model::default(), false, "shadow", &every_input);
    let mut live = rig.open();
    let t = rig.review(&mut live, 26, 10);
    live.close(at(t)).unwrap();
    let requests = rig.model.requests();
    let file = rig.export_all("explained.json", t);
    let explained = |doc: &serde_json::Value| item(doc, "explain_context").is_some();
    let mut seen = std::collections::BTreeSet::new();
    let mut file_parts = std::collections::BTreeSet::new();
    for request in &requests {
        let doc = &request["evidence"];
        let case = exported(&file).iter().find(|c| c["seed"] == doc["items"][0]["event_id"]).unwrap_or_else(|| panic!("not exported: {doc}"));
        assert_eq!(masked(&case["evidence"]), masked(doc), "the export holds what the reviewer is sent");
        let kind = doc["items"][0]["kind"].as_str().unwrap().to_owned();
        seen.insert((kind.clone(), explained(doc)));
        if kind == "file_change" {
            let ex = item(doc, "explain_context").unwrap();
            file_parts.insert((ex.get("package_database").is_some(), ex.get("network_peers").is_some()));
        }
    }
    for want in [("file_change", true), ("flow_alert", true), ("storage_audit", true), ("gateway_event", true)] {
        assert!(seen.contains(&(want.0.to_owned(), want.1)), "{want:?} in {seen:?}");
    }
    // With network peers present (Wave 39D), both file changes carry `network_peers`, while only
    // the package-owned one carries `package_database`.
    assert_eq!(file_parts, std::collections::BTreeSet::from([(true, true), (false, true)]), "{file_parts:?}");
    // Without package database or network peers, an unexplained file change has no `explain_context`
    // in either review or export.
    let bare = rig_like_a_site(
        &[file_changed(2, "systemd", "/etc/systemd/system", "update-helper.service", NEW_SHA, 1_700_000_002_000)],
        Model::default(),
        false,
        "shadow",
        &|_| String::new(),
    );
    let mut bare_live = bare.open();
    let bt = bare.review(&mut bare_live, 26, 4);
    bare_live.close(at(bt)).unwrap();
    let bare_req = bare.model.requests();
    assert_eq!(bare_req.len(), 1);
    assert!(!explained(&bare_req[0]["evidence"]));
    let bare_exp = bare.export_all("bare.json", bt);
    assert_eq!(masked(&exported(&bare_exp)[0]["evidence"]), masked(&bare_req[0]["evidence"]));

    // The storage and gateway context store unreadable: the export names the layer not available,
    // as review does (the same read and the same rule, `review_gather::add_explain`), and keeps
    // the cases.
    let store = rig.state.join("event-context.sqlite");
    for side in ["-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{side}", store.display()));
    }
    fs::write(&store, b"not a database").unwrap();
    let busy = rig.export_all("unreadable.json", t + 10);
    for kind in ["storage_audit", "gateway_event"] {
        let case = exported(&busy).iter().find(|c| c["evidence"]["items"][0]["kind"] == kind).unwrap_or_else(|| panic!("{kind} not exported"));
        let doc = &case["evidence"];
        assert!(!explained(doc), "{kind}");
        assert!(doc["not_shown"].as_array().unwrap().contains(&serde_json::json!({"layer": "explain_context", "why": "not_available"})), "{kind}: {doc}");
    }
}

// ------------------------------------------------------------ a device renumbering (2026-12-02)

/// A file-watch record in a trust group (`sudoers`) as the sensor writes it after a restart that
/// gave the root filesystem another device number: `replaced`, `changed == ["inode"]`, the old and
/// new entries equal but for `device`. `edit` changes it into one of the cases that is not that.
fn renumbered(n: i64, edit: impl FnOnce(&mut serde_json::Value)) -> Value {
    let mut e = fixture(12, n);
    let data = &mut e["data"];
    data["group"] = "sudoers".into();
    data["root_id"] = "sudoers".into();
    data["change"] = "replaced".into();
    data["changed"] = serde_json::json!(["inode"]);
    data["path"] = text_field(&format!("file-{n}"));
    let old = data["old"].clone();
    data["new"] = old.clone();
    // Invented numbers on a block device (major 253 both sides).
    data["old"]["device"] = 64780.into();
    data["new"]["device"] = 64779.into();
    data["old"]["inode"] = 1234.into();
    data["new"]["inode"] = 1234.into();
    edit(&mut e);
    strict(&e)
}

/// A decision row: `(record, outcome, code, native code, native level)`.
type DecidedRow = (i64, String, Option<String>, Option<String>, Option<i64>);

/// The decision rows.
fn decided_with_codes(state: &Path) -> Vec<DecidedRow> {
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(state.join("agent-evidence.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    db.prepare("SELECT record,outcome,code,native_code,native_level FROM agent_decisions ORDER BY record")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A file whose device number alone changed is evidence only under its own code: no
/// would-be case, no level from either opinion, counted per device and day and in health, and not
/// in the day's high count. So is the same seen by the root reader, a folder or a symbolic link
/// (no content hash), and a move to another block device's major number. A record that differs
/// from it in any one way is decided exactly as such a record is without this check (a would-be
/// case at level 10 for a trust file): another `ctime_ns`, inode, content or size, `changed` with
/// more than `inode`, no `old`, no `old.device`, equal devices, a device given as text, another
/// kind, a `replaces`, a state other than present, and an anonymous device (major 0, where a
/// FUSE or network filesystem sits) on either side or both.
#[test]
fn a_file_whose_device_number_alone_changed_is_evidence_only() {
    type Edit = Box<dyn Fn(&mut serde_json::Value)>;
    let positives: Vec<(&str, Edit)> = vec![
        ("the device number alone", Box::new(|_| {})),
        ("seen by the root reader", Box::new(|e| e["data"]["observed_by"] = "root_reader".into())),
        ("a folder, no content hash", Box::new(|e| {
            for side in ["old", "new"] {
                e["data"][side]["kind"] = "dir".into();
                e["data"][side]["sha256"] = serde_json::Value::Null;
                e["data"][side]["hash_status"] = "dir".into();
            }
        })),
        ("a symbolic link, the same target", Box::new(|e| {
            for side in ["old", "new"] {
                e["data"][side]["kind"] = "symlink".into();
                e["data"][side]["sha256"] = serde_json::Value::Null;
                e["data"][side]["hash_status"] = "link".into();
                e["data"][side]["link_sha256"] = OLD_SHA.into();
            }
        })),
        ("another block device's major", Box::new(|e| e["data"]["new"]["device"] = 65035.into())),
    ];
    let negatives: Vec<(&str, Edit)> = vec![
        ("ctime_ns one nanosecond apart", Box::new(|e| e["data"]["new"]["ctime_ns"] = (1_700_000_400_000_000_001_i64).into())),
        ("another inode", Box::new(|e| e["data"]["new"]["inode"] = 1235.into())),
        ("another content", Box::new(|e| e["data"]["new"]["sha256"] = NEW_SHA.into())),
        ("changed names size too (fails the length check)", Box::new(|e| {
            e["data"]["changed"] = serde_json::json!(["inode", "size"]);
            e["data"]["new"]["size"] = 11.into();
        })),
        ("only the new size differs (fails the equality)", Box::new(|e| e["data"]["new"]["size"] = 11.into())),
        ("no old entry", Box::new(|e| e["data"]["old"] = serde_json::Value::Null)),
        ("no old device", Box::new(|e| {
            e["data"]["old"].as_object_mut().unwrap().remove("device");
        })),
        ("equal devices", Box::new(|e| e["data"]["new"]["device"] = 64780.into())),
        ("a device given as text", Box::new(|e| e["data"]["new"]["device"] = "64779".into())),
        ("another kind", Box::new(|e| e["data"]["new"]["kind"] = "other".into())),
        ("a replacement named", Box::new(|e| {
            e["data"]["replaces"] = serde_json::json!({"how": "rename", "sha256": OLD_SHA, "inode": 1234, "removed_ms": null});
        })),
        ("a state other than present", Box::new(|e| e["data"]["state"] = "absent".into())),
        ("an anonymous device before", Box::new(|e| e["data"]["old"]["device"] = 32.into())),
        ("an anonymous device after", Box::new(|e| e["data"]["new"]["device"] = 45.into())),
        ("anonymous devices both sides", Box::new(|e| {
            e["data"]["old"]["device"] = 32.into();
            e["data"]["new"]["device"] = 45.into();
        })),
    ];
    let mut records = Vec::new();
    let mut names = Vec::new();
    for (name, edit) in positives.iter().chain(negatives.iter()) {
        let n = i64::try_from(records.len()).unwrap() + 1;
        records.push(renumbered(n, |e| edit(e)));
        names.push(*name);
    }
    let positive = positives.len();
    let quiet = rig(&records, V2, Model::default());
    let live = quiet.open_without_review(26);
    let rows = decided_with_codes(&quiet.state);
    assert_eq!(rows.len(), names.len(), "{rows:?}");
    for (row, name) in rows.iter().zip(&names) {
        let got = (row.1.as_str(), row.2.as_deref(), row.3.as_deref(), row.4);
        if usize::try_from(row.0).unwrap() <= positive {
            assert_eq!(got, ("evidence_only", Some("fim_device_renumbered"), None, None), "{name}: {row:?}");
        } else {
            assert_eq!(got, ("would_be_case", None, Some("sg-trust-change-v1"), Some(10)), "{name}: {row:?}");
        }
    }
    // Counted: in health since the store began, and per device on the day, beside the other
    // decision counts; the day's high count holds the others only.
    let health = live.health(at(30)).unwrap();
    let decide = &health["agent_cases"];
    let (p, n) = (positive as u64, (names.len() - positive) as i64);
    assert_eq!((decide["device_renumbered"].as_u64(), decide["evidence_only_codes"]["fim_device_renumbered"].as_u64()), (Some(p), Some(p)), "{decide}");
    let db = spud_store::open_ro(
        &spud_store::DbPath::new(quiet.state.join("agent-evidence.sqlite")).unwrap(),
        &spud_store::OpenOptions::read_only(),
    )
    .unwrap();
    let named = |name: &str| -> i64 {
        db.query_row("SELECT coalesce(sum(count),0) FROM agent_decision_days WHERE name=?1", [name], |r| r.get(0)).unwrap()
    };
    let p = p as i64;
    assert_eq!((named("fim_device_renumbered"), named("high"), named("outcome:evidence_only"), named("outcome:would_be_case")), (p, n, p, n));
}
