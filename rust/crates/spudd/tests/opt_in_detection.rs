//! `[detection]`: the detectors the owner can turn on, from a sensor's own record to a case.
//!
//! Safe by construction: every record is synthetic and stays in a private temporary directory,
//! and addresses are the documentation ranges (RFC 5737, RFC 3849). Each agent record travels the
//! manager's real path (the gateway's export line, the evidence store, the real projection
//! `spud_ingest::agent_alert::project`, the rule engine, the decision, the queue) and each alert
//! line the alert file's. Nothing is injected.
#![forbid(unsafe_code)]
use serde_json::{Value as Json, json};
use spud_proto::{strict::Limits, types::Timestamp};
use spudd::{
    agent_decide::{self, DecisionLine},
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
};

const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const NOW: i64 = 1_800_000_300;
/// The first record of a burst; everything below is before `NOW`.
const T: i64 = 1_800_000_000;
const ATTACKER: &str = "198.51.100.66";
/// What connects to the decoy port, which only ever listens on an internal address.
const PEER: &str = "2001:db8::66";

const CANARY: &str = "sg-internal-canary-v1";
const RECON: &str = "sg-agentic-recon-burst-v1";
const CHAIN: &str = "sg-agentic-credential-chain-v1";

const ABSENT: &str = "";
const BOTH_OFF: &str = "[detection]\nenable_agentic_correlation=false\nenable_internal_canary_alerts=false\n";
const BOTH_ON: &str = "[detection]\nenable_agentic_correlation=true\nenable_internal_canary_alerts=true\n";
const CANARY_ONLY: &str = "[detection]\nenable_internal_canary_alerts=true\n";
const AGENTIC_ONLY: &str = "[detection]\nenable_agentic_correlation=true\n";

const STEPS: &str = "sg-chain-auth-exec-persist-v1";
const PRIVILEGE: &str = "sg-chain-priv-persist-v1";
const TRUST: &str = "sg-trust-change-v1";
const NEWER_OFF: &str = "[detection]\nenable_cross_source_chains=false\nenable_ingest_burst_rollup=false\n";
const CHAINS: &str = "[detection]\nenable_cross_source_chains=true\n";
const ROLLUP: &str = "[detection]\nenable_ingest_burst_rollup=true\n";
const ALL_ON: &str = "[detection]\nenable_agentic_correlation=true\nenable_internal_canary_alerts=true\n\
    enable_cross_source_chains=true\nenable_ingest_burst_rollup=true\n";

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(NOW + n).unwrap()
}
fn dir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

// --- records ------------------------------------------------------------------------------

/// One event document as a sensor sends it, observed `seconds` after `T`.
fn event(source: &str, seconds: i64, route: &str, data: Json) -> Json {
    json!({"schema": spud_ingest::agent_alert::EVENT_SCHEMA, "source": source, "data": data, "event_id": "evt-filled-in-later",
           "observed_ms": (T + seconds) * 1000, "route": route})
}
/// A journal line of the named program, as the sensor's journal reader writes one.
fn journal(seconds: i64, program: &str, message: &str) -> Json {
    let sha = spud_proto::digest::sha256_hex(message.as_bytes()).as_str().to_owned();
    event(
        "journal",
        seconds,
        "alert",
        json!({"boot_id": "boot0", "claimed_fields": {
            "MESSAGE": {"bytes": message.len(), "encoding": "utf8", "sha256": sha, "truncated": false, "value": message},
            "SYSLOG_IDENTIFIER": program},
          "content_collected": true, "cursor": "s=fixture;i=1;b=1;m=1;t=1;x=1", "endpoint_authenticated": false,
          "imported_claims": {}, "native_reader_origin": true, "realtime_us": (T + seconds) * 1_000_000,
          "selector": {"identity": "verified", "profile": program, "reason": "profile_match"}, "stream": "journal1",
          "trusted_journal_fields": {"_COMM": program, "_EXE": format!("/usr/sbin/{program}"), "_HOSTNAME": "host1", "_UID": "0"}}),
    )
}
/// A request in a followed web server log.
fn web(seconds: i64, url: &str, status: u16) -> Json {
    let line =
        format!("{ATTACKER} - - [15/Jan/2027:08:00:00 +0000] \"GET {url} HTTP/1.1\" {status} 0 \"-\" \"probe/1\"");
    let sha = spud_proto::digest::sha256_hex(line.as_bytes()).as_str().to_owned();
    event(
        "tail",
        seconds,
        "alert",
        json!({"collector_id": "tail1", "content_collected": true, "device": 64768, "epoch": 1, "inode": 2002,
          "line": {"bytes": line.len(), "encoding": "utf8", "sha256": sha, "truncated": false, "value": line},
          "line_sha256": sha, "offset": seconds * 200, "path": "/srv/example/log/app/access.log"}),
    )
}
/// Sudo's own record of a refusal. `serial` absent: a record no case shape can be made from.
fn refused(seconds: i64, serial: Option<&str>) -> Json {
    let mut data = json!({"assembly_complete": true, "boot_id": "boot0", "collector_id": "audit1", "completion": "single",
        "epoch": 1, "native_origin_verified": true, "record_types": ["USER_CMD"],
        "process": {"auid": 1000, "pid": 900, "ses": 3, "uid": 1000},
        "user_record": {"exe": "/usr/bin/sudo", "res": "failed", "acct": "user1"}});
    if let Some(serial) = serial {
        data["serial"] = json!(serial);
    }
    event("audit", seconds, "alert", data)
}
/// A shell run by the web server's account.
fn web_shell(seconds: i64) -> Json {
    event(
        "audit",
        seconds,
        "alert",
        json!({"args_complete": true, "arguments_redacted": true, "assembly_complete": true, "boot_id": "boot0",
          "collector_id": "audit1", "completion": "eoe", "epoch": 1, "native_origin_verified": false,
          "executable": {"content_hashed": false, "file": "/usr/bin/dash", "path": "/usr/bin/dash", "path_matches_comm": true},
          "process": {"arch": "c000003e", "auid": 4_294_967_295u32, "comm": "dash", "egid": 33, "euid": 33, "exit": 0, "gid": 33,
            "key": "defense_exec", "pid": 4100, "ppid": 1, "ses": 4_294_967_295u32, "success": true, "syscall": 59,
            "tty": "(none)", "uid": 33},
          "record_types": ["EOE", "EXECVE", "SYSCALL"], "records": 3, "serial": "400"}),
    )
}

/// The sensor's canary records, the same members `spud-ingest/tests/canary.rs` accepts.
fn honeyfile_read(seconds: i64) -> Json {
    event(
        "canary",
        seconds,
        "alert",
        json!({"canary_kind": "honeyfile_touch", "canary_id": "hf-1", "label": "old_notes", "touch": "open", "observer": "audit",
          "actor": {"exe": "/usr/bin/cat", "comm": "cat", "pid": 501, "uid": 1000, "euid": 1000, "auid": null}, "success": true,
          "benign_excluded": false, "exclusion": null, "suppressed_before": 0, "occurrence": format!("boot0:{}.123:12", T + seconds)}),
    )
}
fn decoy_connect(seconds: i64) -> Json {
    event(
        "canary",
        seconds,
        "alert",
        json!({"canary_kind": "decoy_port_connect", "canary_id": "port-1", "label": "old_admin", "srcip": PEER, "srcport": 40000,
          "dstip": "fd00::5", "dstport": 2222, "connections": 3, "benign_excluded": false, "exclusion": null,
          "suppressed_before": 7, "occurrence": format!("r:{seconds}")}),
    )
}
/// The same read by a declared backup program, as the sensor sends it.
fn benign_read(seconds: i64) -> Json {
    let mut e = honeyfile_read(seconds);
    e["route"] = json!("retain_only");
    e["data"]["benign_excluded"] = json!(true);
    e["data"]["exclusion"] = json!("backup");
    e
}
/// Not of the shape a sensor writes: benign and an alert at once.
fn malformed(seconds: i64) -> Json {
    let mut e = benign_read(seconds);
    e["route"] = json!("alert");
    e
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
/// Eight failed logins, one that works, then a refused `su`.
fn credential_chain() -> Vec<Json> {
    let mut out: Vec<Json> = (0..8)
        .map(|i| journal(i * 4, "sshd", &format!("Failed password for user1 from {ATTACKER} port 40000 ssh2")))
        .collect();
    out.push(journal(40, "sshd", &format!("Accepted password for user1 from {ATTACKER} port 40000 ssh2")));
    out.push(journal(60, "su", "FAILED SU (to root) user1 on pts/0"));
    out
}

/// A watched file changed, as the sensor's file watch reports it.
fn file_change(seconds: i64, group: &str, root: &str, name: &str) -> Json {
    let side = |mtime: i64, fill: char| {
        json!({"size": 100, "mode": 0o100600, "uid": 0, "gid": 0, "inode": 77, "device": 64768,
               "mtime_ns": mtime * 1_000_000_000, "sha256": fill.to_string().repeat(64)})
    };
    event(
        "fim",
        seconds,
        "alert",
        json!({"kind": "fim_extended", "group": group, "root_id": format!("{group}-1"), "root_path": root, "change": "modified",
          "path": {"encoding": "utf8", "truncated": false, "value": name}, "initial_baseline": false,
          "old": side(T - 86_400, 'a'), "new": side(T + seconds, 'b')}),
    )
}
fn key_change(seconds: i64) -> Json {
    file_change(seconds, "authorized_keys", "/root/.ssh", "authorized_keys")
}
/// Login after failures, a shell of the web server's account, then `change`.
fn intrusion(change: Json) -> Vec<Json> {
    let mut out = credential_chain();
    out.pop();
    out.extend([web_shell(100), change]);
    out
}
/// A decoy secret was read: critical.
fn decoy_secret(seconds: i64) -> Json {
    event(
        "audit",
        seconds,
        "alert",
        json!({"kind": "secret_path_touch", "reason": "decoy", "matched_by": "name", "uid_change": false,
          "watch": {"label": "k", "path": "/etc/example.key", "folder": false, "decoy": true},
          "process": {"exe": "/usr/bin/cat", "uid": 0, "euid": 0}}),
    )
}
/// The black box lost data with no clear to explain it: integrity.
fn box_loss(seconds: i64) -> Json {
    let data = json!({"kind": "blackbox_loss", "status": "loss", "from_segment": 3, "through_segment": 3});
    event("blackbox", seconds, "alert", data)
}
/// `n` lines no rule makes a case of.
fn noise(n: usize) -> Vec<Json> {
    (0..n)
        .map(|i| {
            let text = format!("Connection closed by {ATTACKER} port {}", 40_000 + i);
            journal(i as i64 / 4, "sshd", &text)
        })
        .collect()
}

// --- the manager --------------------------------------------------------------------------

struct Rig {
    tmp: tempfile::TempDir,
    state: PathBuf,
    seq: i64,
}
impl Rig {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let state = dir(&tmp.path().join("shadow-manager-test"), 0o700);
        fs::write(tmp.path().join("alerts"), "").unwrap();
        dir(&tmp.path().join("gateway-export"), 0o750);
        dir(&tmp.path().join("manager-ack"), 0o750);
        Self { tmp, state, seq: 0 }
    }
    fn export(&self) -> PathBuf {
        self.tmp.path().join("gateway-export").join("export.jsonl")
    }
    /// The sensor's records arrive, in order.
    fn deliver(&mut self, events: &[Json]) {
        let path = self.export();
        let mut file = fs::OpenOptions::new().create(true).append(true).open(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        for e in events {
            self.seq += 1;
            let mut e = e.clone();
            e["event_id"] = json!(format!("evt-{:064x}", self.seq));
            let body = spud_proto::strict::parse(e.to_string().as_bytes(), &Limits::EVENT).unwrap();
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
                body,
            }
            .canonical_bytes(16_384)
            .unwrap();
            file.write_all(&gateway_listen::export_line(DEVICE, 1, self.seq, source, &record).unwrap()).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.sync_all().unwrap();
    }
    fn alerts(&self, lines: &[Json]) {
        let mut file = fs::OpenOptions::new().append(true).open(self.tmp.path().join("alerts")).unwrap();
        for line in lines {
            writeln!(file, "{line}").unwrap();
        }
        file.sync_all().unwrap();
    }
    fn site(&self, cases: &str, detection: &str) -> SiteConfig {
        let ack = self.tmp.path().join("manager-ack").join("consumer-ack.json");
        SiteConfig::from_toml_str(&format!(
            "{}\n[feeds.agents]\npath={:?}\nack={ack:?}\ncases={cases:?}\nfold=false\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n{detection}",
            spudd::site::testing::EXAMPLE_TOML,
            self.export(),
        ))
        .unwrap()
    }
    /// One life of the manager, from `from` until every hold has run out. Its health record.
    fn run(&mut self, cases: &str, detection: &str, from: i64) -> Json {
        self.run_with_later(cases, detection, from, &[])
    }
    /// The same, `later` arriving once every earlier record is decided.
    fn run_with_later(&mut self, cases: &str, detection: &str, from: i64, later: &[Json]) -> Json {
        let site = self.site(cases, detection);
        let options = LiveOptions {
            source: self.tmp.path().join("alerts"),
            state: self.state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        let mut live = Live::open(options, &site, site.collector_id(), at(from)).unwrap();
        let life = i64::try_from(agent_decide::DEFAULT_REORDER_SECONDS).unwrap() + 5;
        let mut end = from + life;
        for n in from..=end {
            live.poll(at(n)).unwrap();
        }
        if !later.is_empty() {
            self.deliver(later);
            for n in end + 1..=end + life {
                live.poll(at(n)).unwrap();
            }
            end += life;
        }
        let health = live.health(at(end)).unwrap();
        live.close(at(end)).unwrap();
        health
    }
    fn decisions(&self) -> Vec<DecisionLine> {
        let mut out = Vec::new();
        agent_decide::export_decisions(&self.state, 0, 253_402_300_799, &mut out).unwrap();
        out.split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| agent_decide::parse_decision_line(l).unwrap())
            .collect()
    }
    /// The stored cases.
    fn cases(&self) -> Vec<Json> {
        let db = self.db("shadow-queue.sqlite");
        let mut s = db.conn().prepare("SELECT body FROM events ORDER BY created,id").unwrap();
        s.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|b| serde_json::from_str(&b.unwrap()).unwrap())
            .collect()
    }
    /// The stored rule-engine state of one input: schema, digest and bytes.
    fn checkpoint(&self, db: &str) -> (String, String, Vec<u8>) {
        self.db(db)
            .conn()
            .query_row("SELECT schema,sha256,CAST(body AS BLOB) FROM detect_state WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap()
    }
    fn db(&self, name: &str) -> spud_store::Db {
        spud_store::open_ro(
            &spud_store::DbPath::new(self.state.join(name)).unwrap(),
            &spud_store::OpenOptions::read_only(),
        )
        .unwrap()
    }
}

/// `events` delivered to a fresh manager with `[detection]` text `detection`.
fn decide(events: &[Json], detection: &str) -> (Rig, Json) {
    let mut rig = Rig::new();
    rig.deliver(events);
    let health = rig.run("on", detection, 0);
    assert_eq!(rig.decisions().len(), events.len(), "every record is decided once");
    (rig, health)
}
fn named(cases: &[Json], code: &str) -> Vec<Json> {
    cases.iter().filter(|c| c["signature_id"] == code).cloned().collect()
}
/// (record, outcome, code, rule id, named by, second opinion, its level).
type Row = (i64, String, Option<String>, Option<u32>, Option<String>, Option<String>, Option<u8>);
/// What was decided of each record, without when.
fn outcomes(rig: &Rig) -> Vec<Row> {
    rig.decisions()
        .into_iter()
        .map(|d| (d.record, d.outcome, d.code, d.rule_id, d.named_by, d.native_code, d.native_level))
        .collect()
}

// --- canaries -----------------------------------------------------------------------------

#[test]
fn a_touched_canary_is_a_high_case_when_enabled() {
    for detection in [CANARY_ONLY, BOTH_ON] {
        let (rig, health) = decide(&[honeyfile_read(0), decoy_connect(5)], detection);
        for d in rig.decisions() {
            assert_eq!((d.outcome.as_str(), d.admission.as_deref()), ("case", Some("admitted")), "{d:?}");
            assert_eq!(
                (d.named_by.as_deref(), d.native_code.as_deref(), d.native_level),
                (Some("native"), Some(CANARY), Some(10))
            );
            assert_eq!((d.rule_id, d.routine), (None, false));
        }
        let cases = named(&rig.cases(), CANARY);
        assert_eq!(cases.len(), 2);
        for c in &cases {
            assert_eq!(c["manager_input"], agent_decide::INPUT_NAME);
            assert_eq!(c["detector_severity"], "high");
            assert_eq!(c["signature"], spud_detect::canary::CANARY_DESCRIPTION);
        }
        assert_eq!(cases.iter().filter(|c| c["src_ip"] == PEER).count(), 1);
        let found = &health["agent_cases"]["opt_in_detection"];
        assert_eq!((found["findings"][CANARY].as_u64(), found["errors"].as_u64()), (Some(2), Some(0)), "{found}");
        assert!(!health.to_string().contains("old_notes"), "health names no canary");
    }
}

#[test]
fn a_touched_canary_is_silent_when_disabled() {
    for detection in [ABSENT, BOTH_OFF, AGENTIC_ONLY] {
        let (rig, _) = decide(&[honeyfile_read(0), decoy_connect(5)], detection);
        for d in rig.decisions() {
            assert_eq!(
                (d.outcome.as_str(), d.native_code.as_deref(), d.rule_id),
                ("no_match", None, None),
                "{detection}"
            );
        }
        assert!(rig.cases().is_empty(), "{detection}");
    }
}

#[test]
fn a_benign_or_malformed_canary_is_silent_even_when_enabled() {
    let (rig, health) = decide(&[benign_read(0), malformed(5)], BOTH_ON);
    let seen: Vec<_> = rig.decisions().into_iter().map(|d| (d.outcome, d.code, d.native_code)).collect();
    let evidence = |code: &str| ("evidence_only".to_owned(), Some(code.to_owned()), None);
    assert_eq!(seen, [evidence("canary_benign_excluded"), evidence("canary_shape")]);
    assert!(rig.cases().is_empty());
    assert_eq!(health["agent_cases"]["opt_in_detection"]["findings"], json!({}));
}

#[test]
fn a_canary_read_over_and_over_is_one_case() {
    let touches: Vec<Json> = (0..20).map(|i| honeyfile_read(i * 2)).collect();
    let (rig, health) = decide(&touches, CANARY_ONLY);
    assert_eq!(named(&rig.cases(), CANARY).len(), 1);
    assert_eq!(health["agent_cases"]["opt_in_detection"]["canary"]["cooled_down"], 19);
}

// --- machine-speed behaviour, agent records -----------------------------------------------

#[test]
fn a_recon_burst_is_named_when_enabled_and_not_when_disabled() {
    let burst = recon_burst();
    let (on, health) = decide(&burst, AGENTIC_ONLY);
    let found: Vec<_> = on.decisions().into_iter().filter(|d| d.native_code.as_deref() == Some(RECON)).collect();
    assert_eq!(found.len(), 1, "{:?}", outcomes(&on));
    assert_eq!((found[0].outcome.as_str(), found[0].native_level), ("case", Some(5)));
    assert_eq!(health["agent_cases"]["opt_in_detection"]["findings"][RECON], 1);

    let (off, _) = decide(&burst, ABSENT);
    assert!(off.decisions().iter().all(|d| d.native_code.is_none()));
    // Everything else about the burst is the same.
    let typed =
        |r: &Rig| -> Vec<_> { r.decisions().into_iter().map(|d| (d.record, d.rule_id, d.rule_level)).collect() };
    assert_eq!(typed(&on), typed(&off));
}

#[test]
fn a_credential_chain_raises_the_case_that_completes_it() {
    let chain = credential_chain();
    let (on, health) = decide(&chain, AGENTIC_ONLY);
    let last = on.decisions().pop().unwrap();
    assert_eq!((last.outcome.as_str(), last.rule_id, last.named_by.as_deref()), ("case", Some(5302), Some("typed")));
    assert_eq!((last.native_code.as_deref(), last.native_level), (Some(CHAIN), Some(10)));
    let case = named(&on.cases(), "5302").pop().unwrap();
    assert_eq!(case["detector_severity"], "high", "the typed rule names it, at the finding's level");
    let words = spud_detect::agentic::AgenticRule::CredentialChain.label().description;
    assert!(case["signature"].as_str().unwrap().starts_with(words), "{}", case["signature"]);
    assert_eq!(health["agent_cases"]["opt_in_detection"]["findings"][CHAIN], 1);

    for detection in [ABSENT, BOTH_OFF, CANARY_ONLY] {
        let (off, _) = decide(&chain, detection);
        let last = off.decisions().pop().unwrap();
        assert_eq!((last.rule_id, last.native_code), (Some(5302), None), "{detection}");
        assert_eq!(named(&off.cases(), "5302").pop().unwrap()["detector_severity"], "medium", "{detection}");
    }
}

/// The native pack's refused privilege requests reach the correlator, whether or not the record
/// has a shape a case can be made from.
#[test]
fn refused_privilege_then_a_web_shell_is_a_chain() {
    let refusals = |serial: bool| -> Vec<Json> {
        (0..3).map(|i| refused(i * 10, serial.then(|| format!("30{i}")).as_deref())).collect()
    };
    for serial in [true, false] {
        // Completed by the process.
        let mut events = refusals(serial);
        events.push(web_shell(60));
        let (on, _) = decide(&events, AGENTIC_ONLY);
        let last = on.decisions().pop().unwrap();
        assert_eq!((last.native_code.as_deref(), last.native_level), (Some(CHAIN), Some(10)), "{:?}", outcomes(&on));
        let (off, _) = decide(&events, ABSENT);
        assert!(off.decisions().iter().all(|d| d.native_code.as_deref() != Some(CHAIN)));
    }
}

/// A refusal with no shape a case can be made from still becomes a case when it completes a
/// chain; one with a shape names its own.
#[test]
fn a_refusal_that_completes_a_chain_is_a_case() {
    let login = &credential_chain()[..9];
    for serial in [None, Some("300")] {
        let mut rig = Rig::new();
        rig.deliver(login);
        rig.run_with_later("on", AGENTIC_ONLY, 0, &[refused(60, serial)]);
        let d = rig.decisions().pop().unwrap();
        assert_eq!(
            (d.outcome.as_str(), d.named_by.as_deref(), d.native_code.as_deref()),
            ("case", Some("native"), Some(CHAIN)),
            "{d:?}"
        );
        assert_eq!((d.native_level, d.admission.as_deref()), (Some(10), Some("admitted")));
        assert_eq!(d.code.is_some(), serial.is_none(), "why it has no shape is kept: {d:?}");
        assert_eq!(named(&rig.cases(), CHAIN).len(), 1);

        let mut off = Rig::new();
        off.deliver(login);
        off.run_with_later("on", ABSENT, 0, &[refused(60, serial)]);
        assert_ne!(off.decisions().pop().unwrap().native_code.as_deref(), Some(CHAIN));
        assert!(named(&off.cases(), CHAIN).is_empty());
    }
}

/// A would-be case is kept as a decision row only: the export makes it again from the row.
#[test]
fn a_would_be_case_can_be_made_again_for_the_review_export() {
    let mut rig = Rig::new();
    rig.deliver(&credential_chain());
    rig.deliver(&[honeyfile_read(100), decoy_connect(105)]);
    rig.run("shadow", BOTH_ON, 0);
    let site = rig.site("shadow", BOTH_ON);
    let out = dir(&rig.tmp.path().join("exports"), 0o700).join("cases.json");
    let options = spudd::review_export::ExportOptions {
        max: 50,
        days: 14,
        per_rule: 20,
        per_machine: 50,
        per_shape: 20,
        now: NOW + 100,
        evidence_version: Some(spud_ai::evidence_v2::EvidenceVersion::V2),
    };
    let report = spudd::review_export::export_review_cases(&rig.state, &site, &out, &options).unwrap();
    // All are made again.
    let split = report.split.unwrap();
    assert_eq!(split.sensor_born.skipped, Default::default());
    assert_eq!((split.sensor_born.candidates, split.sensor_born.selected), (12, 12));
    // With the detectors off again the two canaries have no kind, and the export says so.
    let off = rig.site("shadow", ABSENT);
    let report =
        spudd::review_export::export_review_cases(&rig.state, &off, &out.with_file_name("off.json"), &options).unwrap();
    let split = report.split.unwrap();
    assert_eq!(split.sensor_born.skipped.get("kind_not_built"), Some(&2));
    assert_eq!((split.sensor_born.candidates, split.sensor_born.selected), (12, 10));
}

// --- the alert file -----------------------------------------------------------------------

fn alert(seconds: i64, id: &str, level: u8, decoder: &str, text: &str, data: Json) -> Json {
    json!({"timestamp": T + seconds, "agent": {"id": "002", "name": "node-a.example.test"},
           "rule": {"id": id, "level": level, "description": "fixture", "groups": []}, "decoder": {"name": decoder},
           "full_log": text, "location": "fixture", "data": data})
}
fn alert_chain() -> Vec<Json> {
    let mut out: Vec<Json> = (0..8)
        .map(|i| {
            let text = format!("Failed password for user{i} from {ATTACKER} port 40000 ssh2");
            alert(i * 4, "5760", 5, "sshd", &text, json!({"srcip": ATTACKER, "dstuser": format!("user{i}")}))
        })
        .collect();
    let text = format!("Accepted password for user1 from {ATTACKER} port 40000 ssh2");
    out.push(alert(40, "5715", 3, "sshd", &text, json!({"srcip": ATTACKER, "dstuser": "user1"})));
    out.push(alert(
        60,
        "5405",
        5,
        "sudo",
        "user1 : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
        json!({}),
    ));
    out
}

#[test]
fn a_chain_in_the_alert_file_is_a_case_beside_its_alerts() {
    let run = |detection: &str| {
        let mut rig = Rig::new();
        rig.alerts(&alert_chain());
        let health = rig.run("on", detection, 0);
        (rig, health)
    };
    let (on, health) = run(AGENTIC_ONLY);
    let cases = named(&on.cases(), CHAIN);
    assert_eq!(cases.len(), 1);
    assert_eq!((cases[0]["detector_severity"].as_str(), cases[0]["src_ip"].as_str()), (Some("high"), Some(ATTACKER)));
    assert_ne!(cases[0]["manager_input"], agent_decide::INPUT_NAME);
    assert_eq!(health["opt_in_detection"]["cases"]["admitted"], 1);

    for detection in [ABSENT, BOTH_OFF, CANARY_ONLY] {
        let (off, _) = run(detection);
        assert!(named(&off.cases(), CHAIN).is_empty(), "{detection}");
        // The alerts' own cases are the same, to the byte.
        let others: Vec<Json> = on.cases().into_iter().filter(|c| c["signature_id"] != CHAIN).collect();
        assert_eq!(others, off.cases(), "{detection}");
    }
}

/// A line in the alert file cannot speak for a sensor's canary.
#[test]
fn a_canary_in_the_alert_file_is_not_believed() {
    let mut rig = Rig::new();
    let data = json!({"canary": {"kind": "honeyfile_touch", "canary_id": "hf-1", "touch": "open", "benign_excluded": "false"}});
    rig.alerts(&[alert(0, "900000", 3, "spud-canary", "x", data)]);
    rig.run("on", BOTH_ON, 0);
    assert!(named(&rig.cases(), CANARY).is_empty());
}

// --- off is as before ---------------------------------------------------------------------

#[test]
fn off_changes_nothing_and_on_leaves_the_rule_engine_as_it_was() {
    let mut events = recon_burst();
    events.extend(credential_chain());
    events.extend([honeyfile_read(100), benign_read(101), refused(102, None), web_shell(110)]);
    let run = |detection: &str| {
        let mut rig = Rig::new();
        rig.deliver(&events);
        rig.alerts(&alert_chain());
        let health = rig.run("on", detection, 0);
        (rig, health)
    };
    let (plain, plain_health) = run(ABSENT);
    for detection in [BOTH_OFF, BOTH_ON] {
        let (rig, health) = run(detection);
        for db in ["detect.sqlite", agent_decide::DETECT_DB] {
            assert_eq!(rig.checkpoint(db), plain.checkpoint(db), "{db} {detection}");
        }
        let on = detection == BOTH_ON;
        assert_eq!(outcomes(&rig) != outcomes(&plain), on);
        assert_eq!(rig.cases() != plain.cases(), on);
        for h in [&health, &health["agent_cases"]] {
            assert_eq!(h.get("opt_in_detection").is_some(), on);
        }
        let keys = |h: &Json| h.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        if !on {
            assert_eq!(keys(&health), keys(&plain_health));
            assert_eq!(keys(&health["agent_cases"]), keys(&plain_health["agent_cases"]));
        }
        // What matched, in both, is what matched without.
        let typed =
            |r: &Rig| -> Vec<_> { r.decisions().into_iter().map(|d| (d.record, d.rule_id, d.rule_level)).collect() };
        assert_eq!(typed(&rig), typed(&plain));
    }
}

#[test]
fn the_flags_can_be_turned_on_and_off_between_starts() {
    let mut rig = Rig::new();
    for (life, detection) in [ABSENT, BOTH_ON, ABSENT].into_iter().enumerate() {
        let life = life as i64;
        rig.deliver(&[
            honeyfile_read(life * 400),
            journal(life * 400 + 1, "sshd", &format!("Invalid user a from {ATTACKER} port 1")),
        ]);
        rig.alerts(&alert_chain()[..1]);
        let health = rig.run("on", detection, life * 400);
        for state in [&health["detection_state"], &health["agent_cases"]["detection_state"]] {
            assert_eq!(state["cold_starts_total"], 1, "the saved state is read whichever way: {state}");
            assert_eq!(state["restored"], life > 0, "{state}");
        }
        assert_eq!(named(&rig.cases(), CANARY).len(), usize::from(life >= 1));
    }
}

/// Trial (`cases = "shadow"`): counted as a would-be case, and no case is made.
#[test]
fn in_trial_a_finding_is_a_would_be_case_only() {
    let mut rig = Rig::new();
    rig.deliver(&[honeyfile_read(0)]);
    rig.run("shadow", BOTH_ON, 0);
    let d = rig.decisions().pop().unwrap();
    assert_eq!((d.outcome.as_str(), d.native_code.as_deref()), ("would_be_case", Some(CANARY)));
    assert!(rig.cases().is_empty());
}

#[test]
fn the_section_is_strict() {
    let parse = |text: &str| SiteConfig::from_toml_str(&format!("{}\n{text}", spudd::site::testing::EXAMPLE_TOML));
    assert_eq!(parse(ABSENT).unwrap().detection(), Default::default());
    assert_eq!(parse(BOTH_OFF).unwrap().detection(), Default::default());
    let on = parse(CANARY_ONLY).unwrap().detection();
    assert!(on.enable_internal_canary_alerts && !on.enable_agentic_correlation);
    for bad in [
        "[detection]\nenable_everything=true\n",
        "[detection]\nenable_agentic_correlation=1\n",
        "[detection]\nenable_internal_canary_alerts=\"true\"\n",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

// --- the steps of an intrusion ------------------------------------------------------------

/// Login, program and change on one machine. The native pack rates the change of root's keys as
/// high as the chain, so the case stays its own, and says what the change was the end of.
#[test]
fn login_then_program_then_change_is_a_chain_when_enabled() {
    let events = intrusion(key_change(200));
    let (on, health) = decide(&events, CHAINS);
    let (off, _) = decide(&events, ABSENT);
    let found = &health["agent_cases"]["opt_in_detection"];
    assert_eq!(found["findings"], json!({STEPS: 1}), "{found} {:?}", outcomes(&on));
    assert_eq!(found["errors"], 0);

    assert_eq!(outcomes(&on), outcomes(&off), "the baseline's naming and levels stand");
    let last = on.decisions().pop().unwrap();
    assert_eq!((last.outcome.as_str(), last.native_code.as_deref(), last.native_level), ("case", Some(TRUST), Some(10)));
    let words = spud_detect::chain::ChainRule::AuthExecPersist.label().description;
    let (with, without) = (on.cases(), off.cases());
    let told: Vec<&Json> = with.iter().filter(|c| c["signature"].as_str().unwrap().contains(words)).collect();
    assert_eq!(told.len(), 1, "{with:?}");
    assert!(without.iter().all(|c| !c["signature"].as_str().unwrap().contains(words)));
    // The same rule, level and number of cases; the words come after the case's own.
    let named = |cases: &[Json]| -> Vec<_> {
        let mut out: Vec<_> =
            cases.iter().map(|c| (c["signature_id"].to_string(), c["detector_severity"].to_string())).collect();
        out.sort();
        out
    };
    assert_eq!(named(&with), named(&without));
    let own = told[0]["signature"].as_str().unwrap().strip_suffix(words).unwrap().trim_end();
    assert!(without.iter().any(|c| c["signature"] == own), "{own}");
}

/// The native pack rates a change of the account files lower than the chain: the chain raises
/// the case (or names it), like any finding of `[detection]`.
#[test]
fn a_chain_more_serious_than_the_record_is_its_second_opinion() {
    let events = intrusion(file_change(200, "account", "/etc", "shadow"));
    let (on, health) = decide(&events, CHAINS);
    assert_eq!(health["agent_cases"]["opt_in_detection"]["findings"], json!({STEPS: 1}));
    let last = on.decisions().pop().unwrap();
    assert_eq!((last.outcome.as_str(), last.native_code.as_deref(), last.native_level), ("case", Some(STEPS), Some(10)));
    let words = spud_detect::chain::ChainRule::AuthExecPersist.label().description;
    let cases = on.cases();
    let told: Vec<_> = cases.iter().filter(|c| c["signature"].as_str().unwrap().starts_with(words)).collect();
    assert_eq!(told.len(), 1, "{cases:?}");
    assert_eq!(told[0]["detector_severity"], "high");

    let (off, _) = decide(&events, NEWER_OFF);
    assert_ne!(off.decisions().pop().unwrap().native_code.as_deref(), Some(STEPS));
}

/// Three refused requests, counted once each whether or not the record has a shape a case can be
/// made from, then a change of the sudo rules.
#[test]
fn refused_privilege_then_a_change_of_the_sudo_rules_is_a_chain() {
    for serial in [true, false] {
        let mut events: Vec<Json> =
            (0..3).map(|i| refused(i * 10, serial.then(|| format!("30{i}")).as_deref())).collect();
        // Verified, as the native pack needs it to be.
        events.push(file_change(60, "sudoers", "/etc/sudoers.d", "extra"));
        let (_, health) = decide(&events, CHAINS);
        assert_eq!(health["agent_cases"]["opt_in_detection"]["findings"], json!({PRIVILEGE: 1}), "{serial}");
        // Two refusals are not three.
        let (_, health) = decide(&events[1..], CHAINS);
        assert_eq!(health["agent_cases"]["opt_in_detection"]["findings"], json!({}), "{serial}");
    }
}

#[test]
fn a_step_missing_or_out_of_order_is_no_chain() {
    let all = intrusion(key_change(200));
    let without = |source: &str| -> Vec<Json> { all.iter().filter(|e| e["source"] != source).cloned().collect() };
    let first = {
        let mut events = vec![key_change(0)];
        events.extend(all[..8].iter().map(|e| {
            let mut e = e.clone();
            e["observed_ms"] = json!(e["observed_ms"].as_i64().unwrap() + 100_000);
            e
        }));
        events.push(journal(140, "sshd", &format!("Accepted password for user1 from {ATTACKER} port 40000 ssh2")));
        events.push(web_shell(200));
        events
    };
    for events in [without("journal"), without("audit"), without("fim"), first] {
        let (_, health) = decide(&events, CHAINS);
        assert_eq!(health["agent_cases"]["opt_in_detection"]["findings"], json!({}));
    }
}

/// Trial: the finding is counted and makes no case, and the row is the baseline's.
#[test]
fn in_trial_a_chain_makes_no_case() {
    let mut rig = Rig::new();
    rig.deliver(&intrusion(key_change(200)));
    let health = rig.run("shadow", CHAINS, 0);
    assert_eq!(health["agent_cases"]["opt_in_detection"]["findings"][STEPS], 1);
    assert_eq!(rig.decisions().pop().unwrap().outcome, "would_be_case");
    assert!(rig.cases().is_empty());
}

// --- the rollup of floods -----------------------------------------------------------------

/// Every record of a flood is counted, and the two that matter are counted apart from it, shown,
/// and the cases they always were.
#[test]
fn a_flood_is_counted_exactly_and_hides_nothing() {
    // What one life of the test's manager reads and decides: 64 records a poll.
    const FLOOD: usize = 300;
    let mut events = noise(FLOOD);
    events.insert(FLOOD / 2, decoy_secret(50));
    events.insert(FLOOD / 2 + 1, box_loss(51));
    let (on, health) = decide(&events, ROLLUP);
    let (off, plain) = decide(&events, ABSENT);

    let rollup = &health["agent_cases"]["opt_in_detection"]["rollup"];
    let n = u64::try_from(FLOOD).unwrap();
    assert_eq!(rollup["lanes"], json!({"critical": 1, "integrity": 1, "ordinary": n}), "{rollup}");
    assert_eq!(rollup["totals"]["observed_events"], n + 2);
    for lost in ["overflow_events", "unenrolled_events", "rejected_events"] {
        assert_eq!(rollup["totals"][lost], 0, "{lost}");
    }
    assert_eq!((&rollup["complete"], &rollup["loss_codes"]), (&json!(true), &json!([])));
    let largest = rollup["window"]["largest"].as_array().unwrap();
    let shown: Vec<_> = largest.iter().map(|b| (b["lane"].as_str().unwrap(), b["count"].as_u64().unwrap())).collect();
    assert_eq!(shown[..2], [("critical", 1), ("integrity", 1)], "the reserved lanes come first");
    assert_eq!(shown[2..], [("ordinary", n)], "one burst, not {FLOOD} lines");
    let text = rollup.to_string();
    assert!(!text.contains(ATTACKER) && !text.contains(DEVICE) && !text.contains("example.key"), "{text}");

    // Nothing is folded, held back or dropped: both are cases, and all is as without the rollup.
    for code in ["sg-secret-decoy-read-v1", "sg-blackbox-loss-v1"] {
        assert_eq!(named(&on.cases(), code).len(), 1, "{code}");
    }
    assert_eq!((outcomes(&on), on.cases()), (outcomes(&off), off.cases()));
    assert!(plain["agent_cases"].get("opt_in_detection").is_none());
}

/// A record of a device the site does not name is counted like any other: the gateway proved it.
#[test]
fn a_device_the_site_does_not_name_is_counted_too() {
    let mut rig = Rig::new();
    rig.deliver(&noise(5));
    let toml = fs::read_to_string(rig.export()).unwrap().replace(DEVICE, &"ab".repeat(32));
    fs::write(rig.export(), toml).unwrap();
    let health = rig.run("on", ROLLUP, 0);
    let totals = &health["agent_cases"]["opt_in_detection"]["rollup"]["totals"];
    assert_eq!((&totals["observed_events"], &totals["unenrolled_events"]), (&json!(5), &json!(0)), "{totals}");
}

// --- the two newer flags, off and on ------------------------------------------------------

#[test]
fn the_newer_flags_off_change_nothing_and_on_leave_the_rule_engine_as_it_was() {
    let mut events = intrusion(key_change(200));
    events.extend([honeyfile_read(210), decoy_secret(211), box_loss(212), refused(213, None)]);
    events.extend(noise(40));
    let run = |detection: &str| {
        let mut rig = Rig::new();
        rig.deliver(&events);
        rig.alerts(&alert_chain());
        let health = rig.run("on", detection, 0);
        (rig, health)
    };
    let (plain, plain_health) = run(ABSENT);
    let keys = |h: &Json| h.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    for detection in [NEWER_OFF, BOTH_OFF, CHAINS, ROLLUP, ALL_ON] {
        let (rig, health) = run(detection);
        for db in ["detect.sqlite", agent_decide::DETECT_DB] {
            assert_eq!(rig.checkpoint(db), plain.checkpoint(db), "{db} {detection}");
        }
        let off = detection == NEWER_OFF || detection == BOTH_OFF;
        if off || detection == ROLLUP {
            assert_eq!(outcomes(&rig), outcomes(&plain), "{detection}");
            assert_eq!(rig.cases(), plain.cases(), "{detection}");
        }
        if detection != ALL_ON {
            assert_eq!(keys(&health), keys(&plain_health), "{detection}");
        }
        if off {
            assert_eq!(health["agent_cases"], plain_health["agent_cases"], "{detection}");
            continue;
        }
        let found = &health["agent_cases"]["opt_in_detection"];
        let has = |part: &str| found.get(part).is_some();
        assert_eq!(has("chains"), detection != ROLLUP, "{detection}");
        assert_eq!(has("rollup"), detection != CHAINS, "{detection}");
        assert_eq!(has("agentic") && has("canary"), detection == ALL_ON, "{detection}");
        let typed =
            |r: &Rig| -> Vec<_> { r.decisions().into_iter().map(|d| (d.record, d.rule_id, d.rule_level)).collect() };
        assert_eq!(typed(&rig), typed(&plain), "{detection}");
    }
    // The two older flags alone say nothing of the newer ones.
    let (_, health) = run(BOTH_ON);
    let found = &health["agent_cases"]["opt_in_detection"];
    assert_eq!(keys(found), ["agentic", "canary", "errors", "findings"]);
}

#[test]
fn the_newer_flags_are_strict_and_documented_off() {
    let parse = |text: &str| SiteConfig::from_toml_str(&format!("{}\n{text}", spudd::site::testing::EXAMPLE_TOML));
    assert_eq!(parse(NEWER_OFF).unwrap().detection(), Default::default());
    let on = parse(CHAINS).unwrap().detection();
    assert!(on.enable_cross_source_chains && !on.enable_ingest_burst_rollup && !on.enable_agentic_correlation);
    let on = parse(ROLLUP).unwrap().detection();
    assert!(on.enable_ingest_burst_rollup && !on.enable_cross_source_chains && !on.enable_internal_canary_alerts);
    for bad in ["enable_cross_source_chains=1", "enable_ingest_burst_rollup=\"true\"", "enable_chains=true"] {
        assert!(parse(&format!("[detection]\n{bad}\n")).is_err(), "{bad}");
    }
    // The example's own block, taken out of its comments.
    let text = spudd::site::testing::EXAMPLE_TOML;
    let (_, rest) = text.split_once("# BEGIN detection example\n").unwrap();
    let (block, _) = rest.split_once("# END detection example").unwrap();
    let block: String = block.lines().map(|l| format!("{}\n", l.strip_prefix("# ").unwrap())).collect();
    for flag in ["enable_cross_source_chains = false", "enable_ingest_burst_rollup = false"] {
        assert!(block.contains(flag), "{flag}");
    }
    assert_eq!(parse(&block).unwrap().detection(), Default::default());
}
