//! Actions in shadow, through the live loop: agent-shaped SSH journal records travel the real
//! path (export line, evidence store, real projection, rule engine, decision), and the manager
//! records what the action classes would have done. Nothing acts.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use spud_proto::{Value, types::Timestamp};
use spudd::{
    agent_feed::{self, CrashPoint},
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    live_backup::{BackupOptions, backup_live, read_manifest, restore_snapshot, verify_snapshot},
    site::SiteConfig,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const BASE: i64 = 1_800_000_000;
/// An outside address (documentation range; not in any compiled refusal list).
const OUTSIDE: &str = "203.0.113.5";
/// Every list supplied and empty, the site's own range given, and the device eligible for the
/// block: the least the manager needs before a block can be "would act".
const SUPPLIED: &str = "[actions]\nown_networks = [\"198.51.100.0/24\"]\ngateways = []\nname_servers = []\n\
    time_sources = []\nnotification_route = []\nmanagement = []\napproved_machines = []\nowner_addresses = []\n\
    [actions.eligible]\nblock_address = [\"002\"]\n";

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(BASE + n).unwrap()
}

fn dir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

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

/// The same sshd line as read from a tailed log file: its program name is only a claim.
fn tailed_sshd(seq: i64, offset: i64, message: &str) -> Vec<u8> {
    let observed_ms = (BASE + offset) * 1000;
    let line = format!("Nov 12 08:00:00 host1 sshd[123]: {message}");
    let text = format!(
        r#"{{"line":{{"bytes":{},"encoding":"utf8","sha256":"{}","truncated":false,"value":"{line}"}},"path":"/var/log/auth.log"}}"#,
        line.len(),
        spud_proto::digest::sha256_hex(line.as_bytes()).as_str(),
    );
    let data = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let event_id = format!("evt-{seq:064x}");
    let body = spud_proto::map_of([
        ("schema", Value::from("spudguard.agent.event.v1")),
        ("source", Value::from("tail")),
        ("route", Value::from("alert")),
        ("event_id", Value::from(event_id.as_str())),
        ("observed_ms", Value::from(observed_ms)),
        ("data", data),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "tail".into(),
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
    gateway_listen::export_line(DEVICE, 1, seq, "tail", &record).unwrap()
}

fn failed(account: &str, address: &str, port: i64) -> String {
    format!("Failed password for {account} from {address} port {port} ssh2")
}

/// `count` failed passwords from `address`, `step` seconds apart from `first`, alternating
/// between `accounts`; sequence numbers from `seq`.
fn burst(seq: i64, first: i64, step: i64, count: i64, address: &str, accounts: &[&str]) -> Vec<Vec<u8>> {
    (0..count)
        .map(|n| {
            let account = accounts[usize::try_from(n).unwrap() % accounts.len()];
            sshd(seq + n, first + n * step, &failed(account, address, 50_000 + n))
        })
        .collect()
}

struct Setup {
    tmp: tempfile::TempDir,
    export: PathBuf,
    ack: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let state = dir(&tmp.path().join("shadow-manager-test"), 0o700);
        fs::write(tmp.path().join("alerts"), "").unwrap();
        let export = dir(&tmp.path().join("gateway-export"), 0o750).join("export.jsonl");
        let ack = dir(&tmp.path().join("manager-ack"), 0o750).join("consumer-ack.json");
        Self { tmp, export, ack, state }
    }

    fn site(&self, cases: &str, actions: &str) -> SiteConfig {
        self.site_folding(cases, actions, true)
    }

    /// The site with `[feeds.agents] fold` given (`site` folds, the default).
    fn site_folding(&self, cases: &str, actions: &str, fold: bool) -> SiteConfig {
        SiteConfig::from_toml_str(&format!(
            "{}\n[feeds.agents]\npath={:?}\nack={:?}\ncases={cases:?}\nfold={fold}\n[feeds.agents.devices.\"{DEVICE}\"]\n\
             agent_id=\"002\"\nname=\"host1\"\n{actions}",
            spudd::site::testing::EXAMPLE_TOML,
            self.export,
            self.ack,
        ))
        .unwrap()
    }

    fn append(&self, lines: &[Vec<u8>]) {
        let mut file = fs::OpenOptions::new().create(true).append(true).open(&self.export).unwrap();
        fs::set_permissions(&self.export, fs::Permissions::from_mode(0o640)).unwrap();
        for line in lines {
            file.write_all(line).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.sync_all().unwrap();
    }

    fn open<'a>(&self, site: &'a SiteConfig, state: &Path, offset: i64) -> Live<'a> {
        let options = LiveOptions {
            source: self.tmp.path().join("alerts"),
            state: state.to_owned(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21_600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        Live::open(options, site, site.collector_id(), at(offset)).unwrap()
    }
}

/// Poll from `from` until every record has had its hold of the reorder window.
fn settle(live: &mut Live<'_>, from: i64) -> i64 {
    for n in 0..4 {
        live.poll(at(from + n * 25)).unwrap();
    }
    from + 75
}

fn shadow_lines(state: &Path) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    spudd::actions::export_shadow_actions(state, 0, 253_402_300_799, &mut out).unwrap();
    out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).unwrap()).collect()
}

fn actions(live: &Live<'_>, n: i64) -> serde_json::Value {
    live.health(at(n)).unwrap()["actions"].clone()
}

fn block(health: &serde_json::Value) -> &serde_json::Value {
    &health["classes"]["block_address"]
}

/// With `cases = "on"` at most ten new cases are admitted in 300 seconds: poll every 30 seconds
/// for fifteen minutes.
fn settle_admitted(live: &mut Live<'_>, from: i64) -> i64 {
    for n in 0..=30 {
        live.poll(at(from + n * 30)).unwrap();
    }
    from + 900
}

/// Run `lines` through a fresh manager with `[actions]` text `extra`; the health's `actions`
/// and the shadow lines.
fn run(cases: &str, extra: &str, lines: &[Vec<u8>], start: i64) -> (serde_json::Value, Vec<serde_json::Value>) {
    let s = Setup::new();
    s.append(lines);
    let site = s.site(cases, extra);
    let mut live = s.open(&site, &s.state, start);
    let end = settle(&mut live, start);
    let health = actions(&live, end);
    drop(live);
    (health, shadow_lines(&s.state))
}

#[test]
fn a_burst_from_one_outside_address_against_two_accounts_would_block_it_for_fifteen_minutes_once() {
    // Twenty failures from two accounts in 190 seconds, then five more while the would-be block
    // would still be in force.
    let lines = burst(1, 0, 10, 25, OUTSIDE, &["user1", "user2"]);
    let (health, shadow) = run("shadow", SUPPLIED, &lines, 260);
    assert_eq!(shadow.len(), 1, "{health}");
    let line = &shadow[0];
    assert_eq!(line["schema"], "spudguard.shadow-action.v1");
    assert_eq!(
        (line["class"].as_str(), line["outcome"].as_str(), line["mode"].as_str()),
        (Some("block_address"), Some("would_act"), Some("shadow"))
    );
    assert_eq!(
        line["action"],
        serde_json::json!({"kind": "block_address", "machine": "002", "address": OUTSIDE, "seconds": 900})
    );
    assert_eq!(line["seconds"], 900);
    let decided = line["decided_at"].as_i64().unwrap();
    assert_eq!(line["undo"]["kind"], "kernel_timeout");
    assert_eq!(line["undo"]["at"], decided + 900, "the kernel timeout would have ended it");
    assert_eq!(line["decider"]["kind"], "manager_rules");
    assert_eq!(line["decider"]["grounds"], serde_json::json!(["host_records_corroborated", "acts_without_waiting"]));
    // Its evidence: exactly the twenty failures, from two accounts, each by its stored digest.
    let evidence = &line["evidence"];
    assert_eq!((evidence["failures"].as_u64(), evidence["accounts"].as_u64()), (Some(20), Some(2)), "{evidence}");
    assert_eq!(evidence["records"].as_array().unwrap().len(), 20);
    assert_eq!(evidence["last_at"].as_i64().unwrap() - evidence["first_at"].as_i64().unwrap(), 190);
    assert!(line["evidence_sha256"].as_str().is_some_and(|d| d.len() == 64));
    // The other nineteen were not corroborated yet; the five after it were not decided again.
    let b = block(&health);
    assert_eq!(b["would_act_today"], 1, "{health}");
    assert_eq!(b["would_act_since_shadow_began"], 1);
    assert_eq!(b["would_not_act_today"]["evidence_not_corroborated"], 19, "{health}");
    assert_eq!(b["not_proposed_today"]["would_block_in_force"], 5, "{health}");
    assert_eq!(b["progress"]["would_act_needed"], 20);
    assert_eq!(b["progress"]["days_needed"], 30);
    assert_eq!(b["progress"]["standing"], "shadow_too_short");
    assert_eq!(b["mode_in_force"], "shadow");
    // The guest classes are decided too, and say what stops them.
    let restrict = &health["classes"]["restrict_guest"];
    assert_eq!(restrict["decided_today"], 25, "{health}");
    for reason in ["too_few_models_agree", "contained_not_known", "cap_count_not_known", "eligible_not_known"] {
        assert_eq!(restrict["would_not_act_today"][reason], 25, "{reason}: {health}");
    }
    assert_eq!(restrict["not_supplied_today"]["contained"], 25);
    assert_eq!(health["classes"]["collect_evidence"]["not_proposed_today"]["no_active_lease_known"], 25);
    assert_eq!(health["classes"]["exact_undo_fix"]["not_proposed_today"]["no_fix_proposed"], 25);
    assert_eq!(health["logins"]["failures_kept"], 25);
    assert_eq!(health["never_acted"], serde_json::json!({"acted_rows": 0, "dispatching_requests": 0}));
    assert_eq!((health["errors"].as_u64(), health["refused_live"].as_u64()), (Some(0), Some(0)), "{health}");
    assert!(serde_json::to_vec(&health).unwrap().len() < 16_384, "small and bounded");
}

/// The same burst read from a tailed file: its cases are decided, but none would act for any
/// class (a tailed line is not authenticated), and the guest classes say so.
#[test]
fn the_same_burst_from_a_tailed_file_would_not_act_for_any_class() {
    let lines: Vec<Vec<u8>> = (0..25)
        .map(|n| tailed_sshd(1 + n, n * 10, &failed(if n % 2 == 0 { "user1" } else { "user2" }, OUTSIDE, 50_000 + n)))
        .collect();
    for fold in [true, false] {
        let s = Setup::new();
        s.append(&lines);
        let site = s.site_folding("shadow", SUPPLIED, fold);
        let mut live = s.open(&site, &s.state, 260);
        let end = settle(&mut live, 260);
        let health = actions(&live, end);
        drop(live);
        assert!(shadow_lines(&s.state).is_empty(), "fold {fold}: {health}");
        let restrict = &health["classes"]["restrict_guest"];
        let decided = restrict["not_proposed_today"]["record_not_authenticated"].as_u64().unwrap_or(0);
        assert!(decided > 0, "fold {fold}: the tailed cases reached the action step: {health}");
        assert_eq!(health["classes"]["isolate_guest"]["not_proposed_today"]["record_not_authenticated"], decided);
        for class in ["block_address", "restrict_guest", "isolate_guest", "collect_evidence", "exact_undo_fix"] {
            assert_eq!(health["classes"][class]["would_act_today"].as_u64().unwrap_or(0), 0, "{class}: {health}");
        }
        assert_eq!(health["errors"], 0);
    }
}

#[test]
fn the_same_burst_from_inside_from_a_protected_address_with_one_account_or_spread_out_would_not_act() {
    let reason =
        |health: &serde_json::Value, code: &str| block(health)["would_not_act_today"][code].as_u64().unwrap_or(0);
    // From inside the site's own range.
    let (h, lines) = run("shadow", SUPPLIED, &burst(1, 0, 10, 20, "198.51.100.7", &["user1", "user2"]), 260);
    assert!(lines.is_empty());
    assert_eq!(reason(&h, "address_in_site_network"), 20, "{h}");
    // From a name server's address.
    let named = SUPPLIED.replace("name_servers = []", &format!("name_servers = [\"{OUTSIDE}\"]"));
    let (h, lines) = run("shadow", &named, &burst(1, 0, 10, 20, OUTSIDE, &["user1", "user2"]), 260);
    assert!(lines.is_empty());
    assert_eq!(reason(&h, "address_is_name_server"), 20, "{h}");
    // From an address someone logged in from successfully today (perhaps the owner).
    let mut with_login =
        vec![sshd(1, 0, &format!("Accepted publickey for user1 from {OUTSIDE} port 40000 ssh2: ED25519 SHA256:x"))];
    with_login.extend(burst(2, 5, 10, 20, OUTSIDE, &["user1", "user2"]));
    let (h, lines) = run("shadow", SUPPLIED, &with_login, 260);
    assert!(lines.is_empty());
    // The accepted login is a case of its own naming the address: 21 in all.
    assert_eq!(reason(&h, "address_is_owner_session"), 21, "{h}");
    assert_eq!(h["logins"]["session_addresses"], 1);
    // One account only.
    let (h, lines) = run("shadow", SUPPLIED, &burst(1, 0, 10, 20, OUTSIDE, &["user1"]), 260);
    assert!(lines.is_empty());
    assert_eq!(reason(&h, "evidence_not_corroborated"), 20, "{h}");
    // Spread over an hour: three minutes apart, never twenty in ten minutes.
    let (h, lines) = run("shadow", SUPPLIED, &burst(1, 0, 180, 20, OUTSIDE, &["user1", "user2"]), 3_480);
    assert!(lines.is_empty());
    assert_eq!(reason(&h, "evidence_not_corroborated"), 20, "{h}");
    // Without `[actions]` nothing is outside and no machine is eligible: every list and the
    // eligibility are counted as not supplied.
    let (h, lines) = run("shadow", "", &burst(1, 0, 10, 20, OUTSIDE, &["user1", "user2"]), 260);
    assert!(lines.is_empty());
    assert_eq!(reason(&h, "address_list_not_supplied"), 20, "{h}");
    assert_eq!(reason(&h, "eligible_not_known"), 20, "{h}");
    assert_eq!(block(&h)["not_supplied_today"]["own_networks"], 20, "{h}");
    assert_eq!(h["site_lists_supplied"]["own_networks"], false);
}

#[test]
fn a_restart_in_the_middle_neither_loses_nor_repeats_the_record() {
    let s = Setup::new();
    s.append(&burst(1, 0, 10, 20, OUTSIDE, &["user1", "user2"]));
    // The exact poll at which the twentieth failure is decided is pinned here without folding;
    // with folding, see the test after this one.
    let site = s.site_folding("shadow", SUPPLIED, false);
    // Stopped while the last records are held for reordering: they are decided after the restart.
    let mut live = s.open(&site, &s.state, 200);
    live.poll(at(200)).unwrap();
    assert!(shadow_lines(&s.state).is_empty());
    drop(live);
    let mut live = s.open(&site, &s.state, 210);
    live.poll(at(210)).unwrap();
    // Stopped after the action step committed and before the batch's own commit: the batch is
    // decided again after the restart, and the would-be block is not recorded twice.
    agent_feed::arm_crash(CrashPoint::DecideBeforeCommit);
    live.poll(at(235)).unwrap();
    assert_eq!(shadow_lines(&s.state).len(), 1);
    drop(live);
    let mut live = s.open(&site, &s.state, 240);
    let end = settle(&mut live, 240);
    let lines = shadow_lines(&s.state);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["evidence"]["failures"], 20);
    let h = actions(&live, end);
    assert_eq!(block(&h)["would_act_since_shadow_began"], 1, "{h}");
    assert_eq!(h["logins"]["failures_kept"], 20);
    assert_eq!(h["errors"], 0, "{h}");
}

/// With folding on (the default), a failed login line without a process id waits up to
/// `fold::NO_PID_SECONDS` for another line of its connection before its case is made, and is
/// never folded into a case already made (the action step counts it). A crash after the action
/// step and before the batch's own commit still records the would-be block once, and the failures
/// it counts are every record, not one per case.
#[test]
fn with_folding_a_restart_in_the_middle_still_records_the_block_once_with_every_failure() {
    let s = Setup::new();
    s.append(&burst(1, 0, 10, 20, OUTSIDE, &["user1", "user2"]));
    let site = s.site("shadow", SUPPLIED);
    let mut live = s.open(&site, &s.state, 200);
    live.poll(at(200)).unwrap();
    drop(live);
    let mut live = s.open(&site, &s.state, 210);
    live.poll(at(210)).unwrap();
    live.poll(at(235)).unwrap();
    // The twentieth failure was decided at 235; its case is made once its wait has run out.
    agent_feed::arm_crash(CrashPoint::DecideBeforeCommit);
    live.poll(at(235 + spudd::fold::NO_PID_SECONDS)).unwrap();
    assert_eq!(shadow_lines(&s.state).len(), 1);
    drop(live);
    let mut live = s.open(&site, &s.state, 245);
    let end = settle(&mut live, 245);
    let lines = shadow_lines(&s.state);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["evidence"]["failures"], 20);
    assert_eq!(lines[0]["evidence"]["records"].as_array().map(Vec::len), Some(20));
    let h = actions(&live, end);
    assert_eq!(block(&h)["would_act_since_shadow_began"], 1, "{h}");
    assert_eq!(h["logins"]["failures_kept"], 20);
    assert_eq!(h["errors"], 0, "{h}");
    // Every failure is still a case of its own: none was folded into another.
    let decided = live.health(at(end)).unwrap()["agent_cases"]["fold"]["today"].clone();
    assert_eq!((decided["alerting_records"].as_u64(), decided["cases"].as_u64()), (Some(20), Some(20)), "{decided}");
}

/// The most generous site the file allows: every list supplied and empty, every class eligible
/// on the machine, nothing switched off, cases made for real, and every class's stored mode set
/// to live in the ledger. Nothing acts: no authorisation, no dispatch, no order, and not one
/// notification or case more than the same records make without the action step.
#[test]
fn with_everything_as_generous_as_the_site_allows_nothing_is_authorised_ordered_or_sent() {
    let generous = format!(
        "{}restrict_guest = [\"002\"]\nisolate_guest = [\"002\"]\ncollect_evidence = [\"002\"]\nexact_undo_fix = [\"002\"]\n",
        SUPPLIED.replace("own_networks = [\"198.51.100.0/24\"]", "own_networks = []")
    );
    let lines = burst(1, 0, 10, 25, OUTSIDE, &["user1", "user2", "root"]);
    let outbox = |state: &Path| -> (i64, i64, i64) {
        let conn = spud_store::rusqlite::Connection::open(state.join("shadow-queue.sqlite")).unwrap();
        let rows = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        (
            rows("SELECT count(*) FROM notifications"),
            rows("SELECT count(*) FROM notification_attempts"),
            rows("SELECT count(*) FROM events"),
        )
    };
    // The same records without the action step.
    let plain = Setup::new();
    plain.append(&lines);
    let site = plain.site("on", "");
    let mut live = plain.open(&site, &plain.state, 260);
    let end = settle_admitted(&mut live, 260);
    live.upkeep(at(end)).unwrap();
    drop(live);
    let baseline = outbox(&plain.state);
    assert!(baseline.2 > 0, "cases were made");
    // With it, every class's stored mode live first.
    let s = Setup::new();
    s.append(&lines);
    let site = s.site("on", &generous);
    drop(s.open(&site, &s.state, 250));
    {
        let conn = spud_store::rusqlite::Connection::open(s.state.join(spudd::actions::ACTIONS_FILE)).unwrap();
        conn.execute("UPDATE action_class_modes SET mode='live'", []).unwrap();
    }
    let mut live = s.open(&site, &s.state, 260);
    let end = settle_admitted(&mut live, 260);
    live.upkeep(at(end)).unwrap();
    let h = actions(&live, end);
    drop(live);
    assert_eq!(outbox(&s.state), baseline, "not one notification, attempt or case more");
    for class in ["block_address", "restrict_guest", "isolate_guest", "collect_evidence"] {
        assert_eq!(h["classes"][class]["stored_mode"], "live", "{h}");
        assert_eq!(h["classes"][class]["mode_in_force"], "shadow", "{h}");
    }
    assert_eq!(h["never_acted"], serde_json::json!({"acted_rows": 0, "dispatching_requests": 0}), "{h}");
    assert_eq!(h["refused_live"], 0, "an all-shadow board never even proposes acting");
    assert_eq!(h["errors"], 0, "{h}");
    let lines = shadow_lines(&s.state);
    assert_eq!(lines.len(), 1, "{h}");
    assert_eq!((lines[0]["outcome"].as_str(), lines[0]["mode"].as_str()), (Some("would_act"), Some("shadow")));
    // Nothing in the ledger names an authorisation or an executor's answer.
    let conn = spud_store::rusqlite::Connection::open(s.state.join(spudd::actions::ACTIONS_FILE)).unwrap();
    let rows = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(
        rows(
            "SELECT count(*) FROM action_outcomes WHERE outcome<>'would_act' OR manifest_id IS NOT NULL OR undo_handle IS NOT NULL OR result<>'recorded'"
        ),
        0
    );
    assert_eq!(
        rows(
            "SELECT count(*) FROM action_requests WHERE manifest_id IS NOT NULL OR state IN ('dispatching','acted','outcome_unknown','refused')"
        ),
        0
    );
    // By construction: the module that decides has no route to the parts that act or send.
    let source = include_str!("../src/actions.rs");
    for forbidden in [
        "standing::",
        "Standing",
        "ExecutorAnswer",
        "record_executor_answer",
        "Dispatch",
        "spud_notify",
        "outbox",
        "spud_execd",
        "Keyring",
        "SigningKey",
        "set_mode",
        "evaluate_and_apply",
    ] {
        assert!(!source.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn the_health_section_is_off_reported_or_says_it_could_not_be_read() {
    let s = Setup::new();
    s.append(&burst(1, 0, 10, 20, OUTSIDE, &["user1", "user2"]));
    // Off: no cases from agent records, no action step.
    let off = s.site("off", SUPPLIED);
    let live = s.open(&off, &s.state, 260);
    assert_eq!(actions(&live, 260), serde_json::json!({"mode": "off"}));
    drop(live);
    assert!(!s.state.join(spudd::actions::ACTIONS_FILE).exists());
    // Reported.
    let site = s.site("shadow", SUPPLIED);
    let mut live = s.open(&site, &s.state, 260);
    let end = settle(&mut live, 260);
    let h = actions(&live, end);
    assert_eq!(h["mode"], "shadow");
    assert!(h.get("health_error").is_none());
    assert_eq!(block(&h)["would_act_today"], 1, "{h}");
    assert!(h["ledger_bytes"].as_u64().unwrap() > 0);
    drop(live);
    // Unreadable: the manager says so instead of guessing.
    {
        let conn = spud_store::rusqlite::Connection::open(s.state.join(spudd::actions::ACTIONS_FILE)).unwrap();
        conn.execute_batch("DROP TABLE action_class_events").unwrap();
    }
    let live = s.open(&site, &s.state, end + 1);
    let h = actions(&live, end + 1);
    assert_eq!(h["mode"], "shadow");
    assert!(h["health_error"].as_str().is_some(), "{h}");
}

#[test]
fn the_shadow_records_are_backed_up_checked_restored_and_rehearsed() {
    let s = Setup::new();
    s.append(&burst(1, 0, 10, 20, OUTSIDE, &["user1", "user2"]));
    let site = s.site("shadow", SUPPLIED);
    let mut live = s.open(&site, &s.state, 260);
    let end = settle(&mut live, 260);
    live.close(at(end)).unwrap();
    let before = shadow_lines(&s.state);
    assert_eq!(before.len(), 1);
    let out = s.tmp.path().join("backups");
    let report = backup_live(&s.state, &out, &BackupOptions::new(BASE + end + 1)).unwrap();
    let manifest = read_manifest(&report.snapshot).unwrap();
    assert!(manifest.files.contains_key(spudd::actions::ACTIONS_FILE));
    verify_snapshot(&report.snapshot, true).unwrap();
    let restored = s.tmp.path().join("shadow-manager-restored");
    restore_snapshot(&report.snapshot, &restored).unwrap();
    // The restored state reports exactly the same record, evidence included.
    assert_eq!(shadow_lines(&restored), before);
    let again = s.open(&site, &restored, end + 2);
    assert_eq!(block(&actions(&again, end + 2))["would_act_since_shadow_began"], 1);
    again.close(at(end + 2)).unwrap();
    // The upgrade rehearsal carries it.
    let scratch = dir(&s.tmp.path().join("scratch"), 0o700);
    let rehearsal = spudd::rehearse::rehearse_upgrade(&s.state, &site, &scratch, 2, BASE + end + 3);
    assert_eq!(rehearsal.status, "ok", "{rehearsal:?}");
    // A copy changed after the backup is refused.
    let copy = report.snapshot.join(spudd::actions::ACTIONS_FILE);
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
    let conn = spud_store::rusqlite::Connection::open(&copy).unwrap();
    conn.execute("UPDATE action_outcomes SET body=replace(body,'900','901')", []).unwrap();
    drop(conn);
    assert_eq!(verify_snapshot(&report.snapshot, false).unwrap_err().code(), "backup_file_mismatch");
}

#[test]
fn the_report_refuses_a_bad_window_and_a_state_without_the_ledger() {
    let s = Setup::new();
    let mut out = Vec::new();
    assert_eq!(
        spudd::actions::export_shadow_actions(&s.state, 10, 10, &mut out).unwrap_err().code(),
        "shadow_state_name_required"
    );
    fs::write(s.state.join("SHADOW-LIVE"), "x").unwrap();
    assert_eq!(
        spudd::actions::export_shadow_actions(&s.state, 10, 10, &mut out).unwrap_err().code(),
        "actions_export_window"
    );
    assert_eq!(
        spudd::actions::export_shadow_actions(&s.state, 0, 10, &mut out).unwrap_err().code(),
        "actions_ledger_missing"
    );
    assert!(out.is_empty());
}

/// Rewrite a state's action ledger as the build before the library's version 2 left it: the
/// version 1 schema with every row kept (the running machine has such a file).
fn as_version_1(state: &Path) {
    use spud_response::auto::ledger;
    let path = state.join(spudd::actions::ACTIONS_FILE);
    let old = state.join("case-actions-v1.sqlite");
    {
        let mut db = spud_store::open_rw(&spud_store::DbPath::new(&old).unwrap(), &ledger::open_options()).unwrap();
        spud_store::migrate::migrate(&mut db, &ledger::MIGRATIONS[..1], (BASE) as f64).unwrap();
        db.close().unwrap();
    }
    let conn = spud_store::rusqlite::Connection::open(&old).unwrap();
    conn.execute("ATTACH DATABASE ?1 AS v2", [path.to_str().unwrap()]).unwrap();
    conn.execute_batch(
        "INSERT INTO action_requests SELECT * FROM v2.action_requests;\
         INSERT INTO action_outcomes SELECT * FROM v2.action_outcomes;\
         INSERT INTO action_class_modes SELECT * FROM v2.action_class_modes;\
         INSERT INTO action_class_events SELECT * FROM v2.action_class_events \
           WHERE kind NOT IN ('outside_conditions','ledger_inconsistent');\
         INSERT INTO action_class_events(class,kind,at,day,detail) VALUES('block_address','cap_tripped',1800000000,20833,'cap_target_day');",
    )
    .unwrap();
    conn.execute_batch("DETACH DATABASE v2").unwrap();
    drop(conn);
    fs::rename(&old, &path).unwrap();
}

/// Every row of the ledger, for comparison across the migration.
/// Outcome rows (seq, request, body digest), request rows (id, state), event rows (seq, kind,
/// detail) and the schema version.
type LedgerRows = (Vec<(i64, String, String)>, Vec<(String, String)>, Vec<(i64, String, String)>, i64);

fn ledger_rows(state: &Path) -> LedgerRows {
    let conn = spud_store::rusqlite::Connection::open(state.join(spudd::actions::ACTIONS_FILE)).unwrap();
    let outcomes = conn
        .prepare("SELECT seq,request_id,body_sha256 FROM action_outcomes ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let requests = conn
        .prepare("SELECT request_id,state FROM action_requests ORDER BY request_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let events = conn
        .prepare("SELECT seq,kind,detail FROM action_class_events ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let version: i64 = conn.query_row("SELECT max(version) FROM schema_version", [], |r| r.get(0)).unwrap();
    (outcomes, requests, events, version)
}

#[test]
fn a_version_1_action_ledger_is_verified_restored_rehearsed_and_migrated_with_every_row() {
    let s = Setup::new();
    s.append(&burst(1, 0, 10, 20, OUTSIDE, &["user1", "user2"]));
    let site = s.site("shadow", SUPPLIED);
    let mut live = s.open(&site, &s.state, 260);
    let end = settle(&mut live, 260);
    live.close(at(end)).unwrap();
    as_version_1(&s.state);
    let (outcomes, requests, events, version) = ledger_rows(&s.state);
    assert_eq!((outcomes.len(), events.len(), version), (1, 1, 1));
    // The report reads a version 1 ledger as it is.
    let before = shadow_lines(&s.state);
    assert_eq!(before.len(), 1);
    // Backed up, checked, restored: the copy is still version 1, and is accepted.
    let out = s.tmp.path().join("backups");
    let report = backup_live(&s.state, &out, &BackupOptions::new(BASE + end + 1)).unwrap();
    verify_snapshot(&report.snapshot, true).unwrap();
    let restored = s.tmp.path().join("shadow-manager-restored");
    restore_snapshot(&report.snapshot, &restored).unwrap();
    assert_eq!(ledger_rows(&restored).3, 1);
    assert_eq!(shadow_lines(&restored), before);
    // The upgrade rehearsal opens it with this build.
    let scratch = dir(&s.tmp.path().join("scratch"), 0o700);
    let rehearsal = spudd::rehearse::rehearse_upgrade(&s.state, &site, &scratch, 2, BASE + end + 2);
    assert_eq!(rehearsal.status, "ok", "{rehearsal:?}");
    // Opening the state migrates the file to this build's version (3) and finds every row.
    let live = s.open(&site, &s.state, end + 3);
    let h = actions(&live, end + 3);
    assert!(h.get("health_error").is_none(), "{h}");
    assert_eq!(block(&h)["would_act_since_shadow_began"], 1, "{h}");
    // The version 1 limit event is counted, and no longer trouble.
    assert_eq!(block(&h)["progress"]["caps_tripped"], 1, "{h}");
    assert_eq!(block(&h)["progress"]["trouble"], serde_json::Value::Null, "{h}");
    live.close(at(end + 3)).unwrap();
    assert_eq!(ledger_rows(&s.state), (outcomes, requests, events, 3));
    assert_eq!(shadow_lines(&s.state), before);
    // A ledger with a schema newer than this build knows is refused by the backup's own check.
    let conn = spud_store::rusqlite::Connection::open(s.state.join(spudd::actions::ACTIONS_FILE)).unwrap();
    conn.execute("INSERT INTO schema_version VALUES(4,'later','00',0)", []).unwrap();
    drop(conn);
    let newer = backup_live(&s.state, &s.tmp.path().join("backups-newer"), &BackupOptions::new(BASE + end + 4));
    assert_eq!(newer.unwrap_err().code(), "actions_schema_version");
}

// ------------------------------------------------------------- line 2 in advice mode

/// Line 2 as an injected model: a sure verdict of `disposition` citing the seed (verdict
/// version 2), every request counted.
#[derive(Clone)]
struct Advisor {
    calls: std::sync::Arc<std::sync::Mutex<usize>>,
    disposition: &'static str,
}

impl spud_ai::inference::transport::InferenceTransport for Advisor {
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        let asked: serde_json::Value = serde_json::from_slice(request).unwrap();
        *self.calls.lock().unwrap() += 1;
        let seed = asked["evidence"]["items"][0]["event_id"].clone();
        Ok(serde_json::json!({"type":"verdict","disposition":self.disposition,"confidence":"high","abstain":false,
            "primary_evidence":[seed],"context_evidence":[],"uncertainty":[],"summary":"Synthetic.","execution":"none",
            "contract_version":2,"rule_assessment":"consistent","proposed_action":"none"})
        .to_string()
        .into_bytes())
    }
}

/// Every row of every table of the action ledger, as text.
fn every_action_row(state: &Path) -> Vec<String> {
    let conn = spud_store::rusqlite::Connection::open(state.join(spudd::actions::ACTIONS_FILE)).unwrap();
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut out = Vec::new();
    for table in tables {
        let mut s = conn.prepare(&format!("SELECT * FROM \"{table}\" ORDER BY 1")).unwrap();
        let n = s.column_count();
        let rows: Vec<String> = s
            .query_map([], |r| Ok((0..n).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect::<Vec<_>>().join("|")))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        out.push(format!("{table}: {rows:?}"));
    }
    out
}

/// A sure "expected" answer about a case a block would act on, asked in advice mode, reaches
/// nothing in the action step: its ledger and its health are what they are with no line 2. The
/// same answer asked as qualified is a model disagreeing with the block, recorded.
#[test]
fn advice_about_a_case_a_block_would_act_on_changes_nothing_in_the_action_step() {
    const PERMIT: &str = "spudguard.model-permit.v1";
    let lines = burst(1, 0, 10, 25, OUTSIDE, &["user1", "user2"]);
    let run = |review: Option<&str>| -> (Vec<String>, serde_json::Value, usize) {
        let s = Setup::new();
        s.append(&lines);
        let permit = s.tmp.path().join("model-permit.json");
        let section = review.map_or(String::new(), |r| format!("[review]\npermit_file = {permit:?}\n{r}"));
        let site = s.site("shadow", &format!("{SUPPLIED}{section}"));
        let mut live = s.open(&site, &s.state, 260);
        let advisor = Advisor { calls: std::sync::Arc::default(), disposition: "expected_activity" };
        if review.is_some() {
            let settings =
                spudd::model_permit::PermitSettings { path: permit.clone(), max_age_seconds: 180, quiet_seconds: 180 };
            let budget = spudd::live_review::Budget { spacing_seconds: 1, max_per_hour: 20, max_wait_seconds: 900 };
            live = live.with_review_transport(Box::new(advisor.clone()), budget, settings).unwrap();
        }
        let mut t = settle(&mut live, 260);
        for _ in 0..12 {
            let _ = fs::remove_file(&permit);
            fs::write(&permit, format!(r#"{{"schema":"{PERMIT}","state":"quiet","quiet_since":{}}}"#, BASE + t - 600))
                .unwrap();
            fs::set_permissions(&permit, fs::Permissions::from_mode(0o644)).unwrap();
            let file = fs::OpenOptions::new().write(true).open(&permit).unwrap();
            file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(BASE + t).unwrap()))
                .unwrap();
            live.upkeep(at(t)).unwrap();
            live.finish_review(at(t)).unwrap();
            t += 40;
        }
        let health = actions(&live, t);
        drop(live);
        let calls = *advisor.calls.lock().unwrap();
        (every_action_row(&s.state), health, calls)
    };
    let review = "max_per_hour = 20\nverdict_version = 2\nevidence_version = 2\n";
    let (none, h_none, _) = run(None);
    let (advice, h_advice, asked) = run(Some(&format!("{review}mode = \"advice\"\n")));
    let (qualified, h_qualified, asked_qualified) = run(Some(review));
    assert_eq!(block(&h_none)["would_act_today"], 1, "{h_none}");
    assert!(asked > 0 && asked_qualified > 0, "{asked} {asked_qualified}");
    assert_eq!(advice, none, "the action ledger, row for row");
    assert_eq!(h_advice, h_none, "the action step's health");
    assert_ne!(qualified, none, "a qualified answer reaches the action step, and the comparison sees it");
    assert_ne!(h_qualified, h_none);
}
