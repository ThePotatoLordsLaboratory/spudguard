//! A made-up day shaped like a busy machine's: about 430 SSH logins an hour by three service
//! accounts, each login with one sudo run, plus a few hundred other lines (failed passwords and
//! invalid users from outside addresses). Every line travels the manager's real path (export
//! line, evidence store, projection, rules, decision) once with `[feeds.agents] fold = false` and
//! once with `fold = true`; the per-record decisions are the same both ways and only the number
//! of cases made from them differs.
//!
//! `two_hours_of_a_busy_machine_fold_into_a_few_cases` runs two hours on every test run; the
//! whole day is `a_whole_busy_day_folds_into_a_few_cases`, which decides about 62,000 records
//! twice and so runs only with `SPUDD_FOLD_WHOLE_DAY=1` in the environment (otherwise it passes
//! at once).
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use spud_proto::{Value, types::Timestamp};
use spudd::{
    agent_decide::{self, DecisionLine},
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    site::SiteConfig,
};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
/// The day's first second.
const BASE: i64 = 1_800_057_600;
const LOGINS_PER_HOUR: i64 = 430;
const OTHERS_PER_HOUR: i64 = 12;
const ACCOUNTS: [&str; 3] = ["svc-backup", "svc-deploy", "svc-monitor"];

/// One verified journal record of `program[pid]`, as the agent writes it.
fn journal(seq: i64, at_ms: i64, program: &str, pid: i64, message: &str) -> Vec<u8> {
    let text = format!(
        r#"{{"boot_id":"boot0","claimed_fields":{{"MESSAGE":{{"bytes":{},"encoding":"utf8","sha256":"{}","truncated":false,"value":"{message}"}},"SYSLOG_IDENTIFIER":"{program}"}},"content_collected":true,"cursor":"s=t;i={seq}","endpoint_authenticated":false,"imported_claims":{{}},"native_reader_origin":true,"realtime_us":{},"selector":{{"identity":"verified","profile":"{program}","reason":"profile_match"}},"stream":"journal1","trusted_journal_fields":{{"_COMM":"{program}","_EXE":"/usr/sbin/{program}","_HOSTNAME":"host1","_PID":"{pid}","_UID":"0"}}}}"#,
        message.len(),
        spud_proto::digest::sha256_hex(message.as_bytes()).as_str(),
        at_ms * 1000,
    );
    let data = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let event_id = format!("evt-{seq:064x}");
    let body = spud_proto::map_of([
        ("schema", Value::from("spudguard.agent.event.v1")),
        ("source", Value::from("journal")),
        ("route", Value::from("alert")),
        ("event_id", Value::from(event_id.as_str())),
        ("observed_ms", Value::from(at_ms)),
        ("data", data),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "journal".into(),
        boot_id: None,
        cursor: Some(event_id),
        observed_ms: at_ms,
        received_ms: at_ms,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(DEVICE, 1, seq, "journal", &record).unwrap()
}

/// The day's lines in time order: (time in ms, program, pid, message).
fn day(hours: i64) -> Vec<(i64, &'static str, i64, String)> {
    let mut lines = Vec::new();
    for hour in 0..hours {
        for i in 0..LOGINS_PER_HOUR {
            let k = hour * LOGINS_PER_HOUR + i;
            let t = (BASE + hour * 3600) * 1000 + i * 3_600_000 / LOGINS_PER_HOUR;
            let account = ACCOUNTS[usize::try_from(i).unwrap() % ACCOUNTS.len()];
            let address = format!("192.0.2.{}", 21 + i % 3);
            let (ssh, sudo) = (10_000 + k % 30_000, 50_000 + k % 30_000);
            lines.push((t, "sshd", ssh, format!("Accepted publickey for {account} from {address} port {} ssh2: ED25519 SHA256:x", 40_000 + k % 20_000)));
            lines.push((t + 50, "sshd", ssh, format!("pam_unix(sshd:session): session opened for user {account}(uid=1001) by (uid=0)")));
            lines.push((t + 900, "sudo", sudo, format!("{account} : TTY=pts/0 ; PWD=/srv/example ; USER=root ; COMMAND=/usr/bin/systemctl status example.service")));
            lines.push((t + 950, "sudo", sudo, format!("pam_unix(sudo:session): session opened for user root(uid=0) by {account}(uid=1001)")));
            lines.push((t + 1_900, "sudo", sudo, "pam_unix(sudo:session): session closed for user root".to_owned()));
            lines.push((t + 2_900, "sshd", ssh, format!("pam_unix(sshd:session): session closed for user {account}")));
        }
        for j in 0..OTHERS_PER_HOUR {
            let t = (BASE + hour * 3600 + j * 300 + 7) * 1000;
            let pid = 90_000 + hour * OTHERS_PER_HOUR + j;
            let from = format!("203.0.113.{}", (hour * OTHERS_PER_HOUR + j) % 50 + 1);
            let message = if j % 3 == 2 {
                format!("Invalid user test{j} from {from} port 2222")
            } else {
                format!("Failed password for admin from {from} port 2222 ssh2")
            };
            lines.push((t, "sshd", pid, message));
        }
    }
    lines.sort_by_key(|l| l.0);
    lines
}

fn dir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

fn exported(state: &Path) -> Vec<DecisionLine> {
    let mut out = Vec::new();
    agent_decide::export_decisions(state, 0, 253_402_300_799, &mut out).unwrap();
    out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| agent_decide::parse_decision_line(l).unwrap()).collect()
}

struct Replayed {
    lines: Vec<DecisionLine>,
    cases: u64,
    fold: serde_json::Value,
}

fn replay(hours: i64, fold: bool) -> Replayed {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = dir(&tmp.path().join("shadow-manager-test"), 0o700);
    fs::write(tmp.path().join("alerts"), "").unwrap();
    let export = dir(&tmp.path().join("gateway-export"), 0o750).join("export.jsonl");
    let ack = dir(&tmp.path().join("manager-ack"), 0o750).join("consumer-ack.json");
    let mut file = fs::OpenOptions::new().create(true).append(true).open(&export).unwrap();
    fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
    let lines = day(hours);
    let total = lines.len();
    for (n, (t, program, pid, message)) in lines.iter().enumerate() {
        file.write_all(&journal(i64::try_from(n).unwrap() + 1, *t, program, *pid, message)).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
    let site = SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases=\"shadow\"\nfold={fold}\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n",
        spudd::site::testing::EXAMPLE_TOML,
    ))
    .unwrap();
    let options = LiveOptions {
        source: tmp.path().join("alerts"),
        state: state.clone(),
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21600,
        headroom_events: 256,
        seal_batch_records: 1000,
        pressure: None,
    };
    // The manager reads the day after it happened, so its clock is after every record.
    let now = BASE + hours * 3600 + 600;
    let at = |n: i64| Timestamp::from_secs(now + n).unwrap();
    let mut live = Live::open(options, &site, site.collector_id(), at(0)).unwrap();
    let mut n = 0;
    loop {
        live.poll(at(n)).unwrap();
        n += 1;
        let health = live.health(at(n)).unwrap();
        let decided = health["agent_cases"]["decided"].as_u64().unwrap_or(0);
        if decided == u64::try_from(total).unwrap() {
            break;
        }
        assert!(n < 20_000, "{}", health["agent_cases"]);
    }
    // Let the last holds (reordering, folding) run out.
    for m in n..n + 200 {
        live.poll(at(m)).unwrap();
    }
    let health = live.health(at(n + 200)).unwrap();
    drop(live);
    let lines = exported(&state);
    assert_eq!(lines.len(), total);
    let cases = if fold {
        lines.iter().filter_map(|d| d.fold_case).collect::<BTreeSet<_>>().len() as u64
    } else {
        lines.iter().filter(|d| d.outcome == "would_be_case").count() as u64
    };
    Replayed { lines, cases, fold: health["agent_cases"]["fold"].clone() }
}

fn check(hours: i64) -> (usize, u64, u64, serde_json::Value) {
    let before = replay(hours, false);
    let after = replay(hours, true);
    // Every record keeps its own decision, exactly as without folding.
    let key = |d: &DecisionLine| (d.record, d.outcome.clone(), d.code.clone(), d.rule_id, d.rule_level, d.routine);
    assert_eq!(before.lines.iter().map(key).collect::<Vec<_>>(), after.lines.iter().map(key).collect::<Vec<_>>());
    // Every record that would have been a case belongs to exactly one folded case.
    let would_be = after.lines.iter().filter(|d| d.outcome == "would_be_case").count();
    assert_eq!(after.lines.iter().filter(|d| d.fold_case.is_some()).count(), would_be);
    let today = &after.fold["today"];
    assert_eq!(today["alerting_records"].as_u64(), Some(u64::try_from(would_be).unwrap()), "{}", after.fold);
    assert_eq!(today["cases"].as_u64(), Some(after.cases), "{}", after.fold);
    assert_eq!(after.fold["open_episodes"], 0, "{}", after.fold);
    assert_eq!(today["forced_closes"], 0, "{}", after.fold);
    (after.lines.len(), before.cases, after.cases, after.fold.clone())
}

#[test]
fn two_hours_of_a_busy_machine_fold_into_a_few_cases() {
    let (records, before, after, fold) = check(2);
    println!("two hours: {records} records, cases before {before}, after {after}; {fold}");
    // 860 logins, each six lines that all reach an alerting rule, plus 24 other lines.
    assert_eq!(records, 2 * (LOGINS_PER_HOUR * 6 + OTHERS_PER_HOUR) as usize);
    assert!(before >= 5_000, "{before}");
    // Per hour and account: one login case and one sudo case (repeats of the same shape inside
    // the hour), and each failed or invalid login of its own.
    assert!(after <= 2 * (2 * 3 + OTHERS_PER_HOUR as u64) + 6, "{after}: {fold}");
}

#[test]
fn a_whole_busy_day_folds_into_a_few_cases() {
    if std::env::var_os("SPUDD_FOLD_WHOLE_DAY").is_none() {
        return;
    }
    let (records, before, after, fold) = check(24);
    println!("one day: {records} records, cases before {before}, after {after}; {fold}");
    assert!(after < before / 100, "{after} of {before}");
}
