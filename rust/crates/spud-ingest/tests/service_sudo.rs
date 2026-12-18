#![forbid(unsafe_code)]
//! The `service_sudo` binding: a scheduled job where one service account runs one fixed command
//! through sudo as another service account, with no terminal and no login. Three lines of the
//! program `sudo` make one run; each test names what it shows. All names are made up.
use spud_ingest::binding_id::{BindingKind, BindingMatch, list_bindings, service_sudo_match};
use spud_ingest::routine::{self, MAX_SESSIONS, RoutineSite, Sessions};
use spud_ingest::site::testing::{self, COLLECTOR, MANAGER};
use spud_ingest::site::{RoutineRules, ServiceSudo};
use spud_proto::{Map, Value};
use spud_store::rusqlite::Connection;

const HOUR: i64 = 3600;
const T0: i64 = 1_000_000;

fn site_with(bindings: Vec<ServiceSudo>) -> RoutineSite {
    let rules = RoutineRules { service_sudo: bindings, ..testing::rules() };
    RoutineSite::new(COLLECTOR, MANAGER, rules).unwrap()
}

fn site() -> RoutineSite {
    site_with(vec![testing::service_binding()])
}

fn record(json: serde_json::Value) -> Map {
    Value::try_from(json).unwrap().as_object().unwrap().clone()
}

const HOST: &str = "host.example.test";
const CMD: &str = "/usr/bin/python3 -I -B /usr/local/lib/example/sync.py";

/// Line 1 with every member given, so each test can change one.
#[allow(clippy::too_many_arguments)]
fn command_line(
    pid: u32,
    pad: &str,
    account: &str,
    tty: Option<&str>,
    cwd: &str,
    runas: &str,
    command: &str,
    extra: &str,
) -> Map {
    let tty_part = tty.map(|t| format!("TTY={t} ; ")).unwrap_or_default();
    let message = format!("{pad}{account} : {tty_part}PWD={cwd} ; USER={runas} ; COMMAND={command}{extra}");
    let mut data = serde_json::json!({"srcuser": account, "dstuser": runas, "pwd": cwd, "command": command});
    if let Some(t) = tty {
        data["tty"] = t.into();
    }
    record(serde_json::json!({
        "agent": {"id": "030", "name": HOST}, "location": "journald",
        "rule": {"id": "5407", "level": 3}, "decoder": {"name": "sudo"},
        "predecoder": {"hostname": HOST, "timestamp": "Nov 01 12:00:00", "program_name": "sudo"},
        "data": data,
        "full_log": format!("Nov 01 12:00:00 {HOST} sudo[{pid}]: {message}")
    }))
}

fn line1(pid: u32) -> Map {
    command_line(pid, "    ", "svc-sync", None, "/var/lib/svc-sync", "svc-data", CMD, "")
}

fn pam(pid: u32, rule: &str, message: &str, data: serde_json::Value) -> Map {
    record(serde_json::json!({
        "agent": {"id": "030", "name": HOST}, "location": "journald",
        "rule": {"id": rule, "level": 3}, "decoder": {"name": "pam"},
        "predecoder": {"hostname": HOST, "timestamp": "Nov 01 12:00:00", "program_name": "sudo"},
        "data": data,
        "full_log": format!("Nov 01 12:00:00 {HOST} sudo[{pid}]: {message}")
    }))
}

fn line2_with(pid: u32, user: &str, by: &str) -> Map {
    pam(
        pid,
        "5501",
        &format!("pam_unix(sudo:session): session opened for user {user}(uid=990) by {by}(uid=989)"),
        serde_json::json!({"srcuser": by, "dstuser": user, "uid": "989"}),
    )
}

fn line2(pid: u32) -> Map {
    line2_with(pid, "svc-data", "svc-sync")
}

fn line3_with(pid: u32, user: &str) -> Map {
    pam(
        pid,
        "5502",
        &format!("pam_unix(sudo:session): session closed for user {user}"),
        serde_json::json!({"dstuser": user}),
    )
}

fn line3(pid: u32) -> Map {
    line3_with(pid, "svc-data")
}

fn run(site: &RoutineSite, r: &Map, at: i64, s: &mut Sessions) -> Option<BindingMatch> {
    routine::classify_sessions_binding(site, r, COLLECTOR, &Value::from(at), s).unwrap()
}

fn want() -> BindingMatch {
    service_sudo_match(&testing::service_binding())
}

#[test]
fn the_three_lines_of_one_run_are_routine_and_name_the_binding() {
    let (site, mut s) = (site(), Sessions::new());
    assert_eq!(run(&site, &line1(4242), T0, &mut s), Some(want()));
    assert_eq!(want().kind, BindingKind::ServiceSudo);
    assert_eq!(want().to_string(), format!("service_sudo:{}", want().id));
    assert_eq!(run(&site, &line2(4242), T0, &mut s), Some(want()));
    assert_eq!(run(&site, &line3(4242), T0 + 2, &mut s), Some(want()));
    assert!(s.is_empty(), "the run is forgotten when it closes");
    // The plain answer agrees, and the line without the four padding spaces is the same line.
    let mut plain = Sessions::new();
    let bare = command_line(1, "", "svc-sync", None, "/var/lib/svc-sync", "svc-data", CMD, "");
    assert!(routine::classify_sessions(&site, &bare, COLLECTOR, &Value::from(T0), &mut plain).unwrap());
}

#[test]
fn sudo_eight_column_username_padding_matches_exact_width_only() {
    // Real sudo pads the invoking username to 8 columns (`%8s`): a 6-char account gets 2 leading
    // spaces and a 5-char account gets 3. Unpadded and legacy 4-space lines still match; any other
    // padding width is refused.
    let mut b6 = testing::service_binding();
    b6.account = "opsadm".into();
    let mut b5 = testing::service_binding();
    b5.account = "alice".into();
    let site = site_with(vec![b6, b5]);

    for (account, good_pads, bad_pads) in [
        ("opsadm", ["  ", "    ", ""].as_slice(), [" ", "   ", "     "].as_slice()),
        ("alice", ["   ", "    ", ""].as_slice(), [" ", "  ", "     "].as_slice()),
    ] {
        for pad in good_pads {
            let mut s = Sessions::new();
            let rec = command_line(91, pad, account, None, "/var/lib/svc-sync", "svc-data", CMD, "");
            assert!(run(&site, &rec, T0, &mut s).is_some(), "account={account} pad={pad:?}");
        }
        for pad in bad_pads {
            let mut s = Sessions::new();
            let rec = command_line(92, pad, account, None, "/var/lib/svc-sync", "svc-data", CMD, "");
            assert!(run(&site, &rec, T0, &mut s).is_none(), "account={account} bad pad={pad:?}");
        }
    }
}

#[test]
fn each_single_deviation_of_line_1_is_not_routine_and_remembers_nothing() {
    let site = site();
    let cases: Vec<(&str, Map)> = vec![
        ("tty", command_line(7, "    ", "svc-sync", Some("pts/0"), "/var/lib/svc-sync", "svc-data", CMD, "")),
        ("account", command_line(7, "    ", "svc-syncx", None, "/var/lib/svc-sync", "svc-data", CMD, "")),
        ("other account", command_line(7, "    ", "alice", None, "/var/lib/svc-sync", "svc-data", CMD, "")),
        ("runas", command_line(7, "    ", "svc-sync", None, "/var/lib/svc-sync", "root", CMD, "")),
        ("cwd", command_line(7, "    ", "svc-sync", None, "/var/lib/svc-syn", "svc-data", CMD, "")),
        (
            "command by one character",
            command_line(
                7,
                "    ",
                "svc-sync",
                None,
                "/var/lib/svc-sync",
                "svc-data",
                &CMD.replace("sync.py", "sync.pl"),
                "",
            ),
        ),
        ("extra text", command_line(7, "    ", "svc-sync", None, "/var/lib/svc-sync", "svc-data", CMD, " --all")),
        ("extra member", command_line(7, "    ", "svc-sync", None, "/var/lib/svc-sync", "svc-data", CMD, " ; id")),
        ("five spaces", command_line(7, "     ", "svc-sync", None, "/var/lib/svc-sync", "svc-data", CMD, "")),
    ];
    for (name, r) in cases {
        let mut s = Sessions::new();
        assert_eq!(run(&site, &r, T0, &mut s), None, "{name}");
        assert!(s.is_empty(), "{name}");
        assert_eq!(run(&site, &line2(7), T0, &mut s), None, "{name}: a session line after it");
    }
    // Wrong record members around an exact line.
    let edits: [(&str, &str, serde_json::Value); 8] = [
        ("agent", "id", "031".into()),
        ("agent", "name", "other.example.test".into()),
        ("predecoder", "hostname", "other.example.test".into()),
        ("predecoder", "program_name", "su".into()),
        ("decoder", "name", "pam".into()),
        ("rule", "level", 7.into()),
        ("rule", "id", "5501".into()),
        ("data", "tty", "pts/1".into()),
    ];
    for (branch, key, value) in edits {
        let mut r = line1(8);
        r.get_mut(branch).unwrap().as_object_mut().unwrap().insert(key.into(), Value::try_from(value).unwrap());
        let mut s = Sessions::new();
        assert_eq!(run(&site, &r, T0, &mut s), None, "{branch}/{key}");
        assert!(s.is_empty());
    }
    let mut r = line1(8);
    r.insert("location".into(), "auth.log".into());
    assert_eq!(run(&site, &r, T0, &mut Sessions::new()), None);
    assert_eq!(
        routine::classify_sessions_binding(&site, &line1(8), "other", &Value::from(T0), &mut Sessions::new()).unwrap(),
        None
    );
}

#[test]
fn session_lines_need_a_remembered_command_line_and_the_bindings_accounts() {
    let site = site();
    // No command line first (for example after a gap).
    let mut s = Sessions::new();
    assert_eq!(run(&site, &line2(5), T0, &mut s), None);
    assert_eq!(run(&site, &line3(5), T0, &mut s), None);
    // Another pid than the remembered one.
    run(&site, &line1(5), T0, &mut s);
    assert_eq!(run(&site, &line2(6), T0, &mut s), None);
    // Another account on the opening line, on either side; extra text; wrong rule.
    for bad in [
        line2_with(5, "root", "svc-sync"),
        line2_with(5, "svc-data", "alice"),
        line2_with(5, "svc-data", "svc-datax"),
        pam(
            5,
            "5501",
            "pam_unix(sudo:session): session opened for user svc-data(uid=990) by svc-sync(uid=989) x",
            serde_json::json!({"srcuser":"svc-sync","dstuser":"svc-data"}),
        ),
        pam(
            5,
            "5501",
            "pam_unix(sudo:session): session opened for user svc-data(uid=990) by svc-sync(uid=)",
            serde_json::json!({"srcuser":"svc-sync","dstuser":"svc-data"}),
        ),
        pam(
            5,
            "5501",
            "pam_unix(su:session): session opened for user svc-data(uid=990) by svc-sync(uid=989)",
            serde_json::json!({"srcuser":"svc-sync","dstuser":"svc-data"}),
        ),
        pam(
            5,
            "5502",
            "pam_unix(sudo:session): session opened for user svc-data(uid=990) by svc-sync(uid=989)",
            serde_json::json!({"srcuser":"svc-sync","dstuser":"svc-data"}),
        ),
    ] {
        assert_eq!(run(&site, &bad, T0, &mut s), None);
    }
    // A close before the open is not routine either.
    assert_eq!(run(&site, &line3(5), T0, &mut s), None);
    assert_eq!(run(&site, &line2(5), T0, &mut s), Some(want()));
    // A second "opened" for the same pid.
    assert_eq!(run(&site, &line2(5), T0, &mut s), None);
    // Close: other account, other text, extra text.
    for bad in [
        line3_with(5, "root"),
        line3_with(5, "svc-sync"),
        line3_with(5, "svc-datax"),
        pam(
            5,
            "5502",
            "pam_unix(sudo:session): session closed for user svc-data x",
            serde_json::json!({"dstuser":"svc-data"}),
        ),
    ] {
        assert_eq!(run(&site, &bad, T0, &mut s), None);
    }
    assert_eq!(run(&site, &line3(5), T0, &mut s), Some(want()));
    // And a second close for the same pid.
    assert_eq!(run(&site, &line3(5), T0, &mut s), None);
}

#[test]
fn two_runs_that_interleave_stay_apart() {
    let site = site();
    let mut s = Sessions::new();
    assert!(run(&site, &line1(10), T0, &mut s).is_some());
    assert!(run(&site, &line1(11), T0, &mut s).is_some());
    assert!(run(&site, &line2(11), T0, &mut s).is_some());
    assert!(run(&site, &line2(10), T0, &mut s).is_some());
    assert!(run(&site, &line3(10), T0, &mut s).is_some());
    assert_eq!(run(&site, &line3(10), T0, &mut s), None, "pid 10 is finished");
    assert!(run(&site, &line3(11), T0, &mut s).is_some());
    assert!(s.is_empty());
}

#[test]
fn a_pid_used_again_after_the_hour_is_not_remembered() {
    let site = site();
    let mut s = Sessions::new();
    run(&site, &line1(20), T0, &mut s);
    assert_eq!(run(&site, &line2(20), T0 + HOUR + 1, &mut s), None, "the open is too late");
    assert!(s.is_empty(), "the stale entry is gone");
    // At exactly one hour it still counts; open and close both keep the first line's time.
    run(&site, &line1(21), T0, &mut s);
    assert!(run(&site, &line2(21), T0 + HOUR, &mut s).is_some());
    assert_eq!(run(&site, &line3(21), T0 + HOUR + 1, &mut s), None);
    // A new run on the same pid starts over, even though the old one never closed.
    run(&site, &line1(22), T0, &mut s);
    run(&site, &line2(22), T0, &mut s);
    assert!(run(&site, &line1(22), T0 + 5, &mut s).is_some());
    assert_eq!(run(&site, &line3(22), T0 + 5, &mut s), None, "the new run has not opened yet");
    assert!(run(&site, &line2(22), T0 + 5, &mut s).is_some());
    assert!(run(&site, &line3(22), T0 + 5, &mut s).is_some());
}

#[test]
fn the_table_is_bounded_like_the_other_sessions() {
    let site = site();
    let mut s = Sessions::new();
    for pid in 0..u32::try_from(MAX_SESSIONS).unwrap() {
        assert!(run(&site, &line1(1000 + pid), T0, &mut s).is_some());
    }
    assert_eq!(s.len(), MAX_SESSIONS);
    assert_eq!(run(&site, &line1(5000), T0, &mut s), None, "full: the next run is not routine");
    assert_eq!(s.len(), MAX_SESSIONS);
    assert_eq!(run(&site, &line2(5000), T0, &mut s), None);
    // A remembered run still goes on, and a repeat of a remembered pid fits.
    assert!(run(&site, &line2(1000), T0, &mut s).is_some());
    assert!(run(&site, &line1(1001), T0, &mut s).is_some());
    // Entries of an hour ago make room.
    assert!(run(&site, &line1(5000), T0 + HOUR + 1, &mut s).is_some());
    assert_eq!(s.len(), 1);
}

#[test]
fn state_saved_between_line_1_and_line_2_survives_a_restart() {
    let site = site();
    let db = Connection::open_in_memory().unwrap();
    routine::initialize(&db).unwrap();
    let mut s = Sessions::new();
    assert!(run(&site, &line1(30), T0, &mut s).is_some());
    run(&site, &line1(31), T0, &mut s);
    run(&site, &line2(31), T0, &mut s);
    routine::save(&db, COLLECTOR, 1, 2, 3, &s).unwrap();
    let mut back = routine::load(&db, COLLECTOR, 1, 2, 3).unwrap();
    assert_eq!(back, s, "every key is one the loader accepts");
    assert!(run(&site, &line2(30), T0 + 1, &mut back).is_some());
    assert!(run(&site, &line3(30), T0 + 2, &mut back).is_some());
    assert!(run(&site, &line3(31), T0 + 2, &mut back).is_some());
    // Another source epoch gets nothing back, and then nothing is routine.
    assert!(routine::load(&db, COLLECTOR, 1, 2, 4).unwrap().is_empty());
    assert_eq!(run(&site, &line2(30), T0 + 1, &mut Sessions::new()), None);
}

#[test]
fn an_older_saved_state_still_loads_and_the_old_sessions_keep_their_own_rules() {
    let site = site();
    let db = Connection::open_in_memory().unwrap();
    routine::initialize(&db).unwrap();
    // Keys of the two older shapes; the saved state has no service entry.
    let old = Sessions::from([("020:123".to_owned(), Value::from(T0)), ("4321".to_owned(), Value::from(T0))]);
    routine::save(&db, COLLECTOR, 1, 2, 3, &old).unwrap();
    let mut s = routine::load(&db, COLLECTOR, 1, 2, 3).unwrap();
    assert_eq!(s, old);
    run(&site, &line1(40), T0 + 500, &mut s);
    // The old entries are older than 120 seconds, so the old rule drops them, but only when an
    // old-style line is classified; the service entry is not touched by that rule.
    let dns = testing::rules().session[2].clone();
    let r = record(serde_json::json!({
        "agent":{"id":"020","name":"dns.example.test"},"location":"journald",
        "rule":{"id":"5501","level":3},"decoder":{"name":"pam"},
        "predecoder":{"hostname":"dns.example.test","timestamp":"Nov 01 12:00:00","program_name":"sudo"},
        "data":{"srcuser":dns.account,"dstuser":"root"},
        "full_log":format!("Nov 01 12:00:00 dns.example.test sudo[9]: pam_unix(sudo:session): session opened for user root(uid=0) by {}(uid=123)", dns.account)
    }));
    assert!(run(&site, &r, T0 + 600, &mut s).is_some());
    assert!(!s.contains_key("4321") && !s.contains_key("020:123") && s.contains_key("020:9"));
    assert!(s.keys().any(|k| k.contains(':') && k.split(':').next().is_some_and(|p| p.len() == 8)), "{s:?}");
    assert!(run(&site, &line2(40), T0 + 601, &mut s).is_some());
}

/// Existing lines and their sequences, as the older tests use them: the answer and the state
/// are the same with and without a `service_sudo` binding, and without one a run is never routine.
#[test]
fn a_site_without_the_kind_classifies_the_recorded_lines_as_before() {
    let bare = testing::site();
    let with = site();
    let at = Value::from(1000);
    let dns = testing::rules().session[2].clone();
    let dns_line = |rule: &str, decoder: &str, msg: &str, data: serde_json::Value| {
        record(serde_json::json!({
            "agent":{"id":"020","name":"dns.example.test"},"location":"journald",
            "rule":{"id":rule,"level":3},"decoder":{"name":decoder},
            "predecoder":{"hostname":"dns.example.test","timestamp":"Nov 01 12:00:00","program_name":"sudo"},
            "data":data,
            "full_log":format!("Nov 01 12:00:00 dns.example.test sudo[123]: {msg}")
        }))
    };
    let open = dns_line(
        "5501",
        "pam",
        &format!("pam_unix(sudo:session): session opened for user root(uid=0) by {}(uid=123)", dns.account),
        serde_json::json!({"srcuser":dns.account,"dstuser":"root"}),
    );
    let close = dns_line(
        "5502",
        "pam",
        "pam_unix(sudo:session): session closed for user root",
        serde_json::json!({"dstuser":"root"}),
    );
    let sudo_line = dns_line(
        "5402",
        "sudo",
        &format!("    {} : PWD=/ ; USER=root ; COMMAND={}", dns.account, dns.command.clone().unwrap()),
        serde_json::json!({"srcuser":dns.account,"dstuser":"root","pwd":"/","command":dns.command.clone().unwrap()}),
    );
    let runas = record(
        serde_json::json!({"rule":{"id":"5407","level":3}, "agent":{"id":"021","name":"nas-a.example.test"},
        "location":"journald", "predecoder":{"program_name":"sudo","timestamp":"Nov 01 14:07:08","hostname":"nas-a.example.test"},
        "decoder":{"name":"sudo"},"data":{"srcuser":"root","dstuser":testing::ADMIN,"pwd":testing::RUNAS_PWD,"command":testing::RUNAS_COMMAND},
        "full_log":format!("Nov 01 14:07:08 nas-a.example.test sudo[123]:     root : PWD={} ; USER={} ; COMMAND={}", testing::RUNAS_PWD, testing::ADMIN, testing::RUNAS_COMMAND)}),
    );
    let sequence = [&open, &close, &sudo_line, &open, &close, &close, &runas, &line1(1), &line2(1), &line3(1)];
    let (mut a, mut b) = (Sessions::new(), Sessions::new());
    for (i, r) in sequence.iter().enumerate() {
        let x = routine::classify_sessions_binding(&bare, r, COLLECTOR, &at, &mut a).unwrap();
        let y = routine::classify_sessions_binding(&with, r, COLLECTOR, &at, &mut b).unwrap();
        if i < 7 {
            assert_eq!(x, y, "line {i}");
            assert_eq!(a, b, "state after line {i}");
        } else {
            assert_eq!(x, None, "without the kind a scheduled run is not routine (line {i})");
        }
    }
    // The administrator and the other classifiers answer the same.
    for r in [&runas, &open, &line1(2)] {
        let x = routine::classify_admin_binding(&bare, r, COLLECTOR, &at, Some(&mut Sessions::new())).unwrap();
        let y = routine::classify_admin_binding(&with, r, COLLECTOR, &at, Some(&mut Sessions::new())).unwrap();
        assert_eq!(x, y);
    }
}

#[test]
fn bindings_of_one_machine_do_not_mix() {
    let mut other = testing::service_binding();
    other.command = "/usr/bin/python3 -I -B /usr/local/lib/example/other.py".into();
    let site = site_with(vec![testing::service_binding(), other.clone()]);
    let mut s = Sessions::new();
    let b_other = service_sudo_match(&other);
    assert_ne!(b_other, want());
    let theirs = command_line(50, "    ", "svc-sync", None, "/var/lib/svc-sync", "svc-data", &other.command, "");
    assert_eq!(run(&site, &theirs, T0, &mut s), Some(b_other.clone()));
    assert_eq!(run(&site, &line1(51), T0, &mut s), Some(want()));
    assert_eq!(run(&site, &line2(50), T0, &mut s), Some(b_other.clone()));
    assert_eq!(run(&site, &line2(51), T0, &mut s), Some(want()));
    assert_eq!(run(&site, &line3(51), T0, &mut s), Some(want()));
    assert_eq!(run(&site, &line3(50), T0, &mut s), Some(b_other));
}

#[test]
fn list_bindings_lists_the_new_kind() {
    let site = site();
    let list = list_bindings(&site);
    let entry = list.iter().find(|e| e.binding == want()).expect("listed");
    assert_eq!((entry.agent_id.as_deref(), entry.host.as_deref()), (Some("030"), Some(HOST)));
    assert_eq!(entry.binding.kind.as_str(), "service_sudo");
    assert_eq!(list.len(), list_bindings(&testing::site()).len() + 1);
    // The identifier holds no account, path or command and moves with any member.
    let id = &entry.binding.id;
    assert!(id.len() == 16 && !id.contains("svc") && !id.contains("example"));
    for change in 0..6 {
        let mut b = testing::service_binding();
        match change {
            0 => b.agent_id = "031".into(),
            1 => b.host = "other.example.test".into(),
            2 => b.account = "svc-sync2".into(),
            3 => b.runas = "svc-data2".into(),
            4 => b.command.push('x'),
            _ => b.cwd.push('x'),
        }
        assert_ne!(service_sudo_match(&b), want(), "member {change}");
    }
}
