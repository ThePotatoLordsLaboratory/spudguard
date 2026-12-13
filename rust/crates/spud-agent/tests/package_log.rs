//! Package-manager activity (`dpkg_log`, `pacman_log`): fixed line shapes decoded into
//! retain-only `package_activity` records, folded by log time, every package kept; hostile
//! and unknown lines never sent; a missing log is absent, not a fault; rotation and
//! truncation while tailed. Every log here is a made-up one in a temporary folder, with
//! made-up package names.
#![forbid(unsafe_code)]
use spud_agent::{
    collectors,
    package_log::{self, Line, Manager, decode_dpkg, decode_pacman},
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use spud_proto::Value;
use std::{io::Write, os::unix::fs::PermissionsExt, path::Path};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn log_file(p: &Path, content: &[u8]) {
    std::fs::write(p, content).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
}
fn append(p: &Path, b: &[u8]) {
    std::fs::OpenOptions::new().append(true).open(p).unwrap().write_all(b).unwrap();
}
fn source(id: &str, kind: Kind, path: &Path) -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: id.into(),
        kind,
        path: Some(path.into()),
        expected_uid: spud_store::fs::current_uid(),
        boot_id: String::new(),
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        message_text: Vec::new(),
        line_text: false,
        detect: false,
        extra_roots: Vec::new(),
        from_start: true,
        coalesce_seconds: 0,
        box_exec: false,
        secret_watch: None,
        product_logins: Vec::new(),
        journal_reader: Default::default(),
        hash_content: false,
        delivery: Default::default(),
        watch_ports: Vec::new(),
        idle_look_ms: None,
        fanout_hosts: 0,
        fanout_ports: 0,
        record_baseline_and_closing: false,
    }
}
fn config(state: &Path, sources: Vec<SourceConfig>) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources,
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn: Default::default(),
        spool: Default::default(),
        blackbox: None,
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
        uplink: None,
    }
}
/// Every spooled `package_activity` record's `data`, in admission order, and every spooled
/// body as text (to show what was never sent).
fn records(s: &Supervisor) -> (Vec<Value>, String) {
    let mut st = s.db().prepare("SELECT body FROM spool ORDER BY rowid").unwrap();
    let mut out = Vec::new();
    let mut all = String::new();
    for b in st.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap() {
        let b = b.unwrap();
        all.push_str(&String::from_utf8_lossy(&b));
        let v = spud_proto::strict::parse(&b, &spud_proto::strict::Limits::EVENT).unwrap();
        let body = v.get("body").unwrap();
        let data = body.get("data").unwrap();
        if data.get("kind").and_then(Value::as_str) == Some("package_activity") {
            assert_eq!(body.get("source").and_then(Value::as_str), Some("tail"));
            assert_eq!(body.get("route").and_then(Value::as_str), Some("retain_only"));
            out.push(data.clone());
        }
    }
    (out, all)
}
/// `(action, package)` of every action of every record, in order.
fn actions(recs: &[Value]) -> Vec<(String, String)> {
    recs.iter()
        .flat_map(|r| r.get("actions").unwrap().as_array().unwrap().clone())
        .map(|a| (a.get("action").unwrap().as_str().unwrap().into(), a.get("package").unwrap().as_str().unwrap().into()))
        .collect()
}
fn status(s: &Supervisor, id: &str) -> String {
    s.db().query_row("SELECT status FROM endpoint_sources WHERE id=?1", [id], |r| r.get(0)).unwrap()
}
fn found(s: &Supervisor, id: &str) -> Option<(String, String)> {
    use spud_store::rusqlite::OptionalExtension;
    s.db()
        .query_row("SELECT state,origin FROM package_log_state WHERE source=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()
        .unwrap()
}

const DPKG: &str = "2026-03-04 05:06:07 startup archives unpack
2026-03-04 05:06:07 upgrade libexample-pam:amd64 1.0-1 1.0-2
2026-03-04 05:06:07 status half-configured libexample-pam:amd64 1.0-1
2026-03-04 05:06:07 status unpacked libexample-pam:amd64 1.0-2
2026-03-04 05:06:08 startup packages configure
2026-03-04 05:06:08 configure libexample-pam:amd64 1.0-2 <none>
2026-03-04 05:06:08 conffile /etc/example.conf keep
2026-03-04 05:06:08 status installed libexample-pam:amd64 1.0-2
2026-03-04 05:06:08 trigproc example-doc:all 2.0 <none>
2026-03-04 05:06:09 install example-new:arm64 <none> 3.1~rc1+dfsg-1
2026-03-04 05:06:09 remove example-old:amd64 0.9 <none>
2026-03-04 05:06:09 purge example-old:amd64 0.9 <none>
";

#[test]
fn dpkg_shapes_decode_and_others_do_not() {
    let one = |l: &str| decode_dpkg(l.as_bytes());
    let Line::Action(a) = one("2026-03-04 05:06:07 upgrade libexample-pam:amd64 1.0-1 1.0-2") else { panic!() };
    assert_eq!(
        (a.action, a.package.as_str(), a.arch.as_deref(), a.old.as_deref(), a.new.as_deref(), a.log_time.as_str(), a.log_ms),
        ("upgrade", "libexample-pam", Some("amd64"), Some("1.0-1"), Some("1.0-2"), "2026-03-04 05:06:07", None)
    );
    let Line::Action(a) = one("2026-03-04 05:06:07 status half-configured libexample-pam:amd64 1.0-1") else { panic!() };
    assert_eq!((a.action, a.state, a.new.as_deref(), a.old), ("status", Some("half-configured"), Some("1.0-1"), None));
    let Line::Action(a) = one("2026-03-04 05:06:09 install example-new:arm64 <none> 3.1~rc1+dfsg-1") else { panic!() };
    assert_eq!((a.old, a.new.as_deref()), (None, Some("3.1~rc1+dfsg-1")));
    assert_eq!(one("2026-03-04 05:06:07 startup archives unpack"), Line::Other);
    assert_eq!(one("2026-03-04 05:06:08 conffile /etc/example.conf keep"), Line::Other);
    // Hostile or unknown: never an action, never its text.
    for bad in [
        "2026-03-04 05:06:07 upgrade ../../etc/example:amd64 1.0 1.1",
        "2026-03-04 05:06:07 upgrade example/evil:amd64 1.0 1.1",
        "2026-03-04 05:06:07 upgrade example:amd64 1.0 1.1 extra",
        "2026-03-04 05:06:07 upgrade example:AMD64 1.0 1.1",
        "2026-03-04 05:06:07 upgrade example:amd64 1.0 1.1;rm",
        "2026-03-04 05:06:07 upgrade exam\u{7}ple:amd64 1.0 1.1",
        "2026-03-04 05:06:07 status bogus-state example:amd64 1.0",
        "2026-13-04 05:06:07 upgrade example:amd64 1.0 1.1",
        "2026-03-04 05:06 upgrade example:amd64 1.0 1.1",
        "2026-03-04 05:06:07  upgrade example:amd64 1.0 1.1",
        "upgrade example:amd64 1.0 1.1",
        "2026-03-04 05:06:07 upgrade -example:amd64 1.0 1.1",
        "",
    ] {
        assert_eq!(one(bad), Line::Undecoded, "{bad:?}");
    }
    let long = format!("2026-03-04 05:06:07 upgrade {}:amd64 1.0 1.1", "a".repeat(200));
    assert_eq!(one(&long), Line::Undecoded);
    let huge = format!("2026-03-04 05:06:07 upgrade a:amd64 1.0 {}", "1".repeat(2000));
    assert_eq!(one(&huge), Line::Undecoded);
    assert_eq!(decode_dpkg(b"2026-03-04 05:06:07 upgrade ex\xffample:amd64 1.0 1.1"), Line::Undecoded);
}

#[test]
fn pacman_shapes_decode_and_others_do_not() {
    let one = |l: &str| decode_pacman(l.as_bytes());
    let Line::Action(a) = one("[2026-03-04T05:06:07+0100] [ALPM] upgraded example-kernel (6.1.1-1 -> 6.1.2-1)") else { panic!() };
    assert_eq!(
        (a.action, a.package.as_str(), a.old.as_deref(), a.new.as_deref(), a.arch),
        ("upgraded", "example-kernel", Some("6.1.1-1"), Some("6.1.2-1"), None)
    );
    // 2026-03-04 04:06:07 UTC.
    assert_eq!(a.log_ms, Some(1_772_597_167_000));
    let Line::Action(a) = one("[2026-03-04T05:06:07-0230] [ALPM] installed example-lib (1:2.0-3)") else { panic!() };
    assert_eq!((a.action, a.new.as_deref(), a.log_ms), ("installed", Some("1:2.0-3"), Some(1_772_609_767_000)));
    let Line::Action(a) = one("[2026-03-04T05:06:07+0000] [ALPM] removed example-old (0.9-1)") else { panic!() };
    assert_eq!((a.old.as_deref(), a.new), (Some("0.9-1"), None));
    assert!(matches!(one("[2026-03-04T05:06:07+0000] [ALPM] reinstalled example-lib (2.0-3)"), Line::Action(_)));
    assert!(matches!(one("[2026-03-04T05:06:07+0000] [ALPM] downgraded example-lib (2.0-3 -> 1.9-1)"), Line::Action(_)));
    // The old format, without zone or tag.
    let Line::Action(a) = one("[2019-01-02 03:04] upgraded example-tool (1.0-1 -> 1.1-1)") else { panic!() };
    assert_eq!((a.log_time.as_str(), a.log_ms), ("2019-01-02 03:04", None));
    for other in [
        "[2026-03-04T05:06:07+0000] [PACMAN] Running 'pacman -Syu'",
        "[2026-03-04T05:06:07+0000] [ALPM] transaction started",
        "[2026-03-04T05:06:07+0000] [ALPM-SCRIPTLET] ==> example output",
        "[2026-03-04T05:06:07+0000] [ALPM] running 'example.hook'...",
    ] {
        assert_eq!(one(other), Line::Other, "{other:?}");
    }
    for bad in [
        "[2026-03-04T05:06:07+0000] [ALPM] upgraded ../etc (1 -> 2)",
        "[2026-03-04T05:06:07+0000] [ALPM] upgraded ex/ample (1 -> 2)",
        "[2026-03-04T05:06:07+0000] [ALPM] upgraded example (1 -> 2",
        "[2026-03-04T05:06:07+0000] [ALPM] upgraded example (1 2)",
        "[2026-03-04T05:06:07+0000] [ALPM] upgraded example (1 -> 2;x)",
        "[2026-03-04T05:06:07+0000] [ALPM] installed example (1\u{1b}[31m)",
        "[2026-03-04T05:06:07+9900] [ALPM] installed example (1)",
        "[2026-03-04T25:06:07+0000] [ALPM] installed example (1)",
        "[nonsense] [ALPM] installed example (1)",
        "[2026-03-04T05:06:07+0000] [OTHER] installed example (1)",
        "2026-03-04 installed example (1)",
    ] {
        assert_eq!(one(bad), Line::Undecoded, "{bad:?}");
    }
}

#[test]
fn a_dpkg_log_becomes_folded_retain_only_records_with_every_package() {
    let state_dir = private();
    let input = private();
    let p = input.path().join("dpkg.log");
    let hostile = "2026-03-04 05:06:09 upgrade TOPSECRET/evil:amd64 1.0 1.1\n2026-03-04 05:06:09 x \u{1b}[2J SECRETTEXT\n";
    log_file(&p, format!("{DPKG}{hostile}").as_bytes());
    let mut s = collectors::open_supervisor(config(state_dir.path(), vec![source("pkgs", Kind::DpkgLog, &p)]), 1000).unwrap();
    s.tick(1000, &Cancellation::default()).unwrap();
    let (recs, all) = records(&s);
    assert_eq!(
        actions(&recs),
        [
            ("upgrade", "libexample-pam"),
            ("status", "libexample-pam"),
            ("status", "libexample-pam"),
            ("configure", "libexample-pam"),
            ("status", "libexample-pam"),
            ("trigproc", "example-doc"),
            ("install", "example-new"),
            ("remove", "example-old"),
            ("purge", "example-old"),
        ]
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
    );
    // Folded by log time: three seconds, three records.
    assert_eq!(recs.len(), 3);
    let first = &recs[0];
    assert_eq!(first.get("manager").and_then(Value::as_str), Some("dpkg"));
    assert_eq!(first.get("log_time").and_then(Value::as_str), Some("2026-03-04 05:06:07"));
    assert_eq!(first.get("log_ms"), Some(&Value::Null));
    assert_eq!(first.get("action_count").and_then(Value::as_i64), Some(3));
    assert_eq!(first.get("collector_id").and_then(Value::as_str), Some("pkgs"));
    // The test's own file is not root's: read, and marked so.
    assert_eq!(first.get("origin").and_then(Value::as_str), Some("unverified"));
    let a = &first.get("actions").unwrap().as_array().unwrap()[0];
    assert_eq!(
        spud_proto::canonical::to_string(a),
        r#"{"action":"upgrade","arch":"amd64","new":"1.0-2","old":"1.0-1","package":"libexample-pam"}"#
    );
    // Nothing of the lines that are not actions leaves the machine.
    for never in ["TOPSECRET", "SECRETTEXT", "example.conf", "startup", "evil"] {
        assert!(!all.contains(never), "{never} sent");
    }
    assert_eq!(state::counter(s.db(), "package_log_actions").unwrap(), 9);
    assert_eq!(state::counter(s.db(), "package_log_records").unwrap(), 3);
    assert_eq!(state::counter(s.db(), "package_log_other_lines").unwrap(), 3);
    assert_eq!(state::counter(s.db(), "package_log_undecoded_lines").unwrap(), 2);
    assert_eq!(status(&s, "pkgs"), "ok");
    assert_eq!(found(&s, "pkgs"), Some(("reading".into(), "unverified".into())));
    assert!(state::latches(s.db()).unwrap().is_empty());
    // A long run of one second: every package kept, at most 16 to a record.
    let many: String =
        (0..40).map(|i| format!("2026-03-04 05:07:00 upgrade example-p{i:02}:amd64 1.0 1.1\n")).collect();
    append(&p, many.as_bytes());
    for t in 0..6 {
        s.tick(3000 + t * 1000, &Cancellation::default()).unwrap();
    }
    let (recs, _) = records(&s);
    let tail: Vec<&Value> = recs.iter().filter(|r| r.get("log_time").and_then(Value::as_str) == Some("2026-03-04 05:07:00")).collect();
    let names: Vec<String> = actions(&tail.iter().map(|v| (*v).clone()).collect::<Vec<_>>()).into_iter().map(|a| a.1).collect();
    assert_eq!(names, (0..40).map(|i| format!("example-p{i:02}")).collect::<Vec<_>>());
    assert!(tail.iter().all(|r| r.get("action_count").and_then(Value::as_i64).unwrap() <= 16));
}

#[test]
fn a_package_log_that_is_not_there_is_absent_not_a_fault() {
    let state_dir = private();
    let input = private();
    let p = input.path().join("pacman.log");
    let mut pac = source("pac", Kind::PacmanLog, &p);
    pac.from_start = false;
    let mut s = collectors::open_supervisor(config(state_dir.path(), vec![pac]), 1000).unwrap();
    for t in 0..40 {
        s.tick(1000 + t * 2000, &Cancellation::default()).unwrap();
    }
    assert_eq!(status(&s, "pac"), "ok");
    assert_eq!(found(&s, "pac"), Some(("absent".into(), "unverified".into())));
    assert!(state::latches(s.db()).unwrap().is_empty());
    assert_eq!(state::counter(s.db(), "source_failures").unwrap(), 0);
    // It appears (the first package run): read from its start, although the source does
    // not read old lines (`from_start` off), at its next look (at most a minute later).
    log_file(&p, b"[2026-03-04T05:06:07+0000] [ALPM] installed example-lib (2.0-3)\n");
    for t in 0..4 {
        s.tick(100_000 + t * 30_000, &Cancellation::default()).unwrap();
    }
    let (recs, _) = records(&s);
    assert_eq!(actions(&recs), [("installed".to_owned(), "example-lib".to_owned())]);
    assert_eq!(recs[0].get("log_ms").and_then(Value::as_i64), Some(1_772_600_767_000));
    assert_eq!(found(&s, "pac").map(|f| f.0), Some("reading".into()));
}

#[test]
fn a_rotated_or_truncated_log_loses_no_action_it_can_still_find() {
    let state_dir = private();
    let input = private();
    let p = input.path().join("dpkg.log");
    log_file(&p, b"2026-03-04 05:06:07 install example-a:amd64 <none> 1\n");
    let mut s = collectors::open_supervisor(config(state_dir.path(), vec![source("pkgs", Kind::DpkgLog, &p)]), 1000).unwrap();
    s.tick(1000, &Cancellation::default()).unwrap();
    // Written after the last read, then rotated by rename, and a new file started.
    append(&p, b"2026-03-04 05:06:08 install example-b:amd64 <none> 1\n");
    std::fs::rename(&p, input.path().join("dpkg.log.1")).unwrap();
    log_file(&p, b"2026-03-04 05:06:09 install example-c:amd64 <none> 1\n");
    s.tick(3000, &Cancellation::default()).unwrap();
    // Copied and truncated in place (as logrotate does: the older copy moves to .2 first),
    // then written again.
    append(&p, b"2026-03-04 05:06:10 install example-d:amd64 <none> 1\n");
    std::fs::rename(input.path().join("dpkg.log.1"), input.path().join("dpkg.log.2")).unwrap();
    std::fs::copy(&p, input.path().join("dpkg.log.1")).unwrap();
    std::fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(0).unwrap();
    append(&p, b"2026-03-04 05:06:11 install example-e:amd64 <none> 1\n");
    for t in 0..4 {
        s.tick(5000 + t * 1000, &Cancellation::default()).unwrap();
    }
    let (recs, _) = records(&s);
    let names: Vec<String> = actions(&recs).into_iter().map(|a| a.1).collect();
    for want in ["example-a", "example-b", "example-c", "example-e"] {
        assert!(names.contains(&want.to_owned()), "{want} missing from {names:?}");
    }
    // `example-d` was read before the copy, or its loss is a recorded gap: never silent.
    let gaps: i64 = s.db().query_row("SELECT count(*) FROM gaps WHERE collector_id='pkgs'", [], |r| r.get(0)).unwrap();
    assert!(names.contains(&"example-d".to_owned()) || gaps > 0, "{names:?}");
    // No action is sent twice.
    let mut sorted = names.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), names.len(), "{names:?}");
    assert!(state::counter(s.db(), "tail_rotations_followed").unwrap() >= 1);
}

#[test]
fn the_origin_says_root_only_for_a_root_file_in_a_root_folder() {
    let input = private();
    let me = spud_store::fs::current_uid();
    let p = input.path().join("dpkg.log");
    log_file(&p, b"x\n");
    std::fs::set_permissions(input.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(package_log::origin(&p, me).1, "root");
    std::fs::set_permissions(input.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(package_log::origin(&p, me).1, "root_file");
    std::fs::set_permissions(input.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(package_log::origin(&p, me).1, "unverified");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(package_log::origin(&p, me.wrapping_add(1)).1, "unverified", "not the trusted owner's");
    std::fs::hard_link(&p, input.path().join("second")).unwrap();
    assert_eq!(package_log::origin(&p, me).1, "unverified", "two links");
    assert_eq!(package_log::origin(&input.path().join("none"), me), (None, "unverified"));
    let _ = Manager::Dpkg;
    std::fs::set_permissions(input.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
}
