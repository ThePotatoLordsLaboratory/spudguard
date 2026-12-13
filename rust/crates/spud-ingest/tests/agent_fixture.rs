//! The agent's own records through the projection.
//!
//! `spud-agent/tests/fixtures/detect_events.jsonl` is produced by the agent's code and pinned
//! by a test in that crate. This test reads the same file, so a change in what the agent
//! emits that the manager no longer reads fails here and not on a host.
use spud_ingest::agent_alert::{Asset, Projection, project};
use spud_proto::{Map, Value, strict::Limits};

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
const ASSET: Asset<'static> = Asset { id: "001", name: "host1", manager: "manager1" };

fn events() -> Vec<Value> {
    FIXTURE.lines().filter(|l| !l.is_empty()).map(|l| spud_proto::strict::parse(l.as_bytes(), &Limits::EVENT).unwrap()).collect()
}

fn candidate(event: &Value) -> Map {
    match project(&ASSET, event).unwrap() {
        Projection::Candidate(record) => record,
        Projection::EvidenceOnly(code) => panic!("evidence only: {code}"),
    }
}

fn evidence(event: &Value) -> &'static str {
    match project(&ASSET, event).unwrap() {
        Projection::EvidenceOnly(code) => code,
        Projection::Candidate(_) => panic!("a candidate"),
    }
}

fn text<'a>(record: &'a Map, path: &[&str]) -> Option<&'a str> {
    let (last, parents) = path.split_last()?;
    let mut at = record;
    for key in parents {
        at = at.get(*key)?.as_object()?;
    }
    at.get(*last)?.as_str()
}

#[test]
fn every_kind_the_agent_sends_for_detection_is_read() {
    let e = events();
    assert_eq!(e.len(), 13, "the fixture gained or lost a line: extend this test with it");

    // 1: an accepted SSH key.
    let r = candidate(&e[0]);
    assert_eq!(text(&r, &["location"]), Some("journald"));
    assert_eq!(text(&r, &["decoder", "name"]), Some("sshd"));
    assert_eq!(text(&r, &["predecoder", "program_name"]), Some("sshd"));
    assert_eq!(text(&r, &["predecoder", "hostname"]), Some("host1"));
    assert_eq!(text(&r, &["data", "srcip"]), Some("192.0.2.10"));
    assert_eq!(text(&r, &["data", "dstuser"]), Some("user1"));
    assert_eq!((text(&r, &["agent", "id"]), text(&r, &["agent", "name"])), (Some("001"), Some("host1")));
    assert_eq!(text(&r, &["manager", "name"]), Some("manager1"));
    assert!(text(&r, &["full_log"]).unwrap().ends_with(" host1 sshd: Accepted publickey for user1 from 192.0.2.10 port 50022 ssh2: ED25519 SHA256:EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE000"));
    assert!(!r.contains_key("rule"));

    // 2: an unknown user, over IPv6.
    let r = candidate(&e[1]);
    assert_eq!(text(&r, &["decoder", "name"]), Some("sshd"));
    assert_eq!(text(&r, &["data", "srcuser"]), Some("user2"));
    assert_eq!(text(&r, &["data", "srcip"]), Some("2001:db8::1"));

    // 3: sudo to root.
    let r = candidate(&e[2]);
    assert_eq!(text(&r, &["decoder", "name"]), Some("sudo"));
    assert_eq!(text(&r, &["data", "srcuser"]), Some("user1"));
    assert_eq!(text(&r, &["data", "dstuser"]), Some("root"));
    assert_eq!(text(&r, &["data", "pwd"]), Some("/srv/example/work/user1"));
    assert_eq!(text(&r, &["data", "command"]), Some("/usr/bin/id"));

    // 4 and 5: a session opened by the SSH server and one opened by the scheduler.
    let r = candidate(&e[3]);
    assert_eq!((text(&r, &["decoder", "name"]), text(&r, &["predecoder", "program_name"])), (Some("pam"), Some("sshd")));
    assert_eq!(text(&r, &["data", "dstuser"]), Some("user1"));
    let r = candidate(&e[4]);
    assert_eq!((text(&r, &["decoder", "name"]), text(&r, &["predecoder", "program_name"])), (Some("pam"), Some("CRON")));

    // 6: text the agent could not carry; 7: a record its host did not mark for detection.
    assert_eq!(evidence(&e[5]), "journal_text_omitted");
    assert_eq!(evidence(&e[6]), "retain_only_route");

    // 8 and 9: a JSON line and a web access line from a tailed file.
    let r = candidate(&e[7]);
    assert_eq!(text(&r, &["decoder", "name"]), Some("json"));
    assert_eq!(text(&r, &["location"]), Some("/srv/example/log/app/access.log"));
    assert_eq!(text(&r, &["data", "outcome"]), Some("success"));
    let r = candidate(&e[8]);
    assert_eq!(text(&r, &["decoder", "name"]), Some("web-accesslog"));
    assert_eq!(text(&r, &["data", "srcip"]), Some("192.0.2.10"));
    assert_eq!(text(&r, &["data", "url"]), Some("/example/index.html"));
    assert_eq!(text(&r, &["data", "id"]), Some("200"));

    // 10: a shell run by root with no login session and no terminal.
    let r = candidate(&e[9]);
    assert_eq!(text(&r, &["location"]), Some("/var/log/audit/audit.log"));
    assert_eq!(text(&r, &["decoder", "name"]), Some("auditd"));
    for (key, want) in [
        ("type", "SYSCALL"),
        ("exe", "/usr/bin/dash"),
        ("euid", "0"),
        ("auid", "4294967295"),
        ("tty", "(none)"),
        ("success", "yes"),
        ("sgid", "0"),
        ("fsgid", "0"),
        ("command", "dash"),
    ] {
        assert_eq!(text(&r, &["data", "audit", key]), Some(want), "{key}");
    }

    // 11 and 12: an interface put into promiscuous mode, with and without its system call.
    for n in [10, 11] {
        let r = candidate(&e[n]);
        assert_eq!(text(&r, &["data", "audit", "type"]), Some("ANOM_PROMISCUOUS"));
        assert_eq!(text(&r, &["data", "audit", "dev"]), Some("eth0"));
        assert_eq!(text(&r, &["data", "audit", "prom"]), Some("256"));
        assert_eq!(text(&r, &["data", "audit", "session"]), Some("3"));
        let line = text(&r, &["full_log"]).unwrap();
        assert!(line.starts_with("type=ANOM_PROMISCUOUS msg=audit(") && line.ends_with("): dev=eth0 prom=256 old_prom=0 auid=1000 uid=0 gid=0 ses=3"), "{line}");
    }

    // 13: a changed file under a watched folder.
    let r = candidate(&e[12]);
    assert_eq!(text(&r, &["location"]), Some("syscheck"));
    assert_eq!(text(&r, &["decoder", "name"]), Some("syscheck_integrity_changed"));
    assert_eq!(text(&r, &["syscheck", "path"]), Some("/srv/example/watched/app.conf"));
    assert_eq!(text(&r, &["syscheck", "event"]), Some("modified"));
}
