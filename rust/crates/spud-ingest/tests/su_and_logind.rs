#![forbid(unsafe_code)]
//! `su` lines and login-manager session lines, from an agent event to the members the
//! manager's rules read.
//!
//! The manager (`spudd::pipeline::rule_fields`) turns a projected record into a flat map of
//! text members before the typed rules run. [`members`] does the same steps here, for the
//! members these tests care about, so each form can be checked against what the typed rules
//! for `su` (5300 to 5306) and for PAM (5500 to 5503) test: the decoder name, the message
//! (the line without its header), `srcuser`, `dstuser`, `user` and `location`. The rule engine
//! is not part of this crate: the expected rule id of each form is worked out by
//! [`expected_rule`] from the same patterns the typed rule definitions hold.
use regex::Regex;
use spud_ingest::agent_alert::{Asset, DECODERS, EVENT_SCHEMA, Projection, project};
use spud_proto::{Map, Value};
use std::collections::BTreeMap;

const ASSET: Asset<'static> = Asset { id: "001", name: "host1", manager: "manager1" };
/// 2026-11-01T02:03:04.250Z.
const OBSERVED_MS: i64 = 1_793_498_584_250;

fn field(text: &str) -> Value {
    Value::Object(Map::from([
        ("bytes".to_owned(), Value::from(text.len())),
        ("encoding".to_owned(), Value::from("utf8")),
        ("sha256".to_owned(), Value::from("0".repeat(64))),
        ("truncated".to_owned(), Value::Bool(false)),
        ("value".to_owned(), Value::from(text)),
    ]))
}

fn event(source: &str, data: Value) -> Value {
    Value::Object(Map::from([
        ("schema".to_owned(), Value::from(EVENT_SCHEMA)),
        ("source".to_owned(), Value::from(source)),
        ("data".to_owned(), data),
        ("event_id".to_owned(), Value::from("evt-1")),
        ("observed_ms".to_owned(), Value::from(OBSERVED_MS)),
        ("route".to_owned(), Value::from("alert")),
    ]))
}

fn journal(program: &str, message: &str) -> Value {
    let data = spud_proto::strict::parse(
        format!(
            r#"{{"stream":"j1","cursor":"c1","boot_id":"b1","realtime_us":1793498584000000,"native_reader_origin":true,
            "trusted_journal_fields":{{"_PID":"4242","_UID":"0","_HOSTNAME":"host1"}},
            "claimed_fields":{{"SYSLOG_IDENTIFIER":"{program}"}},
            "selector":{{"identity":"verified","reason":"profile_match","profile":"su"}}}}"#
        )
        .as_bytes(),
        &spud_proto::strict::Limits::EVENT,
    )
    .unwrap();
    let Value::Object(mut data) = data else { unreachable!() };
    if let Some(Value::Object(c)) = data.get_mut("claimed_fields") {
        c.insert("MESSAGE".into(), field(message));
    }
    event("journal", Value::Object(data))
}

fn tail(line: &str) -> Value {
    event(
        "tail",
        Value::Object(Map::from([("path".to_owned(), Value::from("/var/log/auth.log")), ("line".to_owned(), field(line))])),
    )
}

fn record(event: &Value) -> Map {
    match project(&ASSET, event).unwrap() {
        Projection::Candidate(m) => m,
        Projection::EvidenceOnly(code) => panic!("evidence only: {code}"),
    }
}

/// The members of `spudd::pipeline::rule_fields` that the `su`, PAM and login-manager lines use.
fn members(record: &Map) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(Value::Object(data)) = record.get("data") {
        for (k, v) in data {
            if let Some(t) = v.as_str() {
                out.insert(k.clone(), t.to_owned());
            }
        }
    }
    let text = |m: &Map, a: &str, b: &str| m.get(a).and_then(Value::as_object).and_then(|o| o.get(b)).and_then(Value::as_str).map(str::to_owned);
    if let Some(t) = record.get("location").and_then(Value::as_str) {
        out.insert("location".into(), t.to_owned());
    }
    if let Some(d) = text(record, "decoder", "name") {
        out.insert("decoder".into(), d);
    }
    if let Some(p) = text(record, "predecoder", "program_name") {
        out.insert("program_name".into(), p);
    }
    if out.get("decoder").is_some_and(|d| matches!(d.as_str(), "su" | "sudo" | "pam" | "sshd" | "auditd" | "unix_chkpwd")) {
        out.entry("category".into()).or_insert_with(|| "syslog".into());
    }
    if matches!(out.get("decoder").map(String::as_str), Some("su" | "sudo")) {
        out.insert("fts.eligible".into(), "true".into());
    }
    if let (Some(raw), Some(stamp), Some(host), Some(program)) = (
        record.get("full_log").and_then(Value::as_str),
        text(record, "predecoder", "timestamp"),
        text(record, "predecoder", "hostname"),
        text(record, "predecoder", "program_name"),
    ) {
        let rest = raw.strip_prefix(&format!("{stamp} {host} {program}")).unwrap();
        let rest = match rest.strip_prefix('[') {
            Some(r) => r.split_once(']').unwrap().1,
            None => rest,
        };
        out.insert("message".into(), rest.strip_prefix(": ").unwrap().to_owned());
    }
    out
}

/// The most specific typed rule the members reach, from the patterns of rules 5300 to 5304
/// and 5500 to 5503 in `spud-detect`'s typed corpus. `5305` (first sighting of the user's
/// `su`) is not applied: it only raises 5303 or 5304 on the first sighting.
fn expected_rule(m: &BTreeMap<String, String>) -> Option<u32> {
    let re = |p: &str| Regex::new(p).unwrap();
    let message = m.get("message")?;
    match m.get("decoder")?.as_str() {
        "su" => {
            let failed = re(r"(?i:authentication failure; |failed|BAD su)|^-").is_match(message);
            let user_root = m.get("user").is_some_and(|u| re(r"(?i:^root)").is_match(u));
            Some(if failed && user_root {
                5302
            } else if failed {
                5301
            } else if re(r"(?i:session opened for user root|'su root|^\+ \S+[;:]\S+ root$|^\S+ to root on |^SU .* \S+-root$)").is_match(message) {
                5303
            } else if re(r"(?i:session opened for user |succeeded for |^\+|^\S+ to |^SU \S+ \S+ \+)").is_match(message) {
                5304
            } else {
                5300
            })
        }
        "pam" => Some(if re(r"(?i:session opened for user )").is_match(message) {
            5501
        } else if re(r"(?i:session closed for user )").is_match(message) {
            5502
        } else if re(r"(?i:authentication failure; logname=)").is_match(message) {
            5503
        } else {
            5500
        }),
        _ => None,
    }
}

/// One line form: program, message, decoder, members the rules need, expected rule.
struct Form {
    name: &'static str,
    message: &'static str,
    decoder: &'static str,
    members: &'static [(&'static str, &'static str)],
    rule: u32,
}

const SU_FORMS: &[Form] = &[
    Form { name: "util-linux success", message: "(to root) alice on pts/0", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "root"), ("user", "root")], rule: 5300 },
    Form { name: "util-linux success, no tty", message: "(to bob) alice on none", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "bob"), ("user", "bob")], rule: 5300 },
    Form { name: "util-linux failure to root", message: "FAILED SU (to root) alice on pts/0", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "root"), ("user", "root")], rule: 5302 },
    Form { name: "util-linux failure to another account", message: "FAILED SU (to bob) alice on pts/1", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "bob"), ("user", "bob")], rule: 5301 },
    Form { name: "shadow success", message: "Successful su for root by alice", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "root"), ("user", "root")], rule: 5300 },
    Form { name: "shadow failure", message: "FAILED su for root by alice", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "root"), ("user", "root")], rule: 5302 },
    Form { name: "shadow terminal success to root", message: "+ pts/0 alice:root", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "root"), ("user", "root")], rule: 5304 },
    Form { name: "shadow terminal failure", message: "- pts/0 alice:root", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "root"), ("user", "root")], rule: 5302 },
    Form { name: "shadow terminal failure to another account", message: "- /dev/pts/2 alice:bob", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "bob"), ("user", "bob")], rule: 5301 },
    Form { name: "older shadow success to root", message: "alice to root on /dev/pts/0", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "root"), ("user", "root")], rule: 5303 },
    Form { name: "older shadow success to another account", message: "alice to bob on /dev/pts/0", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "bob"), ("user", "bob")], rule: 5304 },
    Form { name: "older shadow failure", message: "BAD SU alice to root on /dev/pts/0", decoder: "su", members: &[("srcuser", "alice"), ("dstuser", "root"), ("user", "root")], rule: 5302 },
];

/// PAM lines that `su` writes. The recorded alerts decode these as `pam` (rules 5501, 5502),
/// so they stay with that decoder; the members the rules read are checked here.
const SU_PAM_FORMS: &[Form] = &[
    Form {
        name: "pam session opened (su)",
        message: "pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)",
        decoder: "pam",
        members: &[("dstuser", "root"), ("srcuser", "alice"), ("uid", "1000")],
        rule: 5501,
    },
    Form {
        name: "pam session opened (su-l, no caller name)",
        message: "pam_unix(su-l:session): session opened for user root(uid=0) by (uid=1000)",
        decoder: "pam",
        members: &[("dstuser", "root"), ("uid", "1000")],
        rule: 5501,
    },
    Form { name: "pam session closed", message: "pam_unix(su:session): session closed for user root", decoder: "pam", members: &[("dstuser", "root")], rule: 5502 },
    Form {
        name: "pam authentication failure (su-l)",
        message: "pam_unix(su-l:auth): authentication failure; logname=alice uid=1000 euid=0 tty=/dev/pts/0 ruser=alice rhost=  user=root",
        decoder: "pam",
        members: &[("uid", "1000"), ("euid", "0"), ("tty", "/dev/pts/0"), ("srcuser", "alice"), ("dstuser", "root")],
        rule: 5503,
    },
];

fn check(form: &Form, ev: &Value) {
    let r = record(ev);
    assert!(!r.contains_key("rule"), "{}", form.name);
    let m = members(&r);
    assert_eq!(m.get("decoder").map(String::as_str), Some(form.decoder), "{}", form.name);
    assert_eq!(m.get("message").map(String::as_str), Some(form.message), "{}", form.name);
    assert_eq!(m.get("category").map(String::as_str), Some("syslog"), "{}", form.name);
    for (k, v) in form.members {
        assert_eq!(m.get(*k).map(String::as_str), Some(*v), "{}: {k}", form.name);
    }
    // No other decoded member is added beyond those the form lists (plus the envelope ones).
    let decoded: Vec<_> = match r.get("data") {
        Some(Value::Object(d)) => d.keys().cloned().collect(),
        _ => Vec::new(),
    };
    let mut want: Vec<_> = form.members.iter().map(|(k, _)| (*k).to_owned()).collect();
    want.sort();
    let mut got = decoded;
    got.sort();
    assert_eq!(got, want, "{}", form.name);
    assert_eq!(expected_rule(&m), Some(form.rule), "{}", form.name);
}

#[test]
fn every_su_form_has_the_members_its_rule_tests_through_the_journal() {
    for form in SU_FORMS.iter().chain(SU_PAM_FORMS) {
        let program = "su";
        check(form, &journal(program, form.message));
        let r = record(&journal(program, form.message));
        assert_eq!(r.get("location").and_then(Value::as_str), Some("journald"));
    }
}

#[test]
fn every_su_form_gives_the_same_members_through_a_syslog_file() {
    for form in SU_FORMS.iter().chain(SU_PAM_FORMS) {
        let line = format!("Nov  1 02:03:04 host1 su[4242]: {}", form.message);
        check(form, &tail(&line));
        // The same members as the journal reader gives for the same message.
        let from_file = record(&tail(&line));
        let from_journal = record(&journal("su", form.message));
        assert_eq!(from_file.get("data"), from_journal.get("data"), "{}", form.name);
        assert_eq!(from_file.get("decoder"), from_journal.get("decoder"), "{}", form.name);
    }
}

#[test]
fn su_lines_that_do_not_name_both_accounts_stay_plain_su_lines() {
    for message in ["Authentication failure", "(to root)", "FAILED SU (to root) ", "alice to root", "to root on x", "BAD SU alice to root", "+ pts/0", "- alice:root"] {
        let r = record(&journal("su", message));
        let m = members(&r);
        assert_eq!(m.get("decoder").map(String::as_str), Some("su"), "{message}");
        for key in ["srcuser", "dstuser", "user"] {
            assert!(!m.contains_key(key), "{message}: {key}");
        }
    }
    // A name with a space never takes part in the loose old form.
    let m = members(&record(&journal("su", "alice smith to root on pts/0")));
    assert!(!m.contains_key("srcuser"));
}

// ------------------------------------------------------------------ login manager

type Members = &'static [(&'static str, &'static str)];

const LOGIND: &[(&str, &str, Members)] = &[
    ("New session 42 of user alice.", "new", &[("session_id", "42"), ("session_user", "alice")]),
    ("New session c1 of user gdm.", "new", &[("session_id", "c1"), ("session_user", "gdm")]),
    ("Session 42 logged out. Waiting for processes to exit.", "logged_out", &[("session_id", "42")]),
    ("Removed session 42.", "removed", &[("session_id", "42")]),
];

#[test]
fn login_manager_session_lines_are_known_lines_that_no_rule_reads() {
    assert!(DECODERS.contains(&"systemd-logind"));
    // Names the rules read from a record: none of the decoded members may collide with them.
    let read_by_rules = ["srcuser", "dstuser", "user", "srcip", "uid", "euid", "tty", "pwd", "command", "category", "decoder", "location", "message", "program_name", "id", "status", "action"];
    for (message, event_kind, want) in LOGIND {
        for ev in [journal("systemd-logind", message), tail(&format!("Nov  1 02:03:04 host1 systemd-logind[512]: {message}"))] {
            let r = record(&ev);
            let m = members(&r);
            assert_eq!(m.get("decoder").map(String::as_str), Some("systemd-logind"), "{message}");
            assert_eq!(m.get("session_event").map(String::as_str), Some(*event_kind), "{message}");
            for (k, v) in *want {
                assert_eq!(m.get(*k).map(String::as_str), Some(*v), "{message}: {k}");
            }
            // No category: rule 1 (category syslog) and every rule under it stays out of reach.
            assert!(!m.contains_key("category"), "{message}");
            assert!(!m.contains_key("fts.eligible"), "{message}");
            assert_eq!(expected_rule(&m), None, "{message}");
            let Some(Value::Object(data)) = r.get("data") else { panic!("no data") };
            assert!(data.keys().all(|k| !read_by_rules.contains(&k.as_str())), "{message}");
        }
    }
}

#[test]
fn other_login_manager_messages_and_odd_ones_are_still_not_decoded() {
    for message in [
        "New seat seat0.",
        "Watching system buttons on /dev/input/event3 (Power Button)",
        "New session 42 of user .",
        "New session 42 of user alice",
        "New session  of user alice.",
        "New session 4 2 of user alice.",
        "Removed session .",
        "Session 42 logged out.",
        "Removed session 12345678901234567.",
    ] {
        match project(&ASSET, &journal("systemd-logind", message)).unwrap() {
            Projection::EvidenceOnly(code) => assert_eq!(code, "journal_not_decoded", "{message}"),
            Projection::Candidate(_) => panic!("decoded: {message}"),
        }
    }
}
