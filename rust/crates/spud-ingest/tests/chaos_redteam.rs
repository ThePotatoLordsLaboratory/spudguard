//! Chaos and red-team checks of the ingest decoders: text an attacker chose, inside a record the
//! agent or a detector wrote. What must hold, whatever the text: no panic, no unbounded work, one
//! record for one event, the machine named by the caller and nobody else, and no address or second
//! alert taken from the chosen text. Every fixture is synthetic.
#![forbid(unsafe_code)]
use base64::Engine as _;
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use serde_json::json;
use spud_ingest::agent_alert::{
    Asset, DECODERS, EVENT_SCHEMA, EVIDENCE_CODES, Projection, alert_timestamp, project, syslog_timestamp,
};
use spud_ingest::feed_records::{self, RecordKind, check_line};
use spud_ingest::rollup::{
    Admission, AuthenticatedSource, BurstRollup, EventClass, GroupingDigest, Lane, Limits, MAX_STATE_BYTES, Observation,
};
use spud_ingest::{event_context, intake, native, source};
use spud_proto::digest::sha256_hex;
use spud_proto::types::ids::EventId;
use spud_proto::types::severity::Severity;
use spud_proto::{Map, Rejected, Value, canonical, strict};
use std::time::{Duration, Instant};

const ASSET: Asset<'_> = Asset { id: "001", name: "host-a", manager: "manager-a" };
const OBSERVED_MS: i64 = 1_793_498_584_250;
/// Whoever really connected, and whoever the chosen text names.
const PEER: &str = "192.0.2.10";
const FAKE: &str = "203.0.113.9";
/// Nothing here may take longer than this, in a debug build on a loaded machine.
const PROMPT: Duration = Duration::from_secs(20);

/// Text that tries to change what a terminal, a log or a reader sees.
const HOSTILE: [&str; 22] = [
    "\0",
    "a\0b",
    "\u{1b}[2J\u{1b}[1;31m",
    "\u{1b}]0;title\u{7}",
    "\u{1b}]8;;https://example.test\u{1b}\\x",
    "\r",
    "\n",
    "\r\n",
    "\u{8}\u{8}\u{8}",
    "\u{b}\u{c}",
    "\u{7f}",
    "\u{85}",
    "\u{9b}31m",
    "\u{9d}0;x\u{9c}",
    "\u{202e}gnp.exe",
    "\u{2066}a\u{2069}",
    "\u{200b}\u{200d}\u{2060}",
    "\u{feff}",
    "\u{2028}\u{2029}",
    "\u{fffd}",
    "\u{10ffff}\u{fdd0}",
    "\u{e0041}\u{e007f}",
];

/// A document through the crate's own strict reader, as it comes off the wire.
fn doc(v: &serde_json::Value) -> Value {
    strict::parse(v.to_string().as_bytes(), &strict::Limits::IMPORT).unwrap()
}
fn text(value: &str, truncated: bool) -> serde_json::Value {
    json!({"bytes": value.len(), "encoding": "utf8", "sha256": "0".repeat(64), "truncated": truncated, "value": value})
}
fn bytes(raw: &[u8], truncated: bool) -> serde_json::Value {
    let value = base64::engine::general_purpose::STANDARD.encode(raw);
    json!({"bytes": raw.len(), "encoding": "base64", "sha256": "0".repeat(64), "truncated": truncated, "value": value})
}
fn event(source: &str, data: serde_json::Value) -> serde_json::Value {
    json!({"schema": EVENT_SCHEMA, "source": source, "data": data, "event_id": "evt-1", "observed_ms": OBSERVED_MS,
           "route": "alert"})
}
fn journal_of(program: &str, message: serde_json::Value) -> serde_json::Value {
    event(
        "journal",
        json!({
            "stream": "j1", "cursor": "c1", "boot_id": "b1", "realtime_us": 1_793_498_584_000_000_i64,
            "native_reader_origin": true,
            "trusted_journal_fields": {"_PID": "4242", "_UID": "0", "_HOSTNAME": "host1"},
            "claimed_fields": {"SYSLOG_IDENTIFIER": program, "MESSAGE": message},
            "selector": {"identity": "verified", "reason": "profile_match", "profile": program},
            "endpoint_authenticated": false, "content_collected": false,
        }),
    )
}
fn journal(program: &str, message: &str) -> serde_json::Value {
    journal_of(program, text(message, false))
}
fn tail_of(line: serde_json::Value) -> serde_json::Value {
    event("tail", json!({"path": "/var/log/app.log", "line": line}))
}
fn tail(line: &str) -> serde_json::Value {
    tail_of(text(line, false))
}

/// The one record of `event`, or `None` when it stays evidence. Either way the envelope is checked:
/// it is the caller's, whatever the text held, and the record written down is one line of ASCII.
fn one(event: &serde_json::Value) -> Option<Map> {
    let record = match project(&ASSET, &doc(event)).unwrap() {
        Projection::EvidenceOnly(code) => {
            assert!(EVIDENCE_CODES.contains(&code), "{code}");
            return None;
        }
        Projection::Candidate(record) => record,
    };
    const MEMBERS: [&str; 10] = [
        "agent", "data", "decoder", "full_log", "id", "location", "manager", "predecoder", "syscheck", "timestamp",
    ];
    for key in record.keys() {
        assert!(MEMBERS.contains(&key.as_str()), "{key}");
    }
    let value = Value::Object(record.clone());
    let at = |path: [&str; 2]| value.get(path[0]).and_then(|v| v.get(path[1])).and_then(Value::as_str);
    assert_eq!((at(["agent", "id"]), at(["agent", "name"])), (Some("001"), Some("host-a")));
    assert_eq!(at(["manager", "name"]), Some("manager-a"));
    assert_eq!(value.get("id").and_then(Value::as_str), Some("evt-1"));
    assert_eq!(value.get("timestamp").and_then(Value::as_str), Some(alert_timestamp(OBSERVED_MS).as_str()));
    assert!(DECODERS.contains(&at(["decoder", "name"]).unwrap()), "{:?}", at(["decoder", "name"]));

    let line = canonical::to_vec(&value);
    assert!(line.iter().all(|b| (0x20..=0x7e).contains(b)), "a control byte reached the record");
    assert_eq!(strict::parse(&line, &strict::Limits::IMPORT).unwrap(), value);
    Some(record)
}
fn data(record: &Map, key: &str) -> Option<String> {
    record.get("data").and_then(|d| d.get(key)).and_then(Value::as_str).map(str::to_owned)
}
fn full_log(record: &Map) -> &str {
    record.get("full_log").and_then(Value::as_str).unwrap()
}

// --- control, direction and line-break characters ----------------------------------------------

/// The real peer is last in what sshd, sudo and the others write; the account before it is chosen.
fn lines(name: &str) -> Vec<(&'static str, String)> {
    vec![
        ("sshd", format!("Failed password for invalid user {name} from {PEER} port 50022 ssh2")),
        ("sshd", format!("Accepted password for {name} from {PEER} port 50022 ssh2")),
        ("sshd", format!("Invalid user {name} from {PEER} port 50022")),
        ("sshd", format!("Failed publickey for invalid user {name} from {PEER} port 50022 ssh2: ED25519 SHA256:abc")),
        ("sshd", format!("Failed publickey for root from {PEER} port 50022 ssh2: ED25519-CERT SHA256:abc ID {name} (serial 1)")),
        ("sshd", format!("User {name} from {PEER} not allowed because not listed in AllowUsers")),
        ("sshd", format!("Connection closed by invalid user {name} {PEER} port 50022 [preauth]")),
        ("sshd", format!("error: maximum authentication attempts exceeded for invalid user {name} from {PEER} port 50022 ssh2 [preauth]")),
        ("sshd", format!("Received disconnect from {PEER} port 50022:11: {name} [preauth]")),
        ("sshd", format!("PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost={PEER}  user={name}")),
        ("sshd", format!("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={PEER}  user={name}")),
        ("vsftpd", format!("pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser={name} rhost={PEER}  user={name}")),
        ("sudo", format!("user1 : TTY=pts/0 ; PWD=/home/example/{name} ; USER=user2 ; COMMAND=/bin/true {name}")),
        ("su", format!("FAILED SU (to root) {name} on pts/0")),
        ("systemd-logind", format!("New session c1 of user {name}.")),
        ("unix_chkpwd", format!("password check failed for user ({name})")),
    ]
}

#[test]
fn hostile_characters_stay_text_inside_the_one_record() {
    let mut records = 0;
    for hostile in HOSTILE {
        for (program, message) in lines(&format!("user1{hostile}x")) {
            let Some(record) = one(&journal(program, &message)) else { continue };
            records += 1;
            // The text is kept whole: hiding part of it would hide the attempt.
            assert!(full_log(&record).ends_with(&message), "{message:?}");
            assert_ne!(data(&record, "srcip").as_deref(), Some(FAKE));
        }
        // The same in a tailed file, as a syslog line, a JSON line and something unknown.
        for line in [
            format!("Jan 01 00:00:00 host1 sshd[1]: Invalid user a{hostile} from {PEER} port 22"),
            json!({"msg": hostile, hostile: 1}).to_string(),
            hostile.to_owned(),
        ] {
            one(&tail(&line));
        }
    }
    assert!(records > HOSTILE.len() * 10, "{records}");
}

#[test]
fn hostile_names_and_ids_are_refused_and_the_text_is_no_second_chance() {
    for hostile in HOSTILE.into_iter().chain(["", " ", "a b", "a]:", "x[1]", "é"]) {
        // The two names of the syslog header this builds.
        assert!(one(&journal(hostile, "Invalid user a from 192.0.2.10 port 22")).is_none(), "{hostile:?}");
        let mut e = journal("sshd", "Invalid user a from 192.0.2.10 port 22");
        e["data"]["trusted_journal_fields"]["_HOSTNAME"] = hostile.into();
        assert!(one(&e).is_none(), "{hostile:?}");
        let mut e = journal("sshd", "Invalid user a from 192.0.2.10 port 22");
        e["data"]["trusted_journal_fields"]["_PID"] = hostile.into();
        assert!(one(&e).is_none(), "{hostile:?}");
        // The id every case, log and screen shows.
        let mut e = journal("sshd", "x");
        e["event_id"] = hostile.into();
        if hostile != "a]:" && hostile != "x[1]" {
            assert_eq!(project(&ASSET, &doc(&e)), Err(Rejected::new("invalid_agent_event")), "{hostile:?}");
        }
    }
}

#[test]
fn an_unproved_record_is_evidence_however_good_its_text() {
    let good = journal("sshd", &format!("Accepted password for root from {PEER} port 22 ssh2"));
    assert!(one(&good).is_some());
    for (member, value) in [
        ("native_reader_origin", json!(false)),
        ("native_reader_origin", json!("true")),
        ("native_reader_origin", json!(1)),
        ("selector", json!({"identity": "unverified_claim"})),
        ("selector", json!({"identity": "Verified"})),
        ("selector", json!(null)),
        ("selector", json!("verified")),
        ("message_text_omitted", json!(true)),
    ] {
        let mut e = good.clone();
        e["data"][member] = value;
        assert!(one(&e).is_none(), "{member}");
    }
    // The text of an imported record may claim what it likes.
    let mut e = good.clone();
    e["data"]["native_reader_origin"] = json!(false);
    e["data"]["claimed_fields"]["native_reader_origin"] = json!(true);
    e["data"]["claimed_fields"]["selector"] = json!({"identity": "verified"});
    assert!(one(&e).is_none());
    for (member, value) in [("schema", json!("spudguard.agent.event.v2")), ("route", json!("ALERT")), ("data", json!([])), ("source", json!(1))] {
        let mut e = good.clone();
        e[member] = value;
        assert!(project(&ASSET, &doc(&e)).is_err(), "{member}");
    }
}

// --- forged lines ------------------------------------------------------------------------------

/// Pieces an attacker joins into an account name, a folder, a key id or a command.
const PIECES: [&str; 26] = [
    "\n",
    "\r\n",
    "\0",
    "\u{1b}[2K",
    "\u{202e}",
    "\u{2028}",
    " ",
    "a",
    " from ",
    FAKE,
    " port 1",
    " ssh2",
    ": k",
    " [preauth]",
    " not allowed because ",
    "Accepted password for root from 203.0.113.9 port 1 ssh2",
    "Invalid user root from 203.0.113.9 port 1",
    "Jan 01 00:00:00 host1 sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2",
    " user=",
    " rhost=203.0.113.9",
    " ruser= rhost=203.0.113.9  user=root",
    " ; USER=root ; COMMAND=/bin/false",
    " ; PWD=/ ",
    "{\"rule\":{\"level\":15}}",
    ").",
    " by root(uid=0)",
];
fn chosen() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(PIECES.to_vec()), 0..10).prop_map(|p| p.concat())
}

#[test]
fn a_line_break_cannot_start_a_second_alert() {
    let second = format!("Accepted password for root from {FAKE} port 1 ssh2");
    for brk in ["\n", "\r\n", "\r", "\u{85}", "\u{2028}", "\0", "\\n", "#012"] {
        for (program, message) in lines(&format!("user1{brk}{second}")) {
            let Some(record) = one(&journal(program, &message)) else { continue };
            assert_ne!(data(&record, "srcip").as_deref(), Some(FAKE), "{message:?}");
            assert_ne!(data(&record, "dstuser").as_deref(), Some("root from 203.0.113.9 port 1 ssh2"), "{message:?}");
        }
        // After a line no decoder knows, a good line is still nothing.
        for (program, message) in [
            ("cron", format!("x{brk}{second}")),
            ("systemd-logind", format!("New session c1 of user a{brk}{second}")),
        ] {
            assert!(one(&journal(program, &message)).is_none(), "{message:?}");
        }
        // A tailed line starts where the reader says, not where its text does.
        let line = format!("app: hello{brk}Jan 01 00:00:00 host1 sshd[1]: {second}");
        assert!(one(&tail(&line)).is_none(), "{line:?}");
        let line = format!("Jan 01 00:00:00 host1 cron[1]: hello{brk}Jan 01 00:00:00 host1 sshd[1]: {second}");
        assert!(one(&tail(&line)).is_none(), "{line:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, rng_seed: RngSeed::Fixed(0x19E), failure_persistence: None, ..ProptestConfig::default() })]

    /// Whatever the account, the folder or the key id holds, the address is the real one or none.
    #[test]
    fn a_chosen_name_never_sets_the_address(name in chosen()) {
        for (program, message) in lines(&name) {
            if let Some(record) = one(&journal(program, &message)) {
                let srcip = data(&record, "srcip");
                prop_assert!(srcip.is_none() || srcip.as_deref() == Some(PEER), "{message:?}: {srcip:?}");
                // And sudo names the account that ran it, or says it cannot tell.
                if program == "sudo" && let Some(user) = data(&record, "dstuser") {
                    prop_assert_eq!(user, "user2", "{:?}", message);
                }
            }
        }
    }

    /// The same for a line the agent cut, at any character: what is left may be all imitation.
    #[test]
    fn a_cut_line_never_gives_a_chosen_address(name in chosen(), cut in any::<prop::sample::Index>()) {
        for (program, message) in lines(&name) {
            let ends: Vec<usize> = message.char_indices().map(|(at, _)| at).collect();
            let kept = &message[..ends[cut.index(ends.len())]];
            for field in [text(kept, true), bytes(kept.as_bytes(), true)] {
                if let Some(record) = one(&journal_of(program, field)) {
                    let srcip = data(&record, "srcip");
                    prop_assert!(srcip.is_none() || srcip.as_deref() == Some(PEER), "{kept:?}: {srcip:?}");
                }
            }
        }
    }

    /// Nothing at all panics, and one event is at most one record.
    #[test]
    fn no_text_stops_the_decoders(raw in prop::collection::vec(any::<u8>(), 0..600), s in any::<String>(), p in 0..7usize) {
        let program = ["sshd", "sudo", "su", "unix_chkpwd", "systemd-logind", "vsftpd", "kernel"][p];
        for field in [text(&s, false), text(&s, true), bytes(&raw, false), bytes(&raw, true)] {
            one(&journal_of(program, field.clone()));
            one(&tail_of(field));
        }
        for prefix in ["pam_unix(x:auth): ", "pam_unix(sshd:session): session opened for user ", "Accepted ", "{", "Jan 01 00:00:00 "] {
            one(&journal(program, &format!("{prefix}{s}")));
            one(&tail(&format!("{prefix}{s}")));
        }
        for kind in RecordKind::ALL {
            if let Err(e) = check_line(kind, &raw) {
                prop_assert!(feed_records::CODES.contains(&e.code()), "{}", e.code());
            }
        }
        let _ = event_context::check_audit_context(&raw);
        let _ = event_context::check_gateway_context(&raw);
        for format in intake::FORMATS {
            let _ = intake::parse_import(&raw, format, "collector-a");
        }
        if let Err(q) = source::parse_line(&raw) {
            prop_assert_eq!(q.bytes, raw.len());
        }
    }
}

/// What the test above found: an account named after sshd's own peer part, in a line cut right
/// after it. The address was the chosen one. (OpenSSH cuts a name at 100 characters and a message
/// at 1,024 bytes, under every budget of the agent, so its own lines are not cut this way today.)
#[test]
fn a_cut_sshd_line_names_no_peer_unless_the_peer_comes_first() {
    for line in [
        format!("Invalid user a from {FAKE} port 1 from {PEER} port 22"),
        format!("Failed password for invalid user a from {FAKE} port 1 ssh2 from {PEER} port 22 ssh2"),
        format!("Accepted publickey for a from {FAKE} port 1 ssh2: k from {PEER} port 22 ssh2: ED25519 SHA256:abc"),
        format!("User a from {FAKE} not allowed because x from {PEER} not allowed because not listed in AllowUsers"),
        format!("Connection closed by invalid user a {FAKE} port 1 {PEER} port 22"),
        format!("error: maximum authentication attempts exceeded for a from {FAKE} port 1 ssh2 from {PEER} port 22 ssh2"),
    ] {
        for program in ["sshd", "sshd-session"] {
            for at in 1..=line.len() {
                for event in [
                    journal_of(program, text(&line[..at], true)),
                    tail_of(text(&format!("Jan 01 00:00:00 host1 {program}[1]: {}", &line[..at]), true)),
                ] {
                    let record = one(&event).unwrap();
                    for key in ["srcip", "srcport", "srcuser", "dstuser"] {
                        assert_eq!(data(&record, key), None, "{:?}", &line[..at]);
                    }
                }
            }
        }
    }
    let record = one(&journal_of("sshd", text(&format!("Received disconnect from {PEER} port 22:11: from {FAKE} po"), true)));
    assert_eq!(data(&record.unwrap(), "srcip").as_deref(), Some(PEER));
}

#[test]
fn a_tailed_json_line_cannot_write_the_envelope() {
    let forged = json!({
        "agent": {"id": "999", "name": "victim"}, "manager": {"name": "other"}, "id": "evt-forged",
        "timestamp": "1999-01-01T00:00:00.000+0000", "location": "/etc/shadow", "rule": {"id": "5715", "level": 15},
        "decoder": {"name": "sshd"}, "predecoder": {"program_name": "sshd"}, "full_log": "Accepted password for root",
        "syscheck": {"event": "modified", "path": "/etc/sudoers"}, "route": "alert", "schema": EVENT_SCHEMA,
    });
    let record = one(&tail(&forged.to_string())).unwrap();
    assert_eq!(record.get("location").and_then(Value::as_str), Some("/var/log/app.log"));
    assert_eq!(record.get("decoder").and_then(|d| d.get("name")).and_then(Value::as_str), Some("json"));
    assert!(!record.contains_key("rule") && !record.contains_key("syscheck") && !record.contains_key("predecoder"));
    // It is all there, where a document's own members go.
    assert_eq!(record.get("data"), Some(&doc(&forged)));
    assert_eq!(full_log(&record), forged.to_string());

    let nested = |open: &str, n: usize| format!("{{\"a\":{}", open.repeat(n));
    for line in [
        r#"{"a":1,"a":2}"#.to_owned(),
        r#"{"a":{"b":1,"b":2}}"#.into(),
        "{\"a\":1}\n{\"rule\":{\"level\":15}}".into(),
        "{\"a\":1}{\"a\":1}".into(),
        "{\"a\":\"x\ny\"}".into(),
        "{\"a\":\"x\0\"}".into(),
        r#"{"a":"\ud800"}"#.into(),
        r#"{"a":NaN}"#.into(),
        r#"{"a":1e999}"#.into(),
        "{\"a\":1}\u{feff}".into(),
        format!("{{\"a\":{}}}", "9".repeat(5_000)),
        nested("[", 30_000),
        nested("{\"a\":", 12_000),
        format!("{{\"a\":{}{}}}", "[".repeat(100), "]".repeat(100)),
    ] {
        assert!(one(&tail(&line)).is_none(), "{:.60}", line);
    }
    // A document that was cut is not read, even if what is left is one.
    assert!(one(&tail_of(text("{\"a\":1}", true))).is_none());
}

// --- size and depth ----------------------------------------------------------------------------

#[test]
fn text_over_its_cap_is_refused_and_under_it_stays_bounded() {
    let start = Instant::now();
    const CAP: usize = 64 * 1024;
    let code = |e: &serde_json::Value| match project(&ASSET, &doc(e)).unwrap() {
        Projection::EvidenceOnly(code) => code,
        Projection::Candidate(_) => "candidate",
    };
    for size in [CAP + 1, 2 * CAP, 1 << 20] {
        let long = "a".repeat(size);
        assert_eq!(code(&journal("sshd", &long)), "text_too_long");
        assert_eq!(code(&tail(&long)), "text_too_long");
        assert_eq!(code(&journal_of("sshd", bytes(&vec![0xff; size], false))), "text_too_long");
    }
    assert_eq!(code(&journal("sshd", &"a".repeat(CAP))), "candidate");

    // The worst texts of a decoder, at the cap: many readings, many items, many pairs.
    for unit in [
        " from 192.0.2.10 port 1 ssh2: k",
        " ; USER=root ; COMMAND=x",
        " ; PWD=/x",
        " rhost=192.0.2.10",
        " user=",
        " by ",
        "(uid=",
        "\0",
        "\u{202e}",
        "\u{1b}[",
    ] {
        let body = unit.repeat(CAP / unit.len() - 8);
        for (program, prefix) in [
            ("sshd", "Failed publickey for invalid user a"),
            ("sshd", "User a"),
            ("sshd", "PAM 2 more authentication failures; logname= uid=0"),
            ("sudo", "user1 : TTY=pts/0"),
            ("su", "FAILED SU (to root) "),
            ("x", "pam_unix(x:session): session opened for user "),
            ("x", "pam_unix(x:auth): authentication failure; logname="),
        ] {
            if let Some(record) = one(&journal(program, &format!("{prefix}{body}"))) {
                // Escaped, a control character is six bytes; the text is in the record at most twice.
                let size = canonical::to_vec(&Value::Object(record)).len();
                assert!(size < 2 * 6 * CAP + 4096, "{size}");
            }
        }
    }
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
}

#[test]
fn bytes_that_are_not_text_are_bounded_and_never_hide_what_could_have_been_sent_as_text() {
    let record = one(&journal_of("sshd", bytes(b"Invalid user a\xff\xfe from 192.0.2.10 port 22", false))).unwrap();
    assert_eq!(data(&record, "srcuser").as_deref(), Some("a\u{fffd}"));
    assert_eq!(data(&record, "srcip").as_deref(), Some(PEER));
    // Overlong and surrogate encodings are not read as the characters they imitate.
    for raw in [&b"Invalid user a\xc0\x8a from 192.0.2.10 port 22"[..], b"Invalid user a\xed\xa0\x80 from 192.0.2.10 port 22", b"Invalid user a\xf4\x90\x80\x80 from 192.0.2.10 port 22", b"Invalid user a\xe0\x80\xaf from 192.0.2.10 port 22"] {
        let record = one(&journal_of("sshd", bytes(raw, false))).unwrap();
        assert_eq!(data(&record, "srcuser").as_deref(), Some("a\u{fffd}"));
        assert!(!full_log(&record).contains(['\n', '/', '\u{d7ff}']));
    }
    // Bytes that grow three-fold as text are cut, and cut text never gives a value at the cut.
    let mut flood = b"Invalid user ".to_vec();
    flood.extend([0xff, b'a'].repeat(20_000));
    let record = one(&journal_of("sshd", bytes(&flood, false))).unwrap();
    assert!(full_log(&record).len() < 4_096 + 64, "{}", full_log(&record).len());
    assert_eq!(data(&record, "srcip"), None);
    // Not base64, base64 of plain text, base64 of nothing, an encoding nobody writes.
    for value in ["!!!!", "YQ", "YQ=", "YQ==\n", " YQ==", "YQ==YQ==", "\0", "", "YWJj"] {
        let mut field = bytes(b"", false);
        field["value"] = value.into();
        assert!(one(&journal_of("sshd", field)).is_none(), "{value:?}");
    }
    for encoding in [json!("utf-8"), json!("UTF8"), json!("hex"), json!(null), json!(1)] {
        let mut field = text("Invalid user a from 192.0.2.10 port 22", false);
        field["encoding"] = encoding;
        assert!(one(&journal_of("sshd", field)).is_none());
    }
}

#[test]
fn a_json_bomb_is_refused_at_every_door() {
    let start = Instant::now();
    let bombs: Vec<Vec<u8>> = vec![
        "[".repeat(65_000).into(),
        "{\"a\":".repeat(12_000).into(),
        [b"[".repeat(30_000), b"]".repeat(30_000)].concat(),
        format!("[{}]", "0,".repeat(2_000_000)).into(),
        format!("{{\"schema\":\"x\",\"a\":{}}}", "1".repeat(1_000_000)).into(),
        format!("{{\"a\":\"{}\"}}", "\\u0000".repeat(200_000)).into(),
        vec![b' '; 5 << 20],
        vec![0; 1 << 20],
    ];
    for bomb in &bombs {
        assert!(source::parse_line(bomb).is_err());
        for format in intake::FORMATS {
            assert!(intake::parse_import(bomb, format, "collector-a").is_err());
        }
        for kind in RecordKind::ALL {
            let code = check_line(kind, bomb).unwrap_err().code();
            assert!(matches!(code, "record_too_large" | "record_json_invalid" | "schema_unexpected"), "{code}");
        }
        assert!(event_context::check_audit_context(bomb).is_err());
        assert!(event_context::check_gateway_context(bomb).is_err());
    }
    // A record of the right kind that is too deep, too long or twice what it says.
    for kind in RecordKind::ALL {
        let head = format!("{{\"schema\":\"{}\"", kind.schema());
        let deep = format!("{head},\"a\":{}{}}}", "[".repeat(17), "]".repeat(17));
        assert_eq!(check_line(kind, deep.as_bytes()).unwrap_err().code(), "record_json_invalid");
        let twice = format!("{head},\"schema\":\"{}\"}}", kind.schema());
        assert_eq!(check_line(kind, twice.as_bytes()).unwrap_err().code(), "record_json_invalid");
        let long = format!("{head},\"a\":\"{}\"}}", "x".repeat(kind.max_line()));
        assert_eq!(check_line(kind, long.as_bytes()).unwrap_err().code(), "record_too_large");
        let two = format!("{head}}}\n{head}}}");
        assert_eq!(check_line(kind, two.as_bytes()).unwrap_err().code(), "record_json_invalid");
    }
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
}

// --- clocks ------------------------------------------------------------------------------------

const CLOCKS: [i64; 14] = [
    i64::MIN,
    i64::MIN + 1,
    -62_167_219_200_001,
    -1_000_000,
    -1,
    0,
    1,
    i32::MAX as i64,
    i32::MAX as i64 + 1,
    4_102_444_800_000,
    4_102_444_800_001,
    253_402_300_800_000,
    i64::MAX - 1,
    i64::MAX,
];

#[test]
fn no_clock_stops_the_decoders_or_dates_a_record_outside_the_range() {
    for clock in CLOCKS {
        for stamp in [alert_timestamp(clock), syslog_timestamp(clock)] {
            assert!(stamp.len() >= 15 && stamp.bytes().all(|b| b.is_ascii_graphic() || b == b' '), "{stamp}");
        }
        let mut e = journal("sshd", "Invalid user a from 192.0.2.10 port 22");
        e["observed_ms"] = clock.into();
        let ok = (0..=4_102_444_800_000).contains(&clock);
        assert_eq!(project(&ASSET, &doc(&e)).is_ok(), ok, "{clock}");
        // The journal's own time is only ever shown: the record keeps the agent's observation time.
        let mut e = journal("sshd", "Invalid user a from 192.0.2.10 port 22");
        e["data"]["realtime_us"] = clock.into();
        assert_eq!(data(&one(&e).unwrap(), "srcip").as_deref(), Some(PEER), "{clock}");
    }
    for raw in ["1793498584250.0", "1e12", "\"1793498584250\"", "null", "true", "99999999999999999999999", "-0.0"] {
        let e = journal("sshd", "x").to_string().replace("\"observed_ms\":1793498584250", &format!("\"observed_ms\":{raw}"));
        assert!(e.contains(raw));
        let e = strict::parse(e.as_bytes(), &strict::Limits::EVENT).unwrap();
        assert!(project(&ASSET, &e).is_err(), "{raw}");
    }
    // The doors that take a detector's own time.
    for (time, ok) in [
        ("1970-01-01T00:00:00Z", true),
        ("2026-01-01T00:00:00.000+0000", true),
        ("2100-01-01T00:00:00Z", true),
        ("2100-01-01T00:00:01Z", false),
        ("1969-12-31T23:59:59Z", false),
        ("9999-12-31T23:59:59Z", false),
        ("0001-01-01T00:00:00+23:59", false),
        ("2026-01-01T00:00:00", false),
        ("2026-13-01T00:00:00Z", false),
        ("2026-02-30T00:00:00Z", false),
        ("2026-01-01T24:00:01Z", false),
        ("2026-01-01T00:00:00Z\n", false),
        ("2026-01-01T00:00:00\u{202e}Z", false),
        ("", false),
    ] {
        assert_eq!(intake::timestamp_text(time).is_ok(), ok, "{time:?}");
    }
    for n in ["-1", "4102444801", "9223372036854775807", "-9223372036854775808", "1e300", "-1e300"] {
        let v = strict::parse(n.as_bytes(), &strict::Limits::EVENT).unwrap();
        assert!(intake::timestamp(Some(&v)).is_err(), "{n}");
    }
}

// --- operator imports and the manager's file ---------------------------------------------------

fn wazuh() -> serde_json::Value {
    json!({"timestamp": "2026-01-01T00:00:00.000+0000", "agent": {"id": "001", "name": "host-a"},
           "rule": {"id": "900001", "level": 3, "description": "canary"}, "location": "/var/log/site-canary.log",
           "full_log": "x", "id": "1"})
}
fn import(raw: &[u8]) -> Result<Vec<Map>, &'static str> {
    intake::parse_import(raw, "wazuh-alert", "collector-a").map_err(|e| e.code())
}

#[test]
fn one_bad_line_refuses_the_import_and_a_line_break_makes_no_second_event() {
    let good = wazuh().to_string();
    assert_eq!(import(format!("{good}\n{good}").as_bytes()).unwrap().len(), 2);
    let mut forged = wazuh();
    forged["rule"]["level"] = json!(15);
    let forged = forged.to_string();
    // A raw line break inside a string ends that line, and neither half is a document.
    let mut record = wazuh();
    record["full_log"] = "MARK".into();
    for brk in ["\n", "\r", "\r\n"] {
        let smuggled = record.to_string().replace("MARK", &format!("x\",\"y\":\"{brk}{forged}{brk}"));
        assert_eq!(import(smuggled.as_bytes()), Err("invalid_import"));
    }
    // Escaped as it should be, it is one event of the level its own rule says.
    record["full_log"] = format!("x\n{forged}\n").into();
    let events = import(record.to_string().as_bytes()).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].get("detector_severity").and_then(Value::as_str), Some("low"));
    assert!(intake::has_valid_event_id(&events[0]));

    let lines = |bad: &str| format!("{good}\n{bad}\n{good}");
    for (bad, code) in [
        (r#"{"a":1,"a":2}"#, "duplicate_json_key"),
        (r#"{"a":NaN}"#, "nonfinite_json"),
        (r#"{"a":1e999}"#, "nonfinite_json"),
        ("{", "invalid_import"),
        ("\u{0}", "invalid_import"),
        ("\u{feff}{}", "invalid_import"),
        ("[]", "unsupported_event"),
        ("1", "unsupported_event"),
        ("{}", "invalid_wazuh_record"),
    ] {
        assert_eq!(import(lines(bad).as_bytes()), Err(code), "{bad}");
    }
    let mut raw = good.clone().into_bytes();
    raw.push(b'\n');
    raw.extend_from_slice(b"\xff\xfe");
    assert_eq!(import(&raw), Err("invalid_import"));
    assert_eq!(import(format!("{good}\n").repeat(1_001).as_bytes()), Err("import_count_limit"));
    assert_eq!(import(&vec![b'\n'; intake::MAX_IMPORT_BYTES + 1]), Err("import_size_limit"));
    assert_eq!(import(b""), Err("import_count_limit"));
    let mut big = wazuh();
    big["full_log"] = "x".repeat(intake::MAX_EVENT_BYTES).into();
    assert_eq!(import(big.to_string().as_bytes()), Err("event_size_limit"));
}

#[test]
fn an_import_with_hostile_members_is_refused_or_bounded() {
    let mut kept = 0;
    for hostile in HOSTILE {
        for path in ["/rule/description", "/rule/id", "/agent/id", "/manager/name", "/timestamp", "/data/srcip", "/rule/groups/0", "/full_log", "/location"] {
            let mut record = wazuh();
            record["manager"] = json!({"name": "m"});
            record["data"] = json!({"srcip": PEER});
            record["rule"]["groups"] = json!(["g"]);
            *record.pointer_mut(path).unwrap() = hostile.into();
            let Ok(event) = intake::normalize(&doc(&record), "wazuh-alert", "collector-a") else { continue };
            kept += 1;
            // A name a person reads never holds a C0 control, and the rest is kept only as a digest.
            for key in ["signature", "category", "signature_id", "src_ip"] {
                let shown = event.get(key).and_then(Value::as_str).unwrap_or("");
                assert!(!shown.chars().any(|c| (c as u32) < 32 || c as u32 == 127), "{path} {hostile:?}");
            }
            assert!(matches!(path, "/full_log" | "/location" | "/rule/description" | "/manager/name" | "/rule/groups/0"), "{path} {hostile:?}");
            assert!(intake::has_valid_event_id(&event));
            let line = canonical::to_vec(&Value::Object(event));
            assert!(line.len() < 4_096 && line.iter().all(|b| (0x20..=0x7e).contains(b)));
        }
    }
    assert!(kept >= 2 * HOSTILE.len(), "{kept}");
    for level in [json!(-1), json!(16), json!(i64::MAX), json!(i64::MIN), json!(3.0), json!("3"), json!(true), json!(null)] {
        let mut record = wazuh();
        record["rule"]["level"] = level;
        assert_eq!(import(record.to_string().as_bytes()), Err("invalid_detector_severity"));
    }
    for now in CLOCKS {
        let _ = native::validate_for_admission(&doc(&json!({"source": "x"})), "unifi-cef-v1", &[], now as f64).unwrap_err();
    }
    for now in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(native::validate_for_admission(&doc(&wazuh()), "nas-v1", &[], now).is_err());
    }
}

#[test]
fn a_refused_line_leaves_a_digest_and_none_of_its_text() {
    for raw in [
        &b"{\"password\":\"SECRET-TEXT\",\"password\":1}"[..],
        b"{\"a\":\"SECRET-TEXT\n\"}",
        b"SECRET-TEXT",
        b"{\"a\":\"SECRET-TEXT\xff\"}",
        b"\xef\xbb\xbf{\"a\":\"SECRET-TEXT\"}",
    ] {
        let q = source::parse_line(raw).unwrap_err();
        assert!(!format!("{q:?}").contains("SECRET"), "{q:?}");
        assert_eq!((q.sha256.as_str(), q.bytes), (sha256_hex(raw).as_str(), raw.len()));
        assert!(Rejected::is_valid_code(q.reason), "{}", q.reason);
    }
}

#[test]
fn the_managers_file_must_be_the_same_private_file_throughout() {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("alerts.json");
    std::fs::write(&path, b"x").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let uid = file.metadata().unwrap().uid();
    let proof = source::SourceProof::check(&file, uid).unwrap();
    assert!(source::SourceProof::check(&file, uid + 1).is_err());
    proof.recheck(&file).unwrap();
    // Replaced by another file of the same name, then made writable by anyone.
    std::fs::rename(&path, dir.path().join("old")).unwrap();
    std::fs::write(&path, b"x").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let other = std::fs::File::open(&path).unwrap();
    assert_eq!(proof.recheck(&other), Err(Rejected::new("source_changed_during_read")));
    std::fs::set_permissions(dir.path().join("old"), std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(proof.recheck(&file), Err(Rejected::new("unsafe_source_file")));
    // A folder and a FIFO are not files.
    assert!(source::SourceProof::check(&std::fs::File::open(dir.path()).unwrap(), uid).is_err());
    let fifo = dir.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
    let fifo =
        std::fs::OpenOptions::new().read(true).custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits()).open(&fifo).unwrap();
    assert!(source::SourceProof::check(&fifo, uid).is_err());
}

// --- saturation --------------------------------------------------------------------------------

fn from(name: &str) -> AuthenticatedSource {
    AuthenticatedSource::from_device_digest(&sha256_hex(name.as_bytes()))
}
fn seen(name: &str, class: EventClass, severity: Severity, n: usize, observed: Option<i64>, received: i64) -> Observation {
    let digest = sha256_hex(format!("{name} {n}").as_bytes());
    let group = GroupingDigest::of(&[Some(digest.as_str())]);
    Observation::new(from(name), class, severity, group, &EventId::from_digest(&digest), observed, received).unwrap()
}

#[test]
fn a_flood_at_every_clock_is_counted_in_full_and_crowds_out_nobody() {
    let start = Instant::now();
    let limits = Limits::default();
    assert!(limits.state_bytes() <= MAX_STATE_BYTES);
    let mut rollup = BurstRollup::new(limits, ["flood", "quiet"].map(from)).unwrap();
    let mut observe = |o: &Observation| rollup.observe(o);
    let mut n = 0_usize;
    for _ in 0..400 {
        for clock in CLOCKS {
            for severity in Severity::ALL {
                // A key of its own each time, half with a time no one believes, at a receipt clock that jumps.
                let observed = n.is_multiple_of(2).then_some(clock);
                observe(&seen("flood", EventClass::Network, severity, n, observed, CLOCKS[n % CLOCKS.len()]));
                n += 1;
            }
        }
    }
    // Nobody enrolled this one.
    assert_eq!(observe(&seen("stranger", EventClass::Integrity, Severity::Critical, 0, None, 0)), Admission::Unenrolled);
    for (class, severity) in [(EventClass::Network, Severity::Low), (EventClass::Network, Severity::Critical), (EventClass::Integrity, Severity::Low)] {
        assert_eq!(observe(&seen("quiet", class, severity, 1, Some(0), i64::MIN)), Admission::Opened, "{class:?} {severity:?}");
    }
    let report = rollup.report();
    let t = report.totals;
    let held: u64 = report.rollups.iter().map(|r| r.summary.total_count).sum();
    assert_eq!(t.observed_events, n as u64 + 4);
    assert_eq!(held + t.overflow_events + t.unenrolled_events + t.rejected_events, t.observed_events);
    assert!(t.overflow_events > 0 && !report.complete && !t.is_complete());
    for lane in [Lane::Ordinary, Lane::Critical, Lane::Integrity] {
        let quiet = report.rollups.iter().filter(|r| r.lane == lane && r.authenticated_source_id == sha256_hex(b"quiet").as_str());
        assert_eq!(quiet.count(), 1, "{lane:?}");
    }
    // No time from outside the range is ever reported as when something was seen.
    for r in &report.rollups {
        for at in [r.summary.first_seen_at, r.summary.last_seen_at].into_iter().flatten() {
            assert!((0..=4_102_444_800_000).contains(&at), "{at}");
        }
    }
    let json = report.to_canonical_json().unwrap();
    assert!(json.len() < MAX_STATE_BYTES, "{}", json.len());
    // A closed window starts empty, with the same counters.
    rollup.close_window();
    assert!(rollup.is_empty());
    assert_eq!(rollup.totals().observed_events, n as u64 + 4);
    assert!(start.elapsed() < PROMPT, "{:?}", start.elapsed());
}
