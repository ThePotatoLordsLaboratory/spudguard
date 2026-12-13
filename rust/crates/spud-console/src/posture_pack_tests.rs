//! Tests of the host exposure and posture page. Every report in `fixtures/posture-pack-*.json` is
//! one `spud-intel`'s own posture pack wrote, over made-up names.

use super::*;
use crate::notification_backlog::tests::members;
use proptest::prelude::*;
use serde_json::{Value, json};

/// When the reports were made.
const MADE: u64 = 1_700_000_140;

/// Everything declared matched.
pub(crate) const CLEAN: &str = include_str!("fixtures/posture-pack-clean.json");
/// Something of every kind.
pub(crate) const FINDINGS: &str = include_str!("fixtures/posture-pack-findings.json");
const STALE: &str = include_str!("fixtures/posture-pack-stale.json");
const EXPIRED: &str = include_str!("fixtures/posture-pack-expired.json");
const UNSEEN: &str = include_str!("fixtures/posture-pack-unseen.json");
const UNDECLARED: &str = include_str!("fixtures/posture-pack-undeclared.json");
/// More findings than the writer lists.
const CAPPED: &str = include_str!("fixtures/posture-pack-capped.json");
const REAL: [&str; 7] = [CLEAN, FINDINGS, STALE, EXPIRED, UNSEEN, UNDECLARED, CAPPED];

const ALL: [Code; 28] = {
    use Code::*;
    [
        PackExpired, SnapshotExpired, SnapshotStale, UndeclaredListener, UnexpectedBind, ExposedManagementPort, ListenersUnobserved,
        ListenersIncomplete, ExposedManagementPath, ManagementPathUncertain, ManagementPathsUnobserved, ManagementPathsIncomplete,
        ConfigDrift, ConfigHashMissing, ConfigObservationStale, ContainerPrivileged, ContainerDaemonSocket, ContainerWritableSystemMount,
        ContainerHostNetwork, ContainerHostPid, ContainerHostIpc, ContainerModeUnknown, ContainersUnobserved, ContainersIncomplete,
        BackupMissing, BackupUnverified, BackupVerificationStale, BackupVerificationUnknown,
    ]
};

fn value(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn with(mut v: Value, pointer: &str, new: Value) -> Value {
    *v.pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}")) = new;
    v
}

fn read(v: &Value) -> Result<PostureReport> {
    parse(&serde_json::to_vec(v).unwrap())
}

fn page(text: &str) -> String {
    render(&parse(text.as_bytes()).unwrap(), MADE as f64, true).into_string()
}

/// The findings report with the subject of its first finding of `code` replaced.
fn subject(code: &str, subject: &str) -> Value {
    let mut v = value(FINDINGS);
    let list = v["findings"].as_array_mut().unwrap();
    list.iter_mut().find(|f| f["code"] == code).unwrap_or_else(|| panic!("{code}"))["subject"] = json!(subject);
    v
}

/// One card's part of the page.
fn group<'a>(html: &'a str, title: &str) -> &'a str {
    let part = &html[html.find(&format!("aria-label=\"{title}\"")).unwrap_or_else(|| panic!("{title}"))..];
    &part[..part.find("</section>").unwrap()]
}

// ------------------------------------------------------------------ the writer's own reports

#[test]
fn every_report_the_writer_makes_is_read_and_drawn() {
    for text in REAL {
        assert!(parse(text.as_bytes()).is_ok() && parse(format!("{text}\n").as_bytes()).is_ok());
        let (v, html) = (value(text), page(text));
        // Every finding is on the page: in one group, or a notice about the evidence's age.
        assert_eq!(html.matches("data-label=\"Finding\"").count() + usize::from(html.contains("evidence.</strong>")), v["findings"].as_array().unwrap().len());
        assert!(html.contains("does not authenticate who wrote the report"));
    }
}

/// The table here is the writer's: each code's name in the file is the one drawn beside its words.
#[test]
fn every_code_has_its_own_name_words_and_shape() {
    let mut words = std::collections::BTreeSet::new();
    for code in ALL {
        let (name, text) = code.words();
        assert_eq!(serde_json::from_value::<Code>(json!(name)).unwrap(), code);
        assert!(words.insert(text), "{name}");
        assert!(Subject::parse(code, "planted").is_err() && Subject::parse(code, "").is_err(), "{name}");
    }
}

// ------------------------------------------------------------------ what it shows

#[test]
fn a_root_equivalent_container_is_the_first_thing_and_an_alert() {
    let html = page(FINDINGS);
    assert!(html.starts_with("<div class=\"notice tone-bad\" role=\"alert\">") && html[..200].contains(ROOT_EQUIVALENT), "{html}");
    assert!(html.contains("3 containers on this host amount to root on it"));
    let card = group(&html, "Containers that amount to root");
    for want in ["<code class=\"wrap\">web</code>", "agent", "edit", "It runs privileged", "daemon&#39;s socket", "system files", "Critical"] {
        assert!(card.contains(want) || card.replace('\'', "&#39;").contains(want), "{want}: {card}");
    }
    assert_eq!(card.matches("tone-critical").count(), 3);
    // Before every other group, and not among the lesser container findings.
    assert!(html.find("Containers that amount to root").unwrap() < html.find("Unexpected and wildcard binds").unwrap());
    assert!(!group(&html, "Other container findings").contains("container_privileged"));
    // One container with two ways to the host is one container.
    let mut v = value(FINDINGS);
    v["findings"][1]["subject"] = json!("container:web");
    assert!(render(&read(&v).unwrap(), MADE as f64, true).into_string().contains("2 containers on this host"));
    for text in [CLEAN, STALE, CAPPED] {
        assert!(!page(text).contains(ROOT_EQUIVALENT));
    }
}

#[test]
fn findings_are_in_the_group_they_belong_to() {
    let html = page(FINDINGS);
    for (title, codes) in [
        ("Containers that amount to root", &["container_privileged", "container_daemon_socket", "container_writable_system_mount"][..]),
        // An undeclared listener on every address counts as exposure.
        ("Unexpected and wildcard binds", &["unexpected_bind", "unexpected_bind", "exposed_management_port", "exposed_management_port", "exposed_management_path", "undeclared_listener"]),
        ("Undeclared listeners", &["undeclared_listener"]),
        ("Watched files that changed", &["config_drift", "config_hash_missing"]),
        ("Backup verification", &["backup_missing"]),
        ("Other container findings", &["container_host_pid", "container_mode_unknown"]),
        ("What was not seen", &["containers_incomplete"]),
    ] {
        let card = group(&html, title);
        let found: Vec<&str> = card.split("<code class=\"wrap\">").skip(1).map(|c| &c[..c.find('<').unwrap()]).filter(|c| c.contains('_')).collect();
        assert_eq!(found, codes, "{title}");
    }
    let reach = group(&html, "Unexpected and wildcard binds");
    assert!(reach.contains("TCP port 22, on every address") && reach.contains("UDP port 5353, on every address") && reach.contains("Wildcard"));
    assert!(group(&html, "Undeclared listeners").contains("TCP port 2375, on a public address"));
    assert!(group(&html, "Watched files that changed").contains("sshd</code> (SSH)"));
    // A group with nothing in it is not drawn.
    assert!(!page(CLEAN).contains("Undeclared listeners"));
}

#[test]
fn only_a_fresh_recent_unexpired_match_is_drawn_as_good() {
    assert!(page(CLEAN).contains("tone-ok"));
    let r = parse(CLEAN.as_bytes()).unwrap();
    let late = render(&r, MADE as f64, false).into_string();
    assert!(!late.contains("tone-ok") && late.contains("Fresh when it was compared, not now"));
    // Past the date the snapshot was good until, whatever the caller thinks of the report's age.
    let until = r.snapshot_expires_at as f64;
    assert!(render(&r, until - 1.0, true).into_string().contains("tone-ok"));
    let expired = render(&r, until, true).into_string();
    assert!(expired.contains("Expired since it was compared.") && expired.contains("role=\"alert\"") && !expired.contains("tone-ok"));
    for text in [FINDINGS, STALE, EXPIRED] {
        assert!(!page(text).contains("tone-ok"), "{text}");
    }
    // Of a host half seen, only the half that was seen and matched.
    assert_eq!(page(UNSEEN).matches("tone-ok").count(), 1);
    for now in [f64::NAN, f64::INFINITY, -1.0] {
        render(&r, now, false);
    }
}

#[test]
fn old_missing_and_undeclared_evidence_says_so() {
    let html = page(STALE);
    assert!(html.contains("Stale evidence.") && html.contains("Nothing can pass on it.") && html.contains("backup_verification_stale"));
    let html = page(EXPIRED);
    assert!(html.contains("Expired evidence.") && html.contains("Nothing was compared.") && html.contains("role=\"alert\""));
    assert_eq!(html.matches("<dd><span class=\"status tone-unknown\">").count(), 6, "the result and all five sections: {html}");
    let html = page(UNSEEN);
    assert!(group(&html, "What was not seen").contains("The snapshot does not say what listens."));
    assert!(html.contains("Whether the backup was ever verified is not known."));
    assert_eq!(page(UNDECLARED).matches("You declared nothing here").count(), 3);
    let html = page(CAPPED);
    assert!(html.contains("Not every finding is here.") && html.contains("leaves out"));
}

// ------------------------------------------------------------------ refusals

#[test]
fn a_report_its_own_findings_do_not_bear_out_is_refused() {
    for (text, pointer, new) in [
        // Healthier than it is.
        (FINDINGS, "/outcome", json!("pass")),
        (FINDINGS, "/outcome", json!("unknown")),
        (FINDINGS, "/sections/containers", json!("pass")),
        (FINDINGS, "/sections/containers", json!("unknown")),
        (FINDINGS, "/sections/backup", json!("not_declared")),
        (FINDINGS, "/findings/0/severity", json!("low")),
        (FINDINGS, "/findings/0/state", json!("unknown")),
        (FINDINGS, "/findings", json!([])),
        (UNSEEN, "/sections/listeners", json!("pass")),
        (UNSEEN, "/findings", json!([])),
        (STALE, "/evidence", json!("fresh")),
        (STALE, "/sections/listeners", json!("pass")),
        (EXPIRED, "/evidence", json!("fresh")),
        (EXPIRED, "/evidence", json!("stale")),
        (EXPIRED, "/findings", json!([])),
        (EXPIRED, "/findings/0", json!({"code": "pack_expired", "severity": "medium", "state": "stale", "subject": "pack"})),
        // Worse than it is, or of nothing.
        (CLEAN, "/sections/listeners", json!("not_declared")),
        (CLEAN, "/sections/configs", json!("violation")),
        (CLEAN, "/sections/configs", json!("unknown")),
        (CLEAN, "/evidence", json!("stale")),
        (CLEAN, "/findings_omitted", json!(1)),
        // Impossible times.
        (CLEAN, "/evaluated_at", json!(-1)),
        (CLEAN, "/evaluated_at", json!(1_900_000_000)),
        (CLEAN, "/evaluated_at", json!(1_699_000_000)),
        (CLEAN, "/pack_expires_at", json!(MADE)),
        (CLEAN, "/snapshot_expires_at", json!(MADE)),
        (CLEAN, "/snapshot_expires_at", json!(i64::MAX)),
        (CLEAN, "/snapshot_retrieved_at", json!(i64::MIN)),
    ] {
        assert_eq!(read(&with(value(text), pointer, new.clone())).unwrap_err(), CONTRADICTION, "{pointer} {new}");
    }
    // Out of order, or twice.
    let mut v = value(FINDINGS);
    v["findings"].as_array_mut().unwrap().swap(0, 5);
    assert_eq!(read(&v).unwrap_err(), CONTRADICTION);
    let mut v = value(FINDINGS);
    let again = v["findings"][0].clone();
    v["findings"].as_array_mut().unwrap().insert(0, again);
    assert_eq!(read(&v).unwrap_err(), CONTRADICTION);
}

#[test]
fn a_claim_of_authority_or_another_version_is_refused() {
    for (pointer, new, code) in [
        ("/authority", json!("isolate"), AUTHORITY),
        ("/authority", json!("None"), AUTHORITY),
        ("/schema", json!("spudguard.posture-pack.v2"), UNSUPPORTED),
        ("/schema", json!("spudguard.posture-pack.snapshot.v1"), UNSUPPORTED),
    ] {
        assert_eq!(read(&with(value(CLEAN), pointer, new)).unwrap_err(), code, "{pointer}");
    }
}

#[test]
fn a_member_missing_or_not_known_is_refused_wherever_it_is() {
    let v = value(FINDINGS);
    for (at, name) in members(&v) {
        let mut without = v.clone();
        let object = if at.is_empty() { &mut without } else { without.pointer_mut(&at).unwrap() };
        object.as_object_mut().unwrap().remove(&name);
        assert_eq!(read(&without).unwrap_err(), FORMAT, "{at}/{name} absent");
        let mut more = v.clone();
        let object = if at.is_empty() { &mut more } else { more.pointer_mut(&at).unwrap() };
        object["path"] = json!("/srv/example/planted");
        assert_eq!(read(&more).unwrap_err(), FORMAT, "{at}/path");
    }
}

#[test]
fn anything_but_bounded_canonical_json_is_refused() {
    for bytes in [
        serde_json::to_vec_pretty(&value(CLEAN)).unwrap(),
        format!(" {CLEAN}").into_bytes(),
        CLEAN.replacen('{', "{\"authority\":\"none\",", 1).into_bytes(),
        CLEAN.replace("1700000140", "1.7e9").into_bytes(),
        CLEAN.as_bytes()[..CLEAN.len() - 1].to_vec(),
        vec![b' '; MAX_REPORT_JSON_BYTES + 1],
        b"\xff{}".to_vec(),
        b"[]".to_vec(),
        Vec::new(),
        "[".repeat(10_000).into_bytes(),
    ] {
        assert_eq!(parse(&bytes).unwrap_err(), FORMAT);
    }
    let mut v = value(CAPPED);
    let extra = v["findings"][127].clone();
    v["findings"].as_array_mut().unwrap().push(with(extra, "/subject", json!("tcp/9:wildcard")));
    assert_eq!(read(&v).unwrap_err(), FORMAT);
}

#[test]
fn a_subject_of_any_shape_but_its_codes_is_refused() {
    for (code, bad) in [
        ("unexpected_bind", &["tcp/22:everywhere", "tcp/0:wildcard", "tcp/022:wildcard", "tcp/+22:wildcard", "tcp/65536:wildcard", "icmp/22:wildcard", "tcp/22:loopback", "tcp/22", "192.0.2.7:22", ""][..]),
        ("container_privileged", &["container:", "container:-x", "container:a b", "container:/srv/example", "container:<b>x</b>", "container:web\u{202e}", "web", "container:a=b"]),
        ("exposed_management_path", &["path:/admin", "path:", "/admin", "https://example.org/admin"]),
        ("config_drift", &["config:other", "config:passwd:x", "config:ssh:/etc/ssh/sshd_config", "config:ssh:"]),
        ("backup_missing", &["backup ", "host-a", "container:web"]),
    ] {
        for bad in bad {
            assert_eq!(read(&subject(code, bad)).unwrap_err(), FORMAT, "{code}: {bad}");
        }
    }
    let long = format!("container:{}", "a".repeat(MAX_ID + 1));
    assert_eq!(read(&subject("container_privileged", &long)).unwrap_err(), FORMAT);
    for pointer in ["/host_id", "/pack_id"] {
        for bad in ["", "a b", "../x", "/srv/example", "a\nb"] {
            assert_eq!(read(&with(value(CLEAN), pointer, json!(bad))).unwrap_err(), FORMAT, "{pointer}: {bad:?}");
        }
    }
}

/// Made-up tokens of real shapes.
#[test]
fn an_identifier_that_looks_like_a_credential_refuses_the_report() {
    for secret in ["ghp_aaaaaaaaaaaaaaaaaaaa", "sk-ant-aaaa", "tskey-aaaa", "AKIAAAAAAAAAAAAAAAAA", "x:glpat-aaaa", "eyJaaaaaaaaaa.bbbbbb.cccccc", "cookie:aaaa", "x-----BEGIN"] {
        assert_eq!(read(&with(value(CLEAN), "/host_id", json!(secret))).unwrap_err(), SECRET, "{secret}");
        assert_eq!(read(&subject("container_privileged", &format!("container:{secret}"))).unwrap_err(), SECRET, "{secret}");
    }
}

/// Documentation addresses and made-up names only: the grammar of an identifier lets them by, so
/// the page redacts them.
#[test]
fn private_looking_identifiers_are_redacted() {
    let mut v = with(with(value(FINDINGS), "/host_id", json!("box.lan")), "/pack_id", json!("192.0.2.7"));
    v["findings"][0]["subject"] = json!("container:00-00-5e-00-53-01");
    let html = render(&read(&v).unwrap(), MADE as f64, true).into_string();
    for private in ["box.lan", "192.0.2.7", "00-00-5e-00-53-01"] {
        assert!(!html.contains(private), "{private}");
    }
    assert_eq!(html.matches("[redacted-").count(), 3);
}

proptest! {
    #[test]
    fn hostile_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse(&bytes);
    }

    /// No one byte changed in a report with a root-equivalent container makes it look well.
    #[test]
    fn one_changed_byte_never_shows_a_healthier_host(at in 0usize..8192, byte in any::<u8>()) {
        let mut bytes = FINDINGS.as_bytes().to_vec();
        let at = at % bytes.len();
        bytes[at] = byte;
        if let Ok(r) = parse(&bytes) {
            let html = render(&r, MADE as f64, true).into_string();
            prop_assert!(html.contains(ROOT_EQUIVALENT) && !html.contains("tone-ok"));
        }
    }
}
