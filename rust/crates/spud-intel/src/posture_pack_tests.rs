//! Tests for [`crate::posture_pack`]. Addresses are documentation ranges (RFC 5737, RFC 3849)
//! or generic special-use literals; every "secret" here is made up.

use crate::context::Authority;
use crate::error::IntelError;
use crate::limits::*;
use crate::posture::Outcome;
use crate::posture_pack::*;
use proptest::prelude::*;
use serde_json::{Value, json};

const NOW: i64 = 1_793_001_000;
const DAY: i64 = 86_400;
const MARK: &str = "zqxcanaryzqx";

fn hash(c: char) -> String {
    c.to_string().repeat(64)
}

fn pack_doc() -> Value {
    json!({
        "schema": PACK_SCHEMA, "pack_id": "pack-1", "host_id": "host-a",
        "authored_at": NOW - 10 * DAY, "expires_at": NOW + 100 * DAY, "max_snapshot_age_secs": DAY,
        "listeners": [
            {"proto": "tcp", "port": 22, "bind": "private", "management": true},
            {"proto": "tcp", "port": 443, "bind": "wildcard"},
            {"proto": "tcp", "port": 5000, "bind": "loopback"}],
        "management_paths": [{"id": "admin-ui", "port": 443, "path": "/admin", "bind": "loopback"}],
        "configs": [
            {"id": "sshd", "class": "ssh", "path": "/etc/ssh/sshd_config", "sha256": hash('a')},
            {"id": "sudo", "class": "sudoers", "path": "/etc/sudoers", "sha256": hash('b')}],
        "containers": [{"id": "dns", "host_network": true}],
        "backup": {"protected": true, "max_age_secs": 7 * DAY}
    })
}

/// A snapshot that matches [`pack_doc`] in every section.
fn snap_doc() -> Value {
    json!({
        "schema": SNAPSHOT_SCHEMA, "host_id": "host-a",
        "retrieved_at": NOW - 600, "expires_at": NOW + 10 * DAY,
        "listeners_complete": true,
        "listeners": [
            {"proto": "tcp", "port": 22, "address": "127.0.0.1"},
            {"proto": "tcp", "port": 443, "address": "0.0.0.0"},
            {"proto": "tcp", "port": 443, "address": "::"},
            {"proto": "tcp", "port": 5000, "address": "::1"}],
        "published_paths_complete": true,
        "published_paths": [{"port": 443, "address": "127.0.0.1", "path": "/admin"}],
        "configs": [
            {"path": "/etc/ssh/sshd_config", "sha256": hash('a'), "observed_at": NOW - 700},
            {"path": "//etc/./sudoers", "sha256": hash('b'), "observed_at": NOW - 700}],
        "containers_complete": true,
        "containers": [container("dns", json!({"host_network": true}))],
        "backup": {"state": "verified", "verified_at": NOW - 2 * DAY}
    })
}

fn container(id: &str, changes: Value) -> Value {
    let mut c = json!({"id": id, "privileged": false, "host_network": false, "host_pid": false,
        "host_ipc": false, "mounts": [{"host_path": "/srv/data", "writable": true}]});
    for (k, v) in changes.as_object().unwrap() {
        c[k] = v.clone();
    }
    c
}

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

fn evaluate_at(pack: &Value, snap: &Value, now: i64) -> crate::Result<PostureReport> {
    let report = PosturePack::parse(&bytes(pack))?.evaluate(&HostSnapshot::parse(&bytes(snap))?, now)?;
    // Every report any test makes must survive the canonical round trip.
    let json = report.to_canonical_json().unwrap();
    assert_eq!(PostureReport::parse(&json).unwrap(), report);
    Ok(report)
}

fn evaluate(pack: &Value, snap: &Value) -> PostureReport {
    evaluate_at(pack, snap, NOW).unwrap()
}

/// Evaluate the matching pair after replacing one snapshot field.
fn with_snap(field: &str, value: Value) -> PostureReport {
    let mut s = snap_doc();
    s[field] = value;
    evaluate(&pack_doc(), &s)
}

fn codes_of(r: &PostureReport) -> Vec<(FindingCode, &str)> {
    r.findings.iter().map(|f| (f.code, f.subject.as_str())).collect()
}

fn code_of<T: std::fmt::Debug>(r: crate::Result<T>) -> &'static str {
    r.unwrap_err().code()
}

// ----- the matching case and the documented examples -----

#[test]
fn matching_host_passes_and_carries_no_authority() {
    let r = evaluate(&pack_doc(), &snap_doc());
    assert_eq!(codes_of(&r), vec![]);
    assert_eq!((r.outcome, r.evidence, r.authority), (Outcome::Pass, EvidenceState::Fresh, Authority::None));
    assert!(r.sections.listeners == SectionState::Pass && r.sections.backup == SectionState::Pass);
}

/// The two JSON examples in the module documentation are accepted as written.
#[test]
fn module_documentation_examples_parse() {
    let docs = include_str!("posture_pack.rs");
    let mut blocks = Vec::new();
    for block in docs.split("//! ```json\n").skip(1) {
        let body = block.split("//! ```").next().unwrap();
        blocks.push(body.replace("//!", "").replace("<64 hex>", &hash('a')));
    }
    assert_eq!(blocks.len(), 2);
    let pack = PosturePack::parse(blocks[0].as_bytes()).unwrap();
    let snap = HostSnapshot::parse(blocks[1].as_bytes()).unwrap();
    let r = pack.evaluate(&snap, 1_793_000_600).unwrap();
    assert_eq!(
        codes_of(&r),
        vec![(FindingCode::UnexpectedBind, "tcp/22:wildcard"), (FindingCode::ExposedManagementPort, "tcp/22:wildcard")]
    );
}

// ----- listeners -----

fn listen(rows: &[(&str, u16, &str)]) -> PostureReport {
    let rows: Vec<Value> = rows.iter().map(|(p, port, a)| json!({"proto": p, "port": port, "address": a})).collect();
    with_snap("listeners", json!(rows))
}

#[test]
fn undeclared_listeners_are_flagged_at_any_bind() {
    for (addr, scope) in [
        ("127.0.0.1", "loopback"),
        ("127.0.0.53%lo", "loopback"),
        ("::1", "loopback"),
        ("::ffff:127.0.0.1", "loopback"),
        ("0.0.0.0", "wildcard"),
        ("::", "wildcard"),
        ("*", "wildcard"),
        ("::ffff:0.0.0.0", "wildcard"),
        ("169.254.0.1", "private"),
        ("100.64.0.1", "private"),
        ("fe80::1%eth0", "private"),
        ("fd00::1", "private"),
        ("192.0.2.1", "public"),
        ("203.0.113.9", "public"),
        ("2001:db8::1", "public"),
    ] {
        let r = listen(&[("tcp", 8080, addr)]);
        let subject = format!("tcp/8080:{scope}");
        assert_eq!(codes_of(&r), vec![(FindingCode::UndeclaredListener, subject.as_str())], "{addr}");
        assert_eq!((r.outcome, r.sections.listeners), (Outcome::Violation, SectionState::Violation));
        let text = String::from_utf8(r.to_canonical_json().unwrap()).unwrap();
        assert!(addr.len() < 4 || !text.contains(addr), "a report names the scope, not the address: {addr}");
    }
    // Same port, other protocol: still undeclared.
    assert_eq!(
        codes_of(&listen(&[("udp", 443, "0.0.0.0")])),
        vec![(FindingCode::UndeclaredListener, "udp/443:wildcard")]
    );
}

#[test]
fn wider_bind_than_declared_is_flagged() {
    for (addr, scope) in [
        ("0.0.0.0", "wildcard"),
        ("::", "wildcard"),
        ("198.51.100.4", "public"),
        ("2001:db8::4", "public"),
        ("fd00::4", "private"),
    ] {
        let r = listen(&[("tcp", 5000, addr)]);
        assert_eq!(codes_of(&r), vec![(FindingCode::UnexpectedBind, format!("tcp/5000:{scope}").as_str())]);
    }
    // The widest of several binds decides, in either order.
    for rows in [[("tcp", 5000, "::1"), ("tcp", 5000, "::")], [("tcp", 5000, "::"), ("tcp", 5000, "::1")]] {
        assert_eq!(codes_of(&listen(&rows)), vec![(FindingCode::UnexpectedBind, "tcp/5000:wildcard")]);
    }
    assert!(listen(&[("tcp", 443, "203.0.113.1")]).findings.is_empty(), "wildcard accepts any address");
    assert!(listen(&[("tcp", 22, "fd00::1")]).findings.is_empty(), "narrower or equal is fine");
}

/// `Bind`'s derived order puts public above wildcard; the wildcard reaches further.
#[test]
fn wildcard_is_wider_than_a_declared_public_address() {
    let mut p = pack_doc();
    p["listeners"] = json!([{"proto": "tcp", "port": 443, "bind": "public"}]);
    let mut s = snap_doc();
    s["listeners"] = json!([{"proto": "tcp", "port": 443, "address": "0.0.0.0"}]);
    assert_eq!(codes_of(&evaluate(&p, &s)), vec![(FindingCode::UnexpectedBind, "tcp/443:wildcard")]);
}

#[test]
fn management_ports_beyond_the_declaration_are_flagged() {
    let pair = |r: PostureReport, other: FindingCode, subject: &str| {
        let mut want = vec![(FindingCode::ExposedManagementPort, subject), (other, subject)];
        want.sort();
        let mut got = codes_of(&r);
        got.sort();
        assert_eq!(got, want);
    };
    pair(listen(&[("tcp", 22, "0.0.0.0")]), FindingCode::UnexpectedBind, "tcp/22:wildcard");
    pair(listen(&[("tcp", 2375, "192.0.2.5")]), FindingCode::UndeclaredListener, "tcp/2375:public");
    pair(listen(&[("tcp", 8006, "::")]), FindingCode::UndeclaredListener, "tcp/8006:wildcard");
    // Loopback only: undeclared, but not exposed.
    assert_eq!(
        codes_of(&listen(&[("tcp", 2375, "::1")])),
        vec![(FindingCode::UndeclaredListener, "tcp/2375:loopback")]
    );
    // An owner-named management port that no list knows.
    let mut p = pack_doc();
    p["listeners"] = json!([{"proto": "tcp", "port": 47000, "bind": "loopback", "management": true}]);
    let mut s = snap_doc();
    s["listeners"] = json!([{"proto": "tcp", "port": 47000, "address": "::"}]);
    pair(evaluate(&p, &s), FindingCode::UnexpectedBind, "tcp/47000:wildcard");
}

#[test]
fn listener_evidence_gaps_are_unknown_not_pass() {
    for (field, value, code) in [
        ("listeners", Value::Null, FindingCode::ListenersUnobserved),
        ("listeners_complete", json!(false), FindingCode::ListenersIncomplete),
    ] {
        let r = with_snap(field, value);
        assert_eq!(codes_of(&r), vec![(code, "listeners")]);
        assert_eq!((r.outcome, r.sections.listeners), (Outcome::Unknown, SectionState::Unknown));
    }
}

#[test]
fn bad_bind_addresses_are_refused() {
    for addr in ["localhost", "host.example", "", "256.0.0.1", "[::1]", "::1%", "::1%a b", "0.0.0.0:80", "0.0.0.0/0"] {
        let mut s = snap_doc();
        s["listeners"] = json!([{"proto": "tcp", "port": 1, "address": addr}]);
        assert_eq!(code_of(HostSnapshot::parse(&bytes(&s))), "bad_posture_snapshot", "{addr}");
    }
}

// ----- management paths -----

#[test]
fn management_paths_published_too_widely_are_flagged() {
    let row = |port: u16, addr: &str, path: &str| json!([{"port": port, "address": addr, "path": path}]);
    for path in ["/admin", "/admin/", "/ADMIN", "//admin/api", "/admin/api/x"] {
        let r = with_snap("published_paths", row(443, "0.0.0.0", path));
        assert_eq!(codes_of(&r), vec![(FindingCode::ExposedManagementPath, "path:admin-ui")], "{path}");
    }
    // A wider prefix may or may not serve the path: say so instead of guessing.
    let r = with_snap("published_paths", row(443, "::", "/"));
    assert_eq!(codes_of(&r), vec![(FindingCode::ManagementPathUncertain, "path:admin-ui")]);
    assert_eq!((r.outcome, r.sections.management_paths), (Outcome::Unknown, SectionState::Unknown));
    for rows in [row(443, "::1", "/admin"), row(8443, "::", "/admin"), row(443, "::", "/administrator"), json!([])] {
        assert!(with_snap("published_paths", rows).findings.is_empty());
    }
    let r = with_snap("published_paths", Value::Null);
    assert_eq!(codes_of(&r), vec![(FindingCode::ManagementPathsUnobserved, "management_paths")]);
    let r = with_snap("published_paths_complete", json!(false));
    assert_eq!(codes_of(&r), vec![(FindingCode::ManagementPathsIncomplete, "management_paths")]);
}

// ----- config hashes -----

#[test]
fn config_drift_missing_and_stale_are_distinct() {
    let sudo = json!({"path": "/etc/sudoers", "sha256": hash('b'), "observed_at": NOW - 700});
    let run = |ssh: Value| with_snap("configs", json!([ssh, sudo]));
    let at = |sha: Value, age: i64| json!({"path": "/etc/ssh/sshd_config", "sha256": sha, "observed_at": NOW - age});

    let r = run(at(json!(hash('f')), 700));
    assert_eq!(codes_of(&r), vec![(FindingCode::ConfigDrift, "config:ssh:sshd")]);
    assert_eq!(r.outcome, Outcome::Violation);
    let text = String::from_utf8(r.to_canonical_json().unwrap()).unwrap();
    assert!(!text.contains(&hash('f')) && !text.contains(&hash('a')), "digests stay out of the report");

    let r = run(at(Value::Null, 700));
    assert_eq!(codes_of(&r), vec![(FindingCode::ConfigHashMissing, "config:ssh:sshd")]);
    assert_eq!((r.outcome, r.sections.configs), (Outcome::Unknown, SectionState::Unknown));

    // A matching but old hash is not a pass, even in a fresh snapshot.
    let r = run(at(json!(hash('a')), DAY + 1));
    assert_eq!(codes_of(&r), vec![(FindingCode::ConfigObservationStale, "config:ssh:sshd")]);
    assert_eq!((r.evidence, r.outcome), (EvidenceState::Fresh, Outcome::Unknown));
    // Old drift is still drift, and still old.
    let r = run(at(json!(hash('f')), DAY + 1));
    assert_eq!(
        codes_of(&r),
        vec![(FindingCode::ConfigDrift, "config:ssh:sshd"), (FindingCode::ConfigObservationStale, "config:ssh:sshd")]
    );
    for gone in [Value::Null, json!([])] {
        let r = with_snap("configs", gone);
        assert_eq!(
            codes_of(&r),
            vec![
                (FindingCode::ConfigHashMissing, "config:ssh:sshd"),
                (FindingCode::ConfigHashMissing, "config:sudoers:sudo")
            ]
        );
    }
}

#[test]
fn duplicate_observations_cannot_conceal_a_difference() {
    let mut s = snap_doc();
    s["configs"] = json!([
        {"path": "/etc/sudoers", "sha256": hash('b'), "observed_at": NOW - 700},
        {"path": "/etc//sudoers", "sha256": hash('f'), "observed_at": NOW - 700}]);
    assert_eq!(code_of(HostSnapshot::parse(&bytes(&s))), "bad_posture_snapshot");
    let mut s = snap_doc();
    s["containers"] = json!([container("dns", json!({})), container("dns", json!({"privileged": true}))]);
    assert_eq!(code_of(HostSnapshot::parse(&bytes(&s))), "bad_posture_snapshot");
}

// ----- containers -----

#[test]
fn risky_container_modes_are_flagged() {
    for (change, code) in [
        ("privileged", FindingCode::ContainerPrivileged),
        ("host_network", FindingCode::ContainerHostNetwork),
        ("host_pid", FindingCode::ContainerHostPid),
        ("host_ipc", FindingCode::ContainerHostIpc),
    ] {
        let r = with_snap("containers", json!([container("web", json!({change: true}))]));
        assert_eq!(codes_of(&r), vec![(code, "container:web")]);
        assert_eq!((r.outcome, r.sections.containers), (Outcome::Violation, SectionState::Violation));
        // An unreported mode is unknown.
        let r = with_snap("containers", json!([container("web", json!({change: null}))]));
        assert_eq!(codes_of(&r), vec![(FindingCode::ContainerModeUnknown, "container:web")]);
        assert_eq!(r.outcome, Outcome::Unknown);
    }
    // The declaration covers one namespace only, and there is no way to declare "privileged".
    let r = with_snap(
        "containers",
        json!([container("dns", json!({"host_network": true, "host_pid": true, "privileged": true}))]),
    );
    assert_eq!(
        codes_of(&r),
        vec![(FindingCode::ContainerPrivileged, "container:dns"), (FindingCode::ContainerHostPid, "container:dns")]
    );
    let mut p = pack_doc();
    p["containers"][0]["privileged"] = json!(true);
    assert_eq!(code_of(PosturePack::parse(&bytes(&p))), "invalid_schema");
}

fn mount(path: &str, writable: bool) -> PostureReport {
    with_snap("containers", json!([container("web", json!({"mounts": [{"host_path": path, "writable": writable}]}))]))
}

#[test]
fn daemon_socket_mounts_are_root_equivalent_even_read_only() {
    for path in [
        "/var/run/docker.sock",
        "/run/docker.sock",
        "//var/./run//docker.sock",
        "/run/podman/podman.sock",
        "/run/podman",
        "/run/user/1000/podman/podman.sock",
        "/run/user/1000/podman",
        "/run/user/1000",
        "/run/user/1000/docker.sock",
        "/srv/proxy/docker.sock",
        "/run/containerd/containerd.sock",
        "/run/k3s",
        "/var/run",
        "/run",
        "/",
    ] {
        for writable in [false, true] {
            let r = mount(path, writable);
            assert_eq!(r.findings[0].severity, crate::advisory::Severity::Critical);
            assert!(codes_of(&r).contains(&(FindingCode::ContainerDaemonSocket, "container:web")), "{path}");
        }
    }
    for path in ["/run/docker.sock.d", "/srv/run/app", "/run/user/1000/pulse", "/srv/docker"] {
        assert!(mount(path, true).findings.is_empty(), "{path}");
    }
}

#[test]
fn writable_system_mounts_are_flagged() {
    for path in ["/", "//", "/etc", "/etc/cron.d", "/./etc", "/root", "/boot", "/usr/bin", "/lib", "/proc", "/sys"] {
        assert!(
            codes_of(&mount(path, true)).contains(&(FindingCode::ContainerWritableSystemMount, "container:web")),
            "{path}"
        );
        let read_only = mount(path, false);
        assert!(!codes_of(&read_only).iter().any(|(c, _)| *c == FindingCode::ContainerWritableSystemMount), "{path}");
    }
    for path in ["/etcetera", "/srv/etc", "/home/user"] {
        assert!(mount(path, true).findings.is_empty(), "{path}");
    }
    let r = with_snap("containers", json!([container("web", json!({"mounts": null}))]));
    assert_eq!(codes_of(&r), vec![(FindingCode::ContainerModeUnknown, "container:web")]);
    let r = with_snap("containers", Value::Null);
    assert_eq!(codes_of(&r), vec![(FindingCode::ContainersUnobserved, "containers")]);
    let r = with_snap("containers_complete", json!(false));
    assert_eq!(codes_of(&r), vec![(FindingCode::ContainersIncomplete, "containers")]);
}

// ----- backup -----

#[test]
fn protected_without_verified_evidence_is_always_a_finding() {
    for (state, code, outcome) in [
        (json!({"state": "missing"}), FindingCode::BackupMissing, Outcome::Violation),
        (json!({"state": "unverified"}), FindingCode::BackupUnverified, Outcome::Violation),
        (json!({"state": "unverified", "verified_at": NOW - DAY}), FindingCode::BackupUnverified, Outcome::Violation),
        (json!({"state": "unknown"}), FindingCode::BackupVerificationUnknown, Outcome::Unknown),
        (json!({"state": "verified"}), FindingCode::BackupVerificationUnknown, Outcome::Unknown),
        (
            json!({"state": "verified", "verified_at": NOW - 7 * DAY - 1}),
            FindingCode::BackupVerificationStale,
            Outcome::Unknown,
        ),
        (Value::Null, FindingCode::BackupVerificationUnknown, Outcome::Unknown),
    ] {
        let r = with_snap("backup", state);
        assert_eq!((codes_of(&r), r.outcome), (vec![(code, "backup")], outcome));
    }
    // Not declared protected: nothing to hold the host to, and it is said so.
    for backup in [Value::Null, json!({"protected": false, "max_age_secs": 1})] {
        let mut p = pack_doc();
        p["backup"] = backup;
        let mut s = snap_doc();
        s["backup"] = json!({"state": "missing"});
        let r = evaluate(&p, &s);
        assert_eq!((r.outcome, r.sections.backup), (Outcome::Pass, SectionState::NotDeclared));
    }
}

// ----- time -----

#[test]
fn stale_snapshot_keeps_violations_but_nothing_passes() {
    let mut s = snap_doc();
    let at = |now| evaluate_at(&pack_doc(), &s, now).unwrap();
    assert_eq!(at(NOW - 600 + DAY).evidence, EvidenceState::Fresh);
    let r = at(NOW - 600 + DAY + 1);
    assert_eq!((r.evidence, r.outcome), (EvidenceState::Stale, Outcome::Unknown));
    assert!(codes_of(&r).contains(&(FindingCode::SnapshotStale, "snapshot")));
    let all = [
        r.sections.listeners,
        r.sections.management_paths,
        r.sections.configs,
        r.sections.containers,
        r.sections.backup,
    ];
    assert_eq!(all, [SectionState::Unknown; 5]);

    s["containers"] = json!([container("web", json!({"privileged": true}))]);
    let r = evaluate_at(&pack_doc(), &s, NOW + DAY).unwrap();
    assert_eq!((r.outcome, r.sections.containers), (Outcome::Violation, SectionState::Violation));
}

#[test]
fn expired_evidence_is_not_compared() {
    let mut s = snap_doc();
    s["containers"] = json!([container("web", json!({"privileged": true}))]);
    // Past twice the owner's maximum age.
    let r = evaluate_at(&pack_doc(), &s, NOW - 600 + 2 * DAY + 1).unwrap();
    assert_eq!((r.evidence, codes_of(&r)), (EvidenceState::Expired, vec![(FindingCode::SnapshotExpired, "snapshot")]));
    assert_eq!((r.outcome, r.sections.containers), (Outcome::Unknown, SectionState::Unknown));
    // Past the snapshot's own expiry, however young; the boundary itself is expired.
    s["expires_at"] = json!(NOW);
    let r = evaluate(&pack_doc(), &s);
    assert_eq!(codes_of(&r), vec![(FindingCode::SnapshotExpired, "snapshot")]);
    assert_eq!(evaluate_at(&pack_doc(), &s, NOW - 1).unwrap().evidence, EvidenceState::Fresh);
    // An expired pack.
    let mut p = pack_doc();
    p["expires_at"] = json!(NOW);
    let r = evaluate(&p, &snap_doc());
    assert_eq!((r.outcome, codes_of(&r)), (Outcome::Unknown, vec![(FindingCode::PackExpired, "pack")]));
}

#[test]
fn future_and_inconsistent_times_are_refused() {
    let skew = MAX_FUTURE_SKEW_SECS;
    let run = |p: &Value, s: &Value, now| evaluate_at(p, s, now);
    assert!(run(&pack_doc(), &snap_doc(), NOW - 600 - skew).is_ok());
    assert_eq!(code_of(run(&pack_doc(), &snap_doc(), NOW - 600 - skew - 1)), "timestamp_future");
    for now in [i64::MIN, -1, 0] {
        assert_eq!(code_of(run(&pack_doc(), &snap_doc(), now)), "timestamp_future");
    }
    assert_eq!(run(&pack_doc(), &snap_doc(), i64::MAX).unwrap().evidence, EvidenceState::Expired);
    let mut p = pack_doc();
    p["authored_at"] = json!(NOW + skew + 1);
    assert_eq!(code_of(run(&p, &snap_doc(), NOW)), "timestamp_future");

    let mut s = snap_doc();
    s["configs"][0]["observed_at"] = json!(NOW);
    assert_eq!(code_of(HostSnapshot::parse(&bytes(&s))), "timestamp_inconsistent");
    for t in [NOW, -1, i64::MAX] {
        let mut s = snap_doc();
        s["backup"]["verified_at"] = json!(t);
        assert_eq!(code_of(HostSnapshot::parse(&bytes(&s))), "timestamp_inconsistent");
    }
    for (from, until) in
        [(5, 5), (5, 4), (-1, 5), (0, i64::MAX), (0, MAX_AGE_CEILING_SECS as i64 + 1), (i64::MIN, i64::MAX)]
    {
        let mut s = snap_doc();
        (s["retrieved_at"], s["expires_at"]) = (json!(from), json!(until));
        assert_eq!(code_of(HostSnapshot::parse(&bytes(&s))), "bad_expiry", "{from}..{until}");
        let mut p = pack_doc();
        (p["authored_at"], p["expires_at"]) = (json!(from), json!(until));
        assert_eq!(code_of(PosturePack::parse(&bytes(&p))), "bad_expiry", "{from}..{until}");
    }
}

#[test]
fn a_snapshot_of_another_host_is_refused() {
    let mut s = snap_doc();
    s["host_id"] = json!("host-b");
    assert_eq!(code_of(evaluate_at(&pack_doc(), &s, NOW)), "posture_pack_host_mismatch");
}

// ----- secret-bearing input -----

/// Made-up secret text of every refused shape, each carrying [`MARK`].
fn secrets() -> Vec<(String, SecretKind)> {
    use SecretKind::*;
    let pem = |label: &str| format!("{}{label}-----\n{MARK}\n-----END", concat!("-----", "BEGIN "));
    let mut out = Vec::new();
    for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"] {
        out.push((pem(label), PrivateKey));
    }
    out.push((pem("PGP PRIVATE KEY BLOCK").to_lowercase(), PrivateKey));
    out.push((format!("{MARK} PRIVATE KEY-----"), PrivateKey));
    out.push((format!("PuTTY-User-Key-File-3: {MARK}"), PrivateKey));
    for s in [
        format!("Authorization: Bearer {MARK}"),
        format!("AUTHORIZATION:{MARK}"),
        format!("Proxy-Authorization: Basic {MARK}"),
        format!("Bearer {MARK}"),
        format!("bearer\t{MARK}"),
        format!("x-Bearer {MARK}"),
        format!("Basic {MARK}"),
        format!("Set-Cookie: {MARK}"),
        format!("X-Api-Key: {MARK}"),
        format!("bearer%20{MARK}"),
    ] {
        out.push((s, AuthorizationHeader));
    }
    for s in [
        format!("https://host.example/{MARK}?token=1"),
        format!("https://user:{MARK}@host.example/"),
        format!("http://host.example/{MARK}"),
        format!("/hook?token={MARK}"),
        format!("?access_token={MARK}"),
        format!("/x?a={MARK}&b=2"),
    ] {
        out.push((s, Url));
    }
    for s in [
        format!("name: {MARK}\njobs:\n  a:\n    steps:\n"),
        format!("runs-on: {MARK}"),
        format!("n8n-nodes-base.{MARK}"),
        format!("{{\"nodes\":[\"{MARK}\"],\"connections\":{{}}}}"),
    ] {
        out.push((s, WorkflowBody));
    }
    for s in [
        format!("DB_PASSWORD={MARK}"),
        format!("export A={MARK}"),
        format!("PATH=/usr/bin\nHOME=/{MARK}"),
        format!("A = {MARK}"),
        format!("A=1\0B={MARK}"),
        format!("/srv/K={MARK}"),
    ] {
        out.push((s, Environment));
    }
    for s in [
        format!("ghp_{MARK}"),
        format!("github_pat_{MARK}"),
        format!("glpat-{MARK}"),
        format!("xoxb-{MARK}"),
        format!("sk-ant-{MARK}"),
        format!("tskey-{MARK}"),
        format!("eyJ{MARK}.eyJ{MARK}.sig"),
        "AKIAZQXCANARYZQX0000".to_owned(),
    ] {
        out.push((s, CredentialToken));
    }
    out
}

fn assert_refused<T: std::fmt::Debug>(r: crate::Result<T>, want: SecretKind, note: &str) {
    let e = r.expect_err(note);
    assert_eq!(e, IntelError::SecretBearing(want), "{note}");
    assert_eq!(e.code(), "secret_bearing_input");
    assert_eq!(e.to_string(), format!("secret_bearing_input:{}", want.code()));
    for shown in [format!("{e}"), format!("{e:?}"), format!("{e:#?}"), want.to_string()] {
        assert!(!shown.to_lowercase().contains(MARK), "{note}: the refusal echoed the input");
    }
}

/// JSON pointers of every string in a document.
fn string_pointers(v: &Value, at: String, out: &mut Vec<String>) {
    match v {
        Value::String(_) => out.push(at),
        Value::Array(a) => a.iter().enumerate().for_each(|(i, x)| string_pointers(x, format!("{at}/{i}"), out)),
        Value::Object(m) => m.iter().for_each(|(k, x)| string_pointers(x, format!("{at}/{k}"), out)),
        _ => {}
    }
}

/// Every refused shape, in every string field of both documents.
#[test]
fn secrets_are_refused_in_every_string_field() {
    for (text, kind) in secrets() {
        for (doc, is_pack) in [(pack_doc(), true), (snap_doc(), false)] {
            let mut pointers = Vec::new();
            string_pointers(&doc, String::new(), &mut pointers);
            assert!(pointers.len() >= 10);
            for p in pointers {
                let mut d = doc.clone();
                *d.pointer_mut(&p).unwrap() = json!(text);
                let b = bytes(&d);
                let note = format!("{kind} at {p}");
                if is_pack {
                    assert_refused(PosturePack::parse(&b), kind, &note);
                } else {
                    assert_refused(HostSnapshot::parse(&b), kind, &note);
                }
            }
        }
    }
}

/// `\uXXXX` escapes do not hide a secret: the decoded string is scanned too.
#[test]
fn escaped_secrets_are_refused() {
    for (text, kind) in secrets() {
        let escaped: String = text.encode_utf16().map(|u| format!("\\u{u:04x}")).collect();
        let doc = String::from_utf8(bytes(&snap_doc())).unwrap().replace("host-a", &escaped);
        assert_refused(HostSnapshot::parse(doc.as_bytes()), kind, &format!("escaped {kind}"));
        let slashes = text.replace('\n', " ").replace(['\0', '\t'], " ").replace('"', "\\\"").replace('/', "\\/");
        let doc = String::from_utf8(bytes(&snap_doc())).unwrap().replace("host-a", &slashes);
        assert!(matches!(HostSnapshot::parse(doc.as_bytes()), Err(IntelError::SecretBearing(_))), "{kind}");
    }
}

/// A raw dump, or a broken or non-UTF-8 document, is still named as secret-bearing.
#[test]
fn malformed_secret_bearing_documents_are_named() {
    for (text, kind) in secrets() {
        for raw in [text.clone(), format!("{{\"x\":{text}"), format!("[{text}")] {
            assert_refused(PosturePack::parse(raw.as_bytes()), kind, "raw");
            assert_refused(HostSnapshot::parse(raw.as_bytes()), kind, "raw");
            assert_refused(PostureReport::parse(raw.as_bytes()), kind, "raw");
        }
        let mut raw = vec![0xff, 0xfe, b' '];
        raw.extend_from_slice(text.as_bytes());
        assert_refused(HostSnapshot::parse(&raw), kind, "not utf-8");
    }
}

#[test]
fn secret_bearing_fields_are_refused_by_name() {
    use SecretKind::*;
    for (key, kind) in [
        ("token", CredentialField),
        ("api_key", CredentialField),
        ("x-api-key", CredentialField),
        ("Authorization", CredentialField),
        ("client_secret", CredentialField),
        ("DB_PASSWORD", CredentialField),
        ("private-key", CredentialField),
        ("env", Environment),
        ("Environment", Environment),
        ("nodes", WorkflowBody),
        ("steps", WorkflowBody),
        ("webhook_url", Url),
        ("ghp_abc", CredentialToken),
    ] {
        for at in ["", "/containers/0", "/listeners/0"] {
            for doc in [pack_doc(), snap_doc()] {
                let mut d = doc;
                d.pointer_mut(at).unwrap()[key] = json!({"inner": [MARK]});
                let b = bytes(&d);
                if d["schema"] == PACK_SCHEMA {
                    assert_refused(PosturePack::parse(&b), kind, key);
                } else {
                    assert_refused(HostSnapshot::parse(&b), kind, key);
                }
            }
        }
    }
}

#[test]
fn hashes_of_secret_files_are_refused() {
    for path in [
        "/etc/shadow",
        "/etc//gshadow-",
        // Wave 15I: the copies of the same password database that Debian and PAM keep.
        "/var/backups/shadow.bak",
        "/var/backups/gshadow.bak",
        "/etc/security/opasswd",
        "/etc/ssh/ssh_host_ed25519_key",
        "/srv/app/.ssh/id_ed25519",
        "/srv/app/.env",
        "/srv/app/.env.production",
        "/proc/1/environ",
        "/srv/tls/Server.KEY",
        "/srv/tls/server.pem",
    ] {
        let mut p = pack_doc();
        p["configs"][0]["path"] = json!(path);
        assert_refused(PosturePack::parse(&bytes(&p)), SecretKind::SecretFile, path);
        let mut s = snap_doc();
        s["configs"][0]["path"] = json!(path);
        assert_refused(HostSnapshot::parse(&bytes(&s)), SecretKind::SecretFile, path);
    }
    for path in
        ["/etc/ssh/ssh_host_ed25519_key.pub", "/srv/app/.ssh/authorized_keys", "/etc/systemd/system/a@b.service"]
    {
        let mut p = pack_doc();
        p["configs"][0]["path"] = json!(path);
        assert!(PosturePack::parse(&bytes(&p)).is_ok(), "{path}");
    }
}

/// Wave 15I: a token with a name in front of it (`web-ghp_...`) was accepted, and a container's name
/// is copied into the report.
#[test]
fn wave15i_credential_tokens_inside_a_longer_name_are_refused() {
    for token in [
        format!("ghp_{MARK}"),
        format!("github_pat_{MARK}"),
        format!("glpat-{MARK}"),
        format!("sk-ant-{MARK}"),
        format!("eyJ{MARK}.eyJ{MARK}.sig"),
        "AKIAZQXCANARYZQX0000".to_owned(),
    ] {
        for id in [format!("web-{token}"), format!("web.{token}"), format!("web_{token}"), format!("{token}.bak")] {
            let mut s = snap_doc();
            s["containers"] = json!([container(&id, json!({"privileged": true}))]);
            assert_refused(HostSnapshot::parse(&bytes(&s)), SecretKind::CredentialToken, &id);
            let mut p = pack_doc();
            p["configs"][0]["path"] = json!(format!("/srv/{id}"));
            assert_refused(PosturePack::parse(&bytes(&p)), SecretKind::CredentialToken, &id);
        }
    }
    for id in ["disk-proj-1", "task-ant-farm", "heyJay.a.b.c.d.e.f.g.h", "AKIA-cluster", "x-AKIAZQXCANARYZQX00001"] {
        let mut s = snap_doc();
        s["containers"] = json!([container(id, json!({}))]);
        assert!(HostSnapshot::parse(&bytes(&s)).is_ok(), "{id}");
    }
}

/// Ordinary names that resemble the refused shapes are not refused as secrets.
#[test]
fn ordinary_identifiers_are_not_called_secret() {
    for id in ["basic-management", "bearer-proxy", "npm-proxy", "disk-ant", "env-exporter", "token-ring", "eyJay"] {
        let mut s = snap_doc();
        s["containers"] = json!([container(id, json!({}))]);
        for b in [bytes(&s), serde_json::to_vec_pretty(&s).unwrap()] {
            assert!(HostSnapshot::parse(&b).is_ok(), "{id}");
        }
    }
}

/// Anything else odd is refused with a fixed code, and never quoted either.
#[test]
fn unknown_fields_and_free_text_are_refused_without_echo() {
    for (pointer, value) in [
        ("/host_id", json!(format!("{MARK} with spaces"))),
        ("/host_id", json!(format!("{MARK}\u{202e}"))),
        ("/listeners/0/address", json!(MARK)),
        ("/published_paths/0/path", json!(format!("/a%3F{MARK}"))),
        ("/published_paths/0/path", json!(format!("/a/../{MARK}"))),
        ("/published_paths/0/path", json!(format!("/a#{MARK}"))),
        ("/configs/0/path", json!(MARK)),
        ("/configs/0/sha256", json!(MARK)),
        ("/containers/0/mounts/0/host_path", json!(MARK)),
        ("/backup/state", json!(MARK)),
        ("/schema", json!(MARK)),
    ] {
        let mut s = snap_doc();
        *s.pointer_mut(pointer).unwrap() = value;
        let e = HostSnapshot::parse(&bytes(&s)).unwrap_err();
        assert!(!format!("{e} {e:?}").contains(MARK), "{pointer}");
    }
    for at in ["", "/listeners/0", "/containers/0", "/configs/0", "/containers/0/mounts/0", "/backup"] {
        let mut s = snap_doc();
        s.pointer_mut(at).unwrap()[MARK] = json!(MARK);
        let e = HostSnapshot::parse(&bytes(&s)).unwrap_err();
        assert_eq!(e.code(), "invalid_schema");
        assert!(!format!("{e} {e:?}").contains(MARK), "{at}");
    }
}

// ----- bounds -----

fn repeat(n: usize, f: impl Fn(usize) -> Value) -> Value {
    Value::Array((0..n).map(f).collect())
}

#[test]
fn caps_accept_the_limit_and_refuse_one_more() {
    let config = |i: usize| json!({"path": format!("/etc/c{i}"), "sha256": hash('a'), "observed_at": 1});
    let mounts = |n: usize| {
        json!([container(
            "m",
            json!({"mounts": repeat(n, |i| json!({"host_path": format!("/srv/{i}"), "writable": true}))})
        )])
    };
    type Make<'a> = Box<dyn Fn(usize) -> Value + 'a>;
    let snapshot: Vec<(&str, usize, Make)> = vec![
        (
            "listeners",
            MAX_SNAPSHOT_LISTENERS,
            Box::new(|n| repeat(n, |i| json!({"proto": "tcp", "port": i + 1, "address": "::1"}))),
        ),
        (
            "published_paths",
            MAX_PACK_PATHS,
            Box::new(|n| repeat(n, |i| json!({"port": 1, "address": "::1", "path": format!("/{i}")}))),
        ),
        ("configs", MAX_CONFIG_FACTS, Box::new(|n| repeat(n, config))),
        ("containers", MAX_PACK_CONTAINERS, Box::new(|n| repeat(n, |i| container(&format!("c{i}"), json!({}))))),
        ("containers", MAX_PACK_MOUNTS, Box::new(mounts)),
    ];
    for (field, max, make) in snapshot {
        let mut s = snap_doc();
        s[field] = make(max);
        assert!(HostSnapshot::parse(&bytes(&s)).is_ok(), "{field}");
        s[field] = make(max + 1);
        assert_eq!(code_of(HostSnapshot::parse(&bytes(&s))), "posture_pack_cap_exceeded", "{field}");
    }
    let pack: Vec<(&str, usize, Make)> = vec![
        (
            "listeners",
            MAX_PACK_LISTENERS,
            Box::new(|n| repeat(n, |i| json!({"proto": "udp", "port": i + 1, "bind": "loopback"}))),
        ),
        (
            "management_paths",
            MAX_PACK_PATHS,
            Box::new(|n| repeat(n, |i| json!({"id": format!("p{i}"), "port": 1, "path": "/a", "bind": "loopback"}))),
        ),
        (
            "configs",
            MAX_CONFIG_FACTS,
            Box::new(|n| {
                repeat(
                    n,
                    |i| json!({"id": format!("c{i}"), "class": "unit", "path": format!("/etc/c{i}"), "sha256": hash('a')}),
                )
            }),
        ),
        ("containers", MAX_PACK_CONTAINERS, Box::new(|n| repeat(n, |i| json!({"id": format!("c{i}")})))),
    ];
    for (field, max, make) in pack {
        let mut p = pack_doc();
        p[field] = make(max);
        assert!(PosturePack::parse(&bytes(&p)).is_ok(), "{field}");
        p[field] = make(max + 1);
        assert_eq!(code_of(PosturePack::parse(&bytes(&p))), "posture_pack_cap_exceeded", "{field}");
    }
}

#[test]
fn byte_caps_are_checked_before_anything_is_read() {
    let pad = |doc: &Value, len: usize| {
        let mut b = bytes(doc);
        b.resize(len, b' ');
        b
    };
    assert!(PosturePack::parse(&pad(&pack_doc(), MAX_PACK_BYTES)).is_ok());
    assert_eq!(code_of(PosturePack::parse(&pad(&pack_doc(), MAX_PACK_BYTES + 1))), "body_too_large");
    assert!(HostSnapshot::parse(&pad(&snap_doc(), MAX_PACK_SNAPSHOT_BYTES)).is_ok());
    assert_eq!(code_of(HostSnapshot::parse(&pad(&snap_doc(), MAX_PACK_SNAPSHOT_BYTES + 1))), "body_too_large");
    assert_eq!(code_of(PostureReport::parse(&vec![b' '; MAX_PACK_REPORT_BYTES + 1])), "body_too_large");
}

/// The worst report possible stays within its caps, keeps the worst findings and counts the rest.
#[test]
fn findings_are_capped_most_severe_first_and_counted() {
    let name = |i: usize| format!("c{i:063}");
    let mut s = snap_doc();
    s["listeners"] = repeat(MAX_SNAPSHOT_LISTENERS, |i| json!({"proto": "tcp", "port": i + 1000, "address": "::"}));
    s["containers"] = repeat(MAX_PACK_CONTAINERS, |i| {
        json!({"id": name(i), "privileged": true, "host_network": true, "host_pid": true, "host_ipc": true,
            "mounts": [{"host_path": "/", "writable": true}]})
    });
    let r = evaluate(&pack_doc(), &s);
    assert_eq!(r.findings.len(), MAX_PACK_FINDINGS);
    // 256 undeclared listeners, and six findings for each of the 64 containers.
    assert_eq!(r.findings_omitted, (256 + 64 * 6 - MAX_PACK_FINDINGS) as u64);
    assert!(r.findings.iter().all(|f| f.severity == crate::advisory::Severity::Critical));
    // A section whose findings were all cut still reports its violation.
    assert_eq!(r.sections.listeners, SectionState::Violation);
    assert!(r.findings.iter().all(|f| f.subject.len() <= MAX_PACK_SUBJECT_BYTES));
    assert!(r.to_canonical_json().unwrap().len() <= MAX_PACK_REPORT_BYTES);
}

#[test]
fn malformed_packs_are_refused() {
    for (pointer, value) in [
        ("/schema", json!(SNAPSHOT_SCHEMA)),
        ("/pack_id", json!("bad id")),
        ("/host_id", json!("")),
        ("/max_snapshot_age_secs", json!(0)),
        ("/max_snapshot_age_secs", json!(MAX_AGE_CEILING_SECS + 1)),
        ("/listeners/0/port", json!(0)),
        ("/listeners/1/port", json!(22)),
        ("/management_paths/0/path", json!("admin")),
        ("/management_paths/0/port", json!(0)),
        ("/configs/0/path", json!("/etc/../etc/x")),
        ("/configs/0/sha256", json!(hash('A'))),
        ("/configs/1/path", json!("/etc/ssh//sshd_config")),
        ("/configs/1/id", json!("sshd")),
        ("/containers/0/id", json!("a/b/../c d")),
        ("/backup/max_age_secs", json!(0)),
    ] {
        let mut p = pack_doc();
        *p.pointer_mut(pointer).unwrap() = value;
        assert_eq!(code_of(PosturePack::parse(&bytes(&p))), "bad_posture_pack", "{pointer}");
    }
    // Each section is the owner's statement: leaving one out is not the same as "none".
    for field in ["listeners", "configs", "containers"] {
        let mut p = pack_doc();
        p.as_object_mut().unwrap().remove(field);
        assert_eq!(code_of(PosturePack::parse(&bytes(&p))), "invalid_schema", "{field}");
    }
    assert_eq!(code_of(PosturePack::parse(br#"{"schema":"a","schema":"b"}"#)), "duplicate_json_key");
}

// ----- canonical report -----

fn busy_report() -> PostureReport {
    let mut s = snap_doc();
    s["listeners"] =
        json!([{"proto": "tcp", "port": 22, "address": "0.0.0.0"}, {"proto": "udp", "port": 99, "address": "::1"}]);
    s["backup"] = json!({"state": "unknown"});
    evaluate(&pack_doc(), &s)
}

#[test]
fn canonical_json_is_exact_and_deterministic() {
    let want = format!(
        concat!(
            r#"{{"authority":"none","evaluated_at":{now},"evidence":"fresh","findings":["#,
            r#"{{"code":"unexpected_bind","severity":"high","state":"violation","subject":"tcp/22:wildcard"}},"#,
            r#"{{"code":"exposed_management_port","severity":"high","state":"violation","subject":"tcp/22:wildcard"}},"#,
            r#"{{"code":"undeclared_listener","severity":"medium","state":"violation","subject":"udp/99:loopback"}},"#,
            r#"{{"code":"backup_verification_unknown","severity":"medium","state":"unknown","subject":"backup"}}],"#,
            r#""findings_omitted":0,"host_id":"host-a","outcome":"violation","pack_expires_at":{pack},"pack_id":"pack-1","#,
            r#""schema":"spudguard.posture-pack.v1","sections":{{"backup":"unknown","configs":"pass","containers":"pass","#,
            r#""listeners":"violation","management_paths":"pass"}},"snapshot_expires_at":{snap},"snapshot_retrieved_at":{at}}}"#
        ),
        now = NOW,
        pack = NOW + 100 * DAY,
        snap = NOW + 10 * DAY,
        at = NOW - 600,
    );
    for _ in 0..8 {
        assert_eq!(String::from_utf8(busy_report().to_canonical_json().unwrap()).unwrap(), want);
    }
}

#[test]
fn altered_reports_are_refused() {
    let good: Value = serde_json::from_slice(&busy_report().to_canonical_json().unwrap()).unwrap();
    let canonical = |v: &Value| spud_proto::canonical::to_vec_serialize(v).unwrap();
    assert!(PostureReport::parse(&canonical(&good)).is_ok());
    assert_eq!(code_of(PostureReport::parse(&serde_json::to_vec_pretty(&good).unwrap())), "bad_posture_pack_report");
    for (pointer, value) in [
        ("/authority", json!("block")),
        ("/schema", json!(PACK_SCHEMA)),
        ("/outcome", json!("pass")),
        ("/outcome", json!("unknown")),
        ("/evidence", json!("stale")),
        ("/sections/listeners", json!("pass")),
        ("/sections/backup", json!("not_declared")),
        ("/sections/backup", json!("pass")),
        ("/findings/0/severity", json!("low")),
        ("/findings/0/state", json!("unknown")),
        ("/findings/0/subject", json!("free text")),
        ("/findings/0/subject", json!("a".repeat(MAX_PACK_SUBJECT_BYTES + 1))),
        ("/findings/1/code", json!("config_drift")),
        ("/findings", json!([])),
        ("/findings_omitted", json!(1)),
        ("/host_id", json!("free text")),
    ] {
        let mut v = good.clone();
        *v.pointer_mut(pointer).unwrap() = value;
        assert_eq!(code_of(PostureReport::parse(&canonical(&v))), "bad_posture_pack_report", "{pointer}");
    }
    let mut v = good.clone();
    v["findings"].as_array_mut().unwrap().reverse();
    assert_eq!(code_of(PostureReport::parse(&canonical(&v))), "bad_posture_pack_report");
    let mut v = good.clone();
    v["action"] = json!("restart");
    assert_eq!(code_of(PostureReport::parse(&canonical(&v))), "invalid_schema");
}

proptest! {
    #[test]
    fn prop_parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = PosturePack::parse(&data);
        let _ = HostSnapshot::parse(&data);
        let _ = PostureReport::parse(&data);
    }

    /// Whatever the binds and times, the report round-trips, and only a fresh comparison with no
    /// findings is a pass.
    #[test]
    fn prop_reports_round_trip(
        ports in proptest::collection::vec((1u16.., 0usize..5), 0..40),
        age in -300i64..4 * DAY,
        privileged in proptest::option::of(any::<bool>()),
        complete in any::<bool>(),
    ) {
        let addresses = ["127.0.0.1", "0.0.0.0", "fd00::1", "192.0.2.1", "2001:db8::1"];
        let mut s = snap_doc();
        s["listeners"] = ports.iter().map(|(p, a)| json!({"proto": "tcp", "port": p, "address": addresses[*a]})).collect();
        s["listeners_complete"] = json!(complete);
        s["containers"] = json!([container("c", json!({"privileged": privileged}))]);
        let r = evaluate_at(&pack_doc(), &s, NOW - 600 + age).unwrap();
        if r.outcome == Outcome::Pass {
            prop_assert!(r.findings.is_empty() && r.evidence == EvidenceState::Fresh);
            prop_assert!(complete && ports.iter().all(|(p, _)| matches!(p, 22 | 443 | 5000)) && privileged == Some(false));
        }
    }

    /// Any text after a credential marker is refused, and none of it comes back.
    #[test]
    fn prop_refusals_never_echo(tail in "[a-z]{12,40}") {
        for s in [format!("Bearer {tail}"), format!("/x?token={tail}"), format!("KEY={tail}")] {
            let mut d = snap_doc();
            d["host_id"] = json!(s);
            let e = HostSnapshot::parse(&bytes(&d)).unwrap_err();
            prop_assert!(matches!(e, IntelError::SecretBearing(_)));
            let shown = format!("{e} {e:?}");
            prop_assert!(!shown.contains(&tail));
        }
    }
}
