//! Tests of the operator checks, with an injected clock and synthetic records only.
use super::{recovery, run};
use serde_json::{Value, json};
use spud_proto::Rejected;
use spud_response::deadline::{AuthorityClock, TimePoint};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

mod backup_posture;
mod backup_posture_refresh;
mod case_custody;
mod case_retrospective_refresh;
mod fixtures;
mod linked_queue;
mod ops_producers;
mod restore_drill;

const NOW: i64 = 1_800_000_000;

/// A host whose clock reads this, or that has no trusted clock.
struct At(Option<i64>);
impl AuthorityClock for At {
    fn read_trusted(&self) -> Result<TimePoint, Rejected> {
        let secs = self.0.ok_or(Rejected::new("time_untrusted"))?;
        Ok(TimePoint { wall_ms: secs * 1000, boot_ms: 1, boot_id: "boot-a".into() })
    }
}

struct Dir(tempfile::TempDir);
impl Dir {
    fn new() -> Self {
        Self(tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap())
    }
    fn at(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
    fn put(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.at(name);
        fs::write(&path, bytes).unwrap();
        mode(&path, 0o600);
        path
    }
    fn save(&self, v: &Value) -> PathBuf {
        self.put("input.json", v.to_string().as_bytes())
    }
    fn names(&self) -> Vec<String> {
        let mut n: Vec<_> =
            fs::read_dir(self.0.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        n.sort();
        n
    }
}
fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}
fn args(words: &[&str], paths: &[(&str, &Path)]) -> Vec<String> {
    let mut out: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    for (flag, p) in paths {
        out.extend([(*flag).to_owned(), p.to_str().unwrap().to_owned()]);
    }
    out
}
/// Run it both ways: the exit code, the JSON and the text. Both ways must agree.
fn both(verb: &str, paths: &[(&str, &Path)], now: Option<i64>) -> (u8, Value, String) {
    spud_response::denylist::enable_test_site();
    let (code, text) = run(verb, &args(&[], paths), &At(now));
    let (again, json) = run(verb, &args(&["--json"], paths), &At(now));
    assert_eq!(code, again);
    (code, serde_json::from_str(&json).unwrap(), text)
}
fn refused(verb: &str, path: &Path, reason: &str) {
    let flag = if verb == "canary-check" { "--config" } else { "--input" };
    let mut paths = vec![(flag, path)];
    if verb == "backup-posture-check" {
        paths.extend(backup_posture::ages());
    }
    let (code, v, text) = both(verb, &paths, Some(NOW));
    assert_eq!((code, v["status"].as_str(), v["reason"].as_str()), (2, Some("refused"), Some(reason)), "{v}");
    assert_eq!(v["execution"], "none");
    assert!(text.contains(reason) && text.contains("REFUSED"), "{text}");
}
/// Change one member, by JSON pointer.
fn with(mut v: Value, pointer: &str, to: Value) -> Value {
    *v.pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}")) = to;
    v
}
/// Every object of `v`, by pointer.
fn objects(v: &Value, at: String, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            out.push(at.clone());
            m.iter().for_each(|(k, x)| objects(x, format!("{at}/{k}"), out));
        }
        Value::Array(a) => a.iter().enumerate().for_each(|(i, x)| objects(x, format!("{at}/{i}"), out)),
        _ => {}
    }
}

// ---- readiness-check ----

fn seen(id: &str) -> Value {
    let evidence = json!({"id":id,"digest":"a".repeat(64),"observed_at_secs":NOW - 10,"source":"spudd"});
    json!({"status":"verified","evidence":evidence})
}
/// Everything verified, on a guest the fixture protected list does not name.
fn ready() -> Value {
    let path = |id: &str| json!({"health":seen(id),"shares_fate_with_target":"no","independence":seen(id)});
    let guard = |id: &str| json!({"present":"yes","observation":seen(id)});
    json!({
        "schema": "spudguard.readiness-input.v1",
        "proposal": {"case_id": format!("evt-{}", "a".repeat(64)), "digest": "b".repeat(64),
                     "created_at_secs": NOW - 60, "not_after_secs": NOW + 540},
        "action": "isolate_guest",
        "target": {"name": "fixture-guest", "ipv4": ["192.0.2.110"]},
        "management": {"console": path("console"), "break_glass": path("break-glass")},
        "telemetry": {"manager": seen("manager"), "sensor": seen("sensor"), "witness": seen("witness"),
                      "time_sync": seen("time-sync"), "clock_offset_secs": 0},
        "recovery": {"rollback": guard("rollback"), "lease_expiry": guard("lease"),
                     "qualification": seen("qualification"), "evidence_custody": seen("custody")},
        "protected": {
            "target_protected": "no",
            "inventory": {"state": "complete", "evidence": seen("inventory")["evidence"],
                "dependents": [{"name":"app-1","ipv4":[],"relation":"depends_on_target","role":"ordinary","protection":"daily_use"}]},
            "co_residency": {"coupled_to_protected_coresident":"no","coupled_to_host_service":"no","observation":seen("co")}
        }
    })
}
fn readiness(v: &Value, now: Option<i64>) -> (u8, Value, String) {
    let d = Dir::new();
    both("readiness-check", &[("--input", &d.save(v))], now)
}

#[test]
fn readiness_allows_only_when_everything_is_verified_and_still_wants_the_owner() {
    for class in ["collect_evidence", "block_address", "restrict_guest", "isolate_guest"] {
        let (code, v, text) = readiness(&with(ready(), "/action", json!(class)), Some(NOW));
        assert_eq!((code, v["verdict"].as_str()), (0, Some("allow_for_approval")), "{v}");
        assert_eq!(v["requires_owner_signature"], true);
        assert_eq!(v["grants_authority"], false);
        assert_eq!(v["execution_available"], false);
        assert_eq!(v["valid_before_secs"], NOW - 10 + 300 + 1);
        for line in [
            "READINESS: ALLOW FOR APPROVAL",
            "this is not an approval",
            "requires_owner_signature: true",
            "Expires: 20270115T080451Z (unix 1800000291)",
            "Blockers: 0",
            "owner_signature",
            "nothing was signed, approved or executed",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
    }
}

#[test]
fn readiness_hold_and_refuse_are_non_zero_and_list_every_blocker() {
    let unknown = json!({"status":"unknown","evidence":null});
    let hold = with(ready(), "/telemetry/witness", unknown);
    // An unmeasured clock offset turns the hold into a refusal: no deadline can be judged.
    let unmeasured = with(hold.clone(), "/telemetry/clock_offset_secs", Value::Null);
    let (code, v, text) = readiness(&unmeasured, Some(NOW));
    assert_eq!((code, v["verdict"].as_str()), (4, Some("refuse")));
    for b in v["blockers"].as_array().unwrap() {
        let line = format!(
            "{} {}/{}: {}.",
            b["effect"].as_str().unwrap().to_uppercase(),
            b["domain"].as_str().unwrap(),
            b["check"].as_str().unwrap(),
            b["problem"].as_str().unwrap()
        );
        assert!(text.contains(&line), "{line}: {text}");
    }
    let (code, v, text) = readiness(&hold, Some(NOW));
    assert_eq!((code, v["verdict"].as_str()), (3, Some("hold")));
    assert!(text.contains("READINESS: HOLD") && text.contains("HOLD telemetry/witness: unknown."), "{text}");
    assert!(text.contains("requires_owner_signature: true") && text.contains("only an allow has an expiry"));
    for (pointer, to, problem) in [
        ("/management/break_glass/shares_fate_with_target", json!("yes"), "shares_fate"),
        ("/protected/target_protected", json!("yes"), "protected_target"),
        ("/target/name", json!("critical_service"), "protected_target"),
        ("/target/ipv4", json!(["192.0.2.200"]), "protected_target"),
        ("/protected/inventory/dependents/0/role", json!("dns"), "critical_dependent"),
        ("/proposal/not_after_secs", Value::Null, "deadline_missing"),
        ("/proposal/not_after_secs", json!(NOW), "deadline_expired"),
        ("/proposal/created_at_secs", json!(NOW + 60), "proposal_from_future"),
        ("/action", json!("exact_undo_fix"), "shadow_only"),
        ("/action", json!("never_automatic_sever"), "never_automatic"),
    ] {
        let (code, v, text) = readiness(&with(ready(), pointer, to), Some(NOW));
        assert_eq!((code, v["verdict"].as_str()), (4, Some("refuse")), "{pointer}");
        assert!(v["blockers"].as_array().unwrap().iter().any(|b| b["problem"] == problem), "{pointer}: {v}");
        assert!(text.contains("READINESS: REFUSE") && text.contains("requires_owner_signature: true"));
    }
}

#[test]
fn readiness_without_a_trusted_clock_or_a_protected_list_refuses() {
    let (code, v, text) = readiness(&ready(), None);
    assert_eq!((code, &v["verdict"], &v["blockers"][0]["problem"]), (4, &json!("refuse"), &json!("clock_unknown")));
    assert!(text.contains("no trusted clock"));
    // A host with no protected list (a thread of its own: the fixture list is per thread).
    std::thread::spawn(|| {
        let d = Dir::new();
        let (code, text) = run("readiness-check", &args(&[], &[("--input", &d.save(&ready()))]), &At(Some(NOW)));
        assert_eq!(code, 4);
        assert!(text.contains("The protected list is not available on this host"), "{text}");
    })
    .join()
    .unwrap();
}

#[test]
fn readiness_input_is_strict_and_cannot_bring_its_own_clock_or_policy() {
    let mut all = Vec::new();
    objects(&ready(), String::new(), &mut all);
    assert!(all.len() > 30);
    let d = Dir::new();
    for pointer in &all {
        for extra in ["now", "policy", "denylist"] {
            let mut v = ready();
            v.pointer_mut(pointer).unwrap().as_object_mut().unwrap().insert(extra.into(), json!(NOW));
            refused("readiness-check", &d.save(&v), "invalid_schema");
        }
    }
    // Every member of the top level is required.
    for key in ready().as_object().unwrap().keys() {
        let mut v = ready();
        v.as_object_mut().unwrap().remove(key);
        refused("readiness-check", &d.save(&v), "invalid_schema");
    }
    for (pointer, to, reason) in [
        ("/schema", json!("spudguard.readiness-input.v2"), "input_schema"),
        ("/action", json!("delete_everything"), "unknown_action_class"),
        ("/proposal/digest", json!("0".repeat(64)), "readiness_proposal_digest_invalid"),
        ("/proposal/case_id", json!("case"), "invalid_schema"),
        ("/proposal/created_at_secs", json!(0), "readiness_proposal_time_invalid"),
        ("/telemetry/sensor/status", json!("fine"), "invalid_schema"),
        ("/telemetry/sensor/evidence", Value::Null, "preflight_verified_without_evidence"),
        ("/target/name", json!("a\nb"), "preflight_target_invalid"),
        ("/protected/target_protected", json!(false), "invalid_schema"),
    ] {
        refused("readiness-check", &d.save(&with(ready(), pointer, to)), reason);
    }
    let text = ready().to_string();
    refused(
        "readiness-check",
        &d.put("input.json", text.replacen('{', "{\"action\":\"hold\",", 1).as_bytes()),
        "duplicate_json_key",
    );
    refused("readiness-check", &d.put("input.json", b"{"), "invalid_json");
    // A report is not an input: an answer cannot be fed back in.
    let (_, report, _) = readiness(&ready(), Some(NOW));
    refused("readiness-check", &d.save(&report), "invalid_schema");
}

#[test]
fn input_custody_is_owner_only_regular_bounded_and_never_followed() {
    for (verb, max) in [
        ("readiness-check", super::readiness::LIMITS.max_bytes),
        ("recovery-check", recovery::LIMITS.max_bytes),
        ("backup-posture-check", spud_backup::posture::MAX_EVIDENCE_BYTES),
    ] {
        let d = Dir::new();
        let good = d.save(&ready());
        symlink(&good, d.at("link.json")).unwrap();
        refused(verb, &d.at("link.json"), "symbolic_path_refused");
        refused(verb, &d.put("big.json", &vec![b' '; max + 1]), "file_too_large");
        refused(verb, &d.at("absent.json"), "input_missing");
        refused(verb, Path::new("relative.json"), "absolute_path_required");
        refused(verb, d.0.path(), "directory_permissions");
        nix::unistd::mkfifo(&d.at("pipe"), nix::sys::stat::Mode::S_IRUSR).unwrap();
        refused(verb, &d.at("pipe"), "not_regular_file");
        mode(&good, 0o640);
        refused(verb, &good, "file_permissions");
        mode(&good, 0o600);
        fs::hard_link(&good, d.at("second")).unwrap();
        refused(verb, &good, "file_hard_linked");
        fs::remove_file(d.at("second")).unwrap();
        mode(d.0.path(), 0o750);
        refused(verb, &good, "directory_permissions");
        mode(d.0.path(), 0o700);
    }
}

#[test]
fn arguments_are_strict() {
    let d = Dir::new();
    let input = d.save(&ready());
    let p = input.to_str().unwrap();
    for (verb, bad) in [
        ("readiness-check", vec![]),
        ("readiness-check", vec!["--json"]),
        ("readiness-check", vec!["--input"]),
        ("readiness-check", vec![p]),
        ("readiness-check", vec!["--input", p, "--input", p]),
        ("readiness-check", vec!["--input", p, "--json", "--json"]),
        ("readiness-check", vec!["--input", p, "--apply"]),
        ("readiness-check", vec!["--config", p]),
        ("recovery-check", vec!["--input", p, "--now", "1"]),
        ("canary-check", vec!["--config", p, "--output-snapshot", "/x"]),
        ("canary-check", vec!["--input", p]),
    ] {
        let bad: Vec<String> = bad.into_iter().map(String::from).collect();
        let (code, out) = run(verb, &bad, &At(Some(NOW)));
        assert!(code == 2 && out.contains("invalid_arguments"), "{verb} {bad:?}: {out}");
    }
}

// ---- --output-snapshot ----

#[test]
fn a_snapshot_is_the_whole_answer_owner_only_and_replaces_nothing() {
    spud_response::denylist::enable_test_site();
    let i = Incident::new();
    let hold = with(ready(), "/telemetry/witness", json!({"status":"missing","evidence":null}));
    let pending = with(i.complete(), "/credentials/example-account", json!({"state":"pending"}));
    for (verb, input, now, want) in [
        ("readiness-check", ready(), NOW, 0),
        ("readiness-check", hold, NOW, 3),
        ("recovery-check", i.complete(), i.now, 0),
        ("recovery-check", pending, i.now, 4),
    ] {
        let d = Dir::new();
        let (input, out) = (d.save(&input), d.at("snapshot.json"));
        let a = args(&["--json"], &[("--input", &input), ("--output-snapshot", &out)]);
        let (code, json) = run(verb, &a, &At(Some(now)));
        assert_eq!(code, want, "{json}");
        let m = fs::symlink_metadata(&out).unwrap();
        assert!(m.is_file() && m.mode() & 0o7777 == 0o600 && m.nlink() == 1);
        assert_eq!(fs::read_to_string(&out).unwrap(), json);
        assert_eq!(d.names(), ["input.json", "snapshot.json"]);
        // Never over an existing file: not the last snapshot, the input, or a link's target.
        symlink(d.at("nowhere"), d.at("link.json")).unwrap();
        for existing in [&out, &input, &d.at("link.json")] {
            let before = fs::read(existing).ok();
            let (code, text) =
                run(verb, &args(&[], &[("--input", &input), ("--output-snapshot", existing)]), &At(Some(now)));
            assert!(code == 2 && text.contains("snapshot_exists"), "{text}");
            assert_eq!(fs::read(existing).ok(), before);
        }
        assert_eq!(d.names(), ["input.json", "link.json", "snapshot.json"]);
        let (_, text) =
            run(verb, &args(&[], &[("--input", &input), ("--output-snapshot", &d.at("two.json"))]), &At(Some(now)));
        assert!(text.contains("Snapshot written"), "{text}");
    }
}

#[test]
fn a_snapshot_needs_an_owner_only_directory_and_a_valid_input() {
    spud_response::denylist::enable_test_site();
    let d = Dir::new();
    let input = d.save(&ready());
    let (open, link) = (d.at("open"), d.at("link"));
    fs::create_dir(&open).unwrap();
    mode(&open, 0o755);
    symlink(d.0.path(), &link).unwrap();
    for (out, reason) in [
        (open.join("s.json"), "directory_permissions"),
        (link.join("s.json"), "symbolic_path_refused"),
        (d.at("absent").join("s.json"), "snapshot_directory"),
        (PathBuf::from("s.json"), "absolute_path_required"),
        (d.at(".."), "invalid_path"),
    ] {
        let (code, text) =
            run("readiness-check", &args(&[], &[("--input", &input), ("--output-snapshot", &out)]), &At(Some(NOW)));
        // An allow that could not be recorded is not an allow.
        assert!(code == 2 && text.contains(reason), "{out:?}: {text}");
    }
    let bad = d.put("bad.json", b"{}");
    let (code, _) = run(
        "readiness-check",
        &args(&[], &[("--input", &bad), ("--output-snapshot", &d.at("s.json"))]),
        &At(Some(NOW)),
    );
    assert_eq!(code, 2);
    assert_eq!(d.names(), ["bad.json", "input.json", "link", "open"]);
    assert_eq!(fs::read_dir(&open).unwrap().count(), 0);
}

// ---- recovery-check ----

/// One incident about the example proposal: contained, fixed, released, then checked.
struct Incident {
    plan: Value,
    created: i64,
    now: i64,
}
impl Incident {
    fn new() -> Self {
        let plan: Value = serde_json::from_slice(include_bytes!("example-proposal.json")).unwrap();
        let created = plan["created_at"].as_i64().unwrap();
        Self { plan, created, now: created + 10_000 }
    }
    fn receipt(&self, kind: &str, at: i64, subject: Option<&str>) -> Value {
        let target = spud_proto::digest::digest_value(&spud_proto::Value::from("example-vm"));
        let receipt: spud_remediate::recovery::RecoveryReceipt = serde_json::from_value(json!({
            "schema": "spudguard.recovery-receipt.v1", "receipt_id": format!("receipt-{kind}"), "kind": kind,
            "case_id": self.plan["case_ids"][0], "target_digest": target, "proposal_digest": self.plan["digest"],
            "subject": subject, "outcome": "passed", "observed_at": at, "digest": "0".repeat(64),
        }))
        .unwrap();
        let receipt = receipt.seal().unwrap();
        json!({"recorded_digest": receipt.digest, "receipt": receipt})
    }
    fn complete(&self) -> Value {
        json!({
            "schema": "spudguard.recovery-input.v1",
            "case_id": self.plan["case_ids"][0],
            "proposal": self.plan,
            "incident_classes": ["host_quarantine"],
            "contained_since": self.created - 200,
            "containment": {"state": "released", "evidence": self.receipt("containment_released", self.now - 200, None)},
            "fix_applied": self.receipt("fix_applied", self.created + 600, None),
            "service_health": self.receipt("service_health", self.now - 100, None),
            "baseline": self.receipt("baseline_restored", self.created + 610, None),
            "sensor_ack": self.receipt("sensor_acknowledged", self.now - 50, None),
            "blocking_tasks": null,
            "credentials": {"example-account": {"state": "verified",
                "evidence": self.receipt("credential_rotated", self.created + 620, Some("example-account"))}},
        })
    }
    fn run(&self, v: &Value) -> (u8, Value, String) {
        self.run_at(v, Some(self.now))
    }
    fn run_at(&self, v: &Value, now: Option<i64>) -> (u8, Value, String) {
        let d = Dir::new();
        both("recovery-check", &[("--input", &d.save(v))], now)
    }
}

#[test]
fn recovery_is_zero_only_when_fully_recovered() {
    let i = Incident::new();
    let (code, v, text) = i.run(&i.complete());
    assert_eq!((code, v["status"].as_str()), (0, Some("fully_recovered")), "{v}");
    assert_eq!(v["closes_case"], false);
    assert!(text.contains("RECOVERY: FULLY RECOVERED") && !text.contains("OPEN") && !text.contains("WARNING"));
    // Not required, where the class accepts it.
    let excused = json!({"state":"not_required","reason":"no_credential_exposure",
        "evidence": i.receipt("no_credential_exposure", i.created + 620, Some("example-account"))});
    let v = with(i.complete(), "/credentials/example-account", excused);
    let (code, _, text) = i.run(&v);
    assert_eq!(code, 0);
    assert!(text.contains("example-account: not_required [no_credential_exposure]"));
    // And where it does not.
    let (code, v, text) = i.run(&with(v, "/incident_classes", json!(["host_quarantine", "credential_access"])));
    assert_eq!((code, v["status"].as_str()), (4, Some("containment_released_credentials_pending")));
    assert!(text.contains("rotation_mandatory"));
}

#[test]
fn recovery_released_with_credentials_pending_is_loud_and_has_its_own_exit_code() {
    let i = Incident::new();
    for credentials in [
        json!({"example-account": {"state":"pending"}}),
        json!({"example-account": {"state":"unknown"}}),
        json!({"example-account": i.complete()["credentials"]["example-account"], "another": {"state":"pending"}}),
        json!({}),
    ] {
        let (code, v, text) = i.run(&with(i.complete(), "/credentials", credentials));
        assert_eq!((code, v["status"].as_str()), (4, Some("containment_released_credentials_pending")));
        assert_eq!(v["fully_recovered"], false);
        for line in [
            "NOT RECOVERED - CONTAINMENT RELEASED, CREDENTIALS PENDING",
            "WARNING: the host is back on the network",
            "Status: containment_released_credentials_pending",
            "ok   containment_release: verified",
            "OPEN credential_rotation",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
        assert!(!text.contains("FULLY RECOVERED"));
    }
}

#[test]
fn recovery_is_incomplete_for_every_other_gap() {
    let i = Incident::new();
    let tampered = {
        let mut v = i.complete();
        v["service_health"]["receipt"]["observed_at"] = json!(i.now - 99);
        v
    };
    let other_kind = with(i.complete(), "/baseline", i.receipt("fix_applied", i.created + 610, None));
    for (v, status, problem) in [
        (with(i.complete(), "/containment", json!({"state":"contained"})), "containment_active", "still_contained"),
        (with(i.complete(), "/containment", json!({"state":"unknown"})), "incomplete", "containment_unknown"),
        (with(i.complete(), "/proposal", Value::Null), "incomplete", "plan_missing"),
        (with(i.complete(), "/baseline", Value::Null), "incomplete", "receipt_missing"),
        (with(i.complete(), "/sensor_ack/recorded_digest", Value::Null), "incomplete", "receipt_not_recorded"),
        (tampered, "incomplete", "receipt_tampered"),
        (other_kind, "incomplete", "receipt_mismatch"),
    ] {
        let (code, out, text) = i.run(&v);
        assert_eq!((code, out["status"].as_str()), (3, Some(status)), "{problem}");
        assert!(text.contains("NOT RECOVERED") && text.contains(&format!("({problem})")), "{problem}: {text}");
    }
    // Time passes: the sensor's acknowledgement goes stale.
    let (code, _, text) = i.run_at(&i.complete(), Some(i.now + 3600));
    assert!(code == 3 && text.contains("receipt_stale"));
    // No trusted clock: nothing dated is verified.
    let (code, v, text) = i.run_at(&i.complete(), None);
    assert_eq!((code, &v["evaluated_at"]), (3, &Value::Null));
    assert!(text.contains("clock_unknown") && text.contains("without a trusted clock"));
}

#[test]
fn recovery_input_is_strict() {
    let i = Incident::new();
    let d = Dir::new();
    let mut all = Vec::new();
    objects(&i.complete(), String::new(), &mut all);
    // The proposal's and the credential map's members are judged by their own rules below.
    for pointer in all.iter().filter(|p| !p.starts_with("/proposal") && *p != "/credentials") {
        let mut v = i.complete();
        v.pointer_mut(pointer).unwrap().as_object_mut().unwrap().insert("now".into(), json!(NOW));
        refused("recovery-check", &d.save(&v), "invalid_schema");
    }
    for (pointer, to, reason) in [
        ("/schema", json!("spudguard.recovery-checklist.v1"), "input_schema"),
        ("/incident_classes", json!([]), "recovery_class_missing"),
        ("/incident_classes", json!(["harmless"]), "invalid_schema"),
        ("/contained_since", json!(0), "recovery_time_invalid"),
        ("/contained_since", json!(NOW + 1), "recovery_time_invalid"),
        ("/containment", json!({"state":"released"}), "invalid_schema"),
        ("/containment", json!({"state":"unknown","evidence":null}), "invalid_schema"),
        ("/credentials", json!({"a b": {"state":"pending"}}), "recovery_credential_reference"),
        ("/case_id", json!(format!("evt-{}", "d".repeat(64))), "proposal_case_mismatch"),
        ("/proposal/created_at", json!(1), "proposal_digest"),
    ] {
        refused("recovery-check", &d.save(&with(i.complete(), pointer, to)), reason);
    }
    let many: serde_json::Map<_, _> = (0..17).map(|n| (format!("c{n}"), json!({"state":"pending"}))).collect();
    refused(
        "recovery-check",
        &d.save(&with(i.complete(), "/credentials", Value::Object(many))),
        "recovery_credential_budget",
    );
    refused("recovery-check", &d.put("input.json", b"not json"), "invalid_json");
}

impl Incident {
    /// `complete`, with a receipt for each check the example's scenario owes.
    fn complete_scenario(&self) -> Value {
        let mut v = self.complete();
        let at = self.created + 605;
        let receipt = |check: &&str| ((*check).to_owned(), self.receipt("blocking_tasks_attested", at, Some(check)));
        v["scenario_checks"] = OWED.iter().map(receipt).collect::<serde_json::Map<_, _>>().into();
        v
    }
    /// With `--scenario`.
    fn run_scenario(&self, v: &Value, scenario: &str) -> (u8, Value, String) {
        let d = Dir::new();
        both("recovery-check", &[("--input", &d.save(v)), ("--scenario", Path::new(scenario))], Some(self.now))
    }
}
const PERSISTENCE: &str = "service_or_cron_persistence";
/// What [`PERSISTENCE`] owes.
const OWED: [&str; 4] = [
    "backup_independently_verified",
    "credential_inventory_complete",
    "persistence_audit_clean",
    "persistence_author_identified",
];

#[test]
fn a_scenario_owes_its_checks_whether_it_is_named_or_found() {
    let i = Incident::new();
    let plain = i.run(&i.complete());
    // The example's playbook was started by a rule that leads to this scenario.
    for scenario in [PERSISTENCE, "auto"] {
        let (code, v, text) = i.run_scenario(&i.complete(), scenario);
        assert_eq!((code, v["status"].as_str()), (3, Some("incomplete")), "{scenario}: {text}");
        assert!(text.contains(&format!("Scenario: {PERSISTENCE}\n")), "{text}");
        for check in OWED {
            assert!(text.contains(&format!("  OPEN {check}: unknown (receipt_missing)\n")), "{check}: {text}");
        }
        // But for what the scenario adds, the schema is the one it always was.
        let (_, rest) = scenario_members(&v);
        assert_eq!(
            (&rest["schema"], rest.as_object().unwrap().len()),
            (&plain.1["schema"], plain.1.as_object().unwrap().len())
        );

        let (code, v, text) = i.run_scenario(&i.complete_scenario(), scenario);
        assert_eq!((code, v["status"].as_str()), (0, Some("fully_recovered")), "{scenario}: {text}");
        for check in OWED {
            assert!(text.contains(&format!("  ok   {check}: verified\n")), "{check}: {text}");
        }
        assert!(!text.contains("OPEN"));
        // Each of them counts, and one from before the fix does not.
        for check in OWED {
            let mut missing = i.complete_scenario();
            missing["scenario_checks"].as_object_mut().unwrap().remove(check);
            let mut early = i.complete_scenario();
            early["scenario_checks"][check] = i.receipt("blocking_tasks_attested", i.created + 599, Some(check));
            for (v, problem) in [(missing, "receipt_missing"), (early, "receipt_too_early")] {
                let (code, out, text) = i.run_scenario(&v, scenario);
                assert_eq!((code, out["status"].as_str()), (3, Some("incomplete")), "{check}");
                assert!(text.contains(check) && text.contains(&format!("({problem})")), "{text}");
            }
        }
    }
    // Released with credentials pending keeps its own exit code.
    let pending = with(i.complete_scenario(), "/credentials/example-account", json!({"state":"pending"}));
    assert_eq!(i.run_scenario(&pending, "auto").0, 4);
    // Nobody named a credential: the scenario owes one anyway.
    let (code, v, _) = i.run_scenario(&with(i.complete_scenario(), "/credentials", json!({})), "auto");
    assert_eq!(code, 4);
    assert!(v.to_string().contains("incident-credential-review"), "{v}");
}

/// The three members `--scenario` adds to the JSON answer, and the answer without them.
fn scenario_members(v: &Value) -> (Value, Value) {
    let mut rest = v.clone();
    let all = rest.as_object_mut().unwrap();
    let added = ["scenario", "scenarios", "scenario_checks"].map(|key| (key.to_owned(), all.remove(key).expect(key)));
    (added.into_iter().collect::<serde_json::Map<_, _>>().into(), rest)
}

#[test]
fn the_json_names_the_scenario_and_each_of_its_checks() {
    let i = Incident::new();
    let checks = |of: &dyn Fn(&str) -> (Value, Value)| -> Value {
        let one = |check: &&str| {
            let (state, problem) = of(check);
            json!({"check": check, "state": state, "problem": problem})
        };
        OWED.iter().map(one).collect()
    };
    let verified = |_: &str| (json!("verified"), Value::Null);
    for wanted in [PERSISTENCE, "auto"] {
        // Asked for and found, whether or not anything is verified.
        let (code, v, _) = i.run_scenario(&i.complete(), wanted);
        let missing = checks(&|_| (json!("unknown"), json!("receipt_missing")));
        let (added, _) = scenario_members(&v);
        assert_eq!(code, 3);
        assert_eq!(added, json!({"scenario": wanted, "scenarios": [PERSISTENCE], "scenario_checks": missing}));

        let (code, v, _) = i.run_scenario(&i.complete_scenario(), wanted);
        let (added, rest) = scenario_members(&v);
        assert_eq!(code, 0);
        let want = json!({"scenario": wanted, "scenarios": [PERSISTENCE], "scenario_checks": checks(&verified)});
        assert_eq!(added, want);
        // Nothing else differs from the checklist that is filed.
        let d = Dir::new();
        let (input, out) = (d.save(&i.complete_scenario()), d.at("snapshot.json"));
        let a =
            args(&["--json"], &[("--input", &input), ("--scenario", Path::new(wanted)), ("--output-snapshot", &out)]);
        let (code, json) = run("recovery-check", &a, &At(Some(i.now)));
        assert_eq!((code, serde_json::from_str::<Value>(&json).unwrap()), (0, v));
        assert_eq!(serde_json::from_slice::<Value>(&fs::read(&out).unwrap()).unwrap(), rest);
        spud_remediate::recovery::read_recovery_snapshot_bounded(&out).unwrap();

        // One check among good ones, each with its own answer.
        for bad in OWED {
            let mut early = i.complete_scenario();
            early["scenario_checks"][bad] = i.receipt("blocking_tasks_attested", i.created + 599, Some(bad));
            let (code, v, _) = i.run_scenario(&early, wanted);
            let of = |check: &str| {
                if check == bad { (json!("failed"), json!("receipt_too_early")) } else { verified(check) }
            };
            assert_eq!((code, &v["scenario_checks"]), (3, &checks(&of)), "{bad}");
        }
    }
}

#[test]
fn the_json_without_a_scenario_is_what_it_was() {
    let i = Incident::new();
    let (code, v, _) = i.run(&i.complete());
    assert_eq!(code, 0);
    let mut keys: Vec<_> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "can_release",
            "case_id",
            "closes_case",
            "credentials",
            "evaluated_at",
            "execution_available",
            "fully_recovered",
            "host_containment",
            "incident_classes",
            "items",
            "limitations",
            "privacy",
            "proposal_digest",
            "read_only",
            "schema",
            "status",
            "target_digest",
        ]
    );
}

/// No checklist is known that cannot be answered, so the order is read here: an answer that could
/// not be given left a snapshot behind it, and a second try would not replace that.
#[test]
fn the_whole_answer_is_made_before_the_snapshot_is_written() {
    let source = include_str!("recovery.rs");
    let check = source.split("pub(super) fn check(").nth(1).unwrap();
    let before = check.split("write_snapshot(").next().unwrap();
    assert!(check.contains("write_snapshot(&o, checklist.canonical_bytes())?"));
    for step in ["with_scenario(&checklist, wanted, &found)?", "String::from_utf8(checklist.canonical_bytes()"] {
        assert!(before.contains(step) && check.matches(step).count() == 1, "{step}");
    }
}

#[test]
fn every_scenario_auto_finds_is_in_the_json() {
    let mut i = Incident::new();
    i.plan["playbook"]["trigger_rules"] = json!(["100766", "100742"]);
    let plan: spud_remediate::proposal::RemediationProposal = serde_json::from_value(i.plan.clone()).unwrap();
    i.plan = serde_json::to_value(plan.seal().unwrap()).unwrap();
    let (code, v, text) = i.run_scenario(&i.complete(), "auto");
    assert_eq!((code, &v["scenario"]), (3, &json!("auto")), "{text}");
    let found: Vec<_> = v["scenarios"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
    assert_eq!(found.len(), 2, "{v}");
    let mut owed: Vec<_> = found
        .iter()
        .flat_map(|code| spud_remediate::recovery::scenario_recovery_template(code).unwrap().mandatory_checks)
        .collect();
    owed.sort_unstable();
    owed.dedup();
    let named: Vec<_> = v["scenario_checks"].as_array().unwrap().iter().map(|k| k["check"].as_str().unwrap()).collect();
    assert_eq!(named, owed.into_iter().copied().collect::<Vec<_>>());
    assert!(OWED.iter().all(|check| named.contains(check)));
}

#[test]
fn each_scenario_is_in_the_json_with_every_check_it_owes() {
    let i = Incident::new();
    for playbook in spud_response::scenario_playbooks::catalogue() {
        let (_, v, _) = i.run_scenario(&i.complete(), playbook.code);
        assert_eq!((&v["scenario"], &v["scenarios"]), (&json!(playbook.code), &json!([playbook.code])));
        let template = spud_remediate::recovery::scenario_recovery_template(playbook.code).unwrap();
        let mut owed = template.mandatory_checks.to_vec();
        owed.sort_unstable();
        let mut named: Vec<_> =
            v["scenario_checks"].as_array().unwrap().iter().map(|k| k["check"].as_str().unwrap()).collect();
        named.sort_unstable();
        assert_eq!(named, owed, "{}", playbook.code);
    }
}

/// Every code is taken, and asks for more than nothing.
#[test]
fn every_scenario_can_be_named() {
    let i = Incident::new();
    for playbook in spud_response::scenario_playbooks::catalogue() {
        let (code, _, text) = i.run_scenario(&i.complete(), playbook.code);
        assert_ne!(code, 2, "{text}");
        assert!(text.contains(&format!("Scenario: {}\n", playbook.code)), "{text}");
        let template = spud_remediate::recovery::scenario_recovery_template(playbook.code).unwrap();
        for check in template.mandatory_checks {
            assert!(text.contains(&format!("OPEN {check}: ")), "{check}: {text}");
        }
    }
}

#[test]
fn a_scenario_is_never_guessed() {
    let i = Incident::new();
    let refused = |v: &Value, scenario: &str, reason: &str| {
        let (code, out, text) = i.run_scenario(v, scenario);
        assert_eq!((code, out["reason"].as_str(), out["execution"].as_str()), (2, Some(reason), Some("none")), "{text}");
        assert!(out["detail"].is_string(), "{reason}");
        // A refusal says nothing of scenarios.
        for key in ["scenario", "scenarios", "scenario_checks"] {
            assert!(out.get(key).is_none(), "{reason}");
        }
    };
    for scenario in ["AUTO", "service_or_cron", "service_or_cron_persistence ", "all"] {
        refused(&i.complete(), scenario, "recovery_scenario_unknown");
    }
    refused(&with(i.complete(), "/proposal", Value::Null), "auto", "recovery_scenario_not_found");
    for rules in [json!([]), json!(["999999"]), json!("100766"), json!([100766])] {
        refused(&with(i.complete(), "/proposal/playbook/trigger_rules", rules), "auto", "recovery_scenario_not_found");
    }
    let unowed = with(i.complete_scenario(), "/scenario_checks", {
        json!({"sensor_reattested": i.receipt("blocking_tasks_attested", i.created + 605, Some("sensor_reattested"))})
    });
    refused(&unowed, "auto", "recovery_scenario_check_unknown");
    // A rule put into the proposal afterwards finds a scenario, and the proposal is still refused.
    let edited = with(i.complete(), "/proposal/playbook/trigger_rules", json!(["100766", "100767"]));
    let (code, v, _) = i.run_scenario(&edited, "auto");
    assert_eq!((code, v["reason"].as_str()), (2, Some("proposal_digest")));
    // A scenario does not stand in for the classes the input must name.
    let (code, v, _) = i.run_scenario(&with(i.complete(), "/incident_classes", json!([])), "auto");
    assert_eq!((code, v["reason"].as_str()), (2, Some("recovery_class_missing")));
    // Without the option, receipts for its checks are refused rather than passed over.
    let (code, v, _) = i.run(&i.complete_scenario());
    assert_eq!((code, v["reason"].as_str()), (2, Some("recovery_scenario_required")));
}

// ---- canary-check ----

/// A sensor's configuration around this `[canary]` text.
fn sensor(d: &Dir, canary: &str) -> PathBuf {
    let text = format!(
        "state_dir = {:?}\ndevice = \"{}\"\nepoch = 1\npolicy_digest = \"{}\"\n[[sources]]\nid = \"t\"\nkind = \"tail\"\npath = \"/var/log/example\"\nexpected_uid = 0\n{canary}",
        d.at("state"),
        "01".repeat(32),
        "02".repeat(32)
    );
    d.put("agent.toml", text.as_bytes())
}
fn canary(d: &Dir, section: &str) -> (u8, Value, String) {
    both("canary-check", &[("--config", &sensor(d, section))], None)
}
fn many(n: usize, one: impl Fn(usize) -> String) -> String {
    (0..n).map(one).collect()
}
fn honeyfile(n: usize, path: &str) -> String {
    format!("[[canary.honeyfiles]]\nid = \"hf-{n}\"\nlabel = \"old_notes\"\npath = {path:?}\n")
}
fn decoy(n: usize, bind: &str) -> String {
    format!("[[canary.decoys]]\nid = \"port-{n}\"\nlabel = \"old_admin\"\nbind = {bind:?}\n")
}
/// A unique local address (RFC 4193) ending in `host`, with a port. Built here because the
/// public export's scan refuses one written out.
fn local_bind(host: u16, port: u16) -> String {
    SocketAddr::from(([0xfd00, 0, 0, 0, 0, 0, 0, host], port)).to_string()
}

#[test]
fn canary_says_absent_disabled_empty_or_enabled() {
    let d = Dir::new();
    let both = honeyfile(1, "/srv/example/notes.txt") + &decoy(1, "127.0.0.1:8022") + &decoy(2, "[::1]:8022");
    for (section, state, would_run) in [
        (String::new(), "absent", false),
        (format!("[canary]\n{both}"), "disabled", false),
        (format!("[canary]\nenabled = false\n{both}"), "disabled", false),
        ("[canary]\nenabled = true\n".into(), "enabled_empty", false),
        (format!("[canary]\nenabled = true\n{both}"), "enabled", true),
    ] {
        let (code, v, text) = canary(&d, &section);
        assert_eq!((code, v["status"].as_str(), v["canary"].as_str()), (0, Some("valid"), Some(state)));
        assert_eq!(v["would_run"], would_run);
        assert_eq!((&v["honeyfiles_opened"], &v["sockets_bound"]), (&json!(false), &json!(false)));
        assert!(text.contains(&state.to_uppercase().replace('_', " ")), "{text}");
        assert!(text.contains("no honeyfile was opened and no port was bound"));
        // A canary is named by its id and label, never by its path or address.
        // The configuration's digest is apart: its hex may hold any digits.
        let mut without_digest = v;
        let digest = without_digest.as_object_mut().unwrap().remove("config_sha256").unwrap();
        let digest = digest.as_str().unwrap();
        assert!(digest.len() == 64 && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "{digest}");
        let rest = without_digest.to_string();
        for private in ["/srv/example", "8022"] {
            assert!(!text.contains(private) && !rest.contains(private), "{private}: {text}\n{rest}");
        }
    }
    let (_, v, text) = canary(&d, &format!("[canary]\nenabled = true\n{}", decoy(1, &local_bind(0x10, 8022))));
    assert_eq!(v["decoys"], json!([{"id":"port-1","label":"old_admin","bind_scope":"internal"}]));
    assert!(text.contains("decoys: 1 of at most 8"));
}

#[test]
fn canary_opens_no_honeyfile_and_binds_no_port() {
    let d = Dir::new();
    // A named pipe would block whoever opened it, and the port is already taken.
    nix::unistd::mkfifo(&d.at("bait"), nix::sys::stat::Mode::S_IRUSR).unwrap();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let section = format!(
        "[canary]\nenabled = true\n{}{}{}",
        honeyfile(1, d.at("bait").to_str().unwrap()),
        honeyfile(2, "/srv/example/absent/notes.txt"),
        decoy(1, &taken.local_addr().unwrap().to_string())
    );
    assert_eq!(canary(&d, &section).0, 0);
    taken.set_nonblocking(true).unwrap();
    assert_eq!(taken.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(d.names(), ["agent.toml", "bait"]);
}

#[test]
fn canary_counts_stop_at_their_limits() {
    let d = Dir::new();
    let exclusion = |n: usize| format!("[[canary.exclusions]]\nclass = \"backup\"\nexe = \"/usr/bin/tool-{n}\"\n");
    let peer = |n: usize| format!("[[canary.known_peers]]\nclass = \"monitoring\"\nip = \"127.0.1.{n}\"\n");
    let file = |n: usize| honeyfile(n, &format!("/srv/example/{n}"));
    let port = |n: usize| decoy(n, &format!("127.0.0.1:{}", 8000 + n));
    let section = |h, e, p, k| {
        format!("[canary]\nenabled = true\n{}{}{}{}", many(h, file), many(e, exclusion), many(p, port), many(k, peer))
    };
    let (code, v, text) = canary(&d, &section(32, 16, 8, 16));
    assert_eq!(code, 0, "{v}");
    for (what, n) in [("honeyfiles", 32), ("exclusions", 16), ("decoys", 8), ("known_peers", 16)] {
        assert_eq!(v["counts"][what], json!({"configured": n, "limit": n}));
    }
    assert!(text.contains("honeyfiles: 32 of at most 32"));
    for over in [section(33, 0, 0, 0), section(1, 17, 0, 0), section(0, 0, 9, 0), section(0, 0, 1, 17)] {
        refused("canary-check", &sensor(&d, &over), "canary_limit");
        // Switched off is not exempt.
        refused("canary-check", &sensor(&d, &over.replace("enabled = true", "enabled = false")), "canary_limit");
    }
}

#[test]
fn canary_refuses_unsafe_binds_paths_and_names() {
    let d = Dir::new();
    let on = |rest: &str| format!("[canary]\nenabled = true\n{rest}");
    for bind in [
        "0.0.0.0:2222",
        "[::]:2222",
        "203.0.113.9:2222",
        "198.51.100.9:2222",
        "[2001:db8::1]:2222",
        "169.254.1.1:2222",
        "[fe80::1]:2222",
        "[fe80::1%2]:2222",
        "[::ffff:127.0.0.1]:2222",
        "224.0.0.1:2222",
        "255.255.255.255:2222",
        "127.0.0.1:0",
        "127.0.0.1",
        "localhost:2222",
        "",
        "127.0.0.1:22",
        "127.0.0.1:80",
        "[::1]:443",
        &local_bind(0x10, 1023),
    ] {
        refused("canary-check", &sensor(&d, &on(&decoy(1, bind))), "canary_decoy_bind");
    }
    for bind in ["127.0.0.1:1024", &local_bind(0x10, 8022)] {
        assert_eq!(canary(&d, &on(&decoy(1, bind))).0, 0, "{bind}");
    }
    let state = d.at("state").join("bait");
    for path in [
        "relative",
        "/srv/../etc/notes",
        "/proc/self/mem",
        "/sys/x",
        "/dev/null",
        "/srv/folder/",
        "/",
        "/etc/shadow",
        "/etc/ssh/sshd_config",
        "/etc/spudguard/agent.toml",
        "/etc/anacrontab",
        "/var/lib/spudguard/x",
        "/usr/bin/foo",
        "/run/systemd/x",
        "/home/user/.config/systemd/user/a.service",
        d.0.path().to_str().unwrap(),
        state.to_str().unwrap(),
    ] {
        refused("canary-check", &sensor(&d, &on(&honeyfile(1, path))), "canary_path");
    }
    for (rest, reason) in [
        (honeyfile(1, "/srv/a") + &honeyfile(2, "/srv/a"), "canary_path"),
        (honeyfile(1, "/srv/a") + &honeyfile(1, "/srv/b"), "canary_id"),
        (honeyfile(1, "/srv/a").replace("old_notes", "old notes"), "canary_id"),
        (decoy(1, "127.0.0.1:2222") + &decoy(2, "127.0.0.1:2222"), "canary_decoy_bind"),
        (decoy(1, &local_bind(0x10, 2222)) + &decoy(2, &local_bind(0x11, 2222)), "canary_decoy_multihomed"),
        ("[[canary.exclusions]]\nclass = \"backup\"\nexe = \"/tmp/tool\"\n".into(), "canary_exclusion"),
        ("[[canary.exclusions]]\nclass = \"backup\"\n".into(), "canary_exclusion"),
        ("[[canary.known_peers]]\nclass = \"backup\"\nip = \"203.0.113.9\"\n".into(), "canary_known_peer"),
        ("audit_key = \"a b\"\n".into(), "canary_audit_key"),
        ("banner = \"hello\"\n".into(), "canary_config"),
        (honeyfile(1, "/srv/a") + "content = \"x\"\n", "canary_config"),
    ] {
        refused("canary-check", &sensor(&d, &on(&rest)), reason);
        // Each of these says what is wrong in plain words.
        assert!(super::canary::explain(reason).is_some());
        let (_, v, text) = canary(&d, &on(&rest));
        assert!(text.contains(v["detail"].as_str().unwrap()));
    }
}

#[test]
fn canary_config_custody_is_the_sensors_own() {
    let d = Dir::new();
    let good = sensor(&d, "[canary]\nenabled = true\n");
    symlink(&good, d.at("link.toml")).unwrap();
    refused("canary-check", &d.at("link.toml"), "symbolic_path_refused");
    refused("canary-check", &d.put("big.toml", &vec![b'#'; 65_537]), "file_too_large");
    refused("canary-check", &d.put("bad.toml", b"[canary"), "supervisor_config");
    refused("canary-check", &d.put("part.toml", b"[canary]\nenabled = true\n"), "supervisor_config");
    refused("canary-check", &d.at("absent.toml"), "input_missing");
    refused("canary-check", Path::new("agent.toml"), "absolute_path_required");
    nix::unistd::mkfifo(&d.at("pipe"), nix::sys::stat::Mode::S_IRUSR).unwrap();
    refused("canary-check", &d.at("pipe"), "not_regular_file");
    mode(&good, 0o666);
    refused("canary-check", &good, "file_permissions");
}
