//! Tests of the release and recovery compatibility report.

use super::*;
use serde_json::{Value, json};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

/// A manager upgrade with nothing hazardous: same rules, same schema, pinned rollback, coupled.
fn clean() -> Value {
    json!({
        "schema": COMPAT_SCHEMA,
        "generated_at_unix": 1_765_000_000u64,
        "role": "manager",
        "current": {"version": "rel-1", "binary_sha256": A, "config_sha256": C, "schema_version": 3},
        "target": {"version": "rel-2", "binary_sha256": B, "config_sha256": C, "schema_version": 3},
        "rollback": {"binary_sha256": A, "image_pin": "rel-1", "checkpoint_rules": 7, "schema_version": 3},
        "state": [
            {"name": "shadow-queue.sqlite", "required": true, "present": true, "sha256": C, "backup_sha256": D},
            {"name": "models.toml", "required": true, "present": true}
        ],
        "checkpoint": {"state_rules": 7, "target_reader_rules": 7},
        "coupling": {"peer_role": "gateway", "peer_version": "rel-2", "same_version_required": true}
    })
}

/// `v` with the member at `pointer` set (added when its parent object lacks it).
fn with(mut v: Value, pointer: &str, new: Value) -> Value {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    match v.pointer_mut(parent).unwrap() {
        Value::Object(o) => {
            o.insert(key.to_owned(), new);
        }
        other => *other.get_mut(key.parse::<usize>().unwrap()).unwrap() = new,
    }
    v
}

fn report(v: &Value) -> Report {
    check(&manifest_from_value(v).unwrap())
}

fn kinds(r: &Report) -> Vec<Hazard> {
    r.hazards.iter().map(|(h, _)| *h).collect()
}

fn render(v: &Value) -> String {
    render_member(Some(&json!({"status": "available", "manifest": v}))).unwrap().into_string()
}

#[test]
fn absent_member_draws_nothing() {
    assert!(render_member(None).is_none());
}

#[test]
fn clean_manifest_is_compatible_and_still_says_it_is_not_a_restore() {
    let r = report(&clean());
    assert_eq!((r.verdict, r.hazards.len()), (Verdict::Compatible, 0));
    let html = render(&clean());
    for want in [NOT_A_RESTORE, "No hazard found", "That is not a tested upgrade or restore", "compatible", "Manager",
                 "shadow-queue.sqlite", "models.toml", "Rules the target reads and writes", "Same version required"] {
        assert!(html.contains(want), "{want}");
    }
    for forbidden in ["<form", "<button", "<input", "<script", "<a ", " style=", "href="] {
        assert!(!html.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn seven_to_eight_rule_checkpoint_is_one_way_and_needs_its_backup() {
    let up = with(with(clean(), "/checkpoint/target_reader_rules", json!(8)), "/checkpoint/pre_upgrade_backup_sha256", json!(D));
    let r = report(&up);
    assert_eq!(r.verdict, Verdict::OneWayUpgradeBackupRequired);
    assert_eq!(kinds(&r), [Hazard::CheckpointOneWayBacked, Hazard::RollbackCheckpointBacked]);
    assert!(render(&up).contains("one_way_upgrade_backup_required"));
    // Without the pre-upgrade copy there is no way back.
    let unbacked = with(clean(), "/checkpoint/target_reader_rules", json!(8));
    let r = report(&unbacked);
    assert_eq!(r.verdict, Verdict::MissingRecoveryDependency);
    assert_eq!(kinds(&r), [Hazard::CheckpointOneWayUnbacked, Hazard::RollbackCheckpointUnbacked]);
    // A rollback that reads 8 rules needs no restore for the checkpoint.
    let r = report(&with(up.clone(), "/rollback/checkpoint_rules", json!(8)));
    assert_eq!(kinds(&r), [Hazard::CheckpointOneWayBacked]);
    // A rollback that reads fewer rules than even the stored checkpoint cannot use the copy.
    let r = report(&with(up, "/rollback/checkpoint_rules", json!(6)));
    assert_eq!(r.verdict, Verdict::MissingRecoveryDependency);
    assert!(kinds(&r).contains(&Hazard::RollbackCheckpointUnbacked));
}

#[test]
fn eight_rule_state_under_a_seven_rule_reader_is_incompatible() {
    let down = with(with(clean(), "/checkpoint/state_rules", json!(8)), "/rollback/checkpoint_rules", json!(8));
    let r = report(&down);
    assert_eq!(r.verdict, Verdict::IncompatibleReader);
    assert_eq!(kinds(&r), [Hazard::CheckpointReaderTooOld]);
    // A rollback reading 7 rules against an 8-rule store is refused too, whatever is named.
    let r = report(&with(down, "/rollback/checkpoint_rules", json!(7)));
    assert!(kinds(&r).contains(&Hazard::RollbackCheckpointUnbacked));
}

#[test]
fn missing_rollback_pin_and_pin_equal_to_target_are_detected() {
    let mut none = clean();
    none.as_object_mut().unwrap().remove("rollback");
    let r = report(&none);
    assert_eq!(r.verdict, Verdict::MissingRecoveryDependency);
    assert_eq!(kinds(&r), [Hazard::RollbackPinMissing]);
    let r = report(&with(clean(), "/rollback/binary_sha256", Value::Null));
    assert_eq!(kinds(&r), [Hazard::RollbackPinMissing]);
    let r = report(&with(clean(), "/rollback/binary_sha256", json!(B)));
    assert_eq!((r.verdict, kinds(&r)), (Verdict::MissingRecoveryDependency, vec![Hazard::RollbackPinIsTarget]));
    assert!(render(&none).contains("No rollback binary is pinned."));
    // A pinned rollback with no stated rule count cannot be judged against the checkpoint.
    let r = report(&with(clean(), "/rollback/checkpoint_rules", Value::Null));
    assert_eq!((r.verdict, kinds(&r)), (Verdict::Unqualified, vec![Hazard::RollbackCheckpointNotStated]));
}

#[test]
fn gateway_manager_coupling_mismatch_is_incompatible() {
    let r = report(&with(clean(), "/coupling/peer_version", json!("rel-1")));
    assert_eq!((r.verdict, kinds(&r)), (Verdict::IncompatibleReader, vec![Hazard::CouplingMismatch]));
    assert!(report(&with(with(clean(), "/coupling/peer_version", json!("rel-1")), "/coupling/same_version_required", json!(false))).hazards.is_empty());
    let mut uncoupled = clean();
    uncoupled.as_object_mut().unwrap().remove("coupling");
    assert_eq!(kinds(&report(&uncoupled)), [Hazard::CouplingNotStated]);
    // Only the gateway/manager pair couples.
    assert_eq!(manifest_from_value(&with(clean(), "/coupling/peer_role", json!("sensor"))).unwrap_err(), UNSUPPORTED);
    let gateway = with(with(clean(), "/role", json!("gateway")), "/coupling/peer_role", json!("manager"));
    let mut gateway = gateway;
    gateway.as_object_mut().unwrap().remove("checkpoint");
    assert!(report(&gateway).hazards.is_empty());
}

#[test]
fn state_and_schema_hazards() {
    let r = report(&with(clean(), "/state/1/present", json!(false)));
    assert_eq!(r.verdict, Verdict::MissingRecoveryDependency);
    assert_eq!(r.hazards, vec![(Hazard::RequiredStateMissing, Some("models.toml".to_owned()))]);
    assert!(render(&with(clean(), "/state/1/present", json!(false))).contains("<code>models.toml</code>"));
    // A schema downgrade is an incompatible reader.
    let r = report(&with(clean(), "/target/schema_version", json!(2)));
    assert!(kinds(&r).contains(&Hazard::SchemaDowngrade) && r.verdict == Verdict::IncompatibleReader);
    // A schema upgrade with a required object lacking a protected copy has no way back.
    let up = with(clean(), "/target/schema_version", json!(4));
    let r = report(&up);
    assert_eq!(r.verdict, Verdict::MissingRecoveryDependency);
    assert!(kinds(&r).contains(&Hazard::SchemaUpgradeUnbacked) && kinds(&r).contains(&Hazard::RollbackSchemaTooOld));
    // With every required copy named, it is one-way.
    let backed = with(up, "/state/1/backup_sha256", json!(D));
    let r = report(&backed);
    assert_eq!((r.verdict, kinds(&r)), (Verdict::OneWayUpgradeBackupRequired, vec![Hazard::SchemaUpgradeBacked]));
    // A rollback reading older than the current schema cannot use those copies.
    let r = report(&with(backed, "/rollback/schema_version", json!(2)));
    assert!(kinds(&r).contains(&Hazard::RollbackSchemaTooOld));
    // A manager manifest must state its checkpoint; a sensor's need not and may not.
    let mut no_cp = clean();
    no_cp.as_object_mut().unwrap().remove("checkpoint");
    assert_eq!((report(&no_cp).verdict, kinds(&report(&no_cp))), (Verdict::Unqualified, vec![Hazard::CheckpointNotStated]));
    let sensor = with(clean(), "/role", json!("sensor"));
    assert_eq!(manifest_from_value(&sensor).unwrap_err(), UNSUPPORTED);
}

#[test]
fn verdict_is_the_most_severe_hazard() {
    let v = with(with(clean(), "/checkpoint/target_reader_rules", json!(8)), "/coupling/peer_version", json!("rel-1"));
    let r = report(&v);
    assert_eq!(r.verdict, Verdict::IncompatibleReader);
    assert!(r.hazards.len() >= 3);
    assert!(Verdict::Compatible < Verdict::OneWayUpgradeBackupRequired);
    assert!(Verdict::OneWayUpgradeBackupRequired < Verdict::Unqualified);
    assert!(Verdict::Unqualified < Verdict::MissingRecoveryDependency);
    assert!(Verdict::MissingRecoveryDependency < Verdict::IncompatibleReader);
}

#[test]
fn malformed_manifests_are_refused_whole() {
    for (pointer, value) in [
        ("/current/binary_sha256", json!("ABC")),
        ("/target/binary_sha256", json!(A.to_uppercase())),
        ("/target/version", json!("<script>")),
        ("/target/version", json!("rel\u{202e}2")),
        ("/rollback/image_pin", json!("a b")),
        ("/rollback/checkpoint_rules", json!(0)),
        ("/checkpoint/state_rules", json!(65)),
        ("/state/0/name", json!("../x y")),
        ("/state/1/name", json!("shadow-queue.sqlite")),
        ("/state/0/backup_sha256", json!("x")),
    ] {
        assert_eq!(manifest_from_value(&with(clean(), pointer, value)).unwrap_err(), FORMAT, "{pointer}");
    }
    assert_eq!(manifest_from_value(&with(clean(), "/role", json!("router"))).unwrap_err(), FORMAT);
    assert_eq!(manifest_from_value(&with(clean(), "/schema", json!("other"))).unwrap_err(), UNSUPPORTED);
    // The manifest cannot state its own verdict or add any other member.
    let mut v = clean();
    v["verdict"] = json!("compatible");
    assert_eq!(manifest_from_value(&v).unwrap_err(), FORMAT);
    // A missing object cannot carry a current hash.
    assert_eq!(manifest_from_value(&with(clean(), "/state/0/present", json!(false))).unwrap_err(), FORMAT);
    // Floats and oversize documents fail the strict limits.
    assert_eq!(manifest_from_value(&with(clean(), "/generated_at_unix", json!(1.5))).unwrap_err(), BOUND);
    assert_eq!(manifest_from_bytes(&vec![b' '; MAX_COMPAT_JSON_BYTES + 1]).unwrap_err(), BOUND);
    let html = render(&with(clean(), "/target/version", json!("<script>")));
    assert!(html.contains("could not be validated") && html.contains(NOT_A_RESTORE) && !html.contains("<script"));
}

#[test]
fn saturated_manifest_fits_json_limits_and_html_ceiling() {
    let mut v = clean();
    let name = |i: usize| format!("{i:0>96}");
    v["state"] = json!((0..MAX_STATE_OBJECTS)
        .map(|i| json!({"name": name(i), "required": true, "present": i % 2 == 0, "backup_sha256": D}))
        .collect::<Vec<_>>());
    for p in ["/current/version", "/target/version", "/rollback/image_pin", "/coupling/peer_version"] {
        v = with(v, p, json!("v".repeat(crate::ai_budget::MAX_CODE_CHARS)));
    }
    v = with(v, "/checkpoint/target_reader_rules", json!(8));
    let bytes = serde_json::to_vec(&v).unwrap();
    assert!(bytes.len() <= MAX_COMPAT_JSON_BYTES, "{}", bytes.len());
    assert!(manifest_from_bytes(&bytes).is_ok());
    let html = render(&v);
    assert!(html.len() <= MAX_COMPAT_HTML_BYTES, "{}", html.len());
    assert!(!html.contains("could not be validated"));
    // Every required missing object is named once.
    assert_eq!(report(&v).hazards.iter().filter(|(h, _)| *h == Hazard::RequiredStateMissing).count(), MAX_STATE_OBJECTS / 2);
    let more: Vec<Value> = (0..=MAX_STATE_OBJECTS).map(|i| json!({"name": format!("s{i}"), "required": false, "present": true})).collect();
    assert_eq!(manifest_from_value(&with(clean(), "/state", json!(more))).unwrap_err(), BOUND);
}

#[test]
fn member_envelopes_fail_closed_with_fixed_words() {
    assert_eq!(member(Ok(serde_json::to_vec(&clean()).unwrap()))["status"], "available");
    assert_eq!(member(Err(Unavailable::Missing)), json!({"status": "unavailable", "reason": "snapshot_missing"}));
    assert_eq!(member(Ok(b"{}".to_vec()))["reason"], "snapshot_invalid");
    for m in [json!(null), json!({"status": "available"}), json!({"status": "unavailable", "reason": "<i>"}),
              member(Err(Unavailable::Unreadable)), member(Ok(b"[]".to_vec()))] {
        let html = render_member(Some(&m)).unwrap().into_string();
        assert!(html.contains("The compatibility report is not shown.") && html.contains(NOT_A_RESTORE) && !html.contains("<i>"));
    }
}

/// `v` with the member at `pointer` removed.
fn without(mut v: Value, pointer: &str) -> Value {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    v.pointer_mut(parent).unwrap().as_object_mut().unwrap().remove(key);
    v
}

/// Pass 2 #1: a pinned rollback that omits the schema it reads is unqualified, never silently passed.
#[test]
fn pinned_rollback_without_its_schema_is_unqualified() {
    // Same schema.
    let r = report(&without(clean(), "/rollback/schema_version"));
    assert_eq!((r.verdict, kinds(&r)), (Verdict::Unqualified, vec![Hazard::RollbackSchemaNotStated]));
    assert!(render(&without(clean(), "/rollback/schema_version")).contains("The state schema the pinned rollback binary reads is not stated"));
    // Schema upgrade, every required copy named: one-way plus unqualified, so unqualified.
    let up = with(with(clean(), "/target/schema_version", json!(4)), "/state/1/backup_sha256", json!(D));
    assert_eq!(kinds(&report(&up)), [Hazard::SchemaUpgradeBacked]);
    let r = report(&without(up, "/rollback/schema_version"));
    assert_eq!((r.verdict, kinds(&r)), (Verdict::Unqualified, vec![Hazard::RollbackSchemaNotStated, Hazard::SchemaUpgradeBacked]));
    // No pinned binary: the pin itself is the hazard, the schema is not asked for.
    let r = report(&without(with(clean(), "/rollback/binary_sha256", Value::Null), "/rollback/schema_version"));
    assert_eq!(kinds(&r), [Hazard::RollbackPinMissing]);
}

/// Pass 2 #2: with no required state at all, "every required copy is named" is not a backing; a
/// schema upgrade is unbacked and a rollback at the current schema cannot read the target's state.
#[test]
fn schema_upgrade_with_no_required_state_is_unbacked_for_both_checks() {
    let up = with(with(with(clean(), "/state", json!([])), "/target/schema_version", json!(4)), "/rollback/schema_version", json!(3));
    let r = report(&up);
    assert!(kinds(&r).contains(&Hazard::SchemaUpgradeUnbacked), "{:?}", kinds(&r));
    assert!(kinds(&r).contains(&Hazard::RollbackSchemaTooOld), "{:?}", kinds(&r));
    assert_eq!(r.verdict, Verdict::MissingRecoveryDependency);
    // Only optional objects: the same.
    let optional = with(up, "/state", json!([{"name": "cache.db", "required": false, "present": true, "backup_sha256": D}]));
    assert_eq!(kinds(&report(&optional)), [Hazard::SchemaUpgradeUnbacked, Hazard::RollbackSchemaTooOld]);
}

/// Pass 2 #5: the peer runs the same `spudd` build, so its digest is compared, and a shared binary
/// path is a hazard of its own.
#[test]
fn coupling_compares_the_peer_digest_and_flags_a_shared_binary_path() {
    // Same version, same digest: clean. Same version, different digest: mismatch.
    assert!(report(&with(clean(), "/coupling/peer_binary_sha256", json!(B))).hazards.is_empty());
    let r = report(&with(clean(), "/coupling/peer_binary_sha256", json!(A)));
    assert_eq!((r.verdict, kinds(&r)), (Verdict::IncompatibleReader, vec![Hazard::CouplingMismatch]));
    // Without the same-version requirement the digest is shown but not judged.
    let loose = with(with(clean(), "/coupling/peer_binary_sha256", json!(A)), "/coupling/same_version_required", json!(false));
    assert!(report(&loose).hazards.is_empty());
    assert!(render(&loose).contains(A));
    // A malformed digest is refused whole.
    assert_eq!(manifest_from_value(&with(clean(), "/coupling/peer_binary_sha256", json!("A"))).unwrap_err(), FORMAT);
    // A shared binary path: no way back of its own.
    let shared = with(clean(), "/coupling/shared_binary_path", json!(true));
    let r = report(&shared);
    assert_eq!((r.verdict, kinds(&r)), (Verdict::MissingRecoveryDependency, vec![Hazard::SharedBinaryCoupling]));
    let html = render(&shared);
    assert!(html.contains("Shared binary path") && html.contains("Neither role can be upgraded or rolled back on its own."));
    assert!(report(&with(clean(), "/coupling/shared_binary_path", json!(false))).hazards.is_empty());
    // Both at once: each is named.
    let both = with(shared, "/coupling/peer_binary_sha256", json!(C));
    assert_eq!(kinds(&report(&both)), [Hazard::CouplingMismatch, Hazard::SharedBinaryCoupling]);
    // The live console may couple to the manager (it is served by the manager's binary); it need
    // not state a coupling. Other pairs stay refused.
    let console = without(with(with(clean(), "/role", json!("console")), "/coupling/peer_role", json!("manager")), "/checkpoint");
    let console = without(console, "/rollback/checkpoint_rules");
    assert!(report(&console).hazards.is_empty(), "{:?}", kinds(&report(&console)));
    assert!(report(&without(console.clone(), "/coupling")).hazards.is_empty());
    assert_eq!(kinds(&report(&with(console.clone(), "/coupling/shared_binary_path", json!(true)))), [Hazard::SharedBinaryCoupling]);
    assert_eq!(manifest_from_value(&with(console, "/coupling/peer_role", json!("gateway"))).unwrap_err(), UNSUPPORTED);
    assert_eq!(manifest_from_value(&with(clean(), "/coupling/peer_role", json!("console"))).unwrap_err(), UNSUPPORTED);
}

/// Pass 2 #7: an envelope is exactly two members; extra, missing or contradictory siblings fail
/// closed without drawing the report.
#[test]
fn envelopes_with_extra_or_contradictory_members_fail_closed() {
    let ok = json!({"status": "available", "manifest": clean()});
    assert!(render_member(Some(&ok)).unwrap().into_string().contains("No hazard found"));
    for m in [
        json!({"status": "available", "manifest": clean(), "reason": "snapshot_missing"}),
        json!({"status": "available", "manifest": clean(), "verdict": "compatible"}),
        json!({"status": "unavailable", "reason": "snapshot_missing", "manifest": clean()}),
        json!({"status": "unavailable", "reason": "snapshot_missing", "note": "x"}),
        json!({"status": "unavailable"}),
        json!({"status": "unavailable", "reason": "other"}),
        json!({"manifest": clean(), "reason": "snapshot_missing"}),
    ] {
        let html = render_member(Some(&m)).unwrap().into_string();
        assert!(html.contains("could not be validated") && !html.contains("No hazard found") && !html.contains("file is missing"), "{m}");
        assert!(html.contains(NOT_A_RESTORE));
    }
    // The three known reasons keep their own words.
    for (why, words) in [(Unavailable::Missing, "file is missing"), (Unavailable::Unreadable, "as a private file"), (Unavailable::Invalid, "was refused")] {
        assert!(render_member(Some(&member(Err(why)))).unwrap().into_string().contains(words));
    }
}
