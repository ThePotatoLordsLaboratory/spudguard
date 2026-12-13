//! All effects are inside a disposable, private offline tree. Only the
//! admission callback is a fixture. The forward journal and vault are real.
use super::*;
use crate::{
    confined::Confined,
    execution::{self, Host},
};
use spud_proto::types::Receipt;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
};
use tempfile::TempDir;

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn fixture() -> (TempDir, Request, Object) {
    let tree = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let etc = tree.path().join("etc");
    fs::create_dir(&etc).unwrap();
    mode(&etc, 0o700);
    let target = etc.join("example.conf");
    fs::write(&target, b"old\n").unwrap();
    mode(&target, 0o640);
    let mut host = Confined::open(tree.path()).unwrap();
    let before = host.read_for(Verb::DeployReviewedConfig, TARGET).unwrap().unwrap();
    let mut j = journal(before.clone(), host.identity().unwrap().1);
    host.save(&j).unwrap();
    execution::run(&mut host, &mut j).unwrap();
    let r = applied_request(&j);
    (tree, r, before)
}

fn with_clock<F: FnMut() -> Result<i64>>(
    host: &mut Confined,
    r: &Request,
    m: ActionManifest,
    mut clock: F,
) -> Result<Receipt> {
    apply(host, r, &prior(), |plan| {
        assert_eq!(plan, &m.plan_digest);
        let expected = m.digest().unwrap();
        Ok((m, move |given: &Sha256Hex| {
            assert_eq!(given, &expected);
            clock()
        }))
    })
}

fn commit(host: &mut Confined, r: &Request) -> Result<Receipt> {
    with_clock(host, r, manifest(r), || Ok(NOW))
}

#[test]
fn inspection_is_read_only_and_rollback_retains_the_original_inode_and_one_receipt() {
    let (tree, r, original) = fixture();
    let state = tree.path().join(".spud-remediation");
    let old_journal = fs::read(state.join("journal")).unwrap();
    assert_eq!(sha256_hex(&old_journal), r.applied_journal_sha256);
    let mut inspect = Confined::inspect(tree.path()).unwrap();
    assert_eq!(dry_run(&inspect, &r, &prior(), NOW).unwrap(), r.plan_digest().unwrap());
    assert_eq!(commit(&mut inspect, &r).unwrap_err().code(), "confined_read_only");
    assert_eq!(fs::read(state.join("journal")).unwrap(), old_journal);
    assert_eq!(fs::read_dir(&state).unwrap().count(), 3); // journal, lock, vault
    assert_eq!(fs::read(tree.path().join("etc/example.conf")).unwrap(), b"new\n");
    drop(inspect);
    let mut host = Confined::open(tree.path()).unwrap();
    let m = manifest(&r);
    let digest = m.digest().unwrap();
    let receipt = with_clock(&mut host, &r, m, || Ok(NOW)).unwrap();
    assert_eq!(host.read_for(Verb::DeployReviewedConfig, TARGET).unwrap().unwrap(), original);
    assert!(host.vaulted(0).unwrap().is_none());
    assert_eq!(host.load().unwrap().unwrap().phase, Phase::RolledBack);
    assert_eq!(receipt.kind, ACTION);
    assert_eq!(receipt.manifest_digest.as_ref(), Some(&digest));
    assert_eq!(receipt.inputs_sha256, r.plan_digest().unwrap());
    assert_eq!(receipt.details["before_sha256"].as_str(), Some(r.expected_current_sha256.as_str()));
    assert_eq!(receipt.details["after_sha256"].as_str(), Some(r.restore_sha256.as_str()));
    assert_eq!(receipt.details["fix_receipt_id"].as_str(), Some(r.fix_receipt_id.as_str()));
    assert_eq!(receipt.details["fix_receipt_digest"].as_str(), Some(r.fix_receipt_digest.as_str()));
    assert_eq!(receipt.details["applied_journal_sha256"].as_str(), Some(r.applied_journal_sha256.as_str()));
    assert_eq!(receipt.created_at.as_secs_floor(), NOW);
    let path = state.join("exact-undo-receipt");
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes, spud_proto::canonical::to_vec_serialize(&receipt).unwrap());
    drop(host);
    let mut host = Confined::open(tree.path()).unwrap();
    assert_eq!(commit(&mut host, &r).unwrap_err().code(), "undo_already_recorded");
    assert!(recover(&mut host, &r, &prior(), &digest).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn read_only_audit_refuses_wrong_pins_and_rewritten_receipt_fields() {
    let (tree, r, _) = fixture();
    let mut host = Confined::open(tree.path()).unwrap();
    let mut result = commit(&mut host, &r).unwrap();
    let approval = result.manifest_digest.clone().unwrap();
    let anchor = result.digest().unwrap();
    drop(host);
    let audit = Confined::inspect(tree.path()).unwrap();
    let path = tree.path().join(".spud-remediation/exact-undo-receipt");
    assert_eq!(read_receipt(&audit, &r, &approval, &anchor).unwrap(), result);
    assert!(read_receipt(&audit, &r, &approval, &sha256_hex(b"another receipt")).is_err());
    assert!(read_receipt(&audit, &r, &sha256_hex(b"another approval"), &anchor).is_err());
    let changed = Request { target_path: "/etc/another".into(), ..r.clone() };
    assert!(read_receipt(&audit, &changed, &approval, &anchor).is_err());
    result.details.insert("after_sha256".into(), spud_proto::Value::from(r.expected_current_sha256.as_str()));
    let edited = spud_proto::canonical::to_vec_serialize(&result).unwrap();
    fs::write(&path, &edited).unwrap();
    for digest in [anchor, result.digest().unwrap()] {
        assert_eq!(read_receipt(&audit, &r, &approval, &digest).unwrap_err().code(), "undo_receipt_mismatch");
    }
    assert_eq!(fs::read(path).unwrap(), edited);
    assert_eq!(fs::read(tree.path().join("etc/example.conf")).unwrap(), b"old\n");
}

#[test]
fn failed_or_mismatched_admission_never_reaches_an_effect() {
    let (tree, r, _) = fixture();
    let mut host = Confined::open(tree.path()).unwrap();
    let refusal =
        apply::<fn(&Sha256Hex) -> Result<i64>>(&mut host, &r, &prior(), |_| Err(Rejected::new("no_owner_proof")));
    assert_eq!(refusal.unwrap_err().code(), "no_owner_proof");
    let other = Request { target_path: "/etc/other.conf".into(), ..r.clone() };
    assert_eq!(
        apply(&mut host, &r, &prior(), |_| Ok((manifest(&other), |_: &Sha256Hex| Ok(NOW)))).unwrap_err().code(),
        "undo_manifest_mismatch"
    );
    for invalid in [NOW - 1, NOW + 60] {
        let err = with_clock(&mut host, &r, manifest(&r), || Ok(invalid)).unwrap_err();
        assert_eq!(err.code(), "approval_expired_or_changed");
    }
    assert_eq!(fs::read_dir(tree.path().join(".spud-remediation")).unwrap().count(), 3);
    assert_eq!(fs::read(tree.path().join("etc/example.conf")).unwrap(), b"new\n");
}

#[test]
fn independently_pinned_prior_fix_must_predate_the_approval() {
    let (tree, mut r, _) = fixture();
    let mut host = Confined::open(tree.path()).unwrap();
    let mut evidence = prior();
    evidence.fix.recorded_digest = None;
    assert!(dry_run(&host, &r, &evidence, NOW).is_err());
    let missing = apply::<fn(&Sha256Hex) -> Result<i64>>(&mut host, &r, &evidence, |_| panic!("admission reached"));
    assert_eq!(missing.unwrap_err().code(), "undo_fix_receipt_mismatch");
    evidence.fix.receipt.observed_at = NOW + 1;
    evidence.fix.receipt = evidence.fix.receipt.seal().unwrap();
    r.fix_receipt_digest = evidence.fix.receipt.digest.clone();
    evidence.fix.recorded_digest = Some(r.fix_receipt_digest.clone());
    let late = apply(&mut host, &r, &evidence, |_| Ok((manifest(&r), |_: &Sha256Hex| Ok(NOW + 2))));
    assert_eq!(late.unwrap_err().code(), "undo_fix_postdates_approval");
    assert_eq!(fs::read_dir(tree.path().join(".spud-remediation")).unwrap().count(), 3);
    assert_eq!(fs::read(tree.path().join("etc/example.conf")).unwrap(), b"new\n");
}

#[test]
fn expiry_or_name_change_after_hashing_cannot_commit() {
    for swap in [false, true] {
        let (tree, r, _) = fixture();
        let mut host = Confined::open(tree.path()).unwrap();
        let target = tree.path().join("etc/example.conf");
        let mut calls = 0;
        let result = with_clock(&mut host, &r, manifest(&r), || {
            calls += 1;
            if calls == 3 {
                if !swap {
                    return Ok(NOW + 60);
                }
                let moved = tree.path().join("moved");
                fs::rename(&target, &moved).unwrap();
                symlink(&moved, &target).unwrap();
            }
            Ok(NOW)
        });
        assert_eq!(result.unwrap_err().code(), if swap { "undo_path_changed" } else { "approval_expired_or_changed" });
        assert_eq!(calls, 3);
        assert_eq!(fs::read(&target).unwrap(), b"new\n");
        assert_eq!(fs::read(tree.path().join(".spud-remediation/vault-0")).unwrap(), b"old\n");
        assert!(!tree.path().join(".spud-remediation/exact-undo-receipt").exists());
    }
}

#[test]
fn final_custody_check_rejects_changed_state_records_and_conflicting_receipts() {
    for name in ["journal", "exact-undo-intent", "exact-undo-receipt"] {
        let (tree, r, _) = fixture();
        let mut host = Confined::open(tree.path()).unwrap();
        let state = tree.path().join(".spud-remediation");
        let mut calls = 0;
        let result = with_clock(&mut host, &r, manifest(&r), || {
            calls += 1;
            if calls == 3 {
                fs::write(state.join(name), b"changed").unwrap();
            }
            Ok(NOW)
        });
        assert!(result.is_err(), "{name}");
        assert_eq!(calls, 3);
        assert_eq!(fs::read(state.join(name)).unwrap(), b"changed");
        assert_eq!(fs::read(tree.path().join("etc/example.conf")).unwrap(), b"new\n");
        assert_eq!(fs::read(state.join("vault-0")).unwrap(), b"old\n");
    }
}

#[test]
fn rehearsal_expiry_during_final_file_checks_blocks_restore() {
    let (tree, mut r, _) = fixture();
    let mut proof = prior();
    proof.rehearsal.finished_at = NOW - 21600;
    r.rehearsal_receipt_digest = proof.rehearsal.digest().unwrap();
    let mut host = Confined::open(tree.path()).unwrap();
    assert!(dry_run(&host, &r, &proof, NOW).is_ok());
    assert!(dry_run(&host, &r, &proof, NOW + 1).is_err());
    let mut timestamps = [NOW, NOW, NOW + 1].into_iter();
    let result =
        apply(&mut host, &r, &proof, |_| Ok((manifest(&r), move |_: &Sha256Hex| Ok(timestamps.next().unwrap()))));
    assert_eq!(result.unwrap_err().code(), "rehearsal_stale");
    assert_eq!(fs::read(tree.path().join("etc/example.conf")).unwrap(), b"new\n");
    assert_eq!(fs::read(tree.path().join(".spud-remediation/vault-0")).unwrap(), b"old\n");
    assert!(!tree.path().join(".spud-remediation/exact-undo-receipt").exists());
}

#[test]
fn same_length_drift_of_either_file_during_final_approval_never_restores() {
    for (relative, code) in
        [("etc/example.conf", "undo_current_changed"), (".spud-remediation/vault-0", "undo_snapshot_changed")]
    {
        let (tree, r, _) = fixture();
        let mut host = Confined::open(tree.path()).unwrap();
        let mut calls = 0;
        let result = with_clock(&mut host, &r, manifest(&r), || {
            calls += 1;
            if calls == 2 {
                fs::write(tree.path().join(relative), b"bad\n").unwrap();
            }
            Ok(NOW)
        });
        assert_eq!(result.unwrap_err().code(), code);
        assert_eq!(fs::read(tree.path().join(relative)).unwrap(), b"bad\n");
        assert!(tree.path().join(".spud-remediation/vault-0").exists());
        assert!(!tree.path().join(".spud-remediation/exact-undo-receipt").exists());
        assert_eq!(host.load().unwrap().unwrap().phase, Phase::Applied);
    }
}

#[test]
fn symlink_or_ancestor_swap_during_approval_cannot_redirect_a_rename() {
    for name in ["etc", "etc/example.conf", ".spud-remediation/vault-0", ".spud-remediation"] {
        let (tree, r, _) = fixture();
        let mut host = Confined::open(tree.path()).unwrap();
        let path = tree.path().join(name);
        let moved = tree.path().join("moved");
        let mut calls = 0;
        let outcome = with_clock(&mut host, &r, manifest(&r), || {
            calls += 1;
            if calls == 2 {
                fs::rename(&path, &moved).unwrap();
                symlink(&moved, &path).unwrap();
            }
            Ok(NOW)
        });
        assert!(outcome.is_err(), "{name}");
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(fs::read(tree.path().join("etc/example.conf")).unwrap(), b"new\n");
        assert_eq!(fs::read(tree.path().join(".spud-remediation/vault-0")).unwrap(), b"old\n");
    }
}

#[test]
fn missing_or_open_parent_hardlinks_and_tampered_custody_are_rejected() {
    let (tree, r, _) = fixture();
    let mut host = Confined::open(tree.path()).unwrap();
    let root = tree.path();
    let state = root.join(".spud-remediation");
    for dir in [root.to_path_buf(), root.join("etc"), state.clone()] {
        for invalid in [0o755, 0o500, 0o770] {
            mode(&dir, invalid);
            assert!(dry_run(&host, &r, &prior(), NOW).is_err());
            mode(&dir, 0o700);
        }
    }
    fs::rename(root.join("etc"), root.join("moved")).unwrap();
    assert!(dry_run(&host, &r, &prior(), NOW).is_err());
    fs::rename(root.join("moved"), root.join("etc")).unwrap();
    for path in [root.join("etc/example.conf"), state.join("vault-0"), state.join("journal")] {
        fs::hard_link(&path, root.join("alias")).unwrap();
        assert!(commit(&mut host, &r).is_err());
        fs::remove_file(root.join("alias")).unwrap();
    }
    mode(&state.join("journal"), 0o644);
    assert!(dry_run(&host, &r, &prior(), NOW).is_err());
    mode(&state.join("journal"), 0o600);
    let mut record = host.load().unwrap().unwrap();
    record.root_inode += 1;
    host.save(&record).unwrap();
    assert!(commit(&mut host, &r).is_err());
    assert_eq!(fs::read(root.join("etc/example.conf")).unwrap(), b"new\n");
}

#[test]
fn preexisting_receipt_even_a_dangling_link_is_never_clobbered() {
    let (tree, r, _) = fixture();
    let mut host = Confined::open(tree.path()).unwrap();
    let dest = tree.path().join(".spud-remediation/exact-undo-receipt");
    let outside = tree.path().join("absent");
    symlink(&outside, &dest).unwrap();
    assert_eq!(commit(&mut host, &r).unwrap_err().code(), "undo_already_recorded");
    assert_eq!(fs::read_link(&dest).unwrap(), outside);
    assert!(!outside.exists());
    assert_eq!(fs::read(tree.path().join("etc/example.conf")).unwrap(), b"new\n");
}

#[test]
fn expired_after_intent_only_archives_and_requires_new_approval() {
    let (tree, r, _) = fixture();
    let mut host = Confined::open(tree.path()).unwrap();
    let m = manifest(&r);
    let digest = m.digest().unwrap();
    let mut timestamps = [NOW, NOW + 60].into_iter();
    let err = with_clock(&mut host, &r, m.clone(), || Ok(timestamps.next().unwrap())).unwrap_err();
    assert_eq!(err.code(), "approval_expired_or_changed");
    assert_eq!(commit(&mut host, &r).unwrap_err().code(), "undo_recovery_required");
    assert!(recover(&mut host, &r, &prior(), &sha256_hex(b"wrong approval")).is_err());
    let state = tree.path().join(".spud-remediation");
    let intent = state.join("exact-undo-intent");
    let archive = state.join(format!("undo-aborted-{digest}"));
    // Simulate a second interruption after the archive was synced, before the intent was retired.
    fs::copy(&intent, &archive).unwrap();
    assert!(matches!(recover(&mut host, &r, &prior(), &digest).unwrap(), Recovery::Unchanged));
    assert!(!intent.exists());
    assert_eq!(fs::read(tree.path().join("etc/example.conf")).unwrap(), b"new\n");
    assert_eq!(with_clock(&mut host, &r, m, || Ok(NOW)).unwrap_err().code(), "undo_approval_replayed");
    commit(&mut host, &r).unwrap();
}

#[test]
fn interruption_after_rename_can_only_finalize_the_restored_inode() {
    for terminal in [false, true] {
        let (tree, r, original) = fixture();
        let state = tree.path().join(".spud-remediation");
        let applied = fs::read(state.join("journal")).unwrap();
        let mut host = Confined::open(tree.path()).unwrap();
        let receipt = commit(&mut host, &r).unwrap();
        drop(host);
        // Recreate the persisted prefixes before receipt publication.
        fs::remove_file(state.join("exact-undo-receipt")).unwrap();
        if !terminal {
            fs::write(state.join("journal"), &applied).unwrap();
        }
        let mut host = Confined::open(tree.path()).unwrap();
        let digest = receipt.manifest_digest.unwrap();
        assert!(commit(&mut host, &r).is_err());
        let Recovery::Restored(recovered) = recover(&mut host, &r, &prior(), &digest).unwrap() else {
            panic!("restored target misclassified");
        };
        assert_eq!(recovered.manifest_digest.as_ref(), Some(&digest));
        assert_eq!(read_receipt(&host, &r, &digest, &recovered.digest().unwrap()).unwrap(), *recovered);
        assert_eq!(host.read_for(Verb::DeployReviewedConfig, TARGET).unwrap().unwrap(), original);
        assert_eq!(host.load().unwrap().unwrap().phase, Phase::RolledBack);
    }
}
