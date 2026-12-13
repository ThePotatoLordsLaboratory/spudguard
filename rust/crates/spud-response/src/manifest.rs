//! Canonical, bounded candidates. A candidate confers no execution authority.
use spud_proto::types::ActionManifest;
use spud_proto::{Rejected, Sha256Hex};

pub fn seal(mut manifest: ActionManifest) -> Result<ActionManifest, Rejected> {
    manifest.confirm_code = manifest.expected_confirm_code().map_err(|_| Rejected::new("manifest_encoding"))?;
    manifest.validate_shape()?;
    let bytes = canonical_bytes(&manifest)?;
    ActionManifest::parse_admission(&bytes).map_err(|_| Rejected::new("manifest_encoding"))
}
pub fn canonical_bytes(manifest: &ActionManifest) -> Result<Vec<u8>, Rejected> {
    let bytes = spud_proto::canonical::to_vec_serialize(manifest).map_err(|_| Rejected::new("manifest_encoding"))?;
    if bytes.len() > spud_proto::types::manifest::MAX_MANIFEST_BYTES {
        return Err(Rejected::new("input_too_large"));
    }
    Ok(bytes)
}
pub fn digest(manifest: &ActionManifest) -> Result<Sha256Hex, Rejected> {
    manifest.digest().map_err(|_| Rejected::new("manifest_encoding"))
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use spud_proto::types::{CaseId, Layer, LeaseMode, ManifestId, ManifestKind, QuarantineLevel};
    pub(crate) fn manifest(kind: ManifestKind, level: QuarantineLevel, mode: LeaseMode, now: i64) -> ActionManifest {
        let t = crate::registry::tests::canary();
        let r = crate::registry::tests::registry(1, 0);
        let p = crate::registry::tests::policy(1, 0);
        seal(ActionManifest {
            schema: "spudguard.manifest.v2".into(),
            containment_id: if matches!(
                kind,
                ManifestKind::Activate | ManifestKind::Hold | ManifestKind::Freeze | ManifestKind::Unfreeze
            ) {
                None
            } else {
                Some(spud_proto::types::LeaseId::new_v4())
            },
            manifest_id: ManifestId::new_v4(),
            kind,
            case_id: CaseId::new_v4(),
            recommendation_id: "rec-test".into(),
            plan_digest: Sha256Hex::zero(),
            evidence_digest: Sha256Hex::zero(),
            target_id: t.target_id.clone(),
            registry_serial: 1,
            registry_digest: spud_proto::digest(&r).unwrap(),
            policy_digest: spud_proto::digest(&p).unwrap(),
            level,
            mode,
            seconds: if mode == LeaseMode::Lease { Some(600) } else { None },
            scope_nodes: t.allowed_nodes.clone(),
            layers: vec![Layer::BridgeNft],
            allowances_digest: crate::allowance::resolve(&t, level, &[], &crate::denylist::Denylist::compiled())
                .unwrap()
                .digest(),
            preserve: Default::default(),
            remediation: if matches!(
                kind,
                ManifestKind::RemediateApply | ManifestKind::RevertS1 | ManifestKind::EscalateRevertS1
            ) {
                Some(spud_proto::types::manifest::RemediationBinding {
                    proposal_digest: Sha256Hex::zero(),
                    rehearsal_receipt_digest: Sha256Hex::zero(),
                    apply_mode: "offline_helper".into(),
                    steps_digest: Sha256Hex::zero(),
                    on_failure: "revert_S1_under_hold".into(),
                })
            } else {
                None
            },
            signed_at: now,
            not_after: now + 90,
            confirm_code: String::new(),
        })
        .unwrap()
    }
    #[test]
    fn canonical_roundtrip_and_bound() {
        crate::denylist::enable_test_site();
        let m = manifest(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease, 1000);
        let raw = canonical_bytes(&m).unwrap();
        assert_eq!(ActionManifest::parse_admission(&raw).unwrap(), m);
        assert!(ActionManifest::parse_admission(&vec![b' '; 65537]).is_err());
    }
    proptest::proptest! {#[test]fn arbitrary_manifest_bytes_never_panic(raw in proptest::collection::vec(proptest::num::u8::ANY,0..70000)){let _=ActionManifest::parse_admission(&raw);}}
}
