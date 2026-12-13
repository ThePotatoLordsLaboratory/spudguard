//! Public-only two-code verification core. Separate offline approver holds all private material.
//! Code checks and software signing belong on a separate isolated approver.
use crate::approval::{self, KeyClass, SignatureVerifier, VerifiedSignature};
use ed25519_dalek::VerifyingKey;
use spud_proto::{Rejected, Sha256Hex, types::{SignatureAlg, SignatureEnvelope}};

/// Exact manifest digest. This domain is independent of all legacy methods.
pub const ACTIONS: &str = "two-codes-actions-v1@spudguard";
/// Admin return-to-service authority over an exact fresh Unfreeze manifest.
pub const UNFREEZE: &str = "two-codes-unfreeze-v1@spudguard";
/// Exact canonical registry/policy body-pair digest.
pub const DOCUMENTS: &str = "two-codes-documents-v1@spudguard";
/// Admin authority over one exact root-terminal recovery command digest.
pub const RECOVERY: &str = "two-codes-recovery-v1@spudguard";

/// Validate an exact bounded manifest before an approver displays or asks for a code.
/// This proves shape and time only. Node admission remains the authority.
pub fn action_request(raw: &[u8], now: i64) -> Result<(spud_proto::types::ActionManifest, Sha256Hex), Rejected> {
    let manifest = spud_proto::types::ActionManifest::parse_admission(raw).map_err(|_| Rejected::new("manifest_encoding"))?;
    if !KeyClass::TwoCodeApprove.may_sign(manifest.kind, manifest.mode) {
        return Err(Rejected::new("key_class_kind"));
    }
    if now < manifest.signed_at || now >= manifest.not_after {
        return Err(Rejected::new("manifest_expired"));
    }
    let digest = manifest.digest().map_err(|_| Rejected::new("manifest_encoding"))?;
    Ok((manifest, digest))
}

/// Admin may sign only an exact fresh Unfreeze manifest through this request path.
pub fn unfreeze_request(raw: &[u8], now: i64) -> Result<(spud_proto::types::ActionManifest, Sha256Hex), Rejected> {
    let m = spud_proto::types::ActionManifest::parse_admission(raw).map_err(|_| Rejected::new("manifest_encoding"))?;
    if m.kind != spud_proto::types::ManifestKind::Unfreeze { return Err(Rejected::new("key_class_kind")); }
    if now < m.signed_at || now >= m.not_after { return Err(Rejected::new("manifest_expired")); }
    let d = m.digest().map_err(|_| Rejected::new("manifest_encoding"))?;
    Ok((m, d))
}

/// Exact recovery command digest and bounded expiry, for the approver to show.
pub fn recovery_request(raw: &[u8], now: i64) -> Result<(Sha256Hex, i64), Rejected> {
    let bad = || Rejected::new("recovery_request_invalid");
    let v = spud_proto::strict::parse(raw, &spud_proto::strict::Limits::MANIFEST).map_err(|_| bad())?;
    if v.as_object().is_none_or(|o| o.len() != 3) { return Err(bad()); }
    let digest = v.get("recovery").and_then(spud_proto::Value::as_str).ok_or_else(bad)?;
    let digest = Sha256Hex::parse(digest).map_err(|_| bad())?;
    let at = v.get("signed_at").and_then(spud_proto::Value::as_i64).ok_or_else(bad)?;
    let expires = v.get("not_after").and_then(spud_proto::Value::as_i64).ok_or_else(bad)?;
    if now < at || now >= expires || expires.checked_sub(at).is_none_or(|s| !(1..=90).contains(&s)) {
        return Err(Rejected::new("manifest_expired"));
    }
    Ok((digest, expires))
}

/// Only public pins. No node-side TOTP secret, signing key or custody journal.
#[derive(Clone, Debug)]
pub struct PublicPins {
    approve: VerifyingKey,
    admin: VerifyingKey,
}
impl PublicPins {
    /// Refuse weak keys and any cross-role overlap.
    pub fn new(approve: [u8; 32], admin: [u8; 32]) -> Result<Self, Rejected> {
        let approve = VerifyingKey::from_bytes(&approve).map_err(|_| Rejected::new("approver_pin_invalid"))?;
        let admin = VerifyingKey::from_bytes(&admin).map_err(|_| Rejected::new("approver_pin_invalid"))?;
        if approve == admin || approve.is_weak() || admin.is_weak() {
            return Err(Rejected::new("approver_pin_invalid"));
        }
        Ok(Self { approve, admin })
    }
}
/// Signing payload. No caller-defined domains or roles are accepted.
/// The generic node manifest namespace maps to the dedicated action domain.
pub fn message(namespace: &str, digest: &Sha256Hex) -> Result<Vec<u8>, Rejected> {
    let domain = match namespace {
        crate::namespace::MANIFEST => ACTIONS,
        DOCUMENTS => DOCUMENTS,
        UNFREEZE => UNFREEZE,
        RECOVERY => RECOVERY,
        _ => return Err(Rejected::new("namespace_not_allowed")),
    };
    Ok(approval::signed_message(domain, digest))
}
impl SignatureVerifier for PublicPins {
    fn method(&self) -> Option<crate::approval_methods::ApprovalMethod> {
        Some(crate::approval_methods::ApprovalMethod::TwoCodes)
    }
    fn verify(&self, namespace: &str, digest: &Sha256Hex, env: &SignatureEnvelope) -> Result<VerifiedSignature, Rejected> {
        approval::check_envelope_shape(env)?;
        if env.alg != SignatureAlg::ApproverEd25519V1 {
            return Err(Rejected::new("approver_mismatch"));
        }
        let (key, role, class) = match namespace {
            crate::namespace::MANIFEST => (&self.approve, "approve", KeyClass::TwoCodeApprove),
            DOCUMENTS | UNFREEZE | RECOVERY => (&self.admin, "admin", KeyClass::Admin),
            _ => return Err(Rejected::new("namespace_not_allowed")),
        };
        if env.key_id != role { return Err(Rejected::new("approver_role_mismatch")); }
        let sig = approval::decode_ed25519_signature(&env.signature)?;
        key.verify_strict(&message(namespace, digest)?, &sig).map_err(|_| Rejected::new("signature_invalid"))?;
        Ok(VerifiedSignature { key_id: role.into(), key_identity: approval::ed25519_identity(key), class,
            user_presence: false, user_verification: false })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::{Signer, SigningKey};
    fn envelope(key: &SigningKey, role: &str, namespace: &str, digest: &Sha256Hex) -> SignatureEnvelope {
        SignatureEnvelope { alg: SignatureAlg::ApproverEd25519V1, key_id: role.into(),
            signature: STANDARD.encode(key.sign(&message(namespace, digest).unwrap()).to_bytes()),
            authenticator_data: None, client_data_json: None }
    }
    #[test]
    fn public_only_verification_separates_keys_roles_domains_and_digests() {
        let approve = SigningKey::generate(&mut rand::rngs::OsRng);
        let admin = SigningKey::generate(&mut rand::rngs::OsRng);
        let pins = PublicPins::new(approve.verifying_key().to_bytes(), admin.verifying_key().to_bytes()).unwrap();
        let digest = Sha256Hex::zero();
        let action = envelope(&approve, "approve", crate::namespace::MANIFEST, &digest);
        let document = envelope(&admin, "admin", DOCUMENTS, &digest);
        assert_eq!(pins.verify(crate::namespace::MANIFEST, &digest, &action).unwrap().class, KeyClass::TwoCodeApprove);
        assert_eq!(pins.verify(DOCUMENTS, &digest, &document).unwrap().class, KeyClass::Admin);
        assert!(pins.verify(DOCUMENTS, &digest, &action).is_err());
        assert!(pins.verify(crate::namespace::MANIFEST, &digest, &document).is_err());
        // Rewriting role cannot turn an action into a document or exchange keys.
        let mut changed = action.clone(); changed.key_id = "admin".into();
        assert!(pins.verify(DOCUMENTS, &digest, &changed).is_err());
        changed = document.clone(); changed.key_id = "approve".into();
        assert!(pins.verify(crate::namespace::MANIFEST, &digest, &changed).is_err());
        for (key, role, domain) in [(&approve, "admin", DOCUMENTS), (&admin, "approve", crate::namespace::MANIFEST)] {
            assert!(pins.verify(domain, &digest, &envelope(key, role, domain, &digest)).is_err());
        }
        // Even the correct role key cannot move between signing domains.
        for (key, role, from, to) in [(&approve, "approve", DOCUMENTS, crate::namespace::MANIFEST), (&admin, "admin", crate::namespace::MANIFEST, DOCUMENTS)] {
            assert!(pins.verify(to, &digest, &envelope(key, role, from, &digest)).is_err());
        }
        let other = SigningKey::generate(&mut rand::rngs::OsRng);
        let wrong = PublicPins::new(other.verifying_key().to_bytes(), admin.verifying_key().to_bytes()).unwrap();
        assert!(wrong.verify(crate::namespace::MANIFEST, &digest, &action).is_err());
        assert!(pins.verify(crate::namespace::MANIFEST, &spud_proto::digest::sha256_hex(b"different"), &action).is_err());
        changed = action.clone(); changed.alg = SignatureAlg::AutoEd25519;
        assert!(pins.verify(crate::namespace::MANIFEST, &digest, &changed).is_err());
        changed = action.clone(); changed.client_data_json = Some("extra".into());
        assert!(pins.verify(crate::namespace::MANIFEST, &digest, &changed).is_err());
        assert!(pins.verify(crate::namespace::REGISTRY, &digest, &action).is_err());
        assert!(PublicPins::new(approve.verifying_key().to_bytes(), approve.verifying_key().to_bytes()).is_err());
        assert!(PublicPins::new([0;32], admin.verifying_key().to_bytes()).is_err());
        for kind in [spud_proto::types::ManifestKind::Unfreeze, spud_proto::types::ManifestKind::Hold] {
            assert!(!KeyClass::TwoCodeApprove.may_sign(kind, spud_proto::types::LeaseMode::Lease));
        }
    }
    #[test]
    fn recovery_signatures_are_admin_only_and_cannot_cross_domains() {
        let approve = SigningKey::from_bytes(&[1;32]);
        let admin = SigningKey::from_bytes(&[2;32]);
        let pins = PublicPins::new(approve.verifying_key().to_bytes(), admin.verifying_key().to_bytes()).unwrap();
        let digest = Sha256Hex::zero();
        assert_eq!(pins.verify(RECOVERY, &digest, &envelope(&admin, "admin", RECOVERY, &digest)).unwrap().class, KeyClass::Admin);
        assert!(pins.verify(RECOVERY, &digest, &envelope(&approve, "admin", RECOVERY, &digest)).is_err());
        assert!(pins.verify(RECOVERY, &digest, &envelope(&approve, "approve", RECOVERY, &digest)).is_err());
        for other in [DOCUMENTS, UNFREEZE] {
            assert!(pins.verify(RECOVERY, &digest, &envelope(&admin, "admin", other, &digest)).is_err());
            assert!(pins.verify(other, &digest, &envelope(&admin, "admin", RECOVERY, &digest)).is_err());
        }
        let raw = |at: i64, until: i64| format!(r#"{{"not_after":{until},"recovery":"{digest}","signed_at":{at}}}"#).into_bytes();
        assert_eq!(recovery_request(&raw(100, 190), 150).unwrap(), (digest.clone(), 190));
        assert!(recovery_request(&raw(100, 190), 190).is_err());
        assert!(recovery_request(&raw(100, 190), 99).is_err());
        assert!(recovery_request(&raw(100, 191), 150).is_err());
        assert!(recovery_request(br#"{"recovery":"x","signed_at":100,"not_after":190}"#, 150).is_err());
    }
    #[test]
    fn admin_unfreeze_cannot_swap_with_actions_or_documents() {
        crate::denylist::enable_test_site();
        let a = SigningKey::from_bytes(&[1;32]);
        let b = SigningKey::from_bytes(&[2;32]);
        let pins = PublicPins::new(a.verifying_key().to_bytes(), b.verifying_key().to_bytes()).unwrap();
        let m = crate::manifest::tests::manifest(spud_proto::types::ManifestKind::Unfreeze,
            spud_proto::types::QuarantineLevel::Q2, spud_proto::types::LeaseMode::Lease, 1000);
        let raw = crate::manifest::canonical_bytes(&m).unwrap();
        assert!(action_request(&raw,1000).is_err());
        assert!(unfreeze_request(&raw,999).is_err());
        assert!(unfreeze_request(&raw,1090).is_err());
        let d = unfreeze_request(&raw,1000).unwrap().1;
        let env = envelope(&b,"admin",UNFREEZE,&d);
        let approval = approval::Approval { manifest_digest:d.clone(), received_at:1000, envelope:env.clone() };
        assert!(approval::verify_approval(&m,&approval,&pins).is_ok());
        for domain in [DOCUMENTS,crate::namespace::MANIFEST] {
            assert!(pins.verify(domain,&d,&env).is_err());
            let mut bad = approval.clone(); bad.envelope = envelope(&b,"admin",domain,&d);
            assert!(approval::verify_approval(&m,&bad,&pins).is_err());
        }
        let mut bad = approval.clone(); bad.envelope = envelope(&a,"approve",crate::namespace::MANIFEST,&d);
        assert!(approval::verify_approval(&m,&bad,&pins).is_err());
        let mut other = m.clone(); other.kind = spud_proto::types::ManifestKind::Activate;
        assert!(approval::verify_approval(&other,&approval,&pins).is_err());
    }
    #[test]
    fn exact_request_refuses_unknown_shape_and_expiry() {
        crate::denylist::enable_test_site();
        let manifest = crate::manifest::tests::manifest(spud_proto::types::ManifestKind::Activate,
            spud_proto::types::QuarantineLevel::Q2, spud_proto::types::LeaseMode::Lease, 1000);
        let raw = crate::manifest::canonical_bytes(&manifest).unwrap();
        assert_eq!(action_request(&raw, 1000).unwrap().1, manifest.digest().unwrap());
        for now in [999,1090,1091] { assert!(action_request(&raw, now).is_err()); }
        let mut value = spud_proto::to_value(&manifest).unwrap();
        if let spud_proto::Value::Object(ref mut object) = value { object.insert("unknown".into(), spud_proto::Value::Null); }
        assert!(action_request(spud_proto::canonical(&value).unwrap().as_bytes(), 1000).is_err());
        assert!(action_request(&vec![b' '; 131073], 1000).is_err());
    }
    #[test]
    fn selected_method_has_no_fallback_and_requires_full_downgrade_wait() {
        use crate::approval_methods::{ApprovalMethod, SelectedVerifier, check_method_change};
        struct Refuse;
        impl SignatureVerifier for Refuse {
            fn verify(&self, _: &str, _: &Sha256Hex, _: &SignatureEnvelope) -> Result<VerifiedSignature, Rejected> { Err(Rejected::new("selected_refused")) }
        }
        assert_eq!(ApprovalMethod::from_config(Some("two-codes")).unwrap(), ApprovalMethod::TwoCodes);
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let digest = Sha256Hex::zero();
        let env = envelope(&key, "approve", crate::namespace::MANIFEST, &digest);
        assert_eq!(SelectedVerifier { method: ApprovalMethod::TwoCodes, verifier: &Refuse }.verify(crate::namespace::MANIFEST, &digest, &env).unwrap_err().code(), "selected_refused");
        for current in [ApprovalMethod::HardwareKey, ApprovalMethod::OneHardwareKey, ApprovalMethod::CodePerNode] {
            assert_eq!(check_method_change(current, ApprovalMethod::TwoCodes, Some(current), 0, 86399).unwrap_err().code(), "approval_method_pending");
            check_method_change(current, ApprovalMethod::TwoCodes, Some(current), 0, 86400).unwrap();
        }
    }
}
