//! Key classes, the signature-verification seam and approval binding
//! (QUARANTINE-AND-REMEDIATION.md §5.1, §5.2, §5.4).
//!
//! The real AM-A verifier (SSHSIG with a FIDO2 `sk-ssh-ed25519` key: both
//! `ssh-keygen -Y verify` and an in-process `verify_strict` must accept, and the
//! UP and UV flags are parsed from the SSHSIG blob) lives in `spud-execd`
//! (`sg-verify`) and implements [`SignatureVerifier`]. AM-B (WebAuthn ES256) is
//! later. This module provides:
//!
//! - [`KeyClass`] and the per-class kind rules (K-rel signs only lease release);
//! - [`Ed25519Keyring`]: the `auto-ed25519` verifier (R4 only; never reports
//!   user presence or verification);
//! - [`Approval`] and [`verify_approval`]: the envelope must be over exactly the
//!   manifest digest in namespace `manifest@spudguard`.
//!
//! No custom cryptography: `ed25519-dalek` `verify_strict` over a
//! namespace-separated message ([`signed_message`]).

use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use spud_proto::types::text::token;
use spud_proto::types::{ActionManifest, LeaseMode, ManifestKind, SignatureAlg, SignatureEnvelope};
use spud_proto::{Rejected, Sha256Hex};

/// Maximum armoured/base64 signature length accepted from an envelope.
pub const MAX_SIGNATURE_TEXT: usize = 16 * 1024;

/// Authority class of a pinned key (Q&R §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyClass {
    /// K-act: action authority.
    Act,
    /// Plain computer-held SSH key; never reports hardware presence.
    SshKey,
    /// Executor-local phone authenticator approval; no hardware presence claim.
    Totp,
    /// Approver software key: activation, renewal and release only.
    TwoCodeApprove,
    /// K-admin: registry/policy/code, always co-signed by K-act.
    Admin,
    /// K-backup: replaces a lost key with node-console presence (never manifests).
    Backup,
    /// K-rel: early release of **leases** only (AM-B, OD-29).
    Rel,
    /// R4 automatic key (Q1 leases only; disabled by policy until R4).
    Auto,
    /// Canary-harness software key: range and disposable targets only.
    Test,
}

impl KeyClass {
    /// Whether this class may sign `kind` in `mode` (Q&R §5.5 step 3).
    pub fn may_sign(self, kind: ManifestKind, mode: LeaseMode) -> bool {
        match self {
            KeyClass::Act | KeyClass::Totp | KeyClass::Test => true,
            // Software keys with no presence check stay on expiring leases. A hold
            // never expires, and neither class may sign the hold release.
            KeyClass::TwoCodeApprove => {
                matches!(kind, ManifestKind::Activate | ManifestKind::Renew | ManifestKind::Release)
                    && mode == LeaseMode::Lease
            }
            KeyClass::SshKey => {
                matches!(kind, ManifestKind::Activate | ManifestKind::Renew | ManifestKind::Release | ManifestKind::Unfreeze)
                    && mode == LeaseMode::Lease
            }
            KeyClass::Rel => kind == ManifestKind::Release && mode == LeaseMode::Lease,
            KeyClass::Auto => {
                matches!(kind, ManifestKind::Activate | ManifestKind::Renew | ManifestKind::Release)
                    && mode == LeaseMode::Lease
            }
            KeyClass::Admin | KeyClass::Backup => false,
        }
    }

    /// Whether signatures of this class must carry hardware user presence and
    /// verification (FIDO UP and UV).
    pub fn requires_presence(self) -> bool {
        matches!(self, KeyClass::Act | KeyClass::Admin | KeyClass::Backup | KeyClass::Rel)
    }
}

/// The result of a successful verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSignature {
    /// Pinned key identifier.
    pub key_id: String,
    /// SHA-256 of the authenticated public key, derived by the verifier. Never an envelope claim.
    pub key_identity: [u8; 32],
    /// Class.
    pub class: KeyClass,
    /// FIDO UP flag (bit 0) or equivalent.
    pub user_presence: bool,
    /// FIDO UV flag (bit 2) or equivalent.
    pub user_verification: bool,
}

/// Verifies an envelope over a digest in a namespace. Implementations must use
/// pinned keys only and return a stable code on failure (`unknown_key`,
/// `namespace_not_allowed`, `signature_invalid`, …).
pub trait SignatureVerifier {
    /// Configured method, when using the executor menu.
    fn method(&self) -> Option<crate::approval_methods::ApprovalMethod> { None }
    /// Verify `envelope` over `digest` in `namespace`.
    fn verify(
        &self,
        namespace: &str,
        digest: &Sha256Hex,
        envelope: &SignatureEnvelope,
    ) -> Result<VerifiedSignature, Rejected>;
}

/// The message an Ed25519 key signs: `SPUDGUARD-SIG-V1\n<namespace>\n<digest hex>`.
pub fn signed_message(namespace: &str, digest: &Sha256Hex) -> Vec<u8> {
    let mut out = Vec::with_capacity(17 + namespace.len() + 1 + 64);
    out.extend_from_slice(b"SPUDGUARD-SIG-V1\n");
    out.extend_from_slice(namespace.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(digest.as_str().as_bytes());
    out
}

/// Stable identity of an authenticated software Ed25519 key.
pub fn ed25519_identity(key: &VerifyingKey) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(key.as_bytes()).into()
}

/// A pinned Ed25519 key.
#[derive(Clone, Debug)]
pub struct PinnedEd25519 {
    /// Key identifier.
    pub key_id: String,
    /// Class.
    pub class: KeyClass,
    /// Public key.
    pub key: VerifyingKey,
    /// Namespaces this key may sign in (allowed_signers `namespaces=`).
    pub namespaces: Vec<&'static str>,
}

/// `auto-ed25519` verifier over pinned keys. Never reports UP/UV, so it can
/// never satisfy a class that [`KeyClass::requires_presence`].
#[derive(Clone, Debug, Default)]
pub struct Ed25519Keyring {
    keys: Vec<PinnedEd25519>,
}

impl Ed25519Keyring {
    /// Empty keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin a key. Codes: `invalid_key_id`, `duplicate_key_id`, `namespace_unknown`.
    pub fn pin(&mut self, key: PinnedEd25519) -> Result<(), Rejected> {
        token(&key.key_id, 64).map_err(|_| Rejected::new("invalid_key_id"))?;
        if self.keys.iter().any(|k| k.key_id == key.key_id) {
            return Err(Rejected::new("duplicate_key_id"));
        }
        if key.namespaces.is_empty() || key.namespaces.iter().any(|n| !crate::namespace::ALL.contains(n)) {
            return Err(Rejected::new("namespace_unknown"));
        }
        if self.keys.iter().any(|k| k.key == key.key && k.class != key.class) {
            return Err(Rejected::new("cross_role_key_overlap"));
        }
        self.keys.push(key);
        Ok(())
    }
}

/// Decode a standard base64 Ed25519 signature (exactly 64 bytes).
pub fn decode_ed25519_signature(text: &str) -> Result<Signature, Rejected> {
    if text.is_empty() || text.len() > 128 {
        return Err(Rejected::new("invalid_signature_encoding"));
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(text.as_bytes())
        .map_err(|_| Rejected::new("invalid_signature_encoding"))?;
    let bytes: [u8; 64] = raw.as_slice().try_into().map_err(|_| Rejected::new("invalid_signature_encoding"))?;
    Ok(Signature::from_bytes(&bytes))
}

/// Shared envelope checks: bounded fields, no WebAuthn parts on non-WebAuthn algs.
pub fn check_envelope_shape(envelope: &SignatureEnvelope) -> Result<(), Rejected> {
    token(&envelope.key_id, 64).map_err(|_| Rejected::new("invalid_key_id"))?;
    if envelope.signature.is_empty() || envelope.signature.len() > MAX_SIGNATURE_TEXT {
        return Err(Rejected::new("invalid_signature_encoding"));
    }
    let webauthn_parts = envelope.authenticator_data.is_some() || envelope.client_data_json.is_some();
    match envelope.alg {
        SignatureAlg::WebauthnEs256
            if !(envelope.authenticator_data.is_some() && envelope.client_data_json.is_some()) =>
        {
            Err(Rejected::new("envelope_shape"))
        }
        SignatureAlg::SshsigEd25519 | SignatureAlg::SshsigSkEd25519 | SignatureAlg::AutoEd25519 | SignatureAlg::ApproverEd25519V1 if webauthn_parts => {
            Err(Rejected::new("envelope_shape"))
        }
        _ => Ok(()),
    }
}

impl SignatureVerifier for Ed25519Keyring {
    fn verify(
        &self,
        namespace: &str,
        digest: &Sha256Hex,
        envelope: &SignatureEnvelope,
    ) -> Result<VerifiedSignature, Rejected> {
        check_envelope_shape(envelope)?;
        if envelope.alg != SignatureAlg::AutoEd25519 {
            return Err(Rejected::new("signature_alg_unsupported"));
        }
        let key = self.keys.iter().find(|k| k.key_id == envelope.key_id).ok_or(Rejected::new("unknown_key"))?;
        if !key.namespaces.contains(&namespace) {
            return Err(Rejected::new("namespace_not_allowed"));
        }
        let sig = decode_ed25519_signature(&envelope.signature)?;
        key.key
            .verify_strict(&signed_message(namespace, digest), &sig)
            .map_err(|_| Rejected::new("signature_invalid"))?;
        Ok(VerifiedSignature {
            key_identity: ed25519_identity(&key.key),
            key_id: key.key_id.clone(),
            class: key.class,
            user_presence: false,
            user_verification: false,
        })
    }
}

/// An approval as the desk stores it (Q&R §7.2 step 3). The desk verifies it
/// for display only; the executor's verification is the one that counts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// Digest of the signed manifest.
    pub manifest_digest: Sha256Hex,
    /// Signature envelope.
    pub envelope: SignatureEnvelope,
    /// Unix seconds when the desk received it.
    pub received_at: i64,
}

/// Verify that `approval` is a signature over exactly `manifest`, by a class
/// allowed to sign that kind, with presence when the class needs it.
/// Codes: `approval_digest_mismatch`, `key_class_kind`, `user_presence_required`,
/// plus the verifier's codes.
pub fn verify_approval(
    manifest: &ActionManifest,
    approval: &Approval,
    verifier: &dyn SignatureVerifier,
) -> Result<VerifiedSignature, Rejected> {
    if verifier.method().is_some_and(|m| !m.info().scope.admits(manifest.kind)) {
        return Err(Rejected::new("recovery_only_method"));
    }
    let digest = manifest.digest().map_err(|_| Rejected::new("manifest_encoding"))?;
    if digest != approval.manifest_digest {
        return Err(Rejected::new("approval_digest_mismatch"));
    }
    // Admin software authority is limited to this exact control and distinct domain.
    if manifest.kind == ManifestKind::Unfreeze
        && verifier.method() == Some(crate::approval_methods::ApprovalMethod::TwoCodes) {
        let v = verifier.verify(crate::two_codes::UNFREEZE, &digest, &approval.envelope)?;
        if v.class != KeyClass::Admin { return Err(Rejected::new("key_class_kind")); }
        return Ok(v);
    }
    let v = verifier.verify(crate::namespace::MANIFEST, &digest, &approval.envelope)?;
    check_signer(&v, manifest.kind, manifest.mode)?;
    Ok(v)
}

/// Two-key Unfreeze requires independent K-act and K-admin over the exact manifest.
/// Both hardware verifications must report UP and UV. No document signature works here.
pub fn verify_unfreeze_cosignature(manifest: &ActionManifest, approval: &Approval,
    admin: &SignatureEnvelope, verifier: &dyn SignatureVerifier) -> Result<(), Rejected> {
    if manifest.kind != ManifestKind::Unfreeze { return Err(Rejected::new("key_class_kind")); }
    let act = verify_approval(manifest, approval, verifier)?;
    let admin = verifier.verify(crate::namespace::MANIFEST, &approval.manifest_digest, admin)?;
    if act.class != KeyClass::Act || admin.class != KeyClass::Admin
        || act.key_identity == admin.key_identity || !(admin.user_presence && admin.user_verification) {
        return Err(Rejected::new("unfreeze_cosignature_required"));
    }
    Ok(())
}

/// Class/kind and presence rules for a verified manifest signer.
pub fn check_signer(v: &VerifiedSignature, kind: ManifestKind, mode: LeaseMode) -> Result<(), Rejected> {
    if !v.class.may_sign(kind, mode) {
        return Err(Rejected::new("key_class_kind"));
    }
    if v.class.requires_presence() && !(v.user_presence && v.user_verification) {
        return Err(Rejected::new("user_presence_required"));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use spud_proto::Value;

    /// Simulates the execd FIDO verifier: Ed25519 + reports UP/UV for
    /// presence-bearing classes. Test-only.
    pub(crate) struct TestVerifier {
        pub(crate) keys: Vec<(String, KeyClass, VerifyingKey)>,
    }

    impl SignatureVerifier for TestVerifier {
        fn verify(
            &self,
            namespace: &str,
            digest: &Sha256Hex,
            envelope: &SignatureEnvelope,
        ) -> Result<VerifiedSignature, Rejected> {
            check_envelope_shape(envelope)?;
            let (id, class, key) =
                self.keys.iter().find(|(id, ..)| *id == envelope.key_id).ok_or(Rejected::new("unknown_key"))?;
            let sig = decode_ed25519_signature(&envelope.signature)?;
            key.verify_strict(&signed_message(namespace, digest), &sig)
                .map_err(|_| Rejected::new("signature_invalid"))?;
            let presence = class.requires_presence();
            Ok(VerifiedSignature {
                key_identity: ed25519_identity(key),
                key_id: id.clone(),
                class: *class,
                user_presence: presence,
                user_verification: presence,
            })
        }
    }

    pub(crate) struct TestKeys {
        pub(crate) act: SigningKey,
        pub(crate) admin: SigningKey,
        pub(crate) rel: SigningKey,
        pub(crate) test: SigningKey,
        pub(crate) auto: SigningKey,
    }

    impl TestKeys {
        pub(crate) fn new() -> Self {
            TestKeys {
                act: SigningKey::from_bytes(&[1u8; 32]),
                admin: SigningKey::from_bytes(&[2u8; 32]),
                rel: SigningKey::from_bytes(&[3u8; 32]),
                test: SigningKey::from_bytes(&[4u8; 32]),
                auto: SigningKey::from_bytes(&[5u8; 32]),
            }
        }

        pub(crate) fn verifier(&self) -> TestVerifier {
            TestVerifier {
                keys: vec![
                    ("k-act".into(), KeyClass::Act, self.act.verifying_key()),
                    ("k-admin".into(), KeyClass::Admin, self.admin.verifying_key()),
                    ("k-rel".into(), KeyClass::Rel, self.rel.verifying_key()),
                    ("k-test".into(), KeyClass::Test, self.test.verifying_key()),
                    ("k-auto".into(), KeyClass::Auto, self.auto.verifying_key()),
                ],
            }
        }
    }

    pub(crate) fn sign(
        key: &SigningKey,
        key_id: &str,
        namespace: &str,
        digest: &Sha256Hex,
        alg: SignatureAlg,
    ) -> SignatureEnvelope {
        let sig = key.sign(&signed_message(namespace, digest));
        SignatureEnvelope {
            alg,
            key_id: key_id.into(),
            signature: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            authenticator_data: None,
            client_data_json: None,
        }
    }

    pub(crate) fn sign_doc(key: &SigningKey, key_id: &str, body: &Value) -> SignatureEnvelope {
        sign(
            key,
            key_id,
            crate::namespace::REGISTRY,
            &spud_proto::digest::digest_value(body),
            SignatureAlg::SshsigSkEd25519,
        )
    }

    #[test]
    fn unfreeze_requires_both_independent_hardware_roles() {
        crate::denylist::enable_test_site();
        let keys = TestKeys::new(); let verifier = keys.verifier();
        let m = crate::manifest::tests::manifest(ManifestKind::Unfreeze,
            spud_proto::types::QuarantineLevel::Q2, LeaseMode::Lease,1000);
        let d = m.digest().unwrap();
        let act = sign(&keys.act,"k-act",crate::namespace::MANIFEST,&d,SignatureAlg::SshsigSkEd25519);
        let admin = sign(&keys.admin,"k-admin",crate::namespace::MANIFEST,&d,SignatureAlg::SshsigSkEd25519);
        let a = Approval { manifest_digest:d.clone(),envelope:act.clone(),received_at:1000 };
        verify_unfreeze_cosignature(&m,&a,&admin,&verifier).unwrap();
        assert!(verify_unfreeze_cosignature(&m,&a,&act,&verifier).is_err());
        let doc = sign(&keys.admin,"k-admin",crate::namespace::REGISTRY,&d,SignatureAlg::SshsigSkEd25519);
        assert!(verify_unfreeze_cosignature(&m,&a,&doc,&verifier).is_err());
        let mut changed = m.clone(); changed.not_after -= 1;
        assert!(verify_unfreeze_cosignature(&changed,&a,&admin,&verifier).is_err());
    }

    fn keyring(keys: &TestKeys) -> Ed25519Keyring {
        let mut ring = Ed25519Keyring::new();
        ring.pin(PinnedEd25519 {
            key_id: "k-auto".into(),
            class: KeyClass::Auto,
            key: keys.auto.verifying_key(),
            namespaces: vec![crate::namespace::MANIFEST],
        })
        .unwrap();
        ring
    }

    #[test]
    fn keyring_verifies_namespace_and_key() {
        crate::denylist::enable_test_site();
        let keys = TestKeys::new();
        let ring = keyring(&keys);
        let d = spud_proto::digest::sha256_hex(b"manifest");
        let env = sign(&keys.auto, "k-auto", crate::namespace::MANIFEST, &d, SignatureAlg::AutoEd25519);
        let v = ring.verify(crate::namespace::MANIFEST, &d, &env).unwrap();
        assert_eq!(v.class, KeyClass::Auto);
        assert!(!v.user_presence && !v.user_verification);
        // Wrong namespace: refused even with a valid signature for that namespace.
        let env_reg = sign(&keys.auto, "k-auto", crate::namespace::REGISTRY, &d, SignatureAlg::AutoEd25519);
        assert_eq!(ring.verify(crate::namespace::REGISTRY, &d, &env_reg).unwrap_err().code(), "namespace_not_allowed");
        // Signature for another namespace does not verify here.
        assert_eq!(ring.verify(crate::namespace::MANIFEST, &d, &env_reg).unwrap_err().code(), "signature_invalid");
        // Wrong digest.
        let other = spud_proto::digest::sha256_hex(b"other");
        assert_eq!(ring.verify(crate::namespace::MANIFEST, &other, &env).unwrap_err().code(), "signature_invalid");
        // Unknown key, wrong alg, bad encoding.
        let mut e = env.clone();
        e.key_id = "k-nobody".into();
        assert_eq!(ring.verify(crate::namespace::MANIFEST, &d, &e).unwrap_err().code(), "unknown_key");
        let mut e = env.clone();
        e.alg = SignatureAlg::SshsigSkEd25519;
        assert_eq!(ring.verify(crate::namespace::MANIFEST, &d, &e).unwrap_err().code(), "signature_alg_unsupported");
        let mut e = env.clone();
        e.signature = "AAAA".into();
        assert_eq!(ring.verify(crate::namespace::MANIFEST, &d, &e).unwrap_err().code(), "invalid_signature_encoding");
        let mut e = env;
        e.authenticator_data = Some("x".into());
        assert_eq!(ring.verify(crate::namespace::MANIFEST, &d, &e).unwrap_err().code(), "envelope_shape");
    }

    #[test]
    fn key_class_rules() {
        crate::denylist::enable_test_site();
        use ManifestKind::*;
        assert!(KeyClass::Rel.may_sign(Release, LeaseMode::Lease));
        assert!(!KeyClass::Rel.may_sign(ReleaseHold, LeaseMode::Hold));
        assert!(!KeyClass::Rel.may_sign(Activate, LeaseMode::Lease));
        assert!(!KeyClass::Rel.may_sign(Release, LeaseMode::Hold));
        assert!(!KeyClass::Admin.may_sign(Activate, LeaseMode::Lease));
        assert!(!KeyClass::Backup.may_sign(Release, LeaseMode::Lease));
        assert!(!KeyClass::Auto.may_sign(Hold, LeaseMode::Hold));
        assert!(!KeyClass::Auto.may_sign(Escalate, LeaseMode::Lease));
        assert!(KeyClass::Act.may_sign(RemediateApply, LeaseMode::Hold));
        for kind in [Activate, Renew, Release, Unfreeze] {
            assert!(KeyClass::SshKey.may_sign(kind, LeaseMode::Lease));
            assert!(!KeyClass::SshKey.may_sign(kind, LeaseMode::Hold));
        }
        for kind in [Hold, ReleaseHold, Escalate, Stepdown, RemediateApply] {
            assert!(!KeyClass::SshKey.may_sign(kind, LeaseMode::Lease));
        }
        assert!(KeyClass::TwoCodeApprove.may_sign(Activate, LeaseMode::Lease));
        assert!(!KeyClass::TwoCodeApprove.may_sign(Activate, LeaseMode::Hold));
        let v = VerifiedSignature {
            key_identity: [1; 32],
            key_id: "k".into(),
            class: KeyClass::Act,
            user_presence: true,
            user_verification: false,
        };
        assert_eq!(check_signer(&v, Activate, LeaseMode::Lease).unwrap_err().code(), "user_presence_required");
    }

    proptest::proptest! {
        #[test]
        fn signature_decoding_never_panics(s in ".{0,200}") {
        crate::denylist::enable_test_site();
            let _ = decode_ed25519_signature(&s);
        }
    }
}

#[cfg(test)]
mod binding_tests {
    use super::tests::{TestKeys, sign};
    use super::*;
    #[test]
    fn a_signature_over_one_containment_cannot_authorize_another_binding() {
        crate::denylist::enable_test_site();
        let keys = TestKeys::new();
        let mut m = crate::manifest::tests::manifest(
            ManifestKind::ReleaseHold,
            spud_proto::types::QuarantineLevel::Q2,
            LeaseMode::Hold,
            1000,
        );
        let digest = m.digest().unwrap();
        let mut a = Approval {
            manifest_digest: digest.clone(),
            envelope: sign(&keys.act, "k-act", crate::namespace::MANIFEST, &digest, SignatureAlg::SshsigSkEd25519),
            received_at: 1000,
        };
        verify_approval(&m, &a, &keys.verifier()).unwrap();
        m.containment_id = Some(spud_proto::types::LeaseId::new_v4());
        m = crate::manifest::seal(m).unwrap();
        assert_eq!(verify_approval(&m, &a, &keys.verifier()).unwrap_err().code(), "approval_digest_mismatch");
        a.manifest_digest = m.digest().unwrap();
        assert_eq!(verify_approval(&m, &a, &keys.verifier()).unwrap_err().code(), "signature_invalid");
    }
}
