//! Independent in-process FIDO verification plus second-verifier agreement.
pub use crate::sshkeygen::SecondVerifier as IndependentVerifier;
use crate::{
    allowed_signers::SignerPolicy,
    sshkeygen::SecondVerifier,
    sshsig::{self, FlagPolicy},
};
use spud_proto::types::{SignatureAlg, SignatureEnvelope};
use spud_proto::{Rejected, Sha256Hex};
use spud_response::approval::{KeyClass, SignatureVerifier, VerifiedSignature};
pub struct PinnedSigner {
    pub id: String,
    pub principal: String,
    pub class: KeyClass,
    /// Exact canonical SK public-key digest pinned by trusted configuration.
    pub key_digest: [u8; 32],
}
pub struct Verifier<'a> {
    pub policy: &'a SignerPolicy,
    pub keys: &'a [PinnedSigner],
    pub second: &'a dyn SecondVerifier,
    pub now: i64,
}
impl Verifier<'_> {
    /// One-key mode has exactly one action pin and no other policy keys.
    pub fn validate_one_key(&self) -> Result<(), Rejected> {
        self.validate_config()?;
        let [pin] = self.keys else { return Err(Rejected::new("one_key_config_invalid")); };
        if pin.class != KeyClass::Act
            || self.policy.rows().iter().any(|r| r.key.digest() != pin.key_digest) {
            return Err(Rejected::new("one_key_config_invalid"));
        }
        Ok(())
    }
    /// Validate the entire trusted role configuration, including wildcard policy rows.
    /// Run at config load; verify repeats this because callers may construct this seam directly.
    pub fn validate_config(&self) -> Result<(), Rejected> {
        if self.keys.is_empty() || self.keys.len() > 256 {
            return Err(Rejected::new("signer_config_invalid"));
        }
        for (i, pin) in self.keys.iter().enumerate() {
            spud_proto::types::text::token(&pin.id, 64)?;
            spud_proto::types::text::token(&pin.principal, 255)?;
            for other in self.keys.iter().take(i) {
                if other.id == pin.id {
                    return Err(Rejected::new("duplicate_key_id"));
                }
                if other.class != pin.class && other.key_digest == pin.key_digest {
                    return Err(Rejected::new("cross_role_key_overlap"));
                }
            }
            let mut found = false;
            for row in self.policy.rows() {
                if row.principals.matches(pin.principal.as_bytes()) {
                    if row.key.digest() != pin.key_digest {
                        return Err(Rejected::new("principal_key_overlap"));
                    }
                    found = true;
                }
            }
            if !found {
                return Err(Rejected::new("signer_pin_unmatched"));
            }
        }
        Ok(())
    }
}
impl SignatureVerifier for Verifier<'_> {
    fn verify(
        &self,
        namespace: &str,
        digest: &Sha256Hex,
        e: &SignatureEnvelope,
    ) -> Result<VerifiedSignature, Rejected> {
        self.validate_config()?;
        spud_response::approval::check_envelope_shape(e)?;
        if e.alg != SignatureAlg::SshsigSkEd25519 {
            return Err(Rejected::new("signature_alg_unsupported"));
        }
        let pinned = self.keys.iter().find(|p| p.id == e.key_id).ok_or(Rejected::new("unknown_key"))?;
        // AM-A pins presence-bearing keys. Software/range/auto need separate profiles.
        if !pinned.class.requires_presence() {
            return Err(Rejected::new("key_profile_unsupported"));
        }
        let env = sshsig::Envelope::from_armored(e.signature.as_bytes())?;
        if !matches!(
            (&env.public_key, &env.signature),
            (sshsig::SkPublicKey::Ed25519 { .. }, sshsig::SkSignature::Ed25519 { .. })
        ) {
            return Err(Rejected::new("signature_alg_unsupported"));
        }
        let v = sshsig::verify(
            &env,
            namespace,
            digest.as_str().as_bytes(),
            FlagPolicy { require_up: true, require_uv: true },
        )?;
        if v.key_digest != pinned.key_digest {
            return Err(Rejected::new("signer_key_mismatch"));
        }
        let signer = self.policy.authorize(&v, &pinned.principal, namespace, self.now)?;
        self.second.verify(e.signature.as_bytes(), digest.as_str().as_bytes(), &signer)?;
        Ok(VerifiedSignature {
            key_identity: signer.key_digest,
            key_id: pinned.id.clone(),
            class: pinned.class,
            user_presence: true,
            user_verification: true,
        })
    }
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};
    struct Second {
        fail: bool,
        signature: Vec<u8>,
        message: Vec<u8>,
    }
    impl SecondVerifier for Second {
        fn verify(&self, s: &[u8], m: &[u8], _: &crate::allowed_signers::VerifiedSigner) -> Result<(), Rejected> {
            if self.fail || s != self.signature || m != self.message {
                Err(Rejected::new("independent_verifier_failed"))
            } else {
                Ok(())
            }
        }
    }
    pub(crate) fn signed(flags: u8, d: &Sha256Hex) -> (SignerPolicy, String) {
        signed_ns(flags, d, crate::NAMESPACE_MANIFEST)
    }
    fn signed_ns(flags: u8, d: &Sha256Hex, namespace: &str) -> (SignerPolicy, String) {
        let key = SigningKey::from_bytes(&[19; 32]);
        let public_key =
            sshsig::SkPublicKey::Ed25519 { key: key.verifying_key().to_bytes(), application: b"ssh:".to_vec() };
        let t = sshsig::signed_data(
            namespace.as_bytes(),
            sshsig::HashAlg::Sha512,
            &sshsig::HashAlg::Sha512.digest(d.as_str().as_bytes()),
        );
        let a = sshsig::authenticator_payload(b"ssh:", flags, 1, &t);
        let signature = sshsig::SkSignature::Ed25519 { signature: key.sign(&a).to_bytes(), flags, counter: 1 };
        let blob = public_key.to_blob();
        let row = format!(
            "fixture namespaces=\"{}\" {} {}\n",
            namespace,
            public_key.algorithm(),
            base64::engine::general_purpose::STANDARD.encode(&blob)
        );
        let policy = SignerPolicy::parse(row.as_bytes()).unwrap();
        let env = sshsig::Envelope {
            public_key,
            public_key_blob: blob,
            namespace: namespace.into(),
            hash_alg: sshsig::HashAlg::Sha512,
            signature,
        };
        (policy, sshsig::armor(&env.to_bytes()))
    }
    #[test]
    fn both_verifiers_must_agree_over_identical_bytes() {
        spud_response::denylist::enable_test_site();
        let digest = spud_proto::digest::sha256_hex(b"synthetic-manifest");
        let (policy, signature) = signed(5, &digest);
        let mut second = Second {
            fail: false,
            signature: signature.as_bytes().to_vec(),
            message: digest.as_str().as_bytes().to_vec(),
        };
        let keys = [PinnedSigner {
            id: "fixture".into(),
            principal: "fixture".into(),
            class: KeyClass::Act,
            key_digest: policy.rows()[0].key.digest(),
        }];
        let e = SignatureEnvelope {
            alg: SignatureAlg::SshsigSkEd25519,
            key_id: "fixture".into(),
            signature,
            authenticator_data: None,
            client_data_json: None,
        };
        Verifier { policy: &policy, keys: &keys, second: &second, now: 1000 }
            .verify(crate::NAMESPACE_MANIFEST, &digest, &e)
            .unwrap();
        second.fail = true;
        assert_eq!(
            Verifier { policy: &policy, keys: &keys, second: &second, now: 1000 }
                .verify(crate::NAMESPACE_MANIFEST, &digest, &e)
                .unwrap_err()
                .code(),
            "independent_verifier_failed"
        );
        let wrong = Sha256Hex::zero();
        assert!(
            Verifier { policy: &policy, keys: &keys, second: &second, now: 1000 }
                .verify(crate::NAMESPACE_MANIFEST, &wrong, &e)
                .is_err()
        );
    }
    #[test]
    fn authenticated_missing_uv_and_revoked_signer_refused() {
        spud_response::denylist::enable_test_site();
        let digest = Sha256Hex::zero();
        let (policy, signature) = signed(1, &digest);
        let keys = [PinnedSigner {
            id: "fixture".into(),
            principal: "fixture".into(),
            class: KeyClass::Act,
            key_digest: policy.rows()[0].key.digest(),
        }];
        let second = Second {
            fail: false,
            signature: signature.as_bytes().to_vec(),
            message: digest.as_str().as_bytes().to_vec(),
        };
        let e = SignatureEnvelope {
            alg: SignatureAlg::SshsigSkEd25519,
            key_id: "fixture".into(),
            signature,
            authenticator_data: None,
            client_data_json: None,
        };
        assert_eq!(
            Verifier { policy: &policy, keys: &keys, second: &second, now: 1 }
                .verify(crate::NAMESPACE_MANIFEST, &digest, &e)
                .unwrap_err()
                .code(),
            "missing_uv"
        );
        let (policy, signature) = signed(5, &digest);
        let env = sshsig::Envelope::from_armored(signature.as_bytes()).unwrap();
        let revoked = format!("{}\n", sshsig::key_label(&env.public_key.digest()));
        let policy = policy.with_revoked(revoked.as_bytes()).unwrap();
        let e = SignatureEnvelope { signature, ..e };
        assert_eq!(
            Verifier { policy: &policy, keys: &keys, second: &second, now: 1 }
                .verify(crate::NAMESPACE_MANIFEST, &digest, &e)
                .unwrap_err()
                .code(),
            "signer_revoked"
        );
    }
    #[test]
    fn one_key_roles_flags_and_namespace_separation() {
        let digest = Sha256Hex::zero();
        for namespace in [crate::NAMESPACE_MANIFEST, crate::one_key::DOCUMENTS] {
            for flags in [0, 1, 4, 5] {
                let (policy, signature) = signed_ns(flags, &digest, namespace);
                let keys = [PinnedSigner { id: "fixture".into(), principal: "fixture".into(), class: KeyClass::Act, key_digest: policy.rows()[0].key.digest() }];
                let second = Second { fail: false, signature: signature.as_bytes().to_vec(), message: digest.as_str().as_bytes().to_vec() };
                let v = Verifier { policy: &policy, keys: &keys, second: &second, now: 1000 };
                v.validate_one_key().unwrap();
                let e = SignatureEnvelope { alg: SignatureAlg::SshsigSkEd25519, key_id: "fixture".into(), signature, authenticator_data: None, client_data_json: None };
                assert_eq!(v.verify(namespace, &digest, &e).is_ok(), flags == 5);
                let other = if namespace == crate::NAMESPACE_MANIFEST { crate::one_key::DOCUMENTS } else { crate::NAMESPACE_MANIFEST };
                assert!(v.verify(other, &digest, &e).is_err());
                assert!(v.verify("wrong@spudguard", &digest, &e).is_err());
                let empty = Verifier { keys: &[], ..v };
                assert!(empty.validate_one_key().is_err());
                let extra = [PinnedSigner { id: "second".into(), principal: "fixture".into(), class: KeyClass::Act, key_digest: keys[0].key_digest }, PinnedSigner { id: "fixture".into(), principal: "fixture".into(), class: KeyClass::Act, key_digest: keys[0].key_digest }];
                assert!(Verifier { keys: &extra, ..v }.validate_one_key().is_err());
            }
        }
    }

}
