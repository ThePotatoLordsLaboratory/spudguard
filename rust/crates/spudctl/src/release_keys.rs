//! Release pins use the executor's SSH SK wire format and flag verification.
use crate::{config::ReleaseSigner, error::{Result, ensure, rej}};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use spud_execd::sshsig::{self, FlagPolicy, SkPublicKey};
use spud_response::approval::{KeyClass, SignatureVerifier, VerifiedSignature};
use spud_proto::{Rejected, Sha256Hex, types::{SignatureAlg, SignatureEnvelope}};

pub struct ReleaseKeys(Vec<(String, KeyClass, SkPublicKey)>);
impl ReleaseKeys {
    pub fn new(pins: &[ReleaseSigner]) -> Result<Self> {
        ensure(pins.len() <= 64, "release_signer_config")?;
        let mut keys: Vec<(String, KeyClass, SkPublicKey)> = Vec::new();
        for p in pins {
            spud_proto::types::text::token(&p.key_id, 64)?;
            ensure(p.public_key.len() <= 4096, "release_signer_config")?;
            let class = match p.class.as_str() { "admin" => KeyClass::Admin, "act" => KeyClass::Act, _ => return Err(rej("release_signer_config")) };
            let blob = STANDARD.decode(&p.public_key).map_err(|_| rej("release_signer_config"))?;
            let key = SkPublicKey::parse(&blob)?;
            ensure(matches!(key, SkPublicKey::Ed25519 { .. }), "release_signer_config")?;
            ensure(!keys.iter().any(|(id, _, k)| id == &p.key_id || k.digest() == key.digest()), "release_duplicate_signer")?;
            keys.push((p.key_id.clone(), class, key));
        }
        Ok(Self(keys))
    }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
}
impl SignatureVerifier for ReleaseKeys {
    fn verify(&self, namespace: &str, digest: &Sha256Hex, e: &SignatureEnvelope) -> std::result::Result<VerifiedSignature, Rejected> {
        spud_response::approval::check_envelope_shape(e)?;
        if e.alg != SignatureAlg::SshsigSkEd25519 { return Err(Rejected::new("signature_alg_unsupported")); }
        let (id, class, key) = self.0.iter().find(|(id, _, _)| id == &e.key_id).ok_or(Rejected::new("unknown_key"))?;
        let env = sshsig::Envelope::from_armored(e.signature.as_bytes())?;
        let v = sshsig::verify(&env, namespace, digest.as_str().as_bytes(), FlagPolicy { require_up: true, require_uv: true })?;
        if v.key_digest != key.digest() { return Err(Rejected::new("signer_key_mismatch")); }
        Ok(VerifiedSignature { key_id: id.clone(), key_identity: v.key_digest, class: *class, user_presence: true, user_verification: true })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn fixture(seed: u8, id: &str, class: &str, flags: u8, digest: &Sha256Hex) -> (ReleaseSigner, SignatureEnvelope) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let key = SkPublicKey::Ed25519 { key: sk.verifying_key().to_bytes(), application: b"ssh:".to_vec() };
        let signed = sshsig::signed_data(spud_response::namespace::CODE.as_bytes(), sshsig::HashAlg::Sha512, &sshsig::HashAlg::Sha512.digest(digest.as_str().as_bytes()));
        let payload = sshsig::authenticator_payload(b"ssh:", flags, 1, &signed);
        let env = sshsig::Envelope { public_key: key.clone(), public_key_blob: key.to_blob(), namespace: spud_response::namespace::CODE.into(), hash_alg: sshsig::HashAlg::Sha512,
            signature: sshsig::SkSignature::Ed25519 { signature: sk.sign(&payload).to_bytes(), flags, counter: 1 } };
        (ReleaseSigner { key_id: id.into(), class: class.into(), public_key: STANDARD.encode(key.to_blob()) },
         SignatureEnvelope { key_id: id.into(), alg: SignatureAlg::SshsigSkEd25519, signature: sshsig::armor(&env.to_bytes()), authenticator_data: None, client_data_json: None })
    }
    #[test]
    fn configured_real_pins_require_correct_signature_digest_and_presence() {
        let digest = spud_proto::digest::sha256_hex(b"candidate");
        let (a, admin) = fixture(71, "admin", "admin", 5, &digest);
        let (b, act) = fixture(72, "act", "act", 5, &digest);
        let keys = ReleaseKeys::new(&[a.clone(), b]).unwrap();
        crate::release::verify_release_signatures(&keys, &digest, &[admin.clone(), act.clone()]).unwrap();
        assert!(crate::release::verify_release_signatures(&keys, &Sha256Hex::zero(), &[admin.clone(), act.clone()]).is_err());
        let (_, wrong) = fixture(73, "admin", "admin", 5, &digest);
        assert!(crate::release::verify_release_signatures(&keys, &digest, &[wrong, act.clone()]).is_err());
        let (_, no_uv) = fixture(71, "admin", "admin", 1, &digest);
        assert!(crate::release::verify_release_signatures(&keys, &digest, &[no_uv, act.clone()]).is_err());
        assert!(crate::release::verify_release_signatures(&ReleaseKeys::new(&[]).unwrap(), &digest, &[admin, act]).is_err());
        assert!(ReleaseKeys::new(&[a.clone(), a]).is_err());
    }
}
