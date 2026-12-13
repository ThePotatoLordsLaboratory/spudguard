//! Computer-held SSH key approval. Caller holds the shared writer lock.
use crate::{admission::PinnedSigner, plain_signers::SignerPolicy, plain_sshkeygen::SecondVerifier};
use spud_proto::{Rejected, Sha256Hex, types::{SignatureAlg, SignatureEnvelope}};
use spud_response::approval::{KeyClass, SignatureVerifier, VerifiedSignature};
pub(crate) const DOCUMENTS: &str = "documents-ssh-key@spudguard";
pub(crate) struct Verifier<'a> {
    pub policy: &'a SignerPolicy,
    pub keys: &'a [PinnedSigner],
    pub second: &'a dyn SecondVerifier,
    pub now: i64,
}
impl Verifier<'_> {
    pub fn validate_config(&self) -> Result<(), Rejected> {
        let [pin] = self.keys else { return Err(Rejected::new("ssh_key_config_invalid")); };
        spud_proto::types::text::token(&pin.id,64)?;
        spud_proto::types::text::token(&pin.principal,255)?;
        if pin.class != KeyClass::SshKey || self.policy.rows().is_empty()
            || self.policy.rows().iter().any(|r| r.key.digest() != pin.key_digest || !r.principals.matches(pin.principal.as_bytes())) {
            return Err(Rejected::new("ssh_key_config_invalid"));
        }
        Ok(())
    }
}
impl SignatureVerifier for Verifier<'_> {
    fn verify(&self, namespace: &str, digest: &Sha256Hex, e: &SignatureEnvelope) -> Result<VerifiedSignature, Rejected> {
        self.validate_config()?;
        if namespace != DOCUMENTS && namespace != spud_response::namespace::MANIFEST { return Err(Rejected::new("namespace_not_allowed")); }
        spud_response::approval::check_envelope_shape(e)?;
        if e.alg != SignatureAlg::SshsigEd25519 { return Err(Rejected::new("signature_alg_unsupported")); }
        let [pin] = self.keys else { return Err(Rejected::new("ssh_key_config_invalid")); };
        if e.key_id != pin.id { return Err(Rejected::new("unknown_key")); }
        let env = crate::plain_sshsig::Envelope::from_armored(e.signature.as_bytes())?;
        let verified = crate::plain_sshsig::verify(&env,namespace,digest.as_str().as_bytes(),())?;
        if verified.key_digest != pin.key_digest { return Err(Rejected::new("signer_key_mismatch")); }
        let signer = self.policy.authorize(&verified,&pin.principal,namespace,self.now)?;
        self.second.verify(e.signature.as_bytes(),digest.as_str().as_bytes(),&signer)?;
        Ok(VerifiedSignature {key_id:pin.id.clone(),key_identity:pin.key_digest,class:KeyClass::SshKey,user_presence:false,user_verification:false})
    }
}
/// Consume the document binding before notification/timestamp publication. A
/// crash may require owner recovery but can never reuse a confirmation or age it.
pub(crate) fn consume_confirmation(root: &std::path::Path, binding: &Sha256Hex) -> Result<(),Rejected> {
    let path = crate::state_custody::confirmation_for_write(root, "ssh-key-confirmation-consumed-", binding)?;
    crate::privfile::create_private_file_excl(&path, b"consumed\n")
        .map_err(|_| Rejected::new("document_confirmation_replay"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use base64::Engine as _;
    struct Second(bool);
    impl SecondVerifier for Second {
        fn verify(&self, _: &[u8], _: &[u8], _: &crate::plain_signers::VerifiedSigner) -> Result<(),Rejected> {
            if self.0 { Ok(()) } else { Err(Rejected::new("independent_verifier_failed")) }
        }
    }
    #[test]
    fn plain_algorithm_roles_domains_and_independent_agreement() {
        let key = SigningKey::from_bytes(&[81;32]);
        let mut blob = Vec::new();
        crate::wire::put_string(&mut blob,b"ssh-ed25519");
        crate::wire::put_string(&mut blob,key.verifying_key().as_bytes());
        let policy = SignerPolicy::parse(format!("owner namespaces=\"manifest@spudguard,{DOCUMENTS}\" ssh-ed25519 {}\n",base64::engine::general_purpose::STANDARD.encode(&blob)).as_bytes()).unwrap();
        let mut keys = [PinnedSigner {id:"owner".into(),principal:"owner".into(),class:KeyClass::SshKey,key_digest:crate::plain_sshsig::PublicKey::parse(&blob).unwrap().digest()}];
        let digest = Sha256Hex::zero();
        for ns in [DOCUMENTS,spud_response::namespace::MANIFEST] {
            let hash = crate::sshsig::HashAlg::Sha512;
            let data = crate::sshsig::signed_data(ns.as_bytes(),hash,&hash.digest(digest.as_str().as_bytes()));
            let mut sig = Vec::new(); crate::wire::put_string(&mut sig,b"ssh-ed25519"); crate::wire::put_string(&mut sig,&key.sign(&data).to_bytes());
            let mut wire = b"SSHSIG".to_vec(); wire.extend_from_slice(&1u32.to_be_bytes());
            for field in [&blob[..],ns.as_bytes(),b"",b"sha512",&sig] { crate::wire::put_string(&mut wire,field); }
            let mut e = SignatureEnvelope {alg:SignatureAlg::SshsigEd25519,key_id:"owner".into(),signature:crate::sshsig::armor(&wire),authenticator_data:None,client_data_json:None};
            let v = Verifier {policy:&policy,keys:&keys,second:&Second(true),now:1000};
            let verified = v.verify(ns,&digest,&e).unwrap();
            assert!(!verified.user_presence && !verified.user_verification);
            assert_eq!(verified.class,KeyClass::SshKey);
            assert!(crate::sshsig::Envelope::from_armored(e.signature.as_bytes()).is_err());
            assert!(v.verify("registry@spudguard",&digest,&e).is_err());
            let other = if ns == DOCUMENTS {spud_response::namespace::MANIFEST} else {DOCUMENTS};
            assert!(v.verify(other,&digest,&e).is_err());
            assert!(Verifier {second:&Second(false),..v}.verify(ns,&digest,&e).is_err());
            for alg in [SignatureAlg::SshsigSkEd25519,SignatureAlg::AutoEd25519,SignatureAlg::ApproverEd25519V1,SignatureAlg::WebauthnEs256] {
                e.alg = alg; assert!(v.verify(ns,&digest,&e).is_err());
            }
        }
        for class in [KeyClass::Act,KeyClass::Admin,KeyClass::Rel,KeyClass::Test,KeyClass::Auto,KeyClass::Totp,KeyClass::TwoCodeApprove] {
            keys[0].class = class;
            assert!(Verifier {policy:&policy,keys:&keys,second:&Second(true),now:1000}.validate_config().is_err());
        }
        keys[0].class = KeyClass::SshKey;
        assert!(Verifier {policy:&policy,keys:&[],second:&Second(true),now:1000}.validate_config().is_err());
        let extra = [PinnedSigner {id:"second".into(),principal:"owner".into(),class:KeyClass::SshKey,key_digest:keys[0].key_digest},PinnedSigner {id:"owner".into(),principal:"owner".into(),class:KeyClass::SshKey,key_digest:keys[0].key_digest}];
        assert!(Verifier {policy:&policy,keys:&extra,second:&Second(true),now:1000}.validate_config().is_err());
    }
    #[test]
    fn document_consumption_survives_restart_and_wait_cannot_shorten() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap(); std::fs::set_permissions(root.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        consume_confirmation(root.path(),&Sha256Hex::zero()).unwrap();
        assert!(consume_confirmation(root.path(),&Sha256Hex::zero()).is_err());
        assert!(crate::one_key::pending(100,86499,86400).is_err());
        assert!(crate::one_key::pending(100,86500,86400).is_ok());
    }
}
