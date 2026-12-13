//! Strict plain Ed25519 SSHSIG. No authenticator flags or counter exist here.
use crate::wire::{Reader, put_string};
use sha2::{Digest, Sha256};
use spud_proto::Rejected;
pub use crate::sshsig::{HashAlg, MAX_ARMOR_BYTES, MAX_IDENT_BYTES, MAX_MESSAGE_BYTES};
pub const ALG_ED25519: &str = "ssh-ed25519";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);
impl PublicKey {
    pub fn parse(blob: &[u8]) -> Result<Self, Rejected> {
        let mut r = Reader::new(blob);
        if r.string(64)? != ALG_ED25519.as_bytes() { return Err(Rejected::new("unsupported_algorithm")); }
        let key = Self(r.string(32)?.try_into().map_err(|_| Rejected::new("invalid_key"))?);
        r.finish()?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&key.0).map_err(|_| Rejected::new("invalid_key"))?;
        if vk.is_weak() { return Err(Rejected::new("invalid_key")); }
        Ok(key)
    }
    pub fn algorithm(&self) -> &'static str { ALG_ED25519 }
    pub fn to_blob(&self) -> Vec<u8> {
        let mut out = Vec::new(); put_string(&mut out, ALG_ED25519.as_bytes()); put_string(&mut out, &self.0); out
    }
    pub fn digest(&self) -> [u8;32] { Sha256::digest(self.to_blob()).into() }
}
pub struct Envelope {
    pub public_key: PublicKey,
    pub public_key_blob: Vec<u8>,
    pub namespace: String,
    pub hash_alg: HashAlg,
    signature: [u8;64],
}
impl Envelope {
    pub fn from_armored(raw: &[u8]) -> Result<Self, Rejected> {
        let bin = crate::sshsig::dearmor(raw)?;
        let mut r = Reader::new(&bin);
        if r.take(6)? != b"SSHSIG" { return Err(Rejected::new("malformed_wire")); }
        if r.u32()? != 1 { return Err(Rejected::new("unsupported_version")); }
        let public_key_blob = r.string(1024)?.to_vec();
        let public_key = PublicKey::parse(&public_key_blob)?;
        let ns = r.string(MAX_IDENT_BYTES)?;
        let namespace = crate::sshsig::text_ident(ns, "namespace_invalid")?;
        if !r.string(16384)?.is_empty() { return Err(Rejected::new("unsupported_reserved")); }
        let hash_alg = HashAlg::parse(r.string(16)?)?;
        let mut sig = Reader::new(r.string(256)?);
        if sig.string(64)? != ALG_ED25519.as_bytes() { return Err(Rejected::new("signature_algorithm_mismatch")); }
        let signature = sig.string(64)?.try_into().map_err(|_| Rejected::new("invalid_signature"))?;
        sig.finish()?; r.finish()?;
        let vetted = ssh_key::SshSig::from_pem(raw).map_err(|_| Rejected::new("sshsig_framing_rejected"))?;
        if vetted.algorithm().as_str() != ALG_ED25519 || vetted.namespace() != namespace || vetted.signature_bytes() != signature {
            return Err(Rejected::new("noncanonical_envelope"));
        }
        Ok(Self {public_key, public_key_blob, namespace, hash_alg, signature})
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub algorithm: &'static str,
    pub public_key: PublicKey,
    pub key_digest: [u8;32],
    pub namespace: String,
    pub hash_alg: HashAlg,
    pub message_digest: Vec<u8>,
    // Always zero: software signatures carry no hardware evidence.
    pub flags: u8,
    pub counter: u32,
}
pub fn verify(env: &Envelope, namespace: &str, message: &[u8], _: ()) -> Result<VerifiedSignature, Rejected> {
    if namespace != env.namespace { return Err(Rejected::new("namespace_mismatch")); }
    if message.len() > MAX_MESSAGE_BYTES { return Err(Rejected::new("input_too_large")); }
    let message_digest = env.hash_alg.digest(message);
    let data = crate::sshsig::signed_data(namespace.as_bytes(), env.hash_alg, &message_digest);
    let key = ed25519_dalek::VerifyingKey::from_bytes(&env.public_key.0).map_err(|_| Rejected::new("invalid_key"))?;
    key.verify_strict(&data, &ed25519_dalek::Signature::from_bytes(&env.signature)).map_err(|_| Rejected::new("invalid_signature"))?;
    Ok(VerifiedSignature { algorithm: ALG_ED25519, public_key: env.public_key.clone(), key_digest: env.public_key.digest(), namespace: namespace.into(), hash_alg: env.hash_alg, message_digest, flags:0, counter:0 })
}
