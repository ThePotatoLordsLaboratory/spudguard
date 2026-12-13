//! Explicit local second verifier. CLI/default service custody remains Unqualified.
//! The caller supplies independent trusted context, a root executable digest pin,
//! and a private service-owned scratch directory. No authority or deadline is minted.
use crate::{
    allowed_signers::{SignerPolicy, VerifiedSigner},
    sshsig::{self, HashAlg},
};

#[derive(Clone, Copy)]
enum Custody {
    Root,
    // Only nested sg-cargo unit tests can select fixture custody.
    #[cfg(test)]
    SandboxFixture,
}
impl Custody {
    fn owner(self, path: &str) -> u32 {
        let _ = path;
        match self {
            Self::Root => 0,
            #[cfg(test)]
            Self::SandboxFixture => if path == "/" { nix::unistd::geteuid().as_raw() } else { 65534 },
        }
    }
}

fn verify_envelope(env: &sshsig::Envelope, namespace: &str, message: &[u8])
    -> Result<sshsig::VerifiedSignature, Rejected>
{
    sshsig::verify(env, namespace, message, sshsig::FlagPolicy::OWNER)
}
fn output_key_type(env: &sshsig::Envelope) -> &'static str {
    match env.public_key {
        sshsig::SkPublicKey::Ed25519 { .. } => "ED25519-SK",
        sshsig::SkPublicKey::EcdsaP256 { .. } => "ECDSA-SK",
    }
}

include!("sshkeygen_common.rs");

#[cfg(test)]
#[path = "sshkeygen_tests.rs"]
mod tests;
