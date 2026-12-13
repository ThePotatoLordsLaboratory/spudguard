//! Explicit local second verifier. CLI/default service custody remains Unqualified.
//! The caller supplies independent trusted context, a root executable digest pin,
//! and a private service-owned scratch directory. No authority or deadline is minted.
use crate::{
    plain_signers::{SignerPolicy, VerifiedSigner},
    plain_sshsig::{self as sshsig, HashAlg},
};

#[derive(Clone, Copy)]
enum Custody {
    Root,
}
impl Custody {
    fn owner(self, path: &str) -> u32 {
        let _ = path;
        match self {
            Self::Root => 0,
        }
    }
}

fn verify_envelope(env: &sshsig::Envelope, namespace: &str, message: &[u8])
    -> Result<sshsig::VerifiedSignature, Rejected>
{
    sshsig::verify(env, namespace, message, ())
}
fn output_key_type(env: &sshsig::Envelope) -> &'static str {
    let _ = env;
    "ED25519"
}

include!("sshkeygen_common.rs");
