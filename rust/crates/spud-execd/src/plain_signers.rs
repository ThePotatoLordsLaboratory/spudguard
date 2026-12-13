//! Strict plain Ed25519 allowed-signers policy; separate from SK policy.
use crate::plain_sshsig::{ALG_ED25519, HashAlg, PublicKey, VerifiedSignature};

fn is_key_type(s: &str) -> bool { s == ALG_ED25519 }
fn parse_policy_key(blob: &[u8]) -> Result<PublicKey, Rejected> {
    PublicKey::parse(blob).map_err(|_| INVALID)
}

include!("signer_policy_common.rs");

#[cfg(test)]
mod class_separation_tests {
    use super::*;
    use crate::wire::put_string;

    #[test]
    fn policies_refuse_the_other_key_class_even_with_a_mislabelled_row() {
        spud_response::denylist::enable_test_site();
        let point = ed25519_dalek::SigningKey::from_bytes(&[13; 32]).verifying_key().to_bytes();
        let mut plain = Vec::new();
        put_string(&mut plain, ALG_ED25519.as_bytes());
        put_string(&mut plain, &point);
        let mut hardware = Vec::new();
        put_string(&mut hardware, crate::sshsig::ALG_SK_ED25519.as_bytes());
        put_string(&mut hardware, &point);
        put_string(&mut hardware, crate::sshsig::SK_APPLICATION);
        for blob in [&plain, &hardware] {
            for label in [ALG_ED25519, crate::sshsig::ALG_SK_ED25519] {
                let row = format!("owner {label} {}\n", base64::engine::general_purpose::STANDARD.encode(blob));
                let plain_result = SignerPolicy::parse(row.as_bytes());
                let hardware_result = crate::allowed_signers::SignerPolicy::parse(row.as_bytes());
                if blob == &plain && label == ALG_ED25519 {
                    assert!(plain_result.is_ok());
                } else {
                    assert_eq!(plain_result.unwrap_err().code(), "policy_invalid");
                }
                if blob == &hardware && label == crate::sshsig::ALG_SK_ED25519 {
                    assert!(hardware_result.is_ok());
                } else {
                    assert_eq!(hardware_result.unwrap_err().code(), "policy_invalid");
                }
            }
        }
    }
}
