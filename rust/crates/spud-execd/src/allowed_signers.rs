//! The pinned `allowed_signers` policy (REA "Allowed-signers policy").
//!
//! Loaded **atomically**: one malformed or unsupported line rejects the whole
//! generation (`policy_invalid`), unlike OpenSSH, which skips bad rows. Rows are
//! alternatives; a single complete row must match key, principal, namespace and
//! the inclusive time window. A global revocation set is checked independently
//! of every allowing row.
//!
//! Accepted line shape: `principals [options] keytype base64key [comment]`.
//! - principals / namespaces: comma-separated byte patterns with `*`, `?` and
//!   `!negation`, matched by a bounded non-recursive matcher;
//! - options (case-insensitive): `namespaces="…"`, `valid-after="…"`,
//!   `valid-before="…"`; `cert-authority` and anything unknown are refused;
//!   empty option tokens, duplicates and escapes are refused;
//! - key types: the two raw SK algorithms only, application exactly `ssh:`;
//! - times: `YYYYMMDDHHMMSSZ` only (full-second UTC), calendar-checked.

use crate::sshsig::{ALG_SK_ECDSA_P256, ALG_SK_ED25519, HashAlg, SK_APPLICATION, SkPublicKey as PublicKey, VerifiedSignature};

fn is_key_type(s: &str) -> bool { s == ALG_SK_ED25519 || s == ALG_SK_ECDSA_P256 }
fn parse_policy_key(blob: &[u8]) -> Result<PublicKey, Rejected> {
    let key = PublicKey::parse(blob).map_err(|_| INVALID)?;
    if key.application() != SK_APPLICATION { return Err(INVALID); }
    Ok(key)
}

include!("signer_policy_common.rs");
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_semantics() {
        spud_response::denylist::enable_test_site();
        assert!(glob_match(b"*", b""));
        assert!(glob_match(b"a*c", b"abbbc"));
        assert!(glob_match(b"a?c", b"abc"));
        assert!(!glob_match(b"a?c", b"ac"));
        assert!(glob_match(b"*@spudguard", b"k-act@spudguard"));
        assert!(!glob_match(b"*@spudguard", b"k-act@spudguardx"));
        assert!(!glob_match(b"ABC", b"abc"));
        // Adversarial pattern stays bounded (non-recursive).
        let p = b"*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        assert!(!glob_match(p, &[b'a'; 255]));
    }

    #[test]
    fn pattern_lists_need_positive_and_honour_negation() {
        spud_response::denylist::enable_test_site();
        let l = PatternList::parse("*@spudguard,!evil@spudguard").unwrap();
        assert!(l.matches(b"k-act@spudguard"));
        assert!(!l.matches(b"evil@spudguard"));
        assert!(!l.matches(b"k-act@elsewhere"));
        assert!(PatternList::parse("!x").is_err());
        assert!(PatternList::parse("a,,b").is_err());
        assert!(PatternList::parse("a b").is_err());
        assert!(PatternList::parse("").is_err());
    }

    #[test]
    fn time_format_is_strict() {
        spud_response::denylist::enable_test_site();
        assert_eq!(parse_time("20261102000000Z").unwrap(), 1_793_577_600);
        assert_eq!(parse_time("20240229235959Z").unwrap(), 1_709_251_199);
        for bad in [
            "20230229000000Z",
            "20261302000000Z",
            "20261100000000Z",
            "20261102240000Z",
            "20261102006000Z",
            "20261102000060Z",
            "20261102000000",
            "202611020000Z",
            "20261102",
            "20261102000000z",
            "2026110200000+Z",
            "19700101000000Z",
        ] {
            assert!(parse_time(bad).is_err(), "{bad}");
        }
    }
}
