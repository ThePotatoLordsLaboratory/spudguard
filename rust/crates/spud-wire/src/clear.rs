//! Black-box clear tickets (protocol version 3, D6).
//!
//! A sensor never deletes black-box data on its own. Only a ticket signed by the manager's
//! clear key clears it: exactly the sealed segments `from_segment..=through_segment` of the box
//! named by `box_epoch`, and only when the ticket names the chain value the sensor holds for
//! `through_segment` and the id of the sensor's own key, so a ticket clears exactly what the
//! manager saw. The sensor's public key comes from its own local settings and can never be set
//! or replaced remotely.
//!
//! Signing controls deletion through the clear interface on an intact sensor. Nobody can clear
//! a box remotely or by posing as the manager. The chain exposes a change or a cut when it is
//! checked against the manager's own stored checkpoints or against pulled bytes. A person with
//! root on the machine can still delete or alter the files, and a compromised sensor can keep
//! reporting an old chain head; that is found at the next pull, not before. The mechanism that
//! preserves evidence is the early pull to the manager when a case names the machine.

use crate::error::{WireError, ensure};
use crate::ids::{DeviceId, parse_hex_exact};
use crate::msg::WIRE_V2_LIMITS;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
/// The manager's clear signing key type (re-exported so callers need no dependency of their own).
pub use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use spud_proto::canonical::v2;

/// Schema of the signed body.
pub const CLEAR_TICKET_SCHEMA: &str = "spudguard.blackbox.clear.v1";
/// Domain separation for the signature.
const CLEAR_SIGNING_DOMAIN: &[u8] = b"spudguard.blackbox.clear.sig.v1\0";
/// The longest a ticket may live, issue to expiry (E2).
pub const MAX_CLEAR_TICKET_LIFETIME_MS: i64 = 60 * 60 * 1000;
/// The lifetime the manager's command gives a ticket unless told otherwise.
pub const DEFAULT_CLEAR_TICKET_LIFETIME_MS: i64 = 15 * 60 * 1000;
/// Clock skew allowed before a ticket's issue time.
pub const CLEAR_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

/// The signed part of a clear ticket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClearTicketBody {
    /// [`CLEAR_TICKET_SCHEMA`].
    pub schema: String,
    /// The first 16 hex of the sha256 of the signing public key ([`clear_key_id`]).
    pub key_id: String,
    /// The sensor the ticket is for.
    pub device: DeviceId,
    /// The box the ticket is for (16 hex, random when the box was made).
    pub box_epoch: String,
    /// The oldest sealed segment the manager believes the box holds; the sensor refuses the
    /// ticket when its own oldest sealed segment is another.
    pub from_segment: i64,
    /// Clear exactly the sealed segments `from_segment..=through_segment`.
    pub through_segment: i64,
    /// The sensor's chain value for `through_segment` (64 lowercase hex).
    pub through_chain: String,
    /// Rises with every ticket the manager issues for the device.
    pub ticket_no: i64,
    /// Unique per ticket (128 random bits, 32 hex); in the manager's audit row and the result.
    pub request_id: String,
    pub issued_ms: i64,
    pub expires_ms: i64,
}

/// A clear ticket: the body and the manager's Ed25519 signature over it (128 hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlackboxClearTicket {
    pub body: ClearTicketBody,
    pub signature: String,
}

impl ClearTicketBody {
    /// Shape checks only (no clock, no key).
    pub fn validate(&self) -> Result<(), WireError> {
        ensure(self.schema == CLEAR_TICKET_SCHEMA, "clear_schema")?;
        ensure(is_lower_hex(&self.key_id, 16), "clear_key_id")?;
        ensure(is_lower_hex(&self.box_epoch, 16), "clear_epoch")?;
        ensure(is_lower_hex(&self.request_id, 32), "clear_request_id")?;
        ensure(self.from_segment >= 1 && self.through_segment >= self.from_segment, "clear_bounds")?;
        ensure(is_lower_hex(&self.through_chain, 64), "clear_through_chain")?;
        ensure(self.ticket_no >= 1, "clear_ticket_no")?;
        ensure(
            self.issued_ms >= 0
                && self.expires_ms > self.issued_ms
                && self.expires_ms.saturating_sub(self.issued_ms) <= MAX_CLEAR_TICKET_LIFETIME_MS,
            "clear_lifetime",
        )
    }

    /// The bytes the manager signs: a domain tag, then canonical v2 of the body.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let mut out = CLEAR_SIGNING_DOMAIN.to_vec();
        out.extend_from_slice(&v2::to_vec_serialize(self, &WIRE_V2_LIMITS)?);
        Ok(out)
    }
}

impl BlackboxClearTicket {
    /// Shape checks only.
    pub fn validate(&self) -> Result<(), WireError> {
        self.body.validate()?;
        ensure(parse_hex_exact::<64>(&self.signature).is_some(), "clear_signature")
    }

    /// sha256 (hex) of the signing bytes and the signature: names this exact ticket.
    pub fn digest(&self) -> Result<String, WireError> {
        let mut bytes = self.body.signing_bytes()?;
        bytes.extend_from_slice(self.signature.as_bytes());
        Ok(spud_proto::digest::sha256_hex(&bytes).as_str().to_owned())
    }

    /// Check the signature against `key_hex` (the sensor's local `clear_key`), and that the
    /// ticket names `device` and is valid at `now_ms`. Ticket number and chain value are the
    /// sensor's to check against its own state. Each failure has a fixed code.
    pub fn verify(&self, key_hex: &str, device: &DeviceId, now_ms: i64) -> Result<(), WireError> {
        self.validate()?;
        let key = parse_hex_exact::<32>(key_hex).ok_or(WireError::Crypto("clear_key"))?;
        let vk = VerifyingKey::from_bytes(&key).map_err(|_| WireError::Crypto("clear_key"))?;
        if vk.is_weak() {
            return Err(WireError::Crypto("clear_key"));
        }
        let sig = parse_hex_exact::<64>(&self.signature).ok_or(WireError::Crypto("clear_signature"))?;
        vk.verify_strict(&self.body.signing_bytes()?, &Signature::from_bytes(&sig))
            .map_err(|_| WireError::Crypto("clear_signature"))?;
        ensure(self.body.key_id == clear_key_id(key_hex), "clear_key_id")?;
        ensure(self.body.device.ct_eq(device), "clear_device")?;
        ensure(now_ms >= self.body.issued_ms.saturating_sub(CLEAR_CLOCK_SKEW_MS), "clear_not_yet_valid")?;
        ensure(now_ms < self.body.expires_ms, "clear_expired")
    }
}

/// Manager-side signing.
pub fn sign_clear_ticket(body: ClearTicketBody, key: &SigningKey) -> Result<BlackboxClearTicket, WireError> {
    let sig = key.sign(&body.signing_bytes()?);
    Ok(BlackboxClearTicket { body, signature: hex::encode(sig.to_bytes()) })
}

/// Public key (64 hex) of a clear signing key, for the sensor's `clear_key` setting.
pub fn clear_public_key_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

/// The key id of a public key (64 hex): the first 16 hex of its sha256 (E2).
pub fn clear_key_id(key_hex: &str) -> String {
    let raw = parse_hex_exact::<32>(key_hex).unwrap_or([0; 32]);
    let digest = spud_proto::digest::sha256_hex(&raw);
    digest.as_str().get(..16).unwrap_or_default().to_owned()
}

/// Whether `key_hex` is a usable Ed25519 public key.
pub fn is_clear_key(key_hex: &str) -> bool {
    parse_hex_exact::<32>(key_hex)
        .and_then(|k| VerifyingKey::from_bytes(&k).ok())
        .is_some_and(|vk| !vk.is_weak())
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(device: DeviceId) -> ClearTicketBody {
        ClearTicketBody {
            schema: CLEAR_TICKET_SCHEMA.into(),
            key_id: clear_key_id(&clear_public_key_hex(&SigningKey::from_bytes(&[3u8; 32]))),
            device,
            box_epoch: "0123456789abcdef".into(),
            from_segment: 2,
            request_id: "ab".repeat(16),
            through_segment: 4,
            through_chain: "ab".repeat(32),
            ticket_no: 7,
            issued_ms: 1_000_000,
            expires_ms: 1_000_000 + 3_600_000,
        }
    }

    #[test]
    fn clear_ticket_verifies_and_each_failure_has_its_code() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let other = SigningKey::from_bytes(&[4u8; 32]);
        let dev = DeviceId::from_bytes([1; 32]);
        let pk = clear_public_key_hex(&key);
        assert!(is_clear_key(&pk));
        assert!(!is_clear_key("00"));
        let t = sign_clear_ticket(body(dev), &key).unwrap();
        t.verify(&pk, &dev, 1_000_500).unwrap();
        assert_eq!(t.digest().unwrap().len(), 64);

        let forged = sign_clear_ticket(body(dev), &other).unwrap();
        assert_eq!(forged.verify(&pk, &dev, 1_000_500).unwrap_err().code(), "clear_signature");
        let mut tampered = t.clone();
        tampered.body.through_segment = 9;
        assert_eq!(tampered.verify(&pk, &dev, 1_000_500).unwrap_err().code(), "clear_signature");
        assert_eq!(t.verify(&pk, &DeviceId::from_bytes([2; 32]), 1_000_500).unwrap_err().code(), "clear_device");
        // A ticket signed for another key id is refused even with a good signature.
        let mut other_id = body(dev);
        other_id.key_id = clear_key_id(&clear_public_key_hex(&other));
        let t2 = sign_clear_ticket(other_id, &key).unwrap();
        assert_eq!(t2.verify(&pk, &dev, 1_000_500).unwrap_err().code(), "clear_key_id");
        let mut bounds = body(dev);
        bounds.from_segment = 5;
        assert_eq!(sign_clear_ticket(bounds, &key).unwrap_err().code(), "clear_bounds");
        assert_eq!(t.verify(&pk, &dev, 1_000_000 + 3_600_000).unwrap_err().code(), "clear_expired");
        assert_eq!(t.verify("zz", &dev, 1_000_500).unwrap_err().code(), "clear_key");
        let mut long = body(dev);
        long.expires_ms = long.issued_ms + MAX_CLEAR_TICKET_LIFETIME_MS + 1;
        assert_eq!(sign_clear_ticket(long, &key).unwrap_err().code(), "clear_lifetime");
    }
}
