//! Standalone v2 black-box clear tickets and settlement results.

use crate::clear::{SigningKey, clear_key_id};
use crate::error::{WireError, ensure};
use crate::ids::{DeviceId, parse_hex_exact};
use crate::msg::WIRE_V2_LIMITS;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize};
use spud_proto::canonical::{self, v2};
use spud_proto::strict::{self, Limits};

pub const CLEAR_TICKET_V2_SCHEMA: &str = "spudguard.blackbox.clear.v2";
pub const CLEAR_RESULT_V2_SCHEMA: &str = "spudguard.blackbox.clear.result.v2";
const SIGNING_DOMAIN: &[u8] = b"spudguard.blackbox.clear.sig.v2\0";
pub const MAX_CLEAR_TICKET_V2_LIFETIME_MS: i64 = 60_000;
/// Matches the legacy clear inbox cap. Applies to the entire encoded record.
pub const MAX_CLEAR_V2_BYTES: usize = 8 * 1024;
const V2_LIMITS: v2::V2Limits = v2::V2Limits { max_bytes: MAX_CLEAR_V2_BYTES, ..WIRE_V2_LIMITS };

macro_rules! wire_enum {
    ($(#[$meta:meta])* pub enum $name:ident { $($variant:ident => $code:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub enum $name { $(#[serde(rename = $code)] $variant,)+ }

        impl $name {
            pub const fn code(self) -> &'static str {
                match self { $(Self::$variant => $code,)+ }
            }

            pub fn parse(code: &str) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)+
                    _ => None,
                }
            }

            #[cfg(test)]
            const ALL: &'static [Self] = &[$(Self::$variant,)+];
        }

        impl TryFrom<String> for $name {
            type Error = &'static str;

            fn try_from(code: String) -> Result<Self, Self::Error> {
                Self::parse(&code).ok_or("clear_invalid")
            }
        }
    };
}

wire_enum! {
    /// Checkpoint labels from the sensor's `spud-agent/src/blackbox/proof.rs` (`Pressure::labels`)
    /// and the manager's `spudd/src/auto_clear/wire.rs` (`state_claims` and checkpoint decode).
    pub enum ClearProofState {
        Recording => "recording",
        ClearWanted => "clear_wanted",
        FullWaiting => "full_waiting",
        PausedFreeSpace => "paused_free_space",
    }
}

wire_enum! {
    /// Non-null cause labels from the sensor's `spud-agent/src/blackbox/proof.rs` (`Pressure::labels`)
    /// and the manager's `spudd/src/auto_clear/wire.rs` (`state_claims` and checkpoint decode).
    pub enum ClearProofCause {
        Bytes => "bytes",
        Segments => "segments",
        FreeSpace => "free_space",
    }
}

wire_enum! {
    /// A refusal asserts zero removal. Once an intent may have been published, recover its
    /// outcome or leave the grant outstanding for custody.
    pub enum ClearResultStatus {
        Applied => "applied",
        AlreadyApplied => "already_applied",
        Refused => "refused",
    }
}

wire_enum! {
    /// Stable refusal codes shared by the sensor and manager.
    pub enum ClearRefusal {
        Invalid => "clear_invalid",
        TooLarge => "clear_too_large",
        IntegerRange => "clear_integer_range",
        Schema => "clear_schema",
        NoKey => "clear_no_key",
        Key => "clear_key",
        KeyId => "clear_key_id",
        Signature => "clear_signature",
        Device => "clear_device",
        RequestId => "clear_request_id",
        TicketNo => "clear_ticket_no",
        Lifetime => "clear_lifetime",
        NotYetValid => "clear_not_yet_valid",
        Epoch => "clear_epoch",
        Replayed => "clear_replayed",
        PullActive => "clear_pull_active",
        OperatorHold => "clear_operator_hold",
        Disabled => "clear_disabled",
        IntentPending => "clear_intent_pending",
        Paused => "clear_paused",
        FloorUnknown => "clear_floor_unknown",
        HeadMismatch => "clear_head_mismatch",
        SeqMismatch => "clear_seq_mismatch",
        StateMismatch => "clear_state_mismatch",
        CauseMismatch => "clear_cause_mismatch",
        PressureUnproven => "clear_pressure_unproven",
        Bounds => "clear_bounds",
        ThroughChain => "clear_through_chain",
        ChainMismatch => "clear_chain_mismatch",
        SealUnreadable => "clear_seal_unreadable",
        SealDigest => "clear_seal_digest",
        WindowMismatch => "clear_window_mismatch",
        RetentionWindow => "clear_retention_window",
        ClockUnqualified => "clear_clock_unqualified",
        RateLimit => "clear_rate_limit",
        Expired => "clear_expired",
        ProofUnready => "clear_proof_unready",
        EpochUnclean => "clear_epoch_unclean",
    }
}

impl From<ClearRefusal> for WireError {
    fn from(refusal: ClearRefusal) -> Self {
        Self::Rejected(refusal.code())
    }
}

/// Signed v2 grant for a single sealed segment and an exact live proof sample.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClearTicketV2Body {
    pub schema: String,
    pub device: DeviceId,
    /// Fingerprint of the manager's clear key, as returned by [`clear_key_id`].
    pub key_id: String,
    pub box_epoch: String,
    pub proof_head: String,
    pub proof_seq: i64,
    pub state: ClearProofState,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub cause: Option<ClearProofCause>,
    pub segment: i64,
    pub through_chain: String,
    pub file_sha256: String,
    pub file_bytes: i64,
    pub protected_from_ms: i64,
    pub protected_to_ms: i64,
    pub clock_error_ms: i64,
    pub issued_ms: i64,
    pub expires_ms: i64,
    pub ticket_no: i64,
    pub request_id: String,
}

/// The body and its Ed25519 signature, encoded as lowercase hex.
/// Output is canonical. Strict input accepts and normalizes alternate whitespace, member order,
/// escapes and `-0`.
/// Two tickets are the same ticket exactly when their digests are equal. Never compare raw input
/// bytes to establish ticket identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlackboxClearTicketV2 {
    pub body: ClearTicketV2Body,
    pub signature: String,
}

impl ClearTicketV2Body {
    /// Check shape and declared bounds.
    pub fn validate(&self) -> Result<(), WireError> {
        ensure(self.schema == CLEAR_TICKET_V2_SCHEMA, ClearRefusal::Schema.code())?;
        ensure(parse_hex_exact::<8>(&self.key_id).is_some(), ClearRefusal::KeyId.code())?;
        ensure(parse_hex_exact::<8>(&self.box_epoch).is_some(), ClearRefusal::Epoch.code())?;
        ensure(parse_hex_exact::<16>(&self.request_id).is_some(), ClearRefusal::RequestId.code())?;
        ensure(parse_hex_exact::<32>(&self.proof_head).is_some(), ClearRefusal::Invalid.code())?;
        ensure(self.proof_seq >= 0, ClearRefusal::Invalid.code())?;
        ensure(parse_hex_exact::<32>(&self.through_chain).is_some(), ClearRefusal::ThroughChain.code())?;
        ensure(parse_hex_exact::<32>(&self.file_sha256).is_some(), ClearRefusal::SealDigest.code())?;
        ensure(self.segment >= 1 && self.file_bytes >= 1, ClearRefusal::Bounds.code())?;
        ensure(self.ticket_no >= 1, ClearRefusal::TicketNo.code())?;
        ensure(self.protected_from_ms <= self.protected_to_ms, ClearRefusal::WindowMismatch.code())?;
        ensure(self.clock_error_ms >= 0, ClearRefusal::ClockUnqualified.code())?;
        let lifetime = self.expires_ms.checked_sub(self.issued_ms);
        ensure(
            lifetime.is_some_and(|ms| (1..=MAX_CLEAR_TICKET_V2_LIFETIME_MS).contains(&ms)),
            ClearRefusal::Lifetime.code(),
        )
    }

    /// The domain tag followed by the canonical v2 body.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let mut bytes = SIGNING_DOMAIN.to_vec();
        bytes.extend(v2::to_vec_serialize(self, &V2_LIMITS).map_err(decode_error)?);
        Ok(bytes)
    }
}

impl BlackboxClearTicketV2 {
    /// Check shape and declared bounds.
    pub fn validate(&self) -> Result<(), WireError> {
        self.body.validate()?;
        self.signature_bytes()?;
        Ok(())
    }

    /// Encode the canonical envelope. The schema is in the signed body.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let bytes = canonical::to_vec_serialize(self).map_err(|_| ClearRefusal::Invalid)?;
        check_size(&bytes)?;
        Ok(bytes)
    }

    /// Strictly decode the bounded envelope and validate its shape.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        check_size(bytes)?;
        let limits =
            Limits { allow_floats: false, max_depth: v2::MAX_DEPTH, ..Limits::with_max_bytes(MAX_CLEAR_V2_BYTES) };
        let value = strict::parse(bytes, &limits).map_err(|error| decode_error(error.into()))?;
        let body = value.get("body").ok_or(ClearRefusal::Invalid)?;
        v2::validate(body, &V2_LIMITS).map_err(decode_error)?;
        let ticket: Self = spud_proto::from_value(value).map_err(|_| ClearRefusal::Invalid)?;
        ticket.validate()?;
        Ok(ticket)
    }

    fn signature_bytes(&self) -> Result<[u8; 64], WireError> {
        parse_hex_exact(&self.signature).ok_or(WireError::Crypto(ClearRefusal::Signature.code()))
    }

    /// Lower-case hex SHA-256 over the signing bytes (domain tag, then canonical body)
    /// followed by the 64 raw signature bytes.
    pub fn digest(&self) -> Result<String, WireError> {
        let mut bytes = self.body.signing_bytes()?;
        bytes.extend(self.signature_bytes()?);
        Ok(spud_proto::digest::sha256_hex(&bytes).as_str().to_owned())
    }

    /// Verify with the locally pinned public key and authenticated device identity.
    /// The caller supplies qualified time. The validity interval is `issued_ms..expires_ms`.
    /// Live state, replay protection and other execution policy are checked by the sensor.
    pub fn verify(&self, key_hex: &str, device: &DeviceId, now_ms: i64) -> Result<(), WireError> {
        let bytes = self.body.signing_bytes()?;
        let signature = Signature::from_bytes(&self.signature_bytes()?);
        let key_error = WireError::Crypto(ClearRefusal::Key.code());
        let key = parse_hex_exact::<32>(key_hex).ok_or_else(|| key_error.clone())?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| key_error.clone())?;
        if key.is_weak() {
            return Err(key_error);
        }

        key.verify_strict(&bytes, &signature).map_err(|_| WireError::Crypto(ClearRefusal::Signature.code()))?;
        ensure(self.body.key_id == clear_key_id(key_hex), ClearRefusal::KeyId.code())?;
        ensure(self.body.device.ct_eq(device), ClearRefusal::Device.code())?;
        ensure(now_ms >= self.body.issued_ms, ClearRefusal::NotYetValid.code())?;
        ensure(now_ms < self.body.expires_ms, ClearRefusal::Expired.code())
    }
}

pub fn sign_clear_ticket_v2(body: ClearTicketV2Body, key: &SigningKey) -> Result<BlackboxClearTicketV2, WireError> {
    let signature = key.sign(&body.signing_bytes()?);
    Ok(BlackboxClearTicketV2 { body, signature: hex::encode(signature.to_bytes()) })
}

/// Unsigned settlement record carried in the sensor's authenticated session.
/// Correlation fields are mandatory. A ticket too malformed to give usable correlation data
/// produces only a diagnostic outside this type.
/// Output is canonical. Strict input accepts and normalizes alternate whitespace, member order,
/// escapes and `-0`.
/// Two tickets are the same ticket exactly when their digests are equal. Never compare raw input
/// bytes to establish ticket identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlackboxClearResultV2 {
    pub schema: String,
    pub device: DeviceId,
    pub box_epoch: String,
    pub request_id: String,
    pub ticket_no: i64,
    pub ticket_digest: String,
    pub segment: i64,
    pub file_sha256: String,
    pub status: ClearResultStatus,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub refusal: Option<ClearRefusal>,
    pub removed: i64,
    /// Omitted together with `pre_head` only for a `clear_proof_unready` refusal.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub pre_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub pre_head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub post_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub post_head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub accepted_ms: Option<i64>,
}

// Optional settlement fields are omitted or carry a value. Explicit null is invalid.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(deserializer: D) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl BlackboxClearResultV2 {
    /// Check field shapes and the relationship between status and settlement fields.
    pub fn validate(&self) -> Result<(), WireError> {
        ensure(self.schema == CLEAR_RESULT_V2_SCHEMA, ClearRefusal::Schema.code())?;
        ensure(parse_hex_exact::<8>(&self.box_epoch).is_some(), ClearRefusal::Epoch.code())?;
        ensure(parse_hex_exact::<16>(&self.request_id).is_some(), ClearRefusal::RequestId.code())?;
        ensure(self.ticket_no >= 1, ClearRefusal::TicketNo.code())?;
        ensure(self.segment >= 1, ClearRefusal::Bounds.code())?;
        ensure(parse_hex_exact::<32>(&self.file_sha256).is_some(), ClearRefusal::SealDigest.code())?;

        let applied = self.status != ClearResultStatus::Refused;
        let pre_optional = !applied && self.refusal == Some(ClearRefusal::ProofUnready);
        ensure(
            parse_hex_exact::<32>(&self.ticket_digest).is_some()
                && (self.pre_seq.is_some() || pre_optional)
                && self.pre_seq.is_some() == self.pre_head.is_some()
                && self.pre_head.as_ref().is_none_or(|head| parse_hex_exact::<32>(head).is_some())
                && self.post_head.as_ref().is_none_or(|head| parse_hex_exact::<32>(head).is_some())
                && self.removed == i64::from(applied)
                && self.refusal.is_some() != applied
                && self.post_seq.is_some() == applied
                && self.post_head.is_some() == applied
                && self.accepted_ms.is_some() == applied
                && self.pre_seq.is_none_or(|seq| seq >= 0)
                && self.post_seq.is_none_or(|post| self.pre_seq.is_some_and(|pre| pre < post))
                && self.accepted_ms.is_none_or(|ms| ms >= 0),
            ClearRefusal::Invalid.code(),
        )
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        Ok(v2::to_vec_serialize(self, &V2_LIMITS).map_err(decode_error)?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let result: Self = v2::from_slice(bytes, &V2_LIMITS).map_err(decode_error)?;
        result.validate()?;
        Ok(result)
    }
}

fn check_size(bytes: &[u8]) -> Result<(), WireError> {
    ensure(bytes.len() <= MAX_CLEAR_V2_BYTES, ClearRefusal::TooLarge.code())
}

fn decode_error(error: v2::V2Error) -> ClearRefusal {
    match error {
        v2::V2Error::TooLarge => ClearRefusal::TooLarge,
        v2::V2Error::IntegerRange
        | v2::V2Error::Parse(strict::ParseError { kind: strict::ParseErrorKind::IntegerTooLong, .. }) => {
            ClearRefusal::IntegerRange
        }
        _ => ClearRefusal::Invalid,
    }
}

#[cfg(test)]
mod tests;
