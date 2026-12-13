//! Enrollment: owner-provisioned Ed25519 device key plus a short-lived,
//! single-use, owner-signed grant (U01 capability 1; RUST-AND-REA-PROGRAM.md §3.6.5).
//!
//! - The device key **is** the TLS client key: the device certificate (issued
//!   offline by the owner's private CA) carries the Ed25519 public key, so the
//!   TLS-authenticated [`DeviceId`] (sha256 of the SPKI) and the enrolled key
//!   are the same identity. Identity never derives from a hostname or IP claim.
//! - The grant names the asset, the device key, the manager pin, the epoch
//!   and pin generation, and an expiry of at most 24 h. It must carry valid
//!   signatures from at least **two** distinct owner authority keys
//!   (K-admin and K-act), so the manager alone can never issue one.
//! - The device proves possession of the key over a challenge bound to this
//!   TLS session (RFC 8446 exporter), the grant digest and the key.
//! - Single use, immutable asset mapping and epoch rules are enforced by the
//!   [`crate::manager::DeviceRegistry`] in one transaction.
//!
//! No password argument, no network TOFU, no automatic re-enrollment.

use crate::error::{WireError, ensure};
use crate::ids::{AssetId, DeviceId, is_canonical_uuid, is_label, parse_hex_exact};
use crate::limits::{GRANT_CLOCK_SKEW_MS, MAX_GRANT_LIFETIME_MS};
use crate::msg::{Enroll, WIRE_V2_LIMITS};
use crate::tls::SpkiPin;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use spud_proto::canonical::v2;
use spud_proto::{Sha256Hex, Value, map_of};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::Zeroizing;

/// Grant schema (signed content; provides domain separation).
pub const GRANT_SCHEMA: &str = "spudguard.wire.grant.v1";
/// Proof-of-possession challenge schema.
pub const PROOF_SCHEMA: &str = "spudguard.wire.enroll_proof.v1";
/// Maximum signatures on a grant.
pub const MAX_GRANT_SIGNATURES: usize = 4;
/// Minimum distinct authority signatures (K-admin and K-act).
pub const MIN_GRANT_THRESHOLD: usize = 2;

/// RFC 8410 SubjectPublicKeyInfo prefix for Ed25519.
const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
/// RFC 8410 PKCS#8 v1 prefix for an Ed25519 private key.
const ED25519_PKCS8_V1_PREFIX: [u8; 16] =
    [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
/// RFC 5958 PKCS#8 v2 (OneAsymmetricKey with public key) prefix, as ring emits it.
const ED25519_PKCS8_V2_PREFIX: [u8; 16] =
    [0x30, 0x53, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
const ED25519_PKCS8_V2_PUB_TAG: [u8; 5] = [0xa1, 0x23, 0x03, 0x21, 0x00];

/// SubjectPublicKeyInfo DER of an Ed25519 public key.
pub fn ed25519_spki_der(public_key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(&ED25519_SPKI_PREFIX);
    out.extend_from_slice(public_key);
    out
}

/// Device identity of an Ed25519 public key.
pub fn device_id_for_key(public_key: &[u8; 32]) -> DeviceId {
    DeviceId::from_spki_der(&ed25519_spki_der(public_key))
}

/// The owner-signed grant content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// [`GRANT_SCHEMA`].
    pub schema: String,
    /// Single-use identifier (lowercase UUID).
    pub grant_id: String,
    /// Immutable asset the device will map to.
    pub asset_id: AssetId,
    /// Device Ed25519 public key (hex).
    pub device_key: String,
    /// Manager SPKI pin the device must already have (hex).
    pub manager_pin: String,
    /// Manager-authorized durable identity epoch.
    pub epoch: i64,
    /// Manager pin-set generation.
    pub pin_generation: i64,
    /// Issue time (ms).
    pub issued_at_ms: i64,
    /// Expiry (ms), at most 24 h after issue.
    pub expires_at_ms: i64,
}

/// One authority signature over the grant's canonical v2 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantSignature {
    /// Authority key identifier (`k-admin`, `k-act`, ...).
    pub key_id: String,
    /// Ed25519 signature (hex, 64 bytes).
    pub signature: String,
}

/// A grant plus its authority signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGrant {
    /// The grant.
    pub grant: Grant,
    /// Signatures (1..=4, distinct key IDs).
    pub signatures: Vec<GrantSignature>,
}

impl Grant {
    /// Shape checks (no clock, no signatures).
    pub fn validate_shape(&self) -> Result<(), WireError> {
        ensure(self.schema == GRANT_SCHEMA, "grant_schema")?;
        ensure(is_canonical_uuid(&self.grant_id), "grant_id")?;
        ensure(parse_hex_exact::<32>(&self.device_key).is_some(), "device_key")?;
        ensure(parse_hex_exact::<32>(&self.manager_pin).is_some(), "grant_manager_pin")?;
        ensure(self.epoch >= 1 && self.pin_generation >= 1, "invalid_epoch")?;
        ensure(self.issued_at_ms >= 0 && self.expires_at_ms > self.issued_at_ms, "grant_lifetime")?;
        ensure(self.expires_at_ms.saturating_sub(self.issued_at_ms) <= MAX_GRANT_LIFETIME_MS, "grant_lifetime")
    }

    /// The bytes every authority signs: canonical v2 of the grant (schema included).
    pub fn signing_bytes(&self) -> Result<Vec<u8>, WireError> {
        self.validate_shape()?;
        Ok(v2::to_vec_serialize(self, &WIRE_V2_LIMITS)?)
    }

    /// sha256 of [`Grant::signing_bytes`].
    pub fn digest(&self) -> Result<Sha256Hex, WireError> {
        Ok(spud_proto::digest::sha256_hex(&self.signing_bytes()?))
    }

    /// Device public key bytes.
    pub fn device_key_bytes(&self) -> Result<[u8; 32], WireError> {
        parse_hex_exact::<32>(&self.device_key).ok_or(WireError::Rejected("device_key"))
    }
}

impl SignedGrant {
    /// Shape checks.
    pub fn validate_shape(&self) -> Result<(), WireError> {
        self.grant.validate_shape()?;
        ensure(!self.signatures.is_empty() && self.signatures.len() <= MAX_GRANT_SIGNATURES, "grant_signatures")?;
        let mut ids = BTreeSet::new();
        for s in &self.signatures {
            ensure(is_label(&s.key_id, 64) && ids.insert(s.key_id.as_str()), "grant_signatures")?;
            ensure(parse_hex_exact::<64>(&s.signature).is_some(), "grant_signatures")?;
        }
        Ok(())
    }
}

/// Owner-side signing helper (for `spudctl pki` and tests): one authority signature.
pub fn sign_grant(grant: &Grant, key_id: &str, key: &SigningKey) -> Result<GrantSignature, WireError> {
    ensure(is_label(key_id, 64), "grant_signatures")?;
    let sig = key.sign(&grant.signing_bytes()?);
    Ok(GrantSignature { key_id: key_id.to_owned(), signature: hex::encode(sig.to_bytes()) })
}

/// Verifies grant authority. Production wiring may plug in the owner's
/// SSHSIG/FIDO verifier (spud-response) behind this trait.
pub trait GrantAuthority: Send + Sync + fmt::Debug {
    /// `Ok` iff the grant carries enough valid authority signatures.
    fn verify(&self, signed: &SignedGrant) -> Result<(), WireError>;
}

/// Ed25519 authority set with a threshold of distinct keys (≥ 2).
#[derive(Debug)]
pub struct Ed25519GrantAuthority {
    keys: BTreeMap<String, VerifyingKey>,
    threshold: usize,
}

impl Ed25519GrantAuthority {
    /// Build: distinct, non-weak keys; `2 <= threshold <= keys`.
    pub fn new(keys: impl IntoIterator<Item = (String, [u8; 32])>, threshold: usize) -> Result<Self, WireError> {
        let mut map = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for (id, raw) in keys {
            ensure(is_label(&id, 64), "authority_key_id")?;
            let vk = VerifyingKey::from_bytes(&raw).map_err(|_| WireError::Crypto("authority_key"))?;
            if vk.is_weak() {
                return Err(WireError::Crypto("weak_key"));
            }
            ensure(seen.insert(raw), "authority_key_duplicate")?;
            ensure(map.insert(id, vk).is_none(), "authority_key_duplicate")?;
        }
        ensure(threshold >= MIN_GRANT_THRESHOLD && threshold <= map.len(), "grant_threshold")?;
        Ok(Ed25519GrantAuthority { keys: map, threshold })
    }
}

impl GrantAuthority for Ed25519GrantAuthority {
    fn verify(&self, signed: &SignedGrant) -> Result<(), WireError> {
        signed.validate_shape()?;
        let bytes = signed.grant.signing_bytes()?;
        let mut valid = 0usize;
        for s in &signed.signatures {
            let (Some(vk), Some(raw)) = (self.keys.get(&s.key_id), parse_hex_exact::<64>(&s.signature)) else {
                continue;
            };
            if vk.verify_strict(&bytes, &Signature::from_bytes(&raw)).is_ok() {
                valid = valid.saturating_add(1);
            }
        }
        if valid >= self.threshold { Ok(()) } else { Err(WireError::Crypto("grant_signature")) }
    }
}

/// The device's Ed25519 key (zeroized on drop). It is also the TLS client key.
pub struct DeviceKey {
    key: SigningKey,
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceKey({})", self.device_id())
    }
}

impl DeviceKey {
    /// From a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        DeviceKey { key: SigningKey::from_bytes(seed) }
    }

    /// Fresh key from the ring system RNG (owner-side provisioning and tests).
    pub fn generate() -> Result<Self, WireError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        crate::backoff::secure_fill(&mut seed[..])?;
        Ok(Self::from_seed(&seed))
    }

    /// Parse an Ed25519 PKCS#8 v1 or v2 DER document (exact RFC 8410 layout).
    /// For v2 the embedded public key must match the seed.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, WireError> {
        let take_seed = |rest: &[u8]| -> Option<Zeroizing<[u8; 32]>> {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(rest.get(..32)?);
            Some(seed)
        };
        if let Some(rest) = der.strip_prefix(&ED25519_PKCS8_V1_PREFIX[..])
            && rest.len() == 32
        {
            let seed = take_seed(rest).ok_or(WireError::Crypto("device_key_der"))?;
            return Ok(Self::from_seed(&seed));
        }
        if let Some(rest) = der.strip_prefix(&ED25519_PKCS8_V2_PREFIX[..])
            && rest.len() == 32 + ED25519_PKCS8_V2_PUB_TAG.len() + 32
        {
            let seed = take_seed(rest).ok_or(WireError::Crypto("device_key_der"))?;
            let key = Self::from_seed(&seed);
            let tail = rest.get(32..).ok_or(WireError::Crypto("device_key_der"))?;
            let public = tail.strip_prefix(&ED25519_PKCS8_V2_PUB_TAG[..]).ok_or(WireError::Crypto("device_key_der"))?;
            ensure(public == key.public_key().as_slice(), "device_key_mismatch")?;
            return Ok(key);
        }
        Err(WireError::Crypto("device_key_der"))
    }

    /// PKCS#8 v1 DER (zeroized on drop), for the TLS client key and the 0600 key file.
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let seed = Zeroizing::new(self.key.to_bytes());
        let mut out = Zeroizing::new(Vec::with_capacity(48));
        out.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
        out.extend_from_slice(&seed[..]);
        out
    }

    /// The key as a rustls private key (PKCS#8).
    pub fn tls_private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.to_pkcs8_der().to_vec()))
    }

    /// Raw public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Public key, lowercase hex.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key())
    }

    /// SubjectPublicKeyInfo DER.
    pub fn spki_der(&self) -> Vec<u8> {
        ed25519_spki_der(&self.public_key())
    }

    /// Device identity (= the client pin).
    pub fn device_id(&self) -> DeviceId {
        device_id_for_key(&self.public_key())
    }

    /// Sign arbitrary bytes.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg).to_bytes()
    }
}

/// The proof-of-possession challenge: canonical v2 of
/// `{schema, grant_sha256, channel_binding, device_key}`.
pub fn proof_message(grant_digest: &Sha256Hex, binding: &[u8; 32], device_key_hex: &str) -> Result<Vec<u8>, WireError> {
    let v = Value::Object(map_of([
        ("schema", Value::from(PROOF_SCHEMA)),
        ("grant_sha256", Value::from(grant_digest.as_str())),
        ("channel_binding", Value::from(hex::encode(binding))),
        ("device_key", Value::from(device_key_hex)),
    ]));
    Ok(v2::to_vec(&v, &WIRE_V2_LIMITS)?)
}

/// Agent side: build ENROLL after checking the grant names this key and the
/// manager pin the agent already trusts.
pub fn build_enroll(
    signed: SignedGrant,
    key: &DeviceKey,
    trusted_manager_pin: &SpkiPin,
    binding: &[u8; 32],
) -> Result<Enroll, WireError> {
    signed.validate_shape()?;
    ensure(signed.grant.device_key == key.public_key_hex(), "grant_device_key")?;
    let pin = SpkiPin::parse(&signed.grant.manager_pin)?;
    ensure(pin.ct_eq(trusted_manager_pin), "grant_manager_pin")?;
    let msg = proof_message(&signed.grant.digest()?, binding, &key.public_key_hex())?;
    let proof = hex::encode(key.sign(&msg));
    Ok(Enroll { device_key: key.public_key_hex(), grant: signed, proof })
}

/// A fully verified enrollment request, ready for the registry transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEnrollment {
    /// Single-use grant ID.
    pub grant_id: String,
    /// Device identity.
    pub device: DeviceId,
    /// Device public key.
    pub device_key: [u8; 32],
    /// Asset.
    pub asset_id: AssetId,
    /// Epoch.
    pub epoch: i64,
    /// Pin generation.
    pub pin_generation: i64,
    /// Grant digest (for the audit record).
    pub grant_sha256: Sha256Hex,
}

/// Manager side: verify an ENROLL received on the enrollment listener.
///
/// Order: shape, authority signatures, validity window, manager pin, key
/// consistency, TLS peer identity, proof of possession bound to this session.
pub fn verify_enroll(
    req: &Enroll,
    peer: &DeviceId,
    binding: &[u8; 32],
    authority: &dyn GrantAuthority,
    manager_pin: &SpkiPin,
    now_ms: i64,
) -> Result<VerifiedEnrollment, WireError> {
    req.grant.validate_shape()?;
    authority.verify(&req.grant)?;
    let g = &req.grant.grant;
    ensure(now_ms >= g.issued_at_ms.saturating_sub(GRANT_CLOCK_SKEW_MS), "grant_not_yet_valid")?;
    ensure(now_ms < g.expires_at_ms, "grant_expired")?;
    ensure(SpkiPin::parse(&g.manager_pin)?.ct_eq(manager_pin), "grant_manager_pin")?;
    ensure(req.device_key == g.device_key, "grant_device_key")?;
    let key = g.device_key_bytes()?;
    let vk = VerifyingKey::from_bytes(&key).map_err(|_| WireError::Crypto("device_key"))?;
    if vk.is_weak() {
        return Err(WireError::Crypto("weak_key"));
    }
    let device = device_id_for_key(&key);
    ensure(device.ct_eq(peer), "grant_peer_identity")?;
    let grant_sha256 = g.digest()?;
    let msg = proof_message(&grant_sha256, binding, &g.device_key)?;
    let sig = parse_hex_exact::<64>(&req.proof).ok_or(WireError::Crypto("enroll_proof"))?;
    vk.verify_strict(&msg, &Signature::from_bytes(&sig)).map_err(|_| WireError::Crypto("enroll_proof"))?;
    Ok(VerifiedEnrollment {
        grant_id: g.grant_id.clone(),
        device,
        device_key: key,
        asset_id: g.asset_id.clone(),
        epoch: g.epoch,
        pin_generation: g.pin_generation,
        grant_sha256,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const NOW: i64 = 1_793_636_000_000;

    pub(crate) fn authority_keys() -> (SigningKey, SigningKey) {
        (SigningKey::from_bytes(&[7u8; 32]), SigningKey::from_bytes(&[9u8; 32]))
    }

    pub(crate) fn authority() -> Ed25519GrantAuthority {
        let (a, b) = authority_keys();
        Ed25519GrantAuthority::new(
            [("k-admin".to_owned(), a.verifying_key().to_bytes()), ("k-act".to_owned(), b.verifying_key().to_bytes())],
            2,
        )
        .unwrap()
    }

    pub(crate) fn grant_for(key: &DeviceKey, manager: &SpkiPin, asset: &str, epoch: i64) -> SignedGrant {
        let grant = Grant {
            schema: GRANT_SCHEMA.into(),
            grant_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            asset_id: AssetId::new(asset).unwrap(),
            device_key: key.public_key_hex(),
            manager_pin: manager.to_hex(),
            epoch,
            pin_generation: 1,
            issued_at_ms: NOW - 1000,
            expires_at_ms: NOW + 3_600_000,
        };
        let (a, b) = authority_keys();
        let signatures = vec![sign_grant(&grant, "k-admin", &a).unwrap(), sign_grant(&grant, "k-act", &b).unwrap()];
        SignedGrant { grant, signatures }
    }

    fn setup() -> (DeviceKey, SpkiPin, SignedGrant, [u8; 32]) {
        let key = DeviceKey::from_seed(&[3u8; 32]);
        let manager = SpkiPin::from_spki_der(b"manager");
        let grant = grant_for(&key, &manager, "vm9001", 1);
        (key, manager, grant, [5u8; 32])
    }

    #[test]
    fn valid_enrollment_verifies_and_binds_identity() {
        let (key, manager, grant, binding) = setup();
        let req = build_enroll(grant, &key, &manager, &binding).unwrap();
        let v = verify_enroll(&req, &key.device_id(), &binding, &authority(), &manager, NOW).unwrap();
        assert_eq!(v.device, key.device_id());
        assert_eq!(v.epoch, 1);
        assert_eq!(v.asset_id.as_str(), "vm9001");
    }

    #[test]
    fn single_authority_signature_is_not_enough() {
        let (key, manager, mut grant, binding) = setup();
        grant.signatures.truncate(1);
        let req = build_enroll(grant, &key, &manager, &binding).unwrap();
        assert_eq!(
            verify_enroll(&req, &key.device_id(), &binding, &authority(), &manager, NOW).unwrap_err().code(),
            "grant_signature"
        );
    }

    #[test]
    fn duplicated_signer_does_not_meet_threshold() {
        let (key, manager, mut grant, binding) = setup();
        let first = grant.signatures[0].clone();
        grant.signatures[1] = GrantSignature { key_id: "k-other".into(), signature: first.signature };
        let req = build_enroll(grant, &key, &manager, &binding).unwrap();
        assert_eq!(
            verify_enroll(&req, &key.device_id(), &binding, &authority(), &manager, NOW).unwrap_err().code(),
            "grant_signature"
        );
    }

    #[test]
    fn tampered_grant_rejected() {
        let (key, manager, mut grant, binding) = setup();
        grant.grant.asset_id = AssetId::new("app02.example.test").unwrap();
        let req = build_enroll(grant, &key, &manager, &binding).unwrap();
        assert_eq!(
            verify_enroll(&req, &key.device_id(), &binding, &authority(), &manager, NOW).unwrap_err().code(),
            "grant_signature"
        );
    }

    #[test]
    fn expired_and_future_grants_rejected() {
        let (key, manager, grant, binding) = setup();
        let req = build_enroll(grant, &key, &manager, &binding).unwrap();
        let a = authority();
        assert_eq!(
            verify_enroll(&req, &key.device_id(), &binding, &a, &manager, NOW + 3_600_000).unwrap_err().code(),
            "grant_expired"
        );
        assert_eq!(
            verify_enroll(&req, &key.device_id(), &binding, &a, &manager, NOW - 1000 - GRANT_CLOCK_SKEW_MS - 1)
                .unwrap_err()
                .code(),
            "grant_not_yet_valid"
        );
    }

    #[test]
    fn wrong_manager_pin_rejected_on_both_sides() {
        let (key, manager, grant, binding) = setup();
        let other = SpkiPin::from_spki_der(b"other");
        assert_eq!(build_enroll(grant.clone(), &key, &other, &binding).unwrap_err().code(), "grant_manager_pin");
        let req = build_enroll(grant, &key, &manager, &binding).unwrap();
        assert_eq!(
            verify_enroll(&req, &key.device_id(), &binding, &authority(), &other, NOW).unwrap_err().code(),
            "grant_manager_pin"
        );
    }

    #[test]
    fn peer_identity_and_channel_binding_enforced() {
        let (key, manager, grant, binding) = setup();
        let req = build_enroll(grant, &key, &manager, &binding).unwrap();
        let other = DeviceKey::from_seed(&[4u8; 32]);
        assert_eq!(
            verify_enroll(&req, &other.device_id(), &binding, &authority(), &manager, NOW).unwrap_err().code(),
            "grant_peer_identity"
        );
        // A proof replayed on another TLS session fails.
        assert_eq!(
            verify_enroll(&req, &key.device_id(), &[6u8; 32], &authority(), &manager, NOW).unwrap_err().code(),
            "enroll_proof"
        );
        // A grant for another key cannot be used.
        assert_eq!(build_enroll(req.grant.clone(), &other, &manager, &binding).unwrap_err().code(), "grant_device_key");
    }

    #[test]
    fn grant_lifetime_bounded() {
        let (key, manager, mut grant, _) = setup();
        grant.grant.expires_at_ms = grant.grant.issued_at_ms + MAX_GRANT_LIFETIME_MS + 1;
        assert_eq!(grant.grant.validate_shape().unwrap_err().code(), "grant_lifetime");
        let _ = (key, manager);
    }

    #[test]
    fn authority_threshold_rules() {
        let (a, _) = authority_keys();
        let one = Ed25519GrantAuthority::new([("k-admin".to_owned(), a.verifying_key().to_bytes())], 1);
        assert_eq!(one.unwrap_err().code(), "grant_threshold");
        let dup = Ed25519GrantAuthority::new(
            [("k-admin".to_owned(), a.verifying_key().to_bytes()), ("k-act".to_owned(), a.verifying_key().to_bytes())],
            2,
        );
        assert_eq!(dup.unwrap_err().code(), "authority_key_duplicate");
    }

    #[test]
    fn pkcs8_roundtrip_v1_and_v2() {
        let key = DeviceKey::from_seed(&[11u8; 32]);
        let der = key.to_pkcs8_der();
        assert_eq!(der.len(), 48);
        assert_eq!(DeviceKey::from_pkcs8_der(&der).unwrap().public_key(), key.public_key());
        let mut v2 = ED25519_PKCS8_V2_PREFIX.to_vec();
        v2.extend_from_slice(&[11u8; 32]);
        v2.extend_from_slice(&ED25519_PKCS8_V2_PUB_TAG);
        v2.extend_from_slice(&key.public_key());
        assert_eq!(DeviceKey::from_pkcs8_der(&v2).unwrap().public_key(), key.public_key());
        let last = v2.len() - 1;
        v2[last] ^= 1;
        assert_eq!(DeviceKey::from_pkcs8_der(&v2).unwrap_err().code(), "device_key_mismatch");
        assert!(DeviceKey::from_pkcs8_der(&der[..47]).is_err());
        assert!(DeviceKey::from_pkcs8_der(b"").is_err());
        assert!(!format!("{key:?}").contains(&hex::encode([11u8; 32])));
    }

    #[test]
    fn spki_matches_known_layout() {
        let key = DeviceKey::from_seed(&[1u8; 32]);
        let spki = key.spki_der();
        assert_eq!(spki.len(), 44);
        assert_eq!(&spki[..12], &ED25519_SPKI_PREFIX);
        assert_eq!(key.device_id(), DeviceId::from_spki_der(&spki));
    }
}
