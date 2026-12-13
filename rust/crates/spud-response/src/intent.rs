//! Persisted intent before action (v1 `response_engine.State`, kept per
//! QUARANTINE-AND-REMEDIATION.md §2.3 and SPUDGUARD-PLAN.md §4.16.3).
//!
//! Every host mutation is preceded by a durable intent record. The type system
//! enforces the order: [`crate::containment::Containment::begin_apply`] and the
//! [`crate::engine`] driver take a [`PersistedIntent`], which only an
//! [`IntentStore`] returns, after its write is durable (O_EXCL temp file,
//! fsync, rename, directory fsync: `spud_store::fs::write_private_file_atomic`
//! in `spud-execd`).
//!
//! The on-disk envelope is the v1 one: `canonical({"body": body, "digest": digest(body)})`,
//! at most [`MAX_STATE_BYTES`]. Corrupt or oversized state is an error; the
//! caller runs recovery only (v1 `test_corrupted_state_runs_only_recovery`).

use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;
use spud_proto::types::{LeaseId, LeaseMode, QuarantineLevel};
use spud_proto::{Rejected, Sha256Hex, Value, map_of};

/// v1 state budget (131072 bytes).
pub const MAX_STATE_BYTES: usize = 131_072;
/// Intent schema tag.
pub const INTENT_SCHEMA_V1: &str = "spudguard.intent.v1";
/// Timing-bound apply intent; v1 records remain readable for cleanup only.
pub const INTENT_SCHEMA_V2: &str = "spudguard.intent.v2";

const STATE_LIMITS: Limits = Limits {
    max_bytes: MAX_STATE_BYTES,
    max_depth: 32,
    max_string_bytes: MAX_STATE_BYTES,
    max_container_items: 4096,
    max_total_values: 65_536,
    allow_floats: true,
};

/// Encode a state body as the v1 envelope. Code: `state_capacity`.
pub fn encode_state(body: &Value) -> Result<Vec<u8>, Rejected> {
    let digest = spud_proto::digest::digest_value(body);
    let envelope = Value::Object(map_of([("body", body.clone()), ("digest", Value::from(digest.as_str()))]));
    let bytes = spud_proto::canonical::to_vec(&envelope);
    if bytes.len() > MAX_STATE_BYTES {
        return Err(Rejected::new("state_capacity"));
    }
    Ok(bytes)
}

/// Decode and verify a v1 envelope. Codes: `state_capacity`, `state_integrity`.
pub fn decode_state(raw: &[u8]) -> Result<Value, Rejected> {
    if raw.len() > MAX_STATE_BYTES {
        return Err(Rejected::new("state_capacity"));
    }
    let v = spud_proto::strict::parse(raw, &STATE_LIMITS).map_err(|_| Rejected::new("state_integrity"))?;
    let obj = v.as_object().ok_or(Rejected::new("state_integrity"))?;
    if obj.len() != 2 {
        return Err(Rejected::new("state_integrity"));
    }
    let body = obj.get("body").ok_or(Rejected::new("state_integrity"))?;
    let digest = obj.get("digest").and_then(Value::as_str).ok_or(Rejected::new("state_integrity"))?;
    if spud_proto::digest::digest_value(body).as_str() != digest {
        return Err(Rejected::new("state_integrity"));
    }
    Ok(body.clone())
}

/// What the intent announces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentAction {
    /// Apply a new containment.
    Apply,
    /// Renew, escalate, stepdown, amend, upgrade to hold, resume.
    Change,
    /// Release (signed, console, expiry or drift).
    Release,
    /// Roll back a failed apply.
    Rollback,
    /// Break-glass release-all.
    BreakGlass,
}

/// An intent record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    /// [`INTENT_SCHEMA_V1`] (legacy/cleanup) or [`INTENT_SCHEMA_V2`] (timing-bound apply).
    pub schema: String,
    /// Monotonic sequence within the executor.
    pub seq: u64,
    /// Action.
    pub action: IntentAction,
    /// Lease or hold.
    pub lease_id: LeaseId,
    /// Admitted manifest digest (`None` for guardian/console/break-glass intents).
    pub manifest_digest: Option<Sha256Hex>,
    /// Target.
    pub target_id: String,
    /// Level after the action.
    pub level: QuarantineLevel,
    /// Mode after the action.
    pub mode: LeaseMode,
    /// Digest of the desired state (elements, layers, expiry).
    pub desired_digest: Sha256Hex,
    /// Wall-clock expiry for leases.
    pub expires_at: Option<i64>,
    /// Immutable admission clocks, persisted before new effects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_deadline: Option<crate::deadline::AuthorityDeadline>,
    /// When the intent was written.
    pub created_at: i64,
}

impl Intent {
    /// The v1 envelope bytes for this intent.
    pub fn encode(&self) -> Result<Vec<u8>, Rejected> {
        let body = spud_proto::to_value(self).map_err(|_| Rejected::new("intent_encoding"))?;
        encode_state(&body)
    }

    /// Decode an intent envelope.
    pub fn decode(raw: &[u8]) -> Result<Intent, Rejected> {
        let body = decode_state(raw)?;
        let intent: Intent = spud_proto::from_value(body).map_err(|_| Rejected::new("state_schema"))?;
        if !matches!(intent.schema.as_str(), INTENT_SCHEMA_V1 | INTENT_SCHEMA_V2)
            || (intent.schema == INTENT_SCHEMA_V1 && intent.authority_deadline.is_some())
            || (intent.schema == INTENT_SCHEMA_V2 && intent.authority_deadline.is_none())
        {
            return Err(Rejected::new("state_schema"));
        }
        if let Some(deadline) = &intent.authority_deadline {
            deadline.validate().map_err(|_| Rejected::new("state_integrity"))?;
            let expiry = deadline.expiry().map(|(w, _, _)| w / 1000);
            if !matches!(intent.action, IntentAction::Apply | IntentAction::Change)
                || intent.action == IntentAction::Change
                    && (intent.mode != LeaseMode::Lease
                        || !matches!(intent.level, QuarantineLevel::Q1 | QuarantineLevel::Q2))
                || expiry != intent.expires_at
                || (intent.mode == LeaseMode::Lease) != expiry.is_some()
            {
                return Err(Rejected::new("state_integrity"));
            }
        }
        Ok(intent)
    }

    /// `digest(intent)`.
    pub fn digest(&self) -> Result<Sha256Hex, Rejected> {
        spud_proto::digest(self).map_err(|_| Rejected::new("intent_encoding"))
    }
}

/// Proof that an [`Intent`] was durably written. Only an [`IntentStore`] should
/// create one, and only after its write and fsyncs succeeded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedIntent {
    lease_id: LeaseId,
    seq: u64,
    action: IntentAction,
    digest: Sha256Hex,
}

impl PersistedIntent {
    /// Acknowledge a durable write. **Call only after** the bytes from
    /// [`Intent::encode`] are fsynced and renamed into place with the directory fsynced.
    pub fn after_durable_write(intent: &Intent) -> Result<Self, Rejected> {
        Ok(PersistedIntent {
            lease_id: intent.lease_id,
            seq: intent.seq,
            action: intent.action,
            digest: intent.digest()?,
        })
    }

    /// The lease.
    pub fn lease_id(&self) -> &LeaseId {
        &self.lease_id
    }

    /// The sequence number.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The action.
    pub fn action(&self) -> IntentAction {
        self.action
    }

    /// `digest(intent)`.
    pub fn digest(&self) -> &Sha256Hex {
        &self.digest
    }
}

/// Durable intent storage.
pub trait IntentStore {
    /// Write the intent durably **before** any mutation. Errors must leave the
    /// caller free to refuse the action (code `intent_write_failed` or the store's code).
    fn persist(&mut self, intent: &Intent) -> Result<PersistedIntent, Rejected>;
}

/// In-memory store for tests and simulations. `fail` simulates a full disk.
#[derive(Clone, Debug, Default)]
pub struct MemoryIntentStore {
    /// Encoded intents, in order.
    pub written: Vec<Vec<u8>>,
    /// Fail every write.
    pub fail: bool,
}

impl IntentStore for MemoryIntentStore {
    fn persist(&mut self, intent: &Intent) -> Result<PersistedIntent, Rejected> {
        if self.fail {
            return Err(Rejected::new("intent_write_failed"));
        }
        let bytes = intent.encode()?;
        self.written.push(bytes);
        PersistedIntent::after_durable_write(intent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent() -> Intent {
        Intent {
            schema: INTENT_SCHEMA_V1.into(),
            seq: 7,
            action: IntentAction::Apply,
            lease_id: LeaseId::new_v4(),
            manifest_digest: Some(spud_proto::digest::sha256_hex(b"m")),
            target_id: "canary-9901".into(),
            level: QuarantineLevel::Q2,
            mode: LeaseMode::Lease,
            desired_digest: spud_proto::digest::sha256_hex(b"d"),
            expires_at: Some(1_800_000_600),
            authority_deadline: None,
            created_at: 1_800_000_000,
        }
    }

    #[test]
    fn envelope_round_trip_and_integrity() {
        crate::denylist::enable_test_site();
        let i = intent();
        let bytes = i.encode().unwrap();
        assert_eq!(Intent::decode(&bytes).unwrap(), i);
        // Python v1 shape: {"body":...,"digest":...}
        assert!(bytes.starts_with(b"{\"body\":{"));
        let mut tampered = bytes.clone();
        let pos = tampered.iter().position(|b| *b == b'7').unwrap();
        tampered[pos] = b'8';
        assert_eq!(Intent::decode(&tampered).unwrap_err().code(), "state_integrity");
        assert_eq!(decode_state(b"broken").unwrap_err().code(), "state_integrity");
        assert_eq!(decode_state(&vec![b' '; MAX_STATE_BYTES + 1]).unwrap_err().code(), "state_capacity");
    }

    /// A renewal that could not be read back would close the journal for good.
    #[test]
    fn a_renewal_is_readable_at_both_lease_levels_and_no_other() {
        use crate::deadline::{AuthorityDeadline, TimePoint};
        let point = TimePoint { wall_ms: 1_800_000_000_000, boot_ms: 1000, boot_id: "boot".into() };
        let deadline = AuthorityDeadline::admit(point, 1_800_000_000, LeaseMode::Lease, Some(120)).unwrap();
        for (level, ok) in [
            (QuarantineLevel::Q0, false),
            (QuarantineLevel::Q1, true),
            (QuarantineLevel::Q2, true),
            (QuarantineLevel::Q3, false),
        ] {
            let mut i = intent();
            i.schema = INTENT_SCHEMA_V2.into();
            i.action = IntentAction::Change;
            i.level = level;
            i.expires_at = deadline.expiry().map(|(wall, _, _)| wall / 1000);
            i.authority_deadline = Some(deadline.clone());
            let read = Intent::decode(&i.encode().unwrap());
            assert_eq!(
                read.map(drop).map_err(|e| e.code()),
                if ok { Ok(()) } else { Err("state_integrity") },
                "{level:?}"
            );
        }
    }

    #[test]
    fn v1_state_digest_matches_python_shape() {
        crate::denylist::enable_test_site();
        // v1 State.save: canonical({'body': body, 'digest': digest(body)}).
        let body = Value::Object(map_of([("current", Value::Null), ("closed", Value::Array(vec![]))]));
        let bytes = encode_state(&body).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            format!(
                "{{\"body\":{{\"closed\":[],\"current\":null}},\"digest\":\"{}\"}}",
                spud_proto::digest::sha256_hex(b"{\"closed\":[],\"current\":null}")
            )
        );
    }

    #[test]
    fn failing_store_returns_no_proof() {
        crate::denylist::enable_test_site();
        let mut s = MemoryIntentStore { fail: true, ..Default::default() };
        assert_eq!(s.persist(&intent()).unwrap_err().code(), "intent_write_failed");
        assert!(s.written.is_empty());
        let mut s = MemoryIntentStore::default();
        let p = s.persist(&intent()).unwrap();
        assert_eq!(p.seq(), 7);
        assert_eq!(s.written.len(), 1);
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1024)) {
            let _ = decode_state(&bytes);
            let _ = Intent::decode(&bytes);
        }
    }
}

#[cfg(test)]
mod timing_recovery_tests {
    use super::*;
    #[test]
    fn v2_apply_cannot_lose_its_original_deadline_or_change_its_expiry_on_recovery() {
        crate::denylist::enable_test_site();
        let a = crate::admission::tests::admitted_fixture();
        let c = crate::containment::Containment::from_admission(a.manifest(), a.digest(), a.admitted_at()).unwrap();
        let mut i = crate::engine::intent(&c, IntentAction::Apply, 1, a.digest().clone(), 1000);
        i.schema = INTENT_SCHEMA_V2.into();
        i.authority_deadline = a.deadline().cloned();
        assert_eq!(Intent::decode(&i.encode().unwrap()).unwrap(), i);
        let original = i.clone();
        i.authority_deadline = None;
        assert_eq!(Intent::decode(&i.encode().unwrap()).unwrap_err().code(), "state_schema");
        i = original.clone();
        i.expires_at = Some(1700);
        assert_eq!(Intent::decode(&i.encode().unwrap()).unwrap_err().code(), "state_integrity");
        i = original;
        let mut body = spud_proto::to_value(&i).unwrap();
        body.as_object_mut()
            .unwrap()
            .get_mut("authority_deadline")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("expiry_boot_ms".into(), Value::from(1700000));
        assert_eq!(Intent::decode(&encode_state(&body).unwrap()).unwrap_err().code(), "state_integrity");
    }
}
