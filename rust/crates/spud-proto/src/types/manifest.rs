//! Signed action manifests `spudguard.manifest.v1` / instance-bound `spudguard.manifest.v2` (QUARANTINE-AND-REMEDIATION.md 5.4).
//!
//! Integers only (floats are rejected at parse time), duplicate keys rejected,
//! digest = `sha256(canonical(manifest))` over every field. The signing
//! challenge is that digest. `confirm_code` is a typing check only: it must
//! equal the first 4 hex characters of the digest of the manifest **without**
//! its `confirm_code` field ([`ActionManifest::body_digest`]); it is not a
//! security control.
//!
//! This module checks shape and cross-field rules only. Signature, nonce,
//! time-source, registry, denylist, live identity and cap checks belong to
//! spud-response admission (Q&R 5.5 steps 2-11).

use crate::digest::{self, Sha256Hex};
use crate::reject::Rejected;
use crate::strict::Limits;
use crate::types::ids::{CaseId, LeaseId, ManifestId};
use crate::types::quarantine::{Layer, LeaseMode, MAX_LEASE_SECONDS, QuarantineLevel};
use crate::types::time::MAX_TIMESTAMP_SECS;
use crate::value::Value;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema tag.
pub const MANIFEST_SCHEMA_V1: &str = "spudguard.manifest.v1";
/// Instance-bound authority; all change/release producers must migrate to this schema.
pub const MANIFEST_SCHEMA_V2: &str = "spudguard.manifest.v2";
/// `not_after <= signed_at + 90`.
pub const MAX_ADMISSION_WINDOW_SECS: i64 = 90;
/// Admission parse budget (Q&R 5.5 step 1).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Action verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ManifestKind {
    /// activate
    #[serde(rename = "activate")]
    Activate,
    /// renew
    #[serde(rename = "renew")]
    Renew,
    /// escalate
    #[serde(rename = "escalate")]
    Escalate,
    /// stepdown
    #[serde(rename = "stepdown")]
    Stepdown,
    /// hold
    #[serde(rename = "hold")]
    Hold,
    /// release
    #[serde(rename = "release")]
    Release,
    /// release_hold
    #[serde(rename = "release_hold")]
    ReleaseHold,
    /// resume
    #[serde(rename = "resume")]
    Resume,
    /// amend_allowance
    #[serde(rename = "amend_allowance")]
    AmendAllowance,
    /// preserve
    #[serde(rename = "preserve")]
    Preserve,
    /// remediate_apply
    #[serde(rename = "remediate_apply")]
    RemediateApply,
    /// revert_S1
    #[serde(rename = "revert_S1")]
    RevertS1,
    /// escalate_revert_S1
    #[serde(rename = "escalate_revert_S1")]
    EscalateRevertS1,
    /// freeze
    #[serde(rename = "freeze")]
    Freeze,
    /// unfreeze
    #[serde(rename = "unfreeze")]
    Unfreeze,
}

impl ManifestKind {
    /// Kinds that only relax containment (never need trustworthy time; Q&R 5.5 step 4).
    pub fn is_release(self) -> bool {
        matches!(self, ManifestKind::Release | ManifestKind::ReleaseHold)
    }

    /// Kinds allowed while an executor-local freeze is active (Q&R 5.5 step 10).
    pub fn allowed_when_frozen(self) -> bool {
        matches!(self, ManifestKind::Release | ManifestKind::ReleaseHold | ManifestKind::Unfreeze)
    }
}

/// Remediation binding inside a `remediate_apply`-family manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationBinding {
    /// Digest of the remediation proposal.
    pub proposal_digest: Sha256Hex,
    /// Digest of the rehearsal receipt.
    pub rehearsal_receipt_digest: Sha256Hex,
    /// `offline_helper` or `guest_agent`.
    pub apply_mode: String,
    /// Digest of the ordered steps.
    pub steps_digest: Sha256Hex,
    /// Always `revert_S1_under_hold`.
    pub on_failure: String,
}

/// The manifest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionManifest {
    /// [`MANIFEST_SCHEMA_V1`] (initial only) or [`MANIFEST_SCHEMA_V2`].
    pub schema: String,
    /// Unique ID (nonce-ledger key).
    pub manifest_id: ManifestId,
    /// Action verb.
    pub kind: ManifestKind,
    /// Executor-owned instance ID (`lease_id` of the original activation).
    /// Required for v2 change/release; absent only for initial activation or executor freeze verbs.
    /// Omitted for legacy v1 canonical compatibility; v1 changes are rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment_id: Option<LeaseId>,
    /// Case.
    pub case_id: CaseId,
    /// Desk recommendation identifier.
    pub recommendation_id: String,
    /// Digest of the desk plan.
    pub plan_digest: Sha256Hex,
    /// Digest of the evidence the decision rests on.
    pub evidence_digest: Sha256Hex,
    /// Registry target.
    pub target_id: String,
    /// Signed registry serial.
    pub registry_serial: u64,
    /// Signed registry digest.
    pub registry_digest: Sha256Hex,
    /// Policy digest.
    pub policy_digest: Sha256Hex,
    /// Level.
    pub level: QuarantineLevel,
    /// Lease or hold.
    pub mode: LeaseMode,
    /// Lease seconds (`null` for holds).
    pub seconds: Option<u32>,
    /// Nodes the manifest applies on.
    pub scope_nodes: Vec<String>,
    /// Layers.
    pub layers: Vec<Layer>,
    /// Digest of the allowance set.
    pub allowances_digest: Sha256Hex,
    /// Preservation requests (snapshot/backup references).
    pub preserve: BTreeMap<String, Value>,
    /// Remediation binding (remediation kinds only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<RemediationBinding>,
    /// Unix seconds at signing.
    pub signed_at: i64,
    /// Admission deadline, `<= signed_at + 90`.
    pub not_after: i64,
    /// First 4 hex of [`ActionManifest::body_digest`].
    pub confirm_code: String,
}

/// Envelope signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignatureAlg {
    /// Plain software Ed25519 SSHSIG, without hardware presence.
    #[serde(rename = "sshsig-ed25519")]
    SshsigEd25519,
    /// OpenSSH SSHSIG with a FIDO2 sk-ed25519 key (AM-A).
    #[serde(rename = "sshsig-sk-ed25519")]
    SshsigSkEd25519,
    /// WebAuthn ES256 assertion (AM-B).
    #[serde(rename = "webauthn-es256")]
    WebauthnEs256,
    /// Isolated two-code approver software signature; not hardware presence.
    #[serde(rename = "approver-ed25519-v1")]
    ApproverEd25519V1,
    /// Automatic Ed25519 (R4 only).
    #[serde(rename = "auto-ed25519")]
    AutoEd25519,
}

/// Signature envelope carried next to the manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEnvelope {
    /// Algorithm.
    pub alg: SignatureAlg,
    /// Pinned key identifier.
    pub key_id: String,
    /// Armoured SSHSIG or base64 signature.
    pub signature: String,
    /// WebAuthn authenticatorData (base64url), AM-B only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_data: Option<String>,
    /// WebAuthn clientDataJSON (base64url), AM-B only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_data_json: Option<String>,
}

/// Manifest plus its signature envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    /// The manifest (exactly the signed fields).
    pub manifest: ActionManifest,
    /// Signature.
    pub envelope: SignatureEnvelope,
}

impl ActionManifest {
    /// `sha256(canonical(manifest))`: the signing challenge.
    pub fn digest(&self) -> Result<Sha256Hex, crate::ser::SerError> {
        digest::digest(self)
    }

    /// Digest of the manifest without `confirm_code` (source of the confirm code).
    pub fn body_digest(&self) -> Result<Sha256Hex, crate::ser::SerError> {
        match crate::ser::to_value(self)? {
            Value::Object(m) => Ok(digest::digest_excluding(&m, "confirm_code")),
            _ => Err(crate::ser::SerError::Custom("manifest is not an object".to_owned())),
        }
    }

    /// The confirm code this manifest must carry.
    pub fn expected_confirm_code(&self) -> Result<String, crate::ser::SerError> {
        Ok(self.body_digest()?.confirm_code().to_owned())
    }

    /// Shape and cross-field rules (no signature, time-source or registry checks).
    pub fn validate_shape(&self) -> Result<(), Rejected> {
        use crate::types::text::{label, token};
        if self.schema != MANIFEST_SCHEMA_V1 && self.schema != MANIFEST_SCHEMA_V2 {
            return Err(Rejected::new("manifest_schema"));
        }
        let initial_or_global = matches!(self.kind, ManifestKind::Activate | ManifestKind::Freeze | ManifestKind::Unfreeze);
        if self.schema == MANIFEST_SCHEMA_V1 {
            if self.containment_id.is_some() || !(initial_or_global || self.kind == ManifestKind::Hold) {
                return Err(Rejected::new("manifest_instance_binding_required"));
            }
        } else if (initial_or_global && self.containment_id.is_some())
            || (!initial_or_global && self.kind != ManifestKind::Hold && self.containment_id.is_none()) {
            return Err(Rejected::new("manifest_instance_binding_required"));
        }
        token(&self.recommendation_id, 120).map_err(|_| Rejected::new("invalid_recommendation_id"))?;
        label(&self.target_id, 120)?;
        if !(0..=MAX_TIMESTAMP_SECS).contains(&self.signed_at) {
            return Err(Rejected::new("manifest_time"));
        }
        let window = self.not_after.checked_sub(self.signed_at).ok_or(Rejected::new("manifest_window"))?;
        if !(1..=MAX_ADMISSION_WINDOW_SECS).contains(&window) {
            return Err(Rejected::new("manifest_window"));
        }
        if self.level == QuarantineLevel::Q3 && self.mode != LeaseMode::Hold {
            return Err(Rejected::new("q3_hold_only"));
        }
        match (self.mode, self.seconds) {
            (LeaseMode::Lease, Some(s)) if (1..=MAX_LEASE_SECONDS).contains(&s) => {}
            (LeaseMode::Lease, None) if self.kind.is_release() => {}
            (LeaseMode::Hold, None) => {}
            _ => return Err(Rejected::new("manifest_seconds")),
        }
        if self.scope_nodes.is_empty()
            || self.scope_nodes.len() > 16
            || self.scope_nodes.iter().any(|n| token(n, 64).is_err())
        {
            return Err(Rejected::new("manifest_scope_nodes"));
        }
        let mut layers = self.layers.clone();
        layers.sort();
        layers.dedup();
        if layers.len() != self.layers.len() || self.layers.len() > 3 {
            return Err(Rejected::new("manifest_layers"));
        }
        if self.preserve.len() > 8 || self.preserve.keys().any(|k| token(k, 64).is_err()) {
            return Err(Rejected::new("manifest_preserve"));
        }
        let remediation_kind = matches!(
            self.kind,
            ManifestKind::RemediateApply | ManifestKind::RevertS1 | ManifestKind::EscalateRevertS1
        );
        match (&self.remediation, remediation_kind) {
            (Some(r), true) => {
                if !matches!(r.apply_mode.as_str(), "offline_helper" | "guest_agent")
                    || r.on_failure != "revert_S1_under_hold"
                {
                    return Err(Rejected::new("manifest_remediation"));
                }
            }
            (None, false) => {}
            _ => return Err(Rejected::new("manifest_remediation")),
        }
        let expected = self.expected_confirm_code().map_err(|_| Rejected::new("manifest_encoding"))?;
        if self.confirm_code != expected {
            return Err(Rejected::new("manifest_confirm_code"));
        }
        Ok(())
    }

    /// Admission step 1 + shape: bounded strict parse (64 KiB, no floats,
    /// duplicate keys rejected), exact fields, then [`ActionManifest::validate_shape`].
    pub fn parse_admission(bytes: &[u8]) -> Result<ActionManifest, crate::Error> {
        let value = crate::strict::parse(bytes, &Limits::MANIFEST)?;
        let manifest: ActionManifest = crate::de::from_value(value)?;
        manifest.validate_shape()?;
        Ok(manifest)
    }
}
