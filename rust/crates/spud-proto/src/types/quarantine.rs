//! Quarantine levels, modes, layers and the lease/hold record
//! (QUARANTINE-AND-REMEDIATION.md 4.1-4.2, SPUDGUARD-PLAN.md 3.5-3.6).

use crate::reject::Rejected;
use crate::types::ids::{LeaseId, ManifestId};
use crate::types::time::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum lease duration (Q&R 4.2: at most 60 min).
pub const MAX_LEASE_SECONDS: u32 = 3600;
/// Default lease duration (30 min).
pub const DEFAULT_LEASE_SECONDS: u32 = 1800;

/// Quarantine level. Serialized as `"Q0"`..`"Q3"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum QuarantineLevel {
    /// Released.
    Q0,
    /// Restrict.
    Q1,
    /// Isolate (default for owner-approved containment).
    Q2,
    /// Sever (hold only).
    Q3,
}

impl QuarantineLevel {
    /// Whether this level may be used in `mode` (Q3 is hold-only; Q0 is not a containment).
    pub fn allows_mode(self, mode: LeaseMode) -> bool {
        match self {
            QuarantineLevel::Q0 => false,
            QuarantineLevel::Q1 | QuarantineLevel::Q2 => true,
            QuarantineLevel::Q3 => mode == LeaseMode::Hold,
        }
    }

    /// `"Q0"`..`"Q3"`.
    pub fn as_str(self) -> &'static str {
        match self {
            QuarantineLevel::Q0 => "Q0",
            QuarantineLevel::Q1 => "Q1",
            QuarantineLevel::Q2 => "Q2",
            QuarantineLevel::Q3 => "Q3",
        }
    }
}

/// Lease (kernel-expiring) or hold (until signed release).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseMode {
    /// Expires (kernel timeout, <= 60 min).
    Lease,
    /// Never expires; signed `release_hold` or break-glass only.
    Hold,
}

/// Enforcement layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    /// Per-node bridge nftables rules.
    BridgeNft,
    /// UniFi slot.
    Unifi,
    /// Persistent link down.
    LinkDown,
}

/// Lease/hold lifecycle (SPUDGUARD-PLAN.md 3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    /// proposed
    Proposed,
    /// planned (desk, typed fields)
    Planned,
    /// signed (owner, <= 90 s)
    Signed,
    /// fetched (pull)
    Fetched,
    /// admitted (executor checks)
    Admitted,
    /// applying (one atomic nft batch)
    Applying,
    /// active (verified per layer, out-of-guest)
    Active,
    /// releasing
    Releasing,
    /// released
    Released,
    /// recovery_pending (critical alert; guardian keeps retrying)
    RecoveryPending,
    /// severed_pending_owner (hold whose identity changed)
    SeveredPendingOwner,
}

/// A containment lease or hold.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    /// Identifier.
    pub lease_id: LeaseId,
    /// Manifest that created it.
    pub manifest_id: ManifestId,
    /// Registry target identifier.
    pub target_id: String,
    /// Level.
    pub level: QuarantineLevel,
    /// Lease or hold.
    pub mode: LeaseMode,
    /// Layers in force.
    pub layers: Vec<Layer>,
    /// Expiry (leases only).
    pub expires_at: Option<Timestamp>,
    /// Reaffirm deadline (holds only).
    pub reaffirm_by: Option<Timestamp>,
    /// Out-of-guest verification per layer.
    pub per_layer_verified: BTreeMap<Layer, bool>,
    /// State.
    pub state: LeaseState,
    /// Stable release reason code, once releasing/released.
    pub release_reason: Option<String>,
}

/// A hold is a [`Lease`] with `mode == Hold`.
pub type Hold = Lease;

impl Lease {
    /// True for holds.
    pub fn is_hold(&self) -> bool {
        self.mode == LeaseMode::Hold
    }

    /// Structural rules shared by desk and executor.
    pub fn validate(&self) -> Result<(), Rejected> {
        crate::types::text::label(&self.target_id, 120)?;
        if !self.level.allows_mode(self.mode) {
            return Err(Rejected::new("level_mode_not_allowed"));
        }
        match self.mode {
            LeaseMode::Lease => {
                if self.expires_at.is_none() || self.reaffirm_by.is_some() {
                    return Err(Rejected::new("lease_expiry_required"));
                }
            }
            LeaseMode::Hold => {
                if self.expires_at.is_some() {
                    return Err(Rejected::new("hold_never_expires"));
                }
            }
        }
        if self.layers.is_empty() || self.layers.len() > 3 {
            return Err(Rejected::new("invalid_layers"));
        }
        let mut seen = self.layers.clone();
        seen.sort();
        seen.dedup();
        if seen.len() != self.layers.len() {
            return Err(Rejected::new("duplicate_layer"));
        }
        if self.per_layer_verified.keys().any(|l| !self.layers.contains(l)) {
            return Err(Rejected::new("verification_layer_scope"));
        }
        if let Some(r) = &self.release_reason
            && !crate::reject::Rejected::is_valid_code(r) {
                return Err(Rejected::new("invalid_release_reason"));
            }
        Ok(())
    }
}
