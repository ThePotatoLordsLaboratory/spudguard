//! A fresh action deadline can only shorten the original containment window.
use super::*;
use spud_response::{
    admission::Admitted,
    approval::KeyClass,
    containment::{Containment, ContainmentState},
    deadline::{AuthorityDeadline, TimePoint},
};

/// Read back under writer.lock from the local executor and the independently
/// qualified offline plan. No parser, defaults, or approval flags. The plan pin
/// includes the exact source/destination identities or the prior fix record.
/// The original deadline comes from the completed containment intent, never
/// from the Preserve request, which has a different clock origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub current: Containment,
    pub original_deadline: AuthorityDeadline,
    pub target_digest: Sha256Hex,
    pub plan_digest: Sha256Hex,
    pub evidence_digest: Sha256Hex,
    pub qualification_digest: Sha256Hex,
    pub stage_a3_receipt_digest: Sha256Hex,
}

impl Observation {
    pub(super) fn check(&self, m: &ActionManifest, qualification: &Sha256Hex, now: &TimePoint) -> Result<(), Rejected> {
        let c = &self.current;
        let at = now.wall_ms.div_euclid(1000);
        if self.qualification_digest.is_zero()
            || &self.qualification_digest != qualification
            || self.stage_a3_receipt_digest.is_zero()
            || self.target_digest.is_zero()
            || self.plan_digest != m.plan_digest
            || self.evidence_digest != m.evidence_digest
        {
            return Err(Rejected::new("offline_plan_unqualified"));
        }
        c.check_remediation_kind(m)?;
        if c.state != ContainmentState::ActiveVerified
            || c.verify_failures != 0
            || c.activated_at.is_none_or(|t| t < c.admitted_at || t > at)
            || c.manifests.is_empty()
            || c.last_intent.is_none()
            || c.paused
            || c.release_reason.is_some()
            || c.case_id != m.case_id
            || c.target_id != m.target_id
            || Some(c.lease_id) != m.containment_id
            || c.mode != m.mode
            || c.level != m.level
            || c.layers != m.layers
            || c.scope_nodes != m.scope_nodes
            || c.layers.iter().any(|l| c.per_layer_verified.get(l) != Some(&true))
        {
            return Err(Rejected::new("offline_containment_unverified"));
        }
        self.original_deadline.validate()?;
        match (m.mode, self.original_deadline.expiry()) {
            (LeaseMode::Lease, Some((wall, boot, id)))
                if c.expires_at.and_then(|s| s.checked_mul(1000)) == Some(wall)
                    && c.hold_since.is_none()
                    && id == now.boot_id
                    && now.wall_ms < wall
                    && now.boot_ms < boot => {}
            (LeaseMode::Hold, None) if c.expires_at.is_none() && c.hold_since.is_some_and(|s| s <= at) => {}
            _ => return Err(Rejected::new("offline_containment_expired")),
        }
        if at < m.signed_at || at >= m.not_after {
            return Err(Rejected::new("approval_expired_or_changed"));
        }
        Ok(())
    }
}

/// Keep the admission anchor through blocking I/O. Failure is terminal even
/// if a caller tries again with an earlier wall time or a renewed containment.
pub(super) struct Window {
    pub(super) admitted: Admitted,
    observed: Observation,
    last: TimePoint,
    stop_wall: i64,
    stop_boot: i64,
    refused: bool,
}

impl Window {
    pub(super) fn new(admitted: Admitted, observed: Observation, anchor: TimePoint) -> Result<Self, Rejected> {
        let signer = admitted.signer();
        if signer.class != KeyClass::Act || !signer.user_presence || !signer.user_verification {
            return Err(Rejected::new("offline_owner_required"));
        }
        if admitted.target_digest() != &observed.target_digest {
            return Err(Rejected::new("offline_target_changed"));
        }
        let invalid = Rejected::new("effect_clock_invalid");
        let deadline = admitted.deadline().ok_or(invalid)?;
        deadline.validate()?;
        let m = admitted.manifest();
        let start = admitted.admitted_at();
        if anchor.wall_ms.div_euclid(1000) != start || anchor.boot_ms < 0 || anchor.boot_id.is_empty() {
            return Err(invalid);
        }
        // The same 45-second ceiling as ordinary execution, shortened on both
        // clocks by the signed approval window and any shorter probe lifetime.
        let mut stop_wall = start.checked_add(45).ok_or(invalid)?.min(m.not_after).checked_mul(1000).ok_or(invalid)?;
        if let Some((wall, _, _)) = deadline.expiry() {
            stop_wall = stop_wall.min(wall);
        }
        let left = stop_wall.checked_sub(anchor.wall_ms).filter(|n| *n > 0).ok_or(invalid)?;
        let stop_boot = anchor.boot_ms.checked_add(left).ok_or(invalid)?;
        Ok(Self { admitted, observed, last: anchor, stop_wall, stop_boot, refused: false })
    }

    /// A newly observed deadline may reduce the lifetime on both clocks.
    /// Newer receipts can never extend the authority already in use.
    #[cfg(feature = "store")]
    pub(super) fn shorten(&mut self, until: i64) -> Result<(), Rejected> {
        let invalid = Rejected::new("evidence_readiness_refused");
        let wall = until.checked_mul(1000).ok_or(invalid)?;
        let left = wall.checked_sub(self.last.wall_ms).filter(|n| *n > 0).ok_or(invalid)?;
        self.stop_wall = self.stop_wall.min(wall);
        self.stop_boot = self.stop_boot.min(self.last.boot_ms.checked_add(left).ok_or(invalid)?);
        Ok(())
    }

    pub(super) fn check(
        &mut self,
        digest: &Sha256Hex,
        current: &Observation,
        qualification: &Sha256Hex,
        now: TimePoint,
    ) -> Result<i64, Rejected> {
        if self.refused {
            return Err(Rejected::new("effect_authority_refused"));
        }
        self.refused = true;
        if self.admitted.digest() != digest || current != &self.observed {
            return Err(Rejected::new("offline_authority_changed"));
        }
        if now.boot_id != self.last.boot_id || now.wall_ms < self.last.wall_ms || now.boot_ms < self.last.boot_ms {
            return Err(Rejected::new("effect_clock_changed"));
        }
        if now.wall_ms >= self.stop_wall || now.boot_ms >= self.stop_boot {
            return Err(Rejected::new("apply_deadline"));
        }
        current.check(self.admitted.manifest(), qualification, &now)?;
        self.last = now;
        self.refused = false;
        Ok(self.last.wall_ms.div_euclid(1000))
    }
}
