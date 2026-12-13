//! Guardian decisions are independent of manager availability and time trust.
use spud_proto::{Rejected, types::LeaseMode};
use spud_response::{
    containment::Containment,
    engine::{LayerDriver, intent, undo_all},
    intent::{IntentAction, IntentStore},
};
#[derive(Clone, Debug)]
pub struct Deadline {
    pub wall_ms: i64,
    pub boot_ms: i64,
    pub boot_id: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identity {
    Matches,
    Drift,
    Unreadable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Keep,
    RetryAlert,
    /// The kernel has already removed the lease; the guardian's deadline has not passed.
    AwaitDeadline,
    Release,
    SeverHold,
}
/// A config that cannot be read says nothing about the guest. Only a config
/// that was read and differs is drift, which can sever a hold.
pub fn observed(check: Result<(), Rejected>) -> Identity {
    match check {
        Ok(()) => Identity::Matches,
        Err(e) if e.code() == "identity_read_failed" => Identity::Unreadable,
        Err(_) => Identity::Drift,
    }
}
pub fn decide(
    mode: LeaseMode,
    deadline: Option<&Deadline>,
    wall_ms: i64,
    boot_ms: i64,
    boot_id: &str,
    identity: Identity,
) -> Decision {
    if mode == LeaseMode::Lease
        && deadline.is_none_or(|d| wall_ms >= d.wall_ms || boot_ms >= d.boot_ms || boot_id != d.boot_id)
    {
        return Decision::Release;
    }
    match identity {
        Identity::Matches => Decision::Keep,
        Identity::Unreadable => Decision::RetryAlert,
        Identity::Drift if mode == LeaseMode::Hold => Decision::SeverHold,
        Identity::Drift => Decision::Release,
    }
}
/// Persist release intent before removal; all layers are attempted even after failure.
pub fn release(
    c: &mut Containment,
    seq: u64,
    now: i64,
    store: &mut dyn IntentStore,
    driver: &mut dyn LayerDriver,
) -> Result<(), Rejected> {
    let d = c.manifests.last().cloned().ok_or(Rejected::new("manifest_binding_missing"))?;
    store.persist(&intent(c, IntentAction::Release, seq, d, now))?;
    // Caller must already have authorized a guardian release, including monotonic expiry.
    if !matches!(
        c.state,
        spud_response::containment::ContainmentState::Releasing
            | spud_response::containment::ContainmentState::RecoveryPending
    ) {
        return Err(Rejected::new("invalid_transition"));
    }
    let clean = undo_all(c, driver);
    c.release_done(clean)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiry_any_clock_and_hold_never_expires() {
        spud_response::denylist::enable_test_site();
        let d = Deadline { wall_ms: 100, boot_ms: 50, boot_id: "a".into() };
        for (w, m, b) in [(100, 0, "a"), (0, 50, "a"), (0, 0, "b")] {
            assert_eq!(decide(LeaseMode::Lease, Some(&d), w, m, b, Identity::Matches), Decision::Release);
            assert_eq!(decide(LeaseMode::Hold, Some(&d), w, m, b, Identity::Matches), Decision::Keep);
        }
        assert_eq!(decide(LeaseMode::Hold, None, 0, 0, "a", Identity::Drift), Decision::SeverHold);
        assert_eq!(decide(LeaseMode::Lease, Some(&d), 0, 0, "a", Identity::Unreadable), Decision::RetryAlert);
        assert_eq!(observed(Ok(())), Identity::Matches);
        assert_eq!(observed(Err(Rejected::new("identity_read_failed"))), Identity::Unreadable);
        assert_eq!(observed(Err(Rejected::new("identity_mismatch"))), Identity::Drift);
        assert_eq!(observed(Err(Rejected::new("config_nic"))), Identity::Drift);
    }
}
/// A hold drift path is separate from removal: the backend must atomically map
/// every original pinned port to sever, without following the changed identity.
pub trait HoldSever {
    fn sever_original_ports(&mut self, c: &Containment) -> Result<bool, Rejected>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub decision: Decision,
    pub effects_verified: bool,
    pub audit_degraded: bool,
}
pub struct Observation<'a> {
    pub wall_ms: i64,
    pub boot_ms: i64,
    pub boot_id: &'a str,
    pub identity: Identity,
}
/// Reconcile from local observations. A failed new audit write cannot extend an
/// expired lease; its original persisted apply intent already authorizes cleanup.
/// Active holds are never automatically released. Already-authorized release or
/// rollback cleanup is retried independently of identity and expiry observations.
pub fn reconcile(
    c: &mut Containment,
    deadline: Option<&Deadline>,
    obs: &Observation<'_>,
    seq: u64,
    store: &mut dyn IntentStore,
    driver: &mut dyn LayerDriver,
    sever: &mut dyn HoldSever,
) -> Result<Outcome, Rejected> {
    if c.state.is_terminal() {
        return Ok(Outcome { decision: Decision::Keep, effects_verified: true, audit_degraded: false });
    }
    // Cleanup authority was established before entering these states. Do not let
    // an unreadable identity, a future deadline or hold mode cancel that cleanup.
    let decision = if matches!(
        c.state,
        spud_response::containment::ContainmentState::Releasing
            | spud_response::containment::ContainmentState::RecoveryPending
    ) {
        Decision::Release
    } else {
        decide(c.mode, deadline, obs.wall_ms, obs.boot_ms, obs.boot_id, obs.identity)
    };
    if matches!(decision, Decision::Keep | Decision::RetryAlert) {
        return Ok(Outcome { decision, effects_verified: decision == Decision::Keep, audit_degraded: false });
    }
    let digest = c.manifests.last().cloned().ok_or(Rejected::new("manifest_binding_missing"))?;
    let action = if decision == Decision::Release { IntentAction::Release } else { IntentAction::Change };
    let audit_degraded = store.persist(&intent(c, action, seq, digest, obs.wall_ms / 1000)).is_err();
    if decision == Decision::SeverHold {
        // Never convert a hold into a lease or a remove operation on an audit error.
        if c.state != spud_response::containment::ContainmentState::SeveredPendingOwner {
            c.identity_drift()?;
        }
        let effects_verified = sever.sever_original_ports(c).unwrap_or(false);
        return Ok(Outcome { decision, effects_verified, audit_degraded });
    }
    if matches!(
        c.state,
        spud_response::containment::ContainmentState::Releasing
            | spud_response::containment::ContainmentState::RecoveryPending
    ) {
        // Retry the already-authorized removal without changing its authority.
    } else if obs.identity == Identity::Drift {
        c.identity_drift()?;
    } else {
        let monotonic_due = deadline.is_none_or(|d| obs.boot_ms >= d.boot_ms);
        let boot_changed = deadline.is_none_or(|d| obs.boot_id != d.boot_id);
        c.guardian_expired(obs.wall_ms / 1000, monotonic_due, boot_changed)?;
    }
    let effects_verified = undo_all(c, driver);
    c.release_done(effects_verified)?;
    Ok(Outcome { decision, effects_verified, audit_degraded })
}
#[cfg(test)]
mod reconcile_tests {
    use super::*;
    use spud_proto::types::{ActionManifest, CaseId, Layer, ManifestId, ManifestKind, QuarantineLevel};
    use spud_response::intent::{IntentStore, MemoryIntentStore};
    fn contained(mode: LeaseMode) -> Containment {
        let m = ActionManifest {
            schema: "spudguard.manifest.v1".into(),
            containment_id: None,
            manifest_id: ManifestId::new_v4(),
            kind: ManifestKind::Activate,
            case_id: CaseId::new_v4(),
            recommendation_id: "fixture".into(),
            plan_digest: spud_proto::Sha256Hex::zero(),
            evidence_digest: spud_proto::Sha256Hex::zero(),
            target_id: "fixture".into(),
            registry_serial: 1,
            registry_digest: spud_proto::Sha256Hex::zero(),
            policy_digest: spud_proto::Sha256Hex::zero(),
            level: QuarantineLevel::Q2,
            mode,
            seconds: if mode == LeaseMode::Lease { Some(120) } else { None },
            scope_nodes: vec!["fixture".into()],
            layers: vec![Layer::BridgeNft],
            allowances_digest: spud_proto::Sha256Hex::zero(),
            preserve: Default::default(),
            remediation: None,
            signed_at: 1000,
            not_after: 1090,
            confirm_code: String::new(),
        };
        let mut c = Containment::from_admission(&m, &m.digest().unwrap(), 1000).unwrap();
        let i = intent(&c, IntentAction::Apply, 1, spud_proto::Sha256Hex::zero(), 1000);
        let p = MemoryIntentStore::default().persist(&i).unwrap();
        c.begin_apply(&p).unwrap();
        c.applied(1000).unwrap();
        c
    }
    #[derive(Default)]
    struct Effects {
        removed: u32,
        severed: u32,
    }
    impl LayerDriver for Effects {
        fn apply(
            &mut self,
            _: Layer,
            _: &Containment,
            _: &mut spud_response::deadline::EffectAuthority<'_>,
        ) -> Result<(), Rejected> {
            Ok(())
        }
        fn verify(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            Ok(true)
        }
        fn undo(&mut self, _: Layer, _: &Containment) -> Result<(), Rejected> {
            self.removed += 1;
            Ok(())
        }
        fn absent(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            Ok(true)
        }
    }
    impl HoldSever for Effects {
        fn sever_original_ports(&mut self, _: &Containment) -> Result<bool, Rejected> {
            self.severed += 1;
            Ok(true)
        }
    }
    #[test]
    fn readiness_authorized_cleanup_retries_before_expiry_even_for_holds_and_unreadable_identity() {
        spud_response::denylist::enable_test_site();
        use spud_response::containment::{ContainmentState, ReleaseCause};
        for mode in [LeaseMode::Lease, LeaseMode::Hold] {
            for recovery in [false, true] {
                let mut c = contained(mode);
                c.release(ReleaseCause::BreakGlass, 1001).unwrap();
                if recovery {
                    c.release_done(false).unwrap();
                }
                let mut driver = Effects::default();
                let mut sever = Effects::default();
                let d = Deadline { wall_ms: 1120000, boot_ms: 120000, boot_id: "same".into() };
                let obs =
                    Observation { wall_ms: 1001000, boot_ms: 1000, boot_id: "same", identity: Identity::Unreadable };
                let out = reconcile(
                    &mut c,
                    Some(&d),
                    &obs,
                    2,
                    &mut MemoryIntentStore { fail: true, ..Default::default() },
                    &mut driver,
                    &mut sever,
                )
                .unwrap();
                assert_eq!(out.decision, Decision::Release);
                assert!(out.audit_degraded && out.effects_verified);
                assert_eq!(driver.removed, 1);
                assert_eq!(sever.severed, 0);
                assert_eq!(c.state, ContainmentState::ReleasedVerified);
            }
        }
    }
    #[test]
    fn failed_audit_cannot_extend_expired_lease_and_hold_drift_never_removes() {
        spud_response::denylist::enable_test_site();
        let mut store = MemoryIntentStore { fail: true, ..Default::default() };
        let mut driver = Effects::default();
        let mut sever = Effects::default();
        let d = Deadline { wall_ms: 1120000, boot_ms: 120000, boot_id: "old".into() };
        let mut c = contained(LeaseMode::Lease);
        let obs = Observation { wall_ms: 1000000, boot_ms: 120000, boot_id: "old", identity: Identity::Matches };
        let out = reconcile(&mut c, Some(&d), &obs, 2, &mut store, &mut driver, &mut sever).unwrap();
        assert!(out.audit_degraded && out.effects_verified);
        assert_eq!(driver.removed, 1);
        let mut c = contained(LeaseMode::Hold);
        let obs = Observation { identity: Identity::Drift, ..obs };
        reconcile(&mut c, None, &obs, 2, &mut store, &mut driver, &mut sever).unwrap();
        assert_eq!(driver.removed, 1);
        assert_eq!(sever.severed, 1);
        assert_eq!(c.state, spud_response::containment::ContainmentState::SeveredPendingOwner);
    }
}
