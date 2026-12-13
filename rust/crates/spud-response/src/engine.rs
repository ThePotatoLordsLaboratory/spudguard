//! Intent-first orchestration. Mutation and readback are independent backend operations.
use crate::deadline::{AuthorityClock, EffectAuthority};
use crate::{
    admission::Admitted,
    containment::Containment,
    intent::{INTENT_SCHEMA_V1, Intent, IntentAction, IntentStore},
};
use spud_proto::types::Layer;
use spud_proto::{Rejected, Sha256Hex};
pub trait LayerDriver {
    fn apply(
        &mut self,
        layer: Layer,
        containment: &Containment,
        authority: &mut EffectAuthority<'_>,
    ) -> Result<(), Rejected>;
    fn verify(&mut self, layer: Layer, containment: &Containment) -> Result<bool, Rejected>;
    fn undo(&mut self, layer: Layer, containment: &Containment) -> Result<(), Rejected>;
    fn absent(&mut self, layer: Layer, containment: &Containment) -> Result<bool, Rejected>;
}
pub fn intent(c: &Containment, action: IntentAction, seq: u64, desired_digest: Sha256Hex, now: i64) -> Intent {
    Intent {
        schema: INTENT_SCHEMA_V1.into(),
        seq,
        action,
        lease_id: c.lease_id,
        manifest_digest: c.manifests.last().cloned(),
        target_id: c.target_id.clone(),
        level: c.level,
        mode: c.mode,
        desired_digest,
        expires_at: c.expires_at,
        authority_deadline: None,
        created_at: now,
    }
}
/// On any partial failure undo *all* layers, including the layer whose call failed.
/// Recovery-pending is retained if rollback cannot be durably recorded or verified.
pub fn activate(
    a: Admitted,
    clock: &dyn AuthorityClock,
    seq: u64,
    store: &mut dyn IntentStore,
    driver: &mut dyn LayerDriver,
) -> Result<Containment, Rejected> {
    let mut authority = a.deadline().ok_or(Rejected::new("effect_authority_missing"))?.effects(clock);
    let now = authority.check_start()?.wall_ms / 1000;
    let mut c = Containment::from_admission(a.manifest(), a.digest(), a.admitted_at())?;
    if c.expiry_due(now) {
        return Err(Rejected::new("lease_expired"));
    }
    let mut i = intent(&c, IntentAction::Apply, seq, a.digest().clone(), now);
    i.schema = crate::intent::INTENT_SCHEMA_V2.into();
    i.authority_deadline = a.deadline().cloned();
    authority.check()?;
    let proof = store.persist(&i)?;
    authority.check()?;
    if proof.digest() != &i.digest()? {
        return Err(Rejected::new("intent_mismatch"));
    }
    c.begin_apply(&proof)?;
    let mut failed = false;
    for layer in &c.layers {
        if authority.check().is_err()
            || driver.apply(*layer, &c, &mut authority).is_err()
            || authority.check().is_err()
            || !driver.verify(*layer, &c).unwrap_or(false)
            || authority.check().is_err()
        {
            failed = true;
            break;
        }
    }
    let finished_at = authority.check();
    if failed || finished_at.is_err() {
        c.layer_failed()?;
        let audit_degraded = seq.checked_add(1).is_none_or(|next| {
            let rollback = intent(&c, IntentAction::Rollback, next, a.digest().clone(), now);
            store.persist(&rollback).is_err()
        });
        // The original durable apply intent already authorizes rollback. A full
        // journal must not prevent cleanup of a partially applied operation.
        let clean = undo_all(&c, driver);
        c.rolled_back(clean && !audit_degraded)?;
    } else {
        c.applied(finished_at?.wall_ms / 1000)?;
    }
    // Backend readback is not an out-of-guest reachability probe: remain ActiveUnverified.
    Ok(c)
}
pub fn undo_all(c: &Containment, driver: &mut dyn LayerDriver) -> bool {
    let mut clean = true;
    for layer in c.layers.iter().rev() {
        let removed = driver.undo(*layer, c).is_ok();
        let absent = driver.absent(*layer, c).unwrap_or(false);
        clean &= removed && absent;
    }
    clean
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{containment::ContainmentState, intent::MemoryIntentStore};
    #[derive(Default)]
    struct Driver {
        applied: usize,
        undone: usize,
        fail: bool,
        undo_fail: bool,
    }
    impl LayerDriver for Driver {
        fn apply(&mut self, _: Layer, _: &Containment, _: &mut EffectAuthority<'_>) -> Result<(), Rejected> {
            self.applied += 1;
            if self.fail { Err(Rejected::new("injected_failure")) } else { Ok(()) }
        }
        fn verify(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            Ok(true)
        }
        fn undo(&mut self, _: Layer, _: &Containment) -> Result<(), Rejected> {
            self.undone += 1;
            if self.undo_fail { Err(Rejected::new("injected_failure")) } else { Ok(()) }
        }
        fn absent(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            Ok(!self.undo_fail)
        }
    }
    #[test]
    fn intent_failure_has_no_effect_and_partial_failure_rolls_back() {
        crate::denylist::enable_test_site();
        let a = crate::admission::tests::admitted_fixture();
        let mut s = MemoryIntentStore { fail: true, ..Default::default() };
        let mut d = Driver::default();
        assert!(activate(a, &crate::deadline::FixedClock(1000), 1, &mut s, &mut d).is_err());
        assert_eq!(d.applied, 0);
        s.fail = false;
        d.fail = true;
        let a = crate::admission::tests::admitted_fixture();
        let c = activate(a, &crate::deadline::FixedClock(1000), 1, &mut s, &mut d).unwrap();
        assert_eq!(c.state, ContainmentState::ReleasedVerified);
        assert_eq!(d.undone, 1);
        assert_eq!(s.written.len(), 2);
        d.undo_fail = true;
        let a = crate::admission::tests::admitted_fixture();
        let c = activate(a, &crate::deadline::FixedClock(1000), 3, &mut s, &mut d).unwrap();
        assert_eq!(c.state, ContainmentState::RecoveryPending);
    }
    #[test]
    fn readback_is_not_independent_effect_qualification() {
        crate::denylist::enable_test_site();
        let a = crate::admission::tests::admitted_fixture();
        let c = activate(
            a,
            &crate::deadline::FixedClock(1000),
            1,
            &mut MemoryIntentStore::default(),
            &mut Driver::default(),
        )
        .unwrap();
        assert_eq!(c.state, ContainmentState::ActiveUnverified);
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use crate::intent::MemoryIntentStore;
    struct NoEffects;
    impl LayerDriver for NoEffects {
        fn apply(&mut self, _: Layer, _: &Containment, _: &mut EffectAuthority<'_>) -> Result<(), Rejected> {
            Ok(())
        }
        fn verify(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            Ok(true)
        }
        fn undo(&mut self, _: Layer, _: &Containment) -> Result<(), Rejected> {
            Ok(())
        }
        fn absent(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            Ok(true)
        }
    }
    #[test]
    fn delayed_apply_cannot_extend_signed_duration() {
        crate::denylist::enable_test_site();
        let a = crate::admission::tests::admitted_fixture();
        let mut store = MemoryIntentStore::default();
        let c = activate(a, &crate::deadline::FixedClock(1045), 1, &mut store, &mut NoEffects).unwrap();
        assert_eq!(c.expires_at, Some(1600));
        let a = crate::admission::tests::admitted_fixture();
        assert_eq!(
            activate(a, &crate::deadline::FixedClock(1046), 2, &mut store, &mut NoEffects).unwrap_err().code(),
            "apply_deadline"
        );
        assert_eq!(store.written.len(), 1);
    }
}

#[cfg(test)]
mod slow_layer_tests {
    use super::*;
    use crate::{
        deadline::{FixedClock, TimePoint},
        intent::MemoryIntentStore,
    };
    use spud_proto::types::{LeaseMode, QuarantineLevel};
    use std::cell::Cell;
    struct Clock(Cell<i64>);
    impl AuthorityClock for Clock {
        fn read_trusted(&self) -> Result<TimePoint, Rejected> {
            FixedClock(self.0.get()).read_trusted()
        }
    }
    struct Driver<'a> {
        clock: &'a Clock,
        applied: u32,
        undone: u32,
        at: i64,
        slow_readback: bool,
    }
    impl LayerDriver for Driver<'_> {
        fn apply(&mut self, _: Layer, _: &Containment, a: &mut EffectAuthority<'_>) -> Result<(), Rejected> {
            a.remaining_seconds()?;
            self.applied += 1;
            if !self.slow_readback {
                self.clock.0.set(self.at);
            }
            Ok(())
        }
        fn verify(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            if self.slow_readback {
                self.clock.0.set(self.at);
            }
            Ok(true)
        }
        fn undo(&mut self, _: Layer, _: &Containment) -> Result<(), Rejected> {
            self.undone += 1;
            Ok(())
        }
        fn absent(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            Ok(true)
        }
    }
    #[test]
    fn slow_prior_layer_cannot_create_later_effects_or_reset_hold_creation_authority() {
        crate::denylist::enable_test_site();
        for readback in [false, true] {
            let a = crate::admission::tests::admitted_fixture_for(
                QuarantineLevel::Q3,
                LeaseMode::Hold,
                vec![Layer::BridgeNft, Layer::Unifi, Layer::LinkDown],
            );
            let clock = Clock(Cell::new(1000));
            let mut d = Driver { clock: &clock, applied: 0, undone: 0, at: 1046, slow_readback: readback };
            let c = activate(a, &clock, 1, &mut MemoryIntentStore::default(), &mut d).unwrap();
            assert_eq!(d.applied, 1);
            assert_eq!(d.undone, 3);
            assert_eq!(c.state, crate::containment::ContainmentState::ReleasedVerified);
        }
    }
    /// A trusted clock that is lost (a reboot, a step back) from its `lost_from`-th reading on.
    struct LostClock {
        reads: Cell<u32>,
        lost_from: u32,
    }
    impl AuthorityClock for LostClock {
        fn read_trusted(&self) -> Result<TimePoint, Rejected> {
            self.reads.set(self.reads.get() + 1);
            if self.reads.get() >= self.lost_from {
                return Err(Rejected::new("effect_clock_unqualified"));
            }
            FixedClock(1000).read_trusted()
        }
    }
    #[test]
    fn renewal_that_loses_its_authority_at_any_reading_is_rolled_back_never_stuck() {
        use crate::containment::ContainmentState;
        crate::denylist::enable_test_site();
        let mut renewed = 0;
        for lost_from in 1..=12 {
            let a = crate::admission::tests::admitted_fixture();
            let fixed = Clock(Cell::new(1000));
            let mut d = Driver { clock: &fixed, applied: 0, undone: 0, at: 1000, slow_readback: false };
            let mut store = MemoryIntentStore::default();
            let mut c = activate(a, &fixed, 1, &mut store, &mut d).unwrap();
            assert_eq!(c.state, ContainmentState::ActiveUnverified);
            d.applied = 0;
            let a = crate::admission::tests::renewal_fixture(&c);
            let clock = LostClock { reads: Cell::new(0), lost_from };
            let outcome = renew(a, &mut c, &clock, 2, &mut store, &mut d);
            if d.undone > 0 {
                assert_eq!((outcome, c.state), (Ok(()), ContainmentState::ReleasedVerified), "{lost_from}");
            } else if d.applied > 0 {
                // Only a renewal whose authority held to the end may keep its effect.
                assert_eq!((outcome, c.state), (Ok(()), ContainmentState::ActiveUnverified), "{lost_from}");
                assert!(clock.reads.get() < lost_from, "{lost_from}");
                renewed += 1;
            } else {
                // Refused before any effect: the original lease is untouched.
                assert!(outcome.is_err() && c.state == ContainmentState::ActiveUnverified, "{lost_from}");
            }
        }
        assert!(renewed > 0);
    }
    /// A journal whose proof is for another intent than the one it was given.
    struct WrongProof(MemoryIntentStore);
    impl IntentStore for WrongProof {
        fn persist(&mut self, i: &Intent) -> Result<crate::intent::PersistedIntent, Rejected> {
            let mut other = i.clone();
            other.desired_digest = spud_proto::digest::sha256_hex(b"another operation");
            self.0.persist(&other)
        }
    }
    #[test]
    fn renewal_needs_the_proof_of_its_own_intent() {
        crate::denylist::enable_test_site();
        let a = crate::admission::tests::admitted_fixture();
        let fixed = Clock(Cell::new(1000));
        let mut d = Driver { clock: &fixed, applied: 0, undone: 0, at: 1000, slow_readback: false };
        let mut c = activate(a, &fixed, 1, &mut MemoryIntentStore::default(), &mut d).unwrap();
        d.applied = 0;
        let a = crate::admission::tests::renewal_fixture(&c);
        let outcome = renew(a, &mut c, &fixed, 2, &mut WrongProof(MemoryIntentStore::default()), &mut d);
        assert_eq!(outcome.unwrap_err().code(), "intent_mismatch");
        assert_eq!(d.applied, 0);
        assert_eq!(c.state, crate::containment::ContainmentState::ActiveUnverified);
    }
    struct FullRollback(MemoryIntentStore);
    impl IntentStore for FullRollback {
        fn persist(&mut self, i: &Intent) -> Result<crate::intent::PersistedIntent, Rejected> {
            if i.action == IntentAction::Rollback {
                return Err(Rejected::new("intent_write_failed"));
            }
            self.0.persist(i)
        }
    }
    #[test]
    fn expiry_during_readback_still_rolls_back_even_when_rollback_journal_is_full() {
        crate::denylist::enable_test_site();
        let a = crate::admission::tests::admitted_fixture();
        let clock = Clock(Cell::new(1000));
        let mut d = Driver { clock: &clock, applied: 0, undone: 0, at: 1600, slow_readback: true };
        let c = activate(a, &clock, 1, &mut FullRollback(MemoryIntentStore::default()), &mut d).unwrap();
        assert_eq!(d.undone, 1);
        assert_eq!(c.state, crate::containment::ContainmentState::RecoveryPending);
    }
}

/// Freshly admitted renewal; the original instance remains the cleanup authority.
/// A failed replacement removes the complete lease rather than trusting partial state.
pub fn renew(
    a: Admitted,
    c: &mut Containment,
    clock: &dyn AuthorityClock,
    seq: u64,
    store: &mut dyn IntentStore,
    driver: &mut dyn LayerDriver,
) -> Result<(), Rejected> {
    if a.manifest().kind != spud_proto::types::ManifestKind::Renew
        || a.manifest().mode != spud_proto::types::LeaseMode::Lease
        || !matches!(
            a.manifest().level,
            spud_proto::types::QuarantineLevel::Q1 | spud_proto::types::QuarantineLevel::Q2
        )
        || a.manifest().layers != [Layer::BridgeNft]
    {
        return Err(Rejected::new("renew_kind"));
    }
    c.validate_change(a.manifest(), a.admitted_at())?;
    let mut authority = a.deadline().ok_or(Rejected::new("effect_authority_missing"))?.effects(clock);
    let now = authority.check_start()?.wall_ms / 1000;
    let mut i = intent(c, IntentAction::Change, seq, a.digest().clone(), now);
    i.manifest_digest = Some(a.digest().clone());
    i.schema = crate::intent::INTENT_SCHEMA_V2.into();
    i.authority_deadline = a.deadline().cloned();
    i.expires_at = Some(
        a.admitted_at()
            .checked_add(i64::from(a.manifest().seconds.ok_or(Rejected::new("manifest_seconds"))?))
            .ok_or(Rejected::new("manifest_seconds"))?,
    );
    let proof = store.persist(&i)?;
    authority.check()?;
    if proof.digest() != &i.digest()? {
        return Err(Rejected::new("intent_mismatch"));
    }
    c.begin_change(a.manifest(), a.digest(), now, &proof)?;
    let mut success = true;
    for layer in &c.layers {
        success &= authority.check().is_ok()
            && driver.apply(*layer, c, &mut authority).is_ok()
            && driver.verify(*layer, c).unwrap_or(false)
            && authority.check().is_ok();
        if !success {
            break;
        }
    }
    // As in `activate`: losing authority after the last readback takes the rollback path. An
    // early return here would leave the replaced lease in force with no cleanup attempted.
    let finished_at = authority.check();
    if success && let Ok(finished) = finished_at {
        c.change_applied(finished.wall_ms / 1000)
    } else {
        c.layer_failed()?;
        let audit_degraded = seq.checked_add(1).is_none_or(|next| {
            store.persist(&intent(c, IntentAction::Rollback, next, a.digest().clone(), now)).is_err()
        });
        let clean = undo_all(c, driver);
        c.rolled_back(clean && !audit_degraded)
    }
}
