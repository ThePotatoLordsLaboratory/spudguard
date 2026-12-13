//! Operational role seams. Courier records are selectors, never authority.
//! Production service/config custody remains deliberately unavailable by default.
use crate::{
    bridge::{Batch, NftRunner},
    engine::BridgeDriver,
    record::AdmittedRecord,
};
use spud_proto::{
    Rejected,
    types::{ActionManifest, Layer, LeaseMode, ManifestKind},
};
use spud_response::{
    admission::{Admitted, Context},
    approval::Approval,
    containment::Containment,
    deadline::AuthorityClock,
    intent::IntentStore,
};
/// Verify role: all admission dependencies must be executor-local. No runner available here.
pub fn verify(raw: &[u8], approval: &Approval, ctx: &mut Context<'_>) -> Result<Admitted, Rejected> {
    let m = ActionManifest::parse_admission(raw).map_err(|e| Rejected::new(e.code()))?;
    crate::bridge::check_profile(&m)?;
    spud_response::admission::admit(raw, approval, ctx)
}
/// Apply role accepts an opaque local admission proof and compares every IPC byte.
/// Deserializing a 40-byte record cannot construct `Admitted`.
pub fn check_record(record: &AdmittedRecord, local: &Admitted) -> Result<(), Rejected> {
    if record.encode() != AdmittedRecord::from_admission(local)?.encode() {
        return Err(Rejected::new("local_authority_mismatch"));
    }
    Ok(())
}
pub fn activate(
    a: Admitted,
    record: &AdmittedRecord,
    batch: &Batch,
    clock: &dyn AuthorityClock,
    seq: u64,
    store: &mut dyn IntentStore,
    runner: &mut dyn NftRunner,
) -> Result<Containment, Rejected> {
    check_record(record, &a)?;
    if a.manifest().kind != ManifestKind::Activate {
        return Err(Rejected::new("activate_kind"));
    }
    let mut driver = BridgeDriver::new(&a, batch, runner)?;
    spud_response::engine::activate(a, clock, seq, store, &mut driver)
}
#[allow(clippy::too_many_arguments)] // Explicit role boundaries; none of these dependencies is courier-controlled.
pub fn renew(
    a: Admitted,
    record: &AdmittedRecord,
    c: &mut Containment,
    batch: &Batch,
    clock: &dyn AuthorityClock,
    seq: u64,
    store: &mut dyn IntentStore,
    runner: &mut dyn NftRunner,
) -> Result<(), Rejected> {
    check_record(record, &a)?;
    let mut driver = BridgeDriver::new(&a, batch, runner)?;
    spud_response::engine::renew(a, c, clock, seq, store, &mut driver)
}
/// Fresh signed lease release, bound to the original local instance. No clock required. It removes
/// the members saved in `plan`, the lease's own.
#[allow(clippy::too_many_arguments)] // Release deliberately has no trusted-clock dependency.
pub fn release(
    a: Admitted,
    record: &AdmittedRecord,
    c: &mut Containment,
    plan: &crate::recovery::CleanupPlan,
    seq: u64,
    now: i64,
    store: &mut dyn IntentStore,
    runner: &mut dyn NftRunner,
) -> Result<(), Rejected> {
    check_record(record, &a)?;
    let m = a.manifest();
    if m.kind != ManifestKind::Release || c.manifests.last() != Some(&plan.manifest_digest) {
        return Err(Rejected::new("release_binding"));
    }
    c.check_instance(m)?;
    let cause = spud_response::containment::ReleaseCause::Signed { kind: m.kind, class: a.signer().class };
    c.authorize_release(cause, now)?;
    store.persist(&spud_response::engine::intent(
        c,
        spud_response::intent::IntentAction::Release,
        seq,
        plan.manifest_digest.clone(),
        now,
    ))?;
    c.release(cause, now)?;
    let removed = runner.remove_saved(&plan.members).is_ok();
    let absent = runner.saved_absent(&plan.members).unwrap_or(false);
    c.release_done(removed && absent)
}
/// Everything local that one claimed, freshly admitted lease change runs with.
pub struct ClaimedChange<'a> {
    pub root: &'a std::path::Path,
    pub record: &'a AdmittedRecord,
    pub target: &'a spud_response::registry::RegistryTarget,
    /// What to put in force. `None` for a release, which removes what its lease's plan saved.
    pub batch: Option<&'a Batch>,
    pub clock: &'a dyn AuthorityClock,
    /// The next intent sequence number.
    pub seq: u64,
    pub now: i64,
    pub time_trusted: bool,
    pub lock: &'a crate::recovery::WriterLock,
}
/// Apply one claimed lease change: the saved plan, the effect and its readback.
///
/// With a circuit breaker, an activation or a renewal reserves its place first; refused, it
/// saves no plan, journals nothing and runs nothing. How it went is then recorded. A renewal that
/// would not keep its lease's members is refused before that, and is charged nothing. A release
/// never asks the breaker and only notes there, at the end, how it went.
pub fn apply_claimed(
    a: Admitted,
    current: Option<Containment>,
    x: &ClaimedChange<'_>,
    journal: &mut crate::journal::IntentJournal,
    caps: &mut crate::durable::CapsJournal,
    runner: &mut dyn NftRunner,
    mut gate: Option<&mut crate::breaker_gate::BreakerGate>,
) -> Result<Containment, Rejected> {
    use crate::circuit_breaker::ContainmentClass::HostIsolation;
    let at = crate::breaker_gate::Reading { now: x.now, trusted: x.time_trusted };
    if a.manifest().kind == ManifestKind::Release {
        let (result, gone) = release_claimed(a, current, x, journal, caps, runner);
        if let (Some(gate), Some(gone)) = (gate, gone) {
            gate.removal(HostIsolation, &x.target.target_id, gone, at);
        }
        return result;
    }
    let batch = x.batch.ok_or(Rejected::new("bridge_profile_unsupported"))?;
    if a.manifest().kind == ManifestKind::Renew {
        let c = current.as_ref().ok_or(Rejected::new("unknown_lease"))?;
        crate::recovery::check_renewal(x.root, c, batch)?;
    }
    let reservation = match gate.as_deref_mut() {
        Some(gate) => Some(gate.reserve(HostIsolation, &x.target.target_id, at)?),
        None => None,
    };
    let (result, outcome) = contain_claimed(a, current, x, batch, journal, caps, runner);
    if let (Some(gate), Some(reservation)) = (gate, reservation) {
        gate.settle(reservation, outcome, at);
    }
    result
}
/// An activation or renewal, and what to tell the breaker of it.
fn contain_claimed(
    a: Admitted,
    current: Option<Containment>,
    x: &ClaimedChange<'_>,
    batch: &Batch,
    journal: &mut crate::journal::IntentJournal,
    caps: &mut crate::durable::CapsJournal,
    runner: &mut dyn NftRunner,
) -> (Result<Containment, Rejected>, crate::circuit_breaker::ContainmentOutcome) {
    use crate::circuit_breaker::ContainmentOutcome as O;
    let digest = a.digest().clone();
    let effect = |runner: &mut dyn NftRunner| {
        crate::recovery::SavedPlan::save(&x.root.join("plans"), &a, x.target, batch, x.lock)?;
        match a.manifest().kind {
            ManifestKind::Activate => activate(a, x.record, batch, x.clock, x.seq, journal, runner),
            ManifestKind::Renew => {
                let mut c = current.ok_or(Rejected::new("unknown_lease"))?;
                renew(a, x.record, &mut c, batch, x.clock, x.seq, journal, runner)?;
                Ok(c)
            }
            _ => Err(Rejected::new("bridge_profile_unsupported")),
        }
    };
    // The engine refuses only before it changes anything. A failure after that comes back as
    // the state the containment was left in.
    let c = match effect(runner) {
        Ok(c) => c,
        Err(e) => return (Err(e), O::ApplyFailed),
    };
    if c.state == spud_response::containment::ContainmentState::ReleasedVerified {
        // The change failed and was undone. Settle it only when the rollback is
        // proven (durable Rollback intent and a fresh absence readback); anything
        // less keeps the completion fence (review 2026-11-27 F1).
        let settled =
            crate::completion::settle_rollback(x.root, caps, &c, &digest, x.seq, runner, batch, x.now, x.lock);
        return match settled {
            Ok(()) => (Err(Rejected::new("activation_rolled_back")), O::ApplyFailed),
            Err(_) => (Err(Rejected::new("activation_unverified")), O::RollbackUnconfirmed),
        };
    }
    let verified = if c.state.is_active() { runner.readback(batch) } else { Ok(false) };
    match verified {
        Ok(true) => (Ok(c), O::Applied),
        // Something may be in force.
        Ok(false) => (Err(Rejected::new("activation_unverified")), O::RollbackUnconfirmed),
        Err(e) => (Err(e), O::RollbackUnconfirmed),
    }
}
/// A signed release, and whether the members were shown to be gone (`None`: not tried).
fn release_claimed(
    a: Admitted,
    current: Option<Containment>,
    x: &ClaimedChange<'_>,
    journal: &mut crate::journal::IntentJournal,
    caps: &mut crate::durable::CapsJournal,
    runner: &mut dyn NftRunner,
) -> (Result<Containment, Rejected>, Option<bool>) {
    let Some(mut c) = current else { return (Err(Rejected::new("unknown_lease")), None) };
    // Unreadable or damaged, it is refused here, before anything is journalled.
    let plan = match crate::recovery::release_plan(x.root, &c) {
        Ok(plan) => plan,
        Err(e) => return (Err(e), None),
    };
    if let Err(e) = release(a, x.record, &mut c, &plan, x.seq, x.now, journal, runner) {
        return (Err(e), None);
    }
    match runner.saved_absent(&plan.members) {
        Ok(true) => (caps.ended(&c.lease_id, x.now, x.lock).map(|()| c), Some(true)),
        Ok(false) => (Err(Rejected::new("release_unverified")), Some(false)),
        Err(e) => (Err(e), Some(false)),
    }
}
/// One local guardian cycle. Expiry/recovery cleanup requires neither a manager nor admission time trust.
#[allow(clippy::too_many_arguments)]
pub fn guardian_cycle(
    c: &mut Containment,
    deadline: Option<&crate::guardian::Deadline>,
    obs: &crate::guardian::Observation<'_>,
    plan: &crate::recovery::SavedPlan,
    seq: u64,
    store: &mut dyn IntentStore,
    runner: &mut dyn NftRunner,
    _lock: &crate::recovery::WriterLock,
) -> Result<crate::guardian::Outcome, Rejected> {
    if c.mode != LeaseMode::Lease
        || !crate::bridge::LEVELS.contains(&c.level)
        || c.level != plan.batch().level()
        || c.layers != [Layer::BridgeNft]
        || c.target_id != plan.target_id()
    {
        return Err(Rejected::new("bridge_profile_unsupported"));
    }
    struct Cleanup<'a> {
        batch: &'a Batch,
        runner: &'a mut dyn NftRunner,
    }
    impl spud_response::engine::LayerDriver for Cleanup<'_> {
        fn apply(
            &mut self,
            _: Layer,
            _: &Containment,
            _: &mut spud_response::deadline::EffectAuthority<'_>,
        ) -> Result<(), Rejected> {
            Err(Rejected::new("recovery_cannot_reapply"))
        }
        fn verify(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            self.runner.readback(self.batch)
        }
        fn undo(&mut self, _: Layer, _: &Containment) -> Result<(), Rejected> {
            self.runner.remove(self.batch)
        }
        fn absent(&mut self, _: Layer, _: &Containment) -> Result<bool, Rejected> {
            self.runner.absent(self.batch)
        }
    }
    struct NoHold;
    impl crate::guardian::HoldSever for NoHold {
        fn sever_original_ports(&mut self, _: &Containment) -> Result<bool, Rejected> {
            Err(Rejected::new("bridge_profile_unsupported"))
        }
    }
    let mut driver = Cleanup { batch: plan.batch(), runner };
    let mut out = crate::guardian::reconcile(c, deadline, obs, seq, store, &mut driver, &mut NoHold)?;
    if out.decision == crate::guardian::Decision::Keep && !c.state.is_terminal() {
        out.effects_verified =
            spud_response::engine::LayerDriver::verify(&mut driver, Layer::BridgeNft, c).unwrap_or(false);
        if !out.effects_verified {
            out.decision = crate::guardian::Decision::RetryAlert;
            // The kernel timer deliberately ends a lease just before its deadline.
            // It counts boot time, so a wall clock set back does not move that end.
            let ending = deadline.is_some_and(|d| {
                d.wall_ms.saturating_sub(obs.wall_ms).min(d.boot_ms.saturating_sub(obs.boot_ms))
                    <= crate::nft::KERNEL_MARGIN_MS
            });
            if ending && spud_response::engine::LayerDriver::absent(&mut driver, Layer::BridgeNft, c).unwrap_or(false) {
                out.decision = crate::guardian::Decision::AwaitDeadline;
                out.effects_verified = true;
            }
        }
    }
    Ok(out)
}

/// What [`clear_ended`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum ClearedEnd {
    /// The lease is not shown to be over. Nothing was tried.
    NotEnded(Rejected),
    /// Over, its members verified absent and its plan retired.
    Cleared,
    /// Over, and that could not be done. Its members may be in force.
    RemovalFailed(Rejected),
}
impl ClearedEnd {
    /// For the caller's own result.
    pub fn into_result(self) -> Result<(), Rejected> {
        match self {
            Self::Cleared => Ok(()),
            Self::NotEnded(e) | Self::RemovalFailed(e) => Err(e),
        }
    }
}
/// End a lease whose deadline has passed and whose plan can no longer be rebuilt: remove the
/// members saved with it, verify them absent and retire the plan, as a console release does.
/// Before the deadline it answers `why`, and changes nothing.
pub fn clear_ended<B: crate::cmd::CommandBackend>(
    root: &std::path::Path,
    plans: &[crate::recovery::CleanupPlan],
    digest: &spud_proto::Sha256Hex,
    deadline: &spud_response::deadline::AuthorityDeadline,
    point: &spud_response::deadline::TimePoint,
    runner: &mut crate::nft::Runner<'_, B>,
    why: Rejected,
) -> ClearedEnd {
    let over = deadline.expiry().is_some_and(|(wall_ms, boot_ms, boot_id)| {
        point.boot_id != boot_id || point.wall_ms >= wall_ms || point.boot_ms >= boot_ms
    });
    if !over {
        return ClearedEnd::NotEnded(why);
    }
    // Over, with no members saved to remove: nobody can say that they are gone.
    let Some(plan) = plans.iter().find(|p| &p.manifest_digest == digest) else {
        return ClearedEnd::RemovalFailed(why);
    };
    match runner.cleanup_original(&plan.members).and_then(|()| crate::reconcile::retire(root, digest)) {
        Ok(()) => ClearedEnd::Cleared,
        Err(e) => ClearedEnd::RemovalFailed(e),
    }
}
/// One guardian pass for the current lease, entirely from what was saved when it
/// was activated: the saved plan (frozen target, batch and members) and the
/// original authority deadline. It reads no current registry, policy, document
/// confirmation or approval material, so a staged, waiting or edited registry
/// cannot stop expiry bookkeeping, the identity-drift check or cleanup.
/// The caller restores the runner's readback bounds from the same deadline.
/// `caps` is `None` when the caps journal cannot be read: quota custody is an
/// admission fence, never a cleanup fence, so the lease is still checked and
/// released. A release is then left uncompleted, which keeps the node fenced.
#[allow(clippy::too_many_arguments)] // Explicit executor-local dependencies; none comes from a caller.
pub fn guardian_from_saved<'a>(
    root: &std::path::Path,
    node: &str,
    c: &mut Containment,
    deadline: &spud_response::deadline::AuthorityDeadline,
    plan: &crate::recovery::SavedPlan,
    point: &spud_response::deadline::TimePoint,
    identity: &dyn spud_response::admission::LiveIdentity,
    seq: u64,
    store: &mut dyn IntentStore,
    caps: impl Into<Option<&'a mut crate::durable::CapsJournal>>,
    runner: &mut dyn NftRunner,
    lock: &crate::recovery::WriterLock,
) -> Result<crate::guardian::Outcome, Rejected> {
    let (wall_ms, boot_ms, boot_id) = deadline.expiry().ok_or(Rejected::new("restore_deadline"))?;
    let deadline = crate::guardian::Deadline { wall_ms, boot_ms, boot_id: boot_id.into() };
    let obs = crate::guardian::Observation {
        wall_ms: point.wall_ms,
        boot_ms: point.boot_ms,
        boot_id: &point.boot_id,
        identity: crate::guardian::observed(identity.check(plan.target(), node)),
    };
    let outcome = guardian_cycle(c, Some(&deadline), &obs, plan, seq, store, runner, lock)?;
    if !outcome.effects_verified {
        return Err(Rejected::new("guardian_readback_failed"));
    }
    if c.state.is_terminal() {
        caps.into().ok_or(Rejected::new("caps_integrity"))?.ended(&c.lease_id, point.wall_ms / 1000, lock)?;
        if outcome.audit_degraded {
            // No release intent was journalled, so there is nothing at `seq` to complete:
            // a marker there would vouch for whatever change takes that number next.
            // Retire the plan instead, as a console release does.
            let digest = c.manifests.last().ok_or(Rejected::new("manifest_binding_missing"))?;
            crate::reconcile::retire(root, digest)?;
        } else {
            crate::completion::record_absent(root, seq)?;
        }
    }
    Ok(outcome)
}
