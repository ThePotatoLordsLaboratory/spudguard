//! Optional owner-session adapter. There is no live binary route.
use super::super::{Profile, local_document, read, recovery::key_material, serial_prior};
use super::{EvidenceReview, Observation, Plan, Request, timing::Window};
use crate::{
    admission::Verifier,
    config::{DEFAULT_CONFIG, LocalConfig},
    durable::CapsJournal,
    evidence::{self, Paths, Receipt},
    journal::NonceJournal,
    recovery::WriterLock,
};
use spud_proto::{Rejected, Sha256Hex, digest::sha256_hex, types::*};
use spud_response::{
    admission::Context,
    approval::{Approval, KeyClass, SignatureVerifier},
    approval_methods::{ApprovalMethod, SelectedVerifier},
    auto::{
        ActionClass,
        decide::{LiveAction, Plan as LivePlan},
        policy::ClassMode,
    },
    deadline::AdmissionInstant,
    registry::{self, Activation, ActivePolicy, ActiveRegistry, DocCheck, RegistryTarget},
};
use std::path::Path;

/// Trusted executor adapters only. Nothing in a proposal, approval envelope or
/// serialized readiness report implements this interface. No live provider is
/// installed. Implementations run synchronously with the executor writer lock.
pub trait LocalState {
    /// Independently obtain the currently verified containment, original
    /// completed intent deadline and allowlisted plan from local custody.
    /// Refuse an uncertain effect, missing stage qualification, any unresolved
    /// dependency, a nonexclusive snapshot or a plan not approved at this site.
    fn observe(&self, instance: LeaseId, action: ActionClass) -> Result<Observation, Rejected>;

    /// Locally retained, reviewed Stage A3 drill evidence (at most 64 KiB).
    /// The expected digest must come from the separate site qualification.
    fn drill_receipt(&self) -> Result<Vec<u8>, Rejected>;

    /// Obtain live dependency receipts and the corresponding scenario facts
    /// under the writer lock. The gate re-evaluates them on the local clock.
    fn evidence_review(&self, _: &ActionManifest) -> Result<EvidenceReview, Rejected> {
        Err(Rejected::new("evidence_readiness_required"))
    }

    /// Atomically charge the per-target and site budgets against current
    /// coordinator records, returning only a fresh ActNow decision. A missing
    /// ledger must refuse. Never refund an ambiguous write.
    fn reserve_evidence(&self, _: &Request, _: &Sha256Hex, _: i64) -> Result<LivePlan<LiveAction>, Rejected> {
        Err(Rejected::new("evidence_reservation_required"))
    }

    /// Under the same lock, put the receipt digest once in independent local
    /// custody (Some) or only read the retained digest (None). Refuse a missing
    /// read, a conflicting digest or an ambiguous write. Never reconstruct a
    /// missing anchor from the bundle itself.
    fn evidence_anchor(&self, _: &Sha256Hex, _: Option<&Receipt>) -> Result<Sha256Hex, Rejected> {
        Err(Rejected::new("evidence_anchor_required"))
    }
}

fn observe(state: &dyn LocalState, m: &ActionManifest, class: ActionClass) -> Result<Observation, Rejected> {
    let observation = state.observe(m.containment_id.ok_or(Rejected::new("unknown_lease"))?, class)?;
    let drill = state.drill_receipt()?;
    if drill.is_empty() || drill.len() > 65536 || sha256_hex(&drill) != observation.stage_a3_receipt_digest {
        return Err(Rejected::new("offline_drill_mismatch"));
    }
    Ok(observation)
}

// Never accept or activate new documents from this path. Verify the exact
// installed pair against the executor's already accepted serial journal.
fn documents(
    p: &Profile,
    verifier: &dyn SignatureVerifier,
    now: i64,
) -> Result<(ActiveRegistry, ActivePolicy), Rejected> {
    let pending = Rejected::new("document_pending");
    let r = serial_prior(&p.root, "registry")?.ok_or(pending)?;
    let s = serial_prior(&p.root, "policy")?.ok_or(pending)?;
    let rd = registry::parse_signed(&p.document("registry")?).map_err(|_| Rejected::new("registry_schema"))?;
    let pd = registry::parse_signed(&p.document("policy")?).map_err(|_| Rejected::new("policy_schema"))?;
    let (registry, policy) = match p.approval_method() {
        ApprovalMethod::HardwareKey => {
            let check = DocCheck { verifier, prior: Some(&r), now, console_presence: false };
            let (registry, ra) = registry::verify_registry(&rd, &check)?;
            let (policy, pa) = registry::verify_policy(&pd, &DocCheck { prior: Some(&s), ..check })?;
            if ra != Activation::Active || pa != Activation::Active {
                return Err(pending);
            }
            (registry, policy)
        }
        ApprovalMethod::OneHardwareKey => {
            let binding = crate::one_key::documents(&rd.body, &pd.body)?;
            let path = crate::state_custody::confirmation_path(&p.root, "one-key-documents-", &binding)?;
            let at = std::str::from_utf8(&read(&path)?).map_err(|_| pending)?.parse::<i64>().map_err(|_| pending)?;
            let wait = p.config.as_ref().ok_or(pending)?.document_wait_seconds;
            crate::one_key::pending(at, now, wait)?;
            let registry = spud_proto::from_value(rd.body.clone()).map_err(|_| Rejected::new("registry_schema"))?;
            let policy = spud_proto::from_value(pd.body.clone()).map_err(|_| Rejected::new("policy_schema"))?;
            (local_document(registry, &rd.body, Some(&r))?, local_document(policy, &pd.body, Some(&s))?)
        }
        _ => return Err(Rejected::new("offline_owner_required")),
    };
    if registry.serial != r.serial
        || registry.digest != r.digest
        || policy.serial != s.serial
        || policy.digest != s.digest
    {
        return Err(pending);
    }
    Ok((registry, policy))
}

// NonceJournal always rejects a duplicate. Identical evidence requests may
// read an immutable result, never obtain another Admitted or enter the writer.
fn prior_evidence(dir: &Path, m: &ActionManifest, digest: &Sha256Hex) -> Result<(), Rejected> {
    let replay = Rejected::new("manifest_replayed");
    let retained = crate::privfile::read_private_file_bounded(&dir.join(format!("{}.nonce", m.manifest_id)), 64)
        .map_err(|_| replay)?;
    if m.kind != ManifestKind::Preserve
        || &m.digest().map_err(|_| replay)? != digest
        || retained != digest.as_str().as_bytes()
    {
        return Err(replay);
    }
    Ok(())
}

fn check_reservation(
    plan: &LivePlan<LiveAction>,
    request: &Request,
    m: &ActionManifest,
    now: i64,
) -> Result<(), Rejected> {
    let mismatch = Rejected::new("evidence_reservation_mismatch");
    let LiveAction::CollectEvidence { target, probe, lease_id } = plan.action() else { return Err(mismatch) };
    let limits = plan.limits();
    let rules = ActionClass::CollectEvidence.rules();
    if plan.class() != ActionClass::CollectEvidence
        || plan.mode() != ClassMode::Live
        || target != &request.target_id
        || probe != &request.probe_id
        || lease_id != &request.containment_id.to_string()
        || plan.record().case_id != request.case_id.to_string()
        || plan.record().evidence_digest != m.evidence_digest
        || plan.record().decided_at != now
        || limits.seconds != 0
        || !(1..=rules.per_target_active).contains(&limits.per_target_active)
        || !(1..=rules.per_target_per_day).contains(&limits.per_target_per_day)
        || !(1..=rules.lab_per_day).contains(&limits.lab_per_day)
    {
        return Err(mismatch);
    }
    Ok(())
}

fn profile() -> Result<Profile, Rejected> {
    // Full v2 platform/receipt/version qualification, no cleanup exemption.
    let config = LocalConfig::load(Path::new(DEFAULT_CONFIG))?;
    if !matches!(config.approver, ApprovalMethod::HardwareKey | ApprovalMethod::OneHardwareKey) {
        return Err(Rejected::new("offline_owner_required"));
    }
    crate::state_custody::enforce(&config.state_root, "sg-verify", "admit")?;
    Ok(Profile {
        node: config.node.clone(),
        root: config.state_root.clone(),
        config: Some(config),
        #[cfg(debug_assertions)]
        fixture: false,
    })
}

// Recheck the locally pinned signing policy as well as the installed documents.
// This never runs a second admission or consumes another nonce.
fn material(p: &Profile) -> Result<Sha256Hex, Rejected> {
    let digest = |name| key_material(&p.root, p.approval_method(), name).map(|raw| sha256_hex(&raw));
    spud_proto::digest(&[
        digest("allowed_signers")?,
        digest("revoked_keys")?,
        digest("signers.json")?,
        sha256_hex(&p.document("registry")?),
        sha256_hex(&p.document("policy")?),
    ])
    .map_err(|_| Rejected::new("offline_authority_changed"))
}

enum Admission<'a> {
    Fresh(Box<Session<'a>>),
    Retained(Sha256Hex),
}

struct Session<'a> {
    _lock: WriterLock,
    state: &'a dyn LocalState,
    class: ActionClass,
    window: Window,
    config_pin: Sha256Hex,
    material_pin: Sha256Hex,
    target: RegistryTarget,
    principal: String,
    failed: bool,
}

impl<'a> Session<'a> {
    fn admit(
        state: &'a dyn LocalState,
        plan: Plan<'_>,
        raw: &[u8],
        approval: &Approval,
    ) -> Result<Admission<'a>, Rejected> {
        let m = ActionManifest::parse_admission(raw).map_err(|e| Rejected::new(e.code()))?;
        plan.check(&m)?;
        if approval.envelope.alg != SignatureAlg::SshsigSkEd25519 {
            return Err(Rejected::new("offline_owner_required"));
        }
        let p = profile()?;
        let cfg = p.config.as_ref().ok_or(Rejected::new("production_config_required"))?;
        let lock = WriterLock::observe(&p.root.join("writer.lock"))?;
        crate::replacement::fence(&p.root)?;
        crate::capacity::check(&crate::capacity::usage(&p.root))?;
        let material_pin = material(&p)?;
        let clock = p.clock();
        let observed = observe(state, &m, plan.class())?;
        let now = clock.read_trusted()?;
        observed.check(&m, &cfg.qualification_digest, &now)?;
        let keys = p.pins()?;
        if !keys.iter().any(|k| k.id == approval.envelope.key_id && k.class == KeyClass::Act) {
            return Err(Rejected::new("offline_owner_required"));
        }
        let signers = p.signers()?;
        let at = now.wall_ms.div_euclid(1000);
        let second = p.second(&signers, at);
        let sk = Verifier { policy: &signers, keys: &keys, second: second.as_ref(), now: at };
        sk.validate_config()?;
        let one = crate::one_key::OneKey { inner: &sk, root: &p.root };
        let verifier: &dyn SignatureVerifier = if p.approval_method() == ApprovalMethod::OneHardwareKey {
            sk.validate_one_key()?;
            &one
        } else {
            &sk
        };
        let selected = SelectedVerifier { method: p.approval_method(), verifier };
        let (registry, policy) = documents(&p, &selected, at)?;
        let denylist = spud_response::denylist::Denylist::compiled();
        let target = registry::eligible(&registry.body, &denylist, &m.target_id)?.clone();
        if matches!(plan, Plan::Undo(_)) && !target.remediation_allowed.file {
            return Err(Rejected::new("offline_file_not_allowed"));
        }
        let mut journal = CapsJournal::open(&p.root.join("caps"), &lock)?;
        let mut caps = journal.state().clone();
        let dir = p.root.join("nonces");
        let mut nonces = NonceJournal::open(&dir)?;
        let identity = p.identity();
        let review = EvidenceReview::obtain(state, &m)?;
        let instant = AdmissionInstant::take(clock.as_ref())?;
        let point = instant.point();
        if point.boot_id != now.boot_id || point.boot_ms < now.boot_ms || point.wall_ms < now.wall_ms {
            return Err(Rejected::new("effect_clock_changed"));
        }
        observed.check(&m, &cfg.qualification_digest, point)?;
        let review_until = review.as_ref().map(|r| r.check(&m, &target, point)).transpose()?;
        let mut context = Context {
            registry: &registry,
            policy: &policy,
            denylist: &denylist,
            node: &p.node,
            now: instant.now(),
            time_trusted: true,
            clock: &instant,
            frozen: p.frozen()?,
            guardian_ready: p.guardian_ready(instant.now())?,
            armed_nodes: std::slice::from_ref(&p.node),
            verifier: &selected,
            identity: identity.as_ref(),
            caps: &mut caps,
            nonces: &mut nonces,
            current: Some(&observed.current),
            registry_activation: Activation::Active,
            policy_activation: Activation::Active,
        };
        let admitted = match crate::durable::admit_offline(raw, approval, &mut context, &mut journal, &lock) {
            Err(e) if e.code() == "manifest_replayed" && matches!(plan, Plan::Evidence(_)) => {
                prior_evidence(&dir, &m, &approval.manifest_digest)?;
                // Replay was refused before the ordinary identity/freeze checks.
                // Only a verified readback of the old result remains available.
                if m.registry_serial != registry.serial
                    || m.registry_digest != registry.digest
                    || m.policy_digest != policy.digest
                {
                    return Err(Rejected::new("registry_or_policy_mismatch"));
                }
                let anchor = state.evidence_anchor(&approval.manifest_digest, None)?;
                identity.check(&target, &p.node)?;
                let latest = observe(state, &m, plan.class())?;
                let now = clock.read_trusted()?;
                latest.check(&m, &cfg.qualification_digest, &now)?;
                review.as_ref().ok_or(Rejected::new("evidence_readiness_required"))?.check(&m, &target, &now)?;
                if latest != observed || p.frozen()? || !p.guardian_ready(now.wall_ms.div_euclid(1000))? {
                    return Err(Rejected::new("offline_authority_changed"));
                }
                return Ok(Admission::Retained(anchor));
            }
            other => other?,
        };
        let principal = keys
            .iter()
            .find(|key| key.id == admitted.signer().key_id && key.key_digest == admitted.signer().key_identity)
            .ok_or(Rejected::new("offline_owner_required"))?
            .principal
            .clone();
        let mut window = Window::new(admitted, observed, point.clone())?;
        if let Some(until) = review_until {
            window.shorten(until)?;
        }
        Ok(Admission::Fresh(Box::new(Self {
            _lock: lock,
            state,
            class: plan.class(),
            window,
            config_pin: cfg.digest.clone(),
            material_pin,
            target,
            principal,
            failed: false,
        })))
    }

    fn fresh(&mut self, digest: &Sha256Hex) -> Result<i64, Rejected> {
        if self.failed {
            return Err(Rejected::new("effect_authority_refused"));
        }
        self.failed = true;
        let p = profile()?;
        let cfg = p.config.as_ref().ok_or(Rejected::new("production_config_required"))?;
        if cfg.digest != self.config_pin || material(&p)? != self.material_pin {
            return Err(Rejected::new("offline_authority_changed"));
        }
        crate::replacement::fence(&p.root)?;
        let manifest = self.window.admitted.manifest();
        let current = observe(self.state, manifest, self.class)?;
        let review = EvidenceReview::obtain(self.state, manifest)?;
        p.identity().check(&self.target, &p.node)?;
        let clock = p.clock();
        let now = clock.read_trusted()?;
        if p.frozen()? || !p.guardian_ready(now.wall_ms.div_euclid(1000))? {
            return Err(Rejected::new("offline_executor_unready"));
        }
        let policy = p.signers()?;
        if let Some(review) = review {
            let until = review.check(manifest, &self.target, &now)?;
            self.window.shorten(until)?;
        }
        let at = self.window.check(digest, &current, &cfg.qualification_digest, clock.read_trusted()?)?;
        // A signature checked before a slow read may have crossed valid-before.
        policy.selected_rows(
            &self.window.admitted.signer().key_identity,
            &self.principal,
            crate::NAMESPACE_MANIFEST,
            at,
        )?;
        self.failed = false;
        Ok(at)
    }
}

/// Verify and publish once, or return the verified retained result of this
/// exact previously consumed request. A missing result never starts a retry.
pub fn collect_evidence(
    state: &dyn LocalState,
    request: &Request,
    paths: Paths<'_>,
    raw: &[u8],
    approval: &Approval,
) -> Result<Receipt, Rejected> {
    let digest = &approval.manifest_digest;
    let mut session = match Session::admit(state, Plan::Evidence(request), raw, approval)? {
        Admission::Fresh(session) => session,
        Admission::Retained(anchor) => return evidence::read_receipt(request, paths, digest, &anchor),
    };
    let now = session.fresh(digest)?;
    let reserved = state.reserve_evidence(request, digest, now)?;
    check_reservation(&reserved, request, session.window.admitted.manifest(), now)?;
    let receipt = evidence::collect(request, paths, digest, || session.fresh(digest))?;
    let anchor = state.evidence_anchor(digest, Some(&receipt))?;
    if receipt.digest().map_err(|_| Rejected::new("evidence_record_invalid"))? != anchor {
        return Err(Rejected::new("evidence_anchor_mismatch"));
    }
    Ok(receipt)
}

/// The offline file adapter passes back the exact manifest digest before
/// writing the intent and again at commit. Holds never bypass this deadline.
pub type Recheck<'a> = Box<dyn FnMut(&Sha256Hex) -> Result<i64, Rejected> + 'a>;

/// Pass `|plan| admit_undo(state, raw, approval, plan)` directly to
/// `spud_remediate::exact_undo::apply`. This one-use callback holds writer.lock;
/// the returned manifest alone is never an authorization.
pub fn admit_undo<'a>(
    state: &'a dyn LocalState,
    raw: &[u8],
    approval: &Approval,
    plan: &Sha256Hex,
) -> Result<(ActionManifest, Recheck<'a>), Rejected> {
    let Admission::Fresh(mut session) = Session::admit(state, Plan::Undo(plan), raw, approval)? else {
        return Err(Rejected::new("manifest_replayed"));
    };
    session.fresh(&approval.manifest_digest)?;
    Ok((session.window.admitted.manifest().clone(), Box::new(move |digest| session.fresh(digest))))
}

#[cfg(test)]
#[path = "owner_tests.rs"]
mod tests;
