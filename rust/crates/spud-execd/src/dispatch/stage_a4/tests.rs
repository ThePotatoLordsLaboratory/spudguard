//! Synthetic software authenticator, offline snapshots and local journals only.
//! These exercise the signed contract. They do not qualify a live verifier.
use super::{
    super::test,
    timing::{Observation, Window},
    *,
};
use crate::admission::{PinnedSigner, Verifier};
use spud_proto::{digest::sha256_hex, types::*};
use spud_response::{
    admission::{Admitted, Context, NonceLedger, admit},
    approval::{Approval, KeyClass},
    caps::CapsState,
    containment::{Containment, ContainmentState},
    deadline::{AuthorityClock, TimePoint},
    intent::{IntentAction, IntentStore, MemoryIntentStore},
    manifest::{canonical_bytes, seal},
    registry::Activation,
};

pub(super) const T: i64 = 1_800_000_000;
struct Clock;
pub(super) fn point(secs: i64) -> TimePoint {
    TimePoint { wall_ms: (T + secs) * 1000, boot_ms: 600_000 + secs * 1000, boot_id: "fixture".into() }
}
impl AuthorityClock for Clock {
    fn read_trusted(&self) -> Result<TimePoint, Rejected> {
        Ok(point(0))
    }
}

#[derive(Default)]
struct Nonces(std::collections::BTreeSet<ManifestId>);
impl NonceLedger for Nonces {
    fn consume(&mut self, id: ManifestId, _: &Sha256Hex) -> Result<(), Rejected> {
        if self.0.insert(id) { Ok(()) } else { Err(Rejected::new("manifest_replayed")) }
    }
}

// Use the executor's real in-process verifier with a hermetic independent
// verifier double, and the existing signed-manifest admission pipeline.
pub(super) fn with_context<T>(
    m: &ActionManifest,
    current: Option<&Containment>,
    nonces: &mut dyn NonceLedger,
    flags: u8,
    run: impl FnOnce(&[u8], &Approval, &mut Context<'_>) -> T,
) -> T {
    let (registry, policy) = test::docs();
    let digest = m.digest().unwrap();
    let (signers, signature) = crate::admission::tests::signed(flags, &digest);
    let keys = [PinnedSigner {
        id: "fixture".into(),
        principal: "fixture".into(),
        class: KeyClass::Act,
        key_digest: signers.rows()[0].key.digest(),
    }];
    let approval = Approval {
        manifest_digest: digest,
        received_at: T,
        envelope: SignatureEnvelope {
            alg: SignatureAlg::SshsigSkEd25519,
            key_id: "fixture".into(),
            signature,
            authenticator_data: None,
            client_data_json: None,
        },
    };
    let verifier = Verifier { policy: &signers, keys: &keys, second: &test::Second, now: T };
    let mut context = Context {
        registry: &registry,
        policy: &policy,
        node: &m.scope_nodes[0],
        denylist: &spud_response::denylist::Denylist::compiled(),
        now: T,
        time_trusted: true,
        clock: &Clock,
        frozen: false,
        guardian_ready: true,
        armed_nodes: &m.scope_nodes,
        verifier: &verifier,
        identity: &test::Identity,
        caps: &mut CapsState::new(),
        nonces,
        current,
        registry_activation: Activation::Active,
        policy_activation: Activation::Active,
    };
    run(&canonical_bytes(m).unwrap(), &approval, &mut context)
}

fn admit_signed(m: &ActionManifest, current: Option<&Containment>) -> Admitted {
    with_context(m, current, &mut Nonces::default(), 5, |raw, a, ctx| admit(raw, a, ctx).unwrap())
}

pub(super) fn fixture(mode: LeaseMode) -> (Observation, Request, ActionManifest) {
    spud_response::denylist::enable_test_site();
    let initial = test::manifest(ManifestKind::Activate, mode, T, CaseId::new_v4(), None);
    let activation = admit_signed(&initial, None);
    let mut c = Containment::from_admission(&initial, activation.digest(), T).unwrap();
    let intent = spud_response::engine::intent(&c, IntentAction::Apply, 1, activation.digest().clone(), T);
    let proof = MemoryIntentStore::default().persist(&intent).unwrap();
    c.begin_apply(&proof).unwrap();
    c.applied(T).unwrap();
    c.verified(&[(Layer::BridgeNft, true)]).unwrap();
    let r = Request {
        case_id: c.case_id.clone(),
        target_id: c.target_id.clone(),
        containment_id: c.lease_id,
        probe_id: "cron".into(),
        files: vec!["etc/cron.d/example".into()],
        source: (1, 2),
        destination: (1, 3),
    };
    let kind = if mode == LeaseMode::Lease { ManifestKind::Preserve } else { ManifestKind::RevertS1 };
    // Start with a valid shape. A RevertS1 manifest also needs a remediation binding.
    let mut m = test::manifest(ManifestKind::Preserve, mode, T, c.case_id.clone(), Some(c.lease_id));
    m.kind = kind;
    m.evidence_digest = sha256_hex(b"independently retained evidence");
    if mode == LeaseMode::Lease {
        m.preserve = spud_proto::map_of([("action", "collect_evidence"), ("probe_id", "cron")]);
        m.plan_digest = r.digest().unwrap();
        m.seconds = Some(60); // cannot extend the existing 20-second lease
    } else {
        m.plan_digest = sha256_hex(b"exact undo request");
        m.remediation = Some(RemediationBinding {
            proposal_digest: sha256_hex(b"proposal"),
            rehearsal_receipt_digest: sha256_hex(b"rehearsal"),
            apply_mode: "offline_helper".into(),
            steps_digest: m.plan_digest.clone(),
            on_failure: "revert_S1_under_hold".into(),
        });
    }
    let observation = Observation {
        current: c,
        original_deadline: activation.deadline().unwrap().clone(),
        target_digest: activation.target_digest().clone(),
        plan_digest: m.plan_digest.clone(),
        evidence_digest: m.evidence_digest.clone(),
        qualification_digest: sha256_hex(b"site qualification"),
        stage_a3_receipt_digest: sha256_hex(b"reviewed drills"),
    };
    (observation, r, seal(m).unwrap())
}

fn window(o: &Observation, m: &ActionManifest) -> Window {
    Window::new(admit_signed(m, Some(&o.current)), o.clone(), point(0)).unwrap()
}

#[test]
fn preserve_is_instance_bound_and_never_a_bridge_or_standing_action() {
    let (obs, r, m) = fixture(LeaseMode::Lease);
    let action = Plan::Evidence(&r);
    action.check(&m).unwrap();
    assert_eq!(crate::bridge::check_profile(&m).unwrap_err().code(), "bridge_profile_unsupported");
    assert!(!ActionClass::STANDING.contains(&action.class()));
    assert!(!ActionClass::ExactUndoFix.rules().may_act);
    assert!(Plan::Undo(&m.plan_digest).check(&m).is_err());
    for mutate in [
        |v: &mut ActionManifest| v.case_id = CaseId::new_v4(),
        |v: &mut ActionManifest| v.target_id = "other".into(),
        |v: &mut ActionManifest| v.containment_id = Some(LeaseId::new_v4()),
        |v: &mut ActionManifest| v.plan_digest = sha256_hex(b"other"),
        |v: &mut ActionManifest| v.kind = ManifestKind::Renew,
        |v: &mut ActionManifest| {
            v.preserve.insert("probe_id".into(), "units".into());
        },
        |v: &mut ActionManifest| {
            v.preserve.insert("extra".into(), "other".into());
        },
        |v: &mut ActionManifest| {
            v.preserve.insert("action".into(), "exact_undo_fix".into());
        },
    ] {
        let mut altered = m.clone();
        mutate(&mut altered);
        let checked = seal(altered).unwrap();
        assert_eq!(action.check(&checked).unwrap_err().code(), "offline_action_mismatch");
    }
    let mut changed = r.clone();
    changed.source.1 += 1;
    assert!(Plan::Evidence(&changed).check(&m).is_err());
    let mut w = window(&obs, &m);
    let d = m.digest().unwrap();
    assert_eq!(w.check(&d, &obs, &obs.qualification_digest, point(19)), Ok(T + 19));
    assert_eq!(
        w.check(&d, &obs, &obs.qualification_digest, point(20)).unwrap_err().code(),
        "offline_containment_expired"
    );
}

#[test]
fn verified_readback_and_dual_clock_deadline_are_mandatory() {
    let (obs, _, m) = fixture(LeaseMode::Lease);
    let check = |o: &Observation, p: TimePoint| o.check(&m, &obs.qualification_digest, &p);
    assert!(check(&obs, point(0)).is_ok());
    for mutate in [
        |o: &mut Observation| o.current.state = ContainmentState::Degraded,
        |o: &mut Observation| o.current.state = ContainmentState::ActiveUnverified,
        |o: &mut Observation| o.current.expires_at = None,
        |o: &mut Observation| o.current.expires_at = Some(T + 21),
        |o: &mut Observation| o.current.per_layer_verified.clear(),
        |o: &mut Observation| o.current.last_intent = None,
        |o: &mut Observation| o.current.manifests.clear(),
        |o: &mut Observation| o.current.case_id = CaseId::new_v4(),
        |o: &mut Observation| o.current.scope_nodes.clear(),
        |o: &mut Observation| o.stage_a3_receipt_digest = Sha256Hex::zero(),
        |o: &mut Observation| o.qualification_digest = sha256_hex(b"new qualification"),
        |o: &mut Observation| o.evidence_digest = sha256_hex(b"new evidence"),
        |o: &mut Observation| o.plan_digest = sha256_hex(b"different approval"),
    ] {
        let mut o = obs.clone();
        mutate(&mut o);
        assert!(check(&o, point(1)).is_err());
    }
    for p in [
        TimePoint { boot_id: "reboot".into(), ..point(1) },
        TimePoint { boot_ms: point(20).boot_ms, ..point(1) },
        TimePoint { wall_ms: point(20).wall_ms, ..point(1) },
    ] {
        assert_eq!(check(&obs, p).unwrap_err().code(), "offline_containment_expired");
    }
}

#[test]
fn hold_is_not_unlimited_authority_and_refusals_latch() {
    let (obs, _, m) = fixture(LeaseMode::Hold);
    let plan = Plan::Undo(&m.plan_digest);
    plan.check(&m).unwrap();
    assert!(!ActionClass::STANDING.contains(&plan.class()));
    assert!(crate::bridge::check_profile(&m).is_err());
    for mutate in [
        |v: &mut ActionManifest| v.remediation.as_mut().unwrap().steps_digest = sha256_hex(b"other"),
        |v: &mut ActionManifest| v.remediation.as_mut().unwrap().apply_mode = "guest_agent".into(),
        |v: &mut ActionManifest| v.kind = ManifestKind::RemediateApply,
        |v: &mut ActionManifest| v.level = QuarantineLevel::Q1,
        |v: &mut ActionManifest| {
            v.preserve.insert("probe_id".into(), "cron".into());
        },
    ] {
        let mut altered = m.clone();
        mutate(&mut altered);
        assert!(plan.check(&seal(altered).unwrap()).is_err());
    }
    let digest = m.digest().unwrap();
    for p in [
        point(45),
        TimePoint { boot_ms: point(45).boot_ms, ..point(1) },
        TimePoint { boot_id: "changed".into(), ..point(1) },
        TimePoint { boot_ms: point(0).boot_ms - 1, ..point(1) },
        TimePoint { wall_ms: point(0).wall_ms - 1, ..point(1) },
    ] {
        let mut w = window(&obs, &m);
        assert!(w.check(&digest, &obs, &obs.qualification_digest, p).is_err());
        assert_eq!(
            w.check(&digest, &obs, &obs.qualification_digest, point(1)).unwrap_err().code(),
            "effect_authority_refused"
        );
    }
    let mut w = window(&obs, &m);
    assert!(w.check(&sha256_hex(b"another"), &obs, &obs.qualification_digest, point(0)).is_err());
    let mut changed = obs.clone();
    changed.current.manifests.push(sha256_hex(b"renewal"));
    assert!(window(&obs, &m).check(&digest, &changed, &obs.qualification_digest, point(1)).is_err());
    let mut brief = m.clone();
    brief.not_after = T + 2;
    let brief = seal(brief).unwrap();
    let mut w = window(&obs, &brief);
    assert!(w.check(&brief.digest().unwrap(), &obs, &obs.qualification_digest, point(1)).is_ok());
    assert!(w.check(&brief.digest().unwrap(), &obs, &obs.qualification_digest, point(2)).is_err());
}

#[test]
fn real_admission_requires_matching_fido_presence_and_consumes_once() {
    for mode in [LeaseMode::Lease, LeaseMode::Hold] {
        let (obs, _, m) = fixture(mode);
        let mut ledger = Nonces::default();
        for flags in [0, 1, 4] {
            with_context(&m, Some(&obs.current), &mut ledger, flags, |raw, a, ctx| {
                assert!(admit(raw, a, ctx).is_err());
            });
        }
        assert!(ledger.0.is_empty());
        with_context(&m, Some(&obs.current), &mut ledger, 5, |raw, a, ctx| {
            let mut altered = a.clone();
            altered.manifest_digest = sha256_hex(b"changed");
            assert_eq!(admit(raw, &altered, ctx).unwrap_err().code(), "approval_digest_mismatch");
            let proof = admit(raw, a, ctx).unwrap();
            assert_eq!(proof.manifest(), &m);
            assert_eq!(admit(raw, a, ctx).unwrap_err().code(), "manifest_replayed");
        });
    }
}

#[cfg(feature = "store")]
#[test]
fn updated_evidence_readiness_can_only_shorten_both_clocks() {
    let (obs, _, m) = fixture(LeaseMode::Lease);
    let digest = m.digest().unwrap();
    for end in [point(3), TimePoint { boot_ms: point(3).boot_ms, ..point(2) }] {
        let mut current = window(&obs, &m);
        current.shorten(T + 3).unwrap();
        current.shorten(T + 19).unwrap();
        assert_eq!(current.check(&digest, &obs, &obs.qualification_digest, point(2)).unwrap(), T + 2);
        assert_eq!(current.check(&digest, &obs, &obs.qualification_digest, end).unwrap_err().code(), "apply_deadline");
    }
    assert!(window(&obs, &m).shorten(T).is_err());
}
