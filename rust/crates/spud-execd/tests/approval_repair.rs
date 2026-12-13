//! ER-01/02/03 rejecting regressions derived from the retained read-only repros.
//! Hermetic agreement doubles are not independent verifier/backend qualification.
#![forbid(unsafe_code)]
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use spud_execd::{
    admission::{PinnedSigner, Verifier},
    allowed_signers::{SignerPolicy, VerifiedSigner},
    bridge, pve,
    sshkeygen::SecondVerifier,
    sshsig::*,
};
use spud_proto::{Rejected, Sha256Hex, strict::Limits, types::*};
use spud_response::{
    admission::*,
    approval::{Approval, KeyClass, SignatureVerifier},
    caps::{CapsConfig, CapsState},
    containment::Containment,
    deadline::{AuthorityClock, EffectAuthority, TimePoint},
    engine::{activate, intent},
    intent::{Intent, IntentAction, IntentStore, MemoryIntentStore, PersistedIntent},
    registry::*,
};
use std::cell::Cell;
fn target() -> RegistryTarget {
    spud_proto::from_slice(include_bytes!("fixtures/target.json"), &Limits::MANIFEST).unwrap()
}
fn config() -> &'static [u8] {
    b"name: fixture-guest\nsmbios1: uuid=00000000-0000-4000-8000-000000000001\nnet0: virtio=02:00:00:00:01:02,bridge=vmbr0\n"
}
struct Second;
impl SecondVerifier for Second {
    fn verify(&self, _: &[u8], _: &[u8], _: &VerifiedSigner) -> Result<(), Rejected> {
        Ok(())
    }
}
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn public(seed: u8) -> SkPublicKey {
    SkPublicKey::Ed25519 { key: key(seed).verifying_key().to_bytes(), application: b"ssh:".to_vec() }
}
fn row(pattern: &str, seed: u8) -> String {
    let pk = public(seed);
    format!(
        "{pattern} namespaces=\"{},{}\" {} {}\n",
        spud_response::namespace::MANIFEST,
        spud_response::namespace::REGISTRY,
        pk.algorithm(),
        base64::engine::general_purpose::STANDARD.encode(pk.to_blob())
    )
}
fn pin(id: &str, principal: &str, class: KeyClass, seed: u8) -> PinnedSigner {
    PinnedSigner { id: id.into(), principal: principal.into(), class, key_digest: public(seed).digest() }
}
fn signature(ns: &str, digest: &Sha256Hex, id: &str, seed: u8, counter: u32) -> SignatureEnvelope {
    let hash = HashAlg::Sha512;
    let payload = signed_data(ns.as_bytes(), hash, &hash.digest(digest.as_str().as_bytes()));
    let auth = authenticator_payload(b"ssh:", 5, counter, &payload);
    let pk = public(seed);
    let env = Envelope {
        public_key_blob: pk.to_blob(),
        public_key: pk,
        namespace: ns.into(),
        hash_alg: hash,
        signature: SkSignature::Ed25519 { signature: key(seed).sign(&auth).to_bytes(), flags: 5, counter },
    };
    SignatureEnvelope {
        alg: SignatureAlg::SshsigSkEd25519,
        key_id: id.into(),
        signature: armor(&env.to_bytes()),
        authenticator_data: None,
        client_data_json: None,
    }
}
fn docs() -> (Verified<Registry>, Verified<Policy>) {
    let r = Registry { schema: REGISTRY_SCHEMA_V1.into(), serial: 1, signed_at: 0, targets: vec![target()] };
    let p = Policy {
        schema: POLICY_SCHEMA_V1.into(),
        serial: 1,
        signed_at: 0,
        caps: CapsConfig::default(),
        holds_enabled: true,
        auto_enabled: false,
        unifi_enabled: false,
        link_down_enabled: false,
    };
    (
        Verified { digest: spud_proto::digest(&r).unwrap(), serial: 1, body: r, signers: vec![] },
        Verified { digest: spud_proto::digest(&p).unwrap(), serial: 1, body: p, signers: vec![] },
    )
}
#[test]
fn er01_copied_and_separately_signed_aliases_and_overlapping_principals_refuse() {
    spud_response::denylist::enable_test_site();
    let (_, p) = docs();
    let body = spud_proto::to_value(&p.body).unwrap();
    let digest = spud_proto::digest::digest_value(&body);
    for pattern in ["act,admin", "a*", "*,!revoked"] {
        let policy = SignerPolicy::parse(row(pattern, 71).as_bytes()).unwrap();
        let pins = [pin("act-id", "act", KeyClass::Act, 71), pin("admin-id", "admin", KeyClass::Admin, 71)];
        let verifier = Verifier { policy: &policy, keys: &pins, second: &Second, now: 100000 };
        assert_eq!(verifier.validate_config().unwrap_err().code(), "cross_role_key_overlap");
        let a = signature(spud_response::namespace::REGISTRY, &digest, "act-id", 71, 1);
        for copied in [true, false] {
            let b = if copied {
                SignatureEnvelope { key_id: "admin-id".into(), ..a.clone() }
            } else {
                signature(spud_response::namespace::REGISTRY, &digest, "admin-id", 71, 2)
            };
            assert_eq!(a.signature == b.signature, copied);
            let doc = SignedDocument { body: body.clone(), signatures: vec![a.clone(), b] };
            assert_eq!(
                verify_policy(
                    &doc,
                    &DocCheck { verifier: &verifier, prior: None, now: 100000, console_presence: false }
                )
                .unwrap_err()
                .code(),
                "cross_role_key_overlap"
            );
        }
    }
    // Even different pins cannot expand a broad row into cross-role authority.
    let policy = SignerPolicy::parse((row("a*", 71) + &row("admin", 72)).as_bytes()).unwrap();
    let pins = [pin("act-id", "act", KeyClass::Act, 71), pin("admin-id", "admin", KeyClass::Admin, 72)];
    assert_eq!(
        Verifier { policy: &policy, keys: &pins, second: &Second, now: 100000 }.validate_config().unwrap_err().code(),
        "principal_key_overlap"
    );
}
#[test]
fn er01_independent_keys_positive_and_duplicate_pin_and_second_refusal() {
    spud_response::denylist::enable_test_site();
    let (_, p) = docs();
    let body = spud_proto::to_value(&p.body).unwrap();
    let digest = spud_proto::digest::digest_value(&body);
    let policy = SignerPolicy::parse((row("act", 71) + &row("admin", 72)).as_bytes()).unwrap();
    let pins = [pin("act-id", "act", KeyClass::Act, 71), pin("admin-id", "admin", KeyClass::Admin, 72)];
    let verifier = Verifier { policy: &policy, keys: &pins, second: &Second, now: 100000 };
    verifier.validate_config().unwrap();
    let doc = SignedDocument {
        body,
        signatures: vec![
            signature(spud_response::namespace::REGISTRY, &digest, "act-id", 71, 1),
            signature(spud_response::namespace::REGISTRY, &digest, "admin-id", 72, 1),
        ],
    };
    let (v, _) =
        verify_policy(&doc, &DocCheck { verifier: &verifier, prior: None, now: 100000, console_presence: false })
            .unwrap();
    assert_ne!(v.signers[0].key_identity, v.signers[1].key_identity);
    assert_eq!(v.signers[0].key_identity, public(71).digest());
    let mut dupe = doc.clone();
    dupe.signatures[1] = dupe.signatures[0].clone();
    assert_eq!(
        verify_policy(&dupe, &DocCheck { verifier: &verifier, prior: None, now: 100000, console_presence: false })
            .unwrap_err()
            .code(),
        "registry_duplicate_signer"
    );
    let unavailable = Verifier { second: &spud_execd::sshkeygen::Unqualified, ..verifier };
    assert_eq!(
        unavailable.verify(spud_response::namespace::REGISTRY, &digest, &doc.signatures[0]).unwrap_err().code(),
        "second_verifier_unqualified"
    );
    let duplicate_pins = [pin("act-id", "act", KeyClass::Act, 71), pin("act-id", "admin", KeyClass::Admin, 72)];
    assert_eq!(
        Verifier { keys: &duplicate_pins, ..unavailable }.validate_config().unwrap_err().code(),
        "duplicate_key_id"
    );
}
fn manifest(kind: ManifestKind, mode: LeaseMode, at: i64, case: CaseId, instance: Option<LeaseId>) -> ActionManifest {
    let (r, p) = docs();
    spud_response::manifest::seal(ActionManifest {
        schema: spud_proto::types::manifest::MANIFEST_SCHEMA_V2.into(),
        manifest_id: ManifestId::new_v4(),
        kind,
        containment_id: instance,
        case_id: case,
        recommendation_id: "synthetic".into(),
        plan_digest: Sha256Hex::zero(),
        evidence_digest: Sha256Hex::zero(),
        target_id: target().target_id,
        registry_serial: 1,
        registry_digest: r.digest,
        policy_digest: p.digest,
        level: QuarantineLevel::Q2,
        mode,
        seconds: if mode == LeaseMode::Lease && !kind.is_release() { Some(120) } else { None },
        scope_nodes: vec!["hv2.example.test".into()],
        layers: vec![Layer::BridgeNft],
        allowances_digest: spud_response::allowance::resolve(
            &target(),
            QuarantineLevel::Q2,
            &[],
            &spud_response::denylist::Denylist::compiled(),
        )
        .unwrap()
        .digest(),
        preserve: Default::default(),
        remediation: None,
        signed_at: at,
        not_after: at + 90,
        confirm_code: String::new(),
    })
    .unwrap()
}
#[derive(Default)]
struct Nonces(std::collections::BTreeSet<ManifestId>);
impl NonceLedger for Nonces {
    fn consume(&mut self, id: ManifestId, _: &Sha256Hex) -> Result<(), Rejected> {
        if self.0.insert(id) { Ok(()) } else { Err(Rejected::new("manifest_replayed")) }
    }
}
struct Identity;
impl LiveIdentity for Identity {
    fn check(&self, t: &RegistryTarget, n: &str) -> Result<(), Rejected> {
        pve::check(config(), t, n)
    }
}
struct Clock {
    seconds: Cell<i64>,
    boot_seconds: Cell<i64>,
    changed_boot: Cell<bool>,
    untrusted: Cell<bool>,
}
impl Clock {
    fn new(now: i64) -> Self {
        Self {
            seconds: Cell::new(now),
            boot_seconds: Cell::new(now),
            changed_boot: Cell::new(false),
            untrusted: Cell::new(false),
        }
    }
    fn at(&self, now: i64) {
        self.seconds.set(now);
        self.boot_seconds.set(now);
    }
}
impl AuthorityClock for Clock {
    fn read_trusted(&self) -> Result<TimePoint, Rejected> {
        if self.untrusted.get() {
            return Err(Rejected::new("effect_clock_unqualified"));
        }
        Ok(TimePoint {
            wall_ms: self.seconds.get() * 1000,
            boot_ms: self.boot_seconds.get() * 1000,
            boot_id: if self.changed_boot.get() { "other" } else { "fixture" }.into(),
        })
    }
}
fn admit_at(
    m: &ActionManifest,
    now: i64,
    current: Option<&Containment>,
    nonces: &mut dyn NonceLedger,
    clock: &dyn AuthorityClock,
    time_trusted: bool,
) -> Result<Admitted, Rejected> {
    admit_at_with_second(m, now, current, nonces, clock, (time_trusted, &Second))
}
fn admit_at_with_second(
    m: &ActionManifest,
    now: i64,
    current: Option<&Containment>,
    nonces: &mut dyn NonceLedger,
    clock: &dyn AuthorityClock,
    second: (bool, &dyn SecondVerifier),
) -> Result<Admitted, Rejected> {
    let (time_trusted, second) = second;
    let (r, p) = docs();
    let policy = SignerPolicy::parse(row("act", 71).as_bytes()).unwrap();
    let pins = [pin("act-id", "act", KeyClass::Act, 71)];
    let verifier = Verifier { policy: &policy, keys: &pins, second, now };
    let mut caps = CapsState::new();
    let a = Approval {
        manifest_digest: m.digest().unwrap(),
        envelope: signature(spud_response::namespace::MANIFEST, &m.digest().unwrap(), "act-id", 71, 1),
        received_at: m.signed_at,
    };
    let mut ctx = Context {
        registry: &r,
        policy: &p,
        denylist: &spud_response::denylist::Denylist::compiled(),
        node: "hv2.example.test",
        now,
        time_trusted,
        clock,
        frozen: false,
        guardian_ready: true,
        armed_nodes: &["hv2.example.test".into()],
        verifier: &verifier,
        identity: &Identity,
        caps: &mut caps,
        nonces,
        current,
        registry_activation: Activation::Active,
        policy_activation: Activation::Active,
    };
    admit(&spud_response::manifest::canonical_bytes(m).unwrap(), &a, &mut ctx)
}
fn contained(m: &ActionManifest, at: i64) -> Containment {
    let mut c = Containment::from_admission(m, &m.digest().unwrap(), at).unwrap();
    let i = intent(&c, IntentAction::Apply, 1, m.digest().unwrap(), at);
    // Recovery's durable identity is the original ID, not any later change nonce.
    let restored = Intent::decode(&i.encode().unwrap()).unwrap();
    assert_eq!(restored.lease_id, c.lease_id);
    let proof = MemoryIntentStore::default().persist(&restored).unwrap();
    c.begin_apply(&proof).unwrap();
    c.applied(at).unwrap();
    let saved = c.to_proto().unwrap();
    let restored: Lease =
        spud_proto::from_slice(&spud_proto::canonical::to_vec_serialize(&saved).unwrap(), &Limits::MANIFEST).unwrap();
    assert_eq!(restored.lease_id, c.lease_id);
    c
}
#[test]
fn er02_withheld_authentic_release_cannot_release_later_hold_and_exact_hold_needs_no_clock() {
    spud_response::denylist::enable_test_site();
    let case = CaseId::new_v4();
    let a = manifest(ManifestKind::Hold, LeaseMode::Hold, 1000, case.clone(), None);
    let c_a = contained(&a, 1000);
    let release_a = manifest(ManifestKind::ReleaseHold, LeaseMode::Hold, 1010, case.clone(), Some(c_a.lease_id));
    let b = manifest(ManifestKind::Hold, LeaseMode::Hold, 90000, case, None);
    let c_b = contained(&b, 90000);
    let no_clock = spud_response::deadline::UnqualifiedClock;
    assert_eq!(
        admit_at(&release_a, 100000, Some(&c_b), &mut Nonces::default(), &no_clock, false).unwrap_err().code(),
        "containment_instance_mismatch"
    );
    let mut nonces = Nonces::default();
    assert!(admit_at(&release_a, 100000, Some(&c_a), &mut nonces, &no_clock, false).is_ok());
    assert_eq!(
        admit_at(&release_a, 100000, Some(&c_a), &mut nonces, &no_clock, false).unwrap_err().code(),
        "manifest_replayed"
    );
    for change in ["case", "target", "scope", "layer"] {
        let mut wrong = release_a.clone();
        wrong.manifest_id = ManifestId::new_v4();
        match change {
            "case" => wrong.case_id = CaseId::new_v4(),
            "target" => wrong.target_id = "unknown-target".into(),
            "scope" => wrong.scope_nodes = vec!["hv3.example.test".into()],
            _ => wrong.layers.push(Layer::Unifi),
        }
        wrong = spud_response::manifest::seal(wrong).unwrap();
        assert!(admit_at(&wrong, 100000, Some(&c_a), &mut Nonces::default(), &no_clock, false).is_err());
    }
    for schema in [spud_proto::types::manifest::MANIFEST_SCHEMA_V1, spud_proto::types::manifest::MANIFEST_SCHEMA_V2] {
        let mut unbound = release_a.clone();
        unbound.schema = schema.into();
        unbound.containment_id = None;
        unbound.confirm_code = unbound.expected_confirm_code().unwrap();
        assert_eq!(
            admit_at(&unbound, 100000, Some(&c_b), &mut Nonces::default(), &no_clock, false).unwrap_err().code(),
            "manifest_instance_binding_required"
        );
    }
}
#[test]
fn er02_all_change_families_bind_the_instance_even_below_admission() {
    spud_response::denylist::enable_test_site();
    let a = manifest(ManifestKind::Hold, LeaseMode::Hold, 1000, CaseId::new_v4(), None);
    let c = contained(&a, 1000);
    for kind in [
        ManifestKind::Renew,
        ManifestKind::Escalate,
        ManifestKind::Stepdown,
        ManifestKind::Hold,
        ManifestKind::Resume,
        ManifestKind::AmendAllowance,
        ManifestKind::Preserve,
        ManifestKind::RemediateApply,
        ManifestKind::RevertS1,
        ManifestKind::EscalateRevertS1,
    ] {
        let mut m = a.clone();
        m.kind = kind;
        m.containment_id = Some(LeaseId::new_v4());
        assert_eq!(c.check_instance(&m).unwrap_err().code(), "containment_instance_mismatch");
        if matches!(kind, ManifestKind::Preserve | ManifestKind::RemediateApply | ManifestKind::RevertS1) {
            assert_eq!(c.check_remediation_kind(&m).unwrap_err().code(), "containment_instance_mismatch");
        } else {
            assert_eq!(c.validate_change(&m, 1000).unwrap_err().code(), "containment_instance_mismatch");
        }
        m.containment_id = Some(c.lease_id);
        c.check_instance(&m).unwrap();
    }
    let mut c = c;
    let mut m = a;
    m.containment_id = Some(LeaseId::new_v4());
    c.identity_drift().unwrap();
    assert_eq!(c.rebind(&m, &m.digest().unwrap(), 1001).unwrap_err().code(), "containment_instance_mismatch");
}
struct Runner<'a> {
    clock: &'a Clock,
    commit_at: Option<i64>,
    seconds: Vec<Option<u32>>,
    removed: u32,
}
impl bridge::NftRunner for Runner<'_> {
    fn apply(&mut self, b: &bridge::Batch, authority: &mut EffectAuthority<'_>) -> Result<(), Rejected> {
        if let Some(now) = self.commit_at {
            self.clock.at(now);
        }
        let remaining = authority.remaining_seconds()?;
        let seconds = match (b.seconds(), remaining) {
            (Some(s), Some(r)) => Some(s.min(r)),
            (None, None) => None,
            _ => return Err(Rejected::new("runner_mode")),
        };
        self.seconds.push(seconds);
        Ok(())
    }
    fn readback(&mut self, _: &bridge::Batch) -> Result<bool, Rejected> {
        Ok(true)
    }
    fn remove(&mut self, _: &bridge::Batch) -> Result<(), Rejected> {
        self.removed += 1;
        Ok(())
    }
    fn absent(&mut self, _: &bridge::Batch) -> Result<bool, Rejected> {
        Ok(true)
    }
    fn remove_saved(&mut self, _: &[spud_execd::nft::Member]) -> Result<(), Rejected> {
        self.removed += 1;
        Ok(())
    }
    fn saved_absent(&mut self, _: &[spud_execd::nft::Member]) -> Result<bool, Rejected> {
        Ok(true)
    }
}
struct SlowStore<'a> {
    store: MemoryIntentStore,
    clock: &'a Clock,
    at: i64,
}
impl IntentStore for SlowStore<'_> {
    fn persist(&mut self, i: &Intent) -> Result<PersistedIntent, Rejected> {
        let p = self.store.persist(i)?;
        self.clock.at(self.at);
        Ok(p)
    }
}
fn batch() -> bridge::Batch {
    let set = spud_response::allowance::resolve(
        &target(),
        QuarantineLevel::Q2,
        &[],
        &spud_response::denylist::Denylist::compiled(),
    )
    .unwrap();
    bridge::Batch::build(&target(), set, LeaseMode::Lease, Some(120)).unwrap()
}
#[test]
fn er03_dispatch_and_actual_commit_are_bounded_by_original_deadline() {
    spud_response::denylist::enable_test_site();
    for (start, slow_store, commit, expected) in [(1045, 1045, 1045, 75), (1045, 1060, 1065, 55), (1000, 1001, 1119, 1)]
    {
        let clock = Clock::new(1000);
        let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
        let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
        clock.at(start);
        let b = batch();
        let mut runner = Runner { clock: &clock, commit_at: Some(commit), seconds: vec![], removed: 0 };
        let mut driver = spud_execd::engine::BridgeDriver::new(&a, &b, &mut runner).unwrap();
        let mut store = SlowStore { store: MemoryIntentStore::default(), clock: &clock, at: slow_store };
        let c = activate(a, &clock, 1, &mut store, &mut driver).unwrap();
        assert_eq!(c.expires_at, Some(1120));
        assert_eq!(runner.seconds, [Some(expected)]);
        let saved = Intent::decode(&store.store.written[0]).unwrap();
        assert_eq!(saved.authority_deadline.unwrap().expiry(), Some((1120000, 1120000, "fixture")));
    }
}
#[test]
fn er03_expired_zero_remainder_changed_boot_regressions_and_unqualified_time_have_no_effects() {
    spud_response::denylist::enable_test_site();
    for fault in ["late-start", "expired", "zero", "boot", "wall-regression", "boot-regression", "unqualified"] {
        let clock = Clock::new(1000);
        let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
        let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
        match fault {
            "late-start" => clock.at(1046),
            "expired" | "zero" => clock.at(1120),
            "boot" => clock.changed_boot.set(true),
            "wall-regression" => clock.seconds.set(999),
            "boot-regression" => clock.boot_seconds.set(999),
            _ => clock.untrusted.set(true),
        }
        let b = batch();
        let mut runner = Runner { clock: &clock, commit_at: None, seconds: vec![], removed: 0 };
        let mut driver = spud_execd::engine::BridgeDriver::new(&a, &b, &mut runner).unwrap();
        assert!(activate(a, &clock, 1, &mut MemoryIntentStore::default(), &mut driver).is_err(), "{fault}");
        assert!(runner.seconds.is_empty(), "{fault}");
    }
}
#[test]
fn er03_blocked_intent_or_blocked_runner_cannot_reset_expiry_and_rolls_back_partial_work() {
    spud_response::denylist::enable_test_site();
    for blocked_stage in ["intent", "runner"] {
        let clock = Clock::new(1000);
        let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
        let mut nonces = Nonces::default();
        let a = admit_at(&m, 1000, None, &mut nonces, &clock, true).unwrap();
        let b = batch();
        let mut runner = Runner {
            clock: &clock,
            commit_at: if blocked_stage == "runner" { Some(1120) } else { None },
            seconds: vec![],
            removed: 0,
        };
        let mut driver = spud_execd::engine::BridgeDriver::new(&a, &b, &mut runner).unwrap();
        let mut store = SlowStore {
            store: MemoryIntentStore::default(),
            clock: &clock,
            at: if blocked_stage == "intent" { 1120 } else { 1000 },
        };
        let result = activate(a, &clock, 1, &mut store, &mut driver);
        if blocked_stage == "intent" {
            assert_eq!(result.unwrap_err().code(), "lease_expired");
        } else {
            assert_eq!(result.unwrap().state, spud_response::containment::ContainmentState::ReleasedVerified);
            assert_eq!(runner.removed, 1);
        }
        assert!(runner.seconds.is_empty());
        clock.at(1000);
        assert_eq!(admit_at(&m, 1000, None, &mut nonces, &clock, true).unwrap_err().code(), "manifest_replayed");
    }
}

#[test]
fn er02_exact_lease_release_without_clock_and_amend_positive_paths_remain() {
    spud_response::denylist::enable_test_site();
    let case = CaseId::new_v4();
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, case.clone(), None);
    let c = contained(&m, 1000);
    let r = manifest(ManifestKind::Release, LeaseMode::Lease, 1010, case.clone(), Some(c.lease_id));
    assert!(
        admit_at(&r, 100000, Some(&c), &mut Nonces::default(), &spud_response::deadline::UnqualifiedClock, false)
            .is_ok()
    );
    let amend = manifest(ManifestKind::AmendAllowance, LeaseMode::Lease, 1010, case.clone(), Some(c.lease_id));
    assert!(admit_at(&amend, 1010, Some(&c), &mut Nonces::default(), &Clock::new(1010), true).is_ok());
    let hold = manifest(ManifestKind::Hold, LeaseMode::Hold, 1000, case, None);
    let c = contained(&hold, 1000);
    let renew = manifest(ManifestKind::Renew, LeaseMode::Hold, 1010, c.case_id.clone(), Some(c.lease_id));
    assert!(admit_at(&renew, 1010, Some(&c), &mut Nonces::default(), &Clock::new(1010), true).is_ok());
}
#[test]
fn er03_no_live_runner_is_registered_by_default() {
    spud_response::denylist::enable_test_site();
    let clock = Clock::new(1000);
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
    let b = batch();
    let mut runner = bridge::UnqualifiedRunner;
    let mut driver = spud_execd::engine::BridgeDriver::new(&a, &b, &mut runner).unwrap();
    let c = activate(a, &clock, 1, &mut MemoryIntentStore::default(), &mut driver).unwrap();
    assert_eq!(c.state, spud_response::containment::ContainmentState::RecoveryPending);
}

/// Deterministic blocking-verifier model: no fresh clock anchor after verification.
#[test]
fn er03_blocking_second_verifier_cannot_extend_original_deadline() {
    spud_response::denylist::enable_test_site();
    struct Blocking<'a>(&'a Clock, i64);
    impl SecondVerifier for Blocking<'_> {
        fn verify(&self, _: &[u8], _: &[u8], _: &VerifiedSigner) -> Result<(), Rejected> {
            self.0.at(self.1);
            Ok(())
        }
    }
    for delayed_until in [1045, 1046, 1120] {
        let clock = Clock::new(1000);
        let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
        let a = admit_at_with_second(
            &m,
            1000,
            None,
            &mut Nonces::default(),
            &clock,
            (true, &Blocking(&clock, delayed_until)),
        )
        .unwrap();
        assert_eq!(a.deadline().unwrap().expiry(), Some((1120000, 1120000, "fixture")));
        let b = batch();
        let mut runner = Runner { clock: &clock, commit_at: None, seconds: vec![], removed: 0 };
        let mut driver = spud_execd::engine::BridgeDriver::new(&a, &b, &mut runner).unwrap();
        let result = activate(a, &clock, 1, &mut MemoryIntentStore::default(), &mut driver);
        if delayed_until == 1045 {
            result.unwrap();
            assert_eq!(runner.seconds, [Some(75)]);
        } else {
            assert!(result.is_err());
            assert!(runner.seconds.is_empty());
        }
    }
}
