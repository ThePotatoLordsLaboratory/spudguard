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
use spud_execd::{
    cmd::{CommandBackend, CommandSpec},
    nft, operation,
};
use spud_proto::{Rejected, Sha256Hex, strict::Limits, types::*};
use spud_proto::{Value, map_of};
use spud_response::{
    admission::*,
    approval::{Approval, KeyClass},
    caps::{CapsConfig, CapsState},
    containment::Containment,
    deadline::{AuthorityClock, TimePoint},
    intent::MemoryIntentStore,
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
    if let Some(c) = current {
        caps.record_activation(spud_response::caps::UsageRecord {
            lease_id: c.lease_id,
            target_id: c.target_id.clone(),
            case_id: c.case_id.clone(),
            nodes: c.scope_nodes.clone(),
            mode: c.mode,
            unifi: false,
            started_at: 1000,
            ends_at: c.expires_at,
        });
    }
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
fn batch() -> bridge::Batch {
    let t = target();
    let set =
        spud_response::allowance::resolve(&t, QuarantineLevel::Q2, &[], &spud_response::denylist::Denylist::compiled())
            .unwrap();
    bridge::Batch::build(&t, set, LeaseMode::Lease, Some(120)).unwrap().with_gateway_mac("02:00:00:00:ff:01").unwrap()
}
// A synthetic structural fixture, never an oracle capture or qualification pin.
fn dump(batch: &bridge::Batch, seconds: Option<u32>, partial: bool) -> Vec<u8> {
    let mut entries = vec![
        Value::Object(map_of([("metainfo", Value::Object(map_of([("json_schema_version", Value::from(1u64))])))])),
        Value::Object(map_of([(
            "table",
            Value::Object(map_of([("family", Value::from("bridge")), ("name", Value::from("spudguard_contain"))])),
        )])),
    ];
    for (name, hook) in [("pre", "prerouting"), ("post", "postrouting")] {
        entries.push(Value::Object(map_of([(
            "chain",
            Value::Object(map_of([
                ("family", Value::from("bridge")),
                ("table", Value::from("spudguard_contain")),
                ("name", Value::from(name)),
                ("type", Value::from("filter")),
                ("hook", Value::from(hook)),
                ("prio", Value::from(-250i64)),
                ("policy", Value::from("accept")),
            ])),
        )])));
    }
    for name in [
        "q_out",
        "q_in",
        "id_mac",
        "id_ip4",
        "id_arp",
        "id_ip4_in",
        "id_arp_in",
        "routed_mac",
        "arp_out",
        "arp_in",
        "init_out4",
        "reply_out4",
        "init_in4",
        "reply_in4",
        "dhcp_out",
        "dhcp_gateway",
        "dhcp_in",
    ] {
        let mut es = vec![];
        if let Some(s) = seconds {
            for m in nft::members(batch).unwrap().into_iter().filter(|m| m.container == name) {
                if partial && name == "q_in" {
                    continue;
                }
                let timed = Value::Object(map_of([(
                    "elem",
                    Value::Object(map_of([
                        ("val", m.key),
                        ("timeout", Value::from(u64::from(s))),
                        ("expires", Value::from(u64::from(s - 1))),
                    ])),
                )]));
                es.push(if let Some(v) = m.verdict {
                    Value::Array(vec![
                        timed,
                        Value::Object(map_of([("jump", Value::Object(map_of([("target", Value::from(v))])))])),
                    ])
                } else {
                    timed
                });
            }
        }
        let mut o = map_of([
            ("family", Value::from("bridge")),
            ("table", Value::from("spudguard_contain")),
            ("name", Value::from(name)),
            ("type", {
                let ts: &[&str] = match name {
                    "q_out" | "q_in" | "dhcp_out" => &["ifname"],
                    "id_mac" | "routed_mac" => &["ifname", "ether_addr"],
                    "id_arp" | "dhcp_in" => &["ifname", "ether_addr", "ipv4_addr"],
                    "init_out4" | "reply_out4" | "init_in4" | "reply_in4" => {
                        &["ifname", "ipv4_addr", "inet_proto", "inet_service"]
                    }
                    _ => &["ifname", "ipv4_addr"],
                };
                if ts.len() == 1 {
                    Value::from(ts[0])
                } else {
                    Value::Array(ts.iter().map(|s| Value::from(*s)).collect())
                }
            }),
            ("flags", Value::Array(vec![Value::from("timeout")])),
            ("elem", Value::Array(es)),
        ]);
        let kind = if name.starts_with("q_") {
            o.insert("map".into(), Value::from("verdict"));
            "map"
        } else {
            "set"
        };
        entries.push(Value::Object(map_of([(kind, Value::Object(o))])));
    }
    spud_proto::canonical(&Value::Object(map_of([("nftables", Value::Array(entries))]))).unwrap().into_bytes()
}
struct Fake {
    batch: bridge::Batch,
    seconds: Option<u32>,
    lose_ack: bool,
    partial: bool,
    mutations: usize,
    fail_remove: bool,
    skip_apply: bool,
}
impl CommandBackend for Fake {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        assert_eq!(spec.program.path(), "/usr/sbin/nft");
        if spec.argv == ["-j", "list", "table", "bridge", "spudguard_contain"] {
            return Ok(dump(&self.batch, self.seconds, self.partial));
        }
        assert_eq!(spec.argv, ["-f", "-"]);
        self.mutations += 1;
        let text = std::str::from_utf8(&spec.stdin).unwrap();
        if !text.contains(" timeout ") && self.fail_remove {
            return Err(Rejected::new("fake_remove_fault"));
        }
        if text.contains(" timeout ") && self.skip_apply {
            return Err(Rejected::new("fake_no_commit"));
        }
        self.seconds = text.split(" timeout ").nth(1).map(|t| t.split('s').next().unwrap().parse().unwrap());
        if self.lose_ack { Err(Rejected::new("fake_lost_ack")) } else { Ok(vec![]) }
    }
}
fn runner(clock: &dyn AuthorityClock, lose_ack: bool, partial: bool) -> nft::Runner<'_, Fake> {
    let b = batch();
    let pin = nft::decode(&dump(&b, None, false)).unwrap().static_digest;
    nft::Runner::new(
        Fake { batch: b, seconds: None, lose_ack, partial, mutations: 0, fail_remove: false, skip_apply: false },
        pin,
        clock,
    )
}
#[test]
fn golden_renderer_and_static_text_pin() {
    spud_response::denylist::enable_test_site();
    let rendered = nft::render(&batch(), Some(117)).unwrap();
    assert_eq!(rendered, include_bytes!("fixtures/bridge-lease.nft"));
    assert_eq!(spud_proto::digest::sha256_hex(nft::STATIC_TEXT.as_bytes()).as_str(), nft::STATIC_TEXT_SHA256);
    assert!(nft::STATIC_TEXT.contains("hook prerouting priority -250"));
    assert!(nft::STATIC_TEXT.contains("hook postrouting priority -250"));
    assert!(nft::render(&batch(), Some(0)).is_err());
}
#[test]
fn malformed_dumps_and_exact_member_comparison() {
    spud_response::denylist::enable_test_site();
    let b = batch();
    let valid = dump(&b, Some(117), false);
    assert!(nft::decode(&valid).unwrap().matches(&b, 117, false).unwrap());
    for bad in [
        b"{}".to_vec(),
        b"{\"nftables\":[],\"nftables\":[]}".to_vec(),
        valid[..valid.len() - 1].to_vec(),
        String::from_utf8(valid.clone()).unwrap().replace("\"timeout\":117", "\"timeout\":-1").into_bytes(),
        String::from_utf8(valid.clone())
            .unwrap()
            .replace("\"flags\":[", "\"unknown_function\":true,\"flags\":[")
            .into_bytes(),
    ] {
        assert!(nft::decode(&bad).is_err());
    }
    let zero = String::from_utf8(valid.clone()).unwrap().replace("\"expires\":116", "\"expires\":0").into_bytes();
    assert!(!nft::decode(&zero).unwrap().matches(&b, 117, false).unwrap());
    assert!(!nft::decode(&valid).unwrap().matches(&b, 110, false).unwrap());
    assert!(!nft::decode(&dump(&b, Some(117), true)).unwrap().matches(&b, 117, false).unwrap());
}
#[test]
fn fake_full_lease_lifecycle_admit_apply_verify_renew_expire_release() {
    spud_response::denylist::enable_test_site();
    let clock = Clock::new(1000);
    let case = CaseId::new_v4();
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, case.clone(), None);
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let nonce_dir = root.path().join("nonces");
    let intent_dir = root.path().join("intents");
    std::fs::DirBuilder::new().mode(0o700).create(&nonce_dir).unwrap();
    std::fs::DirBuilder::new().mode(0o700).create(&intent_dir).unwrap();
    let lock = spud_execd::recovery::WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
    let mut nonces = spud_execd::journal::NonceJournal::open(&nonce_dir).unwrap();
    let a = admit_at(&m, 1000, None, &mut nonces, &clock, true).unwrap();
    let record = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    let mut store = spud_execd::journal::IntentJournal::open(&intent_dir).unwrap();
    let b = batch();
    let plan = spud_execd::recovery::SavedPlan::save(root.path(), &a, &target(), &b, &lock).unwrap();
    let mut r = runner(&clock, true, false);
    let mut c = operation::activate(a, &record, &b, &clock, 1, &mut store, &mut r).unwrap();
    assert!(matches!(c.state, spud_response::containment::ContainmentState::ActiveUnverified));
    use bridge::NftRunner;
    assert!(r.readback(&b).unwrap());
    clock.at(1010);
    let m = manifest(ManifestKind::Renew, LeaseMode::Lease, 1010, case, Some(c.lease_id));
    let a = admit_at(&m, 1010, Some(&c), &mut nonces, &clock, true).unwrap();
    let deadline = a.deadline().unwrap().clone();
    let record = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    operation::renew(a, &record, &mut c, &b, &clock, 2, &mut store, &mut r).unwrap();
    assert_eq!(c.expires_at, Some(1130));
    assert_eq!(store.entries().unwrap().last().unwrap().manifest_digest, Some(m.digest().unwrap()));
    assert_eq!(r.backend().mutations, 2); // lost ACKs never cause re-submission
    let (wall_ms, boot_ms, boot_id) = deadline.expiry().unwrap();
    let d = spud_execd::guardian::Deadline { wall_ms, boot_ms, boot_id: boot_id.into() };
    let obs = spud_execd::guardian::Observation {
        wall_ms,
        boot_ms,
        boot_id,
        identity: spud_execd::guardian::Identity::Matches,
    };
    let out = operation::guardian_cycle(&mut c, Some(&d), &obs, &plan, 3, &mut store, &mut r, &lock).unwrap();
    assert!(out.effects_verified);
    assert_eq!(d.wall_ms, 1130000);
    assert!(r.absent(&b).unwrap());
    assert_eq!(c.state, spud_response::containment::ContainmentState::ReleasedVerified);
    assert_eq!(std::fs::read_dir(&intent_dir).unwrap().count(), 3);
    drop(store);
    spud_execd::journal::IntentJournal::open(&intent_dir).unwrap();
}
#[test]
fn missing_rules_are_expected_only_at_the_very_end_of_a_lease() {
    use spud_execd::guardian::{Deadline, Decision, Identity, Observation};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    spud_response::denylist::enable_test_site();
    let clock = Clock::new(1000);
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (nonce_dir, intent_dir) = (root.path().join("nonces"), root.path().join("intents"));
    std::fs::DirBuilder::new().mode(0o700).create(&nonce_dir).unwrap();
    std::fs::DirBuilder::new().mode(0o700).create(&intent_dir).unwrap();
    let lock = spud_execd::recovery::WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
    let mut nonces = spud_execd::journal::NonceJournal::open(&nonce_dir).unwrap();
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let a = admit_at(&m, 1000, None, &mut nonces, &clock, true).unwrap();
    let (wall_ms, boot_ms, boot_id) = a.deadline().unwrap().expiry().unwrap();
    let boot_id = boot_id.to_owned();
    let record = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    let mut store = spud_execd::journal::IntentJournal::open(&intent_dir).unwrap();
    let b = batch();
    let plan = spud_execd::recovery::SavedPlan::save(root.path(), &a, &target(), &b, &lock).unwrap();
    let mut r = runner(&clock, true, false);
    let mut c = operation::activate(a, &record, &b, &clock, 1, &mut store, &mut r).unwrap();
    use bridge::NftRunner;
    r.remove(&b).unwrap(); // What the kernel timer does.
    let d = Deadline { wall_ms, boot_ms, boot_id: boot_id.clone() };
    let state = c.state;
    let observe = |early: i64| Observation {
        wall_ms: wall_ms - early, boot_ms: boot_ms - early, boot_id: &boot_id, identity: Identity::Matches,
    };
    // Early removal is tampering or failure: it must stay a failed check.
    let out = operation::guardian_cycle(&mut c, Some(&d), &observe(20_000), &plan, 2, &mut store, &mut r, &lock).unwrap();
    assert_eq!(out.decision, Decision::RetryAlert);
    assert!(!out.effects_verified);
    let out = operation::guardian_cycle(&mut c, Some(&d), &observe(3_000), &plan, 2, &mut store, &mut r, &lock).unwrap();
    assert_eq!(out.decision, Decision::AwaitDeadline);
    assert!(out.effects_verified);
    assert_eq!(c.state, state, "the release is still recorded at the deadline");
}
#[test]
fn partial_commit_rolls_back_complete_member_set() {
    spud_response::denylist::enable_test_site();
    let clock = Clock::new(1000);
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
    let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    let mut r = runner(&clock, true, true);
    let mut store = MemoryIntentStore::default();
    let c = operation::activate(a, &rec, &batch(), &clock, 1, &mut store, &mut r).unwrap();
    assert_eq!(c.state, spud_response::containment::ContainmentState::ReleasedVerified);
    assert_eq!(r.backend().mutations, 2);
    assert_eq!(store.written.len(), 2);
}
proptest::proptest! {#[test] fn bounded_dump_decoder_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY,0..4096)){let _=nft::decode(&raw);}}
#[test]
fn durable_original_plan_restart_cleanup_and_writer_exclusion() {
    spud_response::denylist::enable_test_site();
    use spud_execd::recovery::{SavedPlan, WriterLock};
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let clock = Clock::new(1000);
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
    let lock_path = root.path().join("writer.lock");
    let lock = WriterLock::acquire(&lock_path).unwrap();
    assert!(WriterLock::acquire(&lock_path).is_err());
    let saved = SavedPlan::save(root.path(), &a, &target(), &batch(), &lock).unwrap();
    let path = saved.path().to_owned();
    drop(saved);
    drop(lock);
    let lock = WriterLock::acquire(&lock_path).unwrap();
    let restored = SavedPlan::load(&path, a.digest()).unwrap();
    let mut r = runner(&clock, true, false);
    restored.cleanup(&mut r, &lock).unwrap();
    assert_eq!(r.backend().mutations, 1);
    assert!(SavedPlan::load(&path, &Sha256Hex::zero()).is_err());
}
#[test]
fn signed_release_is_local_instance_bound_and_clock_independent() {
    spud_response::denylist::enable_test_site();
    let clock = Clock::new(1000);
    let case = CaseId::new_v4();
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, case.clone(), None);
    let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
    let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    let mut r = runner(&clock, false, false);
    let mut store = MemoryIntentStore::default();
    let mut c = operation::activate(a, &rec, &batch(), &clock, 1, &mut store, &mut r).unwrap();
    let m = manifest(ManifestKind::Release, LeaseMode::Lease, 1010, case, Some(c.lease_id));
    let members = nft::members(&batch()).unwrap();
    let mut plan = spud_execd::recovery::CleanupPlan { manifest_digest: Sha256Hex::zero(), members };
    let no_clock = spud_response::deadline::UnqualifiedClock;
    for own in [false, true] {
        let a = admit_at(&m, 2000, Some(&c), &mut Nonces::default(), &no_clock, false).unwrap();
        let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
        if own {
            plan.manifest_digest = c.manifests.last().unwrap().clone();
        }
        let got = operation::release(a, &rec, &mut c, &plan, 2, 2000, &mut store, &mut r).map_err(|e| e.code());
        assert_eq!(got, if own { Ok(()) } else { Err("release_binding") });
        assert_eq!(store.written.len(), 1 + usize::from(own), "another lease's plan is refused first");
    }
    assert_eq!(c.state, spud_response::containment::ContainmentState::ReleasedVerified);
}
#[test]
fn expired_readback_and_unknown_static_drift_fail_closed() {
    spud_response::denylist::enable_test_site();
    let b = batch();
    let clock = Clock::new(1000);
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
    let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    let mut r = runner(&clock, false, false);
    operation::activate(a, &rec, &b, &clock, 1, &mut MemoryIntentStore::default(), &mut r).unwrap();
    clock.at(1010);
    use bridge::NftRunner;
    assert!(!r.readback(&b).unwrap()); // fake keeps claiming the old expires; a real decreasing timer is required
    let mut r = nft::Runner::new(
        Fake {
            batch: b.clone(),
            seconds: None,
            lose_ack: false,
            partial: false,
            mutations: 0,
            fail_remove: false,
            skip_apply: false,
        },
        Sha256Hex::zero(),
        &clock,
    );
    assert!(r.remove(&b).is_err());
    assert_eq!(r.backend().mutations, 0);
    assert!(bridge::Batch::build(&target(), b.allowances().clone(), LeaseMode::Hold, None).is_err());
    assert!(
        nft::members(&bridge::Batch::build(&target(), b.allowances().clone(), LeaseMode::Lease, Some(120)).unwrap())
            .is_err()
    );
}

#[test]
fn unknown_commit_without_effect_and_undo_failure_are_distinguished() {
    spud_response::denylist::enable_test_site();
    for undo_fault in [false, true] {
        let clock = Clock::new(1000);
        let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
        let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
        let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
        let b = batch();
        let pin = nft::decode(&dump(&b, None, false)).unwrap().static_digest;
        let mut r = nft::Runner::new(
            Fake {
                batch: b.clone(),
                seconds: None,
                lose_ack: true,
                partial: undo_fault,
                mutations: 0,
                fail_remove: undo_fault,
                skip_apply: !undo_fault,
            },
            pin,
            &clock,
        );
        let c = operation::activate(a, &rec, &b, &clock, 1, &mut MemoryIntentStore::default(), &mut r).unwrap();
        assert_eq!(
            c.state,
            if undo_fault {
                spud_response::containment::ContainmentState::RecoveryPending
            } else {
                spud_response::containment::ContainmentState::ReleasedVerified
            }
        );
        assert_eq!(r.backend().mutations, 2);
    }
}

#[test]
fn cleanup_v2_survives_catalogue_evolution_and_rejects_injected_keys() {
    spud_response::denylist::enable_test_site();
    use spud_execd::recovery::{CleanupPlan, SavedPlan, WriterLock};
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
    let clock = Clock::new(1000);
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
    let saved = SavedPlan::save(root.path(), &a, &target(), &batch(), &lock).unwrap();
    let raw = std::fs::read(saved.path()).unwrap();
    let mut v = spud_response::intent::decode_state(&raw).unwrap();
    // Future policy changes must not be consulted by the cleanup-only loader.
    v.as_object_mut().unwrap().insert("target".into(), Value::Null);
    std::fs::write(saved.path(), spud_response::intent::encode_state(&v).unwrap()).unwrap();
    let clean = CleanupPlan::load(saved.path(), a.digest()).unwrap();
    assert_eq!(
        clean.members,
        nft::members(&batch())
            .unwrap()
            .into_iter()
            .map(|mut m| {
                m.verdict = None;
                m
            })
            .collect::<Vec<_>>()
    );
    let injected = Value::Array(vec![Value::Object(map_of([
        ("container", Value::from("q_out")),
        ("key", Value::from("tap9901i0\"; flush ruleset")),
    ]))]);
    assert!(nft::decode_cleanup(&injected).is_err());
}

#[test]
fn durable_authority_lookup_revalidates_preserves_deadline_and_burns_claim() {
    spud_response::denylist::enable_test_site();
    use spud_execd::{custody::AuthorityStore, journal::NonceJournal, recovery::WriterLock};
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    for name in ["nonces", "authority"] {
        let p = root.path().join(name);
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let mut ledger = NonceJournal::open(&root.path().join("nonces")).unwrap();
    let clock = Clock::new(1000);
    let a = admit_at(&m, 1000, None, &mut ledger, &clock, true).unwrap();
    let approval = Approval {
        manifest_digest: m.digest().unwrap(),
        received_at: 1000,
        envelope: signature(spud_response::namespace::MANIFEST, &m.digest().unwrap(), "act-id", 71, 1),
    };
    let store = AuthorityStore::open(&root.path().join("authority"), &root.path().join("nonces")).unwrap();
    let record = store.issue(&a, &spud_response::manifest::canonical_bytes(&m).unwrap(), &approval, &lock).unwrap();
    drop(store);
    let store = AuthorityStore::open(&root.path().join("authority"), &root.path().join("nonces")).unwrap();
    let (r, p) = docs();
    let policy = SignerPolicy::parse(row("act", 71).as_bytes()).unwrap();
    let pins = [pin("act-id", "act", KeyClass::Act, 71)];
    let verifier = Verifier { policy: &policy, keys: &pins, second: &Second, now: 1001 };
    let clock = Clock::new(1001);
    let mut caps = CapsState::new();
    let mut ctx = Context {
        registry: &r,
        policy: &p,
        denylist: &spud_response::denylist::Denylist::compiled(),
        node: "hv2.example.test",
        now: 1001,
        time_trusted: true,
        clock: &clock,
        frozen: true,
        guardian_ready: true,
        armed_nodes: &["hv2.example.test".into()],
        verifier: &verifier,
        identity: &Identity,
        caps: &mut caps,
        nonces: &mut ledger,
        current: None,
        registry_activation: Activation::Active,
        policy_activation: Activation::Active,
    };
    assert_eq!(store.claim(&record, &mut ctx, &lock).unwrap_err().code(), "executor_frozen");
    ctx.frozen = false;
    let restored = store.claim(&record, &mut ctx, &lock).unwrap();
    assert_eq!(restored.deadline(), a.deadline());
    assert_eq!(restored.admitted_at(), 1000);
    assert_eq!(store.claim(&record, &mut ctx, &lock).unwrap_err().code(), "custody_already_claimed_or_uncertain");
}

/// The same key, signature checks, ticket and claim for a Q1 request as for a Q2 one.
#[test]
fn a_signed_restriction_is_verified_ticketed_and_claimed_as_an_isolation_is() {
    spud_response::denylist::enable_test_site();
    use spud_execd::{custody::AuthorityStore, journal::NonceJournal, record::AdmittedRecord, recovery::WriterLock};
    use std::os::unix::fs::PermissionsExt;
    let at_level = |mut m: ActionManifest, level| {
        let denylist = spud_response::denylist::Denylist::compiled();
        m.level = level;
        m.allowances_digest = spud_response::allowance::resolve(&target(), level, &[], &denylist).unwrap().digest();
        spud_response::manifest::seal(m).unwrap()
    };
    let signed = |m: &ActionManifest, namespace: &str, id: &str, seed| Approval {
        manifest_digest: m.digest().unwrap(),
        received_at: 1000,
        envelope: signature(namespace, &m.digest().unwrap(), id, seed, 1),
    };
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    for name in ["nonces", "authority"] {
        let p = root.path().join(name);
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
    let store = AuthorityStore::open(&root.path().join("authority"), &root.path().join("nonces")).unwrap();
    let mut ledger = NonceJournal::open(&root.path().join("nonces")).unwrap();
    let (r, p) = docs();
    let policy = SignerPolicy::parse(row("act", 71).as_bytes()).unwrap();
    let pins = [pin("act-id", "act", KeyClass::Act, 71)];
    let verifier = Verifier { policy: &policy, keys: &pins, second: &Second, now: 1000 };
    let clock = Clock::new(1000);
    let denylist = spud_response::denylist::Denylist::compiled();
    let mut caps = CapsState::new();
    let mut ctx = Context {
        registry: &r,
        policy: &p,
        denylist: &denylist,
        node: "hv2.example.test",
        now: 1000,
        time_trusted: true,
        clock: &clock,
        frozen: false,
        guardian_ready: true,
        armed_nodes: &["hv2.example.test".into()],
        verifier: &verifier,
        identity: &Identity,
        caps: &mut caps,
        nonces: &mut ledger,
        current: None,
        registry_activation: Activation::Active,
        policy_activation: Activation::Active,
    };
    let q1 = QuarantineLevel::Q1;
    let m = at_level(manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None), q1);
    let raw = spud_response::manifest::canonical_bytes(&m).unwrap();
    // Another key, or the right key for something else, is nobody.
    for bad in [
        signed(&m, spud_response::namespace::MANIFEST, "act-id", 72),
        signed(&m, spud_response::namespace::REGISTRY, "act-id", 71),
    ] {
        assert!(operation::verify(&raw, &bad, &mut ctx).is_err());
    }
    // A signature over the isolation is not one over the restriction.
    let q2 = at_level(m.clone(), QuarantineLevel::Q2);
    let other = signed(&q2, spud_response::namespace::MANIFEST, "act-id", 71);
    assert!(operation::verify(&raw, &other, &mut ctx).is_err());

    let approval = signed(&m, spud_response::namespace::MANIFEST, "act-id", 71);
    let a = operation::verify(&raw, &approval, &mut ctx).unwrap();
    let record = store.issue(&a, &raw, &approval, &lock).unwrap();
    assert_eq!(record.encode().get(..8).unwrap(), &[1, 0, 0, 0x26, 0xad, 1, 0, 120]);
    let record = AdmittedRecord::parse(&record.encode()).unwrap();
    // As the other role reads it, once.
    let claimed = store.claim(&record, &mut ctx, &lock).unwrap();
    assert_eq!((claimed.manifest().level, claimed.deadline()), (q1, a.deadline()));
    let again = store.claim(&record, &mut ctx, &lock).unwrap_err();
    assert_eq!(again.code(), "custody_already_claimed_or_uncertain");
    assert_eq!(operation::verify(&raw, &approval, &mut ctx).unwrap_err().code(), "manifest_replayed");

    // Signed all the same, and not done.
    let lease = LeaseId::new_v4();
    let mut refused = vec![
        manifest(ManifestKind::AmendAllowance, LeaseMode::Lease, 1000, CaseId::new_v4(), Some(lease)),
        manifest(ManifestKind::Escalate, LeaseMode::Lease, 1000, CaseId::new_v4(), Some(lease)),
        manifest(ManifestKind::Hold, LeaseMode::Hold, 1000, CaseId::new_v4(), None),
    ];
    for m in &mut refused {
        m.level = q1;
        m.allowances_digest = spud_response::allowance::resolve(&target(), q1, &[], &denylist).unwrap().digest();
    }
    let mut sever = manifest(ManifestKind::Activate, LeaseMode::Hold, 1000, CaseId::new_v4(), None);
    sever.level = QuarantineLevel::Q3;
    refused.push(sever);
    for mut m in refused {
        m.confirm_code = m.expected_confirm_code().unwrap();
        let raw = spud_response::manifest::canonical_bytes(&m).unwrap();
        let approval = signed(&m, spud_response::namespace::MANIFEST, "act-id", 71);
        let e = operation::verify(&raw, &approval, &mut ctx).unwrap_err();
        assert_eq!(e.code(), "bridge_profile_unsupported", "{:?} {:?}", m.kind, m.level);
    }
}

#[test]
fn durable_signed_refusals_charge_rate_across_process_reopen() {
    spud_response::denylist::enable_test_site();
    use spud_execd::{
        durable::{self, CapsJournal},
        recovery::WriterLock,
    };
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let root = d.path().join("caps");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
    let (r, p) = docs();
    let policy = SignerPolicy::parse(row("act", 71).as_bytes()).unwrap();
    let pins = [pin("act-id", "act", KeyClass::Act, 71)];
    let verifier = Verifier { policy: &policy, keys: &pins, second: &Second, now: 1000 };
    let mut nonces = Nonces::default();
    let mut caps = CapsState::new();
    let clock = Clock::new(1000);
    let denylist = spud_response::denylist::Denylist::compiled();
    let mut ctx = Context {
        registry: &r,
        policy: &p,
        denylist: &denylist,
        node: "hv2.example.test",
        now: 1000,
        time_trusted: true,
        clock: &clock,
        frozen: true,
        guardian_ready: true,
        armed_nodes: &["hv2.example.test".into()],
        verifier: &verifier,
        identity: &Identity,
        caps: &mut caps,
        nonces: &mut nonces,
        current: None,
        registry_activation: Activation::Active,
        policy_activation: Activation::Active,
    };
    for count in 1..=7 {
        let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
        let approval = Approval {
            manifest_digest: m.digest().unwrap(),
            received_at: 1000,
            envelope: signature(spud_response::namespace::MANIFEST, &m.digest().unwrap(), "act-id", 71, count),
        };
        let mut journal = CapsJournal::open(&root, &lock).unwrap();
        let err = durable::admit(
            &spud_response::manifest::canonical_bytes(&m).unwrap(),
            &approval,
            &mut ctx,
            &mut journal,
            &lock,
        )
        .unwrap_err();
        assert_eq!(err.code(), if count <= 6 { "executor_frozen" } else { "cap_manifest_rate" });
        drop(journal);
        assert_eq!(CapsJournal::open(&root, &lock).unwrap().state().recent_signed(1000), count as usize);
    }
}

#[test]
fn return_to_service_absence_probe_never_mutates_original_members() {
    spud_response::denylist::enable_test_site();
    let clock = Clock::new(1000);
    let mut r = runner(&clock, false, false);
    let b = batch();
    let members = nft::members(&b).unwrap();
    assert!(r.original_absent(&members).unwrap());
    assert_eq!(r.backend().mutations, 0);
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
    let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    let mut store = MemoryIntentStore::default();
    operation::activate(a, &rec, &b, &clock, 1, &mut store, &mut r).unwrap();
    assert!(!r.original_absent(&members).unwrap());
    assert_eq!(r.backend().mutations, 1);
    r.cleanup_original(&members).unwrap();
    assert!(r.original_absent(&members).unwrap());
    assert_eq!(r.backend().mutations, 2);
}

#[test]
fn interrupted_activation_before_and_after_intent_fsync_never_submits_and_recovers_cleanup_only() {
    spud_response::denylist::enable_test_site();
    use spud_execd::{
        journal::IntentJournal,
        recovery::{SavedPlan, WriterLock},
    };
    use spud_response::intent::{Intent, IntentStore, PersistedIntent};
    use std::os::unix::fs::PermissionsExt;
    struct Crash {
        inner: IntentJournal,
        after_write: bool,
    }
    impl IntentStore for Crash {
        fn persist(&mut self, intent: &Intent) -> Result<PersistedIntent, spud_proto::Rejected> {
            if self.after_write {
                self.inner.persist(intent)?;
            }
            Err(spud_proto::Rejected::new("injected_crash"))
        }
    }
    for after_write in [false, true] {
        let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        for sub in ["plans", "intents"] {
            let p = root.path().join(sub);
            std::fs::create_dir(&p).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
        let clock = Clock::new(1000);
        let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
        let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
        let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
        SavedPlan::save(&root.path().join("plans"), &a, &target(), &batch(), &lock).unwrap();
        let mut store = Crash { inner: IntentJournal::open(&root.path().join("intents")).unwrap(), after_write };
        let mut r = runner(&clock, false, false);
        assert_eq!(
            operation::activate(a, &rec, &batch(), &clock, 1, &mut store, &mut r).unwrap_err().code(),
            "injected_crash"
        );
        assert_eq!(r.backend().mutations, 0);
        drop(store);
        let entries = IntentJournal::open(&root.path().join("intents")).unwrap().entries().unwrap();
        let plans = spud_execd::recovery::scan_plans(&root.path().join("plans"), &lock).unwrap();
        let recovered = spud_execd::reconcile::startup(&entries, &plans).unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(
            recovered[0].disposition,
            if after_write {
                spud_execd::reconcile::Disposition::CleanupOnly
            } else {
                spud_execd::reconcile::Disposition::Orphan
            }
        );
        assert_eq!(r.backend().mutations, 0);
        r.cleanup_original(&plans[0].members).unwrap();
        assert!(r.original_absent(&plans[0].members).unwrap());
    }
}

/// Direct core qualification; deliberately does not enable SelectedVerifier.
#[test]
fn passkey_exact_lease_and_durable_replay() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use p256::ecdsa::{SigningKey as P256Key, Signature, signature::Signer as _};
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    spud_response::denylist::enable_test_site();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    for name in ["nonces", "caps"] {
        let path = dir.path().join(name); std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key = P256Key::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let pin = format!(r#"{{"mode":"device","rp_id":"example.test","origin":"https://example.test","credentials":[{{"id":"primary","credential_id":"AQ","public_key":"{}"}}]}}"#, B64.encode(key.verifying_key().to_encoded_point(false).as_bytes()));
    let pins = spud_execd::passkey::Config::parse(pin.as_bytes()).unwrap();
    let lock = spud_execd::recovery::WriterLock::acquire(&dir.path().join("writer.lock")).unwrap();
    let verifier = spud_execd::passkey::Passkey {config:&pins,root:dir.path(),lock:&lock};
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let raw = spud_response::manifest::canonical_bytes(&m).unwrap();
    let public = spud_execd::passkey::request(&raw,&pins).unwrap();
    let public = spud_proto::strict::parse(public.as_bytes(),&Limits::MANIFEST).unwrap();
    assert_eq!(public.get("digest").unwrap().as_str(),Some(m.digest().unwrap().as_str()));
    let client = format!(r#"{{"type":"webauthn.get","origin":"https://example.test","challenge":"{}","other_keys_can_be_added_here":true}}"#,public.get("challenge").unwrap().as_str().unwrap());
    let mut auth = Sha256::digest(b"example.test").to_vec(); auth.push(5); auth.extend_from_slice(&[0;4]);
    let mut signed = auth.clone(); signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
    let signature: Signature = key.sign(&signed);
    let approval = Approval {manifest_digest:m.digest().unwrap(),received_at:1000,envelope:SignatureEnvelope {
        alg:SignatureAlg::WebauthnEs256,key_id:"primary".into(),signature:B64.encode(signature.to_der().as_bytes()),
        authenticator_data:Some(B64.encode(auth)),client_data_json:Some(B64.encode(client)),
    }};
    let (r,p) = docs(); let denylist = spud_response::denylist::Denylist::compiled(); let clock = Clock::new(1000);
    let mut nonces = spud_execd::journal::NonceJournal::open(&dir.path().join("nonces")).unwrap();
    let mut journal = spud_execd::durable::CapsJournal::open(&dir.path().join("caps"),&lock).unwrap();
    let mut caps = CapsState::new();
    let mut ctx = Context { registry:&r,policy:&p,denylist:&denylist,node:"hv2.example.test",now:1000,time_trusted:true,
        clock:&clock,frozen:false,guardian_ready:true,armed_nodes:&["hv2.example.test".into()],verifier:&verifier,
        identity:&Identity,caps:&mut caps,nonces:&mut nonces,current:None,registry_activation:Activation::Active,policy_activation:Activation::Active };
    // A page that keeps the signature but swaps the action cannot admit it.
    let mut swapped = m.clone(); swapped.seconds = Some(60); swapped = spud_response::manifest::seal(swapped).unwrap();
    let swapped_raw = spud_response::manifest::canonical_bytes(&swapped).unwrap();
    let mut lying = approval.clone(); lying.manifest_digest = swapped.digest().unwrap();
    assert!(spud_execd::durable::admit(&swapped_raw,&lying,&mut ctx,&mut journal,&lock).is_err());
    let admitted = spud_execd::durable::admit(&raw,&approval,&mut ctx,&mut journal,&lock).unwrap();
    assert_eq!(admitted.digest(),&m.digest().unwrap());
    assert_eq!(spud_execd::durable::admit(&raw,&approval,&mut ctx,&mut journal,&lock).unwrap_err().code(),"manifest_replayed");
}

/// Private local harness worker. Only exists in this test executable; cannot
/// change release availability. The root orchestrator installs the public pin.
#[test]
fn passkey_frontend_worker() {
    if std::env::var("SPUDGUARD_PASSKEY_FRONTEND_PROOF").as_deref() != Ok("1") { return; }
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use p256::ecdsa::{SigningKey as P256Key, Signature, signature::Signer as _};
    use sha2::{Digest, Sha256};
    use std::{io::{Read,Write}, os::unix::net::UnixListener, path::Path};
    assert_eq!(nix::unistd::geteuid().as_raw(),123);
    spud_response::denylist::enable_test_site();
    let key = P256Key::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let point = key.verifying_key().to_encoded_point(false);
    let challenge = B64.encode([37;32]);
    let client = format!(r#"{{"type":"webauthn.create","origin":"https://example.test","challenge":"{challenge}"}}"#);
    fn bytes(out: &mut Vec<u8>, b: &[u8]) {
        if b.len() < 24 { out.push(0x40+b.len() as u8); }
        else if b.len() < 256 { out.extend_from_slice(&[0x58,b.len() as u8]); }
        else { out.push(0x59); out.extend_from_slice(&(b.len() as u16).to_be_bytes()); }
        out.extend_from_slice(b);
    }
    let mut auth = Sha256::digest(b"example.test").to_vec(); auth.push(0x45); auth.extend_from_slice(&[0;20]); auth.extend_from_slice(&[0,1,1]);
    auth.extend_from_slice(&[0xa5,1,2,3,0x26,0x20,1,0x21]); bytes(&mut auth,&point.as_bytes()[1..33]);
    auth.push(0x22); bytes(&mut auth,&point.as_bytes()[33..65]);
    let mut att = vec![0xa3,0x63,b'f',b'm',b't',0x64,b'n',b'o',b'n',b'e',0x67];
    att.extend_from_slice(b"attStmt"); att.push(0xa0); att.push(0x68); att.extend_from_slice(b"authData"); bytes(&mut att,&auth);
    let registration = format!(r#"{{"credential_id":"AQ","client_data_json":"{}","attestation_object":"{}"}}"#, B64.encode(client),B64.encode(att));
    let pin = spud_execd::passkey::registration(registration.as_bytes(),"example.test","https://example.test",&challenge,spud_execd::passkey::Mode::Device).unwrap();
    let pins = spud_execd::passkey::Config::parse(pin.as_bytes()).unwrap();
    let m = manifest(ManifestKind::Activate,LeaseMode::Lease,1000,CaseId::new_v4(),None);
    let raw = spud_response::manifest::canonical_bytes(&m).unwrap();
    let public = spud_execd::passkey::request(&raw,&pins).unwrap();
    let client = format!(r#"{{"type":"webauthn.get","origin":"https://example.test","challenge":"{}","other_keys_can_be_added_here":true}}"#,spud_execd::passkey::challenge(spud_response::namespace::MANIFEST,&m.digest().unwrap()).unwrap());
    let mut auth = Sha256::digest(b"example.test").to_vec(); auth.push(5); auth.extend_from_slice(&[0;4]);
    let mut signed = auth.clone(); signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
    let signature: Signature = key.sign(&signed);
    let assertion = format!(r#"{{"credential_id":"AQ","signature":"{}","authenticator_data":"{}","client_data_json":"{}"}}"#,B64.encode(signature.to_der().as_bytes()),B64.encode(auth),B64.encode(client));
    for (name,raw) in [("registration",registration),("pin",pin),("pending",public),("assertion",assertion)] {
        std::fs::write(format!("/run/service/{name}.json"),raw).unwrap();
    }
    // The root harness creates this fixed socket and hands connected streams
    // through its permission-protected pathname. It is not a release service.
    let listener = UnixListener::bind("/run/spudguard-passkey-submit.sock").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions("/run/spudguard-passkey-submit.sock",std::fs::Permissions::from_mode(0o660)).unwrap();
    let lock = spud_execd::recovery::WriterLock::acquire(Path::new("/run/service/writer.lock")).unwrap();
    let mut nonces = spud_execd::journal::NonceJournal::open(Path::new("/run/service/nonces")).unwrap();
    let mut journal = spud_execd::durable::CapsJournal::open(Path::new("/run/service/caps"),&lock).unwrap();
    let mut results = Vec::new();
    for _ in 0..3 {
        let (mut stream,_) = listener.accept().unwrap();
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut input = Vec::new(); (&mut stream).take(131073).read_to_end(&mut input).unwrap();
        let v = spud_proto::strict::parse(&input,&Limits::MANIFEST).unwrap();
        let raw = spud_proto::canonical(v.get("manifest").unwrap()).unwrap();
        let approval: Approval = spud_proto::from_value(v.get("approval").unwrap().clone()).unwrap();
        // Reload the root-installed pin, not the proposed in-memory registration.
        let pins = spud_execd::passkey::Config::load(Path::new("/etc/spudguard/passkeys.json")).unwrap();
        let verifier = spud_execd::passkey::Passkey {config:&pins,root:Path::new("/run/service"),lock:&lock};
        let (r,p) = docs(); let mut caps = CapsState::new(); let clock = Clock::new(1000);
        let mut ctx = Context {registry:&r,policy:&p,denylist:&spud_response::denylist::Denylist::compiled(),node:"hv2.example.test",now:1000,
            time_trusted:true,clock:&clock,frozen:false,guardian_ready:true,armed_nodes:&["hv2.example.test".into()],verifier:&verifier,
            identity:&Identity,caps:&mut caps,nonces:&mut nonces,current:None,registry_activation:Activation::Active,policy_activation:Activation::Active};
        match spud_execd::durable::admit(raw.as_bytes(),&approval,&mut ctx,&mut journal,&lock) {
            // The relay's reply: the frontend never receives a ticket.
            Ok(a) => { spud_execd::record::AdmittedRecord::from_admission(&a).unwrap(); results.push("admitted".to_owned()); stream.write_all(b"Activate: active_unverified; readback verified\n").unwrap(); },
            Err(e) => { results.push(e.code().to_owned()); writeln!(stream,"{}",e.code()).unwrap(); },
        }
    }
    assert_ne!(results[0],"admitted"); assert_eq!(results[1],"admitted"); assert_eq!(results[2],"manifest_replayed");
    std::fs::write("/run/service/result",results.join("\n")).unwrap();
}

/// Direct core qualification; deliberately does not enable SelectedVerifier.
#[test]
fn two_code_public_only_admission_and_durable_replay() {
    use base64::engine::general_purpose::STANDARD as B64;
    use ed25519_dalek::{SigningKey, Signer as _};
    use std::os::unix::fs::PermissionsExt;
    spud_response::denylist::enable_test_site();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    for name in ["nonces", "caps"] {
        let path = dir.path().join(name); std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key = SigningKey::generate(&mut p256::elliptic_curve::rand_core::OsRng);
    let admin = SigningKey::generate(&mut p256::elliptic_curve::rand_core::OsRng);
    let verifier = spud_response::two_codes::PublicPins::new(key.verifying_key().to_bytes(), admin.verifying_key().to_bytes()).unwrap();
    let lock = spud_execd::recovery::WriterLock::acquire(&dir.path().join("writer.lock")).unwrap();
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let raw = spud_response::manifest::canonical_bytes(&m).unwrap();
    let (_, digest) = spud_response::two_codes::action_request(&raw,1000).unwrap();
    let signature = key.sign(&spud_response::two_codes::message(spud_response::namespace::MANIFEST,&digest).unwrap());
    let approval = Approval {manifest_digest:digest,received_at:1000,envelope:SignatureEnvelope {
        alg:SignatureAlg::ApproverEd25519V1,key_id:"approve".into(),signature:B64.encode(signature.to_bytes()),
        authenticator_data:None,client_data_json:None,
    }};
    let (r,p) = docs(); let denylist = spud_response::denylist::Denylist::compiled(); let clock = Clock::new(1000);
    let mut nonces = spud_execd::journal::NonceJournal::open(&dir.path().join("nonces")).unwrap();
    let mut journal = spud_execd::durable::CapsJournal::open(&dir.path().join("caps"),&lock).unwrap();
    let mut caps = CapsState::new();
    let mut ctx = Context { registry:&r,policy:&p,denylist:&denylist,node:"hv2.example.test",now:1000,time_trusted:true,
        clock:&clock,frozen:false,guardian_ready:true,armed_nodes:&["hv2.example.test".into()],verifier:&verifier,
        identity:&Identity,caps:&mut caps,nonces:&mut nonces,current:None,registry_activation:Activation::Active,policy_activation:Activation::Active };
    // A page that keeps the signature but swaps the action cannot admit it.
    let mut swapped = m.clone(); swapped.seconds = Some(60); swapped = spud_response::manifest::seal(swapped).unwrap();
    let swapped_raw = spud_response::manifest::canonical_bytes(&swapped).unwrap();
    let mut lying = approval.clone(); lying.manifest_digest = swapped.digest().unwrap();
    assert!(spud_execd::durable::admit(&swapped_raw,&lying,&mut ctx,&mut journal,&lock).is_err());
    let admitted = spud_execd::durable::admit(&raw,&approval,&mut ctx,&mut journal,&lock).unwrap();
    assert_eq!(admitted.digest(),&m.digest().unwrap());
    assert_eq!(spud_execd::durable::admit(&raw,&approval,&mut ctx,&mut journal,&lock).unwrap_err().code(),"manifest_replayed");
}

/// Review 2026-11-27 F1: a failed activation whose undo is verified absent and whose
/// Rollback intent is durable must not fence the node for good. Every partial
/// state between the settling writes stays fenced; the final one is clean.
#[test]
fn verified_rollback_settles_and_every_partial_settle_stays_fenced() {
    spud_response::denylist::enable_test_site();
    use spud_execd::{
        completion,
        durable::CapsJournal,
        journal::IntentJournal,
        recovery::{SavedPlan, WriterLock},
    };
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    for sub in ["plans", "intents", "caps"] {
        let p = root.path().join(sub);
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
    let clock = Clock::new(1000);
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
    let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    let effect_digest = a.digest().clone();
    let mut caps = CapsJournal::open(&root.path().join("caps"), &lock).unwrap();
    caps.reserve(&a, &lock).unwrap();
    SavedPlan::save(&root.path().join("plans"), &a, &target(), &batch(), &lock).unwrap();
    let b = batch();
    let pin = nft::decode(&dump(&b, None, false)).unwrap().static_digest;
    let fake = Fake {
        batch: b.clone(),
        seconds: None,
        lose_ack: false,
        partial: false,
        mutations: 0,
        fail_remove: false,
        skip_apply: true,
    };
    let mut r = nft::Runner::new(fake, pin, &clock);
    let mut journal = IntentJournal::open(&root.path().join("intents")).unwrap();
    let c = operation::activate(a, &rec, &b, &clock, 1, &mut journal, &mut r).unwrap();
    assert_eq!(c.state, spud_response::containment::ContainmentState::ReleasedVerified);
    let entries = IntentJournal::open(&root.path().join("intents")).unwrap().entries().unwrap();
    assert_eq!(entries.len(), 2);
    // Crash before settling: fenced, and the refusal names the intent and its file.
    let fenced = completion::first_uncertain(root.path(), &entries).unwrap();
    assert_eq!(fenced, completion::Uncertain { seq: 1, reason: "missing" });
    assert!(fenced.describe().contains("intents/1.intent") && fenced.describe().contains("1.done"));

    // Refusals that keep the fence: a readback that still sees members, a wrong
    // effect binding, a state that is not ReleasedVerified.
    struct Present<'a, R: bridge::NftRunner>(&'a mut R);
    impl<R: bridge::NftRunner> bridge::NftRunner for Present<'_, R> {
        fn apply(
            &mut self,
            b: &bridge::Batch,
            a: &mut spud_response::deadline::EffectAuthority<'_>,
        ) -> Result<(), Rejected> {
            self.0.apply(b, a)
        }
        fn readback(&mut self, b: &bridge::Batch) -> Result<bool, Rejected> {
            self.0.readback(b)
        }
        fn remove(&mut self, b: &bridge::Batch) -> Result<(), Rejected> {
            self.0.remove(b)
        }
        fn absent(&mut self, _: &bridge::Batch) -> Result<bool, Rejected> {
            Ok(false)
        }
        fn remove_saved(&mut self, m: &[nft::Member]) -> Result<(), Rejected> {
            self.0.remove_saved(m)
        }
        fn saved_absent(&mut self, _: &[nft::Member]) -> Result<bool, Rejected> {
            Ok(false)
        }
    }
    assert_eq!(
        completion::settle_rollback(root.path(), &mut caps, &c, &effect_digest, 1, &mut Present(&mut r), &b, 1001, &lock)
            .unwrap_err()
            .code(),
        "rollback_unverified"
    );
    assert!(
        completion::settle_rollback(root.path(), &mut caps, &c, &Sha256Hex::zero(), 1, &mut r, &b, 1001, &lock)
            .is_err()
    );
    assert!(completion::settle_rollback(root.path(), &mut caps, &c, &effect_digest, 2, &mut r, &b, 1001, &lock).is_err());
    let mut pending = c.clone();
    pending.state = spud_response::containment::ContainmentState::RecoveryPending;
    assert!(
        completion::settle_rollback(root.path(), &mut caps, &pending, &effect_digest, 1, &mut r, &b, 1001, &lock)
            .is_err()
    );
    assert_eq!(completion::first_uncertain(root.path(), &entries).unwrap().seq, 1);
    assert_eq!(caps.state().records()[0].ends_at, Some(1120));

    // The settle itself.
    completion::settle_rollback(root.path(), &mut caps, &c, &effect_digest, 1, &mut r, &b, 1001, &lock).unwrap();
    assert_eq!(completion::first_uncertain(root.path(), &entries), None);
    let caps = CapsJournal::open(&root.path().join("caps"), &lock).unwrap();
    assert_eq!(caps.state().records()[0].ends_at, Some(1001));
    let plans = spud_execd::recovery::scan_plans(&root.path().join("plans"), &lock).unwrap();
    assert_eq!(
        spud_execd::reconcile::startup(&entries, &plans).unwrap()[0].disposition,
        spud_execd::reconcile::Disposition::Release
    );
    // A second settle cannot rewrite evidence.
    let mut caps = caps;
    assert!(completion::settle_rollback(root.path(), &mut caps, &c, &effect_digest, 1, &mut r, &b, 1002, &lock).is_err());

    // Each crash point between the settling writes, rebuilt on disk: always fenced.
    let done = |seq: u64| root.path().join(format!("{seq}.done"));
    std::fs::remove_file(done(1)).unwrap();
    assert_eq!(completion::first_uncertain(root.path(), &entries).unwrap().seq, 1); // after {2}.done
    std::fs::remove_file(done(2)).unwrap();
    assert_eq!(completion::first_uncertain(root.path(), &entries).unwrap().seq, 1); // after caps end
    spud_execd::privfile::create_private_file_excl(&done(1), b"").unwrap(); // torn last write
    spud_execd::privfile::create_private_file_excl(&done(2), completion::VERIFIED_ABSENT).unwrap();
    assert_eq!(
        completion::first_uncertain(root.path(), &entries),
        Some(completion::Uncertain { seq: 1, reason: "unreadable" })
    );
}

/// F1 for a renewal: a failed renewal undoes the whole lease. When that undo is
/// proven, the lineage settles (Apply, Change and Rollback all complete) and the
/// node can admit again.
#[test]
fn verified_renewal_rollback_settles_the_whole_lineage() {
    spud_response::denylist::enable_test_site();
    use bridge::NftRunner;
    use spud_execd::{
        completion,
        durable::CapsJournal,
        journal::IntentJournal,
        recovery::{SavedPlan, WriterLock},
    };
    use std::os::unix::fs::PermissionsExt;
    struct FailApply<'a, R: NftRunner>(&'a mut R, bool);
    impl<R: NftRunner> NftRunner for FailApply<'_, R> {
        fn apply(
            &mut self,
            b: &bridge::Batch,
            a: &mut spud_response::deadline::EffectAuthority<'_>,
        ) -> Result<(), Rejected> {
            if self.1 { Err(Rejected::new("injected_failure")) } else { self.0.apply(b, a) }
        }
        fn readback(&mut self, b: &bridge::Batch) -> Result<bool, Rejected> {
            self.0.readback(b)
        }
        fn remove(&mut self, b: &bridge::Batch) -> Result<(), Rejected> {
            self.0.remove(b)
        }
        fn absent(&mut self, b: &bridge::Batch) -> Result<bool, Rejected> {
            self.0.absent(b)
        }
        fn remove_saved(&mut self, m: &[nft::Member]) -> Result<(), Rejected> {
            self.0.remove_saved(m)
        }
        fn saved_absent(&mut self, m: &[nft::Member]) -> Result<bool, Rejected> {
            self.0.saved_absent(m)
        }
    }
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    for sub in ["plans", "intents", "caps"] {
        let p = root.path().join(sub);
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
    let clock = Clock::new(1000);
    let case = CaseId::new_v4();
    let b = batch();
    let mut caps = CapsJournal::open(&root.path().join("caps"), &lock).unwrap();
    let mut journal = IntentJournal::open(&root.path().join("intents")).unwrap();
    let mut nonces = Nonces::default();
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, case.clone(), None);
    let a = admit_at(&m, 1000, None, &mut nonces, &clock, true).unwrap();
    let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    caps.reserve(&a, &lock).unwrap();
    SavedPlan::save(&root.path().join("plans"), &a, &target(), &b, &lock).unwrap();
    let mut inner = runner(&clock, false, false);
    let mut c = operation::activate(a, &rec, &b, &clock, 1, &mut journal, &mut FailApply(&mut inner, false)).unwrap();
    assert!(c.state.is_active());
    spud_execd::privfile::create_private_file_excl(&root.path().join("1.done"), completion::EFFECT_VERIFIED).unwrap();
    clock.at(1010);
    let m = manifest(ManifestKind::Renew, LeaseMode::Lease, 1010, case, Some(c.lease_id));
    let a = admit_at(&m, 1010, Some(&c), &mut nonces, &clock, true).unwrap();
    let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    let effect_digest = a.digest().clone();
    caps.reserve(&a, &lock).unwrap();
    SavedPlan::save(&root.path().join("plans"), &a, &target(), &b, &lock).unwrap();
    let mut failing = FailApply(&mut inner, true);
    operation::renew(a, &rec, &mut c, &b, &clock, 2, &mut journal, &mut failing).unwrap();
    assert_eq!(c.state, spud_response::containment::ContainmentState::ReleasedVerified);
    let entries = IntentJournal::open(&root.path().join("intents")).unwrap().entries().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(completion::first_uncertain(root.path(), &entries).unwrap().seq, 2);
    // The activation digest is not this effect's binding.
    let first = entries[0].manifest_digest.clone().unwrap();
    assert!(completion::settle_rollback(root.path(), &mut caps, &c, &first, 2, &mut failing, &b, 1011, &lock).is_err());
    completion::settle_rollback(root.path(), &mut caps, &c, &effect_digest, 2, &mut failing, &b, 1011, &lock).unwrap();
    assert_eq!(completion::first_uncertain(root.path(), &entries), None);
    assert_eq!(CapsJournal::open(&root.path().join("caps"), &lock).unwrap().state().records()[0].ends_at, Some(1011));
    let plans = spud_execd::recovery::scan_plans(&root.path().join("plans"), &lock).unwrap();
    assert!(
        spud_execd::reconcile::startup(&entries, &plans)
            .unwrap()
            .iter()
            .all(|o| o.disposition == spud_execd::reconcile::Disposition::Release)
    );
}

/// Review 2026-11-27 F2: the guardian runs from the saved plan and the original
/// deadline alone. This state root holds no registry, policy or confirmation at
/// all, as when an edit is staged, waiting, or drops the leased machine.
#[test]
fn guardian_keeps_and_releases_on_drift_without_any_current_document() {
    spud_response::denylist::enable_test_site();
    use spud_execd::{
        completion,
        durable::CapsJournal,
        journal::IntentJournal,
        recovery::{SavedPlan, WriterLock},
    };
    use std::os::unix::fs::PermissionsExt;
    struct Drift;
    impl LiveIdentity for Drift {
        fn check(&self, _: &RegistryTarget, _: &str) -> Result<(), Rejected> {
            Err(Rejected::new("identity_mismatch"))
        }
    }
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    for sub in ["plans", "intents", "caps"] {
        let p = root.path().join(sub);
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
    let clock = Clock::new(1000);
    let b = batch();
    let mut caps = CapsJournal::open(&root.path().join("caps"), &lock).unwrap();
    let mut journal = IntentJournal::open(&root.path().join("intents")).unwrap();
    let m = manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
    let a = admit_at(&m, 1000, None, &mut Nonces::default(), &clock, true).unwrap();
    let rec = spud_execd::record::AdmittedRecord::from_admission(&a).unwrap();
    let deadline = a.deadline().unwrap().clone();
    let digest = a.digest().clone();
    caps.reserve(&a, &lock).unwrap();
    SavedPlan::save(&root.path().join("plans"), &a, &target(), &b, &lock).unwrap();
    let mut r = runner(&clock, false, false);
    let mut c = operation::activate(a, &rec, &b, &clock, 1, &mut journal, &mut r).unwrap();
    spud_execd::privfile::create_private_file_excl(&root.path().join("1.done"), completion::EFFECT_VERIFIED).unwrap();
    caps.commit(&lock).unwrap();
    assert!(!root.path().join("registry").exists() && !root.path().join("policy").exists());
    let plan = SavedPlan::load(&root.path().join("plans").join(format!("{digest}.bridge")), &digest).unwrap();
    assert_eq!(plan.target(), &target());
    r.restore_readback(&deadline).unwrap();
    // The fake's element timers do not count down, so observe at activation time.
    let point = clock.read_trusted().unwrap();
    let out = operation::guardian_from_saved(
        root.path(), "hv2.example.test", &mut c, &deadline, &plan, &point, &Identity, 2, &mut journal, &mut caps,
        &mut r, &lock,
    )
    .unwrap();
    assert_eq!(out.decision, spud_execd::guardian::Decision::Keep);
    assert!(c.state.is_active());
    assert_eq!(caps.state().records()[0].ends_at, Some(1120));
    let out = operation::guardian_from_saved(
        root.path(), "hv2.example.test", &mut c, &deadline, &plan, &point, &Drift, 2, &mut journal, &mut caps, &mut r,
        &lock,
    )
    .unwrap();
    assert_eq!(out.decision, spud_execd::guardian::Decision::Release);
    assert!(c.state.is_terminal());
    assert_eq!(caps.state().records()[0].ends_at, Some(1000));
    let entries = IntentJournal::open(&root.path().join("intents")).unwrap().entries().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(completion::first_uncertain(root.path(), &entries), None);
}
