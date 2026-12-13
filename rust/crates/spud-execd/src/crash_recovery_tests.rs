//! Crash, restart and clock-step regressions for the lease executor (Wave 13P): the real
//! journals, saved plans, admission and guardian against a pretend kernel. Nothing here runs
//! nft. The machine, addresses and keys are the synthetic fixtures.
use crate::{
    bridge::{Batch, NftRunner},
    caps::UsageRecord,
    cmd::{CommandBackend, CommandSpec},
    completion,
    durable::{self, CapsJournal},
    guardian::{Deadline, Decision, Identity, Observation},
    journal::{IntentJournal, NonceJournal},
    nft, operation, privfile, reconcile,
    recovery::{self, CleanupPlan, SavedPlan, WriterLock},
};
use spud_proto::{Rejected, Sha256Hex, Value, map_of, strict::Limits, types::*};
use spud_response::{
    admission::*,
    approval::{Approval, KeyClass, SignatureVerifier, VerifiedSignature},
    caps::{CapsConfig, CapsState},
    containment::Containment,
    deadline::{AuthorityClock, AuthorityDeadline, TimePoint},
    intent::{IntentAction, IntentStore, MemoryIntentStore},
    registry::*,
};
use std::{
    collections::BTreeMap,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
};

const NODE: &str = "hv2.example.test";
const DUMP: &[u8] = include_bytes!("../tests/fixtures/live-nft-1.1.7/lease-readback.json");

// ---- The pretend machine ----

thread_local! {
    /// The level everything here is at: see [`Restricted`].
    static LEVEL: std::cell::Cell<QuarantineLevel> = const { std::cell::Cell::new(QuarantineLevel::Q2) };
}
/// While it lives, this thread's machine has a listed service client, telemetry and DHCP, and
/// its leases are Q1.
struct Restricted;
impl Restricted {
    fn new() -> Self {
        spud_response::denylist::enable_test_site();
        LEVEL.set(QuarantineLevel::Q1);
        Self
    }
}
impl Drop for Restricted {
    fn drop(&mut self) {
        LEVEL.set(QuarantineLevel::Q2);
    }
}
const CLIENT: &str = "198.51.100.20";

fn fixture_target() -> RegistryTarget {
    spud_proto::from_slice(include_bytes!("../tests/fixtures/target.json"), &Limits::MANIFEST).unwrap()
}
fn served_target() -> RegistryTarget {
    let mut t = fixture_target();
    t.dhcp = true;
    t.dhcp_reservation = t.ipv4.first().copied();
    t.allowances.dhcp = true;
    t.allowances.telemetry = true;
    t.allowances.q1_service_in =
        vec![ServiceFlow { client_ip: CLIENT.parse().unwrap(), port: 443, proto: L4Proto::Tcp }];
    t
}
fn target() -> RegistryTarget {
    if LEVEL.get() == QuarantineLevel::Q1 { served_target() } else { fixture_target() }
}
fn batch() -> Batch {
    batch_of(&target(), LEVEL.get())
}
fn batch_of(t: &RegistryTarget, level: QuarantineLevel) -> Batch {
    try_batch(t, level, 120).unwrap()
}
fn try_batch(t: &RegistryTarget, level: QuarantineLevel, seconds: u32) -> Result<Batch, Rejected> {
    let denylist = spud_response::denylist::Denylist::compiled();
    let set = spud_response::allowance::resolve(t, level, &[], &denylist)?;
    Batch::build(t, set, LeaseMode::Lease, Some(seconds))?.with_gateway_mac("02:00:00:00:ff:01")
}
/// The captured table, holding this batch's members for `seconds` or nothing at all.
fn table(seconds: Option<u32>) -> Vec<u8> {
    table_of(&batch(), seconds)
}
fn table_of(batch: &Batch, seconds: Option<u32>) -> Vec<u8> {
    let members = seconds.map(|_| nft::members(batch).unwrap()).unwrap_or_default();
    let rows = members.into_iter().zip(std::iter::repeat(seconds.unwrap_or(0)));
    listing(rows.map(|(m, s)| (m.container.into(), m.key, m.verdict.map(Into::into), s)).collect())
}
/// Container, key, verdict and seconds of one element.
type Row = (String, Value, Option<String>, u32);
/// The captured table, holding these elements.
fn listing(rows: Vec<Row>) -> Vec<u8> {
    let root = crate::bridge::parse_readback(DUMP).unwrap();
    let mut entries = Vec::new();
    for entry in root.get("nftables").and_then(Value::as_array).unwrap() {
        let (kind, v) = entry.as_object().unwrap().iter().next().unwrap();
        let mut v = v.as_object().unwrap().clone();
        if kind == "set" || kind == "map" {
            v.remove("elem");
            v.remove("count");
            let name = v.get("name").and_then(Value::as_str).unwrap().to_owned();
            let mut elements = Vec::new();
            for (_, key, verdict, s) in rows.iter().filter(|(container, ..)| *container == name) {
                let timed = Value::Object(map_of([(
                    "elem",
                    Value::Object(map_of([
                        ("val", key.clone()),
                        ("timeout", Value::from(u64::from(*s))),
                        ("expires", Value::from(u64::from(s - 1))),
                    ])),
                )]));
                elements.push(match verdict {
                    Some(to) => Value::Array(vec![
                        timed,
                        Value::Object(map_of([(
                            "jump",
                            Value::Object(map_of([("target", Value::from(to.as_str()))])),
                        )])),
                    ]),
                    None => timed,
                });
            }
            if !elements.is_empty() {
                v.insert("elem".into(), Value::Array(elements));
            }
        }
        entries.push(Value::Object(BTreeMap::from([(kind.clone(), Value::Object(v))])));
    }
    let root = Value::Object(map_of([("nftables", Value::Array(entries))]));
    spud_proto::canonical(&root).unwrap().into_bytes()
}
#[derive(Default)]
struct Kernel {
    seconds: Option<u32>,
    runs: usize,
    /// Take no add, or one that lasts longer than asked.
    refuse_adds: bool,
    overlong: bool,
    /// Take no removal.
    stuck: bool,
}
impl CommandBackend for Kernel {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        self.runs += 1;
        if spec.argv.first().unwrap() == "-j" {
            return Ok(table(self.seconds));
        }
        let text = std::str::from_utf8(&spec.stdin).unwrap();
        let seconds = text.split(" timeout ").nth(1).map(|t| t.split('s').next().unwrap().parse().unwrap());
        match seconds {
            Some(_) if self.refuse_adds => return Err(Rejected::new("process_failed")),
            None if self.stuck => {}
            s => self.seconds = s.map(|s: u32| if self.overlong { s + 100 } else { s }),
        }
        Ok(vec![])
    }
}
struct At(i64);
impl AuthorityClock for At {
    fn read_trusted(&self) -> Result<TimePoint, Rejected> {
        Ok(point(self.0, self.0, "first-boot"))
    }
}
fn point(wall: i64, boot: i64, id: &str) -> TimePoint {
    TimePoint { wall_ms: wall * 1000, boot_ms: boot * 1000, boot_id: id.into() }
}
fn kernel(clock: &At) -> nft::Runner<'_, Kernel> {
    nft::Runner::new(Kernel::default(), nft::decode(&table(None)).unwrap().static_digest, clock)
}

// ---- Authority ----

struct Signed;
impl SignatureVerifier for Signed {
    fn verify(&self, _: &str, _: &Sha256Hex, e: &SignatureEnvelope) -> Result<VerifiedSignature, Rejected> {
        Ok(VerifiedSignature {
            key_id: e.key_id.clone(),
            key_identity: [7; 32],
            class: KeyClass::Act,
            user_presence: true,
            user_verification: true,
        })
    }
}
struct Same;
impl LiveIdentity for Same {
    fn check(&self, _: &RegistryTarget, _: &str) -> Result<(), Rejected> {
        Ok(())
    }
}
struct Drifted;
impl LiveIdentity for Drifted {
    fn check(&self, _: &RegistryTarget, _: &str) -> Result<(), Rejected> {
        Err(Rejected::new("identity_mismatch"))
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
fn manifest(kind: ManifestKind, at: i64, seconds: u32, of: Option<(CaseId, LeaseId)>) -> ActionManifest {
    let (r, p) = docs();
    let (case_id, containment_id) = match of {
        Some((case, lease)) => (case, Some(lease)),
        None => (CaseId::new_v4(), None),
    };
    spud_response::manifest::seal(ActionManifest {
        schema: spud_proto::types::manifest::MANIFEST_SCHEMA_V2.into(),
        manifest_id: ManifestId::new_v4(),
        kind,
        containment_id,
        case_id,
        recommendation_id: "synthetic".into(),
        plan_digest: Sha256Hex::zero(),
        evidence_digest: Sha256Hex::zero(),
        target_id: target().target_id,
        registry_serial: 1,
        registry_digest: r.digest,
        policy_digest: p.digest,
        level: LEVEL.get(),
        mode: LeaseMode::Lease,
        seconds: if kind.is_release() { None } else { Some(seconds) },
        scope_nodes: vec![NODE.into()],
        layers: vec![Layer::BridgeNft],
        allowances_digest: batch().allowances().digest(),
        preserve: Default::default(),
        remediation: None,
        signed_at: at,
        not_after: at + 90,
        confirm_code: String::new(),
    })
    .unwrap()
}

// ---- One node's state ----

struct Node {
    root: tempfile::TempDir,
    lock: WriterLock,
}
impl Node {
    fn new() -> Self {
        spud_response::denylist::enable_test_site();
        let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        for sub in ["plans", "intents", "caps", "nonces"] {
            std::fs::DirBuilder::new().mode(0o700).create(root.path().join(sub)).unwrap();
        }
        let lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
        Self { root, lock }
    }
    fn dir(&self, sub: &str) -> std::path::PathBuf {
        self.root.path().join(sub)
    }
    fn caps(&self) -> CapsJournal {
        CapsJournal::open(&self.dir("caps"), &self.lock).unwrap()
    }
    fn admit(&self, m: &ActionManifest, now: i64, trusted: bool, current: Option<&Containment>) -> Result<Admitted, Rejected> {
        let (registry, policy) = docs();
        let denylist = spud_response::denylist::Denylist::compiled();
        let digest = m.digest().unwrap();
        let approval = Approval {
            manifest_digest: digest,
            received_at: m.signed_at,
            envelope: SignatureEnvelope {
                alg: SignatureAlg::SshsigSkEd25519,
                key_id: "act-id".into(),
                signature: "fixture".into(),
                authenticator_data: None,
                client_data_json: None,
            },
        };
        let mut journal = self.caps();
        let mut ctx = Context {
            registry: &registry,
            policy: &policy,
            denylist: &denylist,
            node: NODE,
            now,
            time_trusted: trusted,
            clock: &At(now),
            frozen: false,
            guardian_ready: true,
            armed_nodes: &[NODE.into()],
            verifier: &Signed,
            identity: &Same,
            caps: &mut CapsState::new(),
            nonces: &mut NonceJournal::open(&self.dir("nonces")).unwrap(),
            current,
            registry_activation: Activation::Active,
            policy_activation: Activation::Active,
        };
        let raw = spud_response::manifest::canonical_bytes(m).unwrap();
        durable::admit(&raw, &approval, &mut ctx, &mut journal, &self.lock)
    }
    /// A 120-second lease from 1000, in force and recorded as such.
    fn lease<'a>(&self, clock: &'a At) -> Lease<'a> {
        let m = manifest(ManifestKind::Activate, 1000, 120, None);
        let a = self.admit(&m, 1000, true, None).unwrap();
        self.caps().reserve(&a, &self.lock).unwrap();
        let plan = SavedPlan::save(&self.dir("plans"), &a, &target(), &batch(), &self.lock).unwrap();
        let deadline = a.deadline().unwrap().clone();
        let rec = crate::record::AdmittedRecord::from_admission(&a).unwrap();
        let mut runner = kernel(clock);
        let mut journal = IntentJournal::open(&self.dir("intents")).unwrap();
        let c = operation::activate(a, &rec, &batch(), clock, 1, &mut journal, &mut runner).unwrap();
        privfile::create_private_file_excl(&self.dir("1.done"), completion::EFFECT_VERIFIED).unwrap();
        runner.restore_readback(&deadline).unwrap();
        Lease { c, deadline, plan, runner }
    }
    fn cycle(
        &self,
        l: &mut Lease<'_>,
        at: &TimePoint,
        identity: &dyn LiveIdentity,
        store: &mut dyn IntentStore,
        caps: Option<&mut CapsJournal>,
    ) -> Result<crate::guardian::Outcome, Rejected> {
        operation::guardian_from_saved(
            self.root.path(), NODE, &mut l.c, &l.deadline, &l.plan, at, identity, 2, store, caps, &mut l.runner, &self.lock,
        )
    }
    fn entries(&self) -> Vec<spud_response::intent::Intent> {
        IntentJournal::open(&self.dir("intents")).unwrap().entries().unwrap()
    }
}
struct Lease<'a> {
    c: Containment,
    deadline: AuthorityDeadline,
    plan: SavedPlan,
    runner: nft::Runner<'a, Kernel>,
}
fn usage(started_at: i64, ends_at: i64) -> UsageRecord {
    UsageRecord {
        lease_id: LeaseId::new_v4(),
        target_id: target().target_id,
        case_id: CaseId::new_v4(),
        nodes: vec![NODE.into()],
        mode: LeaseMode::Lease,
        unifi: false,
        started_at,
        ends_at: Some(ends_at),
    }
}
fn caps_entries(node: &Node) -> usize {
    std::fs::read_dir(node.dir("caps")).unwrap().count()
}

// ---- Clocks ----

/// A node that comes back with a dead clock battery sits before the lease began. The release
/// used to be refused as "an end before the start" after its intent was journalled, which
/// fenced the node for good.
#[test]
fn a_clock_behind_the_lease_start_does_not_block_its_release() {
    let node = Node::new();
    let clock = At(1000);
    let mut l = node.lease(&clock);
    let mut store = IntentJournal::open(&node.dir("intents")).unwrap();
    let mut caps = node.caps();
    let out = node.cycle(&mut l, &point(10, 5, "second-boot"), &Same, &mut store, Some(&mut caps)).unwrap();
    assert_eq!(out.decision, Decision::Release);
    assert!(out.effects_verified && l.c.state.is_terminal());
    assert_eq!(completion::first_uncertain(node.root.path(), &node.entries()), None, "the release is complete");
    let caps = node.caps();
    assert_eq!(caps.state().records()[0].ends_at, Some(1120), "a wrong clock refunds nothing");
}
/// Same wall clock, later in the lease: the actual end is recorded as before.
#[test]
fn an_end_inside_the_lease_is_still_recorded_once() {
    let node = Node::new();
    let record = usage(1000, 1120);
    let mut caps = node.caps();
    let mut state = caps.state().clone();
    state.record_activation(record.clone());
    caps.append(state, "reserve", &node.lock).unwrap();
    caps.ended(&record.lease_id, 1060, &node.lock).unwrap();
    assert_eq!(node.caps().state().records()[0].ends_at, Some(1060));
    // Unfreeze revisits every lease there ever was; ones already ended cost no entry.
    let entries = caps_entries(&node);
    for _ in 0..50 {
        caps.ended(&record.lease_id, 5000, &node.lock).unwrap();
        caps.ended(&LeaseId::new_v4(), 5000, &node.lock).unwrap();
    }
    assert_eq!(caps_entries(&node), entries);
}
/// A signed release needs no trusted clock, but noting its signature also pruned usage by
/// that clock: one release while the clock was days ahead erased the day's quotas for good.
#[test]
fn an_untrusted_clock_that_jumped_ahead_erases_no_quota() {
    for trusted in [false, true] {
        let node = Node::new();
        let mut caps = node.caps();
        let mut state = caps.state().clone();
        for start in [1000, 2000, 3000] {
            state.record_activation(usage(start, start + 120));
        }
        let before = state.records().to_vec();
        caps.append(state, "reserve", &node.lock).unwrap();
        let ahead = 4000 + 3 * 86_400;
        let m = manifest(ManifestKind::Release, 4000, 0, Some((CaseId::new_v4(), LeaseId::new_v4())));
        // Nothing is leased, so the release itself is refused, after its signature counted.
        assert!(node.admit(&m, ahead, trusted, None).is_err());
        let after = node.caps();
        assert_eq!(after.state().recent_signed(ahead), 1);
        // A clock the node trusts still retires old usage.
        assert_eq!(after.state().records(), if trusted { &[][..] } else { &before[..] });
    }
}
/// The kernel counts a lease in boot time. With the wall clock set back, the rules going at
/// their proper time used to read as a failed check.
#[test]
fn a_wall_clock_set_back_does_not_move_the_kernels_end_of_the_lease() {
    let node = Node::new();
    let clock = At(1000);
    let mut l = node.lease(&clock);
    l.runner.remove(&batch()).unwrap(); // What the kernel timer does.
    let d = Deadline { wall_ms: 1_120_000, boot_ms: 1_120_000, boot_id: "first-boot".into() };
    let mut store = MemoryIntentStore::default();
    let mut look = |wall_ms, boot_ms| {
        let obs = Observation { wall_ms, boot_ms, boot_id: "first-boot", identity: Identity::Matches };
        operation::guardian_cycle(&mut l.c, Some(&d), &obs, &l.plan, 2, &mut store, &mut l.runner, &node.lock).unwrap()
    };
    let out = look(1_060_000, 1_117_000);
    assert_eq!((out.decision, out.effects_verified), (Decision::AwaitDeadline, true));
    // Rules missing early are still tampering or failure, whatever the wall clock says.
    let out = look(1_060_000, 1_100_000);
    assert_eq!((out.decision, out.effects_verified), (Decision::RetryAlert, false));
}

// ---- Quotas ----

/// Renewing for less than what is left used to lower the durable charge at once, and then be
/// refused when applied: the longer lease ran on with its usage written off.
#[test]
fn a_shorter_renewal_keeps_the_longer_charge_and_can_be_applied() {
    let node = Node::new();
    let clock = At(1000);
    let l = node.lease(&clock);
    let id = l.c.lease_id;
    let m = manifest(ManifestKind::Renew, 1010, 20, Some((l.c.case_id.clone(), id)));
    let a = node.admit(&m, 1010, true, Some(&l.c)).unwrap();
    let mut caps = node.caps();
    let before = caps.state().clone();
    caps.reserve(&a, &node.lock).unwrap();
    let caps = node.caps();
    assert_eq!(caps.state().records()[0].ends_at, Some(1120));
    caps.state().reservation_view(&before, &id).expect("the applier recognises its own reservation");
    // A longer renewal is charged to its new end.
    let m = manifest(ManifestKind::Renew, 1020, 120, Some((l.c.case_id.clone(), id)));
    let a = node.admit(&m, 1020, true, Some(&l.c)).unwrap();
    node.caps().reserve(&a, &node.lock).unwrap();
    assert_eq!(node.caps().state().records()[0].ends_at, Some(1140));
}

// ---- Torn and missing records ----

/// A release the journal would not take (full disk, full journal) was still marked complete
/// at the number it would have had, so the next change to take that number was vouched for
/// before it ran, and a full journal failed every later cycle.
#[test]
fn an_unjournalled_release_marks_nothing_complete_and_retires_the_plan() {
    let node = Node::new();
    let clock = At(1000);
    let mut l = node.lease(&clock);
    let digest = l.c.manifests.last().unwrap().clone();
    let mut full = MemoryIntentStore { fail: true, ..Default::default() };
    let mut caps = node.caps();
    let out = node.cycle(&mut l, &point(1010, 1010, "first-boot"), &Drifted, &mut full, Some(&mut caps)).unwrap();
    assert!(out.audit_degraded && out.effects_verified && l.c.state.is_terminal());
    assert!(!node.dir("2.done").exists(), "no intent 2 was ever written");
    let next = spud_response::engine::intent(&l.c, IntentAction::Change, 2, digest.clone(), 1011);
    assert_eq!(
        completion::first_uncertain(node.root.path(), &[next]),
        Some(completion::Uncertain { seq: 2, reason: "missing" })
    );
    // The lease is over for good: a restart finds its plan retired, not in force.
    assert!(reconcile::retired_at(node.root.path(), &digest).unwrap());
    let plans = recovery::scan_plans(&node.dir("plans"), &node.lock).unwrap();
    reconcile::startup_at(node.root.path(), &node.entries(), &plans).unwrap();
    assert_eq!(node.caps().state().records()[0].ends_at, Some(1010));
}
/// The control: a journalled release is completed where it was written.
#[test]
fn a_journalled_release_is_completed_at_its_own_number() {
    let node = Node::new();
    let clock = At(1000);
    let mut l = node.lease(&clock);
    let mut store = IntentJournal::open(&node.dir("intents")).unwrap();
    let mut caps = node.caps();
    let out = node.cycle(&mut l, &point(1010, 1010, "first-boot"), &Drifted, &mut store, Some(&mut caps)).unwrap();
    assert!(!out.audit_degraded);
    assert_eq!(std::fs::read(node.dir("2.done")).unwrap(), completion::VERIFIED_ABSENT);
    assert!(!reconcile::retired_at(node.root.path(), l.c.manifests.last().unwrap()).unwrap());
}
/// A caps snapshot torn by a crash during some other admission stopped the guardian before it
/// looked at the lease, so a changed guest kept the wrong rules until the kernel timer.
#[test]
fn torn_quotas_do_not_stop_the_guardian_removing_a_lease() {
    let node = Node::new();
    let clock = At(1000);
    let mut l = node.lease(&clock);
    let torn = node.dir("caps").join(format!("{}.caps", caps_entries(&node) + 1));
    privfile::create_private_file_excl(&torn, b"").unwrap();
    assert!(CapsJournal::open(&node.dir("caps"), &node.lock).is_err());
    let mut store = IntentJournal::open(&node.dir("intents")).unwrap();
    let out = node.cycle(&mut l, &point(1000, 1000, "first-boot"), &Same, &mut store, None).unwrap();
    assert_eq!(out.decision, Decision::Keep);
    let err = node.cycle(&mut l, &point(1000, 1000, "first-boot"), &Drifted, &mut store, None).unwrap_err();
    assert_eq!(err.code(), "caps_integrity");
    assert!(l.runner.absent(&batch()).unwrap(), "the changed guest is let go");
    // Its usage cannot be settled, so the node takes no new work until that is looked at.
    assert_eq!(completion::first_uncertain(node.root.path(), &node.entries()).unwrap().seq, 2);
}
#[test]
fn a_lock_file_torn_at_creation_is_finished_by_the_next_holder() {
    let node = Node::new();
    for torn in [&b""[..], b"spudguard-wr"] {
        let path = node.dir(&format!("torn-{}.lock", torn.len()));
        privfile::create_private_file_excl(&path, torn).unwrap();
        assert!(WriterLock::observe(&path).is_err());
        drop(WriterLock::acquire(&path).unwrap());
        WriterLock::observe(&path).expect("an observer accepts the finished lock file");
    }
    // Text this program never writes is left alone, and still refused to observers.
    let path = node.dir("other.lock");
    privfile::create_private_file_excl(&path, b"something else\n").unwrap();
    drop(WriterLock::acquire(&path).unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), b"something else\n");
    assert!(WriterLock::observe(&path).is_err());
}
#[test]
fn a_tombstone_that_is_a_link_to_nothing_is_a_fault() {
    let node = Node::new();
    let plan = CleanupPlan { manifest_digest: Sha256Hex::zero(), members: nft::members(&batch()).unwrap() };
    let path = node.dir(&format!("{}.released", plan.manifest_digest));
    let check = || reconcile::startup_at(node.root.path(), &[], std::slice::from_ref(&plan));
    check().unwrap();
    std::os::unix::fs::symlink(Path::new("/nonexistent/tombstone"), &path).unwrap();
    assert_eq!(check().unwrap_err().code(), "tombstone_integrity");
    std::fs::remove_file(&path).unwrap();
    reconcile::retire(node.root.path(), &plan.manifest_digest).unwrap();
    reconcile::retire(node.root.path(), &plan.manifest_digest).unwrap();
    check().unwrap();
}

// ---- Exhaustion ----

/// With a completion missing, every guardian cycle (a second apart, 15 s at most) removes the
/// members of every plan the node ever saved. Three nft runs for each does not scale.
#[test]
fn clearing_a_long_history_takes_a_few_nft_runs() {
    spud_response::denylist::enable_test_site();
    let plans: Vec<_> = (0..crate::capacity::PLANS)
        .map(|n| CleanupPlan {
            manifest_digest: spud_proto::digest::sha256_hex(&n.to_be_bytes()),
            members: nft::members(&batch()).unwrap(),
        })
        .collect();
    let clock = At(1000);
    let mut runner = kernel(&clock);
    recovery::cleanup_all(&mut runner, &plans).unwrap();
    assert_eq!(runner.backend().runs, 3, "read, remove, read");
    // Members of different machines all go, and one left behind is noticed.
    struct Stuck;
    impl CommandBackend for Stuck {
        fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
            if spec.argv.first().unwrap() == "-j" { Ok(table(Some(60))) } else { Ok(vec![]) }
        }
    }
    let other = CleanupPlan {
        manifest_digest: Sha256Hex::zero(),
        members: vec![nft::Member { container: "q_out", key: Value::from("tap9902i0"), verdict: None }],
    };
    let pin = nft::decode(&table(None)).unwrap().static_digest;
    let mut stuck = nft::Runner::new(Stuck, pin, &clock);
    recovery::cleanup_all(&mut stuck, std::slice::from_ref(&other)).unwrap();
    let err = recovery::cleanup_all(&mut stuck, &[other, plans.into_iter().next().unwrap()]).unwrap_err();
    assert_eq!(err.code(), "recovery_pending");
}
/// The plan past the limit used to be written, and the directory then refused by everything
/// that reads it: the guardian, the console release and break-glass.
#[test]
fn a_full_plan_journal_refuses_the_change_and_stays_readable() {
    let node = Node::new();
    let m = manifest(ManifestKind::Activate, 1000, 120, None);
    let a = node.admit(&m, 1000, true, None).unwrap();
    for n in 0..crate::capacity::PLANS {
        let name = format!("{}.bridge", spud_proto::digest::sha256_hex(&n.to_be_bytes()));
        std::fs::write(node.dir("plans").join(name), b"").unwrap();
    }
    let err = SavedPlan::save(&node.dir("plans"), &a, &target(), &batch(), &node.lock).err().unwrap();
    assert_eq!(err.code(), "recovery_capacity");
    assert_eq!(std::fs::read_dir(node.dir("plans")).unwrap().count(), crate::capacity::PLANS);
}

// ---- The circuit breaker in front of a lease ----

use crate::breaker_gate::{self, BreakerGate, Reading, tests as breaker};
use crate::circuit_breaker::{BreakerLimits, BreakerState, ContainmentClass, ContainmentOutcome, TripReason};

/// 2027-01-15, a clock the breaker believes.
const T: i64 = 1_800_000_000;

impl Node {
    fn with_breaker() -> (Self, BreakerGate) {
        let node = Node::new();
        let gate = breaker::fresh(&node.breaker());
        (node, gate)
    }
    fn breaker(&self) -> std::path::PathBuf {
        self.dir(breaker_gate::STATE_DIR)
    }
    /// What sg-apply does with one claimed change at `now`.
    fn apply(
        &self,
        m: &ActionManifest,
        now: i64,
        current: Option<Containment>,
        runner: &mut dyn NftRunner,
        gate: Option<&mut BreakerGate>,
    ) -> Result<Containment, Rejected> {
        let a = self.admit(m, now, true, current.as_ref()).unwrap();
        self.caps().reserve(&a, &self.lock).unwrap();
        let record = crate::record::AdmittedRecord::from_admission(&a).unwrap();
        let mut journal = IntentJournal::open(&self.dir("intents")).unwrap();
        let batch = (!m.kind.is_release()).then(batch);
        let change = operation::ClaimedChange {
            root: self.root.path(),
            record: &record,
            target: &target(),
            batch: batch.as_ref(),
            clock: &At(now),
            seq: self.entries().len() as u64 + 1,
            now,
            time_trusted: true,
            lock: &self.lock,
        };
        operation::apply_claimed(a, current, &change, &mut journal, &mut self.caps(), runner, gate)
    }
    fn count(&self, sub: &str) -> usize {
        std::fs::read_dir(self.dir(sub)).unwrap().count()
    }
}
fn activate() -> ActionManifest {
    manifest(ManifestKind::Activate, T, 120, None)
}
fn release_of(c: &Containment) -> ActionManifest {
    manifest(ManifestKind::Release, T, 0, Some((c.case_id.clone(), c.lease_id)))
}
fn with<'a>(clock: &'a At, backend: Kernel) -> nft::Runner<'a, Kernel> {
    nft::Runner::new(backend, nft::decode(&table(None)).unwrap().static_digest, clock)
}
type Close = fn(&Node) -> BreakerGate;
/// Every way a breaker can be unable to allow anything, with the code it answers.
fn closed_doors() -> Vec<(&'static str, Close)> {
    fn reopen(node: &Node) -> BreakerGate {
        BreakerGate::open(&node.breaker(), BreakerLimits::default())
    }
    vec![
        ("human_approval_required", |n| {
            breaker::trip(&n.breaker());
            reopen(n)
        }),
        ("breaker_state_corrupt", |n| {
            breaker::damage(&n.breaker());
            reopen(n)
        }),
        ("breaker_state_missing", |n| {
            std::fs::remove_file(n.breaker().join(crate::circuit_breaker::STATE_FILE)).unwrap();
            reopen(n)
        }),
        ("breaker_dir_custody", |n| {
            std::fs::set_permissions(n.breaker(), std::fs::Permissions::from_mode(0o755)).unwrap();
            reopen(n)
        }),
        ("breaker_config_invalid", |_| BreakerGate::unusable("breaker_config_invalid")),
        // An outcome of this handle was lost.
        ("breaker_outcome_unrecorded", |n| {
            let mut gate = reopen(n);
            let pending = n.breaker().join("breaker.pending");
            std::fs::create_dir(&pending).unwrap();
            gate.removal(ContainmentClass::AddressBlock, "elsewhere", false, Reading { now: T, trusted: true });
            std::fs::remove_dir(&pending).unwrap();
            gate
        }),
    ]
}

#[test]
fn a_breaker_that_is_not_closed_stops_a_lease_before_anything_runs() {
    for (code, close) in closed_doors() {
        let (node, _) = Node::with_breaker();
        let mut gate = close(&node);
        let clock = At(T);
        let mut runner = kernel(&clock);
        let e = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap_err();
        assert_eq!(e.code(), code);
        assert_eq!(runner.backend().runs, 0, "{code}: no command ran");
        assert_eq!((node.count("plans"), node.count("intents")), (0, 0), "{code}: nothing was started");
        // The same change without a breaker goes ahead.
        Node::new().apply(&activate(), T, None, &mut runner, None).unwrap();
        assert!(runner.backend().seconds.is_some());
    }
}

#[test]
fn a_lease_that_cannot_be_charged_does_not_start() {
    let (node, mut gate) = Node::with_breaker();
    let clock = At(T);
    let mut runner = kernel(&clock);
    // The ceiling is free, and the charge cannot be written.
    let pending = node.breaker().join("breaker.pending");
    std::fs::create_dir(&pending).unwrap();
    let e = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap_err();
    assert_eq!((e.code(), runner.backend().runs), ("breaker_write_uncertain", 0));
    std::fs::remove_dir(&pending).unwrap();
    let at = Reading { now: T, trusted: true };
    let e = gate.reserve(ContainmentClass::HostIsolation, "fixture-guest", at).unwrap_err();
    assert_eq!((e.code(), runner.backend().runs), ("breaker_outcome_unrecorded", 0));
}

#[test]
fn a_lease_is_charged_before_its_first_command_and_settled_after() {
    let (node, mut gate) = Node::with_breaker();
    /// Looks at the breaker whenever a command runs.
    struct Watching(Kernel, std::path::PathBuf, Vec<usize>);
    impl CommandBackend for Watching {
        fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
            self.2.push(breaker::written(&self.1, ContainmentOutcome::Started));
            self.0.execute(spec)
        }
    }
    let clock = At(T);
    let pin = nft::decode(&table(None)).unwrap().static_digest;
    let mut runner = nft::Runner::new(Watching(Kernel::default(), node.breaker(), vec![]), pin, &clock);
    let m = activate();
    let a = node.admit(&m, T, true, None).unwrap();
    let record = crate::record::AdmittedRecord::from_admission(&a).unwrap();
    let mut journal = IntentJournal::open(&node.dir("intents")).unwrap();
    let change = operation::ClaimedChange {
        root: node.root.path(),
        record: &record,
        target: &target(),
        batch: Some(&batch()),
        clock: &clock,
        seq: 1,
        now: T,
        time_trusted: true,
        lock: &node.lock,
    };
    operation::apply_claimed(a, None, &change, &mut journal, &mut node.caps(), &mut runner, Some(&mut gate)).unwrap();
    let seen = &runner.backend().2;
    assert!(!seen.is_empty() && seen.iter().all(|n| *n == 1), "{seen:?}");
    assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Started), 0);
    assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Applied), 1);
}

#[test]
fn leases_that_fail_and_are_undone_trip_the_breaker_at_its_threshold() {
    let (node, mut gate) = Node::with_breaker();
    for n in 0..2 {
        let now = T + n * 3600;
        let clock = At(now);
        let mut runner = with(&clock, Kernel { refuse_adds: true, ..Kernel::default() });
        let m = manifest(ManifestKind::Activate, now, 120, None);
        let e = node.apply(&m, now, None, &mut runner, Some(&mut gate)).unwrap_err();
        assert_eq!((e.code(), runner.backend().seconds), ("activation_rolled_back", None));
        assert_eq!(breaker::state(&node.breaker()) == BreakerState::Closed, n == 0);
    }
    let state = breaker::state(&node.breaker());
    assert!(matches!(state, BreakerState::Tripped { reason: TripReason::ConsecutiveFailures, .. }), "{state:?}");
    let now = T + 10 * 3600;
    let clock = At(now);
    let mut runner = kernel(&clock);
    let m = manifest(ManifestKind::Activate, now, 120, None);
    let e = node.apply(&m, now, None, &mut runner, Some(&mut gate)).unwrap_err();
    assert_eq!((e.code(), runner.backend().runs), ("human_approval_required", 0));
}

#[test]
fn a_lease_whose_rollback_is_not_confirmed_trips_the_breaker_at_once() {
    let (node, mut gate) = Node::with_breaker();
    let clock = At(T);
    // The members in force are not those asked for, and they cannot be removed.
    let mut runner = with(&clock, Kernel { overlong: true, stuck: true, ..Kernel::default() });
    let e = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap_err();
    assert_eq!(e.code(), "activation_unverified");
    assert!(runner.backend().seconds.is_some(), "still in force");
    let state = breaker::state(&node.breaker());
    assert!(matches!(state, BreakerState::Tripped { reason: TripReason::RollbackUnconfirmed, .. }), "{state:?}");
}

/// Undone, but the record of it cannot be completed: not the same as a plain failure.
#[test]
fn a_lease_whose_rollback_cannot_be_settled_trips_the_breaker_at_once() {
    let (node, mut gate) = Node::with_breaker();
    privfile::create_private_file_excl(&node.dir("2.done"), completion::VERIFIED_ABSENT).unwrap();
    let clock = At(T);
    let mut runner = with(&clock, Kernel { refuse_adds: true, ..Kernel::default() });
    let e = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap_err();
    assert_eq!((e.code(), runner.backend().seconds), ("activation_unverified", None));
    let state = breaker::state(&node.breaker());
    assert!(matches!(state, BreakerState::Tripped { reason: TripReason::RollbackUnconfirmed, .. }), "{state:?}");
}

#[test]
fn a_renewal_passes_the_breaker_too() {
    let (node, mut gate) = Node::with_breaker();
    let clock = At(T);
    let mut runner = kernel(&clock);
    let c = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap();
    let renewal = || manifest(ManifestKind::Renew, T, 120, Some((c.case_id.clone(), c.lease_id)));
    let (ran, plans) = (runner.backend().runs, node.count("plans"));
    let e = node.apply(&renewal(), T, Some(c.clone()), &mut runner, Some(&mut gate)).unwrap_err();
    assert_eq!(e.code(), "breaker_hourly_isolation_cap");
    assert_eq!((runner.backend().runs, node.count("plans")), (ran, plans), "nothing ran");
    assert_eq!(runner.backend().seconds, Some(117), "the lease goes on to its own end");
    // Without a breaker it is applied.
    node.apply(&renewal(), T, Some(c.clone()), &mut runner, None).unwrap();
    assert_eq!(node.entries().last().unwrap().action, IntentAction::Change);
}

#[test]
fn a_lease_is_always_released_whatever_the_breaker_says() {
    for (code, close) in closed_doors() {
        let (node, mut gate) = Node::with_breaker();
        let clock = At(T);
        let mut runner = kernel(&clock);
        let c = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap();
        assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Applied), 1);
        let mut gate = close(&node);
        node.apply(&release_of(&c), T, Some(c), &mut runner, Some(&mut gate)).unwrap();
        assert_eq!(runner.backend().seconds, None, "{code}: the members are gone");
        assert_eq!(node.entries().last().unwrap().action, IntentAction::Release);
        // Noted wherever there is something sound to note it in, and nothing is closed by it.
        if matches!(code, "human_approval_required" | "breaker_outcome_unrecorded") {
            assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Released), 1, "{code}");
        }
        gate.reserve(ContainmentClass::HostIsolation, "other", Reading { now: T, trusted: true }).unwrap_err();
    }
}

#[test]
fn a_release_that_is_not_confirmed_trips_the_breaker() {
    let (node, mut gate) = Node::with_breaker();
    let clock = At(T);
    let mut runner = with(&clock, Kernel { stuck: true, ..Kernel::default() });
    let c = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap();
    let e = node.apply(&release_of(&c), T, Some(c), &mut runner, Some(&mut gate)).unwrap_err();
    assert_eq!(e.code(), "release_unverified");
    let state = breaker::state(&node.breaker());
    assert!(matches!(state, BreakerState::Tripped { reason: TripReason::RollbackUnconfirmed, .. }), "{state:?}");
}

/// Expiry and the undoing of a lease whose guest changed, by the guardian, over a breaker that
/// is tripped or damaged.
#[test]
fn the_guardian_ends_a_lease_whatever_the_breaker_says() {
    for (code, close) in closed_doors() {
        for (at, identity) in [(T + 500, &Same as &dyn LiveIdentity), (T + 1, &Drifted)] {
            let (node, mut gate) = Node::with_breaker();
            let clock = At(T);
            let mut runner = kernel(&clock);
            let m = activate();
            let deadline = {
                let c = node.apply(&m, T, None, &mut runner, Some(&mut gate)).unwrap();
                let deadline = node.entries()[0].authority_deadline.clone().unwrap();
                runner.restore_readback(&deadline).unwrap();
                privfile::create_private_file_excl(&node.dir("1.done"), completion::EFFECT_VERIFIED).unwrap();
                (c, deadline)
            };
            let (mut c, deadline) = deadline;
            let digest = m.digest().unwrap();
            let plan = SavedPlan::load(&node.dir("plans").join(format!("{digest}.bridge")), &digest).unwrap();
            let mut gate = close(&node);
            let mut store = IntentJournal::open(&node.dir("intents")).unwrap();
            let mut caps = node.caps();
            operation::guardian_from_saved(
                node.root.path(), NODE, &mut c, &deadline, &plan, &point(at, at, "first-boot"), identity, 2,
                &mut store, Some(&mut caps), &mut runner, &node.lock,
            )
            .unwrap();
            gate.lease_after_cycle(&c, Reading { now: at, trusted: true });
            assert_eq!(runner.backend().seconds, None, "{code}");
            if code == "human_approval_required" {
                assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Released), 1);
            }
        }
    }
}

/// The dispatcher has no way to an effect but through the breaker.
#[test]
fn the_dispatcher_applies_every_change_behind_the_breaker() {
    let flow = include_str!("dispatch/flow.rs");
    assert!(flow.contains("operation::apply_claimed(a, lease, &change, &mut journal, &mut caps_journal, &mut runner, gate.as_mut())"));
    for direct in ["operation::activate(", "operation::renew(", "operation::release("] {
        assert!(!flow.contains(direct), "{direct}");
    }
    // It asks before the ticket is claimed, as the verifier does before a code is spent.
    let before = |step: &str| flow.split(step).next().unwrap().matches("gate.check(").count();
    assert_eq!((before("let approval_value"), before("store.claim(")), (1, 2));
    // So it does whether a renewal is of the lease in force.
    let before = |step: &str| flow.split(step).next().unwrap().matches("profile.check_renewal(").count();
    assert_eq!((before("let approval_value"), before("store.claim(")), (1, 2));
    // And what a release removes is not worked out again from the site or the registry.
    let claimed = flow.split("store.claim(").nth(1).unwrap().split("ClaimedChange {").next().unwrap();
    assert!(claimed.contains("if kind.is_release() {\n        None\n    }"), "{claimed}");
    let admitted = flow.split("crate::durable::admit(").nth(1).unwrap().split("caps_journal.reserve(").next().unwrap();
    assert!(admitted.contains("if !a.manifest().kind.is_release() {\n            profile.batch("), "{admitted}");
}

// ---- What a crash or a full journal must not leave behind ----

/// A crash while a tombstone was written stopped the guardian, the console release and
/// break-glass from then on.
#[test]
fn a_tombstone_torn_by_a_crash_is_finished_by_the_next_retirement() {
    for torn in [&b""[..], b"spudguard.cleanup-tomb"] {
        let node = Node::new();
        let plan = CleanupPlan { manifest_digest: Sha256Hex::zero(), members: nft::members(&batch()).unwrap() };
        let path = node.dir(&format!("{}.released", plan.manifest_digest));
        let check = || reconcile::startup_at(node.root.path(), &[], std::slice::from_ref(&plan));
        privfile::create_private_file_excl(&path, torn).unwrap();
        check().expect("a plan that was about to be retired is readable");
        assert!(!reconcile::retired_at(node.root.path(), &plan.manifest_digest).unwrap());
        reconcile::retire(node.root.path(), &plan.manifest_digest).unwrap();
        assert!(reconcile::retired_at(node.root.path(), &plan.manifest_digest).unwrap());
        check().unwrap();
        // Anything else in it is still a fault.
        std::fs::write(&path, b"spudguard.cleanup-tombstone.v2\n").unwrap();
        assert_eq!(check().unwrap_err().code(), "tombstone_integrity");
        assert!(reconcile::retire(node.root.path(), &plan.manifest_digest).is_err());
    }
}

/// The lease that took the journal's last place could not be released.
#[test]
fn a_full_quota_journal_refuses_the_lease_and_not_its_release() {
    let node = Node::new();
    let clock = At(T);
    let mut runner = kernel(&clock);
    let fill = |to: usize| {
        let mut caps = node.caps();
        for _ in caps_entries(&node)..to {
            let state = caps.state().clone();
            caps.append(state, "commit", &node.lock).unwrap();
        }
    };
    fill(crate::capacity::CAPS - 40);
    let c = node.apply(&activate(), T, None, &mut runner, None).unwrap();
    fill(crate::capacity::CAPS - 4);
    let e = node.admit(&activate(), T, true, None).err().unwrap();
    assert_eq!(e.code(), "caps_journal_capacity");
    assert_eq!(caps_entries(&node), crate::capacity::CAPS - 4, "and it cost none of the room left");
    node.apply(&release_of(&c), T, Some(c), &mut runner, None).unwrap();
    assert_eq!(runner.backend().seconds, None);
    // As the dispatcher does last.
    node.caps().commit(&node.lock).unwrap();
}

/// Rebuilding a saved plan takes the site's facts. When those changed during a lease the
/// guardian failed every cycle, also after the lease was over, and the node stayed busy.
#[test]
fn a_lease_that_is_over_is_cleared_when_its_plan_cannot_be_rebuilt() {
    let node = Node::new();
    let clock = At(T);
    let mut runner = kernel(&clock);
    let m = activate();
    node.apply(&m, T, None, &mut runner, None).unwrap();
    let digest = m.digest().unwrap();
    let path = node.dir("plans").join(format!("{digest}.bridge"));
    // As if the site's facts gave another batch now.
    let body = spud_response::intent::decode_state(&std::fs::read(&path).unwrap()).unwrap();
    let mut body = body.as_object().unwrap().clone();
    body.insert("batch_digest".into(), Value::from(Sha256Hex::zero().as_str()));
    std::fs::write(&path, spud_response::intent::encode_state(&Value::Object(body)).unwrap()).unwrap();
    let why = SavedPlan::load(&path, &digest).err().unwrap();
    let plans = recovery::scan_plans(&node.dir("plans"), &node.lock).unwrap();
    let deadline = node.entries()[0].authority_deadline.clone().unwrap();
    let mut clear = |at: TimePoint| {
        let r = operation::clear_ended(node.root.path(), &plans, &digest, &deadline, &at, &mut runner, why);
        (r.into_result().map_err(|e| e.code()), runner.backend().seconds)
    };
    assert_eq!(clear(point(T + 1, T + 1, "first-boot")), (Err("recovery_binding"), Some(117)), "not while it runs");
    assert_eq!(clear(point(T + 500, T + 500, "first-boot")), (Ok(()), None));
    assert!(reconcile::retired_at(node.root.path(), &digest).unwrap());
    assert_eq!(clear(point(T + 1, 1, "second-boot")), (Ok(()), None), "and again is no harm");
}

/// A removal that fails there was the one kind that never reached the breaker.
#[test]
fn a_lease_that_is_over_and_cannot_be_cleared_trips_the_breaker() {
    use operation::ClearedEnd;
    let (node, mut gate) = Node::with_breaker();
    let clock = At(T);
    let mut runner = with(&clock, Kernel { stuck: true, ..Kernel::default() });
    let m = activate();
    node.apply(&m, T, None, &mut runner, Some(&mut gate)).unwrap();
    let digest = m.digest().unwrap();
    let plans = recovery::scan_plans(&node.dir("plans"), &node.lock).unwrap();
    let deadline = node.entries()[0].authority_deadline.clone().unwrap();
    let why = Rejected::new("recovery_binding");
    let target = target().target_id;
    let mut clear = |plans: &[CleanupPlan], at: i64, gate: &mut BreakerGate| {
        let at_point = point(at, at, "first-boot");
        let ended = operation::clear_ended(node.root.path(), plans, &digest, &deadline, &at_point, &mut runner, why);
        gate.lease_after_clearing(&target, &ended, Reading { now: at, trusted: true });
        ended
    };
    let unconfirmed = || breaker::written(&node.breaker(), ContainmentOutcome::RollbackUnconfirmed);
    // Not over: nothing was tried, so nothing failed.
    assert_eq!(clear(&plans, T + 1, &mut gate), ClearedEnd::NotEnded(why));
    assert_eq!((breaker::state(&node.breaker()), unconfirmed()), (BreakerState::Closed, 0));
    // Over, and the kernel keeps them.
    assert_eq!(clear(&plans, T + 500, &mut gate), ClearedEnd::RemovalFailed(Rejected::new("recovery_pending")));
    let state = breaker::state(&node.breaker());
    assert!(matches!(state, BreakerState::Tripped { reason: TripReason::RollbackUnconfirmed, .. }), "{state:?}");
    assert!(!reconcile::retired_at(node.root.path(), &digest).unwrap(), "it is tried again");
    // Every second, and said once.
    assert_eq!(clear(&plans, T + 501, &mut gate), ClearedEnd::RemovalFailed(Rejected::new("recovery_pending")));
    assert_eq!(unconfirmed(), 1);
    // Nothing left that says what to remove: that is no removal either.
    assert_eq!(clear(&[], T + 502, &mut gate), ClearedEnd::RemovalFailed(why));
    // Once it does go, that is noted, and the breaker stays as it is.
    let mut runner = with(&clock, Kernel { seconds: Some(117), ..Kernel::default() });
    let at = T + 503;
    let gone = operation::clear_ended(
        node.root.path(), &plans, &digest, &deadline, &point(at, at, "first-boot"), &mut runner, why,
    );
    assert_eq!((gone.clone(), runner.backend().seconds), (ClearedEnd::Cleared, None));
    gate.lease_after_clearing(&target, &gone, Reading { now: at, trusted: true });
    assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Released), 1);
    assert!(matches!(breaker::state(&node.breaker()), BreakerState::Tripped { .. }));
    // The dispatcher notes what became of it before it answers.
    let flow = include_str!("dispatch/flow.rs").split("operation::clear_ended(").nth(1).unwrap();
    let noted = flow.find("gate.lease_after_clearing(&c.target_id, &ended,").unwrap();
    assert!(noted < flow.find("ended.into_result()?").unwrap());
}

/// sg-apply killed between its reservation and its end: the next one, a new process, knew
/// nothing of it once the hour was over.
#[test]
fn a_lease_whose_end_was_never_recorded_stops_the_next_one_and_no_release() {
    // As sg-apply, a new program, some days on: whether it ran, and anything in the kernel.
    let try_lease = |node: &Node, days: i64| {
        let now = T + days * 86_400;
        let mut gate = BreakerGate::open(&node.breaker(), BreakerLimits::default());
        let clock = At(now);
        let mut runner = kernel(&clock);
        let m = manifest(ManifestKind::Activate, now, 120, None);
        let r = node.apply(&m, now, None, &mut runner, Some(&mut gate));
        (r.map(drop).map_err(|e| e.code()), runner.backend().runs > 0)
    };
    // Killed, and an end that could not be written.
    for killed in [true, false] {
        let (node, mut gate) = Node::with_breaker();
        let clock = At(T);
        let mut runner = kernel(&clock);
        let c = node.apply(&activate(), T, None, &mut runner, None).unwrap();
        let at = Reading { now: T, trusted: true };
        let place = gate.reserve(ContainmentClass::HostIsolation, &target().target_id, at).unwrap();
        if !killed {
            let pending = node.breaker().join("breaker.pending");
            std::fs::create_dir(&pending).unwrap();
            gate.settle(place, ContainmentOutcome::RollbackUnconfirmed, at);
            std::fs::remove_dir(&pending).unwrap();
        }
        drop(gate);
        assert_eq!(try_lease(&node, 2), (Err("breaker_unsettled_action"), false));
        // The release is done first and asks nobody, and is not what opens it again.
        let mut gate = BreakerGate::open(&node.breaker(), BreakerLimits::default());
        node.apply(&release_of(&c), T, Some(c), &mut runner, Some(&mut gate)).unwrap();
        assert_eq!(runner.backend().seconds, None, "the members are gone");
        assert_eq!(node.entries().last().unwrap().action, IntentAction::Release);
        assert_eq!(try_lease(&node, 3), (Err("breaker_unsettled_action"), false));
        let mut store = crate::circuit_breaker::CircuitBreakerStore::open(&node.breaker(), BreakerLimits::default());
        store.operator_reset("looked at the node", T + 4 * 86_400).unwrap();
        assert_eq!(try_lease(&node, 4), (Ok(()), true));
    }
}

// ---- Q1: isolated, but for the listed service clients ----

/// The keys a batch puts in one container, without the port name each starts with.
fn keys(batch: &Batch, container: &str) -> Vec<String> {
    let members = nft::members(batch).unwrap();
    let rows = members.iter().filter(|m| m.container == container).map(|m| {
        let parts = m.key.get("concat").and_then(Value::as_array).cloned().unwrap_or_else(|| vec![m.key.clone()]);
        let parts: Vec<_> = parts.iter().skip(1).map(|p| p.as_str().unwrap().to_owned()).collect();
        parts.join(" ")
    });
    let mut rows: Vec<_> = rows.collect();
    rows.sort_unstable();
    rows
}
fn restrict(at: i64) -> ActionManifest {
    manifest(ManifestKind::Activate, at, 120, None)
}
fn renewal_of(c: &Containment, at: i64) -> ActionManifest {
    manifest(ManifestKind::Renew, at, 120, Some((c.case_id.clone(), c.lease_id)))
}
impl Node {
    /// One guardian pass over what [`Node::apply`] left, all of it read back from disk.
    fn pass(
        &self,
        m: &ActionManifest,
        c: &mut Containment,
        at: i64,
        identity: &dyn LiveIdentity,
        runner: &mut nft::Runner<'_, Kernel>,
    ) -> Result<crate::guardian::Outcome, Rejected> {
        let digest = m.digest().unwrap();
        let plan = SavedPlan::load(&self.dir("plans").join(format!("{digest}.bridge")), &digest).unwrap();
        let of_this = |i: &&spud_response::intent::Intent| i.manifest_digest.as_ref() == Some(&digest);
        let entries = self.entries();
        let deadline = entries.iter().find(of_this).unwrap().authority_deadline.clone().unwrap();
        runner.restore_readback(&deadline).unwrap();
        let seq = entries.len() as u64 + 1;
        let mut store = IntentJournal::open(&self.dir("intents")).unwrap();
        operation::guardian_from_saved(
            self.root.path(),
            NODE,
            c,
            &deadline,
            &plan,
            &point(at, at, "first-boot"),
            identity,
            seq,
            &mut store,
            Some(&mut self.caps()),
            runner,
            &self.lock,
        )
    }
    fn done(&self, seq: u64) {
        privfile::create_private_file_excl(&self.dir(&format!("{seq}.done")), completion::EFFECT_VERIFIED).unwrap();
    }
    fn restarts(&self) -> Result<(), Rejected> {
        let plans = recovery::scan_plans(&self.dir("plans"), &self.lock)?;
        reconcile::startup_at(self.root.path(), &self.entries(), &plans).map(drop)
    }
}

#[test]
fn a_restricted_guest_is_reached_by_its_listed_clients_and_nobody_else() {
    let _q1 = Restricted::new();
    let workstation = "192.0.2.139 tcp 22";
    let (q1, q2) = (batch_of(&target(), QuarantineLevel::Q1), batch_of(&target(), QuarantineLevel::Q2));
    let served = format!("{CLIENT} tcp 443");
    for name in ["init_in4", "reply_out4"] {
        assert_eq!(keys(&q1, name), [workstation, &served], "{name}");
        assert_eq!(keys(&q2, name), [workstation], "{name}");
    }
    // Only the registry's client is added: who it may call, its address and its DHCP are as at Q2.
    for name in ["init_out4", "reply_in4"] {
        assert_eq!(keys(&q1, name), ["192.0.2.89 tcp 1514"], "{name}");
    }
    let alike = [
        "q_out",
        "q_in",
        "id_mac",
        "id_ip4",
        "id_arp",
        "id_ip4_in",
        "id_arp_in",
        "routed_mac",
        "init_out4",
        "reply_in4",
        "dhcp_out",
        "dhcp_gateway",
        "dhcp_in",
    ];
    for name in alike {
        assert!(!keys(&q1, name).is_empty(), "{name}");
        assert_eq!(keys(&q1, name), keys(&q2, name), "{name}");
    }
    // A client elsewhere is reached through the gateway.
    for name in ["arp_out", "arp_in"] {
        assert!(keys(&q1, name).contains(&"192.0.2.1".to_owned()), "{name}");
    }
    // Every member is in one of those, and none is for DNS.
    let mut named: Vec<_> = alike.into();
    named.extend(["init_in4", "reply_out4", "arp_out", "arp_in"]);
    assert!(nft::members(&q1).unwrap().iter().all(|m| named.contains(&m.container)));
    let text = String::from_utf8(nft::render(&q1, Some(117)).unwrap()).unwrap();
    assert!(!text.contains(" . 53 "), "{text}");
    assert!(text.contains(&format!(". {CLIENT} . tcp . 443 timeout 117s")), "{text}");
}

#[test]
fn a_listed_client_that_is_protected_stops_the_restriction() {
    let _q1 = Restricted::new();
    for (ip, port, code) in [
        ("192.0.2.89", 443, "allowance_protected_peer"),
        ("192.0.2.1", 443, "allowance_protected_peer"),
        (CLIENT, 22, "allowance_protected_port"),
        (CLIENT, 8006, "allowance_protected_port"),
        (CLIENT, 1514, "allowance_protected_port"),
        (CLIENT, 1515, "allowance_protected_port"),
        (CLIENT, 53, "allowance_protected_port"),
        (CLIENT, 0, "allowance_protected_port"),
        ("198.51.100.0", 443, "allowance_protected_peer"),
        ("198.51.100.255", 443, "allowance_protected_peer"),
        ("0.0.0.0", 443, "allowance_protected_peer"),
        ("224.0.0.1", 443, "allowance_protected_peer"),
    ] {
        let mut t = target();
        t.allowances.q1_service_in = vec![ServiceFlow { client_ip: ip.parse().unwrap(), port, proto: L4Proto::Tcp }];
        let e = try_batch(&t, QuarantineLevel::Q1, 120).unwrap_err();
        assert_eq!(e.code(), code, "{ip} {port}");
    }
    // And no set anyone else made up is rendered.
    let denylist = spud_response::denylist::Denylist::compiled();
    let mut set = spud_response::allowance::resolve(&target(), QuarantineLevel::Q1, &[], &denylist).unwrap();
    set.elements.insert(spud_response::allowance::Element::InitIn4 {
        saddr: "198.51.100.21".parse().unwrap(),
        proto: L4Proto::Tcp,
        dport: 443,
    });
    spud_response::allowance::check_compiled(&set).expect("a tuple of a compiled class");
    let e = Batch::build(&target(), set, LeaseMode::Lease, Some(120)).unwrap_err();
    assert_eq!(e.code(), "allowances_digest_mismatch", "and yet not one the registry lists");
}

/// In the kernel's sets it lets nothing through, and no listing with it in would be accepted:
/// the node could neither check the lease nor remove it.
#[test]
fn a_listed_client_that_is_not_tcp_is_refused_before_anything_is_in_force() {
    let _q1 = Restricted::new();
    let mut t = target();
    t.allowances.q1_service_in =
        vec![ServiceFlow { client_ip: CLIENT.parse().unwrap(), port: 443, proto: L4Proto::Udp }];
    assert_eq!(try_batch(&t, QuarantineLevel::Q1, 120).unwrap_err().code(), "bridge_service_protocol");
    try_batch(&t, QuarantineLevel::Q2, 120).unwrap();
}

/// The kernel lets a flow in from the gateway's MAC alone. A client on the guest's own segment
/// would never be let in, and the guest could have called out to it.
#[test]
fn a_listed_client_on_the_guests_own_segment_is_refused_before_anything_is_in_force() {
    use spud_response::allowance::Element;
    let _q1 = Restricted::new();
    let flow = |ip: &str| ServiceFlow { client_ip: ip.parse().unwrap(), port: 443, proto: L4Proto::Tcp };
    for beside in ["192.0.2.2", "192.0.2.76", "192.0.2.254"] {
        for flows in [vec![flow(beside)], vec![flow(CLIENT), flow(beside)]] {
            let mut t = target();
            t.allowances.q1_service_in = flows;
            assert_eq!(try_batch(&t, QuarantineLevel::Q1, 120).unwrap_err().code(), "bridge_service_same_segment");
            // That is what would have gone in, and no batch says it, to remove it or otherwise.
            let denylist = spud_response::denylist::Denylist::compiled();
            let set = spud_response::allowance::resolve(&t, QuarantineLevel::Q1, &[], &denylist).unwrap();
            assert!(set.elements.contains(&Element::ArpOut(beside.parse().unwrap())));
            let e = Batch::cleanup(&t, set, LeaseMode::Lease, Some(120)).unwrap_err();
            assert_eq!(e.code(), "bridge_service_same_segment");
            // It can be isolated.
            let q2 = batch_of(&t, QuarantineLevel::Q2);
            assert!(nft::members(&q2).unwrap().iter().all(|m| !format!("{:?}", m.key).contains(beside)));
        }
    }
    // Any segment the guest has an address on.
    let mut t = target();
    t.ipv4.push("198.51.100.110".parse().unwrap());
    assert_eq!(try_batch(&t, QuarantineLevel::Q1, 120).unwrap_err().code(), "bridge_service_same_segment");
    // One behind the gateway gets in, and is asked for there.
    let routed = batch_of(&target(), QuarantineLevel::Q1);
    assert!(!keys(&routed, "arp_out").contains(&CLIENT.to_owned()));
    assert!(keys(&routed, "init_in4").contains(&format!("{CLIENT} tcp 443")));
}

#[test]
fn a_restricted_lease_is_a_minute_at_least_and_half_an_hour_at_most() {
    let _q1 = Restricted::new();
    for (seconds, q1, q2) in
        [(1, false, true), (59, false, true), (60, true, true), (1800, true, true), (1801, false, false)]
    {
        assert_eq!(try_batch(&target(), QuarantineLevel::Q1, seconds).is_ok(), q1, "{seconds}");
        assert_eq!(try_batch(&target(), QuarantineLevel::Q2, seconds).is_ok(), q2, "{seconds}");
        let mut m = restrict(T);
        m.seconds = Some(seconds);
        let code = crate::bridge::check_profile(&m).err().map(|e| e.code());
        assert_eq!(code, (!q1).then_some("lease_duration"), "{seconds}");
    }
}

/// What the executor takes at each level, whatever else is signed.
#[test]
fn restriction_is_activated_renewed_and_released_and_nothing_more() {
    use ManifestKind as K;
    let _q1 = Restricted::new();
    let all = [
        K::Activate,
        K::Hold,
        K::Renew,
        K::Release,
        K::ReleaseHold,
        K::Escalate,
        K::Stepdown,
        K::AmendAllowance,
        K::Resume,
        K::Freeze,
        K::Unfreeze,
        K::Preserve,
        K::RemediateApply,
        K::RevertS1,
        K::EscalateRevertS1,
    ];
    for level in [QuarantineLevel::Q0, QuarantineLevel::Q1, QuarantineLevel::Q2, QuarantineLevel::Q3] {
        for kind in all {
            let mut m = restrict(T);
            (m.kind, m.level) = (kind, level);
            let taken = match level {
                QuarantineLevel::Q1 => matches!(kind, K::Activate | K::Renew | K::Release),
                QuarantineLevel::Q2 => matches!(kind, K::Activate | K::Renew | K::Release | K::Unfreeze),
                _ => false,
            };
            let code = crate::bridge::check_profile(&m).err().map(|e| e.code());
            assert_eq!(code, (!taken).then_some("bridge_profile_unsupported"), "{kind:?} {level:?}");
        }
    }
    let mut m = restrict(T);
    m.mode = LeaseMode::Hold;
    assert_eq!(crate::bridge::check_profile(&m).unwrap_err().code(), "bridge_profile_unsupported");
    let mut m = restrict(T);
    m.layers = vec![Layer::BridgeNft, Layer::Unifi];
    assert_eq!(crate::bridge::check_profile(&m).unwrap_err().code(), "bridge_profile_unsupported");
    // Nothing is amended at Q1, and Q3 makes no batch.
    let denylist = spud_response::denylist::Denylist::compiled();
    let more =
        spud_response::allowance::Amendment { class: spud_response::allowance::AllowanceClass::AptCache, ttl_s: 60 };
    let e = spud_response::allowance::resolve(&target(), QuarantineLevel::Q1, &[more], &denylist).unwrap_err();
    assert_eq!(e.code(), "amend_q2_only");
    assert!(try_batch(&target(), QuarantineLevel::Q3, 120).is_err());
}

/// Admitted, ticketed, applied, read back, kept, renewed and expired.
#[test]
fn a_restricted_lease_runs_its_whole_course() {
    let _q1 = Restricted::new();
    let _port = spud_response::denylist::test_sensor_port(8514);
    let (node, mut gate) = Node::with_breaker();
    let clock = At(T);
    let mut runner = kernel(&clock);
    let m = restrict(T);
    let mut c = node.apply(&m, T, None, &mut runner, Some(&mut gate)).unwrap();
    node.done(1);
    assert_eq!((c.level, runner.backend().seconds), (QuarantineLevel::Q1, Some(117)));
    assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Applied), 1);
    // The sensor reports on to the collector, and only there.
    for name in ["init_out4", "reply_in4"] {
        assert_eq!(keys(&batch(), name), ["192.0.2.89 tcp 1514", "192.0.2.89 tcp 8514"], "{name}");
    }
    // Every record of it can be read again.
    assert_eq!(node.entries()[0].level, QuarantineLevel::Q1);
    let digest = m.digest().unwrap();
    let plan = SavedPlan::load(&node.dir("plans").join(format!("{digest}.bridge")), &digest).unwrap();
    assert_eq!((plan.batch().level(), plan.batch().digest()), (QuarantineLevel::Q1, batch().digest()));
    node.restarts().unwrap();

    let out = node.pass(&m, &mut c, T, &Same, &mut runner).unwrap();
    assert!((out.decision, out.effects_verified) == (Decision::Keep, true) && c.state.is_active());
    // A renewal, which the breaker's hourly ceiling would refuse.
    let renewal = renewal_of(&c, T);
    let mut c = node.apply(&renewal, T, Some(c), &mut runner, None).unwrap();
    node.done(2);
    let last = node.entries().pop().unwrap();
    assert_eq!((last.action, last.level), (IntentAction::Change, QuarantineLevel::Q1));
    node.restarts().unwrap();

    let out = node.pass(&renewal, &mut c, T + 500, &Same, &mut runner).unwrap();
    assert!(out.effects_verified && c.state.is_terminal(), "{:?}", out.decision);
    gate.lease_after_cycle(&c, Reading { now: T + 500, trusted: true });
    assert_eq!(runner.backend().seconds, None, "the members are gone");
    assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Released), 1);
    assert_eq!(completion::first_uncertain(node.root.path(), &node.entries()), None);
    node.restarts().unwrap();
    assert_eq!(node.caps().state().records().len(), 1, "one lease was charged");
}

#[test]
fn a_restricted_lease_ends_on_a_signed_release_or_when_the_guest_changes() {
    let _q1 = Restricted::new();
    let clock = At(T);
    let (node, mut gate) = Node::with_breaker();
    let mut runner = kernel(&clock);
    let c = node.apply(&restrict(T), T, None, &mut runner, Some(&mut gate)).unwrap();
    node.apply(&release_of(&c), T, Some(c), &mut runner, Some(&mut gate)).unwrap();
    assert_eq!(runner.backend().seconds, None);
    assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Released), 1);
    let last = node.entries().pop().unwrap();
    assert_eq!((last.action, last.level), (IntentAction::Release, QuarantineLevel::Q1));

    let node = Node::new();
    let mut runner = kernel(&clock);
    let m = restrict(T);
    let mut c = node.apply(&m, T, None, &mut runner, None).unwrap();
    node.done(1);
    let out = node.pass(&m, &mut c, T, &Drifted, &mut runner).unwrap();
    assert_eq!((out.decision, runner.backend().seconds), (Decision::Release, None));
    assert!(c.state.is_terminal());
}

/// The guardian compares the kernel with the signed registry's clients, member by member.
#[test]
fn the_guardian_notices_a_client_that_is_not_the_listed_one() {
    let _q1 = Restricted::new();
    let listed = batch();
    let matches =
        |other: &Batch| nft::decode(&table_of(other, Some(117))).unwrap().matches(&listed, 117, false).unwrap();
    assert!(matches(&listed));
    let flow = |ip: &str, port| ServiceFlow { client_ip: ip.parse().unwrap(), port, proto: L4Proto::Tcp };
    for flows in [
        vec![],
        vec![flow("198.51.100.21", 443)],
        vec![flow(CLIENT, 8443)],
        vec![flow(CLIENT, 443), flow("198.51.100.21", 443)],
    ] {
        let mut t = target();
        t.allowances.q1_service_in = flows.clone();
        assert!(!matches(&batch_of(&t, QuarantineLevel::Q1)), "{flows:?}");
    }
    assert!(!matches(&batch_of(&target(), QuarantineLevel::Q2)));
    // As one pass of it: the kernel has the isolation's members, the lease is a restriction.
    let node = Node::new();
    let clock = At(T);
    let mut runner = kernel(&clock);
    let m = restrict(T);
    let mut c = node.apply(&m, T, None, &mut runner, None).unwrap();
    node.done(1);
    LEVEL.set(QuarantineLevel::Q2);
    let e = node.pass(&m, &mut c, T, &Same, &mut runner).unwrap_err();
    LEVEL.set(QuarantineLevel::Q1);
    assert_eq!(e.code(), "guardian_readback_failed");
    node.pass(&m, &mut c, T, &Same, &mut runner).expect("as it was");
    // A lease that says another level than its plan is nobody's.
    c.level = QuarantineLevel::Q2;
    let e = node.pass(&m, &mut c, T, &Same, &mut runner).unwrap_err();
    assert_eq!(e.code(), "bridge_profile_unsupported");
}

#[test]
fn a_ticket_for_one_level_does_not_do_for_the_other() {
    use crate::record::AdmittedRecord;
    let _q1 = Restricted::new();
    let node = Node::new();
    let activation = restrict(T);
    let a = node.admit(&activation, T, true, None).unwrap();
    let record = AdmittedRecord::from_admission(&a).unwrap();
    operation::check_record(&record, &a).unwrap();
    let mut raw = record.encode();
    assert_eq!(raw[5], 1);
    raw[5] = 2;
    let other = AdmittedRecord::parse(&raw).unwrap();
    assert_eq!(operation::check_record(&other, &a).unwrap_err().code(), "local_authority_mismatch");
    // Nor is a lease at one level renewed at the other.
    let node = Node::new();
    let clock = At(T);
    let c = node.apply(&activation, T, None, &mut kernel(&clock), None).unwrap();
    let mut m = renewal_of(&c, T);
    m.level = QuarantineLevel::Q2;
    m.allowances_digest = batch_of(&target(), QuarantineLevel::Q2).allowances().digest();
    let m = spud_response::manifest::seal(m).unwrap();
    assert_eq!(node.admit(&m, T, true, Some(&c)).unwrap_err().code(), "level_mismatch");
    // And a set the registry does not give is not admitted at all.
    let mut m = restrict(T);
    m.allowances_digest = batch_of(&target(), QuarantineLevel::Q2).allowances().digest();
    let m = spud_response::manifest::seal(m).unwrap();
    assert_eq!(Node::new().admit(&m, T, true, None).unwrap_err().code(), "allowances_digest_mismatch");
}

/// Restriction and isolation are the same containment to the breaker.
#[test]
fn the_breaker_counts_a_restriction_as_it_counts_an_isolation() {
    for (first, second) in [(QuarantineLevel::Q1, QuarantineLevel::Q2), (QuarantineLevel::Q2, QuarantineLevel::Q1)] {
        let _q1 = Restricted::new();
        LEVEL.set(first);
        let (node, mut gate) = Node::with_breaker();
        let clock = At(T);
        let mut runner = kernel(&clock);
        let c = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap();
        node.apply(&release_of(&c), T, Some(c), &mut runner, Some(&mut gate)).unwrap();
        LEVEL.set(second);
        let runs = runner.backend().runs;
        // Within the hour, and past what the quotas ask between two incidents.
        let m = manifest(ManifestKind::Activate, T + 1800, 120, None);
        let e = node.apply(&m, T + 1800, None, &mut runner, Some(&mut gate)).unwrap_err();
        assert_eq!((e.code(), runner.backend().runs), ("breaker_hourly_isolation_cap", runs), "{second:?}");
    }
    let _q1 = Restricted::new();
    for (code, close) in closed_doors() {
        let (node, _) = Node::with_breaker();
        let mut gate = close(&node);
        let clock = At(T);
        let mut runner = kernel(&clock);
        let e = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap_err();
        assert_eq!((e.code(), runner.backend().runs, node.count("plans")), (code, 0, 0));
        // One in force is released all the same.
        let (node, _) = Node::with_breaker();
        let mut gate = close(&node);
        let c = node.apply(&activate(), T, None, &mut runner, None).unwrap();
        node.apply(&release_of(&c), T, Some(c), &mut runner, Some(&mut gate)).unwrap();
        assert_eq!(runner.backend().seconds, None, "{code}");
    }
}

#[test]
fn a_restriction_that_fails_is_undone_and_counted() {
    let _q1 = Restricted::new();
    let (node, mut gate) = Node::with_breaker();
    let clock = At(T);
    let mut runner = with(&clock, Kernel { overlong: true, stuck: true, ..Kernel::default() });
    let e = node.apply(&activate(), T, None, &mut runner, Some(&mut gate)).unwrap_err();
    assert_eq!(e.code(), "activation_unverified");
    let state = breaker::state(&node.breaker());
    assert!(matches!(state, BreakerState::Tripped { reason: TripReason::RollbackUnconfirmed, .. }), "{state:?}");
}

#[test]
fn a_journal_with_a_level_the_executor_does_not_do_fences_the_node() {
    let _q1 = Restricted::new();
    let node = Node::new();
    let clock = At(T);
    node.apply(&activate(), T, None, &mut kernel(&clock), None).unwrap();
    let plans = recovery::scan_plans(&node.dir("plans"), &node.lock).unwrap();
    let mut entries = node.entries();
    reconcile::startup_at(node.root.path(), &entries, &plans).unwrap();
    entries[0].level = QuarantineLevel::Q3;
    let e = reconcile::startup_at(node.root.path(), &entries, &plans).unwrap_err();
    assert_eq!(e.code(), "bridge_profile_unsupported");
}

// ---- The sensor's port ----

/// At both levels the sensor's port is a member like the others: rendered, read back, saved.
#[test]
fn a_sensor_port_is_rendered_read_back_and_kept() {
    let _q1 = Restricted::new();
    for level in [QuarantineLevel::Q1, QuarantineLevel::Q2] {
        // Q2 here is of the same machine, which reports to the collector.
        let t = served_target();
        let plain = batch_of(&t, level);
        let port = spud_response::denylist::test_sensor_port(8514);
        let with = batch_of(&t, level);
        for name in ["init_out4", "reply_in4"] {
            assert_eq!(keys(&plain, name), ["192.0.2.89 tcp 1514"], "{name}");
            assert_eq!(keys(&with, name), ["192.0.2.89 tcp 1514", "192.0.2.89 tcp 8514"], "{name}");
        }
        let text = String::from_utf8(nft::render(&with, Some(117)).unwrap()).unwrap();
        assert_eq!(text.matches(". 192.0.2.89 . tcp . 8514 timeout 117s").count(), 2, "{text}");
        assert!(!text.contains("1515"), "{text}");
        let read = |b: &Batch| nft::decode(&table_of(b, Some(117))).unwrap();
        assert!(read(&with).matches(&with, 117, false).unwrap());
        assert!(!read(&plain).matches(&with, 117, false).unwrap(), "a port the kernel lacks");
        assert!(!read(&with).matches(&plain, 117, false).unwrap(), "a port the site does not name");
        assert!(read(&with).matches(&with, 117, true).is_ok_and(|gone| !gone));
        drop(port);
        assert_eq!(batch_of(&t, level).digest(), plain.digest(), "and nothing of it stays");
    }
}

/// A plan saved with the port is not another plan when the site's port changes: the guardian
/// refuses it, and once the lease is over clears it by its saved members.
#[test]
fn a_sensor_port_changed_during_a_lease_does_not_change_its_plan() {
    let _q1 = Restricted::new();
    let port = spud_response::denylist::test_sensor_port(8514);
    let node = Node::new();
    let clock = At(T);
    let mut runner = kernel(&clock);
    let m = restrict(T);
    let mut c = node.apply(&m, T, None, &mut runner, None).unwrap();
    node.done(1);
    node.pass(&m, &mut c, T, &Same, &mut runner).unwrap();
    let digest = m.digest().unwrap();
    let load = || SavedPlan::load(&node.dir("plans").join(format!("{digest}.bridge")), &digest).map(drop);
    drop(port);
    let why = load().unwrap_err();
    assert_eq!(why.code(), "recovery_binding");
    let changed = spud_response::denylist::test_sensor_port(8515);
    assert_eq!(load().unwrap_err().code(), "recovery_binding");
    drop(changed);
    let plans = recovery::scan_plans(&node.dir("plans"), &node.lock).unwrap();
    let deadline = node.entries()[0].authority_deadline.clone().unwrap();
    let over = point(T + 500, T + 500, "first-boot");
    let ended = operation::clear_ended(node.root.path(), &plans, &digest, &deadline, &over, &mut runner, why);
    assert_eq!((ended, runner.backend().seconds), (operation::ClearedEnd::Cleared, None));
}

/// It was said to be a listed client the bridge cannot let in, of a plan that is not the one read.
#[test]
fn a_plan_that_is_not_the_one_saved_is_said_to_be_so_whatever_one_level_cannot_build() {
    let _q1 = Restricted::new();
    let node = Node::new();
    let digest = Sha256Hex::zero();
    let mut t = target();
    t.allowances.q1_service_in[0].proto = L4Proto::Udp;
    let path = node.dir("plans").join(format!("{digest}.bridge"));
    SavedPlan::write(&node.dir("plans"), &digest, &t, &batch_of(&t, QuarantineLevel::Q2)).unwrap();
    SavedPlan::load(&path, &digest).unwrap();
    for (levels, code) in [
        (vec![QuarantineLevel::Q1, QuarantineLevel::Q2], "recovery_binding"),
        (vec![QuarantineLevel::Q2, QuarantineLevel::Q1], "recovery_binding"),
        (vec![QuarantineLevel::Q2], "recovery_binding"),
        // Where there is no other level to have been saved, that is what is wrong with it.
        (vec![QuarantineLevel::Q1], "bridge_service_protocol"),
    ] {
        t.levels = levels;
        let mut v = spud_response::intent::decode_state(&std::fs::read(&path).unwrap()).unwrap();
        let o = v.as_object_mut().unwrap();
        o.insert("batch_digest".into(), Value::from(Sha256Hex::zero().as_str()));
        o.insert("target".into(), spud_proto::to_value(&t).unwrap());
        std::fs::write(&path, spud_response::intent::encode_state(&v).unwrap()).unwrap();
        assert_eq!(SavedPlan::load(&path, &digest).err().unwrap().code(), code, "{:?}", t.levels);
    }
}

// ---- A site that changes during a lease ----

/// A kernel that keeps each element it is given until it is told to drop that one: by container
/// and key, its seconds and verdict.
#[derive(Default)]
struct Elements(BTreeMap<(String, String), (u32, Option<String>)>);
impl CommandBackend for Elements {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        if spec.argv.first().unwrap() == "-j" {
            let rows = self.0.iter().map(|((container, key), (seconds, verdict))| {
                let mut parts: Vec<_> = key.replace('"', "").split(" . ").map(Value::from).collect();
                let key = match parts.len() {
                    1 => parts.remove(0),
                    _ => Value::Object(map_of([("concat", Value::Array(parts))])),
                };
                (container.clone(), key, verdict.clone(), *seconds)
            });
            return Ok(listing(rows.collect()));
        }
        for line in std::str::from_utf8(&spec.stdin).unwrap().lines() {
            let (head, body) = line.strip_suffix(" }").unwrap().split_once(" { ").unwrap();
            let (verb, container) = head.split_once(" element bridge spudguard_contain ").unwrap();
            let (key, timed) = body.split_once(" timeout ").unwrap_or((body, ""));
            let at = (container.to_owned(), key.to_owned());
            if verb == "destroy" {
                self.0.remove(&at);
                continue;
            }
            let (seconds, verdict) = timed.split_once('s').unwrap();
            let verdict = verdict.strip_prefix(" : jump ").map(str::to_owned);
            self.0.insert(at, (seconds.parse().unwrap(), verdict));
        }
        Ok(vec![])
    }
}
fn elements(clock: &At) -> nft::Runner<'_, Elements> {
    nft::Runner::new(Elements::default(), nft::decode(&table(None)).unwrap().static_digest, clock)
}
/// The site as the sensor's port in it changes.
#[derive(Default)]
struct Site(Option<spud_response::denylist::TestSensorPort>);
impl Site {
    fn names(&mut self, port: Option<u16>) {
        self.0 = None;
        self.0 = port.map(spud_response::denylist::test_sensor_port);
    }
}
/// The sensor's port when a lease began, and during it.
const MOVES: [(Option<u16>, Option<u16>); 3] = [(None, Some(8514)), (Some(8514), Some(8515)), (Some(8514), None)];

/// Every way such a lease can still end.
#[derive(Clone, Copy, Debug)]
enum WayOut {
    Guardian,
    Console,
    BreakGlass,
    Signed,
    /// Renewed, once the site is what it was.
    Back,
}

/// The renewal was journalled, and from then on every role refused at its start: the guardian,
/// the console release and break-glass too.
#[test]
fn a_renewal_after_the_sensor_port_changed_is_refused_and_bricks_nothing() {
    use WayOut::*;
    let _q1 = Restricted::new();
    let mut site = Site::default();
    for ((was, now), out) in
        MOVES.into_iter().flat_map(|m| [Guardian, Console, BreakGlass, Signed, Back].map(|o| (m, o)))
    {
        let what = format!("{was:?} to {now:?}, {out:?}");
        site.names(was);
        let (node, mut gate) = Node::with_breaker();
        let clock = At(T);
        let mut runner = elements(&clock);
        let m = restrict(T);
        let c = node.apply(&m, T, None, &mut runner, None).unwrap();
        node.done(1);
        let held = runner.backend().0.clone();
        assert_eq!(held.keys().any(|(_, key)| key.ends_with(" 8514")), was.is_some(), "{what}");

        site.names(now);
        for gate in [None, Some(&mut gate)] {
            let e = node.apply(&renewal_of(&c, T), T, Some(c.clone()), &mut runner, gate).unwrap_err();
            assert_eq!(e.code(), "renewal_plan_changed", "{what}");
        }
        assert_eq!((node.count("plans"), node.entries().len()), (1, 1), "{what}: no plan, no intent");
        assert_eq!(runner.backend().0, held, "{what}: the lease goes on to its own end");
        for charged in [ContainmentOutcome::Started, ContainmentOutcome::ApplyFailed] {
            assert_eq!(breaker::written(&node.breaker(), charged), 0, "{what}: charged nothing");
        }
        node.restarts().unwrap();

        let digest = m.digest().unwrap();
        match out {
            Guardian => {
                let plans = recovery::scan_plans(&node.dir("plans"), &node.lock).unwrap();
                let why = SavedPlan::load(&node.dir("plans").join(format!("{digest}.bridge")), &digest).err().unwrap();
                let deadline = node.entries()[0].authority_deadline.clone().unwrap();
                let mut cycle = |at: i64| {
                    let at = point(at, at, "first-boot");
                    operation::clear_ended(node.root.path(), &plans, &digest, &deadline, &at, &mut runner, why)
                };
                assert_eq!(cycle(T + 1), operation::ClearedEnd::NotEnded(why), "{what}");
                assert_eq!(cycle(T + 500), operation::ClearedEnd::Cleared, "{what}");
            }
            Console | BreakGlass => {
                let config = crate::config::LocalConfig {
                    approver: spud_response::approval_methods::ApprovalMethod::CodePerNode,
                    gateway_mac: "02:00:00:00:ff:01".into(),
                    digest: Sha256Hex::zero(),
                    static_pin: nft::decode(&table(None)).unwrap().static_digest,
                    node: NODE.into(),
                    state_root: node.root.path().into(),
                    qualification_digest: Sha256Hex::zero(),
                    document_wait_seconds: 0,
                    circuit_breaker: crate::config::BreakerSetting::Off,
                };
                let lease = c.lease_id.to_string();
                let lease = matches!(out, Console).then_some(lease.as_str());
                crate::local::console_cleanup_with(&config, lease, &node.lock, &mut runner).unwrap();
            }
            Signed => drop(node.apply(&release_of(&c), T, Some(c), &mut runner, None).unwrap()),
            Back => {
                site.names(was);
                let c = node.apply(&renewal_of(&c, T), T, Some(c), &mut runner, None).unwrap();
                assert!(c.state.is_active(), "{what}");
                assert_eq!(node.entries().last().unwrap().action, IntentAction::Change);
            }
        }
        assert_eq!(runner.backend().0.is_empty(), !matches!(out, Back), "{what}: what is left");
        node.restarts().unwrap();
    }
}

/// The release removed what the site says now, and the rest stayed in the kernel: an uncertain
/// removal, and a node that takes nothing more.
#[test]
fn a_signed_release_removes_what_went_in_whatever_the_site_says_by_then() {
    let _q1 = Restricted::new();
    let mut site = Site::default();
    for (was, now) in MOVES {
        site.names(was);
        let (node, mut gate) = Node::with_breaker();
        let clock = At(T);
        let mut runner = elements(&clock);
        let c = node.apply(&restrict(T), T, None, &mut runner, Some(&mut gate)).unwrap();
        node.done(1);
        site.names(now);
        let c = node.apply(&release_of(&c), T, Some(c), &mut runner, Some(&mut gate)).unwrap();
        assert_eq!(c.state, spud_response::containment::ContainmentState::ReleasedVerified);
        assert!(runner.backend().0.is_empty(), "{was:?} to {now:?}: {:?}", runner.backend().0);
        assert_eq!(breaker::written(&node.breaker(), ContainmentOutcome::Released), 1);
        assert_eq!(breaker::state(&node.breaker()), BreakerState::Closed);
        node.done(2);
        assert_eq!(completion::first_uncertain(node.root.path(), &node.entries()), None);
        node.restarts().unwrap();
    }
}

/// What it cannot read, or is not this lease's, it does not guess at.
#[test]
fn a_signed_release_without_its_saved_plan_changes_nothing() {
    let _q1 = Restricted::new();
    type Damage = fn(&Path);
    let cases: [(&str, Damage); 4] = [
        ("recovery_read_failed", |p| std::fs::remove_file(p).unwrap()),
        ("state_integrity", |p| {
            let raw = std::fs::read(p).unwrap();
            std::fs::write(p, &raw[..raw.len() / 2]).unwrap();
        }),
        // A member of it changed.
        ("state_integrity", |p| {
            let raw = std::fs::read_to_string(p).unwrap();
            assert!(raw.contains("443"));
            std::fs::write(p, raw.replace("443", "444")).unwrap();
        }),
        // Another lease's.
        ("cleanup_abi_unsupported", |p| {
            let mut v = spud_response::intent::decode_state(&std::fs::read(p).unwrap()).unwrap();
            v.as_object_mut().unwrap().insert("manifest_digest".into(), Value::from(Sha256Hex::zero().as_str()));
            std::fs::write(p, spud_response::intent::encode_state(&v).unwrap()).unwrap();
        }),
    ];
    for (code, damage) in cases {
        let node = Node::new();
        let clock = At(T);
        let mut runner = elements(&clock);
        let m = restrict(T);
        let c = node.apply(&m, T, None, &mut runner, None).unwrap();
        let held = runner.backend().0.clone();
        damage(&node.dir("plans").join(format!("{}.bridge", m.digest().unwrap())));
        let e = node.apply(&release_of(&c), T, Some(c), &mut runner, None).unwrap_err();
        assert_eq!((e.code(), node.entries().len()), (code, 1));
        assert_eq!(runner.backend().0, held, "{code}");
    }
}

/// As before, a release is over when nothing is left on the guest's ports, its own or not.
#[test]
fn a_signed_release_with_something_left_on_the_guests_port_is_not_confirmed() {
    let _q1 = Restricted::new();
    for (port, left) in [("tap9901i0", true), ("tap9902i0", false)] {
        let node = Node::new();
        let clock = At(T);
        let mut runner = elements(&clock);
        let c = node.apply(&restrict(T), T, None, &mut runner, None).unwrap();
        // Put there behind the executor's back.
        let mut kernel = Elements(runner.backend().0.clone());
        kernel.0.insert(("arp_out".into(), format!("\"{port}\" . 198.51.100.9")), (60, None));
        let mut runner = nft::Runner::new(kernel, nft::decode(&table(None)).unwrap().static_digest, &clock);
        let got = node.apply(&release_of(&c), T, Some(c), &mut runner, None).map(drop).map_err(|e| e.code());
        assert_eq!(got, if left { Err("release_unverified") } else { Ok(()) }, "{port}");
        assert_eq!(runner.backend().0.len(), 1);
    }
}
