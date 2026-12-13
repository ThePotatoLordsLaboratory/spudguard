//! Owner-custodied stopped-tree observations. Never accepted from a proposal.
use super::*;
use serde::{Deserialize, Serialize};
use spud_proto::{Rejected, Sha256Hex, types::*};
use spud_remediate::{
    catalogue::VerbClass, facts::FactSet, policy::TargetPolicy, proposal::ProposalTarget, rehearsal::RehearsalReceipt,
};
use spud_response::{approval::*, caps::CapsState, containment::*, deadline::*, registry::*};
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

/// This first profile deliberately supports software test-class approval only.
///
/// This path authorises itself. The registry (and so the target's protection class), the
/// policy, the approval key and the starting caps all come from this one file, which the
/// caller owns, and the tree it changes is also the caller's. Admission refuses a test-class
/// key unless the registry calls the target disposable or range, but that class is the
/// caller's own claim: nothing here proves the tree is not a copy of a production machine.
/// The checks the caller cannot supply are the compiled denylist, the stopped-tree checks
/// and the fresh local clock. The limit is the caller's own reach: it changes only a stopped
/// tree the caller could already change directly. A deployment that wants admission to rest
/// on the executor's installed, signed registry and policy must read those instead.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExecutorContext {
    pub schema: String,
    pub root: PathBuf,
    pub root_device: u64,
    pub root_inode: u64,
    pub stopped_exclusive: bool,
    pub target: RegistryTarget,
    // Installed, already verified active snapshots, entrusted by the local owner.
    pub registry: Registry,
    pub policy: Policy,
    pub hold: ActionManifest,
    pub contained_at: i64,
    pub clock_source: String,
    pub clock: TimePoint,
    pub expires_at: i64,
    pub qualified_actions: Vec<Sha256Hex>,
    pub protected_targets: Vec<String>,
    pub protected_keys: Vec<String>,
    pub facts_digest: Sha256Hex,
    pub preservation_digest: Sha256Hex,
    pub rehearsal: RehearsalReceipt,
    pub primary_events: Vec<EventId>,
    pub target_state_digest: Sha256Hex,
    pub caps: CapsState,
    pub capacity_ok: bool,
    pub rollback_ready: bool,
    pub other_open: bool,
    pub guardian_ready: bool,
    pub attempts: u32,
    pub rebuilds: u32,
    pub frozen: bool,
    pub approver_device_implicated: bool,
    pub test_key_id: String,
    pub test_public_key: [u8; 32],
    pub manifest: ActionManifest,
    pub approval: Approval,
}
fn checked(ok: bool) -> std::result::Result<(), Rejected> {
    if ok { Ok(()) } else { Err(Rejected::new("remediation_context_mismatch")) }
}
impl TargetPolicy for ExecutorContext {
    fn qualify_file_action(&self, a: &spud_remediate::proposal::Action) -> std::result::Result<(), Rejected> {
        checked(spud_proto::digest(a).ok().is_some_and(|d| self.qualified_actions.contains(&d)))
    }
    fn check_target(&self, t: &ProposalTarget) -> std::result::Result<(), Rejected> {
        checked(
            t.target_id == self.target.target_id
                && t.vmid == Some(self.target.vmid)
                && t.class == self.target.class
                && t.cluster_or_host == self.target.cluster_or_host
                && t.node == self.target.home_node
                && t.protection_class == self.target.protection
                && t.registry_digest
                    == spud_proto::digest(&self.registry).map_err(|_| Rejected::new("context_encoding"))?
                && !self.protected_targets.contains(&t.target_id),
        )
    }
    fn permits(&self, target: &str, class: VerbClass) -> bool {
        let f = &self.target.remediation_allowed;
        target == self.target.target_id
            && match class {
                VerbClass::None => true,
                VerbClass::File => f.file,
                VerbClass::Key => f.key,
                VerbClass::Unit => f.unit,
                VerbClass::Account => f.account,
                // All other classes remain fail-closed pending independent qualification.
                _ => false,
            }
    }
    fn resolve_path(&self, target: &str, path: &str) -> std::result::Result<(), Rejected> {
        checked(target == self.target.target_id && !spud_remediate::paths::is_denied(path))
    }
    fn facts_match_live(&self, target: &str, facts: &FactSet) -> std::result::Result<(), Rejected> {
        checked(
            target == self.target.target_id
                && spud_proto::digest(facts.as_slice()).map_err(|_| Rejected::new("context_encoding"))?
                    == self.facts_digest,
        )
    }
    fn preservation_verified(&self, p: &RemediationProposal) -> std::result::Result<(), Rejected> {
        checked(
            p.evidence_pack
                .as_ref()
                .is_some_and(|e| spud_proto::digest(e).ok().as_ref() == Some(&self.preservation_digest)),
        )
    }
    fn rehearsal_verified(&self, r: &RehearsalReceipt) -> std::result::Result<(), Rejected> {
        checked(r.digest()? == self.rehearsal.digest()?)
    }
    fn check_authorized_key_removal(
        &self,
        target: &str,
        _: &str,
        fingerprint: &str,
    ) -> std::result::Result<(), Rejected> {
        checked(target == self.target.target_id && !self.protected_keys.iter().any(|k| k == fingerprint))
    }
}
impl admission::LiveIdentity for ExecutorContext {
    fn check(&self, t: &RegistryTarget, node: &str) -> std::result::Result<(), Rejected> {
        checked(
            spud_proto::digest(t).map_err(|_| Rejected::new("context_encoding"))?
                == spud_proto::digest(&self.target).map_err(|_| Rejected::new("context_encoding"))?
                && node == self.target.home_node,
        )
    }
}
pub(super) fn local_boot_id() -> std::result::Result<String, Rejected> {
    // Kernel procfs can expose unmapped UIDs in a user namespace. Its fixed
    // boot-ID path is bounded and nofollow; regular-config UID rules do not apply.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open("/proc/sys/kernel/random/boot_id")
        .map_err(|_| Rejected::new("boot_id_unavailable"))?;
    let mut raw = String::new();
    f.take(65).read_to_string(&mut raw).map_err(|_| Rejected::new("boot_id_unavailable"))?;
    let id = raw.trim();
    checked(
        id.len() == 36
            && id
                .bytes()
                .enumerate()
                .all(|(i, b)| if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() }),
    )?;
    Ok(id.into())
}
struct RunningClock {
    boot_id: String,
}
impl AuthorityClock for RunningClock {
    fn read_trusted(&self) -> std::result::Result<TimePoint, Rejected> {
        use spud_execd::clock::{Clock, SystemClock};
        let boot_id = local_boot_id()?;
        checked(boot_id == self.boot_id)?;
        Ok(TimePoint { wall_ms: SystemClock.wall_ms(), boot_ms: SystemClock.monotonic_ms(), boot_id })
    }
}
fn load(path: &Path) -> Result<ExecutorContext> {
    ensure(path.is_absolute(), "absolute_path_required")?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)
        .map_err(|_| rej("remediation_context_missing"))?;
    let m = f.metadata().map_err(|_| rej("remediation_context_custody"))?;
    ensure(
        m.is_file() && m.nlink() == 1 && m.mode() & 0o7777 == 0o600 && m.uid() == nix::unistd::geteuid().as_raw(),
        "remediation_context_custody",
    )?;
    let mut raw = Vec::new();
    f.by_ref().take(4 * 1024 * 1024 + 1).read_to_end(&mut raw).map_err(|_| rej("remediation_context_invalid"))?;
    spud_proto::from_slice(&raw, &spud_proto::strict::Limits::IMPORT).map_err(|_| rej("remediation_context_invalid"))
}
pub(super) fn execute(proposal: &Path, context: &Path) -> Result<Value> {
    let c = load(context)?;
    let clock = RunningClock { boot_id: c.clock.boot_id.clone() };
    execute_with(proposal, &c, &clock)
}
/// [`execute`], on an already loaded context and a given live clock.
pub(super) fn execute_with(proposal: &Path, c: &ExecutorContext, clock: &dyn AuthorityClock) -> Result<Value> {
    ensure(
        c.schema == "spudguard.confined-context.v1"
            && c.clock_source == "local_clock_boottime"
            && c.stopped_exclusive
            && c.clock.boot_ms >= 0
            && !c.clock.boot_id.is_empty()
            && c.clock.boot_id.len() <= 64
            && c.expires_at > c.clock.wall_ms / 1000
            && c.expires_at.saturating_sub(c.clock.wall_ms / 1000) <= 60,
        "remediation_context_invalid",
    )?;
    // Owner's clock anchor must be fresh against the local clocks.
    let fresh = |at: &TimePoint| {
        let now = at.wall_ms / 1000;
        ensure(now >= c.clock.wall_ms / 1000 && now < c.expires_at, "time_untrusted")?;
        ensure(
            at.boot_ms >= c.clock.boot_ms
                && at.boot_ms.saturating_sub(c.clock.boot_ms) <= 60_000
                && at.wall_ms.saturating_sub(c.clock.wall_ms).saturating_sub(at.boot_ms - c.clock.boot_ms).abs()
                    <= 1000,
            "time_untrusted",
        )
    };
    fresh(&clock.read_trusted()?)?;
    let raw =
        spud_store::fs::read_private_file_bounded(proposal, 4 * 1024 * 1024, spud_store::fs::ModeRule::ExactlyOwnerRw)?;
    let p: RemediationProposal = spud_proto::from_slice(&raw, &spud_proto::strict::Limits::IMPORT)?;
    c.check_target(&p.target)?;
    c.registry.validate()?;
    c.policy.validate()?;
    let denylist = spud_response::denylist::Denylist::compiled();
    let target = spud_response::registry::eligible(&c.registry, &denylist, &c.target.target_id)?;
    ensure(spud_proto::digest(target)? == spud_proto::digest(&c.target)?, "remediation_context_mismatch")?;
    let root_meta = std::fs::symlink_metadata(&c.root).map_err(|_| rej("remediation_context_root"))?;
    ensure(root_meta.uid() == nix::unistd::geteuid().as_raw(), "remediation_context_custody")?;
    let mut host = Confined::open(&c.root)?;
    ensure(host.identity()? == (c.root_device, c.root_inode), "remediation_context_root")?;
    // Refuse recognizable running-system trees. This cannot detect remote mounts,
    // other namespaces, or a hostile same-UID writer; stopped_exclusive is an owner assertion.
    ensure(
        !c.root.join("proc/self").exists() && !c.root.join("run/systemd/system").exists(),
        "confined_running_system",
    )?;
    let registry = Verified {
        digest: spud_proto::digest(&c.registry)?,
        serial: c.registry.serial,
        body: c.registry.clone(),
        signers: vec![],
    };
    let policy = Verified {
        digest: spud_proto::digest(&c.policy)?,
        serial: c.policy.serial,
        body: c.policy.clone(),
        signers: vec![],
    };
    let mut current = Containment::from_admission(&c.hold, &c.hold.digest()?, c.contained_at)?;
    ensure(c.hold.kind == ManifestKind::Hold && c.hold.target_id == c.target.target_id, "remediation_context_hold")?;
    current.state = ContainmentState::ActiveVerified;
    let mut verifier = Ed25519Keyring::new();
    verifier.pin(PinnedEd25519 {
        key_id: c.test_key_id.clone(),
        key: ed25519_dalek::VerifyingKey::from_bytes(&c.test_public_key).map_err(|_| rej("invalid_public_key"))?,
        class: KeyClass::Test,
        namespaces: vec![spud_response::namespace::MANIFEST],
    })?;
    let mut nonces = spud_execd::journal::NonceJournal::open(&c.root.join(".spud-remediation"))?;
    let caps_path = c.root.join(".spud-remediation/caps.json");
    let mut caps = match std::fs::symlink_metadata(&caps_path) {
        Ok(_) => {
            let raw = spud_store::fs::read_private_file_bounded(
                &caps_path,
                4 * 1024 * 1024,
                spud_store::fs::ModeRule::ExactlyOwnerRw,
            )?;
            spud_proto::from_slice(&raw, &spud_proto::strict::Limits::IMPORT)?
        }
        // The context's caps are only the starting point. Once an admission has consumed a
        // nonce here, the caps it wrote must be there: a lost file would reset them.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure(!admitted_before(&c.root.join(".spud-remediation"))?, "remediation_caps_missing")?;
            c.caps.clone()
        }
        Err(_) => return Err(rej("remediation_context_custody")),
    };
    caps.validate_replay()?;
    let armed_nodes = [c.target.home_node.clone()];
    // One reading, after the file work above, for the second and the deadline anchor both.
    let instant = AdmissionInstant::take(clock)?;
    fresh(instant.point())?;
    let now = instant.now();
    let mut ctx = admission::Context {
        registry: &registry,
        policy: &policy,
        denylist: &denylist,
        node: &c.target.home_node,
        now,
        time_trusted: true,
        clock: &instant,
        frozen: c.frozen,
        guardian_ready: c.guardian_ready,
        armed_nodes: &armed_nodes,
        verifier: &verifier,
        identity: c,
        caps: &mut caps,
        nonces: &mut nonces,
        current: Some(&current),
        registry_activation: Activation::Active,
        policy_activation: Activation::Active,
    };
    let manifest = spud_response::manifest::canonical_bytes(&c.manifest)?;
    let input = PolicyInput {
        proposal: &p,
        stage: spud_remediate::policy::Stage::Apply,
        now,
        contained_at: c.contained_at,
        hold: Some((c.hold.manifest_id, current.mode, current.level)),
        target_policy: c,
        primary_events: &c.primary_events,
        target_state_digest: &c.target_state_digest,
        rehearsal: Some(&c.rehearsal),
        capacity_ok: c.capacity_ok,
        rollback_ready: c.rollback_ready,
        other_open: c.other_open,
        attempts: c.attempts,
        rebuilds: c.rebuilds,
        authority_verified: false,
        approver_device_implicated: c.approver_device_implicated,
        frozen: c.frozen,
    };
    execution::apply(
        &mut host,
        &PolicyConfig::default(),
        input,
        &mut DurableAdmission {
            bridge: ResponseAdmission { raw: &manifest, approval: &c.approval, context: &mut ctx },
            caps_path: &caps_path,
        },
    )?;
    execution::verify(&mut host)?;
    status("applied_verified")
}

/// Has an admission run in this tree before (a nonce file is there)? A directory too large
/// to scan counts as yes.
fn admitted_before(state: &Path) -> Result<bool> {
    const MAX_SCAN: usize = 4096;
    let entries = match std::fs::read_dir(state) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(rej("remediation_context_custody")),
    };
    for (n, entry) in entries.enumerate() {
        if n >= MAX_SCAN {
            return Ok(true);
        }
        let entry = entry.map_err(|_| rej("remediation_context_custody"))?;
        if entry.file_name().to_str().is_some_and(|name| name.ends_with(".nonce")) {
            return Ok(true);
        }
    }
    Ok(false)
}

struct DurableAdmission<'a, 'ctx> {
    bridge: ResponseAdmission<'a, 'ctx>,
    caps_path: &'a Path,
}
impl Admission for DurableAdmission<'_, '_> {
    fn admit(&mut self) -> execution::Result<ActionManifest> {
        let admitted = self.bridge.admit();
        let bytes = spud_proto::canonical::to_vec_serialize(self.bridge.context.caps)
            .map_err(|_| Rejected::new("caps_encoding"))?;
        spud_store::fs::write_private_file_atomic(self.caps_path, &bytes)
            .map_err(|_| Rejected::new("caps_persistence"))?;
        admitted
    }
}
