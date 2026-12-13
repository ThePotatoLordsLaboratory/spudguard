//! Executor admission. Every dependency is local and injected; no desk assertion is authority.
use crate::{
    allowance,
    approval::{self, KeyClass, SignatureVerifier, VerifiedSignature},
    caps::{CapRequest, CapsState},
    denylist::Denylist,
    registry::{Activation, Policy, Registry, RegistryTarget, Verified},
};
use spud_proto::types::{ActionManifest, Layer, LeaseMode, ManifestId, ManifestKind, Protection, QuarantineLevel};
use spud_proto::{Rejected, Sha256Hex};

/// How far ahead of this node's clock a request may be stamped.
const MAX_FUTURE_SKEW_SECS: i64 = 30;

/// `signed_at` is when the request was built, so a person reading and signing spends
/// this window. `not_after` bounds the wait; the skew limit only stops a request
/// stamped ahead of this node's clock.
fn in_window(m: &ActionManifest, now: i64) -> bool {
    m.signed_at.saturating_sub(now) <= MAX_FUTURE_SKEW_SECS && now < m.not_after
}

/// Must atomically reject duplicates and durably record before returning success.
pub trait NonceLedger {
    fn consume(&mut self, id: ManifestId, digest: &Sha256Hex) -> Result<(), Rejected>;
}
/// Must derive identity from the current hypervisor config, never manager input.
pub trait LiveIdentity {
    fn check(&self, target: &RegistryTarget, node: &str) -> Result<(), Rejected>;
}
pub struct Context<'a> {
    pub registry: &'a Verified<Registry>,
    pub policy: &'a Verified<Policy>,
    pub denylist: &'a Denylist,
    pub node: &'a str,
    /// The second this request is judged at. Take it and `clock` from one
    /// [`crate::deadline::AdmissionInstant`]: a separate reading can fall in the next second,
    /// which the deadline anchor refuses as `effect_clock_invalid`.
    pub now: i64,
    pub time_trusted: bool,
    pub clock: &'a dyn crate::deadline::AuthorityClock,
    pub frozen: bool,
    pub guardian_ready: bool,
    pub armed_nodes: &'a [String],
    pub verifier: &'a dyn SignatureVerifier,
    pub identity: &'a dyn LiveIdentity,
    pub caps: &'a mut CapsState,
    pub nonces: &'a mut dyn NonceLedger,
    /// Required for change verbs; resolved from executor state, not the manifest ID.
    pub current: Option<&'a crate::containment::Containment>,
    pub registry_activation: Activation,
    pub policy_activation: Activation,
}
/// Opaque proof returned only after the complete pipeline. Not serializable.
#[derive(Debug)]
pub struct Admitted {
    manifest: ActionManifest,
    digest: Sha256Hex,
    signer: VerifiedSignature,
    target_digest: Sha256Hex,
    admitted_at: i64,
    vmid: u32,
    deadline: Option<crate::deadline::AuthorityDeadline>,
}
impl Admitted {
    pub fn deadline(&self) -> Option<&crate::deadline::AuthorityDeadline> {
        self.deadline.as_ref()
    }
    pub fn vmid(&self) -> u32 {
        self.vmid
    }
    pub fn admitted_at(&self) -> i64 {
        self.admitted_at
    }
    pub fn manifest(&self) -> &ActionManifest {
        &self.manifest
    }
    pub fn digest(&self) -> &Sha256Hex {
        &self.digest
    }
    pub fn target_digest(&self) -> &Sha256Hex {
        &self.target_digest
    }
    pub fn signer(&self) -> &VerifiedSignature {
        &self.signer
    }
}
pub fn admit(raw: &[u8], approval: &approval::Approval, ctx: &mut Context<'_>) -> Result<Admitted, Rejected> {
    admit_inner(raw, approval, ctx, true)
}
fn admit_inner(
    raw: &[u8],
    approval: &approval::Approval,
    ctx: &mut Context<'_>,
    count_signature: bool,
) -> Result<Admitted, Rejected> {
    let m = ActionManifest::parse_admission(raw).map_err(|e| Rejected::new(e.code()))?;
    // Anchor BEFORE signature, nonce, registry, identity or durable I/O can block.
    // Release needs no trusted clock and receives no authority to create effects.
    let deadline = if m.kind.is_release() {
        None
    } else {
        Some(crate::deadline::AuthorityDeadline::admit(ctx.clock.read_trusted()?, ctx.now, m.mode, m.seconds)?)
    };
    let signer = approval::verify_approval(&m, approval, ctx.verifier)?;
    // Invalid signatures never consume rate capacity.
    if count_signature {
        ctx.caps.note_valid_signature(ctx.now);
    }
    if !m.kind.is_release() {
        if !ctx.time_trusted {
            return Err(Rejected::new("time_untrusted"));
        }
        if !in_window(&m, ctx.now) {
            return Err(Rejected::new("approval_expired_or_changed"));
        }
    }
    let digest = crate::manifest::digest(&m)?;
    // Burn even a subsequently refused valid nonce. No unsafe retry can extend authority.
    ctx.nonces.consume(m.manifest_id, &digest)?;
    if ctx.registry_activation != Activation::Active || ctx.policy_activation != Activation::Active {
        return Err(Rejected::new("registry_pending"));
    }
    ctx.registry.body.validate()?;
    ctx.policy.body.validate()?;
    if m.registry_serial != ctx.registry.body.serial
        || m.registry_digest != ctx.registry.digest
        || m.policy_digest != ctx.policy.digest
    {
        return Err(Rejected::new("registry_or_policy_mismatch"));
    }
    let t = ctx.registry.body.target(&m.target_id).ok_or(Rejected::new("target_not_in_registry"))?;
    t.validate()?;
    if !m.kind.is_release() {
        ctx.denylist.check(&t.subject(&t.macs()))?;
    }
    if m.scope_nodes != t.allowed_nodes || !m.scope_nodes.iter().any(|n| n == ctx.node) {
        return Err(Rejected::new("manifest_scope_nodes"));
    }
    if !t.levels.contains(&m.level) || !t.modes.contains(&m.mode) {
        return Err(Rejected::new("level_mode_not_allowed"));
    }
    if m.layers.is_empty() || !m.layers.contains(&Layer::BridgeNft) {
        return Err(Rejected::new("manifest_layers"));
    }
    if !m.kind.is_release() && m.mode == LeaseMode::Hold && !ctx.policy.body.holds_enabled {
        return Err(Rejected::new("holds_disabled"));
    }
    if m.layers.contains(&Layer::Unifi) && (!ctx.policy.body.unifi_enabled || m.level != QuarantineLevel::Q3) {
        return Err(Rejected::new("unifi_disabled"));
    }
    if m.layers.contains(&Layer::LinkDown) && (!ctx.policy.body.link_down_enabled || m.level != QuarantineLevel::Q3) {
        return Err(Rejected::new("link_down_disabled"));
    }
    if signer.class == KeyClass::Test && !matches!(t.protection, Protection::Disposable | Protection::Range) {
        return Err(Rejected::new("test_key_target"));
    }
    if signer.class == KeyClass::Auto
        && (!ctx.policy.body.auto_enabled || m.level != QuarantineLevel::Q1 || m.mode != LeaseMode::Lease)
    {
        return Err(Rejected::new("auto_disabled"));
    }
    if !m.kind.is_release() && m.allowances_digest != allowance::resolve(t, m.level, &[], ctx.denylist)?.digest() {
        return Err(Rejected::new("allowances_digest_mismatch"));
    }
    if !m.kind.is_release() {
        if !ctx.guardian_ready || m.scope_nodes.iter().any(|n| !ctx.armed_nodes.contains(n)) {
            return Err(Rejected::new("guardian_or_node_unready"));
        }
        ctx.identity.check(t, ctx.node)?;
    }
    let current_lease = ctx.current.map(|c| c.lease_id);
    match ctx.current {
        Some(c) => {
            if c.target_id != m.target_id || c.case_id != m.case_id {
                return Err(Rejected::new("containment_binding_mismatch"));
            }
            if !matches!(m.kind, ManifestKind::Freeze | ManifestKind::Unfreeze | ManifestKind::Activate) {
                c.check_instance(&m)?;
            }
            if m.kind.is_release() {
                if c.layers != m.layers || c.scope_nodes != m.scope_nodes || c.mode != m.mode || c.level != m.level {
                    return Err(Rejected::new("containment_scope_mismatch"));
                }
                c.authorize_release(
                    crate::containment::ReleaseCause::Signed { kind: m.kind, class: signer.class },
                    ctx.now,
                )?;
            } else if matches!(m.kind, ManifestKind::Preserve | ManifestKind::RemediateApply | ManifestKind::RevertS1) {
                c.check_remediation_kind(&m)?;
            } else if !matches!(m.kind, ManifestKind::Freeze | ManifestKind::Unfreeze) {
                c.validate_change(&m, ctx.now)?;
            }
        }
        None if !matches!(
            m.kind,
            ManifestKind::Activate | ManifestKind::Hold | ManifestKind::Freeze | ManifestKind::Unfreeze
        ) =>
        {
            return Err(Rejected::new("unknown_lease"));
        }
        None => {
            if m.containment_id.is_some() {
                return Err(Rejected::new("unknown_lease"));
            }
        }
    }
    let req = if m.kind.is_release() {
        CapRequest::Release
    } else {
        match m.kind {
            ManifestKind::Activate => CapRequest::Activate {
                target_id: &m.target_id,
                case_id: &m.case_id,
                nodes: &m.scope_nodes,
                mode: m.mode,
                seconds: m.seconds,
                unifi: m.layers.contains(&Layer::Unifi),
                target_max_s: t.max_lease_s,
                target_budget_s: t.daily_lease_budget_s,
            },
            ManifestKind::Hold if current_lease.is_none() => CapRequest::Activate {
                target_id: &m.target_id,
                case_id: &m.case_id,
                nodes: &m.scope_nodes,
                mode: m.mode,
                seconds: None,
                unifi: m.layers.contains(&Layer::Unifi),
                target_max_s: t.max_lease_s,
                target_budget_s: t.daily_lease_budget_s,
            },
            ManifestKind::Renew if m.mode == LeaseMode::Lease => CapRequest::Renew {
                lease_id: current_lease.as_ref().ok_or(Rejected::new("unknown_lease"))?,
                seconds: m.seconds.ok_or(Rejected::new("manifest_seconds"))?,
                target_max_s: t.max_lease_s,
                target_budget_s: t.daily_lease_budget_s,
            },
            ManifestKind::Hold => {
                CapRequest::UpgradeToHold { lease_id: current_lease.as_ref().ok_or(Rejected::new("unknown_lease"))? }
            }
            _ => CapRequest::Change,
        }
    };
    ctx.caps.check(&ctx.policy.body.caps, &req, ctx.now)?;
    if ctx.frozen && !m.kind.allowed_when_frozen() {
        return Err(Rejected::new("executor_frozen"));
    }
    let target_digest = spud_proto::digest(t).map_err(|_| Rejected::new("target_encoding"))?;
    Ok(Admitted { manifest: m, digest, signer, target_digest, admitted_at: ctx.now, vmid: t.vmid, deadline })
}
/// Re-check a local durable admission without extending its original timing.
/// The caller must supply an executor-owned nonce lookup, never a courier ledger.
/// Current trust/identity/freeze/caps checks still run; this is deliberately stricter
/// than admission-only not_after and may refuse delayed dispatch.
pub fn revalidate_custodied(
    raw: &[u8],
    approval: &approval::Approval,
    ctx: &mut Context<'_>,
    admitted_at: i64,
    deadline: Option<crate::deadline::AuthorityDeadline>,
) -> Result<Admitted, Rejected> {
    let mut a = admit_inner(raw, approval, ctx, false)?;
    if a.manifest.mode != LeaseMode::Lease
        || !matches!(a.manifest.level, QuarantineLevel::Q1 | QuarantineLevel::Q2)
        || a.manifest.layers != [Layer::BridgeNft]
        || !matches!(a.manifest.kind, ManifestKind::Activate | ManifestKind::Renew | ManifestKind::Release)
    {
        return Err(Rejected::new("bridge_profile_unsupported"));
    }
    // Release skips the window at admission, so it must skip it here too.
    if admitted_at > a.admitted_at || (!a.manifest.kind.is_release() && !in_window(&a.manifest, admitted_at)) {
        return Err(Rejected::new("custody_timing"));
    }
    match (&deadline, a.manifest.kind.is_release()) {
        (Some(d), false) => {
            d.validate()?;
            let (wall, _, _) = d.expiry().ok_or(Rejected::new("custody_timing"))?;
            let expected = admitted_at
                .checked_add(i64::from(a.manifest.seconds.ok_or(Rejected::new("custody_timing"))?))
                .and_then(|s| s.checked_mul(1000))
                .ok_or(Rejected::new("custody_timing"))?;
            if wall != expected {
                return Err(Rejected::new("custody_timing"));
            }
        }
        (None, true) => {}
        _ => return Err(Rejected::new("custody_timing")),
    }
    a.admitted_at = admitted_at;
    a.deadline = deadline;
    Ok(a)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        approval::tests::{TestKeys, sign},
        manifest::tests::manifest,
    };
    use spud_proto::types::SignatureAlg;
    use std::collections::BTreeSet;
    #[derive(Default)]
    struct Nonces(BTreeSet<ManifestId>);
    impl NonceLedger for Nonces {
        fn consume(&mut self, id: ManifestId, _: &Sha256Hex) -> Result<(), Rejected> {
            if self.0.insert(id) { Ok(()) } else { Err(Rejected::new("manifest_replayed")) }
        }
    }
    struct Identity(bool);
    impl LiveIdentity for Identity {
        fn check(&self, _: &RegistryTarget, _: &str) -> Result<(), Rejected> {
            if self.0 { Ok(()) } else { Err(Rejected::new("identity_mismatch")) }
        }
    }
    pub(crate) fn admitted_fixture() -> Admitted {
        admitted_fixture_for(QuarantineLevel::Q2, LeaseMode::Lease, vec![Layer::BridgeNft])
    }
    /// A renewal of `c` (made from [`admitted_fixture`]) admitted at the same time.
    pub(crate) fn renewal_fixture(c: &crate::containment::Containment) -> Admitted {
        let mut a = admitted_fixture();
        a.manifest.kind = ManifestKind::Renew;
        a.manifest.schema = spud_proto::types::manifest::MANIFEST_SCHEMA_V2.into();
        a.manifest.case_id = c.case_id.clone();
        a.manifest.containment_id = Some(c.lease_id);
        a.manifest = crate::manifest::seal(a.manifest).unwrap();
        a.digest = a.manifest.digest().unwrap();
        a
    }
    pub(crate) fn admitted_fixture_for(level: QuarantineLevel, mode: LeaseMode, layers: Vec<Layer>) -> Admitted {
        let keys = TestKeys::new();
        let verifier = keys.verifier();
        let reg = crate::registry::tests::registry(1, 0);
        let mut pol = crate::registry::tests::policy(1, 0);
        pol.unifi_enabled = true;
        pol.link_down_enabled = true;
        let registry = Verified { digest: spud_proto::digest(&reg).unwrap(), serial: 1, body: reg, signers: vec![] };
        let policy = Verified { digest: spud_proto::digest(&pol).unwrap(), serial: 1, body: pol, signers: vec![] };
        let mut caps = CapsState::new();
        let mut nonces = Nonces::default();
        let mut ctx = Context {
            registry: &registry,
            policy: &policy,
            denylist: &Denylist::compiled(),
            node: "hv2.example.test",
            now: 1000,
            time_trusted: true,
            clock: &crate::deadline::FixedClock(1000),
            frozen: false,
            guardian_ready: true,
            armed_nodes: &["hv2.example.test".into()],
            verifier: &verifier,
            identity: &Identity(true),
            caps: &mut caps,
            nonces: &mut nonces,
            current: None,
            registry_activation: Activation::Active,
            policy_activation: Activation::Active,
        };
        let mut m = manifest(ManifestKind::Activate, level, mode, 1000);
        m.layers = layers;
        m.policy_digest = policy.digest.clone();
        m = crate::manifest::seal(m).unwrap();
        let a = approval::Approval {
            manifest_digest: m.digest().unwrap(),
            envelope: sign(
                &keys.act,
                "k-act",
                crate::namespace::MANIFEST,
                &m.digest().unwrap(),
                SignatureAlg::SshsigSkEd25519,
            ),
            received_at: 1000,
        };
        admit(&crate::manifest::canonical_bytes(&m).unwrap(), &a, &mut ctx).unwrap()
    }
    /// Ported invariant from test_response_store.py::test_plan_approval_digest_expiry_replay_and_conflict.
    #[test]
    fn test_plan_approval_digest_expiry_replay_and_conflict() {
        crate::denylist::enable_test_site();
        let keys = TestKeys::new();
        let verifier = keys.verifier();
        let reg = crate::registry::tests::registry(1, 0);
        let pol = crate::registry::tests::policy(1, 0);
        let registry = Verified { digest: spud_proto::digest(&reg).unwrap(), serial: 1, body: reg, signers: vec![] };
        let policy = Verified { digest: spud_proto::digest(&pol).unwrap(), serial: 1, body: pol, signers: vec![] };
        let mut caps = CapsState::new();
        let mut nonces = Nonces::default();
        let mut ctx = Context {
            registry: &registry,
            policy: &policy,
            denylist: &Denylist::compiled(),
            node: "hv2.example.test",
            now: 1000,
            time_trusted: true,
            clock: &crate::deadline::FixedClock(1000),
            frozen: false,
            guardian_ready: true,
            armed_nodes: &["hv2.example.test".into()],
            verifier: &verifier,
            identity: &Identity(true),
            caps: &mut caps,
            nonces: &mut nonces,
            current: None,
            registry_activation: Activation::Active,
            policy_activation: Activation::Active,
        };
        let m = manifest(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease, 1000);
        let raw = crate::manifest::canonical_bytes(&m).unwrap();
        let a = approval::Approval {
            manifest_digest: m.digest().unwrap(),
            envelope: sign(
                &keys.act,
                "k-act",
                crate::namespace::MANIFEST,
                &m.digest().unwrap(),
                SignatureAlg::SshsigSkEd25519,
            ),
            received_at: 1000,
        };
        let mut forged = a.clone();
        forged.manifest_digest = Sha256Hex::zero();
        assert_eq!(admit(&raw, &forged, &mut ctx).unwrap_err().code(), "approval_digest_mismatch");
        assert_eq!(ctx.caps.recent_signed(1000), 0);
        ctx.now = 969;
        ctx.clock = &crate::deadline::FixedClock(969);
        assert_eq!(admit(&raw, &a, &mut ctx).unwrap_err().code(), "approval_expired_or_changed");
        ctx.now = 1090;
        ctx.clock = &crate::deadline::FixedClock(1090);
        assert_eq!(admit(&raw, &a, &mut ctx).unwrap_err().code(), "approval_expired_or_changed");
        // A person may use the whole window; only `not_after` ends it.
        ctx.now = 1089;
        ctx.clock = &crate::deadline::FixedClock(1089);
        admit(&raw, &a, &mut ctx).unwrap();
        assert_eq!(admit(&raw, &a, &mut ctx).unwrap_err().code(), "manifest_replayed");
    }
    /// A clock a step further on at each reading: the time a real caller spends between them.
    struct Stepping {
        next: std::cell::Cell<i64>,
        step: i64,
    }
    impl crate::deadline::AuthorityClock for Stepping {
        fn read_trusted(&self) -> Result<crate::deadline::TimePoint, Rejected> {
            let at = self.next.get();
            self.next.set(at + self.step);
            Ok(crate::deadline::TimePoint { wall_ms: at, boot_ms: at, boot_id: "fixture-boot".into() })
        }
    }
    /// The second ticks over between the caller's reading and the deadline anchor. One instant
    /// for both admits; two readings, and a clock that really moved, are refused as before.
    #[test]
    fn a_second_ticking_over_during_admission_is_not_clock_skew() {
        crate::denylist::enable_test_site();
        // Reading at 1000.999 s; the anchor reading follows by `step` ms.
        for (one_instant, step, refused) in [
            (true, 2, None),
            (true, 999, None),
            (false, 2, Some("effect_clock_invalid")),
            (true, 1000, Some("effect_clock_invalid")),
            (true, -1, Some("effect_clock_invalid")),
            (true, 3_600_000, Some("effect_clock_invalid")),
        ] {
            let keys = TestKeys::new();
            let verifier = keys.verifier();
            let reg = crate::registry::tests::registry(1, 0);
            let pol = crate::registry::tests::policy(1, 0);
            let registry =
                Verified { digest: spud_proto::digest(&reg).unwrap(), serial: 1, body: reg, signers: vec![] };
            let policy = Verified { digest: spud_proto::digest(&pol).unwrap(), serial: 1, body: pol, signers: vec![] };
            let m = manifest(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease, 1000);
            let digest = m.digest().unwrap();
            let a = approval::Approval {
                manifest_digest: digest.clone(),
                envelope: sign(&keys.act, "k-act", crate::namespace::MANIFEST, &digest, SignatureAlg::SshsigSkEd25519),
                received_at: 1000,
            };
            let live = Stepping { next: std::cell::Cell::new(1_000_999), step };
            let instant = crate::deadline::AdmissionInstant::take(&live).unwrap();
            assert_eq!(instant.now(), 1000);
            let mut caps = CapsState::new();
            let mut nonces = Nonces::default();
            let mut ctx = Context {
                registry: &registry,
                policy: &policy,
                denylist: &Denylist::compiled(),
                node: "hv2.example.test",
                now: instant.now(),
                time_trusted: true,
                clock: if one_instant { &instant } else { &live },
                frozen: false,
                guardian_ready: true,
                armed_nodes: &["hv2.example.test".into()],
                verifier: &verifier,
                identity: &Identity(true),
                caps: &mut caps,
                nonces: &mut nonces,
                current: None,
                registry_activation: Activation::Active,
                policy_activation: Activation::Active,
            };
            let got = admit(&crate::manifest::canonical_bytes(&m).unwrap(), &a, &mut ctx);
            assert_eq!(got.as_ref().err().map(|e| e.code()), refused, "{one_instant} {step}");
            if let Ok(admitted) = got {
                // The lease runs from the second the request was judged at, not the later one.
                assert_eq!(admitted.admitted_at(), 1000);
                let seconds = i64::from(m.seconds.unwrap());
                assert_eq!(admitted.deadline().unwrap().expiry().unwrap().0, (1000 + seconds) * 1000);
            } else {
                // Refused at the anchor: no nonce was spent and no rate capacity used.
                assert!(nonces.0.is_empty());
                assert_eq!(caps.recent_signed(1000), 0);
            }
        }
    }
    #[test]
    fn protected_live_identity_freeze_pending_and_time_fail_closed() {
        crate::denylist::enable_test_site();
        for code in [
            "denylist_guest",
            "denylist_data_invalid",
            "identity_mismatch",
            "executor_frozen",
            "registry_pending",
            "time_untrusted",
            "auto_disabled",
        ] {
            let keys = TestKeys::new();
            let verifier = keys.verifier();
            let mut reg = crate::registry::tests::registry(1, 0);
            let pol = crate::registry::tests::policy(1, 0);
            if code == "denylist_guest" {
                reg.targets[0].vmid = 727;
            }
            let registry =
                Verified { digest: spud_proto::digest(&reg).unwrap(), serial: 1, body: reg, signers: vec![] };
            let policy = Verified { digest: spud_proto::digest(&pol).unwrap(), serial: 1, body: pol, signers: vec![] };
            let mut m = manifest(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease, 1000);
            m.registry_digest = registry.digest.clone();
            m = crate::manifest::seal(m).unwrap();
            let (key, id) = if code == "auto_disabled" { (&keys.auto, "k-auto") } else { (&keys.act, "k-act") };
            let a = approval::Approval {
                manifest_digest: m.digest().unwrap(),
                envelope: sign(
                    key,
                    id,
                    crate::namespace::MANIFEST,
                    &m.digest().unwrap(),
                    SignatureAlg::SshsigSkEd25519,
                ),
                received_at: 1000,
            };
            let mut caps = CapsState::new();
            let mut nonces = Nonces::default();
            let identity = Identity(code != "identity_mismatch");
            let denylist = if code == "denylist_data_invalid" { Denylist::default() } else { Denylist::compiled() };
            let mut ctx = Context {
                registry: &registry,
                policy: &policy,
                denylist: &denylist,
                node: "hv2.example.test",
                now: 1000,
                time_trusted: code != "time_untrusted",
                clock: &crate::deadline::FixedClock(1000),
                frozen: code == "executor_frozen",
                guardian_ready: true,
                armed_nodes: &["hv2.example.test".into()],
                verifier: &verifier,
                identity: &identity,
                caps: &mut caps,
                nonces: &mut nonces,
                current: None,
                registry_activation: if code == "registry_pending" {
                    Activation::Pending { activates_at: 2000 }
                } else {
                    Activation::Active
                },
                policy_activation: Activation::Active,
            };
            assert_eq!(admit(&crate::manifest::canonical_bytes(&m).unwrap(), &a, &mut ctx).unwrap_err().code(), code);
        }
    }
}
