//! Real software test-key signatures; all state and effects are temporary.
use super::*;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use spud_proto::{Rejected, Sha256Hex, types::*};
use spud_remediate::{
    catalogue::*,
    facts::*,
    playbook::{RuleFamily, RuleRole},
    proposal::*,
    rehearsal::*,
};
use spud_response::{approval::*, caps::*, containment::*, registry::*};
use std::{net::Ipv4Addr, os::unix::fs::PermissionsExt};
fn now() -> i64 {
    static NOW: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *NOW.get_or_init(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64)
}
fn fixture(object: &execution::Object) -> (RemediationProposal, EventId) {
    let fact = Fact::new(
        FactAlias::new(1).unwrap(),
        "file_restore.b0",
        Assurance::OutOfGuest,
        now(),
        true,
        FactBody::FileObject(FileObject {
            path: "/etc/cron.d/fixture".into(),
            device: object.device,
            inode: object.inode,
            mode: object.mode,
            uid: 0,
            size: object.bytes.len() as u64,
            sha256: spud_proto::digest::sha256_hex(&object.bytes),
            view: FileView::B0,
        }),
    )
    .unwrap();
    let facts = FactSet::new(vec![fact.clone()]).unwrap();
    let event = EventId::parse(&format!("evt-{}", "a".repeat(64))).unwrap();
    let actions =
        spud_remediate::playbook::candidates(RuleFamily::Persistence, RuleRole::Subject, &facts, event.clone())
            .unwrap();
    assert_eq!(actions.len(), 1);
    let p = RemediationProposal {
        schema: spud_proto::types::remediation::PROPOSAL_SCHEMA_V2.into(),
        proposal_id: ProposalId::new_v4(),
        case_ids: vec![CaseId::new_v4()],
        hold_id: Some(ManifestId::new_v4()),
        created_at: now(),
        target: ProposalTarget {
            target_id: "fixture-vm".into(),
            wazuh_agent: None,
            class: AssetClass::PveQemu,
            cluster_or_host: "fixture".into(),
            node: "fixture-node".into(),
            vmid: Some(9901),
            protection_class: Protection::Disposable,
            registry_digest: Sha256Hex::zero(),
        },
        evidence_pack: Some(EvidencePackRef {
            pack_id: EvidencePackId::new_v4(),
            digest: Sha256Hex::zero(),
            sealed_at: now(),
            anchored: true,
            snapshots: std::collections::BTreeMap::from([("S0".into(), "snap0".into())]),
            backups: std::collections::BTreeMap::from([
                ("B0".into(), "backup0".into()),
                ("B_pre".into(), "backuppre".into()),
            ]),
            baseline_assurance: CleanAssurance::ProvablyClean,
            dwell_caveat_acknowledged: false,
        }),
        facts: vec![fact],
        playbook: PlaybookRef {
            id: "pb.persistence.v1".into(),
            trigger_rules: vec!["100766".into()],
            rule_role: RuleRole::Subject,
            digest: Sha256Hex::zero(),
        },
        threat_class: spud_remediate::threat::ThreatClass::UserlandInert,
        verdict_advisory: None,
        apply_mode: ApplyMode::OfflineHelper,
        actions,
        human_tasks: Vec::new(),
        not_recommended: Vec::new(),
        computed: Computed {
            blast_radius: BlastRadius {
                vmids: vec![9901],
                services_affected: vec![],
                data_loss: spud_remediate::catalogue::DataLoss::None,
            },
            downtime: Downtime::UntilVerified,
            reversibility: spud_remediate::catalogue::Reversibility::Full,
            on_apply_failure: ON_APPLY_FAILURE.into(),
        },
        rehearsal: Some(RehearsalRef { tier: RehearsalTier::Rh0, proves: REHEARSAL_PROVES.into() }),
        verification_plan: vec![VCheck::V1, VCheck::V2, VCheck::V6, VCheck::V7, VCheck::V8],
        release_plan: Some(ReleasePlan {
            post_verify_tier: "Q1-hold".into(),
            observe_hours: 24,
            stages: vec!["Q1-hold".into(), "Q0".into()],
            each_stage_signed: true,
        }),
        ai: AiSummary::unavailable(),
        policy: PolicyStamp {
            version: "rp-policy/2".into(),
            digest: Sha256Hex::zero(),
            result: PolicyResultTag::Pending,
            reasons: vec![],
        },
        digest: Sha256Hex::zero(),
    }
    .seal()
    .unwrap();
    (p, event)
}
fn canary() -> RegistryTarget {
    RegistryTarget {
        target_id: "canary-9901".into(),
        class: AssetClass::PveQemu,
        cluster_or_host: "cluster.example.test".into(),
        vmid: 9901,
        name: "asset44.example.test".into(),
        smbios_uuid: Some("3f1d2c4e-0000-4000-8000-000000009901".into()),
        home_node: "hv2.example.test".into(),
        allowed_nodes: vec!["hv2.example.test".into()],
        nics: vec![RegistryNic { index: 0, mac: "02:00:5e:00:53:ab".into(), bridge: "vmbr0".into(), vlan_tag: None }],
        ipv4: vec![Ipv4Addr::new(192, 0, 2, 110)],
        ipv6_use: Ipv6Use::None,
        dhcp: true,
        dhcp_reservation: Some(Ipv4Addr::new(192, 0, 2, 110)),
        wazuh_agent_id: Some("027".into()),
        unifi_zone: Some("internal".into()),
        protection: Protection::Disposable,
        levels: vec![QuarantineLevel::Q1, QuarantineLevel::Q2, QuarantineLevel::Q3],
        modes: vec![LeaseMode::Lease, LeaseMode::Hold],
        max_lease_s: 1800,
        daily_lease_budget_s: 14_400,
        allowances: RegistryAllowances {
            forensic_src_choice: ForensicSource::Workstation,
            telemetry: true,
            q1_service_in: vec![ServiceFlow {
                client_ip: Ipv4Addr::new(192, 0, 2, 76),
                port: 443,
                proto: L4Proto::Tcp,
            }],
            dhcp: true,
        },
        remediation_allowed: RemediationFlags::default(),
        recovery_contract: RecoveryContract {
            console_path: "hv2.example.test console".into(),
            console_path_tested_at: None,
            break_glass_tested_at: None,
            owner_present_required: true,
        },
    }
}

fn registry(serial: u64, signed_at: i64) -> Registry {
    Registry { schema: spud_response::registry::REGISTRY_SCHEMA_V1.into(), serial, signed_at, targets: vec![canary()] }
}

fn policy(serial: u64, signed_at: i64) -> Policy {
    Policy {
        schema: spud_response::registry::POLICY_SCHEMA_V1.into(),
        serial,
        signed_at,
        caps: CapsConfig::default(),
        holds_enabled: true,
        auto_enabled: false,
        unifi_enabled: false,
        link_down_enabled: false,
    }
}

fn manifest(kind: ManifestKind, level: QuarantineLevel, mode: LeaseMode, now: i64) -> ActionManifest {
    let t = canary();
    let r = registry(1, 0);
    let p = policy(1, 0);
    spud_response::manifest::seal(ActionManifest {
        schema: "spudguard.manifest.v2".into(),
        containment_id: if matches!(
            kind,
            ManifestKind::Activate | ManifestKind::Hold | ManifestKind::Freeze | ManifestKind::Unfreeze
        ) {
            None
        } else {
            Some(spud_proto::types::LeaseId::new_v4())
        },
        manifest_id: ManifestId::new_v4(),
        kind,
        case_id: CaseId::new_v4(),
        recommendation_id: "rec-test".into(),
        plan_digest: Sha256Hex::zero(),
        evidence_digest: Sha256Hex::zero(),
        target_id: t.target_id.clone(),
        registry_serial: 1,
        registry_digest: spud_proto::digest(&r).unwrap(),
        policy_digest: spud_proto::digest(&p).unwrap(),
        level,
        mode,
        seconds: if mode == LeaseMode::Lease { Some(600) } else { None },
        scope_nodes: t.allowed_nodes.clone(),
        layers: vec![Layer::BridgeNft],
        allowances_digest: spud_response::allowance::resolve(
            &t,
            level,
            &[],
            &spud_response::denylist::Denylist::compiled(),
        )
        .unwrap()
        .digest(),
        preserve: Default::default(),
        remediation: if matches!(
            kind,
            ManifestKind::RemediateApply | ManifestKind::RevertS1 | ManifestKind::EscalateRevertS1
        ) {
            Some(spud_proto::types::manifest::RemediationBinding {
                proposal_digest: Sha256Hex::zero(),
                rehearsal_receipt_digest: Sha256Hex::zero(),
                apply_mode: "offline_helper".into(),
                steps_digest: Sha256Hex::zero(),
                on_failure: "revert_S1_under_hold".into(),
            })
        } else {
            None
        },
        signed_at: now,
        not_after: now + 90,
        confirm_code: String::new(),
    })
    .unwrap()
}
struct Observations(bool);
impl spud_remediate::policy::TargetPolicy for Observations {
    fn check_authorized_key_removal(&self, _: &str, _: &str, _: &str) -> std::result::Result<(), Rejected> {
        if self.0 { Err(Rejected::new("protected_key")) } else { Ok(()) }
    }
    fn check_target(&self, _: &ProposalTarget) -> std::result::Result<(), Rejected> {
        if self.0 { Err(Rejected::new("protected_target")) } else { Ok(()) }
    }
    fn permits(&self, _: &str, _: VerbClass) -> bool {
        !self.0
    }
    fn resolve_path(&self, _: &str, _: &str) -> std::result::Result<(), Rejected> {
        Ok(())
    }
    fn facts_match_live(&self, _: &str, _: &FactSet) -> std::result::Result<(), Rejected> {
        Ok(())
    }
    fn preservation_verified(&self, _: &RemediationProposal) -> std::result::Result<(), Rejected> {
        Ok(())
    }
    fn rehearsal_verified(&self, _: &RehearsalReceipt) -> std::result::Result<(), Rejected> {
        Ok(())
    }
}
struct Clock;
impl spud_response::deadline::AuthorityClock for Clock {
    fn read_trusted(&self) -> std::result::Result<spud_response::deadline::TimePoint, Rejected> {
        Ok(spud_response::deadline::TimePoint { wall_ms: now() * 1000, boot_ms: 1000, boot_id: "fixture-boot".into() })
    }
}
struct Identity;
impl admission::LiveIdentity for Identity {
    fn check(&self, _: &RegistryTarget, _: &str) -> std::result::Result<(), Rejected> {
        Ok(())
    }
}
fn input<'a>(
    p: &'a RemediationProposal,
    event: &'a [EventId],
    r: &'a RehearsalReceipt,
    state: &'a Sha256Hex,
    observations: &'a Observations,
) -> PolicyInput<'a> {
    PolicyInput {
        proposal: p,
        stage: spud_remediate::policy::Stage::Apply,
        now: now(),
        contained_at: now() - 200,
        hold: p.hold_id.map(|id| (id, LeaseMode::Hold, QuarantineLevel::Q2)),
        target_policy: observations,
        primary_events: event,
        target_state_digest: state,
        rehearsal: Some(r),
        capacity_ok: true,
        rollback_ready: true,
        other_open: false,
        attempts: 0,
        rebuilds: 0,
        authority_verified: false,
        approver_device_implicated: false,
        frozen: false,
    }
}
fn approval(m: &ActionManifest, key: &SigningKey) -> Approval {
    let digest = m.digest().unwrap();
    Approval {
        manifest_digest: digest.clone(),
        received_at: now(),
        envelope: SignatureEnvelope {
            alg: SignatureAlg::AutoEd25519,
            key_id: "fixture-test".into(),
            signature: base64::engine::general_purpose::STANDARD
                .encode(key.sign(&signed_message(spud_response::namespace::MANIFEST, &digest)).to_bytes()),
            authenticator_data: None,
            client_data_json: None,
        },
    }
}
fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
#[test]
fn real_admission_confined_apply_verify_rollback_and_refusals() {
    signed_case(0, false);
}
#[test]
fn real_admission_bound_key_apply_verify_rollback_and_refusals() {
    signed_case(1, false);
}
#[test]
fn standalone_signed_cli_flow_and_context_refusals() {
    signed_case(0, true);
}
#[test]
fn standalone_signed_unit_cli() {
    signed_case(2, true);
}
#[test]
fn standalone_signed_account_cli() {
    signed_case(3, true);
}
fn signed_case(kind: u8, cli: bool) {
    let key_action = kind == 1;
    spud_response::denylist::enable_test_site();
    let root = dir();
    std::fs::create_dir_all(root.path().join("etc/cron.d")).unwrap();
    let file = root.path().join("etc/cron.d/fixture");
    std::fs::write(&file, b"inert test fixture").unwrap();
    let object = Confined::inspect(root.path()).unwrap().read("/etc/cron.d/fixture").unwrap().unwrap();
    let (mut p, event) = fixture(&object);
    if key_action {
        let path = "/home/example/.ssh/authorized_keys";
        std::fs::create_dir_all(root.path().join("home/example/.ssh")).unwrap();
        std::fs::write(root.path().join(path.trim_start_matches('/')), &object.bytes).unwrap();
        let key = Fact::new(
            FactAlias::new(2).unwrap(),
            "key_restore.b0",
            Assurance::OutOfGuest,
            now(),
            true,
            FactBody::AuthorizedKey(AuthorizedKey {
                path: path.into(),
                account: "example".into(),
                fingerprint: format!("SHA256:{}", "a".repeat(43)),
                options_class: KeyOptionsClass::None,
                lab_identity: false,
                line_sha256: spud_proto::digest::sha256_hex(&object.bytes),
            }),
        )
        .unwrap();
        let metadata = std::fs::metadata(root.path().join(path.trim_start_matches('/'))).unwrap();
        use std::os::unix::fs::MetadataExt;
        let binding = spud_proto::types::remediation::FileBinding::RemoveAuthorizedKey {
            path: path.into(),
            before: spud_proto::digest::sha256_hex(&object.bytes),
            line: spud_proto::digest::sha256_hex(&object.bytes),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode() & 0o7777,
        };
        p.facts.push(key);
        p.actions = vec![
            spud_remediate::producer::bound_key_candidate(
                ActionId::new(1).unwrap(),
                event.clone(),
                &p.fact_set().unwrap(),
                binding,
            )
            .unwrap(),
        ];
        p = p.seal().unwrap();
    }
    if kind == 2 || kind == 3 {
        let binding = if kind == 2 {
            let path = "/usr/lib/systemd/system/fixture.service";
            std::fs::create_dir_all(root.path().join("usr/lib/systemd/system")).unwrap();
            std::fs::create_dir_all(root.path().join("etc/systemd/system/multi-user.target.wants")).unwrap();
            std::fs::write(root.path().join(path.trim_start_matches('/')), b"inert unit").unwrap();
            let link = "/etc/systemd/system/multi-user.target.wants/fixture.service";
            std::os::unix::fs::symlink(path, root.path().join(link.trim_start_matches('/'))).unwrap();
            let o = Confined::inspect(root.path()).unwrap().read_for(Verb::DisableUnit, path).unwrap().unwrap();
            p.facts = vec![
                Fact::new(
                    FactAlias::new(1).unwrap(),
                    "fixture.b0",
                    Assurance::OutOfGuest,
                    now(),
                    true,
                    FactBody::FileObject(FileObject {
                        path: path.into(),
                        device: o.device,
                        inode: o.inode,
                        mode: o.mode,
                        uid: o.uid,
                        size: o.bytes.len() as u64,
                        sha256: spud_proto::digest::sha256_hex(&o.bytes),
                        view: FileView::B0,
                    }),
                )
                .unwrap(),
                Fact::new(
                    FactAlias::new(2).unwrap(),
                    "fixture.b0",
                    Assurance::OutOfGuest,
                    now(),
                    true,
                    FactBody::UnitObject(UnitObject {
                        name: "fixture.service".into(),
                        path: path.into(),
                        sha256: spud_proto::digest::sha256_hex(&o.bytes),
                        active_state: UnitActiveState::Inactive,
                        enabled_state: UnitEnabledState::Enabled,
                        wants: vec![],
                        wanted_by: vec![],
                        transient: false,
                    }),
                )
                .unwrap(),
            ];
            spud_proto::types::remediation::FileBinding::DisableUnit {
                path: path.into(),
                before: spud_proto::digest::sha256_hex(&o.bytes),
                links: vec![spud_proto::types::remediation::UnitLink { path: link.into(), target: path.into() }],
            }
        } else {
            let passwd = b"fixture:x:1001:1001::/home/example:/bin/sh\n";
            let shadow = b"fixture:synthetic-marker:1:0:9:7:::\n";
            std::fs::write(root.path().join("etc/passwd"), passwd).unwrap();
            std::fs::write(root.path().join("etc/shadow"), shadow).unwrap();
            p.facts = vec![
                Fact::new(
                    FactAlias::new(1).unwrap(),
                    "fixture.b0",
                    Assurance::OutOfGuest,
                    now(),
                    true,
                    FactBody::Account(Account {
                        name: "fixture".into(),
                        uid: 1001,
                        shell_class: ShellClass::Login,
                        admin: false,
                        locked: false,
                    }),
                )
                .unwrap(),
            ];
            let entries = [("/etc/passwd", passwd.as_slice()), ("/etc/shadow", shadow.as_slice())]
                .into_iter()
                .map(|(path, b)| spud_proto::types::remediation::AccountEntry {
                    path: path.into(),
                    file_sha256: spud_proto::digest::sha256_hex(b),
                    entry_sha256: spud_proto::digest::sha256_hex(b),
                })
                .collect();
            spud_proto::types::remediation::FileBinding::LockLocalAccount { account: "fixture".into(), entries }
        };
        p.actions = vec![
            spud_remediate::producer::bound_candidate(
                p.actions[0].id,
                event.clone(),
                &p.fact_set().unwrap(),
                if kind == 2 { Verb::DisableUnit } else { Verb::LockLocalAccount },
                binding,
            )
            .unwrap(),
        ];
        p = p.seal().unwrap();
    }
    let actual_path = if kind == 2 {
        "/usr/lib/systemd/system/fixture.service"
    } else if kind == 3 {
        "/etc/shadow"
    } else if key_action {
        "/home/example/.ssh/authorized_keys"
    } else {
        "/etc/cron.d/fixture"
    };
    let file = root.path().join(actual_path.trim_start_matches('/'));
    let object = Confined::inspect(root.path())
        .unwrap()
        .read_for(
            if kind == 2 {
                Verb::DisableUnit
            } else if kind == 3 {
                Verb::LockLocalAccount
            } else if key_action {
                Verb::RemoveAuthorizedKey
            } else {
                Verb::RemoveFile
            },
            actual_path,
        )
        .unwrap()
        .unwrap();
    let mut registry = registry(1, 0);
    registry.targets[0].remediation_allowed.file = true;
    registry.targets[0].remediation_allowed.key = true;
    registry.targets[0].remediation_allowed.unit = true;
    registry.targets[0].remediation_allowed.account = true;
    let policy = policy(1, 0);
    let registry =
        Verified { digest: spud_proto::digest(&registry).unwrap(), serial: 1, body: registry, signers: vec![] };
    let policy = Verified { digest: spud_proto::digest(&policy).unwrap(), serial: 1, body: policy, signers: vec![] };
    let mut protected_registry = registry.clone();
    protected_registry.body.targets[0].vmid = 727;
    protected_registry.body.targets[0].name = "asset53.example.test".into();
    protected_registry.body.targets[0].nics[0].mac = "02:00:00:00:07:27".into();
    protected_registry.digest = spud_proto::digest(&protected_registry.body).unwrap();
    let target = canary();
    p.target.target_id = target.target_id;
    p.target.cluster_or_host = target.cluster_or_host;
    p.target.node = target.home_node;
    p.target.registry_digest = registry.digest.clone();
    p = p.seal().unwrap();
    let proposal_file = root.path().join("proposal.json");
    spud_store::fs::write_private_file_atomic(&proposal_file, &spud_proto::canonical::to_vec_serialize(&p).unwrap())
        .unwrap();
    let preview = crate::cli::execute(&[
        "remediate".into(),
        "dry-run".into(),
        root.path().to_str().unwrap().into(),
        proposal_file.to_str().unwrap().into(),
    ])
    .unwrap();
    assert_eq!(preview.get("steps").unwrap().as_array().unwrap().len(), p.actions.len());
    assert_eq!(preview.get("authority").unwrap().as_str(), Some("not_admitted"));
    assert!(!root.path().join(".spud-remediation").exists());
    assert_eq!(
        crate::cli::execute(&["remediate".into(), "apply".into(), root.path().to_str().unwrap().into()])
            .unwrap_err()
            .code(),
        "remediation_executor_context_required"
    );
    assert!(!root.path().join(".spud-remediation").exists());
    let state = Sha256Hex::zero();
    let r = RehearsalReceipt {
        proposal_digest: p.digest.clone(),
        target_state_digest: state.clone(),
        tier: RehearsalTier::Rh0,
        checks: vec![VCheck::V1, VCheck::V2, VCheck::V6, VCheck::V7, VCheck::V8],
        expected_diff: Sha256Hex::zero(),
        observed_diff: Sha256Hex::zero(),
        finished_at: now(),
        clone_nicless: true,
        clone_never_started: true,
        seeded_known_good: false,
    };
    let mut m = manifest(ManifestKind::RemediateApply, QuarantineLevel::Q2, LeaseMode::Hold, now());
    let mut activating = manifest(ManifestKind::Hold, QuarantineLevel::Q2, LeaseMode::Hold, now() - 200);
    activating.manifest_id = p.hold_id.unwrap();
    activating.case_id = p.case_ids[0].clone();
    activating = spud_response::manifest::seal(activating).unwrap();
    let mut current = Containment::from_admission(&activating, &activating.digest().unwrap(), now() - 200).unwrap();
    current.state = ContainmentState::ActiveVerified;
    m.case_id = activating.case_id.clone();
    m.containment_id = Some(current.lease_id);
    m.registry_digest = registry.digest.clone();
    let b = m.remediation.as_mut().unwrap();
    b.proposal_digest = p.digest.clone();
    b.rehearsal_receipt_digest = r.digest().unwrap();
    b.steps_digest = spud_proto::digest(&p.actions).unwrap();
    m = spud_response::manifest::seal(m).unwrap();
    let key = SigningKey::from_bytes(&[47; 32]);
    let mut verifier = Ed25519Keyring::new();
    verifier
        .pin(PinnedEd25519 {
            key_id: "fixture-test".into(),
            key: key.verifying_key(),
            class: KeyClass::Test,
            namespaces: vec![spud_response::namespace::MANIFEST],
        })
        .unwrap();
    let nonce_dir = dir();
    let mut nonces = spud_execd::journal::NonceJournal::open(nonce_dir.path()).unwrap();
    let mut caps = CapsState::new();
    let denylist = spud_response::denylist::Denylist::compiled();
    let mut ctx = admission::Context {
        registry: &registry,
        policy: &policy,
        denylist: &denylist,
        node: "hv2.example.test",
        now: now(),
        time_trusted: true,
        clock: &Clock,
        frozen: false,
        guardian_ready: true,
        armed_nodes: &["hv2.example.test".into()],
        verifier: &verifier,
        identity: &Identity,
        caps: &mut caps,
        nonces: &mut nonces,
        current: Some(&current),
        registry_activation: Activation::Active,
        policy_activation: Activation::Active,
    };
    let events = [event];
    // Each refused signature uses a fresh nonce except the explicit replay test.
    let run = |manifest: &ActionManifest,
               a: &Approval,
               proposal: &RemediationProposal,
               protected: bool,
               ctx: &mut admission::Context<'_>| {
        let raw = spud_response::manifest::canonical_bytes(manifest).unwrap();
        apply(
            root.path(),
            &PolicyConfig::default(),
            input(proposal, &events, &r, &state, &Observations(protected)),
            &mut ResponseAdmission { raw: &raw, approval: a, context: ctx },
        )
    };
    let a = approval(&m, &key);
    let mut unsigned = a.clone();
    unsigned.envelope.signature.clear();
    assert!(run(&m, &unsigned, &p, false, &mut ctx).is_err());
    let mut altered = m.clone();
    altered.plan_digest = Sha256Hex::zero();
    altered.recommendation_id = "altered".into();
    altered = spud_response::manifest::seal(altered).unwrap();
    assert!(run(&altered, &a, &p, false, &mut ctx).is_err());
    let mut expired = m.clone();
    expired.manifest_id = ManifestId::new_v4();
    expired.signed_at = now() - 90;
    expired.not_after = now();
    expired = spud_response::manifest::seal(expired).unwrap();
    assert_eq!(
        run(&expired, &approval(&expired, &key), &p, false, &mut ctx).unwrap_err().code(),
        "approval_expired_or_changed"
    );
    let mut wrong = p.clone();
    wrong.target.target_id = "wrong-target".into();
    wrong = wrong.seal().unwrap();
    let mut another = m.clone();
    another.manifest_id = ManifestId::new_v4();
    another = spud_response::manifest::seal(another).unwrap();
    assert_eq!(
        run(&another, &approval(&another, &key), &wrong, false, &mut ctx).unwrap_err().code(),
        "remediation_manifest_mismatch"
    );
    another.manifest_id = ManifestId::new_v4();
    another = spud_response::manifest::seal(another).unwrap();
    assert_eq!(
        run(&another, &approval(&another, &key), &p, true, &mut ctx).unwrap_err().code(),
        "execution_policy_refused"
    );
    ctx.registry = &protected_registry;
    another.manifest_id = ManifestId::new_v4();
    another.registry_digest = protected_registry.digest.clone();
    another = spud_response::manifest::seal(another).unwrap();
    assert_eq!(run(&another, &approval(&another, &key), &p, false, &mut ctx).unwrap_err().code(), "denylist_guest");
    ctx.registry = &registry;
    assert_eq!(std::fs::read(&file).unwrap(), object.bytes);
    if cli {
        use super::context::ExecutorContext;
        let (root_device, root_inode) = Confined::inspect(root.path()).unwrap().identity().unwrap();
        let mut c = ExecutorContext {
            schema: "spudguard.confined-context.v1".into(),
            root: root.path().into(),
            root_device,
            root_inode,
            stopped_exclusive: true,
            target: canary_with_flags(&registry),
            registry: registry.body.clone(),
            policy: policy.body.clone(),
            hold: activating.clone(),
            contained_at: now() - 200,
            clock_source: "local_clock_boottime".into(),
            clock: spud_response::deadline::TimePoint {
                wall_ms: spud_execd::clock::Clock::wall_ms(&spud_execd::clock::SystemClock),
                boot_ms: spud_execd::clock::Clock::monotonic_ms(&spud_execd::clock::SystemClock),
                boot_id: super::context::local_boot_id().unwrap(),
            },
            expires_at: now() + 60,
            qualified_actions: p.actions.iter().map(|a| spud_proto::digest(a).unwrap()).collect(),
            protected_targets: vec![],
            protected_keys: vec![],
            facts_digest: spud_proto::digest(&p.facts).unwrap(),
            preservation_digest: spud_proto::digest(p.evidence_pack.as_ref().unwrap()).unwrap(),
            rehearsal: r.clone(),
            primary_events: events.to_vec(),
            target_state_digest: state.clone(),
            attempts: 0,
            rebuilds: 0,
            frozen: false,
            approver_device_implicated: false,
            caps: CapsState::new(),
            capacity_ok: true,
            rollback_ready: true,
            other_open: false,
            guardian_ready: true,
            test_key_id: "fixture-test".into(),
            test_public_key: key.verifying_key().to_bytes(),
            manifest: m.clone(),
            approval: a.clone(),
        };
        let cp = nonce_dir.path().join("context.json");
        let args = vec![
            "remediate".into(),
            "apply".into(),
            "--proposal".into(),
            proposal_file.to_str().unwrap().into(),
            "--context".into(),
            cp.to_str().unwrap().into(),
        ];
        assert_eq!(crate::cli::execute(&args).unwrap_err().code(), "remediation_context_missing");
        spud_store::fs::write_private_file_atomic(&cp, b"{}").unwrap();
        assert_eq!(crate::cli::execute(&args).unwrap_err().code(), "remediation_context_invalid");
        c.target.target_id = "wrong-target".into();
        spud_store::fs::write_private_file_atomic(&cp, &spud_proto::canonical::to_vec_serialize(&c).unwrap()).unwrap();
        assert_eq!(crate::cli::execute(&args).unwrap_err().code(), "remediation_context_mismatch");
        c.target = canary_with_flags(&registry);
        let link = nonce_dir.path().join("root-link");
        std::os::unix::fs::symlink(root.path(), &link).unwrap();
        c.root = link;
        spud_store::fs::write_private_file_atomic(&cp, &spud_proto::canonical::to_vec_serialize(&c).unwrap()).unwrap();
        assert!(crate::cli::execute(&args).is_err());
        c.root = root.path().into();
        spud_store::fs::write_private_file_atomic(&cp, &spud_proto::canonical::to_vec_serialize(&c).unwrap()).unwrap();
        let locked = Confined::open(root.path()).unwrap();
        assert_eq!(crate::cli::execute(&args).unwrap_err().code(), "executor_busy");
        drop(locked);
        std::fs::set_permissions(&cp, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(crate::cli::execute(&args).unwrap_err().code(), "remediation_context_custody");
        std::fs::set_permissions(&cp, std::fs::Permissions::from_mode(0o600)).unwrap();
        if nix::unistd::geteuid().is_root() {
            std::os::unix::fs::chown(&cp, Some(65534), None).unwrap();
            assert_eq!(crate::cli::execute(&args).unwrap_err().code(), "remediation_context_custody");
            std::os::unix::fs::chown(&cp, Some(0), None).unwrap();
        }
        // The same apply on a scripted clock, 2 ms from the end of a second and `step` ms further
        // on at each reading. A full second between readings, or any step back, is refused and
        // spends no nonce: the apply after it still goes through.
        struct Scripted(std::cell::Cell<i64>, i64, spud_response::deadline::TimePoint);
        impl spud_response::deadline::AuthorityClock for Scripted {
            fn read_trusted(&self) -> std::result::Result<spud_response::deadline::TimePoint, Rejected> {
                let on = self.0.get();
                self.0.set(on + self.1);
                let spud_response::deadline::TimePoint { wall_ms, boot_ms, boot_id } = self.2.clone();
                Ok(spud_response::deadline::TimePoint { wall_ms: wall_ms + on, boot_ms: boot_ms + on, boot_id })
            }
        }
        c.clock.wall_ms = now() * 1000 + 998;
        let scripted = |step: i64| Scripted(std::cell::Cell::new(0), step, c.clock.clone());
        for step in [1000, 5000] {
            let refused = super::context::execute_with(&proposal_file, &c, &scripted(step)).unwrap_err();
            assert_eq!(refused.code(), "effect_clock_invalid", "{step}");
        }
        assert_eq!(
            super::context::execute_with(&proposal_file, &c, &scripted(-1)).unwrap_err().code(),
            "time_untrusted"
        );
        assert_eq!(std::fs::read(&file).unwrap(), object.bytes);
        assert_eq!(crate::cli::execute(&args).unwrap().get("status").unwrap().as_str(), Some("applied_verified"));
        // Readings at .998 (the first check), .999 (the second judged) and 1.000 (the anchor):
        // admission goes on past the clock to the spent nonce.
        assert_eq!(
            super::context::execute_with(&proposal_file, &c, &scripted(1)).unwrap_err().code(),
            "manifest_replayed"
        );
        assert_eq!(crate::cli::execute(&args).unwrap_err().code(), "manifest_replayed");
        // The caps carried over from earlier runs live in the tree; losing that file must not
        // reset them to the context's starting caps once an admission has consumed a nonce.
        std::fs::remove_file(root.path().join(".spud-remediation/caps.json")).unwrap();
        assert_eq!(crate::cli::execute(&args).unwrap_err().code(), "remediation_caps_missing");
    } else {
        run(&m, &a, &p, false, &mut ctx).unwrap();
    }
    if kind == 2 {
        assert_eq!(std::fs::read(&file).unwrap(), object.bytes);
        assert_eq!(
            std::fs::read_link(root.path().join("etc/systemd/system/fixture.service")).unwrap(),
            Path::new("/dev/null")
        );
    } else if kind == 3 {
        assert_eq!(std::fs::read(&file).unwrap(), b"fixture:!synthetic-marker:1:0:9:7:::\n");
    } else if key_action {
        assert_eq!(std::fs::read(&file).unwrap(), b"");
    } else {
        assert!(!file.exists());
    }
    if !cli {
        assert_eq!(run(&m, &a, &p, false, &mut ctx).unwrap_err().code(), "manifest_replayed");
        // Replay protection survives reopening the durable ledger.
        use admission::NonceLedger as _;
        assert_eq!(
            spud_execd::journal::NonceJournal::open(nonce_dir.path())
                .unwrap()
                .consume(m.manifest_id, &m.digest().unwrap())
                .unwrap_err()
                .code(),
            "manifest_replayed"
        );
    }
    for verb in ["verify", "recover", "rollback", "rollback"] {
        // Without --apply only the plan: the journal is read, nothing changes.
        let plan = execute(&["remediate".into(), verb.into(), root.path().to_str().unwrap().into()]).unwrap();
        assert_eq!(plan.get("status").and_then(Value::as_str), Some("plan"));
        execute(&["remediate".into(), verb.into(), root.path().to_str().unwrap().into(), "--apply".into()]).unwrap();
    }
    let restored = Confined::inspect(root.path())
        .unwrap()
        .read_for(
            if kind == 2 {
                Verb::DisableUnit
            } else if kind == 3 {
                Verb::LockLocalAccount
            } else if key_action {
                Verb::RemoveAuthorizedKey
            } else {
                Verb::RemoveFile
            },
            actual_path,
        )
        .unwrap()
        .unwrap();
    assert_eq!(restored, object);
}

fn canary_with_flags(r: &Verified<Registry>) -> RegistryTarget {
    r.body.targets[0].clone()
}
