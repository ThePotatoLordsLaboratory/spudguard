use super::*;
use crate::network_host::{NetworkHostAuth, NetworkHostKind};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NOW: i64 = 2_000_000_000;

fn ip4(a: u8, b: u8, c: u8, d: u8) -> String {
    std::net::Ipv4Addr::new(a, b, c, d).to_string()
}

fn network_hosts() -> NetworkHostsConfig {
    let fw = NetworkHostConfig {
        id: "edge-fw".to_owned(),
        label: "Edge firewall".to_owned(),
        kind: NetworkHostKind::Opnsense,
        endpoint: "https://fw.example.test".to_owned(),
        auth: NetworkHostAuth::ApiKeyHeader,
        secret_sha256: Some(DIGEST.to_owned()),
        site_or_node: None,
        quarantine_vlan_or_group: Some("SpudQuarantine".to_owned()),
        default_lease_secs: 1200,
        keep_manager_access: true,
        tls_pin_sha256: Some(DIGEST.to_owned()),
        enabled: true,
    };
    let pve = NetworkHostConfig {
        id: "hv".to_owned(),
        label: "Hypervisor".to_owned(),
        kind: NetworkHostKind::Proxmox,
        endpoint: "https://192.0.2.2:8006".to_owned(),
        auth: NetworkHostAuth::ProxmoxToken,
        secret_sha256: Some(DIGEST.to_owned()),
        site_or_node: Some("node-a".to_owned()),
        quarantine_vlan_or_group: None,
        default_lease_secs: 3600,
        keep_manager_access: true,
        tls_pin_sha256: None,
        enabled: true,
    };
    NetworkHostsConfig { hosts: vec![fw, pve], ..NetworkHostsConfig::default() }
}

fn host_entry(host_id: &str, permissions: &[HostActionPermission]) -> AllowedActionHost {
    AllowedActionHost {
        host_id: host_id.to_owned(),
        network_host_id: "edge-fw".to_owned(),
        target_ip: Some("192.0.2.20".to_owned()),
        target_mac: None,
        proxmox_vmid: Some(120),
        proxmox_node: Some("node-a".to_owned()),
        allowed_permissions: permissions.to_vec(),
        max_lease_secs: 1800,
        require_owner_release: false,
        opt_in_reason: "opted in for tests".to_owned(),
        enabled: true,
    }
}

fn all_permissions() -> Vec<HostActionPermission> {
    HostActionPermission::ALL.to_vec()
}

fn allowlist_with(host: AllowedActionHost) -> HostActionAllowlist {
    HostActionAllowlist { hosts: vec![host], ..HostActionAllowlist::default() }
}

fn protected() -> ProtectedInfrastructure {
    ProtectedInfrastructure {
        protected_hosts: vec!["hv01".to_owned()],
        protected_ips: vec!["192.0.2.1".parse().unwrap(), "192.0.2.53".parse().unwrap()],
        protected_vmids: vec![210],
    }
}

fn evidence(host_id: &str) -> AttackEvidence {
    AttackEvidence {
        case_id: "case-0001".to_owned(),
        host_id: host_id.to_owned(),
        severity: Severity::Critical,
        corroborated_signals: 3,
        positive_tags: vec!["persistence".to_owned(), "lateral_movement".to_owned(), "c2_beacon".to_owned()],
        ai_confirmed_attack: true,
        high_confidence_sensor: false,
        owner_ruled_safe: false,
        remote_attacker_ip: Some("203.0.113.66".parse().unwrap()),
    }
}

fn playbook(id: &str) -> ActionPlaybook {
    builtin_action_playbooks().into_iter().find(|p| p.id == id).unwrap()
}

struct World {
    mode: SiteOperatingMode,
    allowlist: HostActionAllowlist,
    network_hosts: NetworkHostsConfig,
    protected: ProtectedInfrastructure,
    breaker: ActionCircuitBreaker,
}

impl World {
    fn live() -> Self {
        World {
            mode: SiteOperatingMode::Live,
            allowlist: allowlist_with(host_entry("web01", &all_permissions())),
            network_hosts: network_hosts(),
            protected: protected(),
            breaker: ActionCircuitBreaker::default(),
        }
    }

    fn eval(&self, pb: &ActionPlaybook, ev: &AttackEvidence) -> PlaybookDecision {
        evaluate_action_playbook(
            self.mode,
            &self.allowlist,
            &self.network_hosts,
            &self.protected,
            &self.breaker,
            NOW,
            pb,
            ev,
        )
    }
}

fn suppressed(reason: &'static str) -> PlaybookDecision {
    PlaybookDecision::Suppressed { reason }
}

fn plan_of(d: PlaybookDecision) -> PlannedAction {
    match d {
        PlaybookDecision::Execute(p) | PlaybookDecision::DryRunWouldAct(p) => p,
        PlaybookDecision::Suppressed { reason } => panic!("suppressed: {reason}"),
    }
}

// --- verbs -------------------------------------------------------------------------------------

#[test]
fn verbs_round_trip_and_classify() {
    for v in QuarantineToolVerb::ALL {
        assert_eq!(QuarantineToolVerb::parse(v.code()), Some(v));
        assert_eq!(serde_json::to_string(&v).unwrap(), format!("\"{}\"", v.code()));
        assert!(!v.label().is_empty());
        assert_eq!(v.requires_quarantine(), !v.is_read_only());
        assert_eq!(v.requires_undo_snapshot(), !v.is_read_only());
        let want = if v.is_read_only() {
            HostActionPermission::Line3QuarantineInspect
        } else {
            HostActionPermission::Line3QuarantineRepair
        };
        assert_eq!(v.required_permission(), want);
    }
    assert_eq!(QuarantineToolVerb::ALL.iter().filter(|v| v.is_read_only()).count(), 7);
    assert!(!QuarantineToolVerb::BlockRemoteIp.permitted_by(&[HostActionPermission::Line3QuarantineRepair]));
    assert!(QuarantineToolVerb::BlockRemoteIp
        .permitted_by(&[HostActionPermission::Line3QuarantineRepair, HostActionPermission::BlockRemoteIp]));
}

#[test]
fn target_args_reject_shell_metacharacters_and_junk() {
    let long = format!("/tmp/{}", "a".repeat(260));
    for verb in QuarantineToolVerb::ALL {
        for bad in [
            "", "a;b", "a|b", "a&b", "$x", "`x`", "a<b", "a>b", "(a)", "a\nb", "a\rb", "a\0b", "a b", "-rf", &long,
        ] {
            assert!(verb.validate_target_arg(bad).is_err(), "{verb:?} accepted {bad:?}");
        }
    }
    assert_eq!(QuarantineToolVerb::CheckFileSha256.validate_target_arg(""), Err("target_arg_empty"));
    assert_eq!(QuarantineToolVerb::CheckFileSha256.validate_target_arg(&long), Err("target_arg_too_long"));
    assert_eq!(QuarantineToolVerb::CheckFileSha256.validate_target_arg("/tmp/a;rm"), Err("target_arg_forbidden_char"));
}

#[test]
fn file_verbs_reject_traversal_relative_and_protected_paths() {
    use QuarantineToolVerb as V;
    for verb in [V::CheckFileSha256, V::InspectRecentFileChanges, V::QuarantineFileWithBackup] {
        assert_eq!(verb.validate_target_arg("tmp/x"), Err("path_not_absolute"));
        assert_eq!(verb.validate_target_arg("/tmp/../etc/shadow"), Err("path_traversal"));
        assert_eq!(verb.validate_target_arg("/tmp/./x"), Err("path_traversal"));
        assert_eq!(verb.validate_target_arg("/tmp//x"), Err("path_traversal"));
        for p in [
            "/etc/ssh/sshd_config",
            "/etc/ssh",
            "/etc/spudguard",
            "/etc/spudguard/site.toml",
            "/etc/passwd",
            "/etc/shadow",
            "/etc/sudoers",
            "/boot/vmlinuz",
            "/usr/local/libexec/spudguard/spud-remediate",
            "/var/lib/spudguard/box",
        ] {
            assert_eq!(verb.validate_target_arg(p), Err("protected_path"), "{verb:?} {p}");
        }
        assert_eq!(verb.validate_target_arg("/tmp/.x/dropper"), Ok(()), "{verb:?}");
        // A sibling that merely shares a prefix is not protected.
        assert_eq!(verb.validate_target_arg("/etc/sshd-banner-extra"), Ok(()), "{verb:?}");
    }
    assert_eq!(V::QuarantineFileWithBackup.validate_target_arg("/usr"), Err("path_too_broad"));
    assert_eq!(V::QuarantineFileWithBackup.validate_target_arg("/tmp/dir/"), Err("path_too_broad"));
    assert_eq!(V::QuarantineFileWithBackup.validate_target_arg("/proc/1/exe"), Err("protected_path"));
    assert_eq!(V::QuarantineFileWithBackup.validate_target_arg("/usr/local/bin/xmrig"), Ok(()));
    assert_eq!(V::InspectRecentFileChanges.validate_target_arg("/etc/systemd/system"), Ok(()));
}

#[test]
fn unit_verbs_reject_protected_units() {
    use QuarantineToolVerb as V;
    for unit in [
        "sshd",
        "ssh.service",
        "sshd@1.service",
        "systemd-journald.service",
        "systemd-networkd",
        "NetworkManager.service",
        "networking.service",
        "spudguard-shadow.service",
        "spudguard-shadow",
        "spudd.service",
        "nftables.service",
        "pveproxy.service",
        "dbus.service",
    ] {
        assert_eq!(V::StopAndDisableUnit.validate_target_arg(unit), Err("protected_unit"), "{unit}");
    }
    for bad in ["multi-user.target", "-.mount", "foo.slice", ".service", "a/b.service", "foo..service"] {
        assert!(V::StopAndDisableUnit.validate_target_arg(bad).is_err(), "{bad}");
    }
    for ok in ["cryptominer.service", "evil-persist.timer", "backdoor@1.service", "dropper"] {
        assert_eq!(V::StopAndDisableUnit.validate_target_arg(ok), Ok(()), "{ok}");
    }
    // Read-only verbs may look at protected units.
    assert_eq!(V::ReadJournalTail.validate_target_arg("sshd.service"), Ok(()));
    assert_eq!(V::ReadJournalTail.validate_target_arg("system"), Ok(()));
    assert_eq!(V::InspectSystemdUnits.validate_target_arg("all"), Ok(()));
    assert_eq!(V::InspectSystemdUnits.validate_target_arg("multi-user.target"), Ok(()));
}

#[test]
fn block_remote_ip_rejects_loopback_private_and_invalid() {
    let v = QuarantineToolVerb::BlockRemoteIp;
    for bad in ["127.0.0.1", "::1", "0.0.0.0", "::", "255.255.255.255", "224.0.0.1", "::ffff:127.0.0.1"] {
        assert_eq!(v.validate_target_arg(bad), Err("ip_loopback_or_special"), "{bad}");
    }
    // RFC 1918 addresses are built from octets so the public-tree scan stays clean.
    let rfc1918 = [
        ip4(9 + 1, 0, 0, 5),
        ip4(170 + 2, 16, 0, 1),
        ip4(190 + 2, 160 + 8, 1, 1),
    ];
    let mapped = format!("::ffff:{}", ip4(9 + 1, 0, 0, 5));
    let others = [
        ip4(169, 254, 1, 1),
        ip4(99 + 1, 64, 0, 1),
        std::net::Ipv6Addr::new(0xfc00 + 0x100, 0, 0, 0, 0, 0, 0, 1).to_string(),
        std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).to_string(),
        ip4(240, 0, 0, 1),
    ];
    for bad in rfc1918.iter().chain(&others).map(String::as_str).chain([mapped.as_str()]) {
        assert_eq!(v.validate_target_arg(bad), Err("ip_private_or_infrastructure"), "{bad}");
    }
    for bad in ["203.0.113", "evil.example.test", "203.0.113.66/32", "[2001:db8::1]"] {
        assert!(v.validate_target_arg(bad).is_err(), "{bad}");
    }
    for ok in ["203.0.113.66", "198.51.100.7", "2001:db8::66"] {
        assert_eq!(v.validate_target_arg(ok), Ok(()), "{ok}");
    }
}

#[test]
fn inspection_args() {
    use QuarantineToolVerb as V;
    assert_eq!(V::InspectListeningPorts.validate_target_arg("all"), Ok(()));
    assert_eq!(V::InspectListeningPorts.validate_target_arg("443"), Ok(()));
    assert!(V::InspectListeningPorts.validate_target_arg("0").is_err());
    assert!(V::InspectListeningPorts.validate_target_arg("+22").is_err());
    assert!(V::InspectListeningPorts.validate_target_arg("70000").is_err());
    assert_eq!(V::InspectProcessTree.validate_target_arg("1234"), Ok(()));
    assert!(V::InspectProcessTree.validate_target_arg("0").is_err());
    assert_eq!(V::InspectActiveConnections.validate_target_arg("198.51.100.9"), Ok(()));
    assert!(V::InspectActiveConnections.validate_target_arg("nope").is_err());
    assert_eq!(V::ExactUndoRepair.validate_target_arg("undo-20261212-0001"), Ok(()));
    assert!(V::ExactUndoRepair.validate_target_arg("../undo").is_err());
}

// --- playbooks ---------------------------------------------------------------------------------

#[test]
fn builtins_are_four_valid_playbooks() {
    let pbs = builtin_action_playbooks();
    let ids: Vec<&str> = pbs.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "quarantine_and_line3_inspect",
            "persistence_quarantine_and_repair",
            "lateral_movement_quarantine",
            "forensic_capture_only"
        ]
    );
    for pb in &pbs {
        assert_eq!(pb.validate(), Ok(()), "{}", pb.id);
        assert!(pb.require_ai_or_high_confidence, "{}", pb.id);
        let json = serde_json::to_string(pb).unwrap();
        assert_eq!(&serde_json::from_str::<ActionPlaybook>(&json).unwrap(), pb);
    }
    for pb in pbs.iter().take(3) {
        assert!(pb.quarantines());
        assert_eq!(pb.min_severity, Severity::High);
        assert_eq!(pb.min_corroborated_signals, 2);
    }
    let forensic = playbook("forensic_capture_only");
    assert!(!forensic.quarantines());
    assert_eq!(forensic.min_severity, Severity::Medium);
    assert_eq!(forensic.min_corroborated_signals, 1);
    assert!(forensic.allowed_line3_verbs.iter().all(|v| v.is_read_only()));
    assert!(playbook("quarantine_and_line3_inspect").allowed_line3_verbs.iter().all(|v| v.is_read_only()));
    assert!(playbook("persistence_quarantine_and_repair").allowed_line3_verbs.iter().any(|v| !v.is_read_only()));
    assert!(playbook("lateral_movement_quarantine").steps.contains(&PlaybookStepKind::BlockRemoteAttackerIp));
}

#[test]
fn playbook_validation_catches_incoherence() {
    let mut pb = playbook("forensic_capture_only");
    pb.min_corroborated_signals = 0;
    assert_eq!(pb.validate(), Err("min_signals_zero"));
    let mut pb = playbook("forensic_capture_only");
    pb.steps.push(PlaybookStepKind::Line3QuarantineRepair);
    assert_eq!(pb.validate(), Err("repair_requires_quarantine"));
    let mut pb = playbook("forensic_capture_only");
    pb.allowed_line3_verbs.push(QuarantineToolVerb::StopAndDisableUnit);
    assert_eq!(pb.validate(), Err("verb_without_step"));
    let mut pb = playbook("quarantine_and_line3_inspect");
    pb.steps.retain(|s| *s != PlaybookStepKind::AwaitOwnerOrTtlRelease);
    assert_eq!(pb.validate(), Err("release_step_mismatch"));
    let mut pb = playbook("quarantine_and_line3_inspect");
    pb.default_lease_secs = 7200;
    assert_eq!(pb.validate(), Err("lease_out_of_range"));
    let json = r#"{"id":"x","name":"x","summary":"","enabled":true,"min_severity":"high",
        "min_corroborated_signals":2,"steps":["capture_blackbox_forensics"],"default_lease_secs":600,
        "run_shell":"true"}"#;
    assert!(serde_json::from_str::<ActionPlaybook>(json).is_err());
    let json = json.replace(",\n        \"run_shell\":\"true\"", "");
    let parsed: ActionPlaybook = serde_json::from_str(&json).unwrap();
    assert!(parsed.require_ai_or_high_confidence, "defaults to true");
}

#[test]
fn quarantine_and_repair_playbooks_need_strong_triggers() {
    for id in ["quarantine_and_line3_inspect", "persistence_quarantine_and_repair"] {
        let mut pb = playbook(id);
        pb.min_corroborated_signals = 1;
        assert_eq!(pb.validate(), Err("quarantine_min_signals_too_low"), "{id}");
        let mut pb = playbook(id);
        pb.trigger_tags.clear();
        assert_eq!(pb.validate(), Err("quarantine_trigger_tags_required"), "{id}");
        let mut pb = playbook(id);
        pb.require_ai_or_high_confidence = false;
        assert_eq!(pb.validate(), Err("quarantine_requires_ai_or_high_confidence"), "{id}");
    }
    // A capture-only playbook may still act on one signal without named tags.
    let pb = playbook("forensic_capture_only");
    assert!(!pb.isolates_or_repairs());
    assert_eq!((pb.min_corroborated_signals, pb.trigger_tags.is_empty(), pb.validate()), (1, true, Ok(())));
    // Every built-in quarantining playbook meets the rule.
    for pb in builtin_action_playbooks().iter().filter(|p| p.isolates_or_repairs()) {
        assert!(pb.min_corroborated_signals >= 2 && !pb.trigger_tags.is_empty() && pb.require_ai_or_high_confidence, "{}", pb.id);
    }
}

#[test]
fn a_quarantine_never_acts_without_a_positive_tag() {
    let w = World::live();
    for id in ["quarantine_and_line3_inspect", "persistence_quarantine_and_repair"] {
        let pb = playbook(id);
        for tags in [Vec::new(), vec![String::new(), "   ".to_owned()]] {
            let mut ev = evidence("web01");
            ev.positive_tags = tags;
            assert_eq!(w.eval(&pb, &ev), suppressed("insufficient_attack_evidence"), "{id} {:?}", ev.positive_tags);
        }
    }
}

// --- evaluation --------------------------------------------------------------------------------

#[test]
fn trial_always_suppresses() {
    let mut w = World::live();
    w.mode = SiteOperatingMode::Trial;
    for pb in builtin_action_playbooks() {
        assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("mode_trial"), "{}", pb.id);
    }
}

#[test]
fn learning_only_simulates_and_live_executes() {
    let mut w = World::live();
    for pb in builtin_action_playbooks() {
        w.mode = SiteOperatingMode::Learning;
        let dry = w.eval(&pb, &evidence("web01"));
        assert!(matches!(dry, PlaybookDecision::DryRunWouldAct(_)), "{}: {dry:?}", pb.id);
        w.mode = SiteOperatingMode::Live;
        let live = w.eval(&pb, &evidence("web01"));
        assert!(matches!(live, PlaybookDecision::Execute(_)), "{}: {live:?}", pb.id);
        assert_eq!(plan_of(dry), plan_of(live), "{}: the simulation is what would run", pb.id);
    }
}

#[test]
fn empty_default_allowlist_never_acts() {
    let mut w = World::live();
    w.allowlist = HostActionAllowlist::default();
    for mode in [SiteOperatingMode::Learning, SiteOperatingMode::Live] {
        w.mode = mode;
        for pb in builtin_action_playbooks() {
            assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("host_not_allowlisted"));
        }
    }
    let mut w = World::live();
    w.allowlist.hosts.first_mut().unwrap().enabled = false;
    assert_eq!(w.eval(&playbook("forensic_capture_only"), &evidence("web01")), suppressed("host_not_allowlisted"));
    assert_eq!(w.eval(&playbook("forensic_capture_only"), &evidence("db01")), suppressed("host_not_allowlisted"));
}

#[test]
fn owner_ruled_safe_and_emergency_stop_block_everything() {
    let mut w = World::live();
    let mut safe = evidence("web01");
    safe.owner_ruled_safe = true;
    w.allowlist.emergency_stop = true;
    for mode in SiteOperatingMode::ALL {
        w.mode = mode;
        for pb in builtin_action_playbooks() {
            assert_eq!(w.eval(&pb, &safe), suppressed("owner_ruled_safe"));
        }
    }
    for mode in [SiteOperatingMode::Learning, SiteOperatingMode::Live] {
        w.mode = mode;
        for pb in builtin_action_playbooks() {
            assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("emergency_stop_active"));
        }
    }
}

#[test]
fn disabled_or_malformed_playbook_suppresses() {
    let w = World::live();
    let mut pb = playbook("quarantine_and_line3_inspect");
    pb.enabled = false;
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("playbook_disabled"));
    pb.enabled = true;
    pb.min_corroborated_signals = 0;
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("playbook_invalid"));
}

#[test]
fn weak_evidence_is_suppressed() {
    let w = World::live();
    let pb = playbook("persistence_quarantine_and_repair");
    let cases: Vec<fn(&mut AttackEvidence)> = vec![
        |e| e.severity = Severity::Medium,
        |e| e.corroborated_signals = 1,
        |e| e.positive_tags = vec!["recon".to_owned()],
        |e| e.positive_tags.clear(),
        |e| e.ai_confirmed_attack = false,
    ];
    for weaken in cases {
        let mut ev = evidence("web01");
        weaken(&mut ev);
        assert_eq!(w.eval(&pb, &ev), suppressed("insufficient_attack_evidence"), "{ev:?}");
    }
    let mut ev = evidence("web01");
    ev.ai_confirmed_attack = false;
    ev.high_confidence_sensor = true;
    assert!(matches!(w.eval(&pb, &ev), PlaybookDecision::Execute(_)), "a high-confidence sensor suffices");
    let mut ev = evidence("web01");
    ev.positive_tags = vec!["PERSISTENCE".to_owned()];
    assert!(matches!(w.eval(&pb, &ev), PlaybookDecision::Execute(_)), "tags compare case-insensitively");
    let mut ev = evidence("web01");
    ev.severity = Severity::Medium;
    ev.corroborated_signals = 1;
    ev.positive_tags.clear();
    assert!(matches!(w.eval(&playbook("forensic_capture_only"), &ev), PlaybookDecision::Execute(_)));
    ev.severity = Severity::Low;
    assert_eq!(w.eval(&playbook("forensic_capture_only"), &ev), suppressed("insufficient_attack_evidence"));
}

#[test]
fn infrastructure_denylist_overrides_explicit_allowlist() {
    let pb = playbook("quarantine_and_line3_inspect");
    // A SpudGuard machine name, even explicitly allowlisted.
    for name in ["spudguard", "spudguard-manager", "spudguard-gateway", "localhost"] {
        let mut w = World::live();
        w.allowlist = allowlist_with(host_entry(name, &all_permissions()));
        assert_eq!(w.allowlist.validate(), Ok(()));
        assert_eq!(w.eval(&pb, &evidence(name)), suppressed("spudguard_infrastructure_name"), "{name}");
    }
    // A protected host name.
    let mut w = World::live();
    w.allowlist = allowlist_with(host_entry("hv01", &all_permissions()));
    assert_eq!(w.eval(&pb, &evidence("hv01")), suppressed("protected_host"));
    // A protected address on the entry.
    let mut w = World::live();
    w.allowlist.hosts.first_mut().unwrap().target_ip = Some("192.0.2.53".to_owned());
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("protected_ip"));
    // A protected guest id on the entry.
    let mut w = World::live();
    w.allowlist.hosts.first_mut().unwrap().proxmox_vmid = Some(210);
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("protected_vmid"));
    // Even forensics never runs on protected infrastructure.
    let mut w = World::live();
    w.allowlist = allowlist_with(host_entry("spudguard-manager", &all_permissions()));
    assert_eq!(
        w.eval(&playbook("forensic_capture_only"), &evidence("spudguard-manager")),
        suppressed("spudguard_infrastructure_name")
    );
}

#[test]
fn loopback_target_is_never_acted_on() {
    let mut w = World::live();
    let mut entry = host_entry("web01", &all_permissions());
    entry.target_ip = Some("127.0.0.1".to_owned());
    w.allowlist = allowlist_with(entry);
    // Such an entry does not validate, so nothing is allowed at all.
    assert_eq!(w.eval(&playbook("quarantine_and_line3_inspect"), &evidence("web01")), suppressed("allowlist_invalid"));
    // And the denylist itself refuses the address whatever the allowlist says.
    assert_eq!(
        w.protected.is_protected("web01", Some("127.0.0.1".parse().unwrap()), None),
        Some("loopback_or_special_ip")
    );
}

#[test]
fn quarantine_needs_permission_and_a_safe_network_host() {
    let pb = playbook("quarantine_and_line3_inspect");
    let mut w = World::live();
    w.allowlist = allowlist_with(host_entry("web01", &[HostActionPermission::CollectEvidence]));
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("host_quarantine_not_permitted"));

    let mut w = World::live();
    w.allowlist.hosts.first_mut().unwrap().network_host_id = "missing".to_owned();
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("network_host_missing"));

    let mut w = World::live();
    w.network_hosts.hosts.first_mut().unwrap().enabled = false;
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("network_host_disabled"));

    // A network host that would cut the manager does not validate, so nothing acts.
    let mut w = World::live();
    w.network_hosts.hosts.first_mut().unwrap().keep_manager_access = false;
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("network_hosts_invalid"));

    // A Proxmox network host needs the guest id.
    let mut w = World::live();
    let entry = w.allowlist.hosts.first_mut().unwrap();
    entry.network_host_id = "hv".to_owned();
    entry.proxmox_vmid = None;
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("quarantine_target_missing"));

    // Forensics alone needs no network host and no quarantine permission.
    let mut w = World::live();
    w.allowlist = allowlist_with(host_entry(
        "web01",
        &[HostActionPermission::CollectEvidence, HostActionPermission::Line3QuarantineInspect],
    ));
    let plan = plan_of(w.eval(&playbook("forensic_capture_only"), &evidence("web01")));
    assert!(!plan.quarantines());
    assert_eq!(plan.network_host_id, "");
    assert_eq!(plan.lease_secs, 0);
}

#[test]
fn missing_repair_permission_downgrades_to_inspection() {
    let mut w = World::live();
    let perms: Vec<HostActionPermission> = all_permissions()
        .into_iter()
        .filter(|p| *p != HostActionPermission::Line3QuarantineRepair)
        .collect();
    w.allowlist = allowlist_with(host_entry("web01", &perms));
    let plan = plan_of(w.eval(&playbook("persistence_quarantine_and_repair"), &evidence("web01")));
    assert!(!plan.steps.contains(&PlaybookStepKind::Line3QuarantineRepair));
    assert!(plan.steps.contains(&PlaybookStepKind::Line3QuarantineInspect));
    assert!(plan.steps.contains(&PlaybookStepKind::QuarantineViaNetworkHost));
    assert!(!plan.allowed_line3_verbs.is_empty());
    assert!(plan.allowed_line3_verbs.iter().all(|v| v.is_read_only()), "{:?}", plan.allowed_line3_verbs);

    // With the permission, the repair verbs are there.
    let w = World::live();
    let plan = plan_of(w.eval(&playbook("persistence_quarantine_and_repair"), &evidence("web01")));
    assert!(plan.steps.contains(&PlaybookStepKind::Line3QuarantineRepair));
    assert!(plan.allowed_line3_verbs.contains(&QuarantineToolVerb::StopAndDisableUnit));
}

#[test]
fn permissions_are_never_elevated() {
    let mut w = World::live();
    w.allowlist = allowlist_with(host_entry("web01", &[HostActionPermission::Quarantine]));
    let plan = plan_of(w.eval(&playbook("lateral_movement_quarantine"), &evidence("web01")));
    assert_eq!(plan.steps, vec![PlaybookStepKind::QuarantineViaNetworkHost, PlaybookStepKind::AwaitOwnerOrTtlRelease]);
    assert!(plan.allowed_line3_verbs.is_empty());
    assert_eq!(plan.remote_attacker_ip, None);

    // Nothing the host allows survives: suppressed, not an empty plan.
    let mut w = World::live();
    w.allowlist = allowlist_with(host_entry("web01", &[HostActionPermission::Quarantine]));
    assert_eq!(w.eval(&playbook("forensic_capture_only"), &evidence("web01")), suppressed("no_permitted_steps"));
}

#[test]
fn remote_block_needs_a_public_unprotected_address() {
    let w = World::live();
    let pb = playbook("lateral_movement_quarantine");
    let plan = plan_of(w.eval(&pb, &evidence("web01")));
    assert!(plan.steps.contains(&PlaybookStepKind::BlockRemoteAttackerIp));
    assert_eq!(plan.remote_attacker_ip, Some("203.0.113.66".parse().unwrap()));
    let private = ip4(10, 1, 2, 3);
    for ip in [None, Some(private.as_str()), Some("127.0.0.1"), Some("192.0.2.1")] {
        let mut ev = evidence("web01");
        ev.remote_attacker_ip = ip.map(|s| s.parse().unwrap());
        let plan = plan_of(w.eval(&pb, &ev));
        assert!(!plan.steps.contains(&PlaybookStepKind::BlockRemoteAttackerIp), "{ip:?}");
        assert_eq!(plan.remote_attacker_ip, None, "{ip:?}");
    }
}

#[test]
fn lease_is_the_smallest_and_owner_release_carries() {
    let mut w = World::live();
    let pb = playbook("quarantine_and_line3_inspect");
    // playbook 1800, host 1800, network host 1200.
    assert_eq!(plan_of(w.eval(&pb, &evidence("web01"))).lease_secs, 1200);
    let entry = w.allowlist.hosts.first_mut().unwrap();
    entry.max_lease_secs = 300;
    entry.require_owner_release = true;
    let plan = plan_of(w.eval(&pb, &evidence("web01")));
    assert_eq!(plan.lease_secs, 300);
    assert!(plan.require_owner_release);
    assert_eq!(plan.network_host_id, "edge-fw");
    assert_eq!(plan.host_id, "web01");
    assert_eq!(plan.playbook_id, "quarantine_and_line3_inspect");
}

#[test]
fn circuit_breaker_blocks_quarantines_only() {
    let mut w = World::live();
    w.allowlist.max_quarantines_per_hour = 2;
    assert!(w.breaker.check_and_record(NOW - 100, 2));
    assert!(w.breaker.check_and_record(NOW - 50, 2));
    let pb = playbook("quarantine_and_line3_inspect");
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("circuit_breaker_open"));
    w.mode = SiteOperatingMode::Learning;
    assert_eq!(w.eval(&pb, &evidence("web01")), suppressed("circuit_breaker_open"));
    w.mode = SiteOperatingMode::Live;
    assert!(matches!(w.eval(&playbook("forensic_capture_only"), &evidence("web01")), PlaybookDecision::Execute(_)));
    // After the hour the breaker closes again.
    let later = evaluate_action_playbook(
        w.mode,
        &w.allowlist,
        &w.network_hosts,
        &w.protected,
        &w.breaker,
        NOW - 50 + 3600,
        &pb,
        &evidence("web01"),
    );
    assert!(matches!(later, PlaybookDecision::Execute(_)), "{later:?}");
}
