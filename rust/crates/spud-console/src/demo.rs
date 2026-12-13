//! The made-up quarantine and community-share bridges of the offline demo (Wave 35G).
//!
//! Everything here is synthetic: documentation addresses (RFC 5737 `192.0.2.x`), names under
//! `.example.test`, made-up ids. Nothing is reached and nothing is kept past the process. The
//! quarantine bridge keeps its state in memory, so a test (or a program that wires it) can switch
//! every toggle and see the change; the demo's pages draw the switches as samples with nothing to
//! press, like every other demo form.

use std::sync::Mutex;

use crate::bridges::{
    ActionPlaybook, AllowedActionHost, BridgeError, CommunityBatchExportArtifact, CommunityBatchExportRequest, CommunityExportArtifact, CommunityExportRequest, HostActionPermission, NetworkHostAuth, NetworkHostConfig,
    NetworkHostKind, QuarantineActionsUiBridge, QuarantineDashboardSnapshot, QuarantineLeaseView, RepairSessionView, RepairTurnView, SiteOperatingMode,
};

/// The demo's case that opened its quarantine (the first case of the demo's list).
pub const DEMO_CASE: &str = "evt-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
/// The demo's quarantine lease.
pub const DEMO_LEASE: &str = "lease-demo-0001";
/// The demo's dry run.
pub const DEMO_DRY_RUN: &str = "lease-demo-0002";
/// The exact-undo snapshot of the demo's one repair.
pub const DEMO_UNDO: &str = "undo-demo-0001";

/// A made-up digest (never a real key's).
const DEMO_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// The demo's two network hosts: a UniFi controller and a Proxmox VE node.
pub fn demo_network_hosts() -> Vec<NetworkHostConfig> {
    vec![
        NetworkHostConfig {
            id: "demo-router".into(),
            label: "UniFi gateway (sample)".into(),
            kind: NetworkHostKind::Unifi,
            endpoint: "https://router.example.test:8443".into(),
            auth: NetworkHostAuth::ApiKeyHeader,
            secret_sha256: Some(DEMO_DIGEST.into()),
            site_or_node: Some("default".into()),
            quarantine_vlan_or_group: Some("quarantine-vlan-99".into()),
            default_lease_secs: 1800,
            keep_manager_access: true,
            tls_pin_sha256: Some(DEMO_DIGEST.into()),
            enabled: true,
        },
        NetworkHostConfig {
            id: "demo-hypervisor".into(),
            label: "Proxmox VE hypervisor (sample)".into(),
            kind: NetworkHostKind::Proxmox,
            endpoint: "https://hypervisor.example.test:8006".into(),
            auth: NetworkHostAuth::ProxmoxToken,
            secret_sha256: Some(DEMO_DIGEST.into()),
            site_or_node: Some("demo-node".into()),
            quarantine_vlan_or_group: Some("vmbr-quarantine".into()),
            default_lease_secs: 900,
            keep_manager_access: true,
            tls_pin_sha256: None,
            enabled: true,
        },
    ]
}

/// The demo's one allowlisted machine.
pub fn demo_allowlist() -> Vec<AllowedActionHost> {
    vec![AllowedActionHost {
        host_id: "demo-sandbox".into(),
        network_host_id: "demo-router".into(),
        target_ip: Some("192.0.2.20".into()),
        // RFC 7042's documentation range: the UniFi gateway blocks a station by its MAC.
        target_mac: Some("00:00:5e:00:53:20".into()),
        proxmox_vmid: None,
        proxmox_node: None,
        allowed_permissions: vec![
            HostActionPermission::Quarantine,
            HostActionPermission::CollectEvidence,
            HostActionPermission::Line3QuarantineInspect,
            HostActionPermission::Line3QuarantineRepair,
        ],
        max_lease_secs: 1800,
        require_owner_release: false,
        opt_in_reason: "Sandbox machine for trying action playbooks".into(),
        enabled: true,
    }]
}

/// The demo's completed Line 3 repair: four confined calls, one repair with its undo snapshot.
pub fn demo_repair(at: i64) -> RepairSessionView {
    let turn = |turn: u8, verb: &str, target: &str, why: &str, ok: bool, code: &str, preview: &str, undo: Option<&str>| RepairTurnView {
        turn,
        verb: verb.into(),
        target: Some(target.into()),
        why: why.into(),
        ok,
        code: code.into(),
        output_preview: preview.into(),
        undo_snapshot_id: undo.map(str::to_owned),
        at: at + i64::from(turn) * 20,
    };
    RepairSessionView {
        session_id: "repair-demo-0001".into(),
        provider_label: "Sample reviewer model".into(),
        status: "completed".into(),
        stop_code: Some("done".into()),
        summary: "A user timer re-ran an unknown script every five minutes; it was stopped and disabled.".into(),
        why: "The timer appeared in the same minute as the alert and its script is not part of any package.".into(),
        recommend_release: true,
        turns: vec![
            turn(1, "inspect_systemd_units", "all", "Look for units added around the alert.", true, "ok", "sample-updater.timer (enabled, added today)", None),
            turn(2, "check_file_sha256", "/opt/sample/updater.sh", "Hash the script the timer runs.", true, "ok", "sha256 not known to any package", None),
            turn(3, "stop_and_disable_unit", "sample-updater.timer", "Stop the persistence while the machine is apart.", true, "ok", "stopped and disabled", Some(DEMO_UNDO)),
            turn(4, "inspect_listening_ports", "all", "Confirm nothing else listens.", true, "ok", "22/tcp sshd only", None),
        ],
        undo_snapshot_ids: vec![DEMO_UNDO.into()],
    }
}

/// The demo's leases, as of `now`: one quarantine whose repair is done and that awaits release,
/// and one Learning-mode dry run.
pub fn demo_leases(now: i64) -> (Vec<QuarantineLeaseView>, Vec<QuarantineLeaseView>) {
    let active = QuarantineLeaseView {
        lease_id: DEMO_LEASE.into(),
        case_id: DEMO_CASE.into(),
        host_id: "demo-sandbox".into(),
        network_host_id: "demo-router".into(),
        provider_kind: "unifi".into(),
        playbook_id: "persistence_quarantine_and_repair".into(),
        mode: "live".into(),
        state: "awaiting_release".into(),
        target_ip: Some("192.0.2.20".into()),
        created_at: now - 600,
        expires_at: now + 1200,
        released_at: None,
        reason_code: "persistence_high_corroborated".into(),
        require_owner_release: false,
        repair: Some(demo_repair(now - 540)),
    };
    let dry = QuarantineLeaseView {
        lease_id: DEMO_DRY_RUN.into(),
        case_id: "evt-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
        host_id: "demo-web".into(),
        network_host_id: "demo-hypervisor".into(),
        provider_kind: "proxmox".into(),
        playbook_id: "quarantine_and_line3_inspect".into(),
        mode: "learning".into(),
        state: "dry_run".into(),
        target_ip: Some("192.0.2.30".into()),
        created_at: now - 7200,
        expires_at: now - 6300,
        released_at: None,
        reason_code: "would_act_learning_mode".into(),
        require_owner_release: false,
        repair: None,
    };
    (vec![active], vec![dry])
}

/// The demo's whole state as of `now`.
pub fn demo_snapshot(now: i64) -> QuarantineDashboardSnapshot {
    let (active_leases, recent_leases) = demo_leases(now);
    QuarantineDashboardSnapshot {
        operating_mode: SiteOperatingMode::Learning,
        emergency_stop: false,
        max_quarantines_per_hour: spud_response::allowlist::DEFAULT_MAX_QUARANTINES_PER_HOUR,
        network_hosts: demo_network_hosts(),
        allowlist_hosts: demo_allowlist(),
        protected_hosts: vec!["spudguard".into(), "demo-router".into(), "demo-hypervisor".into()],
        action_playbooks: spud_response::action_playbooks::builtin_action_playbooks(),
        active_leases,
        recent_leases,
    }
}

/// The demo's quarantine bridge: [`demo_snapshot`] in memory, every switch working on it, every
/// value checked as the real one checks it. Nothing leaves the process.
pub struct DemoQuarantineBridge {
    state: Mutex<QuarantineDashboardSnapshot>,
}

impl Default for DemoQuarantineBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoQuarantineBridge {
    /// As of now.
    pub fn new() -> Self {
        Self::at(now_secs())
    }

    /// As of `now`.
    pub fn at(now: i64) -> Self {
        Self::with_snapshot(demo_snapshot(now))
    }

    /// Starting from `snapshot`.
    pub fn with_snapshot(snapshot: QuarantineDashboardSnapshot) -> Self {
        DemoQuarantineBridge { state: Mutex::new(snapshot) }
    }

    fn with<T>(&self, f: impl FnOnce(&mut QuarantineDashboardSnapshot) -> Result<T, BridgeError>) -> Result<T, BridgeError> {
        let mut state = self.state.lock().map_err(|_| BridgeError("demo_state_unavailable"))?;
        f(&mut state)
    }
}

fn lease_mut<'a>(s: &'a mut QuarantineDashboardSnapshot, lease_id: &str) -> Result<&'a mut QuarantineLeaseView, BridgeError> {
    s.active_leases.iter_mut().find(|l| l.lease_id == lease_id).ok_or(BridgeError("lease_not_found"))
}

impl QuarantineActionsUiBridge for DemoQuarantineBridge {
    fn enabled(&self) -> bool {
        true
    }
    fn snapshot(&self) -> Result<QuarantineDashboardSnapshot, BridgeError> {
        self.with(|s| Ok(s.clone()))
    }
    fn set_operating_mode(&self, mode: SiteOperatingMode, _actor: &str) -> Result<(), BridgeError> {
        self.with(|s| {
            s.operating_mode = mode;
            Ok(())
        })
    }
    fn set_emergency_stop(&self, stop: bool, _actor: &str) -> Result<Vec<String>, BridgeError> {
        self.with(|s| {
            s.emergency_stop = stop;
            if !stop {
                return Ok(Vec::new());
            }
            let now = now_secs();
            let released: Vec<String> = s.active_leases.iter().map(|l| l.lease_id.clone()).collect();
            for mut lease in std::mem::take(&mut s.active_leases) {
                lease.state = "released".into();
                lease.released_at = Some(now);
                s.recent_leases.insert(0, lease);
            }
            Ok(released)
        })
    }
    fn upsert_network_host(&self, host: NetworkHostConfig, _secret_plain: Option<&str>, _actor: &str) -> Result<(), BridgeError> {
        host.validate().map_err(BridgeError)?;
        self.with(|s| {
            let full = s.network_hosts.len() >= spud_response::network_host::MAX_NETWORK_HOSTS;
            match s.network_hosts.iter_mut().find(|h| h.id == host.id) {
                Some(kept) => *kept = host,
                None if full => return Err(BridgeError("too_many_network_hosts")),
                None => s.network_hosts.push(host),
            }
            Ok(())
        })
    }
    fn toggle_network_host(&self, id: &str, enabled: bool, _actor: &str) -> Result<(), BridgeError> {
        self.with(|s| {
            let host = s.network_hosts.iter_mut().find(|h| h.id == id).ok_or(BridgeError("network_host_not_found"))?;
            host.enabled = enabled;
            Ok(())
        })
    }
    fn test_network_host(&self, id: &str, _actor: &str) -> Result<String, BridgeError> {
        self.with(|s| {
            let host = s.network_hosts.iter().find(|h| h.id == id).ok_or(BridgeError("network_host_not_found"))?;
            Ok(if host.enabled { "sample_reachable".to_owned() } else { "network_host_disabled".to_owned() })
        })
    }
    fn upsert_allowlist_host(&self, host: AllowedActionHost, _actor: &str) -> Result<(), BridgeError> {
        host.validate().map_err(BridgeError)?;
        self.with(|s| {
            if s.protected_hosts.iter().any(|p| p.eq_ignore_ascii_case(&host.host_id))
                || spud_response::allowlist::ProtectedInfrastructure::default().is_protected(&host.host_id, host.parsed_ip(), host.proxmox_vmid).is_some()
            {
                return Err(BridgeError("protected_host"));
            }
            if !s.network_hosts.iter().any(|n| n.id == host.network_host_id) {
                return Err(BridgeError("network_host_not_found"));
            }
            match s.allowlist_hosts.iter_mut().find(|h| h.host_id == host.host_id) {
                Some(kept) => *kept = host,
                None => s.allowlist_hosts.push(host),
            }
            Ok(())
        })
    }
    fn toggle_allowlist_host(&self, host_id: &str, enabled: bool, _actor: &str) -> Result<(), BridgeError> {
        self.with(|s| {
            if s.protected_hosts.iter().any(|p| p == host_id) {
                return Err(BridgeError("protected_host"));
            }
            let host = s.allowlist_hosts.iter_mut().find(|h| h.host_id == host_id).ok_or(BridgeError("allowlist_host_not_found"))?;
            host.enabled = enabled;
            Ok(())
        })
    }
    fn toggle_action_playbook(&self, playbook_id: &str, enabled: bool, _actor: &str) -> Result<(), BridgeError> {
        self.with(|s| {
            let playbook: &mut ActionPlaybook = s.action_playbooks.iter_mut().find(|p| p.id == playbook_id).ok_or(BridgeError("playbook_not_found"))?;
            playbook.enabled = enabled;
            Ok(())
        })
    }
    fn release_quarantine(&self, lease_id: &str, _actor: &str) -> Result<(), BridgeError> {
        self.with(|s| {
            let at = s.active_leases.iter().position(|l| l.lease_id == lease_id).ok_or(BridgeError("lease_not_found"))?;
            let mut lease = s.active_leases.remove(at);
            lease.state = "released".into();
            lease.released_at = Some(now_secs());
            s.recent_leases.insert(0, lease);
            Ok(())
        })
    }
    fn undo_repair(&self, lease_id: &str, undo_id: &str, _actor: &str) -> Result<String, BridgeError> {
        self.with(|s| {
            let lease = lease_mut(s, lease_id)?;
            let repair = lease.repair.as_mut().ok_or(BridgeError("undo_not_found"))?;
            let at = repair.undo_snapshot_ids.iter().position(|u| u == undo_id).ok_or(BridgeError("undo_not_found"))?;
            repair.undo_snapshot_ids.remove(at);
            Ok("sample_undone".to_owned())
        })
    }
    fn run_line3_repair(&self, lease_id: &str, _actor: &str) -> Result<RepairSessionView, BridgeError> {
        self.with(|s| {
            let lease = lease_mut(s, lease_id)?;
            let repair = demo_repair(now_secs());
            lease.state = "awaiting_release".into();
            lease.repair = Some(repair.clone());
            Ok(repair)
        })
    }
}

/// The demo's community bundle of a case: what the manager's scrub would give, made up, with
/// every value already a pseudonym or a marker.
pub fn community_artifact(req: &CommunityExportRequest) -> Result<CommunityExportArtifact, BridgeError> {
    if !crate::answers::is_case_id(&req.case_id) {
        return Err(BridgeError("case_not_found"));
    }
    if !crate::bridges::is_contribution_kind(&req.contribution_kind) || !crate::bridges::is_owner_ruling(&req.owner_ruling) {
        return Err(BridgeError("bad_request"));
    }
    let note = req.operator_context.as_deref().map(|n| crate::redact::shown(n, crate::bridges::MAX_COMMUNITY_NOTE_CHARS));
    let terms = req.extra_private_terms.len();
    let redactions = 7 + terms;
    let bundle = serde_json::json!({
        "schema": "spudguard.community-case.v1",
        "sample_data": true,
        "contribution_kind": req.contribution_kind,
        "owner_ruling": req.owner_ruling,
        "severity": "high",
        "state": "closed",
        "rule_codes": ["persistence_timer_added"],
        "case_pseudonym": "case-1a2b3c4d",
        "case_date_utc": "2026-01-01",
        "host_pseudonym": "host-5e6f7a8b",
        "line1_disposition": "needs_look",
        "line2_disposition": "suspicious",
        "line3_disposition": "suspicious",
        "line3_why": "A user timer on host-5e6f7a8b re-ran an unknown script every five minutes.",
        "playbook_outcome": "Quarantined through a network host for 10 minutes; Line 3 stopped the timer (exact undo kept); released.",
        "operator_context": note,
        "summary_lines": ["host-5e6f7a8b added sample-updater.timer for user-3c4d5e6f", "Talked to <ip-redacted> on 443/tcp"],
        "redaction_total": redactions,
    });
    let json = serde_json::to_string_pretty(&bundle).map_err(|_| BridgeError("community_export_unavailable"))?;
    let digest = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(json.as_bytes()))
    };
    let markdown = format!(
        "## Shared sanitized case (sample)\n\n- Contribution: `{}`\n- Owner ruling: `{}`\n- Severity: high\n- Rule codes: `persistence_timer_added`\n- Case: `case-1a2b3c4d` on `host-5e6f7a8b`\n\n### What happened\n\nhost-5e6f7a8b added sample-updater.timer for user-3c4d5e6f.\n\n### Playbook outcome\n\nQuarantined through a network host for 10 minutes; Line 3 stopped the timer (exact undo kept); released.\n\nBundle SHA-256: `{digest}`\n",
        req.contribution_kind, req.owner_ruling
    );
    Ok(CommunityExportArtifact {
        json,
        markdown,
        bundle_sha256: digest,
        redaction_total: redactions,
        redaction_tallies: [("ip", 2), ("mac", 1), ("host_name", 2), ("user_name", 1), ("home_path", 1), ("extra_term", terms)]
            .into_iter()
            .filter(|(_, n)| *n > 0)
            .map(|(code, n)| (code.to_owned(), n))
            .collect(),
        summary_line: "host-5e6f7a8b added a user timer that re-ran an unknown script (sample).".into(),
        privacy_notice: "The addresses, MACs, host names, user names and home paths the scrub recognised were replaced. Read it once more before you paste it anywhere.".into(),
        checklist: vec![
            "No address, host name or user name of yours is left in the text.".into(),
            "The note says nothing that identifies your site or a person.".into(),
            "You are happy for anyone to read this, for ever.".into(),
        ],
    })
}

/// The demo's community batch (Wave 38B): a header and one made-up sanitized case per line, as
/// many as asked, every value already a pseudonym or a marker. The same request gives the same
/// bytes.
pub fn community_batch_artifact(req: &CommunityBatchExportRequest) -> Result<CommunityBatchExportArtifact, BridgeError> {
    use sha2::{Digest, Sha256};
    if !(1..=crate::bridges::MAX_COMMUNITY_BATCH_CASES).contains(&req.limit) || !crate::bridges::is_batch_filter(&req.filter) {
        return Err(BridgeError("bad_request"));
    }
    let count = req.limit as usize;
    let terms = req.extra_private_terms.len();
    let tallies: Vec<(String, usize)> = [("ip", 2 * count), ("mac", count), ("key", count), ("known_name", 2 * count), ("home_path", count), ("site_term", terms)]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(code, n)| (code.to_owned(), n))
        .collect();
    let total: usize = tallies.iter().map(|(_, n)| n).sum();
    let header = serde_json::json!({
        "schema": crate::bridges::COMMUNITY_BATCH_SCHEMA,
        "case_schema": crate::bridges::COMMUNITY_BATCH_CASE_SCHEMA,
        "sample_data": true,
        "case_count": count,
        "skipped_leak_count": 0,
        "filter": req.filter,
        "exported_day_utc": "2026-01-01",
        "redactions_summary": format!("{total} value(s) replaced across {count} case(s) (sample)"),
    });
    let mut jsonl = serde_json::to_string(&header).map_err(|_| BridgeError("community_batch_unavailable"))?;
    jsonl.push('\n');
    for i in 0..count {
        let host = match i % 3 {
            0 => "host-5e6f7a8b",
            1 => "host-9a0b1c2d",
            _ => "host-3e4f5a6b",
        };
        let line = serde_json::json!({
            "schema": crate::bridges::COMMUNITY_BATCH_CASE_SCHEMA,
            "sample_data": true,
            "case_pseudonym": format!("case-{:08x}", 0x1a2b_0000u32 + i as u32),
            "case_date_utc": "2026-01-01",
            "host_pseudonym": host,
            "severity": if i.is_multiple_of(4) { "high" } else { "medium" },
            "rule_codes": ["persistence_timer_added"],
            "line1_disposition": "needs_review",
            "summary_lines": [format!("{host} added sample-updater.timer for user-3c4d5e6f"), "Read /home/<user-redacted>/... and talked to <ip-redacted> on 443/tcp".to_owned()],
        });
        jsonl.push_str(&serde_json::to_string(&line).map_err(|_| BridgeError("community_batch_unavailable"))?);
        jsonl.push('\n');
    }
    let preview_lines = jsonl.lines().take(crate::bridges::MAX_COMMUNITY_BATCH_PREVIEW_LINES).map(str::to_owned).collect();
    Ok(CommunityBatchExportArtifact {
        schema: crate::bridges::COMMUNITY_BATCH_SCHEMA.to_owned(),
        case_count: count,
        skipped_leak_count: 0,
        filter: req.filter.clone(),
        batch_sha256: hex::encode(Sha256::digest(jsonl.as_bytes())),
        byte_len: jsonl.len(),
        jsonl,
        preview_lines,
        scrub_totals: tallies,
        scrub_total: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_demo_community_batch_passes_the_consoles_own_check() {
        let req = CommunityBatchExportRequest { limit: 7, filter: "high_critical".into(), extra_private_terms: vec!["labname".into()] };
        let a = community_batch_artifact(&req).unwrap();
        assert_eq!(crate::bridges::community_batch_artifact_refusal(&a), None);
        assert_eq!((a.case_count, a.jsonl.lines().count(), a.preview_lines.len()), (7, 8, 4));
        assert_eq!(a, community_batch_artifact(&req).unwrap(), "the same request gives the same bytes");
        let most = community_batch_artifact(&CommunityBatchExportRequest { limit: crate::bridges::MAX_COMMUNITY_BATCH_CASES, ..req.clone() }).unwrap();
        assert_eq!(crate::bridges::community_batch_artifact_refusal(&most), None);
        assert_eq!(most.case_count, 5_000);
        for bad in [CommunityBatchExportRequest { limit: 0, ..req.clone() }, CommunityBatchExportRequest { limit: 5_001, ..req.clone() }, CommunityBatchExportRequest { filter: "everything".into(), ..req.clone() }] {
            assert_eq!(community_batch_artifact(&bad), Err(BridgeError("bad_request")));
        }
        // The console's check: the digest, the count, the preview, the shape and the scrub.
        let changed: [fn(&mut CommunityBatchExportArtifact); 6] = [
            |a| a.jsonl.push_str("{\"schema\":\"spudguard.community-case.v1\"}\n"),
            |a| a.case_count += 1,
            |a| a.preview_lines[1].push(' '),
            |a| a.filter = "everything".into(),
            |a| a.scrub_total += 1,
            |a| a.byte_len += 1,
        ];
        for change in changed {
            let mut moved = a.clone();
            change(&mut moved);
            assert!(crate::bridges::community_batch_artifact_refusal(&moved).is_some());
        }
        let mut leaked = a.clone();
        leaked.jsonl = leaked.jsonl.replacen("<ip-redacted>", &format!("{}.{}.0.7", 10, 1), 1);
        leaked.batch_sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(leaked.jsonl.as_bytes()));
        leaked.byte_len = leaked.jsonl.len();
        assert_eq!(crate::bridges::community_batch_artifact_refusal(&leaked), Some("community_batch_private_data"));
        assert_ne!(crate::bridges::community_batch_review_sha256(&leaked), crate::bridges::community_batch_review_sha256(&a));
    }

    #[test]
    fn the_demo_state_is_valid_synthetic_and_every_switch_works() {
        let b = DemoQuarantineBridge::at(1_700_000_000);
        let s = b.snapshot().unwrap();
        for h in &s.network_hosts {
            h.validate().unwrap();
        }
        for h in &s.allowlist_hosts {
            h.validate().unwrap();
            assert!(h.target_ip.as_deref().unwrap().starts_with("192.0.2."));
        }
        assert_eq!(s.action_playbooks.len(), 4);
        assert_eq!((s.network_hosts.len(), s.allowlist_hosts.len(), s.active_leases.len()), (2, 1, 1));
        assert!(s.active_leases[0].repair.as_ref().unwrap().undo_snapshot_ids == [DEMO_UNDO]);
        b.set_operating_mode(SiteOperatingMode::Live, "owner").unwrap();
        b.toggle_network_host("demo-router", false, "owner").unwrap();
        assert_eq!(b.test_network_host("demo-router", "owner").unwrap(), "network_host_disabled");
        b.toggle_allowlist_host("demo-sandbox", false, "owner").unwrap();
        assert_eq!(b.toggle_allowlist_host("spudguard", true, "owner"), Err(BridgeError("protected_host")));
        b.toggle_action_playbook("forensic_capture_only", false, "owner").unwrap();
        assert_eq!(b.undo_repair(DEMO_LEASE, DEMO_UNDO, "owner").unwrap(), "sample_undone");
        assert_eq!(b.undo_repair(DEMO_LEASE, DEMO_UNDO, "owner"), Err(BridgeError("undo_not_found")));
        assert_eq!(b.run_line3_repair(DEMO_LEASE, "owner").unwrap().turns.len(), 4);
        assert_eq!(b.set_emergency_stop(true, "owner").unwrap(), [DEMO_LEASE]);
        let s = b.snapshot().unwrap();
        assert!(s.emergency_stop && s.active_leases.is_empty() && s.recent_leases[0].released_at.is_some());
        assert_eq!(s.operating_mode, SiteOperatingMode::Live);
        assert!(!s.network_hosts[0].enabled && !s.allowlist_hosts[0].enabled);
        assert!(!s.action_playbooks.iter().find(|p| p.id == "forensic_capture_only").unwrap().enabled);
        // A protected or invalid machine is never added.
        let mut sneaky = demo_allowlist().remove(0);
        sneaky.host_id = "spudguard".into();
        assert_eq!(b.upsert_allowlist_host(sneaky, "owner"), Err(BridgeError("protected_host")));
        let mut bad = demo_network_hosts().remove(0);
        bad.keep_manager_access = false;
        assert_eq!(b.upsert_network_host(bad, None, "owner"), Err(BridgeError("manager_escape_hatch_required")));
    }

    #[test]
    fn the_demo_community_bundle_passes_the_consoles_own_check() {
        let req = CommunityExportRequest {
            case_id: DEMO_CASE.into(),
            contribution_kind: "true_attack".into(),
            owner_ruling: "suspicious".into(),
            operator_context: Some("Seen once.".into()),
            extra_private_terms: vec!["labname".into()],
        };
        let a = community_artifact(&req).unwrap();
        assert_eq!(crate::bridges::community_artifact_refusal(&a), None);
        assert!(a.markdown.contains(&a.bundle_sha256) && a.json.contains("\"true_attack\""));
        // Wave 36A: the breakdown adds up to the total, and one that does not is refused.
        assert_eq!(a.redaction_tallies.iter().map(|t| t.1).sum::<usize>(), a.redaction_total);
        let mut off = a.clone();
        off.redaction_tallies[0].1 += 1;
        assert_eq!(crate::bridges::community_artifact_refusal(&off), Some("community_export_invalid"));
        // The review digest is stable for the same request, and moves with any byte shown.
        let review = crate::bridges::community_review_sha256(&a);
        assert_eq!(review, crate::bridges::community_review_sha256(&community_artifact(&req).unwrap()));
        assert!(crate::validate::is_sha256_hex(&review) && review != a.bundle_sha256);
        for change in [0, 1, 2] {
            let mut moved = a.clone();
            match change {
                0 => moved.markdown.push(' '),
                1 => moved.json.push(' '),
                _ => moved.bundle_sha256 = "f".repeat(64),
            }
            assert_ne!(crate::bridges::community_review_sha256(&moved), review, "{change}");
        }
        assert_eq!(community_artifact(&CommunityExportRequest { contribution_kind: "x".into(), ..req.clone() }), Err(BridgeError("bad_request")));
    }
}
