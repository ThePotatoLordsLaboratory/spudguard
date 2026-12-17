//! End-to-end CLI and SSH forced-command round-trip contract tests for `spudd repair-door`.
//!
//! Uses only RFC 5737 documentation addresses, `.example.test` host names, and synthetic keys.
#![forbid(unsafe_code)]

use spud_ai::quarantine_repair::{
    ConfinedToolExecutor, Line3StepReply, QuarantineStepAdvisor, QuarantineStepPacket, QuarantineToolCall,
    RepairOutcomeStatus, RepairToolVerb, StepFuture,
};
use spud_execd::quarantine_host::{
    NftPlacement, QuarantineTarget, build_nft_quarantine_script, build_nft_release_script,
};
use spud_proto::digest::sha256_hex;
use spud_proto::types::Severity;
use spud_response::action_playbooks::AttackEvidence;
use spud_response::allowlist::{
    AllowedActionHost, HostActionAllowlist, HostActionPermission, ProtectedInfrastructure, SiteOperatingMode,
};
use spud_response::network_host::{
    NETWORK_HOSTS_SCHEMA, NetworkHostAuth, NetworkHostConfig, NetworkHostKind, NetworkHostsConfig,
};
use spudd::quarantine_engine::drivers::{NFT_HOST_LOCAL_GROUP, SSH_HELPER_SCHEMA, SSH_KNOWN_HOSTS_FILE};
use spudd::quarantine_engine::store::{save_action_allowlist, save_network_hosts, save_operating_mode};
use spudd::quarantine_engine::{
    CoordinateResult, LeaseState, QuarantineCoordinator, QuarantineSiteSettings, SshForcedCommandToolExecutor,
    UniversalNetworkHostDriver,
};
use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

const T0: i64 = 1_800_000_000;
const MANAGER_IP: &str = "198.51.100.10";
const PROTECTED_GW_IP: &str = "198.51.100.1";
const TARGET_IP: &str = "192.0.2.50";
const SSH_DEST_HOST: &str = "203.0.113.25";
const LEASE_A: &str = "ql-1800000000-aabbccddeeff";
const LEASE_B: &str = "ql-1800000000-112233445566";

struct Lab {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    drill_root: PathBuf,
    vault: PathBuf,
    keys: PathBuf,
    state: PathBuf,
    key_path: PathBuf,
    key_digest: String,
    known_hosts: PathBuf,
}

fn write_private_file(path: &Path, bytes: &[u8]) {
    let _ = fs::remove_file(path);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

fn make_lab() -> Lab {
    let tmp = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let base = tmp.path().to_path_buf();
    let drill_root = base.join("drill-root");
    let vault = base.join("repair-vault");
    let keys = base.join("keys");
    let state = base.join("state");
    fs::create_dir_all(drill_root.join("opt/evil")).unwrap();
    fs::create_dir_all(drill_root.join("etc")).unwrap();
    for dir in [&keys, &state] {
        fs::create_dir_all(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key_material = b"synthetic-ssh-identity-material\n";
    let key_digest = sha256_hex(key_material).as_str().to_owned();
    let key_path = keys.join(format!("{key_digest}.key"));
    write_private_file(&key_path, key_material);
    let known_hosts = keys.join(SSH_KNOWN_HOSTS_FILE);
    write_private_file(&known_hosts, format!("{SSH_DEST_HOST} ssh-ed25519 AAAAsyntheticHostPin\n").as_bytes());
    Lab { _tmp: tmp, base, drill_root, vault, keys, state, key_path, key_digest, known_hosts }
}

/// Write a tiny `#!/bin/sh` stand-in for `--ssh-program` that strips `ssh` client options up to
/// `-- <host>`, binds the remaining discrete words into `SSH_ORIGINAL_COMMAND`, and `exec`s the
/// real `spudd repair-door` binary with stdin/stdout attached directly.
fn write_ssh_shim(lab: &Lab, name: &str, allow_nft: bool, nft_program: Option<&Path>) -> PathBuf {
    let spudd_bin = env!("CARGO_BIN_EXE_spudd");
    let shim = lab.base.join(name);
    let mut extra = String::new();
    if allow_nft {
        extra.push_str(" --allow-nft");
    }
    if let Some(nft) = nft_program {
        extra.push_str(&format!(" --nft-program '{}'", nft.display()));
    }
    let script = format!(
        "#!/bin/sh\n\
         while [ \"$#\" -gt 0 ]; do\n\
           if [ \"$1\" = \"--\" ]; then\n\
             shift\n\
             shift\n\
             break\n\
           fi\n\
           shift\n\
         done\n\
         export SSH_ORIGINAL_COMMAND=\"$*\"\n\
         exec '{spudd}' repair-door --vault '{vault}' --root '{root}'{extra}\n",
        spudd = spudd_bin,
        vault = lab.vault.display(),
        root = lab.drill_root.display(),
        extra = extra,
    );
    fs::write(&shim, script).unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    shim
}

/// Write a stateful mock `--nft-program` that records invocations, stores the last applied `-f -`
/// script, updates a simulated quarantine set file, and answers `list set` / `list tables`.
fn write_stateful_mock_nft(lab: &Lab) -> (PathBuf, PathBuf, PathBuf) {
    let mock = lab.base.join("mock-nft");
    let last_script = lab.base.join("mock-nft-last.nft");
    let call_log = lab.base.join("mock-nft-calls.log");
    let table_created = lab.base.join("mock-nft-table-created");
    let set_file = lab.base.join("mock-nft-set.txt");
    let script = format!(
        "#!/bin/sh\n\
         echo \"$*\" >> '{log}'\n\
         if [ \"$1\" = \"--version\" ]; then\n\
           echo 'nftables v1.0.9'\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"-f\" ] && [ \"$2\" = \"-\" ]; then\n\
           cat > '{last}'\n\
           touch '{created}'\n\
           if grep -q '^delete element inet spud_quarantine ' '{last}'; then\n\
             : > '{set}'\n\
           elif grep -q '^add element inet spud_quarantine ' '{last}'; then\n\
             grep '^add element inet spud_quarantine ' '{last}' > '{set}'\n\
           fi\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"list\" ] && [ \"$2\" = \"set\" ] && [ \"$3\" = \"inet\" ] && [ \"$4\" = \"spud_quarantine\" ]; then\n\
           if [ ! -f '{created}' ]; then\n\
             exit 1\n\
           fi\n\
           echo \"table inet spud_quarantine {{\" \n\
           echo \"  set $5 {{\" \n\
           if [ -s '{set}' ]; then\n\
             cat '{set}'\n\
           fi\n\
           echo \"  }}\"\n\
           echo \"}}\"\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"list\" ] && [ \"$2\" = \"tables\" ]; then\n\
           if [ -f '{created}' ]; then\n\
             echo 'table inet spud_quarantine'\n\
           fi\n\
           exit 0\n\
         fi\n\
         exit 1\n",
        log = call_log.display(),
        last = last_script.display(),
        created = table_created.display(),
        set = set_file.display(),
    );
    fs::write(&mock, script).unwrap();
    fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();
    (mock, last_script, call_log)
}

/// Invoke `spudd repair-door` directly as a child process with `SSH_ORIGINAL_COMMAND` and `stdin`.
fn invoke_repair_door_raw(
    lab: &Lab,
    ssh_original_command: Option<&str>,
    allow_nft: bool,
    nft_program: Option<&Path>,
    stdin_bytes: &[u8],
) -> (i32, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_spudd"));
    cmd.arg("repair-door").arg("--vault").arg(&lab.vault).arg("--root").arg(&lab.drill_root);
    if allow_nft {
        cmd.arg("--allow-nft");
    }
    if let Some(nft) = nft_program {
        cmd.arg("--nft-program").arg(nft);
    }
    cmd.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL", "C");
    if let Some(orig) = ssh_original_command {
        cmd.env("SSH_ORIGINAL_COMMAND", orig);
    }
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(stdin_bytes).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.stderr.is_empty(), "unexpected stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "must emit exactly one canonical JSON line: {stdout:?}");
    (out.status.code().unwrap_or(-1), stdout)
}

fn sample_target(lease_id: &str) -> QuarantineTarget {
    QuarantineTarget {
        lease_id: lease_id.to_owned(),
        host_id: "web01.example.test".to_owned(),
        target_ip: Some(TARGET_IP.parse().unwrap()),
        target_mac: None,
        proxmox_vmid: None,
        proxmox_node: None,
        lease_secs: 1800,
        manager_ip: MANAGER_IP.parse().unwrap(),
        manager_allowed_ports: vec![8443, 9443],
        protected_ips: vec![PROTECTED_GW_IP.parse().unwrap()],
        protected_vmids: Vec::new(),
        reason_code: "c2_beacon".to_owned(),
    }
}

#[test]
fn repair_door_ssh_executor_line3_round_trip_and_refusals() {
    let lab = make_lab();
    let ssh_shim = write_ssh_shim(&lab, "ssh-line3-shim", false, None);

    let dropper = lab.drill_root.join("opt/evil/dropper.sh");
    let original_bytes = b"#!/bin/sh\necho synthetic-payload 203.0.113.99\n";
    fs::write(&dropper, original_bytes).unwrap();
    fs::set_permissions(&dropper, fs::Permissions::from_mode(0o755)).unwrap();
    let expected_sha = sha256_hex(original_bytes).as_str().to_owned();

    let endpoint = format!("ssh://spudq@{SSH_DEST_HOST}");
    let exec_a = SshForcedCommandToolExecutor::new(&endpoint, lab.key_path.clone(), lab.known_hosts.clone())
        .unwrap()
        .with_ssh_program(ssh_shim.clone());
    exec_a.bind_lease(LEASE_A).unwrap();

    // 1. Read-only `check_file_sha256` round trip.
    let hashed = exec_a.execute(&QuarantineToolCall::new(
        RepairToolVerb::CheckFileSha256,
        Some("/opt/evil/dropper.sh"),
        "Hash the suspected dropper.",
    ));
    assert!(hashed.ok, "{hashed:?}");
    assert_eq!(hashed.code, "file_hashed");
    assert!(hashed.output.contains(&expected_sha), "output: {}", hashed.output);

    // 2. Read-only `inspect_recent_file_changes` round trip.
    let recent = exec_a.execute(&QuarantineToolCall::new(
        RepairToolVerb::InspectRecentFileChanges,
        Some("/opt/evil"),
        "Inspect recent changes under /opt/evil.",
    ));
    assert!(recent.ok, "{recent:?}");
    assert_eq!(recent.code, "recent_changes");
    assert!(recent.output.contains("/opt/evil/dropper.sh"), "output: {}", recent.output);
    assert!(!recent.output.contains(&lab.drill_root.display().to_string()), "must not leak host root prefix");

    // 3. Reversible `quarantine_file_with_backup` round trip.
    let quarantined = exec_a.execute(&QuarantineToolCall::new(
        RepairToolVerb::QuarantineFileWithBackup,
        Some("/opt/evil/dropper.sh"),
        "Quarantine the dropper with an exact backup.",
    ));
    assert!(quarantined.ok, "{quarantined:?}");
    assert_eq!(quarantined.code, "file_quarantined");
    let undo_id = quarantined.undo_snapshot_id.clone().expect("undo_snapshot_id");
    assert_eq!(undo_id, format!("undo-{LEASE_A}-1"));
    assert!(!dropper.exists(), "dropper must be removed from drill root");
    assert_eq!(fs::metadata(&lab.vault).unwrap().permissions().mode() & 0o7777, 0o700);

    // 4. Cross-lease undo refusal: both through `SshForcedCommandToolExecutor` AND directly on
    //    `spudd repair-door` (proving server-side lease binding even if client check were bypassed).
    let exec_b = SshForcedCommandToolExecutor::new(&endpoint, lab.key_path.clone(), lab.known_hosts.clone())
        .unwrap()
        .with_ssh_program(ssh_shim.clone());
    exec_b.bind_lease(LEASE_B).unwrap();
    let cross_client = exec_b.execute(&QuarantineToolCall::new(
        RepairToolVerb::ExactUndoRepair,
        Some(&undo_id),
        "Attempt cross-lease undo.",
    ));
    assert!(!cross_client.ok);
    assert_eq!(cross_client.code, "undo_snapshot_other_lease");

    let (code_b, json_b) = invoke_repair_door_raw(
        &lab,
        Some(&format!("spudguard-network-host line3 {LEASE_B} exact_undo_repair {undo_id}")),
        false,
        None,
        b"",
    );
    assert_eq!(code_b, 2);
    let parsed_b: serde_json::Value = serde_json::from_str(&json_b).unwrap();
    assert_eq!((parsed_b["ok"].as_bool(), parsed_b["code"].as_str()), (Some(false), Some("undo_snapshot_other_lease")));
    assert!(!dropper.exists(), "cross-lease undo must not restore file");

    // 5. Same-lease `exact_undo_repair` restores exact bytes, mode, and SHA-256.
    let undone = exec_a.execute(&QuarantineToolCall::new(
        RepairToolVerb::ExactUndoRepair,
        Some(&undo_id),
        "Restore the quarantined file.",
    ));
    assert!(undone.ok, "{undone:?}");
    assert_eq!(undone.code, "undo_restored");
    let restored_bytes = fs::read(&dropper).unwrap();
    assert_eq!(restored_bytes, original_bytes);
    assert_eq!(sha256_hex(&restored_bytes).as_str(), expected_sha);
    assert_eq!(fs::metadata(&dropper).unwrap().permissions().mode() & 0o7777, 0o755);

    // Second undo of the same snapshot fails closed (`undo_already_restored`) with exit 2.
    let second_undo = exec_a.execute(&QuarantineToolCall::new(
        RepairToolVerb::ExactUndoRepair,
        Some(&undo_id),
        "Attempt duplicate undo.",
    ));
    assert!(!second_undo.ok);
    assert_eq!(second_undo.code, "undo_already_restored");

    // 6. Shell metacharacter refusal via `SshForcedCommandToolExecutor` AND direct forced command,
    //    plus unknown verb refusal and `--allow-nft` off refusal.
    let injected = exec_a.execute(&QuarantineToolCall::new(
        RepairToolVerb::CheckFileSha256,
        Some("/opt/evil/dropper.sh;id"),
        "Attempt shell injection.",
    ));
    assert!(!injected.ok);

    let pwn_marker = lab.base.join("pwned");
    for (bad_cmd, expected_code) in [
        (format!("spudguard-network-host line3 {LEASE_A} exec_shell /bin/sh"), "unknown_verb"),
        (
            format!(
                "spudguard-network-host line3 {LEASE_A} check_file_sha256 /opt/evil/dropper.sh;touch {}",
                pwn_marker.display()
            ),
            "command_shell_metacharacter",
        ),
        (
            format!("spudguard-network-host line3 {LEASE_A} check_file_sha256 $(touch {})", pwn_marker.display()),
            "command_shell_metacharacter",
        ),
        ("spudguard-network-host nft status".to_owned(), "nft_mode_disabled"),
        ("spudguard-network-host unknown_subcommand".to_owned(), "unsupported_command"),
    ] {
        let (exit_code, raw_json) = invoke_repair_door_raw(&lab, Some(&bad_cmd), false, None, b"{}");
        assert_eq!(exit_code, 2, "cmd={bad_cmd}");
        let v: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(v["ok"], false, "cmd={bad_cmd}");
        assert_eq!(v["code"], expected_code, "cmd={bad_cmd}");
    }
    assert!(!pwn_marker.exists(), "no shell expansion ever ran");

    // Missing `SSH_ORIGINAL_COMMAND` fails closed with exit 2 and canonical JSON.
    let (exit_missing, missing_json) = invoke_repair_door_raw(&lab, None, false, None, b"");
    assert_eq!(exit_missing, 2);
    let missing_val: serde_json::Value = serde_json::from_str(&missing_json).unwrap();
    assert_eq!((missing_val["ok"].as_bool(), missing_val["code"].as_str()), (Some(false), Some("missing_command")));
}

#[tokio::test]
async fn repair_door_nft_driver_round_trip_and_tamper_refusals() {
    let lab = make_lab();
    let (mock_nft, last_script, call_log) = write_stateful_mock_nft(&lab);

    // 1. Without `--allow-nft`, `UniversalNetworkHostDriver` over SSH is refused fail-closed.
    let shim_no_nft = write_ssh_shim(&lab, "ssh-nft-disabled-shim", false, Some(&mock_nft));
    let mut host = NetworkHostConfig {
        id: "edge-nft".to_owned(),
        label: "Edge Linux nftables".to_owned(),
        kind: NetworkHostKind::LinuxNftables,
        endpoint: format!("ssh://spudq@{SSH_DEST_HOST}"),
        auth: NetworkHostAuth::SshForcedCommand,
        secret_sha256: Some(lab.key_digest.clone()),
        site_or_node: None,
        quarantine_vlan_or_group: None,
        default_lease_secs: 1800,
        keep_manager_access: true,
        tls_pin_sha256: None,
        enabled: true,
    };
    let target = sample_target(LEASE_A);
    let driver_off = UniversalNetworkHostDriver::new(lab.keys.clone()).with_ssh_program(shim_no_nft);
    let err = driver_off.quarantine(&host, &target, None, T0).await.unwrap_err();
    assert_eq!(err, "ssh_helper_refused");
    assert!(!call_log.exists(), "mock nft must not run when --allow-nft is off");

    // 2. With `--allow-nft`, exercise full `status` -> `quarantine` -> `status` -> `release` -> `status`
    //    for both `GatewayForward` and `HostLocal` placements.
    let shim_nft = write_ssh_shim(&lab, "ssh-nft-enabled-shim", true, Some(&mock_nft));
    let driver = UniversalNetworkHostDriver::new(lab.keys.clone()).with_ssh_program(shim_nft);

    for (group, placement) in
        [(None, NftPlacement::GatewayForward), (Some(NFT_HOST_LOCAL_GROUP), NftPlacement::HostLocal)]
    {
        host.quarantine_vlan_or_group = group.map(str::to_owned);

        let before = driver.status(&host, &target, None, T0).await.unwrap();
        assert!(!before.applied && before.confirmed, "{before:?}");

        let quarantined = driver.quarantine(&host, &target, None, T0).await.unwrap();
        assert!(quarantined.applied && quarantined.confirmed, "{quarantined:?}");
        let expected_q = build_nft_quarantine_script(&target, placement).unwrap();
        assert_eq!(fs::read_to_string(&last_script).unwrap(), expected_q);

        let during = driver.status(&host, &target, None, T0 + 5).await.unwrap();
        assert!(during.applied && during.confirmed, "{during:?}");

        let released = driver.release(&host, &target, None, T0 + 10).await.unwrap();
        assert!(!released.applied && released.confirmed, "{released:?}");
        let expected_r = build_nft_release_script(&target).unwrap();
        assert_eq!(fs::read_to_string(&last_script).unwrap(), expected_r);

        let after = driver.status(&host, &target, None, T0 + 15).await.unwrap();
        assert!(!after.applied && after.confirmed, "{after:?}");
    }

    // Verify exact argv shapes seen by `--nft-program`: only `-f -`, `list set inet spud_quarantine quarantined_v4`,
    // and (before initial table creation) `list tables`.
    let logged = fs::read_to_string(&call_log).unwrap();
    for line in logged.lines() {
        assert!(
            matches!(line, "-f -" | "list set inet spud_quarantine quarantined_v4" | "list tables"),
            "unexpected nft argv: {line}"
        );
    }

    // 3. Tampered / injected `script` on stdin is refused fail-closed (`nft_script_mismatch`, exit 2)
    //    and never reaches `--nft-program`.
    let calls_before = fs::read_to_string(&call_log).unwrap().lines().count();
    let valid_q = build_nft_quarantine_script(&target, NftPlacement::GatewayForward).unwrap();
    let tampered_payload = serde_json::to_vec(&serde_json::json!({
        "schema": SSH_HELPER_SCHEMA,
        "kind": "linux_nftables",
        "action": "quarantine",
        "placement": "gateway_forward",
        "lease_id": target.lease_id,
        "host_id": target.host_id,
        "target_ip": TARGET_IP,
        "lease_secs": target.lease_secs,
        "manager_ip": MANAGER_IP,
        "manager_allowed_ports": [8443, 9443],
        "protected_ips": [PROTECTED_GW_IP],
        "reason_code": target.reason_code,
        "script": format!("{valid_q}; flush ruleset\n"),
        "provider_ref": null,
    }))
    .unwrap();
    let (tamper_exit, tamper_out) = invoke_repair_door_raw(
        &lab,
        Some("spudguard-network-host nft quarantine"),
        true,
        Some(&mock_nft),
        &tampered_payload,
    );
    assert_eq!(tamper_exit, 2);
    let tamper_json: serde_json::Value = serde_json::from_str(&tamper_out).unwrap();
    assert_eq!((tamper_json["ok"].as_bool(), tamper_json["code"].as_str()), (Some(false), Some("nft_script_mismatch")));
    assert_eq!(
        fs::read_to_string(&call_log).unwrap().lines().count(),
        calls_before,
        "mock nft must not run on tampered script"
    );

    // 4. A mock `--nft-program` that exits 0 on `-f -` without populating the set leaves quarantine
    //    empirically unconfirmed (`confirmed: false, applied: false`).
    let silent_nft = lab.base.join("silent-nft");
    fs::write(&silent_nft, "#!/bin/sh\ncat > /dev/null\nexit 0\n").unwrap();
    fs::set_permissions(&silent_nft, fs::Permissions::from_mode(0o700)).unwrap();
    let shim_silent = write_ssh_shim(&lab, "ssh-nft-silent-shim", true, Some(&silent_nft));
    let driver_silent = UniversalNetworkHostDriver::new(lab.keys.clone()).with_ssh_program(shim_silent);
    let unconfirmed = driver_silent.quarantine(&host, &target, None, T0).await.unwrap();
    assert!(!unconfirmed.confirmed && !unconfirmed.applied, "{unconfirmed:?}");
}

struct ScriptedLine3Advisor {
    steps: Mutex<VecDeque<Line3StepReply>>,
}

impl QuarantineStepAdvisor for ScriptedLine3Advisor {
    fn provider_label(&self) -> String {
        "scripted-line3".to_owned()
    }
    fn next_step<'a>(&'a self, _packet: &'a QuarantineStepPacket, _now: i64) -> StepFuture<'a> {
        let next = self.steps.lock().unwrap().pop_front();
        Box::pin(async move {
            Ok(next.unwrap_or(Line3StepReply::Finish {
                status: RepairOutcomeStatus::CannotTell,
                summary: "script exhausted".to_owned(),
                why: "no steps remaining".to_owned(),
                recommend_release: false,
            }))
        })
    }
}

#[tokio::test]
async fn repair_door_full_coordinator_ssh_nft_quarantine_line3_repair_undo_and_release() {
    let lab = make_lab();
    let (mock_nft, _last_script, _call_log) = write_stateful_mock_nft(&lab);
    let ssh_shim = write_ssh_shim(&lab, "ssh-full-door-shim", true, Some(&mock_nft));

    let dropper = lab.drill_root.join("opt/evil/implant.bin");
    let implant_bytes = b"synthetic-implant-v1\n";
    fs::write(&dropper, implant_bytes).unwrap();
    fs::set_permissions(&dropper, fs::Permissions::from_mode(0o700)).unwrap();

    let endpoint = format!("ssh://spudq@{SSH_DEST_HOST}");
    let nh = NetworkHostConfig {
        id: "host-nft".to_owned(),
        label: "Host-local nftables over SSH".to_owned(),
        kind: NetworkHostKind::LinuxNftables,
        endpoint: endpoint.clone(),
        auth: NetworkHostAuth::SshForcedCommand,
        secret_sha256: Some(lab.key_digest.clone()),
        site_or_node: None,
        quarantine_vlan_or_group: Some(NFT_HOST_LOCAL_GROUP.to_owned()),
        default_lease_secs: 1800,
        keep_manager_access: true,
        tls_pin_sha256: None,
        enabled: true,
    };
    save_network_hosts(&lab.state, &NetworkHostsConfig { schema: NETWORK_HOSTS_SCHEMA.to_owned(), hosts: vec![nh] })
        .unwrap();
    let allow = HostActionAllowlist {
        max_quarantines_per_hour: 5,
        hosts: vec![AllowedActionHost {
            host_id: "web01.example.test".to_owned(),
            network_host_id: "host-nft".to_owned(),
            target_ip: Some(TARGET_IP.to_owned()),
            target_mac: None,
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
            opt_in_reason: "contract test".to_owned(),
            enabled: true,
        }],
        ..HostActionAllowlist::default()
    };
    save_action_allowlist(&lab.state, &allow).unwrap();
    save_operating_mode(&lab.state, SiteOperatingMode::Live).unwrap();

    let driver = UniversalNetworkHostDriver::new(lab.keys.clone()).with_ssh_program(ssh_shim.clone());
    let site_settings =
        QuarantineSiteSettings { manager_ip: MANAGER_IP.parse().unwrap(), manager_allowed_ports: vec![8443] };
    let coordinator = QuarantineCoordinator::with_backend(&lab.state, Arc::new(driver), site_settings).unwrap();

    let ssh_exec = SshForcedCommandToolExecutor::new(&endpoint, lab.key_path.clone(), lab.known_hosts.clone())
        .unwrap()
        .with_ssh_program(ssh_shim.clone());
    let advisor = ScriptedLine3Advisor {
        steps: Mutex::new(VecDeque::from(vec![
            Line3StepReply::RunTool(QuarantineToolCall::new(
                RepairToolVerb::CheckFileSha256,
                Some("/opt/evil/implant.bin"),
                "Hash the suspected implant.",
            )),
            Line3StepReply::RunTool(QuarantineToolCall::new(
                RepairToolVerb::QuarantineFileWithBackup,
                Some("/opt/evil/implant.bin"),
                "Move the implant to the host undo vault.",
            )),
            Line3StepReply::RunTool(QuarantineToolCall::new(
                RepairToolVerb::InspectRecentFileChanges,
                Some("/opt/evil"),
                "Confirm the folder is clean after quarantining the implant.",
            )),
            Line3StepReply::Finish {
                status: RepairOutcomeStatus::RepairedAwaitingRelease,
                summary: "Implant quarantined in the remote repair vault.".to_owned(),
                why: "Post-repair directory check is clean.".to_owned(),
                recommend_release: true,
            },
        ])),
    };

    let ev = AttackEvidence {
        case_id: "case-wave45a-1".to_owned(),
        host_id: "web01.example.test".to_owned(),
        severity: Severity::High,
        corroborated_signals: 3,
        positive_tags: vec!["persistence".to_owned()],
        ai_confirmed_attack: true,
        high_confidence_sensor: true,
        owner_ruled_safe: false,
        remote_attacker_ip: None,
    };

    let res = coordinator
        .evaluate_and_execute(&ev, &ProtectedInfrastructure::default(), Some(&advisor), Some(&ssh_exec), T0)
        .await
        .unwrap();
    let CoordinateResult::Executed { lease_id, dispatch, repair: Some(repair), .. } = res else {
        panic!("expected Executed, got {res:?}");
    };
    assert!(dispatch.confirmed && dispatch.applied);
    assert_eq!(repair.status, RepairOutcomeStatus::RepairedAwaitingRelease);
    assert_eq!(repair.undo_snapshot_ids.len(), 1);
    assert!(!dropper.exists());

    // Exact undo over SSH forced command restores exact bytes.
    let undo_exec = SshForcedCommandToolExecutor::new(&endpoint, lab.key_path.clone(), lab.known_hosts.clone())
        .unwrap()
        .with_ssh_program(ssh_shim);
    let undo_res =
        coordinator.undo_repair(&lease_id, &repair.undo_snapshot_ids[0], &undo_exec, "owner", T0 + 30).unwrap();
    assert!(undo_res.ok);
    assert_eq!(fs::read(&dropper).unwrap(), implant_bytes);

    // Release over SSH forced command removes the target IP from nftables and marks lease Released.
    coordinator.release_lease(&lease_id, "owner", "verified clean", T0 + 60).await.unwrap();
    assert_eq!(coordinator.store().get_lease(&lease_id).unwrap().unwrap().state, LeaseState::Released);
    assert!(coordinator.store().verify_audit_chain().unwrap() >= 5);
}

#[tokio::test]
async fn repair_door_probe_round_trip_honors_allow_nft_flag() {
    let lab = make_lab();
    let (mock_nft, _, _) = write_stateful_mock_nft(&lab);
    let host = NetworkHostConfig {
        id: "edge-nft".to_owned(),
        label: "Edge Linux nftables".to_owned(),
        kind: NetworkHostKind::LinuxNftables,
        endpoint: format!("ssh://spudq@{SSH_DEST_HOST}"),
        auth: NetworkHostAuth::SshForcedCommand,
        secret_sha256: Some(lab.key_digest.clone()),
        site_or_node: None,
        quarantine_vlan_or_group: Some("host_local".to_owned()),
        default_lease_secs: 1800,
        keep_manager_access: true,
        tls_pin_sha256: None,
        enabled: true,
    };

    // With `--allow-nft` off, `test_connection` fails closed for a LinuxNftables host.
    let shim_off = write_ssh_shim(&lab, "ssh-probe-off", false, Some(&mock_nft));
    let drv_off = UniversalNetworkHostDriver::new(lab.keys.clone()).with_ssh_program(shim_off);
    assert_eq!(drv_off.test_connection(&host, T0).await.unwrap_err(), "ssh_nft_mode_disabled");

    // With `--allow-nft` on, `test_connection` succeeds via `spudguard-network-host probe`.
    let shim_on = write_ssh_shim(&lab, "ssh-probe-on", true, Some(&mock_nft));
    let drv_on = UniversalNetworkHostDriver::new(lab.keys.clone()).with_ssh_program(shim_on);
    let ok = drv_on.test_connection(&host, T0).await.unwrap();
    assert!(ok.detail.contains("SSH helper answered"));
}
