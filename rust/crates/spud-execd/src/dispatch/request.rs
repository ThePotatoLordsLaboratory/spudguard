//! Root-terminal candidate builder and courier. No authority is issued here.
use super::*;
use std::{net::Shutdown, os::unix::{fs::FileTypeExt, net::UnixStream}, time::Duration};
use spud_response::approval_methods::ApprovalMethod;

fn method(method: ApprovalMethod) -> Result<(), Rejected> {
    match method {
        ApprovalMethod::CodePerNode | ApprovalMethod::SshKey | ApprovalMethod::OneHardwareKey
        | ApprovalMethod::HardwareKey | ApprovalMethod::TwoCodes => Ok(()),
        _ => Err(Rejected::new("request_method_unsupported")),
    }
}

/// The first pinned key whose class may sign this lease action. Admission still decides.
fn signing_pin(pins: &[PinnedSigner], kind: ManifestKind) -> Result<&PinnedSigner, Rejected> {
    pins.iter().find(|p| p.class.may_sign(kind, LeaseMode::Lease)).ok_or(Rejected::new("signer_config_invalid"))
}

/// Private keys stay on the owner's device: the node shows what to sign and takes one pasted line.
fn signature_envelope(profile: &Profile, manifest: &ActionManifest, digest: &Sha256Hex) -> Result<SignatureEnvelope, Rejected> {
    let window = manifest.not_after.saturating_sub(manifest.signed_at);
    if profile.approval_method() == ApprovalMethod::TwoCodes {
        let raw = spud_response::manifest::canonical_bytes(manifest).map_err(|_| Rejected::new("manifest_encoding"))?;
        println!("On the approver, save this line to a root-owned file, then run sg-approver --sign approve FILE:\n{}", String::from_utf8_lossy(&raw));
        let line = crate::totp::terminal_line(&format!("Within {window} seconds, paste its one-line envelope, then press Enter (Ctrl-C cancels):"), 16384)?;
        return spud_proto::from_value(value(line.as_bytes())?).map_err(|_| Rejected::new("approval_input"));
    }
    let pins = profile.pins()?;
    let pin = signing_pin(&pins, manifest.kind)?;
    println!("On the computer holding your key, replace KEY_FILE with its local path:\nprintf %s '{digest}' | ssh-keygen -Y sign -f KEY_FILE -n {} | base64 | tr -d '\\n'; printf '\\n'", spud_response::namespace::MANIFEST);
    let line = crate::totp::terminal_line(&format!("Within {window} seconds, paste the base64 line, then press Enter (Ctrl-C cancels):"), 32768)?;
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD.decode(line.trim()).map_err(|_| Rejected::new("approval_input"))?;
    Ok(SignatureEnvelope {
        alg: if profile.approval_method() == ApprovalMethod::SshKey { SignatureAlg::SshsigEd25519 } else { SignatureAlg::SshsigSkEd25519 },
        key_id: pin.id.clone(),
        signature: String::from_utf8(raw).map_err(|_| Rejected::new("approval_input"))?,
        authenticator_data: None,
        client_data_json: None,
    })
}

fn approval(profile: &Profile, manifest: &ActionManifest) -> Result<Value, Rejected> {
    if profile.approval_method() == ApprovalMethod::CodePerNode {
        let code = crate::totp::terminal_line("Enter phone code to approve (Ctrl-C cancels):", 6)?;
        return Ok(Value::Object(spud_proto::map_of([("type", Value::from("totp")), ("code", Value::from(code.trim()))])));
    }
    let digest = spud_response::manifest::digest(manifest)?;
    let envelope = signature_envelope(profile, manifest, &digest)?;
    Ok(Value::Object(spud_proto::map_of([
        ("manifest_digest", Value::from(digest.as_str())),
        ("envelope", spud_proto::to_value(&envelope).map_err(|_| Rejected::new("approval_input"))?),
        ("received_at", Value::from(crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000)),
    ])))
}

fn build(profile: &Profile, args: &[String], now: i64, current: Option<&Containment>) -> Result<ActionManifest, Rejected> {
    method(profile.approval_method())?;
    let leased = || current.ok_or(Rejected::new("no_active_lease"));
    // A change to a lease is at the lease's own level.
    let (kind, level, target_id, seconds) = match args {
        [verb, target, seconds] if verb == "request-activate" => {
            (ManifestKind::Activate, QuarantineLevel::Q2, target.as_str(), Some(seconds))
        }
        [verb, target, seconds] if verb == "request-restrict" => {
            (ManifestKind::Activate, QuarantineLevel::Q1, target.as_str(), Some(seconds))
        }
        [verb, seconds] if verb == "request-renew" => {
            (ManifestKind::Renew, leased()?.level, leased()?.target_id.as_str(), Some(seconds))
        }
        [verb] if verb == "request-release" => {
            (ManifestKind::Release, leased()?.level, leased()?.target_id.as_str(), None)
        }
        _ => return Err(Rejected::new("request_arguments")),
    };
    if kind == ManifestKind::Activate && current.is_some() { return Err(Rejected::new("bridge_single_lease_busy")); }
    let rd = parse_signed(&profile.document("registry")?).map_err(|_| Rejected::new("registry_schema"))?;
    let pd = parse_signed(&profile.document("policy")?).map_err(|_| Rejected::new("policy_schema"))?;
    let registry: Registry = spud_proto::from_value(rd.body.clone()).map_err(|_| Rejected::new("registry_schema"))?;
    let policy: Policy = spud_proto::from_value(pd.body.clone()).map_err(|_| Rejected::new("policy_schema"))?;
    registry.validate()?;
    policy.validate()?;
    let denylist = spud_response::denylist::Denylist::compiled();
    let target = eligible(&registry, &denylist, target_id)?;
    if !target.levels.contains(&level) || !target.modes.contains(&LeaseMode::Lease) {
        return Err(Rejected::new("level_mode_not_allowed"));
    }
    let seconds = seconds.map(|s| s.parse::<u32>().map_err(|_| Rejected::new("manifest_seconds"))).transpose()?;
    if seconds.is_some_and(|s| {
        s == 0 || s > target.max_lease_s || s > policy.caps.max_lease_s || s > 1800 || !bridge::lease_fits(level, s)
    }) {
        return Err(Rejected::new("lease_duration"));
    }
    let allowances_digest = match spud_response::allowance::resolve(target, level, &[], &denylist) {
        // A release opens nothing, and is admitted whatever the allowances have become.
        set if kind == ManifestKind::Release => set.map_or_else(|_| Sha256Hex::zero(), |set| set.digest()),
        set => {
            let set = set?;
            bridge::check_renderable(target, &set)?;
            set.digest()
        }
    };
    let manifest = spud_response::manifest::seal(ActionManifest {
        schema: spud_proto::types::manifest::MANIFEST_SCHEMA_V2.into(),
        manifest_id: ManifestId::new_v4(), kind,
        containment_id: if kind == ManifestKind::Activate { None } else { current.map(|c| c.lease_id) },
        case_id: current.map_or_else(CaseId::new_v4, |c| c.case_id.clone()),
        recommendation_id: "operator-lease".into(), plan_digest: Sha256Hex::zero(), evidence_digest: Sha256Hex::zero(),
        target_id: target_id.into(), registry_serial: registry.serial,
        registry_digest: spud_proto::digest::digest_value(&rd.body), policy_digest: spud_proto::digest::digest_value(&pd.body),
        level, mode: LeaseMode::Lease, seconds, scope_nodes: vec![profile.node.clone()],
        layers: vec![Layer::BridgeNft], allowances_digest, preserve: Default::default(), remediation: None,
        signed_at: now, not_after: now.checked_add(90).ok_or(Rejected::new("manifest_time"))?, confirm_code: String::new(),
    })?;
    profile.check_renewal(&registry, &manifest, current)?;
    Ok(manifest)
}
fn exchange(path: &str, body: &[u8], unknown: &'static str) -> Result<Vec<u8>, Rejected> {
    let mut socket = UnixStream::connect(path).map_err(|_| Rejected::new("stage_c_sockets_disabled"))?;
    socket.set_read_timeout(Some(Duration::from_secs(20))).map_err(|_| Rejected::new(unknown))?;
    socket.set_write_timeout(Some(Duration::from_secs(20))).map_err(|_| Rejected::new(unknown))?;
    socket.write_all(body).and_then(|()| socket.shutdown(Shutdown::Write)).map_err(|_| Rejected::new(unknown))?;
    let mut response = Vec::new();
    socket.take(4097).read_to_end(&mut response).map_err(|_| Rejected::new(unknown))?;
    if response.is_empty() || response.len() > 4096 { return Err(Rejected::new(unknown)); }
    Ok(response)
}
fn refusal(raw: &[u8]) -> bool {
    if let Ok(code) = std::str::from_utf8(raw) {
        let code = code.trim();
        if Rejected::is_valid_code(code) {
            eprintln!("{code}: {}", explanation(code));
            return true;
        }
    }
    false
}
pub(crate) fn explanation(code: &str) -> &'static str {
    match code {
        "stage_c_sockets_disabled" => "The Stage C sockets are not enabled or cannot be reached.",
        "request_method_unsupported" => "These commands do not support passkeys yet.",
        "operator_session_required" => "Run this command as root with terminal input and output.",
        "identity_mismatch" => "The live guest identity no longer matches the registry.",
        "identity_read_failed" => "The executor could not read the guest's Proxmox config; nothing was changed.",
        "time_untrusted" => "The node has no acceptable fresh time observation.",
        "guardian_or_node_unready" => "The guardian or node readiness check did not pass.",
        "executor_frozen" => "The executor is frozen and cannot grant new containment.",
        "registry_pending" => "The registry or policy waiting period has not finished.",
        "registry_or_policy_mismatch" => "The documents changed since this candidate was built.",
        "approval_expired_or_changed" => "The candidate expired or changed before approval was admitted.",
        "manifest_replayed" => "This manifest nonce has already been consumed.",
        "unknown_lease" | "containment_binding_mismatch" | "containment_scope_mismatch" => "The current lease no longer matches this request.",
        "level_mode_not_allowed" => "The target is not opted in to this quarantine level and lease mode.",
        "human_approval_required" => "The circuit breaker is tripped. No new containment starts until root has looked and closed it with sg-apply --console-breaker reset. Releases go on.",
        "breaker_hourly_isolation_cap" | "breaker_hourly_block_cap" | "breaker_fleet_daily_cap" => "The circuit breaker's ceiling for this hour or day is reached.",
        "breaker_unsettled_action" => "An earlier containment started and how it ended was never recorded, so no new containment starts until root has looked and closed the circuit breaker with sg-apply --console-breaker reset. Releases go on.",
        c if c.starts_with("breaker_") => "The circuit breaker is switched on and its state cannot be used, so no new containment starts. Releases go on. Run sg-apply --console-breaker status as root.",
        "writer_busy" => "Another executor operation holds the state lock.",
        "effect_completion_uncertain" => "An earlier change has no trustworthy completion record, so the node cannot prove its containment state and refuses new work. Run lease-status as root to see which intent; its evidence is kept for owner review.",
        "intent_capacity" | "caps_journal_capacity" | "serial_capacity" | "totp_capacity" | "recovery_capacity" | "counter_capacity" | "audit_capacity" => "An executor journal has reached its lifetime size and refuses new entries. Run lease-status or --preflight as root to see which one.",
        "activation_rolled_back" => "The change failed and was undone; readback shows nothing left in place. A new request may be made.",
        "activation_unverified" => "The change could not be verified or undone with certainty; the node now refuses new work until the owner reviews it.",
        "cap_incident_gap" => "The required interval between separate incidents has not elapsed.",
        "cap_daily_budget" => "The target has exhausted its daily lease budget.",
        "cap_manifest_rate" => "The executor's approved request rate limit has been reached.",
        "cap_incidents_per_day" => "The target has reached its daily incident limit.",
        "cap_node_concurrency" | "cap_lab_leases" | "target_already_contained" => "The permitted concurrent containment slots are occupied.",
        "cap_lease_seconds" => "The requested duration exceeds the signed lease cap.",
        "bridge_service_protocol" => {
            "The registry lists a service client for this target that is not TCP, which the bridge table cannot let in. Isolate it instead, or take that client off the list."
        }
        "bridge_service_same_segment" => {
            "The registry lists a service client on this target's own network segment, which the bridge table cannot let in. Isolate it instead, or take that client off the list."
        }
        "renewal_plan_changed" => {
            "The site or the registry has changed since this lease began, so it cannot be renewed. It can be released, and otherwise ends on time."
        }
        "unknown_target" => "The target is absent from the live registry.",
        "lease_duration" | "manifest_seconds" => "The duration must fit the target, policy and socket lease limits.",
        "document_pending" => "The required document waiting period has not finished.",
        "document_confirmation_required" => "The current documents need owner confirmation.",
        "totp_wrong" => "The phone code was not accepted.",
        "totp_replay" => "That phone code has already been used.",
        "totp_locked" => "Phone approval is locked after failed attempts.",
        "no_active_lease" => "There is no current lease to renew or release.",
        "bridge_single_lease_busy" => "A current lease already occupies this node.",
        "admission_result_unknown" => "Admission may have succeeded; no apply request was sent.",
        "apply_result_unknown" => "Admission succeeded but the apply result is unknown; inspect lease-status and executor evidence.",
        "request_arguments" => "Use request-activate TARGET_ID SECONDS (isolate), request-restrict TARGET_ID SECONDS (isolate, but for the registry's listed service clients), request-renew SECONDS, request-release or lease-status.",
        "qualification_requalification_required" => "The installed qualification uses the old v1 format, which binds no PVE/systemd versions or receipt. Re-qualify the node and install a v2 qualification.",
        "qualification_version_mismatch" => "The installed pve-manager, qemu-server or systemd version differs from the qualified one. Re-qualify the node after the upgrade.",
        "qualification_version_unreadable" => "The installed PVE/systemd package versions could not be read unambiguously (missing, duplicate or mid-upgrade).",
        "qualification_receipt_missing" | "qualification_receipt_custody" | "qualification_receipt_invalid" | "qualification_receipt_mismatch" => "The retained qualification receipt is missing, untrusted, malformed or does not match the qualification.",
        "verifier_state_custody" => "The executor state tree failed its custody check (symlink, owner, mode or link count).",
        "verifier_custody_not_separated" | "applier_custody_not_separated" => "This role can write the other role's state; the unit's read-only write-domain mounts are missing.",
        c if c.starts_with("custody_") => "The executor could not safely validate or claim the admitted ticket.",
        c if c.starts_with("local_config_") => "The installed local configuration or qualification is missing, invalid or untrusted.",
        c if c.starts_with("registry_") || c.starts_with("policy_") => "The installed registry or policy failed validation.",
        c if c.starts_with("totp_") => "The authenticator secret or approval custody could not be safely used.",
        c if c.starts_with("denylist_") => "The target matches a protected subject and cannot be leased.",
        _ => "The executor refused the request; inspect its evidence before trying again.",
    }
}
/// Passkey hand-off. The frontend has no firewall authority, so the node runs normal
/// admission, passes the ticket to the applier and returns one line. The ticket never
/// leaves this account, and a refusal is reported as its stable code.
pub(super) fn relay() -> Result<(), Rejected> {
    // Every outcome is one line, so the frontend never mistakes silence for a refusal.
    match relay_result() {
        Ok(reply) => print!("{reply}"),
        Err(e) => println!("{}", e.code()),
    }
    Ok(())
}
fn relay_result() -> Result<String, Rejected> {
    use std::process::{Command, Stdio};
    let mut input = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin().take(131073).read_to_end(&mut input).map_err(|_| Rejected::new("approval_input"))?;
    let unknown = Rejected::new("admission_result_unknown");
    // Started by absolute path from a fixed unit line, so this needs no /proc lookup.
    let program = std::env::args_os().next().filter(|p| Path::new(p).is_absolute()).ok_or(unknown)?;
    let mut child = Command::new(program).args(["--lease", "admit"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|_| unknown)?;
    child.stdin.take().ok_or(unknown)?.write_all(&input).map_err(|_| unknown)?;
    let admitted = child.wait_with_output().map_err(|_| unknown)?;
    if !admitted.status.success() {
        let code = String::from_utf8_lossy(&admitted.stderr);
        return Ok(format!("{}\n", Some(code.trim()).filter(|c| Rejected::is_valid_code(c)).unwrap_or(unknown.code())));
    }
    AdmittedRecord::parse(&admitted.stdout).map_err(|_| unknown)?;
    let reply = exchange("/run/spudguard-execd-net.sock", &admitted.stdout, "apply_result_unknown")
        .map_err(|_| Rejected::new("apply_result_unknown"))?;
    Ok(String::from_utf8_lossy(&reply).into_owned())
}
pub(super) fn run(profile: &Profile, args: &[String]) -> Result<(), Rejected> {
    crate::local::operator_session()?;
    method(profile.approval_method())?;
    let now = crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000;
    let current = {
        let _lock = WriterLock::acquire_waiting(&profile.root.join("writer.lock"))?;
        let journal = IntentJournal::open(&profile.root.join("intents"))?;
        restore(&profile.root, &journal).inspect_err(|e| {
            // A root terminal may see which intent fences the node, never its contents.
            if e.code() == "effect_completion_uncertain"
                && let Some(u) = journal.entries().ok().and_then(|es| crate::completion::first_uncertain(&profile.root, &es))
            {
                eprintln!("{}", u.describe());
            }
        })?
    }; // No writer lock survives this snapshot, the prompt or either socket call.
    if args == ["lease-status"] {
        if let Some((c, _, _)) = &current {
            println!("lease={} target={} level={} state={} seconds_left={}", c.lease_id, c.target_id, c.level.as_str(), c.state.as_str(), c.expires_at.unwrap_or(now).saturating_sub(now).max(0));
        } else { println!("no active lease"); }
        for u in crate::capacity::usage(&profile.root) {
            println!("{}", u.line());
        }
        return Ok(());
    }
    let manifest = build(profile, args, now, current.as_ref().map(|(c, _, _)| c))?;
    for path in ["/run/sg-verify.sock", "/run/spudguard-execd-net.sock"] {
        if !std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) { return Err(Rejected::new("stage_c_sockets_disabled")); }
    }
    println!(
        "action={:?}\nlevel={}\ntarget={}\nnode={}\nduration={} seconds\ndigest={}\nconfirm code={}\nexpiry={} (requested lease expiry, Unix seconds)\nadmission deadline={} (Unix seconds)",
        manifest.kind,
        manifest.level.as_str(),
        manifest.target_id,
        profile.node,
        manifest.seconds.unwrap_or(0),
        spud_response::manifest::digest(&manifest)?,
        manifest.confirm_code,
        manifest.signed_at + i64::from(manifest.seconds.unwrap_or(0)),
        manifest.not_after
    );
    let approval = approval(profile, &manifest)?;
    let request = zeroize::Zeroizing::new(encode(&Value::Object(spud_proto::map_of([
        ("manifest", spud_proto::to_value(&manifest).map_err(|_| Rejected::new("manifest_encoding"))?), ("approval", approval),
    ])))?);
    let ticket = exchange("/run/sg-verify.sock", &request, "admission_result_unknown")?;
    if refusal(&ticket) { return Err(Rejected::new("request_refused")); }
    AdmittedRecord::parse(&ticket).map_err(|_| Rejected::new("admission_result_unknown"))?;
    let response = exchange("/run/spudguard-execd-net.sock", &ticket, "apply_result_unknown").map_err(|_| Rejected::new("apply_result_unknown"))?;
    if refusal(&response) { return Err(Rejected::new("request_refused")); }
    let expected = match manifest.kind {
        ManifestKind::Activate => "Activate: active_unverified; readback verified\n",
        ManifestKind::Renew => "Renew: active_unverified; readback verified\n",
        ManifestKind::Release => "Release: released_verified; readback verified\n",
        _ => return Err(Rejected::new("apply_result_unknown")),
    };
    if response != expected.as_bytes() { return Err(Rejected::new("apply_result_unknown")); }
    print!("{expected}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fixture() -> (tempfile::TempDir, Profile) {
        spud_response::denylist::enable_test_site();
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let (r,p) = test::docs();
        for (name, body) in [("registry", spud_proto::to_value(&r.body).unwrap()), ("policy", spud_proto::to_value(&p.body).unwrap())] {
            let doc = SignedDocument { body, signatures: vec![] };
            write(&dir.path().join(name), &spud_proto::canonical::to_vec_serialize(&doc).unwrap()).unwrap();
        }
        let profile = Profile { root: dir.path().into(), node: "node-a".into(), fixture: true,
            config: Some(crate::config::LocalConfig { approver: ApprovalMethod::CodePerNode, gateway_mac: "02:00:00:00:00:01".into(), digest: Sha256Hex::zero(), static_pin: Sha256Hex::zero(), node: "node-a".into(), state_root: dir.path().into(), qualification_digest: Sha256Hex::zero(), document_wait_seconds: 0, circuit_breaker: crate::config::BreakerSetting::Off }) };
        (dir,profile)
    }
    fn args(words: &[&str]) -> Vec<String> { words.iter().map(|s| (*s).into()).collect() }
    #[test]
    fn stage_a4_codes_have_specific_explanations() {
        let generic = explanation("no_such_code");
        for code in ["qualification_requalification_required", "qualification_version_mismatch", "qualification_version_unreadable",
            "qualification_receipt_missing", "qualification_receipt_custody", "qualification_receipt_invalid", "qualification_receipt_mismatch",
            "verifier_state_custody", "verifier_custody_not_separated", "applier_custody_not_separated"] {
            assert!(spud_proto::Rejected::is_valid_code(code), "{code}");
            assert_ne!(explanation(code), generic, "{code}");
        }
    }
    /// Every `ReadOnlyPaths=` token of a unit (exact tokens, comments ignored).
    fn read_only_tokens(unit: &str) -> Vec<&str> {
        unit.lines().filter_map(|l| l.strip_prefix("ReadOnlyPaths=")).flat_map(|v| v.split(' ')).filter(|t| !t.is_empty()).collect()
    }
    /// Required directories without `-` (a missing one fails the unit), optional ones with it.
    fn assert_domain_read_only(unit: &str, name: &str, domain: &[&str], required: &[&str]) {
        let tokens = read_only_tokens(unit);
        for dir in domain {
            let exact = format!("/var/lib/spudguard/{dir}");
            let optional = format!("-{exact}");
            let (want, not) = if required.contains(dir) { (&exact, &optional) } else { (&optional, &exact) };
            assert!(tokens.contains(&want.as_str()), "{name}: {want}");
            assert!(!tokens.contains(&not.as_str()), "{name}: {not}");
        }
    }
    #[test]
    fn write_domains_are_read_only_in_the_other_roles_units() {
        use crate::state_custody::{APPLIER_DOMAIN, APPLIER_REQUIRED, VERIFIER_DOMAIN, VERIFIER_REQUIRED};
        for (name, unit) in [
            ("spudguard-execd-net@.service", include_str!("../../units/spudguard-execd-net@.service")),
            ("spudguard-guardian.service", include_str!("../../units/spudguard-guardian.service")),
        ] {
            assert_domain_read_only(unit, name, &VERIFIER_DOMAIN, &VERIFIER_REQUIRED);
        }
        for (name, unit) in [
            ("sg-verify@.service", include_str!("../../units/sg-verify@.service")),
            ("spudguard-passkey-submit@.service", include_str!("../../units/spudguard-passkey-submit@.service")),
        ] {
            assert_domain_read_only(unit, name, &APPLIER_DOMAIN, &APPLIER_REQUIRED);
        }
        assert!(VERIFIER_REQUIRED.contains(&"confirmations"));
        assert_eq!(APPLIER_REQUIRED, ["intents", "plans"]);
    }
    #[test]
    fn exact_token_check_rejects_a_dash_on_a_required_directory() {
        use crate::state_custody::{APPLIER_DOMAIN, APPLIER_REQUIRED};
        let good = "ReadOnlyPaths=/var/lib/spudguard/intents /var/lib/spudguard/plans -/var/lib/spudguard/claims -/var/lib/spudguard/breaker\n";
        assert_domain_read_only(good, "good", &APPLIER_DOMAIN, &APPLIER_REQUIRED);
        for bad in [
            "ReadOnlyPaths=-/var/lib/spudguard/intents /var/lib/spudguard/plans -/var/lib/spudguard/claims -/var/lib/spudguard/breaker\n",
            "ReadOnlyPaths=/var/lib/spudguard/intents -/var/lib/spudguard/plans -/var/lib/spudguard/claims -/var/lib/spudguard/breaker\n",
            "ReadOnlyPaths=/var/lib/spudguard/intents /var/lib/spudguard/plans -/var/lib/spudguard/breaker\n",
            "ReadOnlyPaths=/var/lib/spudguard/intents /var/lib/spudguard/plans -/var/lib/spudguard/claims\n",
            "ReadOnlyPaths=/var/lib/spudguard/intents /var/lib/spudguard/plans-x -/var/lib/spudguard/claims -/var/lib/spudguard/breaker\n",
            "# ReadOnlyPaths=/var/lib/spudguard/intents /var/lib/spudguard/plans -/var/lib/spudguard/claims -/var/lib/spudguard/breaker\n",
        ] {
            let caught = std::panic::catch_unwind(|| assert_domain_read_only(bad, "bad", &APPLIER_DOMAIN, &APPLIER_REQUIRED));
            assert!(caught.is_err(), "{bad}");
        }
    }
    #[test]
    fn notifier_writes_only_its_outbox() {
        let unit = include_str!("../../units/spudguard-notify.service");
        let rw: Vec<&str> = unit.lines().filter_map(|l| l.strip_prefix("ReadWritePaths=")).flat_map(|v| v.split(' ')).collect();
        assert_eq!(rw, ["/var/lib/spudguard/notifications"]);
        assert!(unit.lines().any(|l| l == "ProtectSystem=strict"));
        assert!(unit.lines().any(|l| l == "User=sg-exec"));
        // The process refuses on its own if a unit edit makes a domain writable.
        assert!(include_str!("../bin/sg-notify.rs").contains("state_custody::enforce(&root, \"sg-notify\", \"cycle\")"));
        assert_eq!(crate::state_custody::Domain::of_role("sg-notify"), Some(crate::state_custody::Domain::Notify));
    }
    #[test]
    fn every_role_that_rechecks_signatures_has_the_scratch_folder() {
        for unit in [include_str!("../../units/sg-verify@.service"), include_str!("../../units/spudguard-execd-net@.service"), include_str!("../../units/spudguard-guardian.service")] {
            for line in ["RuntimeDirectory=sg-verify", "RuntimeDirectoryMode=0700", "RuntimeDirectoryPreserve=yes"] {
                assert!(unit.lines().any(|l| l == line), "{line}");
            }
        }
    }
    #[test]
    fn sealed_live_documents_and_current_instance() {
        let (_dir,p) = fixture();
        let m = build(&p, &args(&["request-activate", &test::target().target_id,"120"]), 1000, None).unwrap();
        m.validate_shape().unwrap();
        let raw = spud_response::manifest::canonical_bytes(&m).unwrap();
        assert_eq!(ActionManifest::parse_admission(&raw).unwrap(),m);
        assert_eq!(m.confirm_code, m.expected_confirm_code().unwrap());
        assert_eq!(m.digest().unwrap(),spud_proto::digest::sha256_hex(&raw));
        let c = leased(&p, &m);
        for words in [&["request-renew","120"][..], &["request-release"][..]] {
            let change = build(&p,&args(words),1001,Some(&c)).unwrap();
            change.validate_shape().unwrap();
            assert_eq!(change.containment_id,Some(c.lease_id));
            assert_eq!(change.case_id,c.case_id);
            assert_ne!(change.manifest_id,m.manifest_id);
            ActionManifest::parse_admission(&spud_response::manifest::canonical_bytes(&change).unwrap()).unwrap();
        }
    }
    /// The lease of this activation in force, its plan saved.
    fn leased(p: &Profile, m: &ActionManifest) -> Containment {
        let rd = parse_signed(&p.document("registry").unwrap()).unwrap();
        let registry: Registry = spud_proto::from_value(rd.body).unwrap();
        let t = registry.target(&m.target_id).unwrap();
        let (plans, digest) = (p.root.join("plans"), m.digest().unwrap());
        std::fs::create_dir_all(&plans).unwrap();
        std::fs::set_permissions(&plans, std::fs::Permissions::from_mode(0o700)).unwrap();
        crate::recovery::SavedPlan::write(&plans, &digest, t, &p.batch(t, m.level, m.seconds, false).unwrap()).unwrap();
        Containment::from_admission(m, &digest, 1000).unwrap()
    }
    /// A registry with one Q1 service client of the fixture machine in this protocol.
    fn serve(dir: &std::path::Path, proto: spud_response::registry::L4Proto) {
        list(dir, |t| t.allowances.q1_service_in = vec![flow("198.51.100.20", 443, proto)]);
    }
    fn flow(client: &str, port: u16, proto: spud_response::registry::L4Proto) -> spud_response::registry::ServiceFlow {
        spud_response::registry::ServiceFlow { client_ip: client.parse().unwrap(), port, proto }
    }
    /// A registry with the fixture machine changed like this.
    fn list(dir: &std::path::Path, change: impl FnOnce(&mut RegistryTarget)) {
        let mut r = test::docs().0.body;
        change(r.targets.first_mut().unwrap());
        let doc = SignedDocument { body: spud_proto::to_value(&r).unwrap(), signatures: vec![] };
        std::fs::remove_file(dir.join("registry")).unwrap();
        write(&dir.join("registry"), &spud_proto::canonical::to_vec_serialize(&doc).unwrap()).unwrap();
    }
    #[test]
    fn a_restriction_is_asked_for_by_its_own_verb_and_renewed_and_released_as_one() {
        use spud_response::registry::L4Proto;
        let (dir, p) = fixture();
        serve(dir.path(), L4Proto::Tcp);
        let id = test::target().target_id;
        let ask = |verb: &str, seconds: &str| build(&p, &args(&[verb, &id, seconds]), 1000, None);
        let m = ask("request-restrict", "120").unwrap();
        assert_eq!((m.kind, m.level, m.mode), (ManifestKind::Activate, QuarantineLevel::Q1, LeaseMode::Lease));
        bridge::check_profile(&m).unwrap();
        let isolate = ask("request-activate", "120").unwrap();
        assert_eq!(isolate.level, QuarantineLevel::Q2);
        assert_ne!(m.allowances_digest, isolate.allowances_digest, "the listed client is in what is signed");
        for (level, first) in [(QuarantineLevel::Q1, &m), (QuarantineLevel::Q2, &isolate)] {
            let c = leased(&p, first);
            for (words, kind) in [
                (&["request-renew", "120"][..], ManifestKind::Renew),
                (&["request-release"][..], ManifestKind::Release),
            ] {
                let change = build(&p, &args(words), 1001, Some(&c)).unwrap();
                assert_eq!((change.kind, change.level), (kind, level));
                assert_eq!(change.allowances_digest, first.allowances_digest);
                bridge::check_profile(&change).unwrap();
            }
            // One lease at a time, at whichever level.
            for verb in ["request-restrict", "request-activate"] {
                let e = build(&p, &args(&[verb, &id, "120"]), 1001, Some(&c)).unwrap_err();
                assert_eq!(e.code(), "bridge_single_lease_busy");
            }
            let short = build(&p, &args(&["request-renew", "59"]), 1001, Some(&c));
            assert_eq!(short.is_err(), level == QuarantineLevel::Q1);
        }
        for (seconds, ok) in [("0", false), ("59", false), ("60", true), ("1800", true), ("1801", false)] {
            let got = ask("request-restrict", seconds).map(drop).map_err(|e| e.code());
            assert_eq!(got, if ok { Ok(()) } else { Err("lease_duration") }, "{seconds}");
        }
        for words in [&["request-restrict"][..], &["request-restrict", "120"][..], &["request-sever", &id, "120"][..]] {
            assert_eq!(build(&p, &args(words), 1000, None).unwrap_err().code(), "request_arguments");
        }
        // What the bridge table cannot let in is said before anybody is asked for a key.
        serve(dir.path(), L4Proto::Udp);
        assert_eq!(ask("request-restrict", "120").unwrap_err().code(), "bridge_service_protocol");
        ask("request-activate", "120").unwrap();
        assert_ne!(explanation("bridge_service_protocol"), explanation("no_such_code"));
        // So is a client on the machine's own segment.
        list(dir.path(), |t| t.allowances.q1_service_in = vec![flow("192.0.2.76", 443, L4Proto::Tcp)]);
        assert_eq!(ask("request-restrict", "120").unwrap_err().code(), "bridge_service_same_segment");
        ask("request-activate", "120").unwrap();
        assert_ne!(explanation("bridge_service_same_segment"), explanation("no_such_code"));
    }
    /// Admission refuses these too, once a key has been touched and a nonce used up.
    #[test]
    fn a_level_or_mode_the_target_does_not_allow_is_refused_before_the_prompt() {
        use QuarantineLevel::{Q1, Q2};
        let (dir, p) = fixture();
        let id = test::target().target_id;
        for (levels, modes, restrict, isolate) in [
            (vec![Q1, Q2], vec![LeaseMode::Lease], true, true),
            (vec![Q2], vec![LeaseMode::Lease], false, true),
            (vec![Q1], vec![LeaseMode::Lease], true, false),
            (vec![Q1, Q2], vec![LeaseMode::Hold], false, false),
            (vec![Q2], vec![LeaseMode::Lease, LeaseMode::Hold], false, true),
        ] {
            list(dir.path(), |t| (t.levels, t.modes) = (levels.clone(), modes.clone()));
            for (verb, ok) in [("request-restrict", restrict), ("request-activate", isolate)] {
                // Whatever else is wrong with it.
                for seconds in ["120", "0", "x"] {
                    let got = build(&p, &args(&[verb, &id, seconds]), 1000, None).map(drop).map_err(|e| e.code());
                    match (ok, seconds) {
                        (false, _) => assert_eq!(got, Err("level_mode_not_allowed"), "{verb} {levels:?} {modes:?}"),
                        (true, "120") => assert_eq!(got, Ok(()), "{verb} {levels:?} {modes:?}"),
                        (true, _) => assert_ne!(got, Err("level_mode_not_allowed"), "{verb} {seconds}"),
                    }
                }
            }
        }
        assert_ne!(explanation("level_mode_not_allowed"), explanation("no_such_code"));
    }
    /// The renewal would have been journalled, and every role refused from then on. Nobody is
    /// asked for a key for it. For a release they still are.
    #[test]
    fn a_lease_is_not_renewed_across_a_changed_sensor_port_and_can_be_released() {
        use spud_response::{denylist::test_sensor_port, registry::L4Proto};
        let (dir, p) = fixture();
        let id = test::target().target_id;
        let on = |client_port: u16| {
            list(dir.path(), |t| {
                t.allowances.telemetry = true;
                t.allowances.q1_service_in = vec![flow("198.51.100.20", client_port, L4Proto::Tcp)];
            });
        };
        on(443);
        let ask = |words: &[&str], c: &Containment| build(&p, &args(words), 1001, Some(c)).map_err(|e| e.code());
        for (was, now) in [(None, Some(8514)), (Some(8514), Some(8515)), (Some(8514), None)] {
            for verb in ["request-restrict", "request-activate"] {
                let site = was.map(test_sensor_port);
                let m = build(&p, &args(&[verb, &id, "120"]), 1000, None).unwrap();
                let c = leased(&p, &m);
                ask(&["request-renew", "120"], &c).unwrap();
                drop(site);
                let site = now.map(test_sensor_port);
                assert_eq!(ask(&["request-renew", "120"], &c).unwrap_err(), "renewal_plan_changed", "{was:?} {now:?}");
                let release = ask(&["request-release"], &c).unwrap();
                assert_eq!((release.kind, release.containment_id), (ManifestKind::Release, Some(c.lease_id)));
                bridge::check_profile(&release).unwrap();
                drop(site);
                // As it was: to be renewed.
                let _site = was.map(test_sensor_port);
                ask(&["request-renew", "120"], &c).unwrap();
            }
        }
        // It becomes the port of a listed client, and the allowances of today cannot be made.
        on(8514);
        let m = build(&p, &args(&["request-restrict", &id, "120"]), 1000, None).unwrap();
        let c = leased(&p, &m);
        let _site = test_sensor_port(8514);
        assert_eq!(ask(&["request-renew", "120"], &c).unwrap_err(), "allowance_protected_port");
        let release = ask(&["request-release"], &c).unwrap();
        ActionManifest::parse_admission(&spud_response::manifest::canonical_bytes(&release).unwrap()).unwrap();
        assert_ne!(explanation("renewal_plan_changed"), explanation("no_such_code"));
    }
    #[test]
    fn invalid_candidates_and_other_methods_refuse_before_prompt() {
        let (dir,p) = fixture();
        assert_eq!(build(&p,&args(&["request-activate","absent","120"]),1000,None).unwrap_err().code(),"unknown_target");
        assert_eq!(build(&p,&args(&["request-activate",&test::target().target_id,"1801"]),1000,None).unwrap_err().code(),"lease_duration");
        let mut r = test::docs().0.body;
        r.targets.first_mut().unwrap().vmid = 727;
        let doc = SignedDocument {body:spud_proto::to_value(&r).unwrap(),signatures:vec![]};
        std::fs::remove_file(dir.path().join("registry")).unwrap();
        write(&dir.path().join("registry"), &spud_proto::canonical::to_vec_serialize(&doc).unwrap()).unwrap();
        assert_eq!(build(&p,&args(&["request-activate",&test::target().target_id,"120"]),1000,None).unwrap_err().code(),"denylist_guest");
        for m in [ApprovalMethod::DevicePasskey,ApprovalMethod::SyncedPasskey,ApprovalMethod::PrintedList] {
            assert_eq!(method(m).unwrap_err().code(),"request_method_unsupported");
        }
        for m in [ApprovalMethod::CodePerNode,ApprovalMethod::HardwareKey,ApprovalMethod::OneHardwareKey,ApprovalMethod::SshKey,ApprovalMethod::TwoCodes] {
            method(m).unwrap();
        }
        let pin = |id: &str, class| PinnedSigner {id:id.into(),principal:id.into(),class,key_digest:[0;32]};
        let pins = [pin("admin-id",KeyClass::Admin),pin("act-id",KeyClass::Act)];
        assert_eq!(signing_pin(&pins,ManifestKind::Activate).unwrap().id,"act-id");
        assert!(signing_pin(pins.get(..1).unwrap(),ManifestKind::Release).is_err());
        assert_eq!(crate::local::operator_session().unwrap_err().code(),"operator_session_required");
    }
}
