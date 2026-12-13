//! Local cleanup entrypoints. No unsigned carrier operation is exposed.
use crate::{
    config::LocalConfig,
    recovery::{CleanupPlan, WriterLock},
};
use spud_proto::{Rejected, Sha256Hex};
use std::path::Path;

/// Root on the node with interactive input AND output, including browser/SSH PTYs.
pub(crate) fn operator_session() -> Result<(), Rejected> {
    check_operator(nix::unistd::geteuid().as_raw(), std::io::stdin(), std::io::stdout())
}
fn check_operator(uid: u32, input: impl std::os::fd::AsFd, output: impl std::os::fd::AsFd) -> Result<(), Rejected> {
    if uid != 0 || !nix::unistd::isatty(input).unwrap_or(false) || !nix::unistd::isatty(output).unwrap_or(false) {
        return Err(Rejected::new("operator_session_required"));
    }
    Ok(())
}
/// Startup scans both journals before any cleanup or readiness decision.
fn scan(config: &LocalConfig, lock: &WriterLock) -> Result<Vec<CleanupPlan>, Rejected> {
    let journal = crate::journal::IntentJournal::open(&config.state_root.join("intents"))?;
    let plans = crate::recovery::scan_plans(&config.state_root.join("plans"), lock)?;
    crate::reconcile::startup_at(&config.state_root, &journal.entries()?, &plans)?;
    Ok(plans)
}
fn tombstone(config: &LocalConfig, digest: &Sha256Hex) -> Result<(), Rejected> {
    crate::reconcile::retire(&config.state_root, digest)
}
/// Independent notification evidence; caller holds the executor writer lock.
/// Failure is visible but never prevents emergency cleanup.
pub(crate) fn audit(config: &LocalConfig, event: &str) -> Result<(), Rejected> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = config.state_root.join("audit");
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {
            use std::os::unix::fs::OpenOptionsExt;
            let file = std::fs::OpenOptions::new().read(true)
                .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
                .open(&dir).map_err(|_| Rejected::new("audit_uncertain"))?;
            crate::service_identity::inherit(&file, &config.state_root).map_err(|_| Rejected::new("audit_uncertain"))?;
            crate::privfile::sync_parent(&dir).map_err(|_| Rejected::new("audit_uncertain"))?;
        },
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Rejected::new("audit_uncertain")),
    }
    crate::journal::NonceJournal::open(&dir)?;
    let count = std::fs::read_dir(&dir).map_err(|_| Rejected::new("audit_uncertain"))?.take(16385).count();
    if count >= 16384 {
        return Err(Rejected::new("audit_capacity"));
    }
    use crate::clock::Clock;
    let body = spud_proto::Value::Object(spud_proto::map_of([
        ("event", spud_proto::Value::from(event)),
        ("at_ms", spud_proto::Value::from(crate::clock::SystemClock.wall_ms())),
        ("node", spud_proto::Value::from(config.node.as_str())),
    ]));
    crate::privfile::create_private_file_excl(
        &dir.join(format!("{}.audit", count + 1)),
        &spud_response::intent::encode_state(&body)?,
    )
    .map_err(|_| Rejected::new("audit_uncertain"))
}
fn cleanup_audit(config: &LocalConfig, event: &str) {
    if let Err(e) = audit(config, event) {
        eprintln!("{}; cleanup continues", e.code());
    }
}
/// Call only after the owner has masked/stopped every actor per §5.10.
/// Only bridge leases (Q1, Q2) are supported; no holds/hv/UniFi state is claimed cleaned.
/// PVE/systemd version drift is reported, never a reason to keep members armed;
/// every other qualification check still applies.
pub fn console_cleanup(config_path: &Path, lease: Option<&str>) -> Result<(), Rejected> {
    operator_session()?;
    let config = LocalConfig::load_without_version_check(config_path)?;
    // The guardian holds this briefly every second; a person's release waits its turn.
    let lock = WriterLock::acquire_waiting(&config.state_root.join("writer.lock"))?;
    console_cleanup_locked(&config, lease, &lock)
}
/// The owner's breaker commands ([`crate::breaker_gate::console`]) for this executor. `init`
/// also makes its directory.
pub fn console_breaker(config_path: &Path, verb: &str) -> Result<String, Rejected> {
    operator_session()?;
    let config = LocalConfig::load_without_version_check(config_path)?;
    crate::breaker_gate::console(&breaker_home(&config.state_root, verb)?, verb)
}
/// The breaker's directory, inside a state root whose custody is sound; made for `init`.
fn breaker_home(state_root: &Path, verb: &str) -> Result<std::path::PathBuf, Rejected> {
    crate::state_custody::check_tree(state_root, false)?;
    if verb == "init" {
        return crate::state_custody::ensure_dir(state_root, crate::breaker_gate::STATE_DIR, "breaker_dir_custody");
    }
    Ok(state_root.join(crate::breaker_gate::STATE_DIR))
}
pub(crate) fn console_cleanup_locked(config: &LocalConfig, lease: Option<&str>, lock: &WriterLock) -> Result<(), Rejected> {
    let clock = spud_response::deadline::UnqualifiedClock;
    let mut runner = crate::nft::Runner::new(crate::process::NftProcess, config.static_pin.clone(), &clock);
    console_cleanup_with(config, lease, lock, &mut runner)
}
pub(crate) fn console_cleanup_with<B: crate::cmd::CommandBackend>(
    config: &LocalConfig,
    lease: Option<&str>,
    lock: &WriterLock,
    runner: &mut crate::nft::Runner<'_, B>,
) -> Result<(), Rejected> {
    let mut plans = scan(config, lock)?;
    let entries = crate::journal::IntentJournal::open(&config.state_root.join("intents"))?.entries()?;
    // Whose containment this ends, for the breaker. One lease at a time is in force, the last.
    let mut target = entries.last().map(|i| i.target_id.clone());
    if let Some(id) = lease {
        let lease_id = spud_proto::types::LeaseId::parse(id).map_err(|_| Rejected::new("cleanup_selector"))?;
        target = entries.iter().find(|i| i.lease_id == lease_id).map(|i| i.target_id.clone());
        if !entries.iter().any(|i| i.lease_id == lease_id && i.action == spud_response::intent::IntentAction::Apply) {
            return Err(Rejected::new("unknown_lease"));
        }
        let digests: std::collections::BTreeSet<_> = entries.iter()
            .filter(|i| i.lease_id == lease_id && matches!(i.action, spud_response::intent::IntentAction::Apply | spud_response::intent::IntentAction::Change))
            .filter_map(|i| i.manifest_digest.as_ref()).collect();
        plans.retain(|p| digests.contains(&p.manifest_digest));
        if plans.is_empty() { return Err(Rejected::new("unknown_lease")); }
    } else {
        let freeze = config.state_root.join("freeze");
        match crate::privfile::create_private_file_excl(&freeze, b"breakglass\n") {
            Ok(()) => {}
            Err(crate::ExecError::Io { source, .. }) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                crate::privfile::read_private_file_bounded(&freeze, 64)
                    .map_err(|_| Rejected::new("freeze_integrity"))?;
            }
            Err(_) => return Err(Rejected::new("freeze_write_failed")),
        }
    }
    cleanup_audit(config, if lease.is_some() { "console-release-started" } else { "breakglass-started" });
    // All tombstones reach disk before the first removal. Kernel expiry needs no trusted wall time.
    for plan in &plans {
        tombstone(config, &plan.manifest_digest)?;
    }
    let mut failed = false;
    for plan in &plans {
        if runner.cleanup_original(&plan.members).is_err() {
            failed = true;
        }
    }
    // Only now that it was tried, whatever the breaker says.
    if let (Some(gate), Some(target)) = (&mut config.breaker(), target) {
        use crate::{breaker_gate::Reading, circuit_breaker::ContainmentClass};
        gate.removal(ContainmentClass::HostIsolation, &target, !failed, Reading::wall(false));
    }
    cleanup_audit(config, if failed { "console-cleanup-recovery-pending" } else { "console-cleanup-verified" });
    if failed { Err(Rejected::new("recovery_pending")) } else { Ok(()) }
}
/// Read-only local preflight. Passing it does not grant admission or emit readiness.
/// It reports every journal's used entries and limit, warns from 80 % and refuses
/// with the name of a full journal.
pub fn preflight(path: &Path) -> Result<(), Rejected> {
    let config = LocalConfig::load(path)?;
    // Stage A4: no symlinks, one owner, private modes and 0600 single-link verifier files.
    crate::state_custody::check_tree(&config.state_root, true)?;
    // The guardian holds this briefly every second.
    let lock = WriterLock::acquire_waiting(&config.state_root.join("writer.lock"))?;
    let _plans = scan(&config, &lock)?;
    let usage = crate::capacity::usage(&config.state_root);
    for u in &usage {
        eprintln!("{}", u.line());
    }
    crate::capacity::check(&usage)
}

/// Called only after fresh admission of a bridge Q2 Unfreeze manifest and console
/// presence. This never unmasks actors, erases journals or recreates a table.
pub(crate) fn unfreeze(config: &LocalConfig, lock: &WriterLock) -> Result<(), Rejected> {
    operator_session()?;
    let plans = crate::recovery::scan_plans(&config.state_root.join("plans"), lock)?;
    let clock = spud_response::deadline::UnqualifiedClock;
    let mut runner = crate::nft::Runner::new(crate::process::NftProcess, config.static_pin.clone(), &clock);
    for plan in &plans {
        if !runner.original_absent(&plan.members)? {
            return Err(Rejected::new("unfreeze_members_present"));
        }
    }
    let freeze = config.state_root.join("freeze");
    let fixed = Path::new(crate::paths::FREEZE_MARKER);
    if fixed != freeze && fixed.try_exists().map_err(|_| Rejected::new("freeze_uncertain"))? {
        return Err(Rejected::new("external_freeze_requires_owner_review"));
    }
    if freeze.try_exists().map_err(|_| Rejected::new("freeze_uncertain"))? {
        crate::privfile::read_private_file_bounded(&freeze, 64).map_err(|_| Rejected::new("freeze_integrity"))?;
        // Retire all original plans before clearing a stale frozen state. No new
        // admission may interpret the historical activation as current authority.
        for plan in &plans {
            tombstone(config, &plan.manifest_digest)?;
        }
        // Emergency cleanup retired the kernel members, but its conservative
        // usage reservations remain live. End only journalled leases whose
        // original saved plans have just been verified absent. Retain history.
        // Do this durably before clearing freeze; an error leaves it in force.
        let entries = crate::journal::IntentJournal::open(&config.state_root.join("intents"))?.entries()?;
        let mut caps = crate::durable::CapsJournal::open(&config.state_root.join("caps"), lock)?;
        let now = crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000;
        for entry in entries.iter().filter(|e| e.action == spud_response::intent::IntentAction::Apply) {
            if entry.manifest_digest.as_ref().is_some_and(|d| plans.iter().any(|p| &p.manifest_digest == d)) {
                caps.ended(&entry.lease_id, now, lock)?;
            }
        }
        audit(config, "unfreeze-authorized-members-absent")?;
        std::fs::remove_file(&freeze).map_err(|_| Rejected::new("unfreeze_uncertain"))?;
        crate::privfile::sync_parent(&freeze).map_err(|_| Rejected::new("unfreeze_uncertain"))?;
        audit(config, "unfreeze-complete-owner-unmask-required")?;
    } else {
        audit(config, "unfreeze-no-marker-members-absent")?;
    }
    Ok(())
}

#[cfg(test)]
mod operator_tests {
    /// The guardian holds the lock briefly every second. A console release, break-glass or
    /// recovery that met it was refused at once with `writer_busy`.
    #[test]
    fn what_a_person_asks_for_waits_for_the_guardian() {
        let body = |text: &'static str, from: &str| {
            let at = text.find(from).unwrap();
            text[at..].split("\n}").next().unwrap()
        };
        let console = body(include_str!("local.rs"), "pub fn console_cleanup(");
        assert!(console.contains("WriterLock::acquire_waiting("), "{console}");
        let preflight = body(include_str!("local.rs"), "pub fn preflight(");
        assert!(preflight.contains("WriterLock::acquire_waiting("), "{preflight}");
        let flow = include_str!("dispatch/flow.rs");
        let recovery = flow.split("return recovery::command(").next().unwrap();
        assert!(recovery.trim_end().ends_with("let lock=WriterLock::acquire_waiting(&root.join(\"writer.lock\"))?;"));
    }
    /// The breaker's console looked at nothing but the breaker's own directory, and made it under
    /// a state root that every other role refuses.
    #[test]
    fn the_breaker_console_refuses_a_state_root_out_of_custody() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = d.path().join("state");
        std::fs::create_dir(&root).unwrap();
        let mode = |m| std::fs::set_permissions(&root, std::fs::Permissions::from_mode(m)).unwrap();
        let dir = root.join(crate::breaker_gate::STATE_DIR);
        let refused = |at: &std::path::Path| {
            for verb in ["init", "status", "reset"] {
                assert_eq!(super::breaker_home(at, verb).unwrap_err().code(), "verifier_state_custody", "{verb}");
            }
            assert!(!dir.exists(), "nothing was made");
        };
        for bad in [0o755, 0o770, 0o1700] {
            mode(bad);
            refused(&root);
        }
        mode(0o700);
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        refused(&link);
        refused(std::path::Path::new("state"));
        // A directory of another role that is out of custody.
        std::fs::create_dir(root.join("authority")).unwrap();
        std::fs::set_permissions(root.join("authority"), std::fs::Permissions::from_mode(0o755)).unwrap();
        refused(&root);
        std::fs::set_permissions(root.join("authority"), std::fs::Permissions::from_mode(0o700)).unwrap();
        // Sound: only `init` makes it.
        assert_eq!(super::breaker_home(&root, "status").unwrap(), dir);
        assert!(!dir.exists());
        assert_eq!(super::breaker_home(&root, "init").unwrap(), dir);
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777, 0o700);
        // And the command goes through it, before anything is made or opened.
        let console = include_str!("local.rs").split("pub fn console_breaker(").nth(1).unwrap().split("\n}").next().unwrap();
        assert!(console.contains("breaker_gate::console(&breaker_home(&config.state_root, verb)?, verb)"), "{console}");
    }
    #[test]
    fn one_key_confirmation_cannot_use_a_pipe_or_nonroot_session() {
        let (input, output) = nix::unistd::pipe().unwrap();
        assert_eq!(super::check_operator(0, &input, &output).unwrap_err().code(), "operator_session_required");
        assert!(super::check_operator(123, &input, &output).is_err());
    }
}
