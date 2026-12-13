//! Locally installed qualification binds a live static dump to this exact source.
//! This is not an installer and never loads a table or derives a pin from live input.
//! Qualification v2 also binds PVE/systemd package versions and the retained
//! receipt's content ([`crate::qualification`]).
use spud_proto::{Rejected, Sha256Hex, Value};
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub const DEFAULT_CONFIG: &str = "/etc/spudguard/quarantine.json";
pub const CLEANUP_ABI: &str = "spudguard.bridge-cleanup.v1";
pub struct LocalConfig {
    pub approver: spud_response::approval_methods::ApprovalMethod,
    pub gateway_mac: String,
    pub digest: Sha256Hex,
    pub static_pin: Sha256Hex,
    pub node: String,
    pub state_root: PathBuf,
    pub qualification_digest: Sha256Hex,
    /// Optional second chance after confirming documents. Off unless set.
    pub document_wait_seconds: i64,
    /// Optional circuit breaker in front of every containment. Off unless set.
    pub circuit_breaker: BreakerSetting,
}
/// Whether containments pass the circuit breaker ([`crate::breaker_gate`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerSetting {
    Off,
    On,
    /// Set, to something that is neither `true` nor `false`. Refuses every containment; it does
    /// not refuse the configuration, because a release needs that too.
    Invalid,
}
impl BreakerSetting {
    fn parse(v: Option<&Value>) -> Self {
        match v.map(Value::as_bool) {
            None | Some(Some(false)) => Self::Off,
            Some(Some(true)) => Self::On,
            Some(None) => Self::Invalid,
        }
    }
}
const MAX_DOCUMENT_WAIT: i64 = 7 * 24 * 3600;

/// When an entry point compares installed PVE/systemd versions with the
/// qualification (Stage A4). Kernel, nft, static source, receipt and node checks
/// are never skipped; only the package-version binding moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionGate {
    /// Refuse before any work: new activations, renewals, unfreeze, apply,
    /// guardian health, preflight, document confirmation and requests.
    Enforce,
    /// The guardian cycle: expiry, drift and uncertain-completion cleanup run
    /// first, then the cycle fails by name so guardian health turns red.
    AfterCleanup,
    /// Root console and recovery release: drift is reported on stderr and never
    /// blocks removing saved members.
    WarnOnly,
}
/// The version gate for a dispatch role and verb (or a CLI mode such as `--preflight`).
pub fn version_gate(role: &str, verb: &str) -> VersionGate {
    match (role, verb) {
        ("sg-guardian", "cycle") => VersionGate::AfterCleanup,
        ("sg-apply", "--console-release" | "--console-breakglass-release-all") | ("sg-verify", "recovery-release") => {
            VersionGate::WarnOnly
        }
        _ => VersionGate::Enforce,
    }
}
/// The qualification's bound package versions, checked later than the load.
pub struct VersionBinding(Value);
impl VersionBinding {
    /// Read the fixed dpkg status database now and compare.
    pub fn check(&self) -> Result<(), Rejected> {
        crate::qualification::load_versions(&self.0)
    }
    /// Compare against given dpkg status bytes (the pure part of [`Self::check`]).
    pub fn check_status(&self, status: &[u8]) -> Result<(), Rejected> {
        crate::qualification::check_versions(&self.0, status)
    }
    /// Report drift on stderr without refusing (emergency release paths only).
    pub fn warn(&self) {
        warn_only(self.check());
    }
}
/// The emergency-path decision: report a version refusal, never propagate it.
fn warn_only(result: Result<(), Rejected>) -> Option<&'static str> {
    let code = result.err()?.code();
    eprintln!("warning: {code}: installed PVE/systemd versions differ from the qualification; emergency cleanup continues, re-qualify before new activations");
    Some(code)
}
/// Run the guardian's cleanup work first and the deferred version binding after
/// it, so drift can neither trap an active lease nor leave the cycle green.
pub fn after_cleanup(work: impl FnOnce() -> Result<(), Rejected>, versions: Option<&VersionBinding>) -> Result<(), Rejected> {
    after_cleanup_with(work, || versions.map_or(Ok(()), VersionBinding::check))
}
fn after_cleanup_with(
    work: impl FnOnce() -> Result<(), Rejected>,
    verdict: impl FnOnce() -> Result<(), Rejected>,
) -> Result<(), Rejected> {
    work()?;
    verdict()
}
fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, Rejected> {
    v.get(key).and_then(Value::as_str).ok_or(Rejected::new("local_config_invalid"))
}
pub(crate) fn trusted(path: &Path, max: usize) -> Result<(Vec<u8>, Sha256Hex), Rejected> {
    let m = std::fs::symlink_metadata(path).map_err(|e| {
        // Only an absent file is "missing"; EACCES, ENOTDIR and the like are custody faults.
        if e.kind() == std::io::ErrorKind::NotFound { Rejected::new("local_config_missing") } else { Rejected::new("local_config_custody") }
    })?;
    if m.uid() != 0 || !m.is_file() || m.file_type().is_symlink() || m.mode() & 0o022 != 0 {
        return Err(Rejected::new("local_config_custody"));
    }
    crate::privfile::read_trusted_config(path, max).map_err(|_| Rejected::new("local_config_custody"))
}
fn parse(raw: &[u8]) -> Result<Value, Rejected> {
    spud_proto::strict::parse(
        raw,
        &spud_proto::strict::Limits {
            max_bytes: 16384,
            max_depth: 4,
            max_string_bytes: 4096,
            ..spud_proto::strict::Limits::MANIFEST
        },
    )
    .map_err(|_| Rejected::new("local_config_invalid"))
}
fn exact(v: &Value, keys: &[&str]) -> Result<(), Rejected> {
    let o = v.as_object().ok_or(Rejected::new("local_config_invalid"))?;
    if o.len() != keys.len() || keys.iter().any(|k| !o.contains_key(*k)) {
        return Err(Rejected::new("local_config_invalid"));
    }
    Ok(())
}
fn hash(v: &Value, key: &str) -> Result<Sha256Hex, Rejected> {
    Sha256Hex::parse(text(v, key)?).map_err(|_| Rejected::new("local_config_invalid"))
}
impl LocalConfig {
    /// Full load: every check, including the PVE/systemd version binding.
    pub fn load(path: &Path) -> Result<Self, Rejected> {
        Self::load_with_versions(path, true).map(|(config, _)| config)
    }
    /// Load for the emergency release paths: every check except the package
    /// versions, whose drift is only reported on stderr.
    pub fn load_without_version_check(path: &Path) -> Result<Self, Rejected> {
        let (config, versions) = Self::load_with_versions(path, false)?;
        versions.warn();
        Ok(config)
    }
    /// Load for a [`VersionGate`]. `AfterCleanup` returns the binding the caller
    /// must check after its cleanup work (see [`after_cleanup`]).
    pub fn load_gated(path: &Path, gate: VersionGate) -> Result<(Self, Option<VersionBinding>), Rejected> {
        match gate {
            VersionGate::Enforce => Ok((Self::load(path)?, None)),
            VersionGate::AfterCleanup => Self::load_with_versions(path, false).map(|(c, v)| (c, Some(v))),
            VersionGate::WarnOnly => Ok((Self::load_without_version_check(path)?, None)),
        }
    }
    /// Every check runs; with `check_versions` false the package-version binding
    /// is returned unchecked instead of refusing here.
    pub fn load_with_versions(path: &Path, check_versions: bool) -> Result<(Self, VersionBinding), Rejected> {
        let (raw, digest) = trusted(path, 16384)?;
        let v = parse(&raw)?;
        let mut fields = vec!["schema", "node", "state_root", "qualification", "qualification_sha256"];
        for key in ["approver", "gateway_mac", "document_wait_seconds", "circuit_breaker"] {
            if v.get(key).is_some() {
                fields.push(key);
            }
        }
        exact(&v, &fields)?;
        let approver = spud_response::approval_methods::ApprovalMethod::from_config(
            v.get("approver").map(|_| text(&v, "approver")).transpose()?
        )?;
        let gateway_mac = match v.get("gateway_mac") {
            None => String::new(),
            Some(_) => text(&v, "gateway_mac")?.to_owned(),
        };
        if text(&v, "schema")? != "spudguard.quarantine-config.v1" {
            return Err(Rejected::new("local_config_invalid"));
        }
        let qualification_digest = hash(&v, "qualification_sha256")?;
        let (qraw, actual) = trusted(Path::new(text(&v, "qualification")?), 16384)?;
        if actual != qualification_digest {
            return Err(Rejected::new("qualification_mismatch"));
        }
        let q = parse(&qraw)?;
        // v1 named no platform versions or receipt path: refuse clearly, never guess.
        if q.get("schema").and_then(Value::as_str) == Some(crate::qualification::SCHEMA_V1) {
            return Err(Rejected::new("qualification_requalification_required"));
        }
        let mut qfields = vec![
            "schema",
            "node",
            "static_source_sha256",
            "static_dump_sha256",
            "nft_sha256",
            "kernel_release",
            "cleanup_abi",
            "receipt",
            "receipt_sha256",
            "pve_manager_version",
            "qemu_server_version",
            "systemd_version",
        ];
        for key in ["protected_sha256", "response_site"] {
            if q.get(key).is_some() {
                qfields.push(key);
            }
        }
        exact(&q, &qfields)?;
        if text(&q, "schema")? != crate::qualification::SCHEMA_V2
            || text(&q, "static_source_sha256")? != crate::nft::STATIC_TEXT_SHA256
            || text(&q, "cleanup_abi")? != CLEANUP_ABI
            || text(&q, "node")? != text(&v, "node")?
        {
            return Err(Rejected::new("qualification_mismatch"));
        }
        hash(&q, "receipt_sha256")?;
        crate::qualification::check_formats(&q)?;
        // Content, digest and custody of the retained receipt, not just its presence.
        crate::qualification::load_receipt(&q)?;
        let (_, installed) = trusted(Path::new("/usr/local/lib/spudguard/bridge-static.nft"), 262144)?;
        if installed.as_str() != crate::nft::STATIC_TEXT_SHA256 {
            return Err(Rejected::new("qualification_source"));
        }
        let kernel = crate::privfile::read_world_readable_bounded(Path::new("/proc/sys/kernel/osrelease"), 256)
            .map_err(|_| Rejected::new("qualification_platform"))?;
        if std::str::from_utf8(&kernel).map(str::trim).ok() != Some(text(&q, "kernel_release")?) {
            return Err(Rejected::new("qualification_platform"));
        }
        let (_, executable) = trusted(Path::new(crate::paths::NFT), 16 * 1024 * 1024)?;
        if executable != hash(&q, "nft_sha256")? {
            return Err(Rejected::new("qualification_platform"));
        }
        // PVE (pve-manager, qemu-server/qm) and systemd drift refuses until re-qualified.
        let versions = VersionBinding(q.clone());
        if check_versions {
            versions.check()?;
        }
        let node = crate::clock::read_hostname(Path::new(crate::paths::HOSTNAME))?;
        if node != text(&v, "node")? || !spud_response::denylist::is_armable_node(&node) {
            return Err(Rejected::new("qualification_node"));
        }
        let document_wait_seconds = match v.get("document_wait_seconds") {
            None => 0,
            Some(wait) => wait.as_i64().filter(|w| (0..=MAX_DOCUMENT_WAIT).contains(w)).ok_or(Rejected::new("local_config_invalid"))?,
        };
        let state_root = PathBuf::from(text(&v, "state_root")?);
        crate::journal::NonceJournal::open(&state_root)?;
        Ok((
            Self {
                approver,
                gateway_mac,
                digest,
                static_pin: hash(&q, "static_dump_sha256")?,
                node,
                state_root,
                qualification_digest,
                document_wait_seconds,
                circuit_breaker: BreakerSetting::parse(v.get("circuit_breaker")),
            },
            versions,
        ))
    }
    /// The circuit breaker, if this machine's owner switched it on.
    pub fn breaker(&self) -> Option<crate::breaker_gate::BreakerGate> {
        use crate::breaker_gate::{BreakerGate, STATE_DIR};
        match self.circuit_breaker {
            BreakerSetting::Off => None,
            BreakerSetting::On => Some(BreakerGate::open(
                &self.state_root.join(STATE_DIR),
                crate::circuit_breaker::BreakerLimits::default(),
            )),
            BreakerSetting::Invalid => Some(BreakerGate::unusable("breaker_config_invalid")),
        }
    }
}
/// Read only the configured selection for display; does not claim live qualification.
pub fn configured_method() -> Result<spud_response::approval_methods::ApprovalMethod, Rejected> {
    let (raw, _) = trusted(Path::new(DEFAULT_CONFIG), 16384)?;
    let v = parse(&raw)?;
    if text(&v, "schema")? != "spudguard.quarantine-config.v1" { return Err(Rejected::new("local_config_invalid")); }
    spud_response::approval_methods::ApprovalMethod::from_config(v.get("approver").map(|_| text(&v, "approver")).transpose()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// A breaker switch that cannot be understood refuses containment, not the configuration:
    /// the guardian and the console release load that too.
    #[test]
    fn the_breaker_switch_is_off_on_or_refuses_containment() {
        let set = |text: &str| BreakerSetting::parse(Some(&parse(text.as_bytes()).unwrap()));
        assert_eq!(BreakerSetting::parse(None), BreakerSetting::Off);
        assert_eq!((set("false"), set("true")), (BreakerSetting::Off, BreakerSetting::On));
        for odd in ["1", "0", "null", "\"true\"", "{}", "[]"] {
            assert_eq!(set(odd), BreakerSetting::Invalid, "{odd}");
        }
    }
    #[test]
    fn config_requires_exact_fields_and_rejects_duplicate_keys() {
        spud_response::denylist::enable_test_site();
        assert!(parse(br#"{"schema":1,"schema":2}"#).is_err());
        assert!(exact(&parse(br#"{"schema":"x","extra":1}"#).unwrap(), &["schema"]).is_err());
        assert!(LocalConfig::load(Path::new("/nonexistent/spudguard.json")).is_err());
    }

    #[test]
    fn only_an_absent_config_is_missing() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(trusted(&d.path().join("absent.json"), 64).unwrap_err().code(), "local_config_missing");
        // A path through a regular file (ENOTDIR) is a custody fault, not "missing".
        std::fs::write(d.path().join("file"), b"{}").unwrap();
        assert_eq!(trusted(&d.path().join("file/quarantine.json"), 64).unwrap_err().code(), "local_config_custody");
        if !nix::unistd::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt;
            // EACCES on a parent directory is a custody fault too.
            let closed = d.path().join("closed");
            std::fs::create_dir(&closed).unwrap();
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(trusted(&closed.join("quarantine.json"), 64).unwrap_err().code(), "local_config_custody");
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    fn binding() -> VersionBinding {
        VersionBinding(
            parse(br#"{"pve_manager_version":"8.4.1","qemu_server_version":"8.3.12","systemd_version":"252.36-1~deb12u1"}"#).unwrap(),
        )
    }
    const QUALIFIED: &[u8] = b"Package: pve-manager\nStatus: install ok installed\nVersion: 8.4.1\n\n\
Package: qemu-server\nStatus: install ok installed\nVersion: 8.3.12\n\n\
Package: systemd\nStatus: install ok installed\nVersion: 252.36-1~deb12u1\n";
    fn drifted() -> Vec<u8> {
        String::from_utf8(QUALIFIED.to_vec()).unwrap().replacen("Version: 8.4.1", "Version: 8.4.2", 1).into_bytes()
    }

    #[test]
    fn version_drift_refuses_admission_apply_health_preflight_and_requests() {
        for (role, verb) in [
            ("sg-verify", "admit"),
            ("sg-verify", "unfreeze"),
            ("sg-verify", "confirm-documents"),
            ("sg-verify", "request-activate"),
            ("sg-verify", "request-restrict"),
            ("sg-verify", "request-renew"),
            ("sg-verify", "--preflight"),
            ("sg-apply", "apply"),
            ("sg-apply", "reconcile"),
            ("sg-apply", "--preflight"),
            ("sg-guardian", "--guardian-health"),
            ("sg-guardian", "--preflight"),
        ] {
            assert_eq!(version_gate(role, verb), VersionGate::Enforce, "{role} {verb}");
        }
        let b = binding();
        b.check_status(QUALIFIED).unwrap();
        assert_eq!(b.check_status(&drifted()).unwrap_err().code(), "qualification_version_mismatch");
        // The entry points without a dispatch verb call the enforcing full load.
        let local = include_str!("local.rs");
        assert!(local.contains("pub fn preflight(path: &Path) -> Result<(), Rejected> {\n    let config = LocalConfig::load(path)?;"));
        let health = include_str!("supervision.rs");
        let at = health.find("\"--guardian-health\" => publish(").unwrap();
        assert!(health[at..].lines().nth(1).is_some_and(|l| l.contains("crate::config::LocalConfig::load(")));
    }

    #[test]
    fn guardian_cycle_cleans_up_first_and_then_fails_on_drift() {
        assert_eq!(version_gate("sg-guardian", "cycle"), VersionGate::AfterCleanup);
        let b = binding();
        // The cycle's cleanup work (expiry, drift release, uncertain cleanup) runs
        // first; then the drifted versions fail the cycle by name.
        let order = std::cell::RefCell::new(Vec::new());
        let r = after_cleanup_with(
            || { order.borrow_mut().push("lease expired and members removed"); Ok(()) },
            || { order.borrow_mut().push("versions"); b.check_status(&drifted()) },
        );
        assert_eq!(r.unwrap_err().code(), "qualification_version_mismatch");
        assert_eq!(*order.borrow(), ["lease expired and members removed", "versions"]);
        // Qualified versions: the cycle succeeds.
        after_cleanup_with(|| Ok(()), || b.check_status(QUALIFIED)).unwrap();
        // A failed cycle keeps its own code (capacity, recovery) ahead of the version verdict.
        let r = after_cleanup_with(|| Err(Rejected::new("recovery_pending")), || b.check_status(&drifted()));
        assert_eq!(r.unwrap_err().code(), "recovery_pending");
        // No deferred binding (Enforce/WarnOnly): nothing is checked after the work.
        let ran = std::cell::Cell::new(false);
        after_cleanup(|| { ran.set(true); Ok(()) }, None).unwrap();
        assert!(ran.get());
        // The production cycle uses after_cleanup with the deferred binding.
        let flow = include_str!("dispatch/flow.rs");
        assert!(flow.contains("crate::config::after_cleanup("));
    }

    #[test]
    fn console_and_recovery_release_continue_despite_drift() {
        for (role, verb) in [
            ("sg-apply", "--console-release"),
            ("sg-apply", "--console-breakglass-release-all"),
            ("sg-verify", "recovery-release"),
        ] {
            assert_eq!(version_gate(role, verb), VersionGate::WarnOnly, "{role} {verb}");
        }
        // Other recovery verbs (generate, replace, activate...) stay enforced.
        for verb in ["recovery-generate", "recovery-replace", "recovery-activate", "recovery-cancel", "recovery-status"] {
            assert_eq!(version_gate("sg-verify", verb), VersionGate::Enforce, "{verb}");
        }
        let b = binding();
        assert_eq!(warn_only(b.check_status(&drifted())), Some("qualification_version_mismatch"));
        assert_eq!(warn_only(b.check_status(QUALIFIED)), None);
        let local = include_str!("local.rs");
        assert!(local.contains("LocalConfig::load_without_version_check(config_path)?"));
    }
}
