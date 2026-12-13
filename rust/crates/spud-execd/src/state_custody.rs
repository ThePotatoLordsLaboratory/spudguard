//! Verifier and applier write domains inside the one shared state root (Stage A4).
//!
//! The first release shares one service account (`sg-exec`); roles are separated
//! by the units' mount namespaces, not by UIDs. The verifier's authority records,
//! nonces, TOTP use records, document serials, approval counters, printed
//! recovery, credential replacement state and document confirmations are mounted
//! read-only for sg-apply and sg-guardian (`ReadOnlyPaths=`), and the applier's
//! intents, plans, claim markers and circuit breaker are read-only for sg-verify. The
//! internet-facing notifier (sg-notify) may write only `notifications/`; both
//! domains are read-only to it. This module checks that custody at run
//! time and refuses when it is missing, so a unit edited back to a writable
//! foreign domain fails closed instead of trusting state that the other role
//! could have forged. It also checks the tree: no symlinks on the root's path or
//! at any domain directory, one owner and group for the whole tree, no group or
//! other permission bits, and (on admission) regular single-link 0600 files.
//!
//! Limits: root operator sessions run outside the sandbox and are not
//! write-restricted here. A foreign directory that does not exist yet when a
//! service starts is not covered by its read-only mount; the required ones
//! ([`VERIFIER_REQUIRED`], [`APPLIER_REQUIRED`]) therefore refuse when missing, and the optional
//! counter/recovery directories must be pre-created by the installer before the
//! property covers them. This is source-level custody, not live qualification.
use spud_proto::Rejected;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

/// Directories only the verifier (or a root operator session) writes.
pub const VERIFIER_DOMAIN: [&str; 9] = [
    "nonces",
    "authority",
    "totp",
    "documents",
    "confirmations",
    "one-key-counters",
    "passkey-counters",
    "printed-recovery",
    "replacements",
];
/// Verifier directories every approval method needs (created by the installer).
/// `totp/` is optional: hardware and SSH-key methods never create it.
pub const VERIFIER_REQUIRED: [&str; 4] = ["nonces", "authority", "documents", CONFIRMATIONS];
/// Directories only the applier/guardian (or a root operator session) writes.
/// `breaker/` is the circuit breaker's state, and exists only where the owner made it.
pub const APPLIER_DOMAIN: [&str; 4] = ["intents", "plans", CLAIMS, BREAKER];
/// Applier directories that must exist (created by the installer), so the
/// verifier's read-only mount of them applies. `claims/` is created on first claim, and
/// `breaker/` only by the owner: a machine without it is not refused.
pub const APPLIER_REQUIRED: [&str; 2] = ["intents", "plans"];
/// Everything the notifier must not write: both write domains.
pub const NOTIFY_FOREIGN: [&str; 13] = [
    "nonces",
    "authority",
    "totp",
    "documents",
    "confirmations",
    "one-key-counters",
    "passkey-counters",
    "printed-recovery",
    "replacements",
    "intents",
    "plans",
    "claims",
    BREAKER,
];
/// Directories the notifier requires to exist: both roles' required ones.
pub const NOTIFY_REQUIRED: [&str; 6] = ["nonces", "authority", "documents", "confirmations", "intents", "plans"];
/// Verifier-owned document confirmation and consumption records. Kept apart
/// from `documents/`, whose serial journal holds only `{registry,policy}-<serial>`.
pub const CONFIRMATIONS: &str = "confirmations";
/// The only file-name prefixes allowed under [`CONFIRMATIONS`] (each followed by a binding digest).
pub const CONFIRMATION_PREFIXES: [&str; 6] = [
    "documents-",
    "one-key-documents-",
    "two-code-documents-",
    "ssh-key-documents-",
    "ssh-key-confirmation-consumed-",
    "passkey-documents-",
];
/// Applier-owned claim markers (formerly `authority/*.claimed`, which the
/// verifier domain now keeps read-only for the applier).
pub const CLAIMS: &str = "claims";
/// Applier-owned circuit breaker state: whoever can write it can refuse or free containments.
const BREAKER: &str = crate::breaker_gate::STATE_DIR;
/// Bound on entries examined per verifier directory.
const MAX_SCAN: usize = 65536;

/// Which write domain a role belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    Verifier,
    Applier,
    /// sg-notify: internet-facing, writes only `notifications/`.
    Notify,
}
impl Domain {
    pub fn of_role(role: &str) -> Option<Self> {
        match role {
            "sg-verify" => Some(Self::Verifier),
            "sg-apply" | "sg-guardian" => Some(Self::Applier),
            "sg-notify" => Some(Self::Notify),
            _ => None,
        }
    }
    /// Directories this role must not be able to write.
    pub fn foreign(self) -> &'static [&'static str] {
        match self {
            Self::Verifier => &APPLIER_DOMAIN,
            Self::Applier => &VERIFIER_DOMAIN,
            Self::Notify => &NOTIFY_FOREIGN,
        }
    }
    /// Foreign directories that must exist, so their read-only mount applies.
    fn foreign_required(self) -> &'static [&'static str] {
        match self {
            Self::Verifier => &APPLIER_REQUIRED,
            Self::Applier => &VERIFIER_REQUIRED,
            Self::Notify => &NOTIFY_REQUIRED,
        }
    }
    fn not_separated(self) -> Rejected {
        match self {
            Self::Verifier => Rejected::new("applier_custody_not_separated"),
            Self::Applier | Self::Notify => Rejected::new("verifier_custody_not_separated"),
        }
    }
}

fn refuse() -> Rejected {
    Rejected::new("verifier_state_custody")
}
fn trusted_ancestor_uid(uid: u32) -> bool {
    uid == 0 || crate::service_identity::owner_allowed(uid) || crate::dispatch::test_namespace()
}
/// Every ancestor of `root`: a real directory, not a symlink, owned by root or
/// the service owner, and not group/world writable unless sticky.
fn ancestors(root: &Path) -> Result<(), Rejected> {
    if !root.is_absolute() || root.components().skip(1).any(|c| !matches!(c, Component::Normal(_))) {
        return Err(refuse());
    }
    for at in root.ancestors().skip(1) {
        let m = std::fs::symlink_metadata(at).map_err(|_| refuse())?;
        if !m.is_dir()
            || m.file_type().is_symlink()
            || !trusted_ancestor_uid(m.uid())
            || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
        {
            return Err(refuse());
        }
    }
    Ok(())
}
/// A private directory: real directory, not a symlink, exactly `owner`, no group/other bits.
/// Returns whether it exists.
fn private_dir(path: &Path, owner: (u32, u32)) -> Result<bool, Rejected> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(refuse()),
        Ok(m) => {
            if !m.is_dir() || m.file_type().is_symlink() || (m.uid(), m.gid()) != owner || m.mode() & 0o7077 != 0 {
                return Err(refuse());
            }
            Ok(true)
        }
    }
}
/// Every entry is a regular, single-link 0600-or-stricter file of `owner`.
fn private_entries(dir: &Path, owner: (u32, u32)) -> Result<(), Rejected> {
    for (n, entry) in std::fs::read_dir(dir).map_err(|_| refuse())?.enumerate() {
        if n >= MAX_SCAN {
            return Err(refuse());
        }
        let m = std::fs::symlink_metadata(entry.map_err(|_| refuse())?.path()).map_err(|_| refuse())?;
        // 0600 or stricter: no execute, group/other or special bits.
        if !m.is_file() || m.file_type().is_symlink() || m.nlink() != 1 || (m.uid(), m.gid()) != owner || m.mode() & 0o7177 != 0 {
            return Err(refuse());
        }
    }
    Ok(())
}

/// Check the state tree's custody. `scan` also checks every file in the verifier
/// directories; it is meant for admission and preflight, not the 1 s guardian cadence.
pub fn check_tree(root: &Path, scan: bool) -> Result<(), Rejected> {
    ancestors(root)?;
    let m = std::fs::symlink_metadata(root).map_err(|_| refuse())?;
    if !m.is_dir()
        || m.file_type().is_symlink()
        || !(crate::service_identity::owner_allowed(m.uid()) || crate::dispatch::test_namespace())
        || m.mode() & 0o7077 != 0
    {
        return Err(refuse());
    }
    let owner = (m.uid(), m.gid());
    for name in VERIFIER_DOMAIN {
        let dir = root.join(name);
        if private_dir(&dir, owner)? && scan {
            private_entries(&dir, owner)?;
        }
    }
    // The breaker checks its own directory, and a fault there refuses containment only. Refused
    // here it would also stop the guardian, and with it every expiry.
    for name in APPLIER_DOMAIN.into_iter().filter(|n| *n != BREAKER) {
        private_dir(&root.join(name), owner)?;
    }
    Ok(())
}

/// Write probe result for one directory, kept separate so the decision is testable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    Missing,
    Writable,
    ReadOnly,
    Unknown,
}
fn probe(path: &Path) -> Probe {
    use nix::unistd::AccessFlags;
    let owner = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Probe::Missing,
        Err(_) => return Probe::Unknown,
        Ok(m) => m.uid(),
    };
    classify(owner, nix::unistd::geteuid().as_raw(), nix::unistd::access(path, AccessFlags::W_OK))
}
/// Decide a write probe. Only a read-only mount (`EROFS`) separates roles that
/// share the directory owner's UID: the owner can restore its own `0500` mode at
/// any time, so a permission refusal (`EACCES`/`EPERM`) from owner DAC is not
/// separation and counts as writable. A permission refusal counts as read-only
/// only for a directory owned by another UID (separate-UID custody).
fn classify(owner: u32, euid: u32, access: nix::Result<()>) -> Probe {
    use nix::errno::Errno;
    match access {
        Ok(()) => Probe::Writable,
        Err(Errno::EROFS) => Probe::ReadOnly,
        Err(Errno::EACCES | Errno::EPERM) if owner != euid => Probe::ReadOnly,
        Err(Errno::EACCES | Errno::EPERM) => Probe::Writable,
        Err(_) => Probe::Unknown,
    }
}
/// Decide from probes: every foreign directory must be read-only to this role, and
/// the required ones must exist so their read-only mount applies.
pub fn decide(domain: Domain, probes: &[(&str, Probe)]) -> Result<(), Rejected> {
    for (name, p) in probes {
        match p {
            Probe::ReadOnly => {}
            Probe::Missing if !domain.foreign_required().contains(name) => {}
            Probe::Missing | Probe::Unknown => return Err(refuse()),
            Probe::Writable => return Err(domain.not_separated()),
        }
    }
    Ok(())
}
/// Refuse unless this service process cannot write the other role's directories.
/// Root (operator sessions, the namespace harness) is outside the sandbox.
pub fn check_write_domain(root: &Path, domain: Domain) -> Result<(), Rejected> {
    if nix::unistd::geteuid().is_root() {
        return Ok(());
    }
    let probes: Vec<(&str, Probe)> = domain.foreign().iter().map(|n| (*n, probe(&root.join(n)))).collect();
    decide(domain, &probes)
}

/// Production entry: tree custody for every role, write-domain separation for
/// the sandboxed services. Admission (`sg-verify admit`) scans verifier files.
pub fn enforce(root: &Path, role: &str, verb: &str) -> Result<(), Rejected> {
    check_tree(root, role == "sg-verify" && verb == "admit")?;
    match Domain::of_role(role) {
        Some(domain) => check_write_domain(root, domain),
        None => Err(refuse()),
    }
}

/// Create a private domain directory under the validated state root if absent.
pub(crate) fn ensure_dir(state_root: &Path, name: &str, code: &'static str) -> Result<std::path::PathBuf, Rejected> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = state_root.join(name);
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
                .open(&dir)
                .map_err(|_| Rejected::new(code))?;
            crate::service_identity::inherit(&f, state_root).map_err(|_| Rejected::new(code))?;
            crate::privfile::sync_parent(&dir).map_err(|_| Rejected::new(code))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Rejected::new(code)),
    }
    crate::journal::NonceJournal::open(&dir).map_err(|_| Rejected::new(code))?;
    Ok(dir)
}
/// Create the applier's claim directory under the validated state root if absent.
pub(crate) fn ensure_claims(state_root: &Path) -> Result<std::path::PathBuf, Rejected> {
    ensure_dir(state_root, CLAIMS, "custody_claims_directory")
}
/// Path of one document confirmation or consumption record, always under the
/// verifier's `confirmations/` directory. Unknown prefixes refuse.
pub fn confirmation_path(state_root: &Path, prefix: &str, binding: &spud_proto::Sha256Hex) -> Result<std::path::PathBuf, Rejected> {
    if !CONFIRMATION_PREFIXES.contains(&prefix) {
        return Err(Rejected::new("document_confirmation_required"));
    }
    Ok(state_root.join(CONFIRMATIONS).join(format!("{prefix}{binding}")))
}
/// Writer side (the verifier or a root operator session): the same path, after
/// creating `confirmations/` (0700, the state root's owner) if the installer has not.
pub(crate) fn confirmation_for_write(state_root: &Path, prefix: &str, binding: &spud_proto::Sha256Hex) -> Result<std::path::PathBuf, Rejected> {
    let path = confirmation_path(state_root, prefix, binding)?;
    ensure_dir(state_root, CONFIRMATIONS, "document_confirmation_required")?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tree() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        for name in VERIFIER_REQUIRED.iter().chain(["totp", "intents", "plans"].iter()) {
            std::fs::create_dir(d.path().join(name)).unwrap();
            std::fs::set_permissions(d.path().join(name), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        d
    }
    fn file(path: &Path, mode: u32) {
        std::fs::write(path, b"x").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn tree_custody_accepts_private_tree_and_refuses_symlinks_modes_and_links() {
        let d = tree();
        file(&d.path().join("nonces/a.nonce"), 0o600);
        check_tree(d.path(), true).unwrap();
        // Group/world bits on a domain directory.
        std::fs::set_permissions(d.path().join("authority"), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(check_tree(d.path(), false).unwrap_err().code(), "verifier_state_custody");
        std::fs::set_permissions(d.path().join("authority"), std::fs::Permissions::from_mode(0o700)).unwrap();
        // A file readable by group, then a hard-linked file, then a symlinked file.
        file(&d.path().join("totp/use-1"), 0o640);
        assert!(check_tree(d.path(), false).is_ok(), "files are scanned only when asked");
        assert_eq!(check_tree(d.path(), true).unwrap_err().code(), "verifier_state_custody");
        std::fs::set_permissions(d.path().join("totp/use-1"), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(d.path().join("totp/use-1"), d.path().join("totp/use-2")).unwrap();
        assert!(check_tree(d.path(), true).is_err());
        std::fs::remove_file(d.path().join("totp/use-2")).unwrap();
        std::os::unix::fs::symlink(d.path().join("totp/use-1"), d.path().join("nonces/b.nonce")).unwrap();
        assert!(check_tree(d.path(), true).is_err());
        std::fs::remove_file(d.path().join("nonces/b.nonce")).unwrap();
        check_tree(d.path(), true).unwrap();
        // A symlinked domain directory is refused even when its target is private.
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::set_permissions(elsewhere.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), d.path().join("one-key-counters")).unwrap();
        assert!(check_tree(d.path(), false).is_err());
        std::fs::remove_file(d.path().join("one-key-counters")).unwrap();
        // A symlink along the root's own path is refused.
        let parent = tempfile::tempdir().unwrap();
        let link = parent.path().join("state");
        std::os::unix::fs::symlink(d.path(), &link).unwrap();
        assert!(check_tree(&link, false).is_err());
        assert!(check_tree(&link.join("nonces"), false).is_err());
        assert!(check_tree(Path::new("relative/state"), false).is_err());
    }

    #[test]
    fn write_domains_must_be_separated() {
        let all_ro: Vec<(&str, Probe)> = VERIFIER_DOMAIN.iter().map(|n| (*n, Probe::ReadOnly)).collect();
        decide(Domain::Applier, &all_ro).unwrap();
        let mut writable = all_ro.clone();
        writable[1] = ("authority", Probe::Writable);
        assert_eq!(decide(Domain::Applier, &writable).unwrap_err().code(), "verifier_custody_not_separated");
        // Optional verifier directories may be absent; required ones may not.
        let mut optional = all_ro.clone();
        optional[5] = ("one-key-counters", Probe::Missing);
        decide(Domain::Applier, &optional).unwrap();
        let mut required = all_ro.clone();
        required[0] = ("nonces", Probe::Missing);
        assert_eq!(decide(Domain::Applier, &required).unwrap_err().code(), "verifier_state_custody");
        let mut no_totp = all_ro.clone();
        no_totp[2] = ("totp", Probe::Missing);
        decide(Domain::Applier, &no_totp).unwrap();
        let mut unknown = all_ro;
        unknown[2] = ("totp", Probe::Unknown);
        assert!(decide(Domain::Applier, &unknown).is_err());
        decide(Domain::Verifier, &[("intents", Probe::ReadOnly), ("plans", Probe::ReadOnly), ("claims", Probe::Missing)]).unwrap();
        assert_eq!(
            decide(Domain::Verifier, &[("intents", Probe::Writable)]).unwrap_err().code(),
            "applier_custody_not_separated"
        );
        assert_eq!(Domain::of_role("sg-guardian"), Some(Domain::Applier));
        assert_eq!(Domain::of_role("sg-notify"), Some(Domain::Notify));
        assert_eq!(Domain::of_role("spudctl"), None);
    }

    #[test]
    fn applier_required_directories_must_exist_for_the_verifier() {
        assert_eq!(APPLIER_REQUIRED, ["intents", "plans"]);
        assert_eq!(Domain::Verifier.foreign_required(), &APPLIER_REQUIRED);
        for missing in APPLIER_REQUIRED {
            let probes: Vec<(&str, Probe)> = APPLIER_DOMAIN
                .iter()
                .map(|n| (*n, if *n == missing { Probe::Missing } else { Probe::ReadOnly }))
                .collect();
            assert_eq!(decide(Domain::Verifier, &probes).unwrap_err().code(), "verifier_state_custody", "{missing}");
        }
        // claims/ is created on first claim, so it alone may be absent.
        decide(Domain::Verifier, &[("intents", Probe::ReadOnly), ("plans", Probe::ReadOnly), ("claims", Probe::Missing)]).unwrap();
        assert!(APPLIER_REQUIRED.iter().all(|n| APPLIER_DOMAIN.contains(n)));
    }

    #[test]
    fn notifier_must_not_write_either_domain() {
        let mut both: Vec<&str> = VERIFIER_DOMAIN.iter().chain(APPLIER_DOMAIN.iter()).copied().collect();
        let mut foreign = NOTIFY_FOREIGN.to_vec();
        both.sort_unstable();
        foreign.sort_unstable();
        assert_eq!(foreign, both, "notifier foreign set is exactly both domains");
        let mut required: Vec<&str> = VERIFIER_REQUIRED.iter().chain(APPLIER_REQUIRED.iter()).copied().collect();
        let mut notify_required = NOTIFY_REQUIRED.to_vec();
        required.sort_unstable();
        notify_required.sort_unstable();
        assert_eq!(notify_required, required);
        assert!(!NOTIFY_FOREIGN.contains(&"notifications"));
        let all_ro: Vec<(&str, Probe)> = NOTIFY_FOREIGN.iter().map(|n| (*n, Probe::ReadOnly)).collect();
        decide(Domain::Notify, &all_ro).unwrap();
        for (i, name) in NOTIFY_FOREIGN.iter().enumerate() {
            let mut writable = all_ro.clone();
            writable[i] = (name, Probe::Writable);
            assert_eq!(decide(Domain::Notify, &writable).unwrap_err().code(), "verifier_custody_not_separated", "{name}");
            let mut missing = all_ro.clone();
            missing[i] = (name, Probe::Missing);
            assert_eq!(decide(Domain::Notify, &missing).is_ok(), !NOTIFY_REQUIRED.contains(name), "{name}");
        }
    }

    /// The breaker's state is the applier's: a verifier or notifier that could write it could
    /// refuse every containment, or free one that a person should look at.
    #[test]
    fn the_breaker_is_the_appliers_and_need_not_exist() {
        assert!(APPLIER_DOMAIN.contains(&BREAKER) && NOTIFY_FOREIGN.contains(&BREAKER));
        assert!(!APPLIER_REQUIRED.contains(&BREAKER) && !NOTIFY_REQUIRED.contains(&BREAKER));
        assert!(!VERIFIER_DOMAIN.contains(&BREAKER), "sg-apply and sg-guardian write it");
        for (role, code) in [("sg-verify", "applier_custody_not_separated"), ("sg-notify", "verifier_custody_not_separated")] {
            let domain = Domain::of_role(role).unwrap();
            let with = |p: Probe| -> Vec<(&str, Probe)> {
                domain.foreign().iter().map(|n| (*n, if *n == BREAKER { p } else { Probe::ReadOnly })).collect()
            };
            assert_eq!(decide(domain, &with(Probe::Writable)).unwrap_err().code(), code, "{role}");
            assert_eq!(decide(domain, &with(Probe::Unknown)).unwrap_err().code(), "verifier_state_custody", "{role}");
            decide(domain, &with(Probe::ReadOnly)).unwrap();
            // Switched off, as it is unless the owner says so: not there, and nothing is refused.
            decide(domain, &with(Probe::Missing)).unwrap();
        }
        // As it is on disk: made by its owner's `init`, it is found, and writable here.
        let d = tree();
        assert_eq!(probe(&d.path().join(BREAKER)), Probe::Missing);
        ensure_dir(d.path(), BREAKER, "breaker_dir_custody").unwrap();
        check_tree(d.path(), true).unwrap();
        if !nix::unistd::geteuid().is_root() {
            assert_eq!(probe(&d.path().join(BREAKER)), Probe::Writable);
        }
    }

    /// A fault of the breaker's own directory refuses containment, never the guardian's cycle.
    #[test]
    fn a_breaker_directory_out_of_custody_does_not_stop_the_guardian() {
        let d = tree();
        let dir = d.path().join(BREAKER);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        check_tree(d.path(), true).unwrap();
        let mut gate = crate::breaker_gate::BreakerGate::open(&dir, Default::default());
        let at = crate::breaker_gate::Reading::wall(true);
        let e = gate.reserve(crate::circuit_breaker::ContainmentClass::HostIsolation, "guest", at).unwrap_err();
        assert_eq!(e.code(), "breaker_dir_custody");
    }

    #[test]
    fn confirmations_live_only_under_the_verifier_confirmations_directory() {
        assert!(VERIFIER_DOMAIN.contains(&CONFIRMATIONS) && VERIFIER_REQUIRED.contains(&CONFIRMATIONS));
        assert!(!APPLIER_DOMAIN.contains(&CONFIRMATIONS));
        let d = tree();
        let binding = spud_proto::digest::sha256_hex(b"registry+policy");
        for prefix in CONFIRMATION_PREFIXES {
            let path = confirmation_path(d.path(), prefix, &binding).unwrap();
            assert_eq!(path.parent(), Some(d.path().join(CONFIRMATIONS).as_path()), "{prefix}");
            assert_eq!(path.file_name().and_then(|n| n.to_str()), Some(format!("{prefix}{binding}").as_str()));
            // Never in the serial journal or the shared root.
            assert_ne!(path.parent(), Some(d.path().join("documents").as_path()));
            assert_ne!(path.parent(), Some(d.path()));
        }
        assert!(confirmation_path(d.path(), "registry-", &binding).is_err());
        assert!(confirmation_path(d.path(), "../documents-", &binding).is_err());
        // The writer creates confirmations/ privately if absent, and the file
        // then falls under the verifier-file scan (0600, single link).
        std::fs::remove_dir(d.path().join(CONFIRMATIONS)).unwrap();
        let path = confirmation_for_write(d.path(), "documents-", &binding).unwrap();
        assert_eq!(std::fs::metadata(d.path().join(CONFIRMATIONS)).unwrap().mode() & 0o7777, 0o700);
        crate::privfile::create_private_file_excl(&path, b"100").unwrap();
        check_tree(d.path(), true).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(check_tree(d.path(), true).unwrap_err().code(), "verifier_state_custody");
        // The applier refuses when confirmations/ is writable or missing.
        let mut probes: Vec<(&str, Probe)> = VERIFIER_DOMAIN.iter().map(|n| (*n, Probe::ReadOnly)).collect();
        let at = VERIFIER_DOMAIN.iter().position(|n| *n == CONFIRMATIONS).unwrap();
        probes[at] = (CONFIRMATIONS, Probe::Writable);
        assert_eq!(decide(Domain::Applier, &probes).unwrap_err().code(), "verifier_custody_not_separated");
        probes[at] = (CONFIRMATIONS, Probe::Missing);
        assert_eq!(decide(Domain::Applier, &probes).unwrap_err().code(), "verifier_state_custody");
    }

    #[test]
    fn verifier_files_must_be_0600_or_stricter() {
        let d = tree();
        file(&d.path().join("nonces/a.nonce"), 0o400);
        check_tree(d.path(), true).unwrap();
        for bad in [0o700, 0o500, 0o610, 0o601, 0o4600] {
            std::fs::set_permissions(d.path().join("nonces/a.nonce"), std::fs::Permissions::from_mode(bad)).unwrap();
            assert_eq!(check_tree(d.path(), true).unwrap_err().code(), "verifier_state_custody", "{bad:o}");
        }
        std::fs::set_permissions(d.path().join("nonces/a.nonce"), std::fs::Permissions::from_mode(0o600)).unwrap();
        check_tree(d.path(), true).unwrap();
    }

    #[test]
    fn only_a_read_only_mount_separates_a_shared_uid() {
        use nix::errno::Errno;
        // Same UID: owner DAC (0500) can be undone by the owner, so it is not separation.
        assert_eq!(classify(1000, 1000, Err(Errno::EROFS)), Probe::ReadOnly);
        assert_eq!(classify(1000, 1000, Err(Errno::EACCES)), Probe::Writable);
        assert_eq!(classify(1000, 1000, Err(Errno::EPERM)), Probe::Writable);
        assert_eq!(classify(1000, 1000, Ok(())), Probe::Writable);
        // Another UID's directory: a permission refusal is separate-UID custody.
        assert_eq!(classify(0, 1000, Err(Errno::EACCES)), Probe::ReadOnly);
        assert_eq!(classify(0, 1000, Err(Errno::EPERM)), Probe::ReadOnly);
        assert_eq!(classify(0, 1000, Err(Errno::EROFS)), Probe::ReadOnly);
        assert_eq!(classify(1000, 1000, Err(Errno::EIO)), Probe::Unknown);
    }

    #[test]
    fn owner_dac_0500_is_not_separation() {
        if nix::unistd::geteuid().is_root() {
            return; // root bypasses DAC; the read-only mount case needs the unit sandbox
        }
        let d = tree();
        assert_eq!(probe(&d.path().join("nonces")), Probe::Writable);
        assert_eq!(probe(&d.path().join("absent")), Probe::Missing);
        // Every verifier directory 0500 and owned by this UID: the owner could
        // chmod it back, so the applier still refuses as not separated.
        let present: Vec<&str> = VERIFIER_DOMAIN.into_iter().filter(|n| d.path().join(n).is_dir()).collect();
        for name in &present {
            std::fs::set_permissions(d.path().join(name), std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        assert_eq!(probe(&d.path().join("nonces")), Probe::Writable);
        assert_eq!(check_write_domain(d.path(), Domain::Applier).unwrap_err().code(), "verifier_custody_not_separated");
        assert_eq!(check_write_domain(d.path(), Domain::Notify).unwrap_err().code(), "verifier_custody_not_separated");
        for name in &present {
            std::fs::set_permissions(d.path().join(name), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert_eq!(check_write_domain(d.path(), Domain::Verifier).unwrap_err().code(), "applier_custody_not_separated");
    }

    #[test]
    fn claims_directory_is_created_private_once() {
        let d = tree();
        let dir = ensure_claims(d.path()).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        ensure_claims(d.path()).unwrap();
        check_tree(d.path(), true).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        std::os::unix::fs::symlink(d.path().join("plans"), &dir).unwrap();
        assert_eq!(ensure_claims(d.path()).unwrap_err().code(), "custody_claims_directory");
    }
}
