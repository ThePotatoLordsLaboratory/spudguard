//! The permit to ask the shared model host: a small file that something on the owner's machine
//! keeps writing while the old system has nothing waiting for the model.
//!
//! The manager starts a review only when [`check`] says [`Permit::Granted`]. Anything else is
//! "no call", with a fixed reason code. The file is read fresh before every call, so a permit
//! that goes away stops new calls at once.
//!
//! **The file.** At most [`MAX_PERMIT_BYTES`] bytes of strict JSON (no duplicate members, no
//! trailing text), exactly three members:
//!
//! ```json
//! {"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":1793664000}
//! {"schema":"spudguard.model-permit.v1","state":"busy","quiet_since":null}
//! ```
//!
//! - `schema`: exactly [`PERMIT_SCHEMA`].
//! - `state`: `quiet` (the old system's model queue is empty) or `busy` (it has work waiting).
//! - `quiet_since`: when `quiet`, the time the queue became empty, whole seconds since the epoch
//!   (UTC); `null` when `busy`.
//!
//! **What makes it valid.** A regular file (a symbolic link is refused), owned by root or by the
//! manager's own account, writable by nobody else (no group or other write bit), written (its
//! modification time) within the last `permit_max_age_seconds`, and saying `quiet` since a time
//! at least `quiet_seconds` ago. The writer should replace it atomically (write a new file in
//! the same directory, then rename it over the old one) every minute or so.
use std::{
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// The permit's schema name.
pub const PERMIT_SCHEMA: &str = "spudguard.model-permit.v1";
/// Largest permit file read.
pub const MAX_PERMIT_BYTES: u64 = 512;
/// How far in the future a time in the permit (or its file time) may be, for clock skew.
pub const FUTURE_SLACK_SECONDS: f64 = 60.0;
/// `[review] permit_max_age_seconds` by default, and its bounds.
pub const DEFAULT_MAX_AGE_SECONDS: u64 = 180;
pub const MIN_MAX_AGE_SECONDS: u64 = 30;
pub const MAX_MAX_AGE_SECONDS: u64 = 900;
/// `[review] quiet_seconds` by default, and its upper bound.
pub const DEFAULT_QUIET_SECONDS: u64 = 180;
pub const MAX_QUIET_SECONDS: u64 = 3600;

/// Every reason a permit is refused, in a fixed order (for health and tests).
pub const REFUSALS: [&str; 11] = [
    "permit_missing",
    "permit_unreadable",
    "permit_not_regular_file",
    "permit_wrong_owner",
    "permit_writable_by_others",
    "permit_too_large",
    "permit_old",
    "permit_from_the_future",
    "permit_invalid",
    "permit_busy",
    "permit_not_quiet_long_enough",
];

/// Every reason the model gate's `known_hosts` file is refused ([`check_known_hosts`]).
pub const KNOWN_HOSTS_REFUSALS: [&str; 6] = [
    "gate_known_hosts_missing",
    "gate_known_hosts_unreadable",
    "gate_known_hosts_symlink",
    "gate_known_hosts_not_regular_file",
    "gate_known_hosts_wrong_owner",
    "gate_known_hosts_writable_by_others",
];

/// Every reason the model gate's identity (private key) file is refused ([`check_identity`]).
pub const IDENTITY_REFUSALS: [&str; 7] = [
    "gate_identity_missing",
    "gate_identity_unreadable",
    "gate_identity_symlink",
    "gate_identity_not_regular_file",
    "gate_identity_wrong_owner",
    "gate_identity_writable_by_others",
    "gate_identity_readable_by_others",
];

/// The SSH gate's two files, checked before every use: the pinned `known_hosts` file
/// ([`check_known_hosts`]) and the identity file ([`check_identity`]), in that order. Either may
/// be absent (tests set only one).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GateFiles {
    pub known_hosts: Option<PathBuf>,
    pub identity: Option<PathBuf>,
}

impl GateFiles {
    /// Both files of a gate connection.
    pub fn of(gate: &spud_ai::inference::ssh_process::GateConnection) -> Self {
        Self { known_hosts: Some(gate.known_hosts_file.clone()), identity: Some(gate.identity_file.clone()) }
    }

    /// The first refusal, `known_hosts` first; `Ok` when every file given passes.
    pub fn check(&self) -> std::result::Result<(), &'static str> {
        if let Some(path) = &self.known_hosts {
            check_known_hosts(path)?;
        }
        if let Some(path) = &self.identity {
            check_identity(path)?;
        }
        Ok(())
    }
}

/// Where the permit is and what it must say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermitSettings {
    pub path: PathBuf,
    pub max_age_seconds: u64,
    pub quiet_seconds: u64,
}

/// What a look at the permit found.
#[derive(Clone, Debug, PartialEq)]
pub struct Look {
    /// `None` when granted; otherwise one of [`REFUSALS`].
    pub refused: Option<&'static str>,
    /// Seconds since the file was written, when that could be read.
    pub age_seconds: Option<f64>,
    /// Seconds the host has been quiet, when the permit says so.
    pub quiet_for_seconds: Option<f64>,
}

impl Look {
    pub fn granted(&self) -> bool {
        self.refused.is_none()
    }
    fn refuse(reason: &'static str, age: Option<f64>) -> Self {
        Self { refused: Some(reason), age_seconds: age, quiet_for_seconds: None }
    }
}

/// Look at the permit at `now` (seconds since the epoch) as the manager's own account.
pub fn check(settings: &PermitSettings, now: f64) -> Look {
    check_as(settings, now, crate::site::effective_uid())
}

/// The model gate's pinned `known_hosts` file (`known_hosts_file` of `--ssh-gate`), checked
/// before every use: a regular file, not a symbolic link, owned by this account or root, not
/// writable by group or others. Exactly the owner and mode rule of the permit, so an installed
/// setup the permit accepts is accepted here too. `Err` is the refusal's code.
pub fn check_known_hosts(path: &Path) -> std::result::Result<(), &'static str> {
    check_known_hosts_as(path, crate::site::effective_uid())
}

/// [`check_known_hosts`] as account `me`.
pub fn check_known_hosts_as(path: &Path, me: u32) -> std::result::Result<(), &'static str> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("gate_known_hosts_missing"),
        Err(_) => return Err("gate_known_hosts_unreadable"),
    };
    if meta.file_type().is_symlink() {
        return Err("gate_known_hosts_symlink");
    }
    if !meta.file_type().is_file() {
        return Err("gate_known_hosts_not_regular_file");
    }
    if meta.uid() != 0 && meta.uid() != me {
        return Err("gate_known_hosts_wrong_owner");
    }
    if meta.mode() & 0o022 != 0 {
        return Err("gate_known_hosts_writable_by_others");
    }
    Ok(())
}

/// The model gate's identity (private key) file (`identity_file` of `--ssh-gate`), checked before
/// every use, at the same moments as `known_hosts`: a regular file, not a symbolic link, owned by
/// this account or root, and neither readable nor writable by group or others (no group or other
/// bit at all, as `ssh` itself requires of a private key; a group or other execute bit alone is
/// `gate_identity_readable_by_others`). The setup installed today (the manager's account, 0600 or
/// 0400) passes. `Err` is the refusal's code.
pub fn check_identity(path: &Path) -> std::result::Result<(), &'static str> {
    check_identity_as(path, crate::site::effective_uid())
}

/// [`check_identity`] as account `me`.
pub fn check_identity_as(path: &Path, me: u32) -> std::result::Result<(), &'static str> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("gate_identity_missing"),
        Err(_) => return Err("gate_identity_unreadable"),
    };
    if meta.file_type().is_symlink() {
        return Err("gate_identity_symlink");
    }
    if !meta.file_type().is_file() {
        return Err("gate_identity_not_regular_file");
    }
    if meta.uid() != 0 && meta.uid() != me {
        return Err("gate_identity_wrong_owner");
    }
    if meta.mode() & 0o022 != 0 {
        return Err("gate_identity_writable_by_others");
    }
    if meta.mode() & 0o055 != 0 {
        return Err("gate_identity_readable_by_others");
    }
    Ok(())
}

/// Look at the permit as account `me`. Root's files are always accepted as owner.
pub fn check_as(settings: &PermitSettings, now: f64, me: u32) -> Look {
    let path: &Path = &settings.path;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Look::refuse("permit_missing", None),
        Err(_) => return Look::refuse("permit_unreadable", None),
    };
    if !meta.file_type().is_file() {
        return Look::refuse("permit_not_regular_file", None);
    }
    let written = meta.mtime() as f64 + f64::from(u32::try_from(meta.mtime_nsec()).unwrap_or(0)) / 1e9;
    let age = now - written;
    if meta.uid() != 0 && meta.uid() != me {
        return Look::refuse("permit_wrong_owner", Some(age));
    }
    if meta.mode() & 0o022 != 0 {
        return Look::refuse("permit_writable_by_others", Some(age));
    }
    if meta.len() > MAX_PERMIT_BYTES {
        return Look::refuse("permit_too_large", Some(age));
    }
    if age < -FUTURE_SLACK_SECONDS {
        return Look::refuse("permit_from_the_future", Some(age));
    }
    if age > settings.max_age_seconds as f64 {
        return Look::refuse("permit_old", Some(age));
    }
    let Ok(file) = std::fs::File::open(path) else { return Look::refuse("permit_unreadable", Some(age)) };
    // The file opened must be the one looked at: a swap between the two is refused.
    match file.metadata() {
        Ok(opened) if opened.dev() == meta.dev() && opened.ino() == meta.ino() && opened.file_type().is_file() => {}
        _ => return Look::refuse("permit_unreadable", Some(age)),
    }
    let mut bytes = Vec::new();
    if file.take(MAX_PERMIT_BYTES + 1).read_to_end(&mut bytes).is_err() {
        return Look::refuse("permit_unreadable", Some(age));
    }
    if bytes.len() as u64 > MAX_PERMIT_BYTES {
        return Look::refuse("permit_too_large", Some(age));
    }
    match parse(&bytes) {
        Err(reason) => Look::refuse(reason, Some(age)),
        Ok(None) => Look::refuse("permit_busy", Some(age)),
        Ok(Some(since)) => {
            let quiet_for = now - since as f64;
            if quiet_for < -FUTURE_SLACK_SECONDS {
                return Look::refuse("permit_invalid", Some(age));
            }
            if quiet_for < settings.quiet_seconds as f64 {
                return Look { refused: Some("permit_not_quiet_long_enough"), age_seconds: Some(age), quiet_for_seconds: Some(quiet_for) };
            }
            Look { refused: None, age_seconds: Some(age), quiet_for_seconds: Some(quiet_for) }
        }
    }
}

/// Read the permit's text strictly. `Ok(Some(since))` for quiet, `Ok(None)` for busy.
pub fn parse(bytes: &[u8]) -> Result<Option<i64>, &'static str> {
    use spud_proto::Value;
    let limits = spud_proto::strict::Limits::with_max_bytes(MAX_PERMIT_BYTES as usize);
    let Ok(Value::Object(map)) = spud_proto::strict::parse(bytes, &limits) else { return Err("permit_invalid") };
    if map.len() != 3 || map.get("schema").and_then(Value::as_str) != Some(PERMIT_SCHEMA) {
        return Err("permit_invalid");
    }
    match (map.get("state").and_then(Value::as_str), map.get("quiet_since")) {
        (Some("busy"), Some(Value::Null)) => Ok(None),
        (Some("quiet"), Some(since)) => match since.as_i64() {
            Some(s) if s >= 0 && since.as_u64().is_some() => Ok(Some(s)),
            _ => Err("permit_invalid"),
        },
        _ => Err("permit_invalid"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn settings(dir: &Path) -> PermitSettings {
        PermitSettings { path: dir.join("permit.json"), max_age_seconds: 180, quiet_seconds: 180 }
    }
    fn write(path: &Path, text: &str, mode: u32) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn now() -> f64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
    }

    #[test]
    fn only_the_exact_small_form_is_read() {
        assert_eq!(parse(br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":5}"#), Ok(Some(5)));
        assert_eq!(parse(br#"{"schema":"spudguard.model-permit.v1","state":"busy","quiet_since":null}"#), Ok(None));
        for bad in [
            &br#"{"schema":"spudguard.model-permit.v1","state":"quiet"}"#[..],
            br#"{"schema":"spudguard.model-permit.v2","state":"quiet","quiet_since":5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":5.5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":-5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":"5"}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"busy","quiet_since":5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"idle","quiet_since":null}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":5,"extra":1}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","state":"quiet","quiet_since":5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":5} x"#,
            b"quiet",
        ] {
            assert_eq!(parse(bad), Err("permit_invalid"), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn each_kind_of_bad_permit_is_refused_with_its_reason() {
        let dir = tempfile::tempdir().unwrap();
        let s = settings(dir.path());
        let t = now();
        let me = crate::site::effective_uid();
        assert_eq!(check_as(&s, t, me).refused, Some("permit_missing"));
        let quiet = format!(r#"{{"schema":"{PERMIT_SCHEMA}","state":"quiet","quiet_since":{}}}"#, t as i64 - 600);
        write(&s.path, &quiet, 0o644);
        assert!(check_as(&s, t, me).granted());
        assert_eq!(check_as(&s, t, me.wrapping_add(1)).refused, Some("permit_wrong_owner"));
        write(&s.path, &quiet, 0o664);
        assert_eq!(check_as(&s, t, me).refused, Some("permit_writable_by_others"));
        write(&s.path, &quiet, 0o600);
        assert_eq!(check_as(&s, t + 181.0, me).refused, Some("permit_old"));
        assert_eq!(check_as(&s, t - 120.0, me).refused, Some("permit_from_the_future"));
        let fresh = format!(r#"{{"schema":"{PERMIT_SCHEMA}","state":"quiet","quiet_since":{}}}"#, t as i64 - 60);
        write(&s.path, &fresh, 0o600);
        let look = check_as(&s, t, me);
        assert_eq!(look.refused, Some("permit_not_quiet_long_enough"));
        assert!(look.quiet_for_seconds.unwrap() >= 59.0);
        write(&s.path, &format!(r#"{{"schema":"{PERMIT_SCHEMA}","state":"busy","quiet_since":null}}"#), 0o600);
        assert_eq!(check_as(&s, t, me).refused, Some("permit_busy"));
        write(&s.path, &" ".repeat(600), 0o600);
        assert_eq!(check_as(&s, t, me).refused, Some("permit_too_large"));
        write(&s.path, "{}", 0o600);
        assert_eq!(check_as(&s, t, me).refused, Some("permit_invalid"));
        std::fs::remove_file(&s.path).unwrap();
        std::fs::create_dir(&s.path).unwrap();
        assert_eq!(check_as(&s, t, me).refused, Some("permit_not_regular_file"));
        std::fs::remove_dir(&s.path).unwrap();
        let target = dir.path().join("target.json");
        write(&target, &quiet, 0o600);
        std::os::unix::fs::symlink(&target, &s.path).unwrap();
        assert_eq!(check_as(&s, t, me).refused, Some("permit_not_regular_file"));
        assert!(REFUSALS.contains(&check_as(&s, t, me).refused.unwrap()));
    }

    #[test]
    fn the_gate_known_hosts_file_is_checked_like_the_permit_and_each_refusal_has_its_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gate-known-hosts");
        let me = crate::site::effective_uid();
        assert_eq!(check_known_hosts_as(&path, me), Err("gate_known_hosts_missing"));
        // What an installed setup has today: the manager's account (or root) owns it, 0600 to 0644.
        for mode in [0o600, 0o640, 0o644, 0o400, 0o444] {
            if path.exists() {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            write(&path, "192.0.2.20 ssh-ed25519 AAAA", mode);
            assert_eq!(check_known_hosts_as(&path, me), Ok(()), "{mode:o}");
        }
        assert_eq!(check_known_hosts_as(&path, me.wrapping_add(1)), Err("gate_known_hosts_wrong_owner"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        for mode in [0o664, 0o646, 0o666, 0o620, 0o602] {
            write(&path, "192.0.2.20 ssh-ed25519 AAAA", mode);
            assert_eq!(check_known_hosts_as(&path, me), Err("gate_known_hosts_writable_by_others"), "{mode:o}");
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(check_known_hosts_as(&path, me), Err("gate_known_hosts_not_regular_file"));
        std::fs::remove_dir(&path).unwrap();
        let target = dir.path().join("pins");
        write(&target, "192.0.2.20 ssh-ed25519 AAAA", 0o600);
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert_eq!(check_known_hosts_as(&path, me), Err("gate_known_hosts_symlink"));
        // A hard link is not refused: only what is described is checked.
        std::fs::remove_file(&path).unwrap();
        std::fs::hard_link(&target, &path).unwrap();
        assert_eq!(check_known_hosts_as(&path, me), Ok(()));
        assert_eq!(check_known_hosts(&path), Ok(()));
        for code in ["gate_known_hosts_missing", "gate_known_hosts_symlink", "gate_known_hosts_not_regular_file",
            "gate_known_hosts_wrong_owner", "gate_known_hosts_writable_by_others"] {
            assert!(KNOWN_HOSTS_REFUSALS.contains(&code));
        }
    }

    #[test]
    fn the_gate_identity_file_is_checked_and_each_refusal_has_its_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gate-identity");
        let me = crate::site::effective_uid();
        assert_eq!(check_identity_as(&path, me), Err("gate_identity_missing"));
        // What an installed setup has today: the manager's account owns it, 0600 (or 0400).
        for mode in [0o600, 0o400, 0o700] {
            if path.exists() {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            write(&path, "synthetic key", mode);
            assert_eq!(check_identity_as(&path, me), Ok(()), "{mode:o}");
        }
        assert_eq!(check_identity_as(&path, me.wrapping_add(1)), Err("gate_identity_wrong_owner"));
        for (mode, code) in [
            (0o620, "gate_identity_writable_by_others"),
            (0o602, "gate_identity_writable_by_others"),
            (0o666, "gate_identity_writable_by_others"),
            (0o640, "gate_identity_readable_by_others"),
            (0o604, "gate_identity_readable_by_others"),
            (0o644, "gate_identity_readable_by_others"),
            (0o610, "gate_identity_readable_by_others"),
            (0o601, "gate_identity_readable_by_others"),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            write(&path, "synthetic key", mode);
            assert_eq!(check_identity_as(&path, me), Err(code), "{mode:o}");
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(check_identity_as(&path, me), Err("gate_identity_not_regular_file"));
        std::fs::remove_dir(&path).unwrap();
        let target = dir.path().join("key-elsewhere");
        write(&target, "synthetic key", 0o600);
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert_eq!(check_identity_as(&path, me), Err("gate_identity_symlink"));
        std::fs::remove_file(&path).unwrap();
        // Both files of a gate, the pins first.
        let pins = dir.path().join("pins");
        write(&pins, "192.0.2.20 ssh-ed25519 AAAA", 0o644);
        let files = GateFiles { known_hosts: Some(pins.clone()), identity: Some(target.clone()) };
        assert_eq!(files.check(), Ok(()));
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(files.check(), Err("gate_identity_readable_by_others"));
        std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(files.check(), Err("gate_known_hosts_writable_by_others"));
        for code in ["gate_identity_missing", "gate_identity_symlink", "gate_identity_not_regular_file",
            "gate_identity_wrong_owner", "gate_identity_writable_by_others", "gate_identity_readable_by_others"] {
            assert!(IDENTITY_REFUSALS.contains(&code));
        }
    }
}
