//! PR6 path rules: canonical form, no `..`, within the verb's allowed roots, and
//! SpudGuard, Wazuh and lab-identity paths denied (Q&R §8.4-§8.5).
//!
//! Symlink components cannot be judged from text: the executor resolves paths
//! offline with `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS)`. This module
//! additionally requires the bound `file_object` to be a regular file (PR6/PR7, see
//! [`crate::policy`]).

use crate::catalogue::Verb;
use crate::error::reject;
use crate::text;
use spud_proto::Rejected;

/// Denied for every verb: SpudGuard, Wazuh, lab identity, PVE and kernel-facing
/// trees, and the account databases. An entry ending in `/` matches the tree, an
/// entry ending in `*` is a plain prefix, and any other entry matches exactly.
pub const DENIED: &[&str] = &[
    // SpudGuard. `/etc/spud*` covers every configuration directory (`spudguard`,
    // `spudguard-shadow`, `spud-flow`, `spud-feeds`, `spud-netsensor`); the two `sg-` entries
    // cover the approver's key custody and its staging directory.
    "/etc/spud*",
    "/etc/sg-*",
    "/etc/.sg-*",
    "/usr/local/lib/spudguard/",
    "/usr/local/libexec/spudguard/",
    "/usr/local/lib/systemd/",
    "/var/lib/spudguard/",
    "/var/lib/spudguard-vault/",
    "/run/spudguard/",
    "/usr/local/bin/spud*",
    "/usr/local/sbin/spud*",
    "/usr/local/bin/sg-*",
    "/usr/local/sbin/sg-*",
    "/usr/bin/spud*",
    "/usr/sbin/spud*",
    // Wazuh
    "/var/ossec/",
    "/etc/ossec-init.conf",
    "/usr/share/wazuh-agent/",
    "/etc/systemd/system/wazuh-agent.service",
    "/usr/lib/systemd/system/wazuh-agent.service",
    "/lib/systemd/system/wazuh-agent.service",
    // Lab identity and host keys (human only)
    "/root/.ssh/id_*",
    "/etc/ssh/",
    // Platform and kernel-facing trees
    "/etc/pve/",
    "/boot/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/lib/modules/",
    "/usr/lib/modules/",
    // Account databases and the main sudoers file
    "/etc/passwd*",
    "/etc/shadow*",
    "/etc/group*",
    "/etc/gshadow*",
    "/etc/sudoers",
];

/// Exceptions to [`DENIED`] (more specific allowances).
const DENIED_EXCEPTIONS: &[&str] = &["/dev/shm/"];

/// Roots in which `remove_file` may act (watched persistence roots, Q&R §9.2/§9.6).
pub const REMOVE_FILE_ROOTS: &[&str] = &[
    "/etc/systemd/system/",
    "/etc/systemd/user/",
    "/etc/cron.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/var/spool/cron/crontabs/",
    "/var/spool/cron/atjobs/",
    "/etc/profile.d/",
    "/etc/ld.so.preload",
    "/etc/sudoers.d/",
    "/etc/udev/rules.d/",
    "/etc/apt/apt.conf.d/",
    "/etc/NetworkManager/dispatcher.d/",
    "/etc/update-motd.d/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
    "/var/www/",
    "/srv/www/",
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    // The same tree as a plain prefix. Read-only data keeps no end between two literals, and
    // "/home/" followed by the next one would read as somebody's home directory in the program.
    "/home/*",
];

/// Unit directories for `disable_unit` `quarantine_file`.
pub const UNIT_QUARANTINE_ROOTS: &[&str] = &["/etc/systemd/system/", "/etc/systemd/user/"];
/// Vendor unit directories (`mask_vendor` only).
pub const UNIT_VENDOR_ROOTS: &[&str] = &["/usr/lib/systemd/system/", "/lib/systemd/system/"];
/// Configuration roots for `revert_config_from_baseline` / `deploy_reviewed_config`.
pub const CONFIG_ROOTS: &[&str] = &["/etc/"];

fn matches_entry(path: &str, entry: &str) -> bool {
    if entry.ends_with('/') {
        path.starts_with(entry)
    } else if let Some(prefix) = entry.strip_suffix('*') {
        path.starts_with(prefix)
    } else {
        path == entry
    }
}

fn under_any(path: &str, roots: &[&str]) -> bool {
    roots.iter().any(|r| matches_entry(path, r))
}

/// Unit directories in which SpudGuard's and Wazuh's own units are denied. `/run/systemd/`
/// holds runtime units, drop-ins and enablement links, which `unit_transaction` may move.
/// `/usr/local/lib/systemd/` is denied whole; `/var/run/` is a link, never an allowed root.
const UNIT_ROOTS: &[&str] = &["/etc/systemd/", "/run/systemd/", "/usr/lib/systemd/", "/lib/systemd/"];
/// How the names of those units begin (`spudd-tick`, `spud-agent`, `spudguard-shadow`, ...).
const OWN_UNIT_PREFIXES: &[&str] = &["spud", "sg-", "wazuh"];

/// True for a unit file of SpudGuard or Wazuh, its drop-ins (`<unit>.d/`) and its enablement
/// links (`<target>.wants/<unit>`): moving, masking or replacing one blinds the sensors.
fn is_own_unit(path: &str) -> bool {
    UNIT_ROOTS.iter().filter_map(|root| path.strip_prefix(root)).any(|rest| {
        rest.split('/').any(|name| OWN_UNIT_PREFIXES.iter().any(|prefix| name.starts_with(prefix)))
    })
}

/// True if the path is denied for every verb.
pub fn is_denied(path: &str) -> bool {
    is_own_unit(path) || (under_any(path, DENIED) && !under_any(path, DENIED_EXCEPTIONS))
}

/// SpudGuard's programs whose names do not begin with `spud`.
const OWN_PROGRAMS: &[&str] = &[
    "sg-apply",
    "sg-approval",
    "sg-approver",
    "sg-guardian",
    "sg-notify",
    "sg-table-load",
    "sg-verify",
];

/// True for an executable whose process the defence must never end (PR8): one in a denied
/// path, or one named like a SpudGuard program wherever it is installed.
pub fn is_protected_program(exe_path: &str) -> bool {
    let name = exe_path.rsplit('/').next().unwrap_or(exe_path);
    is_denied(exe_path) || name.starts_with("spud") || OWN_PROGRAMS.contains(&name)
}

/// Account implied by a supported `authorized_keys` location. This is layout
/// validation only; live ownership and protected fingerprints need trusted facts.
pub fn authorized_keys_account(path: &str) -> Option<&str> {
    let file_ok = |rest: &str| rest == ".ssh/authorized_keys" || rest == ".ssh/authorized_keys2";
    if let Some(rest) = path.strip_prefix("/root/") {
        return file_ok(rest).then_some("root");
    }
    if let Some(rest) = path.strip_prefix("/home/") {
        let mut it = rest.splitn(2, '/');
        let user = it.next().unwrap_or("");
        let tail = it.next().unwrap_or("");
        return (text::account_name(user).is_ok() && file_ok(tail)).then_some(user);
    }
    None
}

/// Supported key location; root locations remain inventory-only.
pub fn is_authorized_keys_path(path: &str) -> bool {
    authorized_keys_account(path).is_some()
}

/// Root key protection is independent of a supplied account label.
pub fn is_root_authorized_keys_path(path: &str) -> bool {
    authorized_keys_account(path) == Some("root")
}

/// PR6 for one path parameter of `verb`. `unit_mode` applies to `disable_unit`.
pub fn check_path(verb: Verb, path: &str, unit_mode: Option<&str>) -> Result<(), Rejected> {
    text::canonical_abs_path(path)?;
    if is_denied(path) {
        return reject("protected_path");
    }
    match verb {
        Verb::RemoveFile => {
            // The `.ssh` directory itself is refused too, not only paths inside it.
            if is_authorized_keys_path(path) || path.contains("/.ssh/") || path.ends_with("/.ssh") {
                // Keys go through remove_authorized_key (lab identities are human only).
                return reject("path_not_in_allowed_roots");
            }
            if !under_any(path, REMOVE_FILE_ROOTS) {
                return reject("path_not_in_allowed_roots");
            }
        }
        Verb::DisableUnit => match unit_mode {
            Some("quarantine_file") => {
                if !under_any(path, UNIT_QUARANTINE_ROOTS) {
                    return reject("path_not_in_allowed_roots");
                }
            }
            Some("mask_vendor") => {
                // `systemctl mask` fails if a unit file exists in /etc/systemd/system.
                if !under_any(path, UNIT_VENDOR_ROOTS) {
                    return reject("mask_vendor_requires_usr_lib_unit");
                }
            }
            _ => return reject("param_not_in_enum"),
        },
        Verb::RemoveAuthorizedKey => {
            if is_root_authorized_keys_path(path) {
                return reject("protected_key");
            }
            if !is_authorized_keys_path(path) {
                return reject("path_not_in_allowed_roots");
            }
        }
        Verb::RevertConfigFromBaseline | Verb::DeployReviewedConfig => {
            if !under_any(path, CONFIG_ROOTS) {
                return reject("path_not_in_allowed_roots");
            }
        }
        _ => return reject("verb_takes_no_path"),
    }
    Ok(())
}

/// The path parameters of a verb (checked by PR6).
pub fn path_params(verb: Verb) -> &'static [&'static str] {
    match verb {
        Verb::RemoveFile | Verb::RemoveAuthorizedKey | Verb::RevertConfigFromBaseline | Verb::DeployReviewedConfig => {
            &["path"]
        }
        Verb::DisableUnit => &["unit_path"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The home directories are a removal root written as a plain prefix: it matches what the
    /// tree `/home/` would, and no name that only begins the same.
    #[test]
    fn the_home_root_matches_the_whole_tree_and_nothing_beside_it() {
        assert!(REMOVE_FILE_ROOTS.contains(&"/home/*") && !REMOVE_FILE_ROOTS.contains(&"/home/"));
        for (path, inside) in [
            ("/home/alice/x", true),
            ("/home/alice/.config/autostart/x.desktop", true),
            ("/home/user", true),
            ("/home/*", true),
            ("/home/", true),
            ("/home", false),
            ("/homex", false),
            ("/homex/alice/x", false),
            ("/srv/home/alice/x", false),
        ] {
            assert_eq!(matches_entry(path, "/home/*"), inside, "{path}");
            assert_eq!(matches_entry(path, "/home/"), inside, "{path}");
            assert_eq!(under_any(path, REMOVE_FILE_ROOTS), inside, "{path}");
        }
        assert!(check_path(Verb::RemoveFile, "/home/alice/x", None).is_ok());
        for path in ["/home", "/homex", "/homex/alice/x"] {
            assert_eq!(check_path(Verb::RemoveFile, path, None).unwrap_err().code(), "path_not_in_allowed_roots");
        }
    }

    #[test]
    fn ssh_directory_itself_is_not_a_removal_target() {
        // Regression: "/home/<user>/.ssh" matched the /home/ root and contained no "/.ssh/".
        for path in ["/home/example/.ssh", "/tmp/.ssh", "/home/example/.ssh/config"] {
            assert_eq!(check_path(Verb::RemoveFile, path, None).unwrap_err().code(), "path_not_in_allowed_roots");
        }
        // Names that only resemble it stay ordinary paths.
        assert!(check_path(Verb::RemoveFile, "/home/example/.sshrc", None).is_ok());
        assert!(check_path(Verb::RemoveFile, "/tmp/x.ssh", None).is_ok());
    }

    #[test]
    fn er04_root_key_removal_is_refused_by_path() {
        for path in [
            "/root/.ssh/authorized_keys",
            "/root/.ssh/authorized_keys2",
            &format!("/home/{}/.ssh/authorized_keys", "root"),
        ] {
            assert!(check_path(Verb::RemoveAuthorizedKey, path, None).is_err(), "{path}");
        }
        assert!(check_path(Verb::RemoveAuthorizedKey, "/home/alice/.ssh/authorized_keys", None).is_ok());
    }

    #[test]
    fn allowed_and_denied_paths() {
        let unit = "/etc/systemd/system/fixture-persistence-0001.service";
        assert!(check_path(Verb::DisableUnit, unit, Some("quarantine_file")).is_ok());
        // mask is rejected for an /etc/systemd/system unit (worked example 11.1).
        assert_eq!(
            check_path(Verb::DisableUnit, unit, Some("mask_vendor")).unwrap_err().code(),
            "mask_vendor_requires_usr_lib_unit"
        );
        assert!(check_path(Verb::DisableUnit, "/usr/lib/systemd/system/x.service", Some("mask_vendor")).is_ok());
        assert!(check_path(Verb::RemoveFile, "/var/www/html/shell.php", None).is_ok());
        assert!(check_path(Verb::RemoveFile, "/dev/shm/x", None).is_ok());
        assert!(check_path(Verb::RemoveFile, "/etc/ld.so.preload", None).is_ok());
        // SC-07: a sudoers.d drop-in may be moved to the vault; /etc/sudoers itself never.
        assert!(check_path(Verb::RemoveFile, "/etc/sudoers.d/drill", None).is_ok());
        assert!(check_path(Verb::RemoveFile, "/etc/ld.so.preload.bak", None).is_err());
        for denied in [
            "/var/ossec/etc/client.keys",
            "/etc/spudguard/registry.json",
            "/var/lib/spudguard-vault/c/x",
            "/usr/local/bin/sg-apply",
            "/etc/ssh/sshd_config",
            "/etc/sudoers",
            "/etc/shadow.bak",
            "/dev/sda",
            "/root/.ssh/id_ed25519",
            "/usr/local/lib/systemd/system/spudguard-guardian.service",
        ] {
            let r = check_path(Verb::RemoveFile, denied, None);
            assert_eq!(r.unwrap_err().code(), "protected_path", "{denied}");
        }
        assert_eq!(check_path(Verb::RemoveFile, "/etc/hosts", None).unwrap_err().code(), "path_not_in_allowed_roots");
        assert_eq!(
            check_path(Verb::RemoveFile, "/home/alice/.ssh/authorized_keys", None).unwrap_err().code(),
            "path_not_in_allowed_roots"
        );
        assert!(check_path(Verb::RemoveAuthorizedKey, "/home/alice/.ssh/authorized_keys", None).is_ok());
        assert_eq!(
            check_path(Verb::RemoveAuthorizedKey, "/root/.ssh/authorized_keys", None).unwrap_err().code(),
            "protected_key"
        );
        assert!(check_path(Verb::RemoveAuthorizedKey, "/home/alice/.ssh/config", None).is_err());
        assert!(check_path(Verb::RevertConfigFromBaseline, "/etc/nginx/nginx.conf", None).is_ok());
        assert!(check_path(Verb::RevertConfigFromBaseline, "/var/www/x", None).is_err());
        assert_eq!(
            check_path(Verb::RemoveFile, "/etc/cron.d/../shadow", None).unwrap_err().code(),
            "non_canonical_path"
        );
    }

    #[test]
    fn the_defence_never_removes_masks_or_replaces_its_own_units_and_programs() {
        for unit in [
            "spud-agent.service",
            "spud-flowd.service",
            "spudd-tick.timer",
            "spudguard-shadow.service",
            "sg-verify@.service",
            "wazuh-agent.service",
            "spud-agent.service.d/override.conf",
            "wazuh-agent.service.d/override.conf",
            "multi-user.target.wants/spud-agent.service",
        ] {
            let etc = format!("/etc/systemd/system/{unit}");
            for (verb, mode) in [
                (Verb::RemoveFile, None),
                (Verb::DisableUnit, Some("quarantine_file")),
                (Verb::RevertConfigFromBaseline, None),
                (Verb::DeployReviewedConfig, None),
            ] {
                let r = check_path(verb, &etc, mode);
                assert_eq!(r.unwrap_err().code(), "protected_path", "{verb:?} {etc}");
            }
            for root in UNIT_VENDOR_ROOTS {
                let vendor = format!("{root}{unit}");
                let r = check_path(Verb::DisableUnit, &vendor, Some("mask_vendor"));
                assert_eq!(r.unwrap_err().code(), "protected_path", "{vendor}");
            }
        }
        for program in ["bin/spudd", "bin/spud-agent", "bin/spud-rootwatch", "sbin/spudctl", "sbin/spudguard"] {
            let path = format!("/usr/local/{program}");
            assert_eq!(check_path(Verb::RemoveFile, &path, None).unwrap_err().code(), "protected_path", "{path}");
        }
        // Others' units and programs stay ordinary targets.
        for path in ["/etc/systemd/system/backdoor.service", "/usr/local/bin/tool", "/etc/cron.d/spud-drill"] {
            assert!(check_path(Verb::RemoveFile, path, None).is_ok(), "{path}");
        }
    }

    #[test]
    fn runtime_units_of_the_defence_are_denied() {
        for unit in [
            "spud-agent.service",
            "wazuh-agent.service",
            "multi-user.target.wants/spud-agent.service",
            "multi-user.target.wants/wazuh-agent.service",
            "spud-agent.service.d/override.conf",
        ] {
            for dir in ["system", "system.control", "transient", "generator"] {
                let path = format!("/run/systemd/{dir}/{unit}");
                assert!(is_denied(&path), "{path}");
            }
        }
        // Others' runtime units stay ordinary.
        for path in [
            "/run/systemd/system/backdoor.service",
            "/run/systemd/system/multi-user.target.wants/backdoor.service",
        ] {
            assert!(!is_denied(path), "{path}");
        }
    }

    #[test]
    fn configuration_verbs_never_write_the_defences_own_settings() {
        for path in [
            "/etc/spudguard/registry.json",
            "/etc/spudguard-shadow/site.toml",
            "/etc/spudguard-shadow/console.toml",
            "/etc/spudguard-shadow/watch.json",
            "/etc/spud-flow/flowd.json",
            "/etc/spud-feeds/feedsd.json",
            "/etc/spud-feeds/dns-fetch.json",
            "/etc/spud-netsensor/netsensord.json",
            "/etc/sg-approver/approve.seed",
            "/etc/.sg-approver-pending/approve.seed",
        ] {
            for verb in [Verb::DeployReviewedConfig, Verb::RevertConfigFromBaseline] {
                assert_eq!(check_path(verb, path, None).unwrap_err().code(), "protected_path", "{verb:?} {path}");
            }
        }
        // Only names directly under /etc: files of other owners stay ordinary targets.
        for path in ["/etc/cron.d/spud-drill", "/etc/nginx/nginx.conf", "/etc/nginx/sg-site.conf"] {
            for verb in [Verb::DeployReviewedConfig, Verb::RevertConfigFromBaseline] {
                assert!(check_path(verb, path, None).is_ok(), "{verb:?} {path}");
            }
        }
        assert!(check_path(Verb::RemoveFile, "/etc/cron.d/spud-drill", None).is_ok());
    }

    #[test]
    fn installed_programs_of_the_defence_are_denied() {
        for path in [
            "/usr/local/libexec/spudguard/sg-apply",
            "/usr/local/libexec/spudguard/spudd",
            "/usr/bin/spudd",
            "/usr/sbin/spud-agent",
        ] {
            assert!(is_denied(path), "{path}");
        }
        for path in ["/usr/local/libexec/tool", "/usr/bin/python3", "/usr/bin/sg", "/usr/sbin/nginx"] {
            assert!(!is_denied(path), "{path}");
        }
    }

    proptest! {
        #[test]
        fn never_accepts_dotdot_or_denied(s in "(/(\\.\\.|[a-z.]{1,6})){1,6}") {
            for verb in [Verb::RemoveFile, Verb::RevertConfigFromBaseline, Verb::RemoveAuthorizedKey] {
                if check_path(verb, &s, None).is_ok() {
                    prop_assert!(!s.split('/').any(|c| c == ".." || c == "."));
                    prop_assert!(!is_denied(&s));
                }
            }
        }
    }
}
