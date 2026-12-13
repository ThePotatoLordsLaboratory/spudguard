//! Fixed validators for fact and parameter strings (Q&R §8.1: "parsers use fixed
//! regexes"). Each validator is a hand-written character-class check equivalent to
//! the regex in its doc comment, so nothing can panic or backtrack. A string that
//! fails its validator never reaches a prompt or a parameter: fact collectors store
//! it as an `unparseable` fact (hash only).

use spud_proto::Rejected;

/// Maximum absolute path length in bytes (Linux `PATH_MAX`).
pub const MAX_PATH_BYTES: usize = 4096;
/// Maximum path component length in bytes (Linux `NAME_MAX`).
pub const MAX_COMPONENT_BYTES: usize = 255;

fn path_byte_ok(b: u8) -> bool {
    // Printable ASCII except space-likes that confuse listings; no control bytes,
    // no backslash, no quote characters. Non-ASCII paths are recorded as unparseable.
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b'@' | b':' | b',' | b'=' | b'~' | b'%')
}

/// Canonical absolute path: `^(/[A-Za-z0-9._+@:,=~%-]{1,255})+$` with no `.` or `..`
/// components, no empty components (`//`), no trailing slash, at most 4096 bytes.
pub fn canonical_abs_path(value: &str) -> Result<&str, Rejected> {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_PATH_BYTES || bytes.first() != Some(&b'/') {
        return Err(Rejected::new("invalid_path"));
    }
    if !bytes.iter().all(|&b| path_byte_ok(b)) {
        return Err(Rejected::new("invalid_path"));
    }
    for component in value.split('/').skip(1) {
        if component.is_empty() || component == "." || component == ".." || component.len() > MAX_COMPONENT_BYTES {
            return Err(Rejected::new("non_canonical_path"));
        }
    }
    Ok(value)
}

/// systemd unit name: `^[A-Za-z0-9_][A-Za-z0-9:_.@\\-]{0,250}\.(service|timer|socket|path|mount|target)$`.
pub fn unit_name(value: &str) -> Result<&str, Rejected> {
    const SUFFIXES: [&str; 6] = [".service", ".timer", ".socket", ".path", ".mount", ".target"];
    let ok = !value.is_empty()
        && value.len() <= 255
        && value.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'\\' | b'-'))
        && SUFFIXES.iter().any(|s| value.len() > s.len() && value.ends_with(s));
    if ok { Ok(value) } else { Err(Rejected::new("invalid_unit_name")) }
}

/// Debian package name: `^[a-z0-9][a-z0-9+.-]{1,127}$`.
pub fn package_name(value: &str) -> Result<&str, Rejected> {
    let ok = (2..=128).contains(&value.len())
        && value.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-'));
    if ok { Ok(value) } else { Err(Rejected::new("invalid_package_name")) }
}

/// Debian version: `^[0-9][A-Za-z0-9.+~:-]{0,127}$`.
pub fn package_version(value: &str) -> Result<&str, Rejected> {
    let ok = (1..=128).contains(&value.len())
        && value.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b':' | b'-'));
    if ok { Ok(value) } else { Err(Rejected::new("invalid_package_version")) }
}

/// Local account name: `^[a-z_][a-z0-9_-]{0,31}$`.
pub fn account_name(value: &str) -> Result<&str, Rejected> {
    let ok = (1..=32).contains(&value.len())
        && value.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if ok { Ok(value) } else { Err(Rejected::new("invalid_account_name")) }
}

/// OpenSSH SHA-256 key fingerprint: `^SHA256:[A-Za-z0-9+/]{43}$`.
pub fn ssh_fingerprint(value: &str) -> Result<&str, Rejected> {
    let ok = value.strip_prefix("SHA256:").is_some_and(|rest| {
        rest.len() == 43 && rest.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    });
    if ok { Ok(value) } else { Err(Rejected::new("invalid_fingerprint")) }
}

/// Identifier token: `^[A-Za-z0-9_.:-]{1,max}$` (spud-proto `token`).
pub fn token(value: &str, max: usize) -> Result<&str, Rejected> {
    spud_proto::types::text::token(value, max)
}

/// Backup or snapshot reference, e.g. `pbs-nas:backup/vm/103/2026-11-02T14:05:00Z`:
/// `^[A-Za-z0-9_.:/+-]{1,200}$` with no `..` and no `//`.
pub fn storage_ref(value: &str) -> Result<&str, Rejected> {
    let ok = (1..=200).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'+' | b'-'))
        && !value.contains("..")
        && !value.contains("//");
    if ok { Ok(value) } else { Err(Rejected::new("invalid_storage_ref")) }
}

/// Wazuh rule identifier: `^[0-9]{1,8}$`.
pub fn rule_id(value: &str) -> Result<&str, Rejected> {
    let ok = (1..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
    if ok { Ok(value) } else { Err(Rejected::new("invalid_rule_id")) }
}

/// Wazuh agent identifier: `^[0-9]{3,8}$`.
pub fn wazuh_agent_id(value: &str) -> Result<&str, Rejected> {
    let ok = (3..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
    if ok { Ok(value) } else { Err(Rejected::new("invalid_wazuh_agent")) }
}

/// Canonical dotted-quad IPv4 (`Ipv4Addr` display form round-trips exactly).
pub fn ipv4_text(value: &str) -> Result<std::net::Ipv4Addr, Rejected> {
    let addr: std::net::Ipv4Addr = value.parse().map_err(|_| Rejected::new("invalid_ipv4"))?;
    if addr.to_string() == value { Ok(addr) } else { Err(Rejected::new("invalid_ipv4")) }
}

/// Canonical IP address text (v4 or v6; display form round-trips exactly).
pub fn ip_text(value: &str) -> Result<std::net::IpAddr, Rejected> {
    let addr: std::net::IpAddr = value.parse().map_err(|_| Rejected::new("invalid_ip"))?;
    if addr.to_string() == value { Ok(addr) } else { Err(Rejected::new("invalid_ip")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn canonical_paths() {
        for ok in ["/etc/systemd/system/x.service", "/var/www/html/a.php", "/usr/local/bin/tool"] {
            assert!(canonical_abs_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "/",
            "relative/x",
            "/etc/../shadow",
            "/etc/./x",
            "/etc//x",
            "/etc/x/",
            "/etc/x\n",
            "/etc/a b",
            "/etc/\u{e9}",
            "/etc/x\\y",
            "/etc/'x",
        ] {
            assert!(canonical_abs_path(bad).is_err(), "{bad:?}");
        }
        let long = format!("/{}", "a".repeat(256));
        assert!(canonical_abs_path(&long).is_err());
    }

    #[test]
    fn unit_names() {
        assert!(unit_name("fixture-persistence-0001.service").is_ok());
        assert!(unit_name("getty@tty1.service").is_ok());
        assert!(unit_name("x.timer").is_ok());
        for bad in ["", ".service", "-x.service", "x.conf", "a/b.service", "x;rm.service", "x service.service"] {
            assert!(unit_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn small_validators() {
        assert!(package_name("openssh-server").is_ok());
        assert!(package_name("A").is_err());
        assert!(package_version("1:9.6p1-3ubuntu13.5").is_ok());
        assert!(package_version("v1").is_err());
        assert!(account_name("alice").is_ok());
        assert!(account_name("Root").is_err());
        assert!(ssh_fingerprint(&format!("SHA256:{}", "A".repeat(43))).is_ok());
        assert!(ssh_fingerprint("SHA256:short").is_err());
        assert!(storage_ref("pbs-nas:backup/vm/103/2026-11-02T14:05:00Z").is_ok());
        assert!(storage_ref("pbs-nas:../x").is_err());
        assert!(rule_id("100766").is_ok());
        assert!(rule_id("1e5").is_err());
        assert!(wazuh_agent_id("015").is_ok());
        assert!(ipv4_text("203.0.113.9").is_ok());
        assert!(ipv4_text("203.000.113.9").is_err());
        assert!(ip_text("::1").is_ok());
    }

    proptest! {
        #[test]
        fn validators_never_panic(s in "\\PC{0,300}") {
            let _ = canonical_abs_path(&s);
            let _ = unit_name(&s);
            let _ = package_name(&s);
            let _ = package_version(&s);
            let _ = account_name(&s);
            let _ = ssh_fingerprint(&s);
            let _ = storage_ref(&s);
            let _ = rule_id(&s);
            let _ = ip_text(&s);
        }

        #[test]
        fn accepted_paths_have_no_dot_components(s in "(/[a-z.]{1,4}){1,6}") {
            if let Ok(p) = canonical_abs_path(&s) {
                prop_assert!(p.split('/').skip(1).all(|c| c != "." && c != ".." && !c.is_empty()));
            }
        }
    }
}
