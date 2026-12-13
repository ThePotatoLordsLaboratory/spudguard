//! Qualification v2 (Stage A4 gates): installed platform versions and receipt content.
//!
//! A qualification is valid only for the exact Proxmox VE (`pve-manager`,
//! `qemu-server`, which ships `qm`) and `systemd` package versions it was
//! qualified on. The installed versions are read from the fixed dpkg status
//! database; any drift refuses with `qualification_version_mismatch` until the
//! node is re-qualified. The retained receipt is read under trusted-file custody,
//! its raw digest must equal `receipt_sha256`, and its fields must repeat the
//! qualification's platform tuple exactly. A receipt that only exists is not
//! enough. These are local custody checks; they do not prove that qualification
//! happened or grant deployment authority.
//!
//! Parsers are pure so they are tested without root; [`crate::config`] performs
//! the fixed-path reads.
use spud_proto::{Rejected, Sha256Hex, Value};
use std::path::Path;

/// Older schema: loads refuse with a clear re-qualification code.
pub const SCHEMA_V1: &str = "spudguard.bridge-qualification.v1";
/// Current schema: adds the bound package versions and the receipt path.
pub const SCHEMA_V2: &str = "spudguard.bridge-qualification.v2";
/// Receipt schema.
pub const RECEIPT_SCHEMA: &str = "spudguard.bridge-qualification-receipt.v1";
/// The only accepted receipt result.
pub const RECEIPT_RESULT: &str = "qualified";
/// Bounded read limits.
pub const MAX_RECEIPT_BYTES: usize = 65536;
pub const MAX_DPKG_STATUS_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_VERSION_BYTES: usize = 64;
pub const MAX_KERNEL_RELEASE_BYTES: usize = 128;
const MAX_PATH_BYTES: usize = 1024;
const MAX_TOKEN_BYTES: usize = 64;
/// Receipt time bounds (2020-09-13 .. 2100-01-01, Unix seconds). No clock is read.
const QUALIFIED_AT_MIN: i64 = 1_600_000_000;
const QUALIFIED_AT_MAX: i64 = 4_102_444_800;

/// `(qualification key, dpkg package)` pairs bound by the v2 schema.
pub const BOUND_PACKAGES: [(&str, &str); 3] =
    [("pve_manager_version", "pve-manager"), ("qemu_server_version", "qemu-server"), ("systemd_version", "systemd")];

/// String fields the receipt must repeat exactly from the qualification.
pub const RECEIPT_BOUND: [&str; 9] = [
    "node",
    "static_source_sha256",
    "static_dump_sha256",
    "nft_sha256",
    "kernel_release",
    "cleanup_abi",
    "pve_manager_version",
    "qemu_server_version",
    "systemd_version",
];
/// Optional qualification fields; when present, the receipt must carry the same value.
pub const RECEIPT_OPTIONAL: [&str; 2] = ["protected_sha256", "response_site"];
/// Receipt-only required fields.
const RECEIPT_OWN: [&str; 5] = ["schema", "result", "qualified_at", "reviewer", "evidence_sha256"];

fn invalid() -> Rejected {
    Rejected::new("local_config_invalid")
}
fn receipt_invalid() -> Rejected {
    Rejected::new("qualification_receipt_invalid")
}
fn receipt_mismatch() -> Rejected {
    Rejected::new("qualification_receipt_mismatch")
}
fn unreadable() -> Rejected {
    Rejected::new("qualification_version_unreadable")
}

/// Debian version text: 1..=64 bytes, starts with a digit, only `[0-9A-Za-z.+~:-]`.
/// Rejects whitespace and every control byte, so the canonical form is the text itself.
pub fn valid_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VERSION_BYTES
        && s.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b':' | b'-'))
}
/// Kernel release text (`/proc/sys/kernel/osrelease` without newline): 1..=128 bytes of `[0-9A-Za-z._+~-]`.
pub fn valid_kernel_release(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_KERNEL_RELEASE_BYTES
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'~' | b'-'))
}
fn valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TOKEN_BYTES
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
/// Absolute, normalized, bounded path without control bytes, `.` or `..`.
pub fn valid_receipt_path(s: &str) -> bool {
    // Raw segments, not Path::components(), which silently drops `.` and repeated `/`.
    s.len() <= MAX_PATH_BYTES
        && s.bytes().all(|b| b.is_ascii_graphic())
        && s.strip_prefix('/').is_some_and(|rest| rest.split('/').all(|seg| !matches!(seg, "" | "." | "..")))
}

/// Check the v2 field formats (versions, kernel release, receipt path). The
/// caller has already checked the exact key set.
pub fn check_formats(q: &Value) -> Result<(), Rejected> {
    let text = |k: &str| q.get(k).and_then(Value::as_str).ok_or_else(invalid);
    for (key, _) in BOUND_PACKAGES {
        if !valid_version(text(key)?) {
            return Err(invalid());
        }
    }
    if !valid_kernel_release(text("kernel_release")?) || !valid_receipt_path(text("receipt")?) {
        return Err(invalid());
    }
    Ok(())
}

/// `Package`, `Status` and `Version` values of one dpkg status stanza.
type Stanza<'a> = [Option<&'a [u8]>; 3];
const STANZA_FIELDS: [&[u8]; 3] = [b"Package", b"Status", b"Version"];

/// Installed version of each named package from dpkg status bytes.
///
/// Exactly one stanza per package may be present in any state other than
/// `not-installed`/`config-files`, and it must be `install ok installed` or
/// `hold ok installed`. Half-configured, unpacked, duplicate (multi-arch) or
/// missing packages refuse: a mid-upgrade host is not the qualified platform.
pub fn installed_versions(status: &[u8], packages: &[&str]) -> Result<Vec<String>, Rejected> {
    let mut found: Vec<Option<String>> = vec![None; packages.len()];
    let mut seen = vec![0usize; packages.len()];
    let mut stanza: Stanza<'_> = [None; 3];
    let mut finish = |s: &mut Stanza<'_>| -> Result<(), Rejected> {
        let [package, state, version] = std::mem::take(s);
        let Some(name) = package else { return Ok(()) };
        let Some(i) = packages.iter().position(|p| p.as_bytes() == name) else { return Ok(()) };
        let state = state.ok_or_else(unreadable)?;
        let words: Vec<&[u8]> = state.split(|b| *b == b' ').collect();
        let [want, flag, current] = words.as_slice() else { return Err(unreadable()) };
        // Only a clean (`ok`) not-installed/config-files stanza is skipped; a
        // broken one (e.g. `deinstall reinstreq config-files`) refuses below.
        if *flag == b"ok" && matches!(*current, b"not-installed" | b"config-files") {
            return Ok(());
        }
        let n = seen.get_mut(i).ok_or_else(unreadable)?;
        *n = n.saturating_add(1);
        if !matches!(*want, b"install" | b"hold") || *flag != b"ok" || *current != b"installed" {
            return Err(unreadable());
        }
        let v = std::str::from_utf8(version.ok_or_else(unreadable)?).map_err(|_| unreadable())?;
        if !valid_version(v) {
            return Err(unreadable());
        }
        *found.get_mut(i).ok_or_else(unreadable)? = Some(v.to_owned());
        Ok(())
    };
    for line in status.split(|b| *b == b'\n') {
        if line.is_empty() {
            finish(&mut stanza)?;
            continue;
        }
        if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            continue; // continuation of a multi-line field
        }
        for (slot, name) in stanza.iter_mut().zip(STANZA_FIELDS) {
            match line.strip_prefix(name).and_then(|r| r.strip_prefix(b": ")) {
                Some(v) if slot.replace(v).is_some() => return Err(unreadable()),
                _ => {}
            }
        }
    }
    finish(&mut stanza)?;
    if seen.iter().any(|n| *n != 1) {
        return Err(unreadable());
    }
    found.into_iter().map(|v| v.ok_or_else(unreadable)).collect()
}

/// Compare the qualification's bound versions with the installed ones.
pub fn check_versions(q: &Value, status: &[u8]) -> Result<(), Rejected> {
    let names: Vec<&str> = BOUND_PACKAGES.iter().map(|(_, p)| *p).collect();
    let live = installed_versions(status, &names)?;
    for ((key, _), installed) in BOUND_PACKAGES.iter().zip(live.iter()) {
        if q.get(key).and_then(Value::as_str) != Some(installed.as_str()) {
            return Err(Rejected::new("qualification_version_mismatch"));
        }
    }
    Ok(())
}

fn canonical(v: &Value) -> Result<String, Rejected> {
    spud_proto::canonical(v).map_err(|_| receipt_invalid())
}

/// Verify retained receipt bytes against the qualification that names them.
///
/// Order: raw digest (forged or truncated bytes), strict bounded parse, exact
/// key set and formats, then exact equality with every bound qualification field.
pub fn check_receipt(raw: &[u8], q: &Value) -> Result<(), Rejected> {
    let expected = q
        .get("receipt_sha256")
        .and_then(Value::as_str)
        .and_then(|s| Sha256Hex::parse(s).ok())
        .ok_or_else(invalid)?;
    if raw.len() > MAX_RECEIPT_BYTES || spud_proto::digest::sha256_hex(raw) != expected {
        return Err(receipt_mismatch());
    }
    let r = spud_proto::strict::parse(
        raw,
        &spud_proto::strict::Limits {
            max_bytes: MAX_RECEIPT_BYTES,
            max_depth: 4,
            max_string_bytes: 4096,
            ..spud_proto::strict::Limits::MANIFEST
        },
    )
    .map_err(|_| receipt_invalid())?;
    let o = r.as_object().ok_or_else(receipt_invalid)?;
    let mut keys: Vec<&str> = RECEIPT_OWN.iter().chain(RECEIPT_BOUND.iter()).copied().collect();
    for key in RECEIPT_OPTIONAL {
        if q.get(key).is_some() {
            keys.push(key);
        }
    }
    if o.len() != keys.len() || keys.iter().any(|k| !o.contains_key(*k)) {
        return Err(receipt_invalid());
    }
    let text = |k: &str| r.get(k).and_then(Value::as_str).ok_or_else(receipt_invalid);
    if text("schema")? != RECEIPT_SCHEMA || text("result")? != RECEIPT_RESULT || !valid_token(text("reviewer")?) {
        return Err(receipt_invalid());
    }
    Sha256Hex::parse(text("evidence_sha256")?).map_err(|_| receipt_invalid())?;
    if !r.get("qualified_at").and_then(Value::as_i64).is_some_and(|t| (QUALIFIED_AT_MIN..QUALIFIED_AT_MAX).contains(&t)) {
        return Err(receipt_invalid());
    }
    for key in RECEIPT_BOUND {
        if text(key)? != q.get(key).and_then(Value::as_str).ok_or_else(invalid)? {
            return Err(receipt_mismatch());
        }
    }
    for key in RECEIPT_OPTIONAL {
        let Some(want) = q.get(key) else { continue };
        if canonical(r.get(key).ok_or_else(receipt_invalid)?)? != canonical(want)? {
            return Err(receipt_mismatch());
        }
    }
    Ok(())
}

/// Read the receipt through the trusted-config reader (root-owned, regular,
/// single-link, no symlink leaf or parent, not group/world writable) and verify it.
pub fn load_receipt(q: &Value) -> Result<(), Rejected> {
    let path = q.get("receipt").and_then(Value::as_str).filter(|p| valid_receipt_path(p)).ok_or_else(invalid)?;
    let raw = match crate::config::trusted(Path::new(path), MAX_RECEIPT_BYTES) {
        Ok((raw, _)) => raw,
        Err(e) if e.code() == "local_config_missing" => return Err(Rejected::new("qualification_receipt_missing")),
        Err(_) => return Err(Rejected::new("qualification_receipt_custody")),
    };
    check_receipt(&raw, q)
}

/// Read the fixed dpkg status database and compare bound versions.
pub fn load_versions(q: &Value) -> Result<(), Rejected> {
    let status = crate::privfile::read_root_world_readable_bounded(Path::new(crate::paths::DPKG_STATUS), MAX_DPKG_STATUS_BYTES)
        .map_err(|_| unreadable())?;
    check_versions(q, &status)
}

#[cfg(test)]
mod tests {
    use super::*;
    const H: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn status() -> Vec<u8> {
        b"Package: pve-manager\nStatus: install ok installed\nVersion: 8.4.1\nDescription: x\n continued line\n\n\
Package: qemu-server\nStatus: install ok installed\nVersion: 8.3.12\n\n\
Package: systemd-sysv\nStatus: install ok installed\nVersion: 252.36-1~deb12u1\n\n\
Package: systemd\nStatus: hold ok installed\nVersion: 252.36-1~deb12u1\n\n\
Package: old-thing\nStatus: deinstall ok config-files\nVersion: 1.0\n"
            .to_vec()
    }
    fn qual() -> Value {
        spud_proto::strict::parse(
            format!(
                r#"{{"schema":"{SCHEMA_V2}","node":"hv2.example.test","static_source_sha256":"{H}","static_dump_sha256":"{H}","nft_sha256":"{H}","kernel_release":"6.8.12-9-pve","cleanup_abi":"spudguard.bridge-cleanup.v1","receipt":"/etc/spudguard/qualification-receipt.json","receipt_sha256":"{H}","pve_manager_version":"8.4.1","qemu_server_version":"8.3.12","systemd_version":"252.36-1~deb12u1","protected_sha256":"{H}"}}"#
            )
            .as_bytes(),
            &spud_proto::strict::Limits::MANIFEST,
        )
        .unwrap()
    }
    fn receipt_text(q: &Value, edit: impl Fn(&mut String)) -> Vec<u8> {
        let mut fields = vec![
            format!(r#""schema":"{RECEIPT_SCHEMA}""#),
            r#""result":"qualified""#.to_owned(),
            r#""qualified_at":1765000000"#.to_owned(),
            r#""reviewer":"owner-review-1""#.to_owned(),
            format!(r#""evidence_sha256":"{H}""#),
        ];
        for k in RECEIPT_BOUND.iter().chain(["protected_sha256"].iter()) {
            fields.push(format!(r#""{k}":"{}""#, q.get(k).and_then(Value::as_str).unwrap()));
        }
        let mut s = format!("{{{}}}", fields.join(","));
        edit(&mut s);
        s.into_bytes()
    }
    fn bind(q: &mut Value, raw: &[u8]) {
        let digest = spud_proto::digest::sha256_hex(raw);
        if let Value::Object(o) = q {
            o.insert("receipt_sha256".into(), Value::from(digest.as_str()));
        }
    }

    #[test]
    fn version_text_is_bounded_and_control_free() {
        for good in ["8.4.1", "252.36-1~deb12u1", "1:2.0+dfsg-3", "9"] {
            assert!(valid_version(good), "{good}");
        }
        for bad in ["", "v8", "8.4.1\n", "8.4 1", "8.4\u{0}", "8.4/1", &"9".repeat(65), "8.4.1\t"] {
            assert!(!valid_version(bad), "{bad:?}");
        }
        assert!(valid_kernel_release("6.8.12-9-pve"));
        assert!(!valid_kernel_release("6.8.12-9-pve\n") && !valid_kernel_release("") && !valid_kernel_release("a b"));
        assert!(valid_receipt_path("/etc/spudguard/qualification-receipt.json"));
        for bad in ["etc/x", "/", "/etc/../x", "/etc/./x", "/etc//x", "/etc/x/", "/etc/x y", "/etc/\u{7}x"] {
            assert!(!valid_receipt_path(bad), "{bad:?}");
        }
        assert!(check_formats(&qual()).is_ok());
    }

    #[test]
    fn installed_versions_need_exactly_one_installed_stanza() {
        let v = installed_versions(&status(), &["pve-manager", "qemu-server", "systemd"]).unwrap();
        assert_eq!(v, ["8.4.1", "8.3.12", "252.36-1~deb12u1"]);
        let code = |raw: &[u8]| installed_versions(raw, &["pve-manager"]).unwrap_err().code();
        assert_eq!(code(b""), "qualification_version_unreadable");
        assert_eq!(code(b"Package: pve-manager\nStatus: install ok half-configured\nVersion: 8.4.1\n"), "qualification_version_unreadable");
        assert_eq!(code(b"Package: pve-manager\nStatus: install ok unpacked\nVersion: 8.4.2\n"), "qualification_version_unreadable");
        let twice = b"Package: pve-manager\nStatus: install ok installed\nVersion: 8.4.1\n\nPackage: pve-manager\nStatus: install ok installed\nVersion: 8.4.1\n";
        assert_eq!(code(twice), "qualification_version_unreadable");
        assert_eq!(code(b"Package: pve-manager\nStatus: install ok installed\n"), "qualification_version_unreadable");
        assert_eq!(code(b"Package: pve-manager\nStatus: install ok installed\nVersion: 8.4.1 \n"), "qualification_version_unreadable");
        assert_eq!(code(b"Package: pve-manager\nPackage: pve-manager\nStatus: install ok installed\nVersion: 8.4.1\n"), "qualification_version_unreadable");
        // A removed package with retained config is not installed.
        assert_eq!(code(b"Package: pve-manager\nStatus: deinstall ok config-files\nVersion: 8.4.1\n"), "qualification_version_unreadable");
        // A broken (reinstreq) config-files stanza is not skipped; it refuses even
        // beside a clean installed stanza.
        let broken = b"Package: pve-manager\nStatus: deinstall reinstreq config-files\nVersion: 8.4.0\n\n\
Package: pve-manager\nStatus: install ok installed\nVersion: 8.4.1\n";
        assert_eq!(code(broken), "qualification_version_unreadable");
        assert_eq!(code(b"Package: pve-manager\nStatus: purge reinstreq not-installed\n"), "qualification_version_unreadable");
        // A clean config-files stanza beside the installed one is still skipped.
        let clean = b"Package: pve-manager\nStatus: deinstall ok config-files\nVersion: 8.4.0\n\n\
Package: pve-manager\nStatus: install ok installed\nVersion: 8.4.1\n";
        assert_eq!(installed_versions(clean, &["pve-manager"]).unwrap(), ["8.4.1"]);
    }

    #[test]
    fn version_drift_fails_closed_until_requalified() {
        let q = qual();
        assert!(check_versions(&q, &status()).is_ok());
        for (from, to) in [("Version: 8.4.1", "Version: 8.4.2"), ("Version: 8.3.12", "Version: 9.0.0"), ("hold ok installed\nVersion: 252.36-1~deb12u1", "hold ok installed\nVersion: 257.8-1~deb13u1")] {
            let s = String::from_utf8(status()).unwrap().replacen(from, to, 1);
            assert_eq!(check_versions(&q, s.as_bytes()).unwrap_err().code(), "qualification_version_mismatch", "{to}");
        }
    }

    #[test]
    fn receipt_content_is_verified_not_only_present() {
        let mut q = qual();
        let raw = receipt_text(&q, |_| {});
        bind(&mut q, &raw);
        assert!(check_receipt(&raw, &q).is_ok());
        // Forged or truncated bytes: the digest no longer matches.
        assert_eq!(check_receipt(&raw[..raw.len() - 1], &q).unwrap_err().code(), "qualification_receipt_mismatch");
        let forged = receipt_text(&q, |s| *s = s.replace("owner-review-1", "owner-review-2"));
        assert_eq!(check_receipt(&forged, &q).unwrap_err().code(), "qualification_receipt_mismatch");
        // Rebound digests: content checks still refuse.
        type Edit<'a> = &'a dyn Fn(&mut String);
        let cases: [(Edit<'_>, &str); 9] = [
            (&|s| *s = s.replace("\"8.4.1\"", "\"8.4.2\""), "qualification_receipt_mismatch"),
            (&|s| *s = s.replace("6.8.12-9-pve", "6.8.12-10-pve"), "qualification_receipt_mismatch"),
            (&|s| *s = s.replace("hv2.example.test", "hv1.example.test"), "qualification_receipt_mismatch"),
            (&|s| *s = s.replace("\"qualified\"", "\"failed\""), "qualification_receipt_invalid"),
            (&|s| *s = s.replace(RECEIPT_SCHEMA, "spudguard.bridge-qualification-receipt.v0"), "qualification_receipt_invalid"),
            (&|s| *s = s.replace("1765000000", "17"), "qualification_receipt_invalid"),
            (&|s| *s = s.replacen("{", "{\"extra\":1,", 1), "qualification_receipt_invalid"),
            (&|s| *s = s.replacen(",\"reviewer\":\"owner-review-1\"", "", 1), "qualification_receipt_invalid"),
            (&|s| *s = s.replacen("{", "{\"schema\":\"x\",", 1), "qualification_receipt_invalid"),
        ];
        for (edit, code) in cases {
            let mut q2 = qual();
            let raw = receipt_text(&q2, edit);
            bind(&mut q2, &raw);
            assert_eq!(check_receipt(&raw, &q2).unwrap_err().code(), code, "{}", String::from_utf8_lossy(&raw));
        }
        // A receipt without the optional protected inventory pin no longer matches a qualification that has one.
        let mut q3 = qual();
        let raw = receipt_text(&q3, |s| *s = s.replacen(&format!(",\"protected_sha256\":\"{H}\""), "", 1));
        bind(&mut q3, &raw);
        assert_eq!(check_receipt(&raw, &q3).unwrap_err().code(), "qualification_receipt_invalid");
    }

    #[test]
    fn receipt_custody_refuses_symlink_and_missing_files() {
        let mut q = qual();
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("receipt.json");
        std::fs::write(&real, b"{}").unwrap();
        let link = d.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        for (path, code) in [
            (d.path().join("missing.json"), "qualification_receipt_missing"),
            (link, "qualification_receipt_custody"),
            // Not root-owned in an unprivileged test run.
            (real, "qualification_receipt_custody"),
        ] {
            if let Value::Object(o) = &mut q {
                o.insert("receipt".into(), Value::from(path.to_str().unwrap()));
            }
            assert_eq!(load_receipt(&q).unwrap_err().code(), code);
        }
    }
}
