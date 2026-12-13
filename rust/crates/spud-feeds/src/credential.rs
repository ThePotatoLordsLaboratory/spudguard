//! The storage server's API credential file, read once per connection.
//!
//! **Form.** Exactly the older collector's file, so an existing one can be copied byte for byte:
//! one JSON object with exactly `endpoint`, `username`, `api_key`, `api_key_id` and `expires_at`.
//! `endpoint` must equal the configured server name, `username` is an account name
//! (`[A-Za-z_][A-Za-z0-9_.-]{0,63}`), `api_key` is 1 to 1,024 printable ASCII characters,
//! `api_key_id` a positive integer and `expires_at` an ISO 8601 time with an offset. A key at or
//! past its expiry is refused before any connection is made.
//!
//! **File.** A regular file (never followed through a symbolic link), one link, owned by this
//! account, no group or other permission bits, at most [`MAX_BYTES`]; its folder is a real
//! directory owned by this account or root and not writable by group or others. The file is
//! opened without following links and must be the same file that was checked.
//!
//! **Handling.** The key lives in a [`Secret`], which has no `Debug` or `Display` that shows it and
//! is overwritten with zeros when dropped; the bytes read from the file are overwritten as soon as
//! they are parsed. Nothing from the file is ever put in an error, a log line, the health record
//! or the state file: every refusal is one of the fixed codes in [`CODES`], and the only fact
//! reported is the whole days left until expiry.

use serde::Deserialize;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Largest credential file, in bytes.
pub const MAX_BYTES: u64 = 4096;
/// Longest API key, in characters.
pub const MAX_KEY_CHARS: usize = 1024;

/// Every refusal code this module returns.
pub const CODES: &[&str] = &[
    "credential_dir_unsafe",
    "credential_missing",
    "credential_unreadable",
    "credential_symlink",
    "credential_not_regular",
    "credential_owner",
    "credential_mode",
    "credential_hard_link",
    "credential_too_large",
    "credential_changed",
    "credential_form",
    "credential_endpoint_mismatch",
    "credential_username",
    "credential_key",
    "credential_key_id",
    "credential_expiry_invalid",
    "credential_expired",
];

/// Bytes that are overwritten with zeros when dropped and never printed.
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A checked credential.
#[derive(Debug)]
pub struct Credential {
    pub username: String,
    pub api_key: Secret,
    /// Expiry, whole seconds since the epoch (rounded down).
    pub expires_at: i64,
}

impl Credential {
    /// Whole days left until expiry at `now` (0 within the last day).
    pub fn days_left(&self, now: i64) -> i64 {
        days_left(self.expires_at, now)
    }
}

pub fn days_left(expires_at: i64, now: i64) -> i64 {
    expires_at.saturating_sub(now).max(0) / 86_400
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    endpoint: String,
    username: String,
    api_key: String,
    api_key_id: u64,
    expires_at: String,
}

fn is_username(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.first(), Some(c) if c.is_ascii_alphabetic() || *c == b'_')
        && b.len() <= 64
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c))
}

fn check_dir(path: &Path) -> Result<(), &'static str> {
    let parent = path.parent().ok_or("credential_dir_unsafe")?;
    let meta = std::fs::symlink_metadata(parent).map_err(|_| "credential_dir_unsafe")?;
    let me = spud_store::fs::current_uid();
    if !meta.is_dir() || (meta.uid() != me && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
        return Err("credential_dir_unsafe");
    }
    Ok(())
}

fn check_meta(meta: &std::fs::Metadata) -> Result<(), &'static str> {
    if meta.file_type().is_symlink() {
        return Err("credential_symlink");
    }
    if !meta.is_file() {
        return Err("credential_not_regular");
    }
    if meta.uid() != spud_store::fs::current_uid() {
        return Err("credential_owner");
    }
    if meta.mode() & 0o7077 != 0 || meta.mode() & 0o400 == 0 {
        return Err("credential_mode");
    }
    if meta.nlink() != 1 {
        return Err("credential_hard_link");
    }
    if meta.len() > MAX_BYTES {
        return Err("credential_too_large");
    }
    Ok(())
}

/// [`check_meta`], or, for a key file only, a file owned by root that only its group may also
/// read: how systemd hands a credential to a service account (`LoadCredential=`, a root-owned
/// `0400` file with an access-control entry for the account, whose mask shows as group read).
fn check_key_meta(meta: &std::fs::Metadata) -> Result<(), &'static str> {
    if meta.is_file() && !meta.file_type().is_symlink() && meta.uid() == 0 && meta.uid() != spud_store::fs::current_uid() {
        if meta.mode() & 0o7037 != 0 || meta.mode() & 0o400 == 0 {
            return Err("credential_mode");
        }
        if meta.nlink() != 1 {
            return Err("credential_hard_link");
        }
        if meta.len() > MAX_BYTES {
            return Err("credential_too_large");
        }
        return Ok(());
    }
    check_meta(meta)
}

/// Read the file's bytes after every file check. The caller must overwrite them.
fn read_checked(path: &Path) -> Result<Vec<u8>, &'static str> {
    read_checked_with(path, check_meta)
}

fn read_checked_with(path: &Path, check_meta: fn(&std::fs::Metadata) -> Result<(), &'static str>) -> Result<Vec<u8>, &'static str> {
    check_dir(path)?;
    let before = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("credential_missing"),
        Err(_) => return Err("credential_unreadable"),
    };
    check_meta(&before)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "credential_unreadable")?;
    let opened = file.metadata().map_err(|_| "credential_unreadable")?;
    check_meta(&opened)?;
    if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
        return Err("credential_changed");
    }
    let mut bytes = Vec::with_capacity(MAX_BYTES as usize + 1);
    if file.take(MAX_BYTES + 1).read_to_end(&mut bytes).is_err() {
        bytes.fill(0);
        return Err("credential_unreadable");
    }
    if bytes.len() as u64 > MAX_BYTES {
        bytes.fill(0);
        return Err("credential_too_large");
    }
    Ok(bytes)
}

/// Check the parsed members. Takes ownership so that every copy of the key is overwritten.
fn check_form(raw: Raw, endpoint: &str, now: i64) -> Result<Credential, &'static str> {
    let Raw { endpoint: file_endpoint, username, api_key, api_key_id, expires_at } = raw;
    let key = Secret(api_key.into_bytes());
    if file_endpoint != endpoint {
        return Err("credential_endpoint_mismatch");
    }
    if !is_username(&username) {
        return Err("credential_username");
    }
    let k = key.expose();
    if k.is_empty() || k.len() > MAX_KEY_CHARS || !k.iter().all(|b| (33..=126).contains(b)) {
        return Err("credential_key");
    }
    if api_key_id == 0 {
        return Err("credential_key_id");
    }
    let expiry = match spud_ingest::isotime::fromisoformat(&expires_at) {
        Some(spud_ingest::isotime::IsoDateTime::Aware(us)) => i64::try_from(us.div_euclid(1_000_000)).ok(),
        _ => None,
    }
    .ok_or("credential_expiry_invalid")?;
    if expiry <= now {
        return Err("credential_expired");
    }
    Ok(Credential { username, api_key: key, expires_at: expiry })
}

/// Read and check the credential for `endpoint` at `now` (seconds since the epoch).
pub fn load(path: &Path, endpoint: &str, now: i64) -> Result<Credential, &'static str> {
    let mut bytes = read_checked(path)?;
    let parsed: Result<Raw, _> = serde_json::from_slice(&bytes);
    bytes.fill(0);
    std::hint::black_box(&bytes);
    let raw = parsed.map_err(|_| "credential_form")?;
    check_form(raw, endpoint, now)
}

/// Shortest and longest key of [`load_key`].
pub const API_KEY_MIN: usize = 32;
pub const API_KEY_MAX: usize = 64;

/// Read a bare API key file (the network controller's, [`crate::controller`]): the same file
/// checks as [`load`] (except that a systemd credential, owned by root and readable through an
/// access-control entry, is also accepted), then the whole content, without trailing white space,
/// must be 32 to 64 of `A-Z a-z 0-9 _ -`. Every refusal is a fixed code; nothing from the file is
/// reported.
pub fn load_key(path: &Path) -> Result<Secret, &'static str> {
    let bytes = Secret(read_checked_with(path, check_key_meta)?);
    let k = bytes.expose();
    let end = k.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(0, |i| i + 1);
    let key = k.get(..end).unwrap_or_default();
    if !(API_KEY_MIN..=API_KEY_MAX).contains(&key.len())
        || !key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err("credential_key");
    }
    Ok(Secret(key.to_vec()))
}

/// Like [`load`], for `--check`: returns only the whole days left. If the file parses but the key
/// has expired, the error is `credential_expired`.
pub fn check(path: &Path, endpoint: &str, now: i64) -> Result<i64, &'static str> {
    load(path, endpoint, now).map(|c| c.days_left(now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const FAKE_KEY: &str = "FAKE-TEST-KEY-not-a-real-credential-0001";

    fn body(endpoint: &str, expires: &str) -> String {
        format!(
            r#"{{"endpoint":"{endpoint}","username":"audit-reader","api_key":"{FAKE_KEY}","api_key_id":7,"expires_at":"{expires}"}}"#
        )
    }

    fn setup(text: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("store-a.json");
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        (dir, path)
    }

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn the_older_form_is_accepted_and_days_counted() {
        let (_d, path) = setup(&body("store-a", "2027-02-15T08:00:00+00:00"));
        let c = load(&path, "store-a", NOW).unwrap();
        assert_eq!(c.username, "audit-reader");
        assert_eq!(c.api_key.expose(), FAKE_KEY.as_bytes());
        assert_eq!(c.expires_at, 1_802_678_400);
        assert_eq!(c.days_left(NOW), 31);
        assert_eq!(check(&path, "store-a", NOW), Ok(31));
        assert!(!format!("{c:?}").contains(FAKE_KEY), "Debug never shows the key");
        // An offset other than UTC and fractional seconds are accepted.
        let (_d, path) = setup(&body("store-a", "2027-02-15T09:00:00.5+01:00"));
        assert_eq!(load(&path, "store-a", NOW).unwrap().expires_at, 1_802_678_400);
    }

    #[test]
    fn wrong_members_and_values_are_refused_with_fixed_codes() {
        let good = body("store-a", "2027-02-15T08:00:00+00:00");
        let cases = [
            (good.replace("\"api_key_id\":7,", ""), "credential_form"),
            (good.replace("}", ",\"extra\":1}"), "credential_form"),
            (good.replace("\"api_key_id\":7", "\"api_key_id\":7.0"), "credential_form"),
            (good.replace("\"api_key_id\":7", "\"api_key_id\":true"), "credential_form"),
            (good.replace("\"api_key_id\":7", "\"api_key_id\":-1"), "credential_form"),
            (good.replace("\"api_key_id\":7", "\"api_key_id\":0"), "credential_key_id"),
            (format!("{good}x"), "credential_form"),
            ("[]".to_owned(), "credential_form"),
            (good.replace("\"endpoint\":\"store-a\"", "\"endpoint\":\"store-a\",\"endpoint\":\"store-a\""), "credential_form"),
            (good.replace("store-a", "store-b"), "credential_endpoint_mismatch"),
            (good.replace("audit-reader", "1audit"), "credential_username"),
            (good.replace("audit-reader", ""), "credential_username"),
            (good.replace(FAKE_KEY, ""), "credential_key"),
            (good.replace(FAKE_KEY, "has space"), "credential_key"),
            (good.replace(FAKE_KEY, &"k".repeat(1025)), "credential_key"),
            (good.replace("+00:00", ""), "credential_expiry_invalid"),
            (good.replace("2027-02-15T08:00:00+00:00", "soon"), "credential_expiry_invalid"),
            (body("store-a", "2027-01-15T08:00:00+00:00"), "credential_expired"),
        ];
        for (text, code) in cases {
            let (_d, path) = setup(&text);
            let err = load(&path, "store-a", NOW).unwrap_err();
            assert_eq!(err, code, "{text}");
            assert!(CODES.contains(&err));
        }
        // Exactly at expiry is expired.
        let (_d, path) = setup(&body("store-a", "2027-02-15T08:00:00+00:00"));
        assert_eq!(load(&path, "store-a", 1_802_678_400).unwrap_err(), "credential_expired");
    }

    #[test]
    fn unsafe_files_are_refused() {
        let good = body("store-a", "2027-02-15T08:00:00+00:00");
        for (mode, code) in [(0o640, "credential_mode"), (0o604, "credential_mode"), (0o200, "credential_mode"), (0o4600, "credential_mode")] {
            let (_d, path) = setup(&good);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(load(&path, "store-a", NOW).unwrap_err(), code, "{mode:o}");
        }
        let (d, path) = setup(&good);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(load(&path, "store-a", NOW).is_ok(), "0400 is owner-only");
        let link = d.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(load(&link, "store-a", NOW).unwrap_err(), "credential_symlink");
        let hard = d.path().join("hard.json");
        std::fs::hard_link(&path, &hard).unwrap();
        assert_eq!(load(&path, "store-a", NOW).unwrap_err(), "credential_hard_link");
        std::fs::remove_file(&hard).unwrap();
        assert_eq!(load(&d.path().join("absent.json"), "store-a", NOW).unwrap_err(), "credential_missing");
        let sub = d.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(load(&sub, "store-a", NOW).unwrap_err(), "credential_not_regular");
        let (_d2, big) = setup(&format!("{good}{}", " ".repeat(4096)));
        assert_eq!(load(&big, "store-a", NOW).unwrap_err(), "credential_too_large");
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(load(&path, "store-a", NOW).unwrap_err(), "credential_dir_unsafe");
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(load(&path, "store-a", NOW).is_ok(), "a folder others can read but not write is accepted");
    }

    #[test]
    fn a_file_owned_by_another_account_is_refused_before_it_is_opened() {
        if spud_store::fs::current_uid() == 0 {
            return;
        }
        // A file owned by root in a folder owned by root and not writable by others; never opened.
        let Some(path) = ["/etc/passwd", "/etc/group"].iter().map(Path::new).find(|p| {
            std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.uid() == 0)
        }) else {
            return;
        };
        assert_eq!(load(path, "store-a", NOW).unwrap_err(), "credential_owner");
    }

    #[test]
    fn days_left_rounds_down_and_never_goes_negative() {
        assert_eq!(days_left(NOW + 86_400 * 3 - 1, NOW), 2);
        assert_eq!(days_left(NOW + 10, NOW), 0);
        assert_eq!(days_left(NOW - 10, NOW), 0);
    }

    #[test]
    fn bare_keys_are_checked() {
        let good = "FAKE_test-key_0123456789abcdefghij";
        let (_d, path) = setup(&format!("{good}\n"));
        assert_eq!(load_key(&path).unwrap().expose(), good.as_bytes());
        for bad in ["short_key", "FAKE test key 0123456789abcdefghij", &"k".repeat(65), "FAKE_test-key_0123456789abcdefghi\u{e9}"] {
            let (_d, path) = setup(bad);
            assert_eq!(load_key(&path).unwrap_err(), "credential_key", "{bad}");
        }
        let (_d, path) = setup(good);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(load_key(&path).unwrap_err(), "credential_mode");
    }
}
