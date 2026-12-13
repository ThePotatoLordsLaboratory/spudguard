//! Bounded, no-follow snapshot readers (Python `ui_api.private_read`,
//! `read_unifi_snapshot`, `provider_connections.public_view`'s reader).
//!
//! All opens go through `spud_store::fs` (O_NOFOLLOW, identity re-check,
//! refusal of live database inodes). These helpers add the exact Python
//! ownership and mode rules and return the file's mtime, which the health
//! views use as the write time.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use spud_store::StoreError;
use spud_store::fs::{self as sfs, ModeRule};

/// Why a snapshot could not be read. Only the kind is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// File (or its directory) does not exist.
    Missing,
    /// Unsafe ownership/mode, symlink, too large, or I/O failure.
    Unreadable,
}

impl From<StoreError> for ReadError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Missing => ReadError::Missing,
            StoreError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => ReadError::Missing,
            _ => ReadError::Unreadable,
        }
    }
}

fn mtime(meta: &std::fs::Metadata) -> f64 {
    meta.mtime() as f64 + meta.mtime_nsec() as f64 / 1e9
}

fn lstat(path: &Path) -> Result<std::fs::Metadata, ReadError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(ReadError::Missing),
        Err(_) => Err(ReadError::Unreadable),
    }
}

/// Python `private_read(path, limit)`: an existing owner-only regular file in
/// an owner-only directory, at most `limit` bytes. Returns `(bytes, mtime)`.
pub fn private_read(path: &Path, limit: u64) -> Result<(Vec<u8>, f64), ReadError> {
    let parent = path.parent().ok_or(ReadError::Unreadable)?;
    sfs::check_private_dir(parent)?;
    let meta = sfs::check_private_file(path, ModeRule::OwnerOnly)?;
    if meta.len() > limit {
        return Err(ReadError::Unreadable);
    }
    let data = sfs::read_private_file_bounded(path, limit, ModeRule::OwnerOnly)?;
    Ok((data, mtime(&meta)))
}

/// Python `read_unifi_snapshot(path, owner_uid)`: the root-published,
/// group-readable snapshot. The directory must be exactly `0750` and the file
/// exactly `0640`, both owned by `owner_uid`, at most 8192 bytes.
pub fn read_unifi_snapshot(path: &Path, owner_uid: u32) -> Result<(Vec<u8>, f64), ReadError> {
    const LIMIT: u64 = 8192;
    let parent = path.parent().ok_or(ReadError::Unreadable)?;
    let pmeta = lstat(parent)?;
    if !pmeta.is_dir() || pmeta.uid() != owner_uid || pmeta.mode() & 0o7777 != 0o750 {
        return Err(ReadError::Unreadable);
    }
    let meta = lstat(path)?;
    if !meta.file_type().is_file() || meta.uid() != owner_uid || meta.mode() & 0o7777 != 0o640 || meta.len() > LIMIT {
        return Err(ReadError::Unreadable);
    }
    let (data, _) = sfs::read_trusted_config(path, LIMIT)?;
    Ok((data, mtime(&meta)))
}

/// Root- or self-owned status file that is not group/world-writable, at most
/// `limit` bytes (Python `provider_connections.public_view` reader rules).
pub fn read_status_file(path: &Path, limit: u64) -> Result<Vec<u8>, ReadError> {
    let (data, _) = sfs::read_trusted_config(path, limit)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn private_dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    #[test]
    fn private_read_rules() {
        let dir = private_dir();
        let path = dir.path().join("health.json");
        assert_eq!(private_read(&path, 100), Err(ReadError::Missing));
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (data, written) = private_read(&path, 100).unwrap();
        assert_eq!(data, b"{}");
        assert!(written > 0.0);
        assert_eq!(private_read(&path, 1), Err(ReadError::Unreadable));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(private_read(&path, 100), Err(ReadError::Unreadable));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(private_read(&link, 100), Err(ReadError::Unreadable));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(private_read(&path, 100), Err(ReadError::Unreadable));
    }

    #[test]
    fn unifi_snapshot_exact_modes() {
        let dir = private_dir();
        let uid = sfs::current_uid();
        let path = dir.path().join("unifi.json");
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        // Directory must be exactly 0750.
        assert_eq!(read_unifi_snapshot(&path, uid), Err(ReadError::Unreadable));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(read_unifi_snapshot(&path, uid).is_ok());
        assert_eq!(read_unifi_snapshot(&path, uid.wrapping_add(1)), Err(ReadError::Unreadable));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_unifi_snapshot(&path, uid), Err(ReadError::Unreadable));
    }
}
