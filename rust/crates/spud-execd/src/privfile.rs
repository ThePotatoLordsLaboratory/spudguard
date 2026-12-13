//! Owner-only bounded non-database files. All parent components reject symlinks.
//! State directory custody must be established by the service sandbox.
use crate::ExecError;
use nix::libc::{O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK};
use spud_proto::{Rejected, Sha256Hex};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path},
};
fn err(code: &'static str) -> ExecError {
    Rejected::new(code).into()
}
fn parents(path: &Path) -> Result<(), ExecError> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(err("unsafe_path"));
    }
    let mut at = std::path::PathBuf::new();
    for c in path.parent().ok_or_else(|| err("unsafe_path"))?.components() {
        at.push(c);
        let m = fs::symlink_metadata(&at).map_err(|e| ExecError::io("parent_read", e))?;
        if !m.is_dir()
            || m.file_type().is_symlink()
            || (m.uid() != 0 && !crate::service_identity::owner_allowed(m.uid()) && !crate::dispatch::test_namespace())
            || m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0
        {
            return Err(err("unsafe_parent"));
        }
    }
    let name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| err("unsafe_path"))?;
    if [".db", ".sqlite", ".sqlite3", "-wal", "-shm", "-journal"].iter().any(|s| name.ends_with(s)) {
        return Err(err("database_path_refused"));
    }
    Ok(())
}
/// Open for reading, never through a symlink. The caller judges what was opened.
pub(crate) fn open_nofollow(path: &Path) -> Result<File, ExecError> {
    parents(path)?;
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        .open(path)
        .map_err(|e| ExecError::io("file_read", e))
}
fn read(path: &Path, max: usize, private: bool) -> Result<Vec<u8>, ExecError> {
    read_owned(path, max, private, false)
}
fn read_owned(path: &Path, max: usize, private: bool, root_only: bool) -> Result<Vec<u8>, ExecError> {
    let file = open_nofollow(path)?;
    let m = file.metadata().map_err(|e| ExecError::io("file_stat", e))?;
    if !m.is_file()
        || m.nlink() != 1
        || (private && (m.mode() & 0o077 != 0 || !crate::service_identity::owner_allowed(m.uid()) && m.uid() != 0))
        || (m.uid() != 0 && !crate::service_identity::owner_allowed(m.uid()) && !crate::dispatch::test_namespace())
        || m.mode() & 0o022 != 0
        || (root_only && !root_owned(m.uid()))
    {
        return Err(err("unsafe_file"));
    }
    if m.len() > max as u64 {
        return Err(err("file_capacity"));
    }
    let mut raw = Vec::new();
    file.take(max.saturating_add(1) as u64).read_to_end(&mut raw).map_err(|e| ExecError::io("file_read", e))?;
    if raw.len() > max {
        return Err(err("file_capacity"));
    }
    Ok(raw)
}
pub fn read_world_readable_bounded(path: &Path, max: usize) -> Result<Vec<u8>, ExecError> {
    read(path, max, false)
}
/// As [`read_world_readable_bounded`], and the file itself must be owned by
/// root (defense in depth for platform databases such as dpkg status, which the
/// service account must never be able to have written). No test-namespace exception.
pub fn read_root_world_readable_bounded(path: &Path, max: usize) -> Result<Vec<u8>, ExecError> {
    read_owned(path, max, false, true)
}
/// Checked on the opened descriptor's metadata, not a second path lookup.
fn root_owned(uid: u32) -> bool {
    uid == 0
}
pub fn read_private_file_bounded(path: &Path, max: usize) -> Result<Vec<u8>, ExecError> {
    read(path, max, true)
}
pub fn read_trusted_config(path: &Path, max: usize) -> Result<(Vec<u8>, Sha256Hex), ExecError> {
    let raw = read(path, max, false)?;
    let d = spud_proto::digest::sha256_hex(&raw);
    Ok((raw, d))
}
pub fn create_private_file_excl(path: &Path, bytes: &[u8]) -> Result<(), ExecError> {
    parents(path)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open(path)
        .map_err(|e| ExecError::io("state_create", e))?;
    crate::service_identity::inherit(&f, path.parent().ok_or_else(|| err("unsafe_path"))?)?;
    #[cfg(debug_assertions)]
    crate::failure::file(path, "created");
    f.write_all(bytes).map_err(|e| ExecError::io("state_sync", e))?;
    #[cfg(debug_assertions)]
    crate::failure::file(path, "written");
    f.sync_all().map_err(|e| ExecError::io("state_sync", e))?;
    #[cfg(debug_assertions)]
    crate::failure::file(path, "file-fsync");
    sync_parent(path)?;
    #[cfg(debug_assertions)]
    crate::failure::file(path, "directory-fsync");
    Ok(())
}
pub fn sync_parent(path: &Path) -> Result<(), ExecError> {
    File::open(path.parent().ok_or_else(|| err("unsafe_path"))?)
        .and_then(|f| f.sync_all())
        .map_err(|e| ExecError::io("directory_sync", e))
}

#[cfg(test)]
mod root_owned_tests {
    use super::*;
    #[test]
    fn platform_database_reads_require_a_root_owned_file() {
        assert!(root_owned(0));
        assert!(!root_owned(1000));
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("status");
        std::fs::write(&path, b"Package: x\n").unwrap();
        if nix::unistd::geteuid().is_root() {
            // A root test runner owns the file; the uid rule itself is covered above.
            assert!(read_root_world_readable_bounded(&path, 64).is_ok());
            return;
        }
        // Owned by the (non-root) test runner: the plain reader accepts it, the
        // root-only reader refuses.
        assert_eq!(read_world_readable_bounded(&path, 64).unwrap(), b"Package: x\n");
        assert!(read_root_world_readable_bounded(&path, 64).is_err());
    }
}
