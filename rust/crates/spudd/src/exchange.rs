//! Files the gateway and the manager hand to each other when they run as two accounts.
//!
//! Each side writes only in a directory it owns and the other can only read:
//!
//! - the gateway's **export directory** (owner: the gateway, group: the manager's group,
//!   mode `2750`) holds `export.jsonl` and its rotated files, mode `0640`;
//! - the manager's **acknowledgement directory** (owner: the manager, group: the gateway's
//!   group, mode `2750`) holds `consumer-ack.json`, mode `0640`.
//!
//! The set-group-id bit makes every new file take the directory's group, so neither process
//! needs to be a member of the other's group or to change a file's group. Neither state
//! directory changes: both stay `0700` and private to their own account.
//!
//! Rules kept from the private-file helpers: lstat before open, `O_NOFOLLOW`, identity
//! re-checked after open, one link, bounded reads, new files created with `O_EXCL`, atomic
//! replace by a temporary file in the same directory, fsync, rename and directory fsync.
//! The one rule that differs is the one the arrangement needs: a reader accepts a file owned
//! by one named other account, never writable by anyone but that account.
use crate::{Error, Result};
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0;
const O_NONBLOCK: i32 = 0o4000;
const O_CLOEXEC: i32 = 0o2_000_000;

/// Mode of every file a side writes for the other.
pub const SHARED_FILE_MODE: u32 = 0o640;

fn lstat(path: &Path) -> Result<Option<Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::new("exchange_io")),
    }
}

/// A directory this account shares for reading: owned by it, a real directory, mode `0750`
/// or `2750` (group may read and enter, nobody else anything, nobody but the owner writes).
pub fn check_shared_dir(path: &Path) -> Result<Metadata> {
    let meta = lstat(path)?.ok_or(Error::new("exchange_dir_missing"))?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != spud_store::fs::current_uid()
        || !matches!(meta.mode() & 0o7777, 0o750 | 0o2750)
    {
        return Err(Error::new("exchange_dir_refused"));
    }
    Ok(meta)
}

/// True when `dir` is a private (`0700`-style) directory rather than a shared one.
pub fn is_private_dir(dir: &Path) -> Result<bool> {
    let meta = lstat(dir)?.ok_or(Error::new("exchange_dir_missing"))?;
    Ok(meta.is_dir() && !meta.file_type().is_symlink() && meta.mode() & 0o077 == 0)
}

/// A file one account wrote for another: a regular file, one link, owned by `owner`, no
/// execute bits and nothing writable except by its owner.
fn check_shared_meta(meta: &Metadata, owner: u32) -> Result<()> {
    if meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() != 1 {
        return Err(Error::new("exchange_file_refused"));
    }
    if meta.uid() != owner {
        return Err(Error::new("exchange_file_owner"));
    }
    if meta.mode() & 0o7137 != 0 {
        return Err(Error::new("exchange_file_mode"));
    }
    Ok(())
}

/// Read a file of at most `max` bytes that `owner` wrote, in a directory only `owner` (or
/// root) can write. `None` when it does not exist.
pub fn read_shared(path: &Path, max: u64, owner: u32) -> Result<Option<Vec<u8>>> {
    let parent = path.parent().ok_or(Error::new("exchange_path"))?;
    let dir = lstat(parent)?.ok_or(Error::new("exchange_dir_missing"))?;
    if dir.file_type().is_symlink() || !dir.is_dir() || !(dir.uid() == owner || dir.uid() == 0) || dir.mode() & 0o022 != 0
    {
        return Err(Error::new("exchange_dir_refused"));
    }
    let Some(before) = lstat(path)? else { return Ok(None) };
    check_shared_meta(&before, owner)?;
    if before.len() > max {
        return Err(Error::new("exchange_file_too_large"));
    }
    let file = match OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::new("exchange_io")),
    };
    let opened = file.metadata().map_err(|_| Error::new("exchange_io"))?;
    if opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err(Error::new("exchange_file_changed"));
    }
    check_shared_meta(&opened, owner)?;
    let mut out = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut out).map_err(|_| Error::new("exchange_io"))?;
    if out.len() as u64 > max {
        return Err(Error::new("exchange_file_too_large"));
    }
    Ok(Some(out))
}

/// Read a file this account wrote into its own shared directory: exactly mode `0640`.
pub fn read_own_shared(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    check_shared_dir(path.parent().ok_or(Error::new("exchange_path"))?)?;
    if let Some(meta) = lstat(path)?
        && meta.mode() & 0o7777 != SHARED_FILE_MODE
    {
        return Err(Error::new("exchange_file_mode"));
    }
    read_shared(path, max, spud_store::fs::current_uid())
}

fn temp_name(path: &Path) -> Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().and_then(|n| n.to_str()).ok_or(Error::new("exchange_path"))?;
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    Ok(path.with_file_name(format!(".{name}.tmp-{}-{n}", std::process::id())))
}

fn open_new(path: &Path, append: bool) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .append(append)
        .create_new(true)
        .mode(SHARED_FILE_MODE)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open(path)
}

/// A restrictive umask may have removed the group bit; set the mode exactly.
fn set_shared_mode(file: &File) -> std::io::Result<()> {
    file.set_permissions(std::fs::Permissions::from_mode(SHARED_FILE_MODE))
}

/// Write `bytes` durably to a new file at `tmp`, removing it again on an error. A file already
/// there is not this call's: it is refused, and left alone.
fn write_temp(tmp: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut created = false;
    let result = (|| {
        let mut file = open_new(tmp, false)?;
        created = true;
        set_shared_mode(&file)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if created && result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

/// Replace `path` in this account's shared directory atomically with a `0640` file.
/// `before_rename` runs after the temporary file is durable and before it replaces `path`
/// (tests use it to stop there).
pub fn write_shared_atomic(path: &Path, bytes: &[u8], before_rename: impl FnOnce() -> Result<()>) -> Result<()> {
    let parent = path.parent().ok_or(Error::new("exchange_path"))?;
    check_shared_dir(parent)?;
    if let Some(meta) = lstat(path)? {
        check_shared_meta(&meta, spud_store::fs::current_uid())?;
    }
    let tmp = temp_name(path)?;
    write_temp(&tmp, bytes).map_err(|_| Error::new("exchange_write"))?;
    before_rename()?;
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::new("exchange_write"));
    }
    spud_store::fs::sync_dir(parent).map_err(|_| Error::new("exchange_write"))
}

/// Open (creating with `O_EXCL` if missing) a `0640` file in this account's shared directory
/// for appending.
pub fn open_shared_append(path: &Path) -> Result<File> {
    let parent = path.parent().ok_or(Error::new("exchange_path"))?;
    check_shared_dir(parent)?;
    let before = match lstat(path)? {
        Some(meta) => {
            check_shared_meta(&meta, spud_store::fs::current_uid())?;
            if meta.mode() & 0o7777 != SHARED_FILE_MODE {
                return Err(Error::new("exchange_file_mode"));
            }
            meta
        }
        None => {
            let file = open_new(path, true).map_err(|_| Error::new("exchange_write"))?;
            set_shared_mode(&file).map_err(|_| Error::new("exchange_write"))?;
            file.sync_all().map_err(|_| Error::new("exchange_write"))?;
            drop(file);
            spud_store::fs::sync_dir(parent).map_err(|_| Error::new("exchange_write"))?;
            lstat(path)?.ok_or(Error::new("exchange_file_changed"))?
        }
    };
    let file = OpenOptions::new()
        .append(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::new("exchange_write"))?;
    let opened = file.metadata().map_err(|_| Error::new("exchange_io"))?;
    if opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err(Error::new("exchange_file_changed"));
    }
    Ok(file)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn dir(mode: u32) -> tempfile::TempDir {
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        d
    }

    #[test]
    fn shared_files_are_written_atomically_and_read_back_with_their_checks() {
        let d = dir(0o2750);
        let path = d.path().join("consumer-ack.json");
        assert_eq!(read_own_shared(&path, 64).unwrap(), None);
        write_shared_atomic(&path, b"one", || Ok(())).unwrap();
        write_shared_atomic(&path, b"two", || Ok(())).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o640);
        assert_eq!(read_own_shared(&path, 64).unwrap().unwrap(), b"two");
        assert_eq!(read_shared(&path, 64, spud_store::fs::current_uid()).unwrap().unwrap(), b"two");
        assert_eq!(read_shared(&path, 2, spud_store::fs::current_uid()).unwrap_err().code(), "exchange_file_too_large");
        assert_eq!(
            read_shared(&path, 64, spud_store::fs::current_uid().wrapping_add(1)).unwrap_err().code(),
            "exchange_dir_refused"
        );
        // Interrupted before the rename: the old file is untouched.
        assert!(write_shared_atomic(&path, b"three", || Err(Error::new("stop"))).is_err());
        assert_eq!(read_own_shared(&path, 64).unwrap().unwrap(), b"two");
        // Writable by the group: refused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(read_shared(&path, 64, spud_store::fs::current_uid()).unwrap_err().code(), "exchange_file_mode");
        // A symbolic link is never followed.
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_shared(&link, 64, spud_store::fs::current_uid()).is_err());
    }

    #[test]
    fn a_temporary_file_that_was_already_there_is_refused_and_kept() {
        let d = dir(0o2750);
        let tmp = d.path().join("taken");
        std::fs::write(&tmp, b"retained").unwrap();
        assert_eq!(write_temp(&tmp, b"new").unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&tmp).unwrap(), b"retained");
        let fresh = d.path().join("fresh");
        write_temp(&fresh, b"new").unwrap();
        assert_eq!(read_own_shared(&fresh, 64).unwrap().unwrap(), b"new");
    }

    #[test]
    fn only_owner_written_directories_are_accepted() {
        for mode in [0o700, 0o770, 0o755, 0o2770] {
            let d = dir(mode);
            assert_eq!(check_shared_dir(d.path()).unwrap_err().code(), "exchange_dir_refused", "{mode:o}");
        }
        let d = dir(0o750);
        let path = d.path().join("export.jsonl");
        let mut f = open_shared_append(&path).unwrap();
        f.write_all(b"x\n").unwrap();
        drop(f);
        assert_eq!(read_own_shared(&path, 64).unwrap().unwrap(), b"x\n");
        let writable = dir(0o770);
        let other = writable.path().join("f");
        std::fs::write(&other, b"x").unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(read_shared(&other, 64, spud_store::fs::current_uid()).unwrap_err().code(), "exchange_dir_refused");
    }
}
