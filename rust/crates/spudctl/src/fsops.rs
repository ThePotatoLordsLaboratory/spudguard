//! Filesystem effects used by [`crate::runner::SystemRunner`] (and by the test
//! runner on temp directories). Release trees and unit drop-ins are not
//! SpudGuard state files. Their descriptors use spud-store lifetime leases,
//! `O_EXCL`/`O_NOFOLLOW`, identity checks and fsync so they cannot overlap a
//! SQLite main/companion inode or a reserved name.

use crate::error::{Result, ensure, rej};
use crate::inventory::{FileEntry, Inventory, is_valid_rel_path};
use crate::runner::UnitName;
use nix::libc;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Mode of staged directories.
pub const STAGED_DIR_MODE: u32 = 0o755;

/// Mode of a staged file: `0755` if executable, else `0644`. Never group/world
/// writable, never setuid/setgid.
pub fn staged_file_mode(entry: &FileEntry) -> u32 {
    if entry.exec { 0o755 } else { 0o644 }
}

fn sync_dir(path: &Path) -> Result<()> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    dir.sync_all()?;
    Ok(())
}

/// Target of a symlink; `None` if nothing exists at `link`. Anything other than a
/// symlink is refused (`current_not_symlink`).
pub fn read_link(link: &Path) -> Result<Option<PathBuf>> {
    match fs::symlink_metadata(link) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(m) if !m.file_type().is_symlink() => Err(rej("current_not_symlink")),
        Ok(_) => Ok(Some(fs::read_link(link)?)),
    }
}

/// Atomically point `link` at `target`: create a temporary symlink beside it, then
/// `rename(2)` it over `link`, then fsync the directory. `link` must be a symlink
/// or absent; the target must be an absolute path to an existing real directory.
pub fn swap_symlink(link: &Path, target: &Path) -> Result<()> {
    ensure(link.is_absolute() && target.is_absolute(), "symlink_path")?;
    let tmeta = fs::symlink_metadata(target).map_err(|_| rej("release_missing"))?;
    ensure(tmeta.is_dir() && !tmeta.file_type().is_symlink(), "release_not_directory")?;
    read_link(link)?; // refuses a real file/directory at `link`
    let parent = link.parent().ok_or_else(|| rej("symlink_path"))?;
    let name = link.file_name().ok_or_else(|| rej("symlink_path"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(".spudctl-new");
    let tmp = parent.join(tmp_name);
    match fs::symlink_metadata(&tmp) {
        Ok(m) if m.file_type().is_symlink() => fs::remove_file(&tmp)?, // stale from an interrupted swap
        Ok(_) => return Err(rej("symlink_temp_occupied")),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    std::os::unix::fs::symlink(target, &tmp)?;
    if let Err(e) = fs::rename(&tmp, link) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    sync_dir(parent)?;
    ensure(read_link(link)?.as_deref() == Some(target), "symlink_swap_unverified")
}

fn mkdir_exact(path: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(STAGED_DIR_MODE).create(path) {
        Ok(()) => {
            fs::set_permissions(path, fs::Permissions::from_mode(STAGED_DIR_MODE))?;
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let m = fs::symlink_metadata(path)?;
            ensure(m.is_dir() && !m.file_type().is_symlink(), "stage_path_conflict")
        }
        Err(e) => Err(e.into()),
    }
}

/// Copy every inventoried file from `src` into the new directory `dest`
/// (which must not exist; its parent must be a real directory). Each source file
/// is re-hashed while copying and must match the inventory (`stage_source_changed`).
pub fn stage_tree(src: &Path, inv: &Inventory, dest: &Path) -> Result<()> {
    ensure(src.is_absolute() && dest.is_absolute(), "stage_path")?;
    let parent = dest.parent().ok_or_else(|| rej("stage_path"))?;
    let pm = fs::symlink_metadata(parent).map_err(|_| rej("releases_dir_missing"))?;
    ensure(pm.is_dir() && !pm.file_type().is_symlink(), "releases_dir_missing")?;
    match fs::DirBuilder::new().mode(STAGED_DIR_MODE).create(dest) {
        Ok(()) => fs::set_permissions(dest, fs::Permissions::from_mode(STAGED_DIR_MODE))?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(rej("release_exists")),
        Err(e) => return Err(e.into()),
    }
    let mut dirs: Vec<PathBuf> = vec![dest.to_path_buf()];
    for (rel, entry) in &inv.files {
        ensure(is_valid_rel_path(rel), "inventory_path_invalid")?;
        let target = dest.join(rel);
        // Create intermediate directories one component at a time.
        let mut cur = dest.to_path_buf();
        let comps: Vec<&str> = rel.split('/').collect();
        for comp in comps.iter().take(comps.len().saturating_sub(1)) {
            cur.push(comp);
            mkdir_exact(&cur)?;
            if !dirs.contains(&cur) {
                dirs.push(cur.clone());
            }
        }
        copy_verified(&src.join(rel), &target, entry)?;
    }
    for d in dirs.iter().rev() {
        sync_dir(d)?;
    }
    sync_dir(parent)
}

fn copy_verified(from: &Path, to: &Path, entry: &FileEntry) -> Result<()> {
    let before = fs::symlink_metadata(from).map_err(|_| rej("stage_source_changed"))?;
    ensure(before.is_file() && !before.file_type().is_symlink(), "stage_source_changed")?;
    ensure(before.len() == entry.size, "stage_source_changed")?;
    ensure(before.nlink() == 1, "stage_source_changed")?;
    let input = spud_store::fs::open_regular_reader(from)?;
    let opened = input.metadata()?;
    ensure(opened.dev() == before.dev() && opened.ino() == before.ino(), "stage_source_changed")?;
    let mut out = spud_store::fs::create_new_leased(to).map_err(|e| match e {
        spud_store::StoreError::Io(e) if e.kind() == ErrorKind::AlreadyExists => rej("stage_path_conflict"),
        e => e.into(),
    })?;
    #[cfg(test)]
    tests::pause();
    let mut hasher = Sha256::new();
    let mut copied: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    let mut reader = input.take(entry.size.saturating_add(1));
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).ok_or_else(|| rej("io_error"))?;
        hasher.update(chunk);
        out.write_all(chunk)?;
        copied = copied.saturating_add(n as u64);
    }
    let digest = hex::encode(hasher.finalize());
    ensure(copied == entry.size && digest == entry.sha256.as_str(), "stage_source_changed")?;
    out.set_permissions(fs::Permissions::from_mode(staged_file_mode(entry)))?;
    out.sync_all()?;
    Ok(())
}

fn dropin_path(root: &Path, unit: &UnitName, name: &str) -> Result<(PathBuf, PathBuf)> {
    ensure(
        !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "dropin_name",
    )?;
    let dir = root.join(format!("{}.d", unit.as_str()));
    let file = dir.join(format!("{name}.conf"));
    Ok((dir, file))
}

/// Create a runtime drop-in (`0644`, refusing to overwrite an existing one, as
/// `promote_backend.py` asserted `not override.exists()`).
pub fn put_dropin(root: &Path, unit: &UnitName, name: &str, body: &str) -> Result<()> {
    let (dir, file) = dropin_path(root, unit, name)?;
    ensure(body.len() <= 4096 && !body.contains('\0'), "dropin_body")?;
    match fs::DirBuilder::new().mode(0o755).recursive(true).create(&dir) {
        Ok(()) => {}
        Err(e) => return Err(e.into()),
    }
    let dm = fs::symlink_metadata(&dir)?;
    ensure(dm.is_dir() && !dm.file_type().is_symlink(), "dropin_dir")?;
    let mut f = spud_store::fs::create_new_leased(&file).map_err(|e| match e {
        spud_store::StoreError::Io(e) if e.kind() == ErrorKind::AlreadyExists => rej("dropin_exists"),
        e => e.into(),
    })?;
    f.write_all(body.as_bytes())?;
    f.set_permissions(fs::Permissions::from_mode(0o644))?;
    f.sync_all()?;
    sync_dir(&dir)
}

/// Remove a runtime drop-in (absent is fine; a non-file is refused).
pub fn remove_dropin(root: &Path, unit: &UnitName, name: &str) -> Result<()> {
    let (dir, file) = dropin_path(root, unit, name)?;
    match fs::symlink_metadata(&file) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(m) if !m.is_file() => Err(rej("dropin_not_file")),
        Ok(_) => {
            fs::remove_file(&file)?;
            sync_dir(&dir)
        }
    }
}

#[cfg(test)]
mod tests {
    mod lifetime_probe {
        include!("../../spud-store/tests/support/consumer_lifetimes.rs");
    }

    use super::*;
    use crate::inventory::{InventoryLimits, inventory};

    fn private_dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    thread_local! {
        static PAUSE: std::cell::RefCell<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>> = const { std::cell::RefCell::new(None) };
    }
    pub(super) fn pause() {
        PAUSE.with(|p| {
            if let Some((ready, close)) = p.borrow_mut().take() {
                ready.send(()).unwrap();
                close.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
            }
        });
    }

    #[test]
    fn verified_copy_reserves_input_and_output_until_close() {
        for output in [false, true] {
            let d = private_dir();
            let source = d.path().join("input.sqlite");
            lifetime_probe::initialize(&source);
            let dest = d.path().join("output.sqlite");
            let entry = FileEntry {
                sha256: spud_proto::digest::sha256_hex(&fs::read(&source).unwrap()),
                size: fs::metadata(&source).unwrap().len(),
                exec: false,
            };
            let path = if output { dest.clone() } else { source.clone() };
            lifetime_probe::boundary(&path, move |ready, close| {
                PAUSE.with(|p| *p.borrow_mut() = Some((ready, close)));
                copy_verified(&source, &dest, &entry).unwrap();
            });
        }
    }
    #[test]
    fn swap_symlink_is_atomic_and_refuses_real_directories() {
        let d = private_dir();
        let a = d.path().join("a");
        let b = d.path().join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        let link = d.path().join("current");
        assert_eq!(read_link(&link).unwrap(), None);
        swap_symlink(&link, &a).unwrap();
        assert_eq!(read_link(&link).unwrap(), Some(a.clone()));
        swap_symlink(&link, &b).unwrap();
        assert_eq!(read_link(&link).unwrap(), Some(b.clone()));
        // A stale temporary symlink from an interrupted swap is replaced.
        std::os::unix::fs::symlink(&a, d.path().join(".current.spudctl-new")).unwrap();
        swap_symlink(&link, &a).unwrap();
        assert_eq!(read_link(&link).unwrap(), Some(a.clone()));
        // A real directory at the link path is never replaced.
        let real = d.path().join("realdir");
        fs::create_dir(&real).unwrap();
        assert_eq!(swap_symlink(&real, &a).unwrap_err().code(), "current_not_symlink");
        // Missing or non-directory targets are refused.
        assert_eq!(swap_symlink(&link, &d.path().join("nope")).unwrap_err().code(), "release_missing");
    }

    #[test]
    fn stage_tree_copies_verifies_and_normalises_modes() {
        let d = private_dir();
        let src = d.path().join("src");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::write(src.join("bin/sg-a"), b"#!binary").unwrap();
        fs::set_permissions(src.join("bin/sg-a"), fs::Permissions::from_mode(0o775)).unwrap();
        fs::write(src.join("README"), b"hello").unwrap();
        fs::set_permissions(src.join("README"), fs::Permissions::from_mode(0o664)).unwrap();
        let inv = inventory(&src, &InventoryLimits::default_for(false)).unwrap();
        let rel = d.path().join("releases");
        fs::create_dir(&rel).unwrap();
        let dest = rel.join(inv.digest().as_str());
        stage_tree(&src, &inv, &dest).unwrap();
        let staged = inventory(&dest, &InventoryLimits::default_for(true)).unwrap();
        assert_eq!(staged.digest(), inv.digest());
        let m = fs::metadata(dest.join("bin/sg-a")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m, 0o755);
        let m = fs::metadata(dest.join("README")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m, 0o644);
        // Never overwrite an existing release.
        assert_eq!(stage_tree(&src, &inv, &dest).unwrap_err().code(), "release_exists");
    }

    #[test]
    fn stage_tree_detects_source_change_after_inventory() {
        let d = private_dir();
        let src = d.path().join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("f"), b"one").unwrap();
        let inv = inventory(&src, &InventoryLimits::default_for(false)).unwrap();
        fs::write(src.join("f"), b"two").unwrap();
        let dest = d.path().join("dest");
        assert_eq!(stage_tree(&src, &inv, &dest).unwrap_err().code(), "stage_source_changed");
    }

    #[test]
    fn dropins_refuse_overwrite_and_remove_cleanly() {
        let d = private_dir();
        let u = UnitName::parse("sg-investigate.service").unwrap();
        put_dropin(d.path(), &u, "90-spudctl-drain", "[Service]\nSendSIGKILL=no\n").unwrap();
        assert_eq!(put_dropin(d.path(), &u, "90-spudctl-drain", "x").unwrap_err().code(), "dropin_exists");
        let p = d.path().join("sg-investigate.service.d/90-spudctl-drain.conf");
        assert_eq!(fs::read_to_string(&p).unwrap(), "[Service]\nSendSIGKILL=no\n");
        remove_dropin(d.path(), &u, "90-spudctl-drain").unwrap();
        assert!(!p.exists());
        remove_dropin(d.path(), &u, "90-spudctl-drain").unwrap();
        assert_eq!(put_dropin(d.path(), &u, "../x", "x").unwrap_err().code(), "dropin_name");
    }
}
