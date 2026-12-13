//! Linux restored-tree adapter. Requires an exclusively owned, offline tree.
//! Directory descriptors pin each traversed parent; symlinks and hardlinks refused.
//! No programs are spawned, and no absolute target path is used for host I/O.
use crate::execution::{Host, Journal, Object, Result, Step};
use spud_proto::Rejected;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
// Linux ARM flag values match the recovery snapshot adapter.
const ARM: bool = cfg!(any(target_arch = "aarch64", target_arch = "arm"));
const NOFOLLOW: i32 = if ARM { 0x8000 } else { 0x20000 };
const DIRECTORY: i32 = if ARM { 0x4000 } else { 0x10000 };
const NONBLOCK: i32 = 0x800;
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| Rejected::new("confined_io"))
}
pub(crate) fn fdpath(dir: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{}", dir.as_raw_fd(), name))
}
pub(crate) fn directory(path: &Path) -> Result<File> {
    io(OpenOptions::new().read(true).custom_flags(NOFOLLOW | DIRECTORY).open(path))
}
/// How often a held lock is tried again, and the pause between tries: one second in all.
const LOCK_TRIES: u32 = 100;
const LOCK_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);
/// Take the exclusive lock on `file`, or refuse as `executor_busy`.
///
/// The lock belongs to the open file, and a child process holds a copy of every open file
/// from the moment it is forked until it starts its own program. A process that starts
/// other programs on another thread can therefore find a lock it released a moment ago
/// still held for an instant, with no second execution anywhere. So a held lock is tried
/// again for up to a second before the executor is called busy. Whoever gets the lock,
/// at once or after waiting, holds it alone: every check that follows is made under it.
fn lock_exclusive(file: &File) -> Result<()> {
    for _ in 0..LOCK_TRIES {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(fs::TryLockError::WouldBlock) => std::thread::sleep(LOCK_PAUSE),
            Err(fs::TryLockError::Error(_)) => return Err(Rejected::new("executor_busy")),
        }
    }
    file.try_lock().map_err(|_| Rejected::new("executor_busy"))
}
fn read_object(path: &Path) -> Result<Option<Object>> {
    let mut file = match OpenOptions::new().read(true).custom_flags(NOFOLLOW | NONBLOCK).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Rejected::new("confined_path_refused")),
    };
    let m = io(file.metadata())?;
    if !m.is_file() || m.nlink() != 1 || m.len() > 65536 {
        return Err(Rejected::new("confined_object_refused"));
    }
    let mut bytes = Vec::new();
    io((&mut file).take(65537).read_to_end(&mut bytes))?;
    if bytes.len() > 65536 {
        return Err(Rejected::new("confined_object_refused"));
    }
    Ok(Some(Object { device: m.dev(), inode: m.ino(), mode: m.mode(), uid: m.uid(), gid: m.gid(), bytes }))
}
pub struct Confined {
    pub(crate) root: File,
    pub(crate) state: File,
    _lock: Option<File>,
    pub(crate) read_only: bool,
    has_state: bool,
}
impl Confined {
    /// Root must be absolute, owner-only and not the running system root.
    /// All ancestors are opened without following symlinks. State is inside root.
    pub fn open(root: &Path) -> Result<Self> {
        Self::open_inner(root, false)
    }
    /// Inspect a stopped tree without creating state or a lock file. No writes allowed.
    pub fn inspect(root: &Path) -> Result<Self> {
        Self::open_inner(root, true)
    }
    fn open_inner(root: &Path, read_only: bool) -> Result<Self> {
        if !root.is_absolute() || root == Path::new("/") {
            return Err(Rejected::new("confined_root_refused"));
        }
        let mut dir = directory(Path::new("/"))?;
        for c in root.components().skip(1) {
            let std::path::Component::Normal(name) = c else {
                return Err(Rejected::new("confined_root_refused"));
            };
            dir = directory(&fdpath(&dir, name.to_str().ok_or(Rejected::new("confined_path_refused"))?))?;
        }
        let m = io(dir.metadata())?;
        if m.mode() & 0o077 != 0 {
            return Err(Rejected::new("confined_root_permissions"));
        }
        if !read_only {
            lock_exclusive(&dir)?;
        }
        let p = fdpath(&dir, ".spud-remediation");
        if read_only {
            let (state, has_state) = match fs::symlink_metadata(&p) {
                Ok(_) => (directory(&p)?, true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (io(dir.try_clone())?, false),
                Err(_) => return Err(Rejected::new("confined_io")),
            };
            if io(state.metadata())?.mode() & 0o077 != 0 {
                return Err(Rejected::new("confined_state_permissions"));
            }
            return Ok(Self { root: dir, state, _lock: None, read_only, has_state });
        }
        match fs::create_dir(&p) {
            Ok(()) => io(fs::set_permissions(&p, fs::Permissions::from_mode(0o700)))?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Rejected::new("confined_io")),
        }
        let state = directory(&p)?;
        let m = io(state.metadata())?;
        if m.mode() & 0o077 != 0 {
            return Err(Rejected::new("confined_state_permissions"));
        }
        let lock = io(OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(NOFOLLOW)
            .open(fdpath(&state, "lock")))?;
        if io(lock.metadata())?.nlink() != 1 {
            return Err(Rejected::new("confined_path_refused"));
        }
        lock_exclusive(&lock)?;
        io(dir.sync_all())?;
        Ok(Self { root: dir, state, _lock: Some(lock), read_only, has_state: true })
    }
    fn parent_for(&self, verb: crate::Verb, path: &str) -> Result<(File, String)> {
        if verb == crate::Verb::LockLocalAccount {
            if !matches!(path, "/etc/passwd" | "/etc/shadow" | "/etc/group" | "/etc/gshadow") {
                return Err(Rejected::new("account_database_path"));
            }
        } else if verb == crate::Verb::DisableUnit {
            crate::paths::check_path(
                verb,
                path,
                Some(if path.starts_with("/etc/") { "quarantine_file" } else { "mask_vendor" }),
            )?;
        } else {
            crate::paths::check_path(verb, path, None)?;
        }
        let mut parts = path.trim_start_matches('/').split('/').peekable();
        let mut dir = io(self.root.try_clone())?;
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                return Ok((dir, part.to_owned()));
            }
            dir = directory(&fdpath(&dir, part))?;
        }
        Err(Rejected::new("confined_path_refused"))
    }
    fn vault_path(&self, index: usize) -> Result<PathBuf> {
        if index >= 5 {
            return Err(Rejected::new("journal_shape"));
        }
        Ok(fdpath(&self.state, &format!("vault-{index}")))
    }
}
impl Host for Confined {
    fn unit_prepare(&mut self, b: &spud_proto::types::remediation::FileBinding) -> Result<Step> {
        crate::unit_transaction::prepare(self, b)
    }
    fn unit_change(&mut self, i: usize, s: &Step, undo: bool) -> Result<()> {
        crate::unit_transaction::change(self, i, s, undo)
    }
    fn unit_verify(&mut self, i: usize, s: &Step) -> Result<bool> {
        crate::unit_transaction::verify(self, i, s)
    }
    fn identity(&self) -> Result<(u64, u64)> {
        let m = io(self.root.metadata())?;
        Ok((m.dev(), m.ino()))
    }
    fn read(&mut self, path: &str) -> Result<Option<Object>> {
        let (dir, name) = self.parent_for(crate::Verb::RemoveFile, path)?;
        read_object(&fdpath(&dir, &name))
    }
    fn read_for(&mut self, verb: crate::Verb, path: &str) -> Result<Option<Object>> {
        let (dir, name) = self.parent_for(verb, path)?;
        read_object(&fdpath(&dir, &name))
    }
    fn artifact(&mut self, digest: &spud_proto::Sha256Hex) -> Result<Vec<u8>> {
        let dir = directory(&fdpath(&self.root, ".spud-artifacts"))?;
        let m = io(dir.metadata())?;
        let root = io(self.root.metadata())?;
        if m.uid() != root.uid() || m.mode() & 0o077 != 0 {
            return Err(Rejected::new("artifact_permissions"));
        }
        let object = read_object(&fdpath(&dir, digest.as_str()))?.ok_or(Rejected::new("artifact_missing"))?;
        if object.uid != root.uid() || object.mode & 0o077 != 0 {
            return Err(Rejected::new("artifact_permissions"));
        }
        Ok(object.bytes)
    }
    fn install(&mut self, index: usize, step: &Step) -> Result<()> {
        if self.read_only {
            return Err(Rejected::new("confined_read_only"));
        }
        if self.read_for(step.verb.unwrap_or(crate::Verb::RemoveFile), &step.path)?.is_some()
            || self.vaulted(index)?.as_ref() != Some(&step.before)
        {
            return Err(Rejected::new("precondition_changed"));
        }
        let bytes = step.after.as_ref().ok_or(Rejected::new("journal_shape"))?;
        let temp = fdpath(&self.state, &format!("replacement-{index}"));
        let mut file =
            io(OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(NOFOLLOW).open(&temp))?;
        io(file.write_all(bytes))?;
        io(std::os::unix::fs::chown(&temp, Some(step.before.uid), Some(step.before.gid)))?;
        io(file.set_permissions(fs::Permissions::from_mode(step.before.mode & 0o7777)))?;
        io(file.sync_all())?;
        let (dir, name) = self.parent_for(step.verb.unwrap_or(crate::Verb::RemoveFile), &step.path)?;
        io(fs::rename(temp, fdpath(&dir, &name)))?;
        io(dir.sync_all())?;
        io(self.state.sync_all())
    }
    fn remove_replacement(&mut self, step: &Step) -> Result<()> {
        if self.read_only {
            return Err(Rejected::new("confined_read_only"));
        }
        let current = self
            .read_for(step.verb.unwrap_or(crate::Verb::RemoveFile), &step.path)?
            .ok_or(Rejected::new("rollback_conflict"))?;
        if step.after.as_ref() != Some(&current.bytes)
            || current.mode != step.before.mode
            || current.uid != step.before.uid
            || current.gid != step.before.gid
        {
            return Err(Rejected::new("rollback_conflict"));
        }
        let (dir, name) = self.parent_for(step.verb.unwrap_or(crate::Verb::RemoveFile), &step.path)?;
        io(fs::remove_file(fdpath(&dir, &name)))?;
        io(dir.sync_all())
    }
    fn vaulted(&mut self, index: usize) -> Result<Option<Object>> {
        read_object(&self.vault_path(index)?)
    }
    fn move_to_vault(&mut self, index: usize, step: &Step) -> Result<()> {
        if self.read_only {
            return Err(Rejected::new("confined_read_only"));
        }
        if self.read_for(step.verb.unwrap_or(crate::Verb::RemoveFile), &step.path)?.as_ref() != Some(&step.before)
            || self.vaulted(index)?.is_some()
        {
            return Err(Rejected::new("precondition_changed"));
        }
        let (dir, name) = self.parent_for(step.verb.unwrap_or(crate::Verb::RemoveFile), &step.path)?;
        io(fs::rename(fdpath(&dir, &name), self.vault_path(index)?))?;
        io(dir.sync_all())?;
        io(self.state.sync_all())
    }
    fn restore(&mut self, index: usize, step: &Step) -> Result<()> {
        if self.read_only {
            return Err(Rejected::new("confined_read_only"));
        }
        if self.read_for(step.verb.unwrap_or(crate::Verb::RemoveFile), &step.path)?.is_some()
            || self.vaulted(index)?.as_ref() != Some(&step.before)
        {
            return Err(Rejected::new("rollback_conflict"));
        }
        let (dir, name) = self.parent_for(step.verb.unwrap_or(crate::Verb::RemoveFile), &step.path)?;
        io(fs::rename(self.vault_path(index)?, fdpath(&dir, &name)))?;
        io(dir.sync_all())?;
        io(self.state.sync_all())
    }
    fn load(&mut self) -> Result<Option<Journal>> {
        if !self.has_state {
            return Ok(None);
        }
        let path = fdpath(&self.state, "journal");
        let mut file = match OpenOptions::new().read(true).custom_flags(NOFOLLOW | NONBLOCK).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Rejected::new("journal_io")),
        };
        let m = io(file.metadata())?;
        if !m.is_file() || m.nlink() != 1 || m.len() > 4 * 1024 * 1024 {
            return Err(Rejected::new("journal_shape"));
        }
        let mut bytes = Vec::new();
        io((&mut file).take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes))?;
        let j: Journal = spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::IMPORT)
            .map_err(|_| Rejected::new("journal_shape"))?;
        if j.steps.len() > 5
            || j.steps.iter().any(|s| s.before.bytes.len() > 65536 || s.after.as_ref().is_some_and(|a| a.len() > 65536))
        {
            return Err(Rejected::new("journal_shape"));
        }
        Ok(Some(j))
    }
    fn save(&mut self, j: &Journal) -> Result<()> {
        if self.read_only {
            return Err(Rejected::new("confined_read_only"));
        }
        let bytes = spud_proto::canonical::to_vec_serialize(j).map_err(|_| Rejected::new("journal_encoding"))?;
        let next = fdpath(&self.state, "next");
        // A stale temporary file is unlinked only under the exclusive state lock.
        match fs::remove_file(&next) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Rejected::new("journal_io")),
        }
        let mut file =
            io(OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(NOFOLLOW).open(&next))?;
        io(file.write_all(&bytes))?;
        io(file.sync_all())?;
        io(fs::rename(next, fdpath(&self.state, "journal")))?;
        io(self.state.sync_all())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::{self, Phase};
    fn tree() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }
    #[test]
    fn a_lock_held_for_an_instant_is_waited_for_and_a_lock_that_stays_held_is_busy() {
        let root = tree();
        // Another open file of the same root holds the lock, as a second executor would, or as
        // a child process does between being forked and starting its own program.
        let other = directory(root.path()).unwrap();
        other.lock().unwrap();
        let began = std::time::Instant::now();
        assert_eq!(Confined::open(root.path()).err().map(|e| e.code()), Some("executor_busy"));
        assert!(began.elapsed() >= LOCK_PAUSE * (LOCK_TRIES - 10), "the held lock was tried again for about a second");
        // Released a moment later: the next open waits for it and is not refused.
        let release = std::thread::spawn(move || {
            std::thread::sleep(LOCK_PAUSE * 8);
            drop(other);
        });
        let held = Confined::open(root.path()).unwrap();
        release.join().unwrap();
        // Whoever holds it holds it alone.
        assert_eq!(Confined::open(root.path()).err().map(|e| e.code()), Some("executor_busy"));
        drop(held);
        assert!(Confined::open(root.path()).is_ok());
    }
    #[test]
    fn inspection_creates_no_state_and_refuses_writes() {
        let root = tree();
        let mut host = Confined::inspect(root.path()).unwrap();
        assert!(host.load().unwrap().is_none());
        let (root_device, root_inode) = host.identity().unwrap();
        let j = Journal {
            proposal: spud_proto::Sha256Hex::zero(),
            root_device,
            root_inode,
            steps: vec![],
            phase: Phase::Prepared,
            cursor: 0,
        };
        assert_eq!(host.save(&j).unwrap_err().code(), "confined_read_only");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }
    #[test]
    fn tree_apply_verify_restart_inverse_preserves_inode_and_evidence() {
        let root = tree();
        fs::create_dir_all(root.path().join("etc/cron.d")).unwrap();
        fs::write(root.path().join("etc/cron.d/fixture"), b"inert fixture").unwrap();
        let mut host = Confined::open(root.path()).unwrap();
        let step = Step {
            unit: None,
            path: "/etc/cron.d/fixture".into(),
            before: host.read("/etc/cron.d/fixture").unwrap().unwrap(),
            after: None,
            verb: None,
        };
        let (root_device, root_inode) = host.identity().unwrap();
        let j = Journal {
            proposal: spud_proto::Sha256Hex::zero(),
            root_device,
            root_inode,
            steps: vec![step.clone()],
            phase: Phase::Prepared,
            cursor: 0,
        };
        host.save(&j).unwrap();
        host.move_to_vault(0, &step).unwrap();
        assert!(host.read(&step.path).unwrap().is_none());
        assert_eq!(host.vaulted(0).unwrap(), Some(step.before.clone()));
        assert_eq!(host.load().unwrap().unwrap().steps[0].before, step.before);
        drop(host);
        let mut host = Confined::open(root.path()).unwrap();
        execution::rollback(&mut host).unwrap();
        execution::rollback(&mut host).unwrap();
        assert_eq!(host.read(&step.path).unwrap(), Some(step.before));
    }
    #[test]
    fn symlinks_hardlinks_traversal_system_root_and_lock_refused() {
        let root = tree();
        let outside = tree();
        fs::write(outside.path().join("sentinel"), b"untouched").unwrap();
        fs::create_dir(root.path().join("etc")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("etc/cron.d")).unwrap();
        let mut host = Confined::open(root.path()).unwrap();
        assert!(host.read("/etc/cron.d/sentinel").is_err());
        assert!(host.read("/etc/cron.d/../sentinel").is_err());
        assert!(Confined::open(root.path()).is_err());
        assert!(Confined::open(Path::new("/")).is_err());
        fs::create_dir(root.path().join("tmp")).unwrap();
        fs::hard_link(outside.path().join("sentinel"), root.path().join("tmp/link")).unwrap();
        assert!(host.read("/tmp/link").is_err());
        std::os::unix::fs::symlink(outside.path().join("sentinel"), root.path().join("tmp/symlink")).unwrap();
        assert!(host.read("/tmp/symlink").is_err());
        assert_eq!(fs::read(outside.path().join("sentinel")).unwrap(), b"untouched");
    }
}
