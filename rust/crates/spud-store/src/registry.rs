//! Process-wide SQLite/raw-file exclusion for supported spud-store openers.
//!
//! A short lifecycle gate spans metadata resolution, raw descriptor close or
//! SQLite registration. Returned raw handles retain leases instead of holding
//! the gate. Database leases include companion *names*, even before SQLite
//! creates them. Registry snapshots alone never authorize subsequent raw I/O.

use crate::StoreError;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{
    Condvar, Mutex, MutexGuard,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

const CLOSE_WAIT_LIMIT: Duration = Duration::from_millis(10_000);

struct CloseBarrier {
    active: Mutex<usize>,
    done: Condvar,
    completed: AtomicU64,
}

impl CloseBarrier {
    const fn new() -> Self {
        Self { active: Mutex::new(0), done: Condvar::new(), completed: AtomicU64::new(0) }
    }

    fn epoch(&self) -> u64 {
        self.completed.load(Ordering::Acquire)
    }

    fn begin(&'static self) -> CloseGuard {
        let mut active = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *active += 1;
        CloseGuard(self)
    }

    fn wait_if_closing(&self, seen_epoch: u64, deadline: Instant) -> bool {
        let mut active = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if self.completed.load(Ordering::Acquire) != seen_epoch {
                return true;
            }
            if *active == 0 {
                return false;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (guard, timeout) =
                self.done.wait_timeout(active, remaining).unwrap_or_else(std::sync::PoisonError::into_inner);
            active = guard;
            if timeout.timed_out() {
                return self.completed.load(Ordering::Acquire) != seen_epoch;
            }
        }
    }
}

pub(crate) struct CloseGuard(&'static CloseBarrier);

impl Drop for CloseGuard {
    fn drop(&mut self) {
        let mut active = self.0.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *active = active.saturating_sub(1);
        self.0.completed.fetch_add(1, Ordering::Release);
        self.0.done.notify_all();
    }
}

static DB_CLOSING: CloseBarrier = CloseBarrier::new();
static RAW_CLOSING: CloseBarrier = CloseBarrier::new();

pub(crate) fn closing_db() -> CloseGuard {
    DB_CLOSING.begin()
}

pub(crate) fn closing_raw() -> CloseGuard {
    RAW_CLOSING.begin()
}

/// `(st_dev, st_ino)`.
pub type Inode = (u64, u64);

// Directory identity handles relative paths and symlinked ancestors without
// opening the file itself. Same-UID hostile rename/replacement is out of scope.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Name(Inode, OsString);

fn name(path: &Path) -> Result<Name, StoreError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let meta = std::fs::metadata(parent)?;
    Ok(Name(crate::fs::inode_of(&meta), path.file_name().ok_or(StoreError::InvalidPath)?.to_os_string()))
}

#[derive(Default)]
struct State {
    db: BTreeMap<Inode, usize>,
    db_names: BTreeMap<Name, usize>,
    db_paths: BTreeMap<PathBuf, usize>,
    raw: BTreeMap<Inode, usize>,
    raw_names: BTreeMap<Name, usize>,
}
static STATE: Mutex<State> = Mutex::new(State {
    db: BTreeMap::new(),
    db_names: BTreeMap::new(),
    db_paths: BTreeMap::new(),
    raw: BTreeMap::new(),
    raw_names: BTreeMap::new(),
});
static LIFECYCLE: Mutex<()> = Mutex::new(());

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    // Only non-panicking bookkeeping runs under this lock; no I/O or callbacks.
    let mut guard = STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    f(&mut guard)
}

pub(crate) struct Operation {
    _guard: MutexGuard<'static, ()>,
}

pub(crate) fn operation() -> Operation {
    #[cfg(test)]
    let guard = match LIFECYCLE.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            crate::concurrency_tests::hook("gate_contended");
            LIFECYCLE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    };
    #[cfg(not(test))]
    let guard = LIFECYCLE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    Operation { _guard: guard }
}

fn remove<K: Ord>(map: &mut BTreeMap<K, usize>, key: &K) {
    if let Some(n) = map.get_mut(key) {
        *n -= 1;
        if *n == 0 {
            map.remove(key);
        }
    }
}

impl Operation {
    pub(crate) fn raw_check(&self, path: &Path, inode: Option<Inode>) -> Result<(), StoreError> {
        self.raw_check_name(name(path)?, inode)
    }

    fn raw_check_name(&self, key: Name, inode: Option<Inode>) -> Result<(), StoreError> {
        let mut deadline = None;
        loop {
            let epoch = DB_CLOSING.epoch();
            let mut conflict = false;
            // Companions may be created after SQLite registration. Resolve their
            // current identities without opening regular-file descriptors. No I/O
            // runs under STATE. The lifecycle gate prevents supported open/close
            // changes; database transactions may create companions independently.
            if let Some(i) = inode {
                let paths = with(|s| s.db_paths.keys().cloned().collect::<Vec<_>>());
                for p in paths {
                    match std::fs::symlink_metadata(p) {
                        Ok(m) if crate::fs::inode_of(&m) == i => {
                            conflict = true;
                            break;
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            if !conflict {
                conflict = with(|s| s.db_names.contains_key(&key) || inode.is_some_and(|i| s.db.contains_key(&i)));
            }
            if !conflict {
                return Ok(());
            }
            let until = *deadline.get_or_insert_with(|| Instant::now() + CLOSE_WAIT_LIMIT);
            if !DB_CLOSING.wait_if_closing(epoch, until) {
                return Err(StoreError::OpenDbInode);
            }
        }
    }

    pub(crate) fn raw_lease(&self, path: &Path, inode: Inode) -> Result<RawGuard, StoreError> {
        self.raw_lease_name(name(path)?, inode)
    }

    pub(crate) fn raw_check_at(
        &self,
        parent: Inode,
        name: &std::ffi::OsStr,
        inode: Option<Inode>,
    ) -> Result<(), StoreError> {
        self.raw_check_name(Name(parent, name.to_owned()), inode)
    }

    pub(crate) fn raw_lease_at(
        &self,
        parent: Inode,
        name: &std::ffi::OsStr,
        inode: Inode,
    ) -> Result<RawGuard, StoreError> {
        self.raw_lease_name(Name(parent, name.to_owned()), inode)
    }

    fn raw_lease_name(&self, key: Name, inode: Inode) -> Result<RawGuard, StoreError> {
        self.raw_check_name(key.clone(), Some(inode))?;
        with(|s| {
            *s.raw.entry(inode).or_default() += 1;
            *s.raw_names.entry(key.clone()).or_default() += 1;
        });
        Ok(RawGuard { inode, name: key })
    }

    pub(crate) fn database(&self, path: &crate::DbPath, inode: Inode) -> Result<InodeGuard, StoreError> {
        let mut names = vec![name(path.as_path())?];
        // `present` must not be under a raw lease now; `inodes` are refused to raw files until
        // this lease ends. SQLite takes POSIX locks on the main file and `-shm` only. A
        // `-journal` (or a `-wal` being removed) goes away while the database stays open, for
        // one when this very open rolls back a crash's journal, and its inode number is then
        // any new file's: it is refused by name and current identity instead (`paths`).
        let mut present = vec![inode];
        let mut inodes = vec![inode];
        let mut shm_inode = None;
        let mut paths = vec![path.as_path().to_owned()];
        for suffix in crate::db::COMPANION_SUFFIXES {
            let p = path.companion(suffix);
            names.push(name(&p)?);
            paths.push(p.clone());
            if let Ok(m) = std::fs::symlink_metadata(p) {
                let comp_inode = crate::fs::inode_of(&m);
                present.push(comp_inode);
                if suffix == "-shm" && comp_inode != inode {
                    inodes.push(comp_inode);
                    shm_inode = Some(comp_inode);
                }
            }
        }
        let mut deadline = None;
        loop {
            let epoch = RAW_CLOSING.epoch();
            let inserted = with(|s| {
                if names.iter().any(|n| s.raw_names.contains_key(n)) || present.iter().any(|i| s.raw.contains_key(i)) {
                    return None;
                }
                for i in &inodes {
                    *s.db.entry(*i).or_default() += 1;
                }
                for p in &paths {
                    *s.db_paths.entry(p.clone()).or_default() += 1;
                }
                for n in &names {
                    *s.db_names.entry(n.clone()).or_default() += 1;
                }
                Some(())
            });
            if inserted.is_some() {
                return Ok(InodeGuard { inode, shm_inode, inodes, names, paths });
            }
            let until = *deadline.get_or_insert_with(|| Instant::now() + CLOSE_WAIT_LIMIT);
            if !RAW_CLOSING.wait_if_closing(epoch, until) {
                return Err(StoreError::RawFileInUse);
            }
        }
    }
}

/// A snapshot: true if the inode is registered as a database (or its `-shm`
/// companion, if it existed at open). **Not** a check-then-open API: use the private-file helpers.
pub fn is_open(inode: Inode) -> bool {
    with(|s| s.db.contains_key(&inode))
}

/// RAII database registration. spud-store keeps this alive until SQLite closes.
#[derive(Debug)]
pub struct InodeGuard {
    inode: Inode,
    shm_inode: Option<Inode>,
    inodes: Vec<Inode>,
    names: Vec<Name>,
    paths: Vec<PathBuf>,
}

impl InodeGuard {
    /// Reserve an inode against raw helpers, for compatibility with metadata
    /// users. This alone does not authorize opening SQLite: only [`crate::open_rw`],
    /// [`crate::open_ro`] and [`crate::Db::attach`] perform the lifetime protocol.
    pub fn register(inode: Inode) -> Self {
        with(|s| *s.db.entry(inode).or_default() += 1);
        Self { inode, shm_inode: None, inodes: vec![inode], names: Vec::new(), paths: Vec::new() }
    }

    /// Release a recorded `-shm` inode once SQLite has switched away from WAL and
    /// unlinked the file, so a recycled inode number is not pinned in `STATE.db`
    /// for the rest of this database handle's lifetime.
    pub(crate) fn release_shm_if_absent(&mut self, path: &crate::DbPath) {
        let Some(shm) = self.shm_inode else { return };
        let still_present = match std::fs::symlink_metadata(path.companion("-shm")) {
            Ok(meta) => crate::fs::inode_of(&meta) == shm,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        };
        if still_present {
            return;
        }
        self.shm_inode = None;
        self.inodes.retain(|i| *i != shm);
        with(|s| remove(&mut s.db, &shm));
    }

    /// The main registered inode.
    pub fn inode(&self) -> Inode {
        self.inode
    }
}
impl Drop for InodeGuard {
    fn drop(&mut self) {
        with(|s| {
            for i in &self.inodes {
                remove(&mut s.db, i);
            }
            for p in &self.paths {
                remove(&mut s.db_paths, p);
            }
            for n in &self.names {
                remove(&mut s.db_names, n);
            }
        });
    }
}

#[derive(Debug)]
pub(crate) struct RawGuard {
    inode: Inode,
    name: Name,
}
impl Drop for RawGuard {
    fn drop(&mut self) {
        with(|s| {
            remove(&mut s.raw, &self.inode);
            remove(&mut s.raw_names, &self.name);
        });
    }
}
