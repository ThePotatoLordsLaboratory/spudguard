//! Opt-in byte admission for trusted single-database writers. Existing raw SQL
//! APIs remain compatible; callers must use `write_bounded` for enforcement.
//! No evidence is removed. Accounting uses lstat, never raw database descriptors.
use crate::{Db, StoreError, db::COMPANION_SUFFIXES};

/// Bytes currently available to an unprivileged writer on the directory's filesystem.
pub fn available_bytes(dir: &std::path::Path) -> Result<u64, StoreError> {
    let available = nix::sys::statvfs::statvfs(dir)
        .map_err(|e| StoreError::Io(std::io::Error::from_raw_os_error(e as i32)))?;
    Ok(available.blocks_available().saturating_mul(available.fragment_size()))
}

/// Combined database (including indexes) and SQLite companion sizes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Main database bytes, including indexes and freelist pages.
    pub database: u64,
    /// WAL, shared-memory and rollback-journal bytes.
    pub companions: u64,
}
impl Usage {
    /// Total occupied logical bytes (not filesystem allocated blocks).
    pub fn total(self) -> u64 { self.database.saturating_add(self.companions) }
    /// Seconds until evidence admission stops at an observed total-byte growth
    /// rate. Zero rate is unknown, not an infinite-retention claim.
    pub fn fill_seconds(self, budget: Capacity, admitted_and_overhead_bytes: u64, elapsed_secs: u64) -> Option<u64> {
        if admitted_and_overhead_bytes == 0 || elapsed_secs == 0 { return None; }
        Some(budget.cap.saturating_sub(budget.reserve).saturating_sub(self.total())
            .saturating_mul(elapsed_secs) / admitted_and_overhead_bytes)
    }
}
/// Explicit total cap with headroom withheld from ordinary evidence writes.
#[derive(Clone, Copy, Debug)]
pub struct Capacity {
    /// Total logical byte ceiling including SQLite companions.
    pub cap: u64,
    /// Bytes unavailable to ordinary evidence admission, also withheld on disk.
    pub reserve: u64,
}
impl Capacity {
    fn check(self, used: u64, growth: u64, available: u64) -> Result<(), StoreError> {
        if self.reserve == 0 || self.reserve >= self.cap { return Err(StoreError::Budget); }
        if used.saturating_add(growth) > self.cap - self.reserve { return Err(StoreError::Capacity); }
        if available < growth.saturating_add(self.reserve) { return Err(StoreError::DiskFull); }
        Ok(())
    }
}
impl Db {
    /// Snapshot sizes without opening/closing a database inode. Filesystem
    /// races can change these values; this is a projection, not a disk reservation.
    pub fn usage(&self) -> Result<Usage, StoreError> {
        usage_at(self.path())
    }

    /// Admit a bounded transaction with a conservative full-database journal/WAL
    /// growth allowance before commit. Index pages count. Disable cache spilling
    /// so rejected work cannot fill the WAL before admission. Only main DB writes
    /// are supported. Trusted callback must not change pragmas, attach databases,
    /// issue transaction control or perform external side effects.
    ///
    /// Errors are visible to the caller, which must retain degradation counters
    /// in its integrity path. Disk races can still cause SQLite FULL at commit;
    /// SQLite rollback preserves previously committed records. Legacy raw writers
    /// and other processes must use the same admission policy for a shared cap.
    pub fn write_bounded<T>(&mut self, budget: Capacity, write: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, StoreError>) -> Result<T, StoreError> {
        if self.is_read_only() { return Err(StoreError::ReadOnly); }
        let attached: i64 = self.query_row("SELECT count(*) FROM pragma_database_list WHERE name NOT IN ('main','temp')", [], |r| r.get(0))?;
        if attached != 0 { return Err(StoreError::Budget); }
        let spill: i64 = self.pragma_query_value(None, "cache_spill", |r| r.get(0))?;
        self.pragma_update(None, "cache_spill", false)?;
        let path = self.path().clone();
        let result = (|| {
            let tx = self.immediate()?;
            let used = usage_at(&path)?;
            let available = nix::sys::statvfs::statvfs(path.parent()).map_err(|e| StoreError::Io(std::io::Error::from_raw_os_error(e as i32)))?;
            let available = available.blocks_available().saturating_mul(available.fragment_size());
            budget.check(used.total(), 0, available)?;
            let value = write(&tx)?;
            let page: i64 = tx.pragma_query_value(None, "page_size", |r| r.get(0))?;
            let page = u64::try_from(page).map_err(|_| StoreError::Budget)?;
            let count: i64 = tx.pragma_query_value(None, "page_count", |r| r.get(0))?;
            let count = u64::try_from(count).map_err(|_| StoreError::Budget)?;
            // All pages may be dirty, plus one WAL frame header per page and
            // WAL/journal headers and initial shared-memory allocation.
            let growth = page.saturating_add(24).saturating_mul(count).saturating_add(65536)
                .saturating_add(page.saturating_mul(count).saturating_sub(used.database));
            budget.check(used.total(), growth, available)?;
            tx.commit()?;
            Ok(value)
        })();
        let restored = self.pragma_update(None, "cache_spill", spill).map_err(StoreError::from);
        match result { Err(e) => Err(e), Ok(v) => { restored?; Ok(v) } }
    }
}

fn usage_at(path: &crate::DbPath) -> Result<Usage, StoreError> {
    let database = crate::fs::check_private_file(path.as_path(), crate::fs::ModeRule::OwnerOnly)?.len();
    let mut companions = 0u64;
    for suffix in COMPANION_SUFFIXES {
        match crate::fs::check_private_file(&path.companion(suffix), crate::fs::ModeRule::OwnerOnly) {
            Ok(m) => companions = companions.saturating_add(m.len()),
            // `PathChanged`: seen only mid-unlink, so it is going away (the invariant on
            // `check_private_file`).
            Err(StoreError::Missing | StoreError::PathChanged) => (),
            Err(e) => return Err(e),
        }
    }
    Ok(Usage { database, companions })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_bytes_reads_a_directory_and_reports_a_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        assert!(available_bytes(dir.path()).unwrap() > 0);
        assert!(matches!(
            available_bytes(&dir.path().join("missing")),
            Err(StoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn disk_headroom_is_reserved_and_failure_is_visible() {
        let cap = Capacity { cap: 1000, reserve: 100 };
        assert_eq!(cap.check(100, 100, 199).unwrap_err().code(), "store_disk_full");
        assert!(cap.check(100, 100, 200).is_ok());
        assert_eq!(cap.check(801, 100, 1000).unwrap_err().code(), "store_capacity");
    }
}
