//! Private storage of a validated fleet resource plan. Reading never creates a
//! directory or a file. Saving the plan does not install service limits.

use crate::StoreError;
use crate::fs::PinnedPrivateFile;
use spud_proto::host_resources::{HostResourcesConfig, MAX_HOST_RESOURCES_JSON_BYTES};
use std::path::Path;

/// Conventional name in the caller's private state directory.
pub const HOST_RESOURCES_FILENAME: &str = "host-resources.json";
/// Maximum file size, including any surrounding JSON whitespace.
pub const MAX_HOST_RESOURCES_FILE_BYTES: usize = MAX_HOST_RESOURCES_JSON_BYTES;

/// Read a private plan. Only a missing path returns None. A symlink in any
/// component, unsafe permissions, an oversized file or invalid data is an error.
pub fn load_host_resources(path: &Path) -> Result<Option<HostResourcesConfig>, StoreError> {
    let read = PinnedPrivateFile::at(path).and_then(|file| file.read_bounded(MAX_HOST_RESOURCES_FILE_BYTES as u64));
    match read {
        Ok(bytes) => HostResourcesConfig::from_strict_json(&bytes).map(Some).map_err(StoreError::HostResources),
        Err(StoreError::Missing) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Select the lightweight defaults only if there is no saved plan.
pub fn load_host_resources_or_default(path: &Path) -> Result<HostResourcesConfig, StoreError> {
    Ok(load_host_resources(path)?.unwrap_or_default())
}

/// Validate first, then replace the canonical JSON file in an existing private
/// directory. The temporary file is mode 0600 and is synced before the rename.
/// The directory is synced after the rename.
pub fn save_host_resources(path: &Path, cfg: &HostResourcesConfig) -> Result<(), StoreError> {
    let bytes = cfg.to_canonical_json().map_err(StoreError::HostResources)?;
    PinnedPrivateFile::at(path)?.write_atomic(&bytes)
}

/// Exclusive `flock` guard on the private directory holding `host-resources.json`.
/// Explicitly calls `unlock()` (`flock(LOCK_UN)`) on drop so a concurrently forked
/// pre-exec child holding an inherited `O_CLOEXEC` descriptor cannot keep the lock held.
#[derive(Debug)]
pub struct HostResourcesLock(std::fs::File);

impl Drop for HostResourcesLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Serialize a resource plan read/modify/write across the CLI and console. Hold
/// this guard through the fresh load and atomic save. No lock file is created.
pub fn lock_host_resources(path: &Path) -> Result<HostResourcesLock, StoreError> {
    PinnedPrivateFile::at(path)?.try_lock_parent().map(HostResourcesLock)
}

#[cfg(test)]
mod tests;
