//! Private directories for the offline GeoIP tests only.
#![forbid(unsafe_code)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// A private child cannot fix a group-writable ancestor of a build cache. In that
/// case use the normal sticky temporary directory for just these fixtures. The
/// real loader still checks the entire path, including the temporary directory.
pub fn private_dir() -> std::io::Result<tempfile::TempDir> {
    let tmp = std::env::temp_dir();
    let shared = tmp
        .ancestors()
        .any(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0));
    let base = if shared { Path::new("/tmp") } else { tmp.as_path() };
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir_in(base)
}
