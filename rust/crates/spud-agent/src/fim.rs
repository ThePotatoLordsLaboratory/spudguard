//! Bounded single-file FIM snapshots using the no-follow source opener.
//! Only digest and metadata leave the reader; no diffs or content capture.
use crate::{
    error::{AgentError, reject},
    fsutil::{self, Stat},
};
use std::{io::Read, path::Path};
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub stat: Stat,
    pub sha256: String,
}
pub fn snapshot(path: &Path, max_bytes: u64) -> Result<Snapshot, AgentError> {
    if max_bytes == 0 || max_bytes > 16 * 1024 * 1024 {
        return Err(reject("fim_budget"));
    }
    let (file, before) = fsutil::open_regular_path(path).map_err(|_| reject("fim_source_unavailable"))?;
    if before.size > max_bytes {
        return Err(reject("fim_size_limit"));
    }
    let mut reader = std::io::BufReader::with_capacity(8192, file);
    let mut hasher = spud_proto::digest::Sha256Hasher::new();
    let mut buf = [0u8; 8192];
    let mut read = 0u64;
    loop {
        let count = reader.read(&mut buf)?;
        if count == 0 {
            break;
        }
        read = read.saturating_add(count as u64);
        if read > max_bytes {
            return Err(reject("fim_size_limit"));
        }
        hasher.update(buf.get(..count).ok_or_else(|| reject("fim_read"))?);
    }
    let after = Stat::from_meta(&reader.get_ref().metadata()?);
    if before != after || read != before.size {
        return Err(reject("fim_source_changed"));
    }
    Ok(Snapshot { stat: after, sha256: hasher.finish().to_string() })
}
/// Sensitive profiles retain metadata only; no low-entropy content hash leaves
/// the endpoint. The opened handle remains leased through both metadata reads.
pub fn metadata_snapshot(path: &Path) -> Result<Snapshot, AgentError> {
    let (file, before) = fsutil::open_regular_path(path).map_err(|_| reject("fim_source_unavailable"))?;
    let after = Stat::from_meta(&file.metadata()?);
    if before != after {
        return Err(reject("fim_source_changed"));
    }
    Ok(Snapshot { stat: after, sha256: String::new() })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configured_file_only_digest_and_bounds_no_symlinks() {
        let dir = crate::state::testutil::tmpdir();
        let path = dir.path().join("fixture");
        std::fs::write(&path, b"fixture bytes").unwrap();
        let got = snapshot(&path, 100).unwrap();
        assert_eq!(got.sha256, spud_proto::digest::sha256_hex(b"fixture bytes").to_string());
        assert!(snapshot(&path, 2).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(snapshot(&link, 100).is_err());
    }
}
