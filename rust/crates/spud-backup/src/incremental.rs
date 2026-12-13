//! Immutable content-addressed object cache. No pruning or overwrite path.
use crate::{
    budget::Budget,
    error::{Result, ensure},
    files::{self, FileFact},
    request::valid_hash,
    wire,
};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};
pub trait ObjectVerifier {
    fn verify(&self, path: &Path, ledger: bool, budget: &Budget) -> Result<()>;
}
pub fn cache_object(
    source: &mut dyn Read,
    cache: &Path,
    fact: &FileFact,
    ledger: bool,
    verifier: &dyn ObjectVerifier,
    budget: &Budget,
) -> Result<PathBuf> {
    let cache_name = cache.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let known_cache = cache_name == ".case-objects" || cache_name == ".ledger-objects";
    // What a receive accepts of a cache: one object too large, and it refuses every snapshot.
    let ledger_limits = ledger || cache_name == ".ledger-objects";
    let largest = if ledger_limits { 16 * 1024 * 1024 } else { 256 * 1024 * 1024 };
    ensure(valid_hash(&fact.sha256) && fact.size > 0 && fact.size <= largest, "snapshot_object")?;
    files::private_root(cache, "segment_permissions")?;
    let lock_root =
        if known_cache { cache.parent().ok_or(crate::BackupError::rejected("snapshot_location"))? } else { cache };
    let _lock = crate::snapshot::cache_lock(lock_root)?;
    let mut count = 0_usize;
    let mut bytes = 0_u64;
    for name in files::list_names(cache, 129, "snapshot_cache_limit")? {
        if !known_cache && name == ".snapshot-cache.lock" {
            continue;
        }
        let text = name.to_str().ok_or(crate::BackupError::rejected("snapshot_cache_name"))?;
        ensure(text.strip_suffix(".sqlite").is_some_and(valid_hash), "snapshot_cache_name")?;
        count += 1;
        bytes = bytes.saturating_add(files::private(&cache.join(name), false, "segment_permissions")?.len());
    }
    let cap = if ledger_limits { 2 * 1024 * 1024 * 1024 } else { 16 * 1024 * 1024 * 1024 };
    ensure(count <= 128 && bytes <= cap, "snapshot_cache_limit")?;
    let final_path = cache.join(format!("{}.sqlite", fact.sha256));
    if files::lexists(&final_path)? {
        ensure(
            files::copy_checked(&final_path, None, fact.size, budget, files::SEGMENT_DIGEST)? == *fact,
            "snapshot_object_integrity",
        )?;
        verifier.verify(&final_path, ledger, budget)?;
        return Ok(final_path);
    }
    ensure(count < 128 && bytes.saturating_add(fact.size) <= cap, "snapshot_cache_limit")?;
    if known_cache {
        let (count, bytes) = crate::snapshot::combined_cache_usage(lock_root)?;
        ensure(count < 128 && bytes.saturating_add(fact.size) <= 16 * 1024 * 1024 * 1024, "snapshot_cache_limit")?;
    }
    // Beside a known cache, not in it: a stage that outlives a kill would make the cache unusable.
    let stage = files::mkdtemp(lock_root, ".object-stage-")?;
    let path = stage.join("object.sqlite");
    let result = (|| {
        let mut file = files::create_new_private(&path)?;
        let mut size = 0;
        let mut hash = sha2::Sha256::new();
        use sha2::Digest;
        let mut buf = [0_u8; 65536];
        loop {
            budget.check("backup_deadline")?;
            let n = wire::read_some(source, &mut buf, budget)?;
            if n == 0 {
                break;
            }
            let chunk = buf.get(..n).ok_or(crate::BackupError::rejected("snapshot_object_integrity"))?;
            size += n as u64;
            ensure(size <= fact.size, "snapshot_object_integrity")?;
            hash.update(chunk);
            file.write_all(chunk)?;
        }
        file.sync_all()?;
        drop(file);
        ensure(size == fact.size && hex::encode(hash.finalize()) == fact.sha256, "snapshot_object_integrity")?;
        verifier.verify(&path, ledger, budget)?;
        match files::publish_before_deadline(&path, &final_path, budget, "backup_deadline") {
            Ok(()) => {}
            Err(e) if e.code() == "snapshot_exists" => {
                ensure(
                    files::copy_checked(&final_path, None, fact.size, budget, files::SEGMENT_DIGEST)? == *fact,
                    "snapshot_object_integrity",
                )?;
                verifier.verify(&final_path, ledger, budget)?;
            }
            Err(e) => return Err(e),
        }
        files::fsync_directory(cache)?;
        Ok(final_path)
    })();
    let _ = files::remove_tree(&stage);
    result
}
