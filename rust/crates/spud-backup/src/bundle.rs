//! Bounded v1 receiver: strict USTAR/gzip, manifest hashes, semantic verification,
//! and atomic no-replace publication. Failed receives leave prior snapshots intact.
use crate::{
    budget::Budget,
    error::{BackupError, Result, ensure},
    files::{self, FileFact},
    verify, wire,
};
use spud_proto::{
    Value,
    strict::{Limits, parse},
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
};
pub const INPUT_LIMIT: u64 = 400 * 1024 * 1024;
/// Members every v1 snapshot holds (`operator.sqlite` is optional).
pub const REQUIRED: [&str; 4] = ["manifest.json", "queue.sqlite", "ledger.sqlite", "archive.sqlite"];
pub fn limit(name: &str) -> Option<u64> {
    match name {
        "manifest.json" => Some(65536),
        "queue.sqlite" => Some(32 * 1024 * 1024),
        "ledger.sqlite" => Some(64 * 1024 * 1024),
        "archive.sqlite" => Some(256 * 1024 * 1024),
        "operator.sqlite" => Some(8 * 1024 * 1024),
        _ => None,
    }
}
pub fn destination(parent: &Path, name: &str) -> Result<PathBuf> {
    files::private_root(parent, "backup_parent_permissions")?;
    ensure(
        !name.is_empty()
            && name.len() <= 128
            && name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid_snapshot_name",
    )?;
    let final_path = parent.join(name);
    ensure(!files::lexists(&final_path)?, "snapshot_exists")?;
    Ok(final_path)
}
pub fn manifest(raw: &[u8], actual: &BTreeMap<String, FileFact>) -> Result<f64> {
    let v = parse(raw, &Limits::with_max_bytes(65536)).map_err(|e| BackupError::rejected(e.code()))?;
    let m = v.as_object().ok_or(BackupError::rejected("invalid_manifest"))?;
    ensure(
        m.len() == 3 && m.contains_key("files") && m.contains_key("schema_version") && m.contains_key("created_at"),
        "invalid_manifest",
    )?;
    ensure(
        m.get("schema_version").and_then(Value::as_number).and_then(|n| n.as_i64()) == Some(1),
        "invalid_manifest_version",
    )?;
    let created = m
        .get("created_at")
        .and_then(Value::as_number)
        .and_then(|n| n.to_f64_lossy())
        .filter(|n| n.is_finite() && *n >= 0.0)
        .ok_or(BackupError::rejected("invalid_manifest_time"))?;
    let expected = Value::Object(actual.iter().map(|(n, f)| (n.clone(), f.to_value())).collect());
    ensure(m.get("files") == Some(&expected), "manifest_file_mismatch")?;
    Ok(created)
}
pub fn unpack<R: Read>(source: R, stage: &Path, budget: &Budget) -> Result<BTreeMap<String, FileFact>> {
    let actual = extract(source, stage, budget)?;
    verify::snapshot(stage, actual.contains_key("operator.sqlite"), budget)?;
    Ok(actual)
}
/// The first half of [`unpack`]: the members, and the manifest that pins them. No database is opened.
pub(crate) fn extract<R: Read>(source: R, stage: &Path, budget: &Budget) -> Result<BTreeMap<String, FileFact>> {
    files::empty_stage(stage)?;
    let mut tar = wire::read_stack(
        source,
        wire::StackLimits {
            input: INPUT_LIMIT,
            output: INPUT_LIMIT + 1024 * 1024,
            input_code: "bundle_too_large",
            output_code: "expanded_bundle_too_large",
        },
        Some(budget),
    )?;
    let mut actual = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(h) = tar.next_member()? {
        budget.check("backup_validation_deadline")?;
        let name = h.name_str().ok_or(BackupError::rejected("invalid_bundle_member"))?.to_owned();
        let cap = limit(&name).ok_or(BackupError::rejected("invalid_bundle_member"))?;
        ensure(
            h.kind == wire::MemberKind::Regular && seen.insert(name.clone()) && h.size <= cap,
            "invalid_bundle_member",
        )?;
        let mut file = files::create_new_private(&stage.join(&name))?;
        let mut size = 0;
        let mut hash = sha2::Sha256::new();
        use sha2::Digest;
        let mut buf = [0_u8; 65536];
        loop {
            let n = tar.read_data(&mut buf)?;
            if n == 0 {
                break;
            }
            let chunk = buf.get(..n).ok_or(BackupError::rejected("truncated_bundle_member"))?;
            size += n as u64;
            ensure(size <= cap, "member_too_large")?;
            hash.update(chunk);
            file.write_all(chunk)?;
        }
        file.sync_all()?;
        ensure(size == h.size, "truncated_bundle_member")?;
        if name != "manifest.json" {
            actual.insert(name, FileFact { size, sha256: hex::encode(hash.finalize()) });
        }
    }
    tar.drain_trailer("invalid_bundle_trailer")?;
    ensure(
        REQUIRED.iter().all(|n| seen.contains(*n)),
        "missing_bundle_member",
    )?;
    let raw = spud_store::fs::read_private_file_bounded(
        &stage.join("manifest.json"),
        65536,
        spud_store::fs::ModeRule::ExactlyOwnerRw,
    )?;
    manifest(&raw, &actual)?;
    Ok(actual)
}
pub fn receive_bundle<R: Read>(source: R, parent: &Path, name: &str, budget: &Budget) -> Result<PathBuf> {
    let final_path = destination(parent, name)?;
    let stage = files::mkdtemp(parent, ".backup-stage-")?;
    let result = (|| {
        unpack(source, &stage, budget)?;
        files::fsync_directory(&stage)?;
        files::publish_before_deadline(&stage, &final_path, budget, "backup_validation_deadline")?;
        files::fsync_directory(parent)?;
        Ok(final_path)
    })();
    if result.is_err() && files::lexists(&stage).unwrap_or(false) {
        let _ = files::remove_tree(&stage);
    }
    result
}
