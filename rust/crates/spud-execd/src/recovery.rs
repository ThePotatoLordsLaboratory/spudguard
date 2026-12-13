//! Durable original-member custody and cleanup-only restart recovery.
//! Recovery never recreates gates or mints a new deadline.
use crate::{
    bridge::{Batch, NftRunner},
    privfile,
};
use nix::fcntl::{Flock, FlockArg};
use spud_proto::{
    Rejected, Value,
    types::LeaseMode,
};
use spud_response::{admission::Admitted, containment::Containment, registry::RegistryTarget};
use std::{
    fs::OpenOptions,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
/// A waiting request gives up after about three seconds, well inside its unit timeout.
const WAIT_TRIES: u32 = 30;
const WAIT_STEP: std::time::Duration = std::time::Duration::from_millis(100);
const LOCK_BODY: &[u8] = b"spudguard-writer-v1\n";
/// All local writers use the same persistent lock inode; flock releases on process exit.
pub struct WriterLock {
    _file: Flock<std::fs::File>,
}
impl WriterLock {
    /// For requests a person is waiting on. The guardian holds this lock briefly every
    /// second, and a refusal after a phone code was typed would waste that code.
    pub fn acquire_waiting(path: &Path) -> Result<Self, Rejected> {
        for _ in 0..WAIT_TRIES {
            match Self::acquire(path) {
                Err(e) if e.code() == "writer_busy" => std::thread::sleep(WAIT_STEP),
                other => return other,
            }
        }
        Self::acquire(path)
    }
    /// Take the existing custody lock for a read-only snapshot. Never create a missing lock.
    pub(crate) fn observe(path: &Path) -> Result<Self, Rejected> {
        use std::os::unix::fs::MetadataExt;
        let invalid = || Rejected::new("writer_lock_unavailable");
        let before = std::fs::symlink_metadata(path).map_err(|_| invalid())?;
        if privfile::read_private_file_bounded(path, 64).map_err(|_| invalid())? != LOCK_BODY {
            return Err(invalid());
        }
        let file = OpenOptions::new().read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
            .open(path).map_err(|_| invalid())?;
        let after = file.metadata().map_err(|_| invalid())?;
        if before.dev() != after.dev() || before.ino() != after.ino() { return Err(invalid()); }
        let file = Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|_| Rejected::new("writer_busy"))?;
        Ok(Self { _file: file })
    }

    pub fn acquire(path: &Path) -> Result<Self, Rejected> {
        // Check parent custody and path before opening the persistent lock inode.
        match privfile::create_private_file_excl(path, LOCK_BODY) {
            Ok(()) => {}
            Err(crate::ExecError::Io { source, .. }) if source.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Rejected::new("writer_lock_unavailable")),
        }
        let _ = privfile::read_private_file_bounded(path, 64).map_err(|_| Rejected::new("writer_lock_unavailable"))?;
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| Rejected::new("writer_lock_unavailable"))?;
        let file = Flock::lock(f, FlockArg::LockExclusiveNonblock).map_err(|_| Rejected::new("writer_busy"))?;
        // A crash while the lock file was first written left it short. Locking still
        // works, but `observe` would refuse it for good: finish that write. Failing to
        // costs the holder nothing: cleanup must not wait for a tidy lock file.
        if let Ok(body) = privfile::read_private_file_bounded(path, 64)
            && body != LOCK_BODY
            && LOCK_BODY.starts_with(&body)
        {
            use std::io::Write;
            let _ = (&*file).write_all(LOCK_BODY).and_then(|()| file.sync_all());
        }
        Ok(Self { _file: file })
    }
}
pub struct SavedPlan {
    path: PathBuf,
    batch: Batch,
    target_id: String,
    /// The registry target as it was when the lease was activated.
    target: RegistryTarget,
}
impl SavedPlan {
    /// Persist before effect intent/submission while holding the shared writer lock.
    pub fn save(
        root: &Path,
        a: &Admitted,
        t: &RegistryTarget,
        batch: &Batch,
        _lock: &WriterLock,
    ) -> Result<Self, Rejected> {
        if &spud_proto::digest(t).map_err(|_| Rejected::new("target_encoding"))? != a.target_digest() {
            return Err(Rejected::new("recovery_binding"));
        }
        Self::write(root, a.digest(), t, batch)
    }
    pub(crate) fn write(
        root: &Path,
        manifest: &spud_proto::Sha256Hex,
        t: &RegistryTarget,
        batch: &Batch,
    ) -> Result<Self, Rejected> {
        let rebuilt = Batch::build(t, batch.allowances().clone(), LeaseMode::Lease, batch.seconds())?
            .with_gateway_mac(batch.gateway_mac()?)?;
        if rebuilt.digest() != batch.digest() {
            return Err(Rejected::new("recovery_binding"));
        }
        // A saved plan that cannot be read back fences every role, the release included.
        let members = crate::nft::cleanup_snapshot(batch)?;
        crate::nft::decode_cleanup(&members)?;
        let body = Value::Object(spud_proto::map_of([
            ("schema", Value::from("spudguard.bridge-recovery.v2")),
            ("cleanup_abi", Value::from(crate::config::CLEANUP_ABI)),
            ("original_members", members),
            ("manifest_digest", Value::from(manifest.as_str())),
            ("batch_digest", Value::from(batch.digest().as_str())),
            ("target", spud_proto::to_value(t).map_err(|_| Rejected::new("target_encoding"))?),
            ("seconds", Value::from(u64::from(batch.seconds().ok_or(Rejected::new("bridge_profile_unsupported"))?))),
            ("gateway_mac", Value::from(batch.gateway_mac()?)),
        ]));
        let raw = spud_response::intent::encode_state(&body)?;
        // One plan too many makes `scan_plans` refuse, and with it the guardian and the
        // console release. Refuse the change instead, while nothing is in force.
        let saved = std::fs::read_dir(root).map_err(|_| Rejected::new("recovery_directory"))?;
        if saved.take(crate::capacity::PLANS).count() >= crate::capacity::PLANS {
            return Err(Rejected::new("recovery_capacity"));
        }
        let path = plan_path(root, manifest);
        privfile::create_private_file_excl(&path, &raw).map_err(|_| Rejected::new("recovery_write_failed"))?;
        Ok(Self { path, batch: rebuilt, target_id: t.target_id.clone(), target: t.clone() })
    }
    pub fn load(path: &Path, manifest_digest: &spud_proto::Sha256Hex) -> Result<Self, Rejected> {
        let raw =
            privfile::read_private_file_bounded(path, 131072).map_err(|_| Rejected::new("recovery_read_failed"))?;
        let v = spud_response::intent::decode_state(&raw)?;
        let o = v.as_object().ok_or(Rejected::new("recovery_binding"))?;
        if !((o.len() == 6 && v.get("schema").and_then(Value::as_str) == Some("spudguard.bridge-recovery.v1"))
            || (o.len() == 8 && v.get("schema").and_then(Value::as_str) == Some("spudguard.bridge-recovery.v2")))
            || v.get("manifest_digest").and_then(Value::as_str) != Some(manifest_digest.as_str())
        {
            return Err(Rejected::new("recovery_binding"));
        }
        let target = v.get("target").ok_or(Rejected::new("recovery_binding"))?;
        let target: RegistryTarget = spud_proto::from_slice(
            &spud_proto::canonical(target).map_err(|_| Rejected::new("target_encoding"))?.into_bytes(),
            &spud_proto::strict::Limits::MANIFEST,
        )
        .map_err(|_| Rejected::new("recovery_binding"))?;
        let seconds = v
            .get("seconds")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(Rejected::new("recovery_binding"))?;
        let mac = v.get("gateway_mac").and_then(Value::as_str).ok_or(Rejected::new("recovery_binding"))?;
        let digest = v.get("batch_digest").and_then(Value::as_str).ok_or(Rejected::new("recovery_binding"))?;
        let batch = Self::rebuild(&target, seconds, mac, digest)?;
        Ok(Self { path: path.into(), batch, target_id: target.target_id.clone(), target })
    }
    /// The batch that has this digest. A plan does not name its level (an executor from before
    /// Q1 must still be able to read it and clean up), and need not: the level is in the digest.
    fn rebuild(target: &RegistryTarget, seconds: u32, mac: &str, digest: &str) -> Result<Batch, Rejected> {
        let denylist = spud_response::denylist::Denylist::compiled();
        let (mut built, mut why) = (false, None);
        for level in crate::bridge::LEVELS.into_iter().filter(|l| target.levels.contains(l)) {
            let batch = spud_response::allowance::resolve(target, level, &[], &denylist)
                .and_then(|set| Batch::cleanup(target, set, LeaseMode::Lease, Some(seconds)))
                .and_then(|batch| batch.with_gateway_mac(mac));
            match batch {
                Ok(batch) if batch.digest().as_str() == digest => return Ok(batch),
                Ok(_) => built = true,
                Err(e) => why = why.or(Some(e)),
            }
        }
        // A level that can be built and is another batch is the answer, whatever is wrong with the rest.
        Err(why.filter(|_| !built).unwrap_or(Rejected::new("recovery_binding")))
    }
    pub fn target_id(&self) -> &str {
        &self.target_id
    }
    /// The frozen target this plan was saved for. Guardian identity checks use it,
    /// so a staged, waiting or edited registry cannot stop expiry or drift release.
    pub fn target(&self) -> &RegistryTarget {
        &self.target
    }
    pub fn batch(&self) -> &Batch {
        &self.batch
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// No signature, clock, new registry or manager needed to remove the original keys.
    /// An error retains the saved plan for another authorized local cleanup attempt.
    pub fn cleanup(&self, runner: &mut dyn NftRunner, _lock: &WriterLock) -> Result<(), Rejected> {
        runner.remove(&self.batch)?;
        if !runner.absent(&self.batch)? {
            return Err(Rejected::new("recovery_pending"));
        }
        Ok(())
    }
}

/// Versioned cleanup view, independent of current registry/denylist/allowance policy.
/// v1 is supported by its historical reconstruction path; v2 never resolves allowances.
pub struct CleanupPlan {
    pub manifest_digest: spud_proto::Sha256Hex,
    pub members: Vec<crate::nft::Member>,
}
impl CleanupPlan {
    pub fn load(path: &Path, digest: &spud_proto::Sha256Hex) -> Result<Self, Rejected> {
        let raw =
            privfile::read_private_file_bounded(path, 131072).map_err(|_| Rejected::new("recovery_read_failed"))?;
        let v = spud_response::intent::decode_state(&raw)?;
        if v.get("schema").and_then(Value::as_str) == Some("spudguard.bridge-recovery.v1") {
            return Ok(Self {
                manifest_digest: digest.clone(),
                members: crate::nft::members(SavedPlan::load(path, digest)?.batch())?,
            });
        }
        let o = v.as_object().ok_or(Rejected::new("recovery_binding"))?;
        let keys = [
            "schema",
            "cleanup_abi",
            "original_members",
            "manifest_digest",
            "batch_digest",
            "target",
            "seconds",
            "gateway_mac",
        ];
        if o.len() != keys.len()
            || keys.iter().any(|k| !o.contains_key(*k))
            || v.get("schema").and_then(Value::as_str) != Some("spudguard.bridge-recovery.v2")
            || v.get("cleanup_abi").and_then(Value::as_str) != Some(crate::config::CLEANUP_ABI)
            || v.get("manifest_digest").and_then(Value::as_str) != Some(digest.as_str())
        {
            return Err(Rejected::new("cleanup_abi_unsupported"));
        }
        Ok(Self {
            manifest_digest: digest.clone(),
            members: crate::nft::decode_cleanup(v.get("original_members").ok_or(Rejected::new("recovery_binding"))?)?,
        })
    }
}
fn plan_path(plans: &Path, manifest: &spud_proto::Sha256Hex) -> PathBuf {
    plans.join(format!("{manifest}.bridge"))
}
/// What to remove for a signed release of `c`: the members saved when it was last changed. The
/// site and the registry may have changed since, and neither is asked.
pub(crate) fn release_plan(root: &Path, c: &Containment) -> Result<CleanupPlan, Rejected> {
    let digest = c.manifests.last().ok_or(Rejected::new("manifest_binding_missing"))?;
    CleanupPlan::load(&plan_path(&root.join("plans"), digest), digest)
}
/// Refuse to renew `c` with another batch than it is in force with. The journal takes no such
/// change: once written there, it would stop every role at its start, the releases too.
/// Code: `renewal_plan_changed`.
pub(crate) fn check_renewal(root: &Path, c: &Containment, batch: &Batch) -> Result<(), Rejected> {
    let saved = release_plan(root, c)?;
    let digest = &saved.manifest_digest;
    // It can be rebuilt only while the site is what it was.
    let rebuilt = SavedPlan::load(&plan_path(&root.join("plans"), digest), digest);
    let new = CleanupPlan { manifest_digest: digest.clone(), members: crate::nft::members(batch)? };
    if rebuilt.is_err() || !crate::reconcile::same_members(&saved, &new) {
        return Err(Rejected::new("renewal_plan_changed"));
    }
    Ok(())
}
/// Remove the members of every plan and verify them absent, together. A node's plans
/// name the same few machines over and over; three nft runs for each plan ever saved
/// would outlast the guardian's unit timeout before reaching the one in force.
pub fn cleanup_all<B: crate::cmd::CommandBackend>(
    runner: &mut crate::nft::Runner<'_, B>,
    plans: &[CleanupPlan],
) -> Result<(), Rejected> {
    let mut seen = std::collections::BTreeSet::new();
    let mut members = Vec::new();
    for m in plans.iter().flat_map(|p| &p.members) {
        if seen.insert((m.container, m.text_key()?)) {
            members.push(m.clone());
        }
    }
    let mut result = Ok(());
    for batch in members.chunks(MEMBERS_PER_RUN) {
        result = result.and(runner.cleanup_original(batch));
    }
    result
}
/// Well inside the nft transport's input limit.
const MEMBERS_PER_RUN: usize = 1024;
/// Bounded startup scan. Unknown/corrupt entries block new work; never silently skip.
pub fn scan_plans(root: &Path, _lock: &WriterLock) -> Result<Vec<CleanupPlan>, Rejected> {
    crate::journal::NonceJournal::open(root)?;
    let mut plans = Vec::new();
    for (n, entry) in std::fs::read_dir(root).map_err(|_| Rejected::new("recovery_directory"))?.enumerate() {
        if n >= crate::capacity::PLANS {
            return Err(Rejected::new("recovery_capacity"));
        }
        let entry = entry.map_err(|_| Rejected::new("recovery_directory"))?;
        let name = entry.file_name();
        let digest = name
            .to_str()
            .and_then(|s| s.strip_suffix(".bridge"))
            .and_then(|s| spud_proto::Sha256Hex::parse(s).ok())
            .ok_or(Rejected::new("recovery_binding"))?;
        plans.push(CleanupPlan::load(&entry.path(), &digest)?);
    }
    plans.sort_by(|a, b| a.manifest_digest.as_str().cmp(b.manifest_digest.as_str()));
    Ok(plans)
}

#[cfg(test)]
mod writer_lock_tests {
    use super::*;
    #[test]
    fn waiting_outlasts_a_brief_holder_but_plain_acquire_refuses() {
        spud_response::denylist::enable_test_site();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("writer.lock");
        let held = WriterLock::acquire(&path).unwrap();
        assert_eq!(WriterLock::acquire(&path).err().unwrap().code(), "writer_busy");
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(held);
        });
        assert!(WriterLock::acquire_waiting(&path).is_ok());
        release.join().unwrap();
    }
}
