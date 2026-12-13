//! One-key document binding and durable counter custody. Caller holds writer.lock.
use crate::admission::Verifier;
use spud_proto::{Rejected, Sha256Hex, Value, types::SignatureEnvelope};
use spud_response::{approval::{SignatureVerifier, VerifiedSignature}, registry::{Registry, Policy}};
use std::path::Path;

pub(crate) const DOCUMENTS: &str = "documents-one-key@spudguard";

pub(crate) fn documents(registry: &Value, policy: &Value) -> Result<Sha256Hex, Rejected> {
    let r: Registry = spud_proto::from_value(registry.clone()).map_err(|_| Rejected::new("registry_schema"))?;
    let p: Policy = spud_proto::from_value(policy.clone()).map_err(|_| Rejected::new("policy_schema"))?;
    r.validate()?;
    p.validate()?;
    let denylist = spud_response::denylist::Denylist::compiled();
    for target in &r.targets { denylist.check(&target.subject(&target.macs()))?; }
    Ok(spud_proto::digest::digest_value(&Value::Array(vec![registry.clone(), policy.clone()])))
}

/// A negative age means the clock went backwards, so it refuses even with no wait.
pub(crate) fn pending(at: i64, now: i64, wait: i64) -> Result<(), Rejected> {
    if now.checked_sub(at).is_none_or(|age| age < wait) {
        return Err(Rejected::new("document_pending"));
    }
    Ok(())
}

pub(crate) struct OneKey<'a> {
    pub inner: &'a Verifier<'a>,
    pub root: &'a Path,
}
impl SignatureVerifier for OneKey<'_> {
    fn verify(&self, namespace: &str, digest: &Sha256Hex, envelope: &SignatureEnvelope) -> Result<VerifiedSignature, Rejected> {
        self.inner.validate_one_key()?;
        if namespace != DOCUMENTS && namespace != spud_response::namespace::MANIFEST {
            return Err(Rejected::new("namespace_not_allowed"));
        }
        let verified = self.inner.verify(namespace, digest, envelope)?;
        let env = crate::sshsig::Envelope::from_armored(envelope.signature.as_bytes())?;
        let counter = match env.signature {
            crate::sshsig::SkSignature::Ed25519 { counter, .. } => counter,
            _ => return Err(Rejected::new("signature_alg_unsupported")),
        };
        counter_record(self.root, &verified.key_identity, counter, &env.to_bytes())?;
        Ok(verified)
    }
}
// Same exact authenticated envelope may be rechecked by the applier. New
// envelopes must advance a nonzero counter. Counterless keys refuse in this mode.
fn counter_record(root: &Path, key: &[u8; 32], counter: u32, envelope: &[u8]) -> Result<(), Rejected> {
    let dir = root.join("one-key-counters");
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    // Root confirmation must leave service-owned custody, just like local audit.
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {
            let file = std::fs::OpenOptions::new().read(true)
                .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
                .open(&dir).map_err(|_| Rejected::new("counter_custody"))?;
            crate::service_identity::inherit(&file, root).map_err(|_| Rejected::new("counter_custody"))?;
            crate::privfile::sync_parent(&dir).map_err(|_| Rejected::new("counter_custody"))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Rejected::new("counter_custody")),
    }
    crate::journal::NonceJournal::open(&dir)?;
    let name = format!("{}-{counter}", hex::encode(key));
    let digest = spud_proto::digest::sha256_hex(envelope);
    let mut maximum = 0;
    let mut exact = false;
    for (n, entry) in std::fs::read_dir(&dir).map_err(|_| Rejected::new("counter_custody"))?.enumerate() {
        if n >= 16384 { return Err(Rejected::new("counter_capacity")); }
        let entry = entry.map_err(|_| Rejected::new("counter_custody"))?;
        let file = entry.file_name().to_string_lossy().into_owned();
        let (identity, number) = file.split_once('-').ok_or(Rejected::new("counter_custody"))?;
        spud_proto::Sha256Hex::parse(identity).map_err(|_| Rejected::new("counter_custody"))?;
        let number = number.parse::<u32>().map_err(|_| Rejected::new("counter_custody"))?;
        let raw = crate::privfile::read_private_file_bounded(&entry.path(), 64).map_err(|_| Rejected::new("counter_custody"))?;
        // Shorter than a digest: a crash while it was written. Its name still burns the counter,
        // and it is nobody's exact envelope.
        let burned = raw.len() < 64 && raw.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if file != format!("{identity}-{number}")
            || !burned && std::str::from_utf8(&raw).ok().and_then(|s| Sha256Hex::parse(s).ok()).is_none()
        {
            return Err(Rejected::new("counter_custody"));
        }
        exact |= file == name && raw == digest.as_str().as_bytes();
        if identity == hex::encode(key) { maximum = maximum.max(number); }
    }
    if exact { return Ok(()); }
    if counter == 0 || counter <= maximum { return Err(Rejected::new("counter_replay")); }
    crate::privfile::create_private_file_excl(&dir.join(name), digest.as_str().as_bytes())
        .map_err(|_| Rejected::new("counter_custody"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_documents_have_no_verification_or_counter_side_effect() {
        use spud_response::registry::{RegistryTarget, REGISTRY_SCHEMA_V1, POLICY_SCHEMA_V1};
        spud_response::denylist::enable_test_site();
        let target: RegistryTarget = spud_proto::from_slice(include_bytes!("../tests/fixtures/target.json"), &spud_proto::strict::Limits::MANIFEST).unwrap();
        let mut r = Registry { schema: REGISTRY_SCHEMA_V1.into(), serial: 1, signed_at: 0, targets: vec![target] };
        let p = Policy { schema: POLICY_SCHEMA_V1.into(), serial: 1, signed_at: 0,
            caps: spud_response::caps::CapsConfig::default(), holds_enabled: false, auto_enabled: false,
            unifi_enabled: false, link_down_enabled: false };
        let rv = spud_proto::to_value(&r).unwrap();
        let pv = spud_proto::to_value(&p).unwrap();
        assert!(documents(&rv, &pv).is_ok());
        assert!(documents(&Value::Null, &pv).is_err());
        assert!(documents(&rv, &Value::Null).is_err());
        let target = r.targets.first_mut().unwrap();
        target.target_id = "critical_service".into();
        target.vmid = 727;
        target.name = "asset53.example.test".into();
        target.nics.first_mut().unwrap().mac = "02:00:00:00:07:27".into();
        assert_eq!(documents(&spud_proto::to_value(&r).unwrap(), &pv).unwrap_err().code(), "denylist_guest");
    }
    #[test]
    fn full_wait_and_clock_rollback() {
        for now in [-1, 0, 86399] { assert!(pending(0, now, 86400).is_err()); }
        assert!(pending(0, 86400, 86400).is_ok());
        assert!(pending(i64::MIN, i64::MAX, 86400).is_err());
        // With no wait a confirmed document is active at once, but a clock that
        // went backwards still refuses.
        assert!(pending(100, 100, 0).is_ok());
        assert!(pending(100, 99, 0).is_err());
    }
    #[test]
    fn counter_restart_replay_and_exact_recheck() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        counter_record(root.path(), &[1;32], 1, b"first").unwrap();
        counter_record(root.path(), &[1;32], 1, b"first").unwrap();
        assert!(counter_record(root.path(), &[1;32], 1, b"different").is_err());
        counter_record(root.path(), &[1;32], 2, b"next").unwrap();
        assert!(counter_record(root.path(), &[1;32], 1, b"stale").is_err());
    }
    /// A crash while a counter was written refused every later approval with that key, and every
    /// other.
    #[test]
    fn a_counter_torn_by_a_crash_is_burned_and_stops_no_later_one() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        counter_record(root.path(), &[1;32], 1, b"first").unwrap();
        let path = root.path().join("one-key-counters").join(format!("{}-2", hex::encode([1u8; 32])));
        let whole = spud_proto::digest::sha256_hex(b"second");
        for torn in [0, 20] {
            let _ = std::fs::remove_file(&path);
            crate::privfile::create_private_file_excl(&path, &whole.as_str().as_bytes()[..torn]).unwrap();
            assert_eq!(counter_record(root.path(), &[1;32], 2, b"second").unwrap_err().code(), "counter_replay");
            assert_eq!(counter_record(root.path(), &[1;32], 2, b"other").unwrap_err().code(), "counter_replay");
        }
        counter_record(root.path(), &[1;32], 3, b"third").unwrap();
        // What no crash leaves is still a fault.
        std::fs::write(&path, b"not hex").unwrap();
        assert_eq!(counter_record(root.path(), &[1;32], 4, b"fourth").unwrap_err().code(), "counter_custody");
    }
}
