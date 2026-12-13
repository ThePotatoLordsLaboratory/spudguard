//! Append-only exclusive nonce files. Ambiguous writes burn authority, never retry it.
use spud_proto::types::ManifestId;
use spud_proto::{Rejected, Sha256Hex};
use spud_response::admission::NonceLedger;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
pub struct NonceJournal {
    root: PathBuf,
}
impl NonceJournal {
    pub fn open(root: &Path) -> Result<Self, Rejected> {
        let m = std::fs::symlink_metadata(root).map_err(|_| Rejected::new("nonce_directory"))?;
        if !root.is_absolute()
            || !m.is_dir()
            || m.file_type().is_symlink()
            || !crate::service_identity::owner_allowed(m.uid())
            || m.mode() & 0o077 != 0
        {
            return Err(Rejected::new("nonce_directory"));
        }
        Ok(Self { root: root.into() })
    }
}
impl NonceLedger for NonceJournal {
    fn consume(&mut self, id: ManifestId, digest: &Sha256Hex) -> Result<(), Rejected> {
        let p = self.root.join(format!("{id}.nonce"));
        crate::privfile::create_private_file_excl(&p, digest.as_str().as_bytes()).map_err(|e| {
            if matches!(e, crate::ExecError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::AlreadyExists) { Rejected::new("manifest_replayed") } else { Rejected::new("nonce_write_failed") }
        })
    }
}
/// Durable immutable intent sequence. A torn/corrupt entry blocks all new work.
pub struct IntentJournal {
    root: PathBuf,
    next: u64,
}
impl IntentJournal {
    pub fn open(root: &Path) -> Result<Self, Rejected> {
        NonceJournal::open(root)?;
        let mut seqs = std::collections::BTreeSet::new();
        let limit = crate::capacity::INTENTS;
        for entry in std::fs::read_dir(root).map_err(|_| Rejected::new("intent_directory"))?.take(limit + 1) {
            if seqs.len() >= limit {
                return Err(Rejected::new("intent_capacity"));
            }
            let e = entry.map_err(|_| Rejected::new("intent_directory"))?;
            let name = e.file_name();
            let text = name.to_str().ok_or(Rejected::new("state_integrity"))?;
            let seq = text
                .strip_suffix(".intent")
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(Rejected::new("state_integrity"))?;
            let raw = crate::privfile::read_private_file_bounded(&e.path(), spud_response::intent::MAX_STATE_BYTES)
                .map_err(|_| Rejected::new("state_integrity"))?;
            let i = spud_response::intent::Intent::decode(&raw)?;
            if i.seq != seq || !seqs.insert(seq) {
                return Err(Rejected::new("state_integrity"));
            }
        }
        let mut next = 1u64;
        for seq in seqs {
            if seq != next {
                return Err(Rejected::new("intent_sequence"));
            }
            next = next.checked_add(1).ok_or(Rejected::new("intent_sequence"))?;
        }
        Ok(Self { root: root.into(), next })
    }
}
impl spud_response::intent::IntentStore for IntentJournal {
    fn persist(
        &mut self,
        i: &spud_response::intent::Intent,
    ) -> Result<spud_response::intent::PersistedIntent, Rejected> {
        // A full journal names itself; the guardian log and --preflight show the count.
        // The last place is only for the end of a lease: a new or longer one that took it could
        // no longer be released, nor rolled back with a record.
        use spud_response::intent::IntentAction;
        let starts = matches!(i.action, IntentAction::Apply | IntentAction::Change);
        if self.next.saturating_add(u64::from(starts)) > crate::capacity::INTENTS as u64 {
            return Err(Rejected::new("intent_capacity"));
        }
        if i.seq != self.next {
            return Err(Rejected::new("intent_sequence"));
        }
        let raw = i.encode()?;
        // Do not append an entry which would block the next restart.
        if spud_response::intent::Intent::decode(&raw)? != *i {
            return Err(Rejected::new("intent_mismatch"));
        }
        // Consume sequence in memory even on uncertain I/O. Recovery must reopen and verify.
        self.next = self.next.checked_add(1).ok_or(Rejected::new("intent_sequence"))?;
        crate::privfile::create_private_file_excl(&self.root.join(format!("{}.intent", i.seq)), &raw)
            .map_err(|_| Rejected::new("intent_write_failed"))?;
        spud_response::intent::PersistedIntent::after_durable_write(i)
    }
}

impl IntentJournal {
    /// Validated ordered startup history, bounded by the immutable sequence cap.
    pub fn entries(&self) -> Result<Vec<spud_response::intent::Intent>, Rejected> {
        let mut result = Vec::new();
        for seq in 1..self.next {
            let raw = crate::privfile::read_private_file_bounded(
                &self.root.join(format!("{seq}.intent")),
                spud_response::intent::MAX_STATE_BYTES,
            )
            .map_err(|_| Rejected::new("state_integrity"))?;
            result.push(spud_response::intent::Intent::decode(&raw)?);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }
    #[test]
    fn nonce_survives_restart_and_never_overwrites() {
        spud_response::denylist::enable_test_site();
        let d = dir();
        let id = ManifestId::new_v4();
        let hash = Sha256Hex::zero();
        NonceJournal::open(d.path()).unwrap().consume(id, &hash).unwrap();
        assert_eq!(NonceJournal::open(d.path()).unwrap().consume(id, &hash).unwrap_err().code(), "manifest_replayed");
    }
    /// The lease that took the last place could be neither released nor rolled back on record.
    #[test]
    fn the_last_place_in_the_intent_journal_is_for_an_end() {
        spud_response::denylist::enable_test_site();
        use spud_response::intent::{INTENT_SCHEMA_V1, Intent, IntentAction, IntentStore};
        let d = dir();
        let id = spud_proto::types::LeaseId::new_v4();
        let intent = |seq, action| Intent {
            schema: INTENT_SCHEMA_V1.into(),
            seq,
            action,
            lease_id: id,
            manifest_digest: Some(Sha256Hex::zero()),
            target_id: "host-a".into(),
            level: spud_proto::types::QuarantineLevel::Q2,
            mode: spud_proto::types::LeaseMode::Lease,
            desired_digest: Sha256Hex::zero(),
            expires_at: None,
            authority_deadline: None,
            created_at: 1,
        };
        let last = crate::capacity::INTENTS as u64;
        let mut j = IntentJournal { root: d.path().into(), next: last };
        for action in [IntentAction::Apply, IntentAction::Change] {
            assert_eq!(j.persist(&intent(last, action)).unwrap_err().code(), "intent_capacity");
        }
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
        j.persist(&intent(last, IntentAction::Release)).unwrap();
        assert_eq!(j.persist(&intent(last + 1, IntentAction::Release)).unwrap_err().code(), "intent_capacity");
    }
    #[test]
    fn a_full_intent_journal_refuses_by_name() {
        spud_response::denylist::enable_test_site();
        use spud_response::intent::{INTENT_SCHEMA_V1, Intent, IntentAction, IntentStore};
        let d = dir();
        let mut j = IntentJournal::open(d.path()).unwrap();
        let id = spud_proto::types::LeaseId::new_v4();
        let intent = |seq| Intent {
            schema: INTENT_SCHEMA_V1.into(),
            seq,
            action: if seq % 2 == 1 { IntentAction::Apply } else { IntentAction::Release },
            lease_id: id,
            manifest_digest: Some(Sha256Hex::zero()),
            target_id: "host-a".into(),
            level: spud_proto::types::QuarantineLevel::Q2,
            mode: spud_proto::types::LeaseMode::Lease,
            desired_digest: Sha256Hex::zero(),
            expires_at: Some(1120),
            authority_deadline: None,
            created_at: 1000,
        };
        for seq in 1..=crate::capacity::INTENTS as u64 {
            j.persist(&intent(seq)).unwrap();
        }
        assert_eq!(j.persist(&intent(1025)).unwrap_err().code(), "intent_capacity");
        let mut j = IntentJournal::open(d.path()).unwrap();
        assert_eq!(j.persist(&intent(1025)).unwrap_err().code(), "intent_capacity");
        assert_eq!(j.entries().unwrap().len(), crate::capacity::INTENTS);
    }
    #[test]
    fn truncated_intent_blocks_recovery() {
        spud_response::denylist::enable_test_site();
        let d = dir();
        crate::privfile::create_private_file_excl(&d.path().join("1.intent"), b"torn").unwrap();
        assert!(IntentJournal::open(d.path()).is_err());
    }
    #[test]
    fn symlink_and_hardlink_reads_refused() {
        spud_response::denylist::enable_test_site();
        let d = dir();
        let a = d.path().join("a");
        let b = d.path().join("b");
        crate::privfile::create_private_file_excl(&a, b"x").unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        assert!(crate::privfile::read_private_file_bounded(&b, 2).is_err());
        std::fs::remove_file(&b).unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        assert!(crate::privfile::read_private_file_bounded(&a, 2).is_err());
    }
}
