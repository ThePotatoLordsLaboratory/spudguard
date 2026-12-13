//! Immutable, hash-chained caps snapshots. Reservations are charged before effects.
//! An interrupted reservation is never refunded automatically. All users hold WriterLock.
use crate::{caps::CapsState, privfile, recovery::WriterLock};
use spud_proto::{Rejected, Sha256Hex, Value};
use std::path::{Path, PathBuf};

/// Entries no lease may be started or renewed into, so that the one in force can still be
/// released: a release needs three (signature, end, commit), and so did the change before it.
/// The rest is for releases that were signed and refused.
const RELEASE_ROOM: usize = 32;

pub struct CapsJournal {
    root: PathBuf,
    next: u64,
    head: Sha256Hex,
    state: CapsState,
}
impl CapsJournal {
    pub fn open(root: &Path, _lock: &WriterLock) -> Result<Self, Rejected> {
        crate::journal::NonceJournal::open(root)?;
        let mut seqs = std::collections::BTreeSet::new();
        for (n, e) in std::fs::read_dir(root).map_err(|_| Rejected::new("caps_directory"))?.enumerate() {
            if n >= crate::capacity::CAPS {
                return Err(Rejected::new("caps_journal_capacity"));
            }
            let e = e.map_err(|_| Rejected::new("caps_directory"))?;
            let name = e.file_name();
            let text = name.to_str().ok_or(Rejected::new("caps_integrity"))?;
            let seq = text
                .strip_suffix(".caps")
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(Rejected::new("caps_integrity"))?;
            if text != format!("{seq}.caps") || !seqs.insert(seq) {
                return Err(Rejected::new("caps_integrity"));
            }
        }
        let mut journal = Self { root: root.into(), next: 1, head: Sha256Hex::zero(), state: CapsState::new() };
        for seq in seqs {
            if seq != journal.next {
                return Err(Rejected::new("caps_sequence"));
            }
            let raw = privfile::read_private_file_bounded(
                &root.join(format!("{seq}.caps")),
                spud_response::intent::MAX_STATE_BYTES,
            )
            .map_err(|_| Rejected::new("caps_integrity"))?;
            let body = spud_response::intent::decode_state(&raw)?;
            let obj = body.as_object().ok_or(Rejected::new("caps_integrity"))?;
            if obj.len() != 5
                || body.get("schema").and_then(Value::as_str) != Some("spudguard.caps.v1")
                || body.get("seq").and_then(Value::as_u64) != Some(seq)
                || body.get("previous").and_then(Value::as_str) != Some(journal.head.as_str())
                || !matches!(
                    body.get("phase").and_then(Value::as_str),
                    Some("signature" | "reserve" | "commit" | "end")
                )
            {
                return Err(Rejected::new("caps_integrity"));
            }
            journal.state = spud_proto::from_value(body.get("state").ok_or(Rejected::new("caps_integrity"))?.clone())
                .map_err(|_| Rejected::new("caps_integrity"))?;
            journal.state.validate_replay()?;
            journal.head = spud_proto::digest::sha256_hex(&raw);
            journal.next += 1;
        }
        Ok(journal)
    }
    pub fn state(&self) -> &CapsState {
        &self.state
    }
    /// Only install new memory state after its immutable snapshot is durable.
    /// Any ambiguous write poisons this handle; reopening checks the entry.
    pub fn append(&mut self, state: CapsState, phase: &str, _lock: &WriterLock) -> Result<(), Rejected> {
        if self.next > crate::capacity::CAPS as u64 {
            return Err(Rejected::new("caps_journal_capacity"));
        }
        if !matches!(phase, "signature" | "reserve" | "commit" | "end") {
            return Err(Rejected::new("caps_phase"));
        }
        state.validate_replay()?;
        let body = Value::Object(spud_proto::map_of([
            ("schema", Value::from("spudguard.caps.v1")),
            ("seq", Value::from(self.next)),
            ("previous", Value::from(self.head.as_str())),
            ("phase", Value::from(phase)),
            ("state", spud_proto::to_value(&state).map_err(|_| Rejected::new("caps_integrity"))?),
        ]));
        let raw = spud_response::intent::encode_state(&body)?;
        let seq = self.next;
        self.next = u64::MAX;
        privfile::create_private_file_excl(&self.root.join(format!("{seq}.caps")), &raw)
            .map_err(|_| Rejected::new("caps_write_uncertain"))?;
        self.next = seq + 1;
        self.head = spud_proto::digest::sha256_hex(&raw);
        self.state = state;
        Ok(())
    }
}

/// Admission with durable signature charging, including all later policy refusals.
/// Caller must reserve the admitted budget before publishing custody or starting effects.
pub fn admit(
    raw: &[u8],
    approval: &spud_response::approval::Approval,
    ctx: &mut spud_response::admission::Context<'_>,
    journal: &mut CapsJournal,
    lock: &WriterLock,
) -> Result<spud_response::admission::Admitted, Rejected> {
    use spud_proto::types::{ActionManifest, ManifestKind};
    // A new or longer lease must leave room for its own end.
    let starts = ActionManifest::parse_admission(raw)
        .is_ok_and(|m| matches!(m.kind, ManifestKind::Activate | ManifestKind::Renew));
    if starts && journal.next > (crate::capacity::CAPS - RELEASE_ROOM) as u64 {
        return Err(Rejected::new("caps_journal_capacity"));
    }
    charge_and_admit(raw, approval, ctx, journal, lock, crate::operation::verify)
}

/// Owner-only offline actions share signature charging and release headroom.
/// The bridge profile above remains closed to these verbs. Neither consumes
/// a new lease or changes a lease's existing reservation.
#[cfg(feature = "store")]
pub(crate) fn admit_offline(
    raw: &[u8],
    approval: &spud_response::approval::Approval,
    ctx: &mut spud_response::admission::Context<'_>,
    journal: &mut CapsJournal,
    lock: &WriterLock,
) -> Result<spud_response::admission::Admitted, Rejected> {
    use spud_proto::types::{ActionManifest, ManifestKind};
    let m = ActionManifest::parse_admission(raw).map_err(|e| Rejected::new(e.code()))?;
    if !matches!(m.kind, ManifestKind::Preserve | ManifestKind::RevertS1) {
        return Err(Rejected::new("offline_action_mismatch"));
    }
    if journal.next > (crate::capacity::CAPS - RELEASE_ROOM) as u64 {
        return Err(Rejected::new("caps_journal_capacity"));
    }
    charge_and_admit(raw, approval, ctx, journal, lock, spud_response::admission::admit)
}

fn charge_and_admit(
    raw: &[u8],
    approval: &spud_response::approval::Approval,
    ctx: &mut spud_response::admission::Context<'_>,
    journal: &mut CapsJournal,
    lock: &WriterLock,
    verify: impl FnOnce(
        &[u8],
        &spud_response::approval::Approval,
        &mut spud_response::admission::Context<'_>,
    ) -> Result<spud_response::admission::Admitted, Rejected>,
) -> Result<spud_response::admission::Admitted, Rejected> {
    use spud_response::approval::{SignatureVerifier, VerifiedSignature};
    struct DurableVerifier<'a> {
        inner: &'a dyn SignatureVerifier,
        journal: std::cell::RefCell<&'a mut CapsJournal>,
        lock: &'a WriterLock,
        now: i64,
        time_trusted: bool,
    }
    impl SignatureVerifier for DurableVerifier<'_> {
        fn method(&self) -> Option<spud_response::approval_methods::ApprovalMethod> { self.inner.method() }
        fn verify(
            &self,
            namespace: &str,
            digest: &Sha256Hex,
            env: &spud_proto::types::SignatureEnvelope,
        ) -> Result<VerifiedSignature, Rejected> {
            let signer = self.inner.verify(namespace, digest, env)?;
            let mut journal = self.journal.borrow_mut();
            let mut state = journal.state().clone();
            state.note_valid_signature(self.now);
            // Noting a signature also prunes usage older than the quota window, and it
            // runs before admission checks the clock. A clock nobody vouches for may
            // have jumped ahead: it must not erase the quotas of the real day.
            if !self.time_trusted {
                for kept in journal.state().records() {
                    if !state.records().contains(kept) {
                        state.record_activation(kept.clone());
                    }
                }
            }
            journal.append(state, "signature", self.lock)?;
            Ok(signer)
        }
    }
    let mut caps = journal.state().clone();
    let verifier = DurableVerifier {
        inner: ctx.verifier,
        journal: std::cell::RefCell::new(journal),
        lock,
        now: ctx.now,
        time_trusted: ctx.time_trusted,
    };
    let mut local = spud_response::admission::Context {
        registry: ctx.registry,
        policy: ctx.policy,
        denylist: ctx.denylist,
        node: ctx.node,
        now: ctx.now,
        time_trusted: ctx.time_trusted,
        clock: ctx.clock,
        frozen: ctx.frozen,
        guardian_ready: ctx.guardian_ready,
        armed_nodes: ctx.armed_nodes,
        verifier: &verifier,
        identity: ctx.identity,
        caps: &mut caps,
        nonces: ctx.nonces,
        current: ctx.current,
        registry_activation: ctx.registry_activation,
        policy_activation: ctx.policy_activation,
    };
    verify(raw, approval, &mut local)
}

impl CapsJournal {
    /// Reserve maximum authorized usage before issuing a ticket. No rollback refund:
    /// a crash before submission is indistinguishable from an unacknowledged effect.
    pub fn reserve(&mut self, a: &spud_response::admission::Admitted, lock: &WriterLock) -> Result<(), Rejected> {
        use spud_proto::types::{LeaseId, ManifestKind};
        let mut caps = self.state().clone();
        let m = a.manifest();
        let end = a.deadline().and_then(|d| d.expiry()).map(|(w, _, _)| w / 1000);
        match m.kind {
            ManifestKind::Activate => caps.record_activation(crate::caps::UsageRecord {
                lease_id: LeaseId::from_uuid(m.manifest_id.uuid()),
                target_id: m.target_id.clone(),
                case_id: m.case_id.clone(),
                nodes: m.scope_nodes.clone(),
                mode: m.mode,
                unifi: false,
                started_at: a.admitted_at(),
                ends_at: end,
            }),
            ManifestKind::Renew => {
                let id = m.containment_id.ok_or(Rejected::new("unknown_lease"))?;
                let end = end.ok_or(Rejected::new("custody_timing"))?;
                // A renewal may be shorter than what is left. The longer lease stays in
                // force until the change is verified, so its charge stays too.
                let held = caps.records().iter().find(|r| r.lease_id == id).and_then(|r| r.ends_at);
                caps.record_renewal(&id, held.map_or(end, |held| held.max(end)))?
            }
            ManifestKind::Release => return Ok(()),
            _ => return Err(Rejected::new("bridge_profile_unsupported")),
        }
        self.append(caps, "reserve", lock)
    }
    /// Commit confirms dispatch but retains the full conservative reservation.
    pub fn commit(&mut self, lock: &WriterLock) -> Result<(), Rejected> {
        self.append(self.state().clone(), "commit", lock)
    }
    /// Only call after verified absence; refused releases never refund active usage.
    pub fn ended(&mut self, id: &spud_proto::types::LeaseId, now: i64, lock: &WriterLock) -> Result<(), Rejected> {
        let mut caps = self.state().clone();
        // A clock behind the lease's own start (a dead clock battery after a reboot)
        // cannot say when it ended: keep the full charge. Recording it would be refused
        // as an end before the start, and the release could never be completed.
        if !caps.records().iter().any(|r| r.lease_id == *id && r.started_at > now) {
            caps.record_end(id, now);
        }
        // Nothing to record (unfreeze revisits every past lease): spend no journal entry.
        if caps == *self.state() {
            return Ok(());
        }
        self.append(caps, "end", lock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn refusal_rate_and_uncertain_reservation_survive_restart() {
        spud_response::denylist::enable_test_site();
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = d.path().join("caps");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
        let mut j = CapsJournal::open(&root, &lock).unwrap();
        let mut state = j.state().clone();
        state.note_valid_signature(1000);
        j.append(state, "signature", &lock).unwrap();
        drop(j); // request refused after signature; rate is still charged
        let mut j = CapsJournal::open(&root, &lock).unwrap();
        assert_eq!(j.state().recent_signed(1000), 1);
        let mut state = j.state().clone();
        let id = spud_proto::types::LeaseId::new_v4();
        state.record_activation(crate::caps::UsageRecord {
            lease_id: id,
            target_id: "fixture".into(),
            case_id: spud_proto::types::CaseId::new_v4(),
            nodes: vec!["hv2.example.test".into()],
            mode: spud_proto::types::LeaseMode::Lease,
            unifi: false,
            started_at: 1000,
            ends_at: Some(1120),
        });
        j.append(state, "reserve", &lock).unwrap();
        drop(j); // crash before effect or commit: conservative charge remains
        let j = CapsJournal::open(&root, &lock).unwrap();
        assert_eq!(j.state().records().len(), 1);
        assert_eq!(j.state().records()[0].lease_id, id);
        privfile::create_private_file_excl(&root.join("3.caps"), b"torn").unwrap();
        assert!(CapsJournal::open(&root, &lock).is_err());
    }
}
