//! Durable verifier authority. IPC records select a private immutable ticket.
//! A crash after a claim burns the ticket; recovery may only clean original members.
//! Claim markers live in the applier's `claims/` directory: `authority/` is the
//! verifier's write domain and is read-only to the applier
//! ([`crate::state_custody`]). A legacy `authority/*.claimed` marker still counts.
use crate::{privfile, record::AdmittedRecord, recovery::WriterLock};
use spud_proto::{Rejected, Value};
use spud_response::{
    admission::{Admitted, Context, NonceLedger},
    approval::Approval,
};
use std::path::{Path, PathBuf};
pub struct AuthorityStore {
    root: PathBuf,
    nonces: PathBuf,
}
impl AuthorityStore {
    pub fn open(root: &Path, nonces: &Path) -> Result<Self, Rejected> {
        crate::journal::NonceJournal::open(root)?;
        crate::journal::NonceJournal::open(nonces)?;
        Ok(Self { root: root.into(), nonces: nonces.into() })
    }
    pub fn issue(
        &self,
        a: &Admitted,
        raw: &[u8],
        approval: &Approval,
        _lock: &WriterLock,
    ) -> Result<AdmittedRecord, Rejected> {
        // Validate the transport profile before writing authority. Controls never
        // get an applier-selectable ticket.
        let record = AdmittedRecord::from_admission(a)?;
        self.persist(a, raw, approval)?;
        Ok(record)
    }
    /// Root control dispatch persists consumed authority without emitting IPC.
    pub(crate) fn record_control(
        &self,
        a: &Admitted,
        raw: &[u8],
        approval: &Approval,
        _lock: &WriterLock,
    ) -> Result<(), Rejected> {
        if a.manifest().kind != spud_proto::types::ManifestKind::Unfreeze {
            return Err(Rejected::new("custody_control_profile"));
        }
        self.persist(a, raw, approval)
    }
    fn persist(&self, a: &Admitted, raw: &[u8], approval: &Approval) -> Result<(), Rejected> {
        let m =
            spud_proto::types::ActionManifest::parse_admission(raw).map_err(|_| Rejected::new("custody_binding"))?;
        if &m != a.manifest() || approval.manifest_digest != *a.digest() {
            return Err(Rejected::new("custody_binding"));
        }
        let nonce = privfile::read_private_file_bounded(&self.nonces.join(format!("{}.nonce", m.manifest_id)), 64)
            .map_err(|_| Rejected::new("custody_nonce"))?;
        if nonce != a.digest().as_str().as_bytes() {
            return Err(Rejected::new("custody_nonce"));
        }
        let body = Value::Object(spud_proto::map_of([
            ("schema", Value::from("spudguard.authority.v1")),
            ("manifest", spud_proto::to_value(&m).map_err(|_| Rejected::new("custody_encoding"))?),
            ("approval", spud_proto::to_value(approval).map_err(|_| Rejected::new("custody_encoding"))?),
            ("admitted_at", Value::from(a.admitted_at())),
            ("deadline", spud_proto::to_value(&a.deadline()).map_err(|_| Rejected::new("custody_encoding"))?),
        ]));
        let encoded = spud_response::intent::encode_state(&body)?;
        privfile::create_private_file_excl(&self.root.join(format!("{}.authority", a.digest())), &encoded)
            .map_err(|_| Rejected::new("custody_write_failed"))?;
        Ok(())
    }
    /// Lock covers lookup, complete fresh admission revalidation and exclusive claim.
    pub fn claim(
        &self,
        record: &AdmittedRecord,
        ctx: &mut Context<'_>,
        _lock: &WriterLock,
    ) -> Result<Admitted, Rejected> {
        let digest = hex::encode(record.digest());
        let state = self.root.parent().ok_or(Rejected::new("custody_claims_directory"))?;
        let marker = crate::state_custody::ensure_claims(state)?.join(format!("{digest}.claimed"));
        for path in [self.root.join(format!("{digest}.claimed")), marker.clone()] {
            match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(Rejected::new("custody_already_claimed_or_uncertain")),
            }
        }
        let path = self.root.join(format!("{digest}.authority"));
        let raw = privfile::read_private_file_bounded(&path, spud_response::intent::MAX_STATE_BYTES)
            .map_err(|_| Rejected::new("custody_lookup"))?;
        let v = spud_response::intent::decode_state(&raw)?;
        let o = v.as_object().ok_or(Rejected::new("custody_binding"))?;
        if o.len() != 5 || v.get("schema").and_then(Value::as_str) != Some("spudguard.authority.v1") {
            return Err(Rejected::new("custody_binding"));
        }
        let bytes = |key| -> Result<Vec<u8>, Rejected> {
            spud_proto::canonical(v.get(key).ok_or(Rejected::new("custody_binding"))?)
                .map(String::into_bytes)
                .map_err(|_| Rejected::new("custody_binding"))
        };
        let manifest = bytes("manifest")?;
        let approval: Approval = spud_proto::from_slice(&bytes("approval")?, &spud_proto::strict::Limits::MANIFEST)
            .map_err(|_| Rejected::new("custody_binding"))?;
        let deadline = spud_proto::from_slice(&bytes("deadline")?, &spud_proto::strict::Limits::MANIFEST)
            .map_err(|_| Rejected::new("custody_binding"))?;
        let at = v.get("admitted_at").and_then(Value::as_i64).ok_or(Rejected::new("custody_binding"))?;
        struct Lookup<'a>(&'a Path);
        impl NonceLedger for Lookup<'_> {
            fn consume(
                &mut self,
                id: spud_proto::types::ManifestId,
                digest: &spud_proto::Sha256Hex,
            ) -> Result<(), Rejected> {
                let raw = privfile::read_private_file_bounded(&self.0.join(format!("{id}.nonce")), 64)
                    .map_err(|_| Rejected::new("custody_nonce"))?;
                if raw == digest.as_str().as_bytes() { Ok(()) } else { Err(Rejected::new("custody_nonce")) }
            }
        }
        let mut nonces = Lookup(&self.nonces);
        let mut local = Context {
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
            verifier: ctx.verifier,
            identity: ctx.identity,
            caps: ctx.caps,
            nonces: &mut nonces,
            current: ctx.current,
            registry_activation: ctx.registry_activation,
            policy_activation: ctx.policy_activation,
        };
        let a = spud_response::admission::revalidate_custodied(&manifest, &approval, &mut local, at, deadline)?;
        crate::operation::check_record(record, &a)?;
        #[cfg(debug_assertions)]
        crate::failure::point("claim-revalidated-before-exclusive-record");
        privfile::create_private_file_excl(&marker, b"claimed\n")
            .map_err(|_| Rejected::new("custody_already_claimed_or_uncertain"))?;
        Ok(a)
    }
}
