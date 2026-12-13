//! Confined, descriptor-relative adapter. The root and state locks held by
//! Confined exclude other operators. As for every offline transaction, there
//! must be no other writer to this stopped tree, including the executor UID.

use super::{ACTION, MAX_FILE, Request, UndoEvidence, applied_step};
use crate::{
    confined::{Confined, directory, fdpath},
    execution::{Host, Journal, Object, Phase, Result},
};
use serde::{Deserialize, Serialize};
use spud_proto::{
    Rejected, Sha256Hex, Value,
    canonical::to_vec_serialize,
    digest::sha256_hex,
    strict::Limits,
    types::{ActionManifest, Receipt, ReceiptId, ReceiptResult, Timestamp, receipt::RECEIPT_SCHEMA_V1},
};
use spud_store::fs::{self as store, LeasedFile, ModeRule, inode_of, perm_bits};
use std::{
    fs::{self, File, Metadata},
    io::{ErrorKind, Read, Write},
    os::{fd::AsFd, unix::fs::MetadataExt},
};

const JOURNAL: &str = "journal";
const VAULT: &str = "vault-0";
const INTENT: &str = "exact-undo-intent";
const RECEIPT: &str = "exact-undo-receipt";
const JOURNAL_LIMITS: Limits = Limits {
    max_bytes: 544 * 1024, // two 64 KiB byte arrays as decimal JSON, plus the path and metadata
    max_depth: 8,
    max_string_bytes: 4096,
    max_container_items: MAX_FILE,
    max_total_values: MAX_FILE * 2 + 128,
    allow_floats: false,
};

fn io<T, E>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|_| Rejected::new("undo_io"))
}

fn custody(host: &Confined) -> Result<()> {
    let root = io(host.root.metadata())?;
    let state = io(host.state.metadata())?;
    let named = io(store::check_private_dir(&fdpath(&host.root, ".spud-remediation")))?;
    if root.uid() != store::current_uid()
        || perm_bits(&root) != 0o700
        || perm_bits(&state) != 0o700
        || state.dev() != root.dev()
        || inode_of(&state) != inode_of(&named)
    {
        return Err(Rejected::new("undo_custody"));
    }
    Ok(())
}

fn present(host: &Confined, name: &str) -> Result<bool> {
    match fs::symlink_metadata(fdpath(&host.state, name)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Rejected::new("undo_io")),
    }
}

fn read_private(host: &Confined, name: &str, max: usize) -> Result<Vec<u8>> {
    io(store::read_private_file_bounded(&fdpath(&host.state, name), max as u64, ModeRule::ExactlyOwnerRw))
}

/// All new objects start as private O_EXCL files. Only the mutable transaction
/// journal may be replaced. A link publishes a complete intent or receipt with
/// no possibility of overwriting even a dangling symlink. An interrupted link
/// with two names fails private-file checks until explicitly inspected.
fn publish(host: &Confined, name: &str, bytes: &[u8]) -> Result<()> {
    custody(host)?;
    let dest = fdpath(&host.state, name);
    let staging = fdpath(&host.state, &format!(".undo-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = io(store::create_new_leased(&staging))?;
    let created = inode_of(&io(file.metadata())?);
    let staged = (|| {
        io(file.write_all(bytes))?;
        io(file.sync_all())?;
        let checked = io(store::check_private_file(&staging, ModeRule::ExactlyOwnerRw))?;
        if inode_of(&checked) != created {
            return Err(Rejected::new("undo_staging_changed"));
        }
        if name == JOURNAL {
            io(store::check_private_file(&dest, ModeRule::ExactlyOwnerRw))?;
            io(fs::rename(&staging, &dest))
        } else {
            io(fs::hard_link(&staging, &dest))
        }
    })();
    if name != JOURNAL || staged.is_err() {
        let named = io(fs::symlink_metadata(&staging))?;
        if inode_of(&named) != created || !named.is_file() {
            return Err(Rejected::new("undo_staging_changed"));
        }
        io(fs::remove_file(&staging))?;
    }
    staged?;
    io(host.state.sync_all())?;
    if read_private(host, name, bytes.len())? != bytes {
        return Err(Rejected::new("undo_write_changed"));
    }
    Ok(())
}

fn load(host: &Confined, request: &Request, recovering: bool) -> Result<Journal> {
    custody(host)?;
    request.plan_digest()?;
    if present(host, RECEIPT)? {
        return Err(Rejected::new("undo_already_recorded"));
    }
    if !recovering && present(host, INTENT)? {
        return Err(Rejected::new("undo_recovery_required"));
    }
    let bytes = read_private(host, JOURNAL, JOURNAL_LIMITS.max_bytes)?;
    let mut journal: Journal =
        spud_proto::from_slice(&bytes, &JOURNAL_LIMITS).map_err(|_| Rejected::new("undo_journal_invalid"))?;
    if io(to_vec_serialize(&journal))? != bytes || host.identity()? != (journal.root_device, journal.root_inode) {
        return Err(Rejected::new("undo_journal_mismatch"));
    }
    // After a crash between the terminal journal and receipt, verify the
    // original signed record by reversing only those two terminal fields.
    let rolled_back = recovering && journal.phase == Phase::RolledBack && journal.cursor == 0;
    if rolled_back {
        journal.phase = Phase::Applied;
        journal.cursor = 1;
    }
    request.check_applied(&journal)?;
    if rolled_back && present(host, VAULT)? {
        return Err(Rejected::new("undo_recovery_conflict"));
    }
    Ok(journal)
}

/// Every component is opened with O_DIRECTORY|O_NOFOLLOW starting at the
/// pinned private root. The PR6 path check also rejects aliases and traversal.
fn target_parent(host: &Confined, request: &Request) -> Result<(File, String)> {
    crate::paths::check_path(crate::Verb::DeployReviewedConfig, &request.target_path, None)?;
    let mut parts = request.target_path.trim_start_matches('/').split('/');
    let name = parts.next_back().ok_or(Rejected::new("undo_invalid_target"))?;
    let mut dir = io(host.root.try_clone())?;
    let device = io(dir.metadata())?.dev();
    for part in parts {
        dir = directory(&fdpath(&dir, part))?;
        let meta = io(dir.metadata())?;
        if meta.uid() != store::current_uid() || meta.dev() != device || perm_bits(&meta) != 0o700 {
            return Err(Rejected::new("undo_parent_permissions"));
        }
    }
    Ok((dir, name.to_owned()))
}

// Keep the SQLite exclusion lease on each inode across validation and rename.
struct Pinned {
    file: LeasedFile,
    meta: Metadata,
}

impl Pinned {
    fn check(dir: &File, name: &str, expected: &Object, digest: &Sha256Hex, original: bool) -> Result<Self> {
        let file = io(store::open_regular_reader_at(dir.as_fd(), name.as_ref()))?;
        let meta = io(file.metadata())?;
        if meta.nlink() != 1
            || meta.len() > MAX_FILE as u64
            || meta.dev() != expected.device
            || meta.uid() != expected.uid
            || meta.gid() != expected.gid
            || meta.mode() != expected.mode
            || (meta.ino() == expected.inode) != original
        {
            return Err(Rejected::new("undo_object_changed"));
        }
        let changed = if original { "undo_snapshot_changed" } else { "undo_current_changed" };
        let pin = Self { file, meta };
        pin.check_hash(digest, changed)?;
        pin.still_named(dir, name)?;
        Ok(pin)
    }

    fn check_hash(&self, digest: &Sha256Hex, code: &'static str) -> Result<()> {
        // Length has already been bounded from the descriptor in both callers.
        let mut bytes = Vec::new();
        io((&self.file).take(self.meta.len() + 1).read_to_end(&mut bytes))?;
        if bytes.len() as u64 != self.meta.len() || sha256_hex(&bytes) != *digest {
            return Err(Rejected::new(code));
        }
        Ok(())
    }

    fn record(host: &Confined, name: &str, max: usize, digest: &Sha256Hex) -> Result<Self> {
        let file = io(store::open_regular_reader_at(host.state.as_fd(), name.as_ref()))?;
        let meta = io(file.metadata())?;
        io(store::check_private_meta(&meta, ModeRule::ExactlyOwnerRw))?;
        if meta.len() > max as u64 {
            return Err(Rejected::new("undo_state_changed"));
        }
        let pin = Self { file, meta };
        pin.check_hash(digest, "undo_state_changed")?;
        pin.still_named(&host.state, name)?;
        Ok(pin)
    }

    fn still_named(&self, dir: &File, name: &str) -> Result<()> {
        let now = io(fs::symlink_metadata(fdpath(dir, name)))?;
        if !now.is_file()
            || now.nlink() != 1
            || inode_of(&now) != inode_of(&self.meta)
            || now.len() != self.meta.len()
            || (now.mtime(), now.mtime_nsec()) != (self.meta.mtime(), self.meta.mtime_nsec())
            || (now.ctime(), now.ctime_nsec()) != (self.meta.ctime(), self.meta.ctime_nsec())
            || (now.mode(), now.uid(), now.gid()) != (self.meta.mode(), self.meta.uid(), self.meta.gid())
        {
            return Err(Rejected::new("undo_path_changed"));
        }
        Ok(())
    }
}

struct Ready {
    parent: File,
    name: String,
    current: Pinned,
    backup: Pinned,
}

impl Ready {
    fn check(host: &Confined, request: &Request, journal: &Journal) -> Result<Self> {
        let before = &applied_step(journal)?.before;
        let (parent, name) = target_parent(host, request)?;
        let current = Pinned::check(&parent, &name, before, &request.expected_current_sha256, false)?;
        let backup = Pinned::check(&host.state, VAULT, before, &request.restore_sha256, true)?;
        Ok(Self { parent, name, current, backup })
    }

    fn unchanged(&self, host: &Confined, request: &Request) -> Result<()> {
        let (parent, name) = target_parent(host, request)?;
        if name != self.name || inode_of(&io(parent.metadata())?) != inode_of(&io(self.parent.metadata())?) {
            return Err(Rejected::new("undo_path_changed"));
        }
        self.current.still_named(&self.parent, &self.name)?;
        self.backup.still_named(&host.state, VAULT)
    }
}

/// Use with Confined::inspect. No state creation, nonce consumption, private
/// file publication or target change. The returned digest is the signing plan.
pub fn dry_run(host: &Confined, request: &Request, evidence: &UndoEvidence, now: i64) -> Result<Sha256Hex> {
    request.check_fix_receipt(&evidence.fix)?;
    if evidence.fix.receipt.observed_at > now {
        return Err(Rejected::new("undo_fix_postdates_approval"));
    }
    evidence.check_rehearsal(request, now)?;
    let journal = load(host, request, false)?;
    Ready::check(host, request, &journal)?;
    request.plan_digest()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    manifest: ActionManifest,
    admitted_at: i64,
}

impl Intent {
    fn digest(&self) -> Result<Sha256Hex> {
        self.manifest.digest().map_err(|_| Rejected::new("undo_encoding"))
    }

    fn receipt(&self, request: &Request, at: i64, recovered: bool, receipt_id: ReceiptId) -> Result<Receipt> {
        let receipt = Receipt {
            schema: RECEIPT_SCHEMA_V1.to_owned(),
            receipt_id,
            kind: ACTION.to_owned(),
            created_at: Timestamp::from_secs(at)?,
            inputs_sha256: self.manifest.plan_digest.clone(),
            captured_output_sha256: None,
            stderr_tail: String::new(),
            result: ReceiptResult::Ok,
            reason: None,
            manifest_digest: Some(self.digest()?),
            // This is the first standard receipt for this confined journal.
            // The prior recovery receipt and Applied journal use distinct schemas.
            prev_receipt_sha256: Sha256Hex::zero(),
            signer: None,
            details: [
                ("case_id".into(), Value::from(request.case_id.to_string())),
                ("target_id".into(), Value::from(request.target_id.clone())),
                ("containment_id".into(), Value::from(request.containment_id.to_string())),
                ("fix_receipt_id".into(), Value::from(request.fix_receipt_id.as_str())),
                ("fix_receipt_digest".into(), Value::from(request.fix_receipt_digest.as_str())),
                ("applied_journal_sha256".into(), Value::from(request.applied_journal_sha256.as_str())),
                ("proposal_digest".into(), Value::from(request.proposal_digest.as_str())),
                ("rehearsal_receipt_digest".into(), Value::from(request.rehearsal_receipt_digest.as_str())),
                ("target_path".into(), Value::from(request.target_path.clone())),
                ("before_sha256".into(), Value::from(request.expected_current_sha256.as_str())),
                ("after_sha256".into(), Value::from(request.restore_sha256.as_str())),
                ("recovered".into(), Value::from(recovered)),
            ]
            .into(),
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

/// Read-only audit of the retained result. Both pins come from independent
/// custody. Rebuild every field from the bound request and the original intent.
/// This attests the recorded outcome, never the later health of the guest.
pub fn read_receipt(
    host: &Confined,
    request: &Request,
    admitted_digest: &Sha256Hex,
    recorded_digest: &Sha256Hex,
) -> Result<Receipt> {
    custody(host)?;
    let bad = Rejected::new("undo_receipt_mismatch");
    let raw = read_private(host, RECEIPT, Limits::MANIFEST.max_bytes)?;
    let result: Receipt = spud_proto::from_slice(&raw, &Limits::MANIFEST).map_err(|_| bad)?;
    result.validate()?;
    if &result.digest().map_err(|_| bad)? != recorded_digest {
        return Err(bad);
    }
    let intent = read_intent(host, admitted_digest)?;
    let at = result.created_at.as_secs_floor();
    let recovered = result.details.get("recovered").and_then(Value::as_bool).ok_or(bad)?;
    if at < intent.admitted_at || (recovered && at != intent.admitted_at) {
        return Err(bad);
    }
    request.check_manifest(&intent.manifest, at)?;
    let expected = intent.receipt(request, at, recovered, result.receipt_id)?;
    if io(to_vec_serialize(&expected))? != raw {
        return Err(bad);
    }
    Ok(expected)
}

fn finish(host: &Confined, request: &Request, mut journal: Journal, receipt: Receipt) -> Result<Receipt> {
    if present(host, VAULT)? {
        return Err(Rejected::new("undo_recovery_conflict"));
    }
    let (parent, name) = target_parent(host, request)?;
    let original = &applied_step(&journal)?.before;
    let _restored = Pinned::check(&parent, &name, original, &request.restore_sha256, true)?;
    io(parent.sync_all())?;
    io(host.state.sync_all())?;
    journal.phase = Phase::RolledBack;
    journal.cursor = 0;
    publish(host, JOURNAL, &io(to_vec_serialize(&journal))?)?;
    publish(host, RECEIPT, &io(to_vec_serialize(&receipt))?)?;
    Ok(receipt)
}

/// Owner-only operation. The trusted adapter must invoke the executor's full
/// FIDO2, hold, qualification and durable nonce admission for the supplied
/// plan digest. The returned callback rechecks that same manifest's custody,
/// trusted time and current hold before and after writing the intent. Neither
/// callback can be supplied by the request. There is no permissive adapter.
pub fn apply<F>(
    host: &mut Confined,
    request: &Request,
    evidence: &UndoEvidence,
    admit: impl FnOnce(&Sha256Hex) -> Result<(ActionManifest, F)>,
) -> Result<Receipt>
where
    F: FnMut(&Sha256Hex) -> Result<i64>,
{
    request.check_fix_receipt(&evidence.fix)?;
    if host.read_only {
        return Err(Rejected::new("confined_read_only"));
    }
    let journal = load(host, request, false)?;
    let pinned = Ready::check(host, request, &journal)?;
    let (manifest, mut recheck) = admit(&request.plan_digest()?)?;
    let digest = manifest.digest().map_err(|_| Rejected::new("undo_encoding"))?;
    let admitted_at = recheck(&digest)?;
    evidence.check_approval(request, &manifest, admitted_at)?;
    if present(host, &format!("undo-aborted-{digest}"))? {
        return Err(Rejected::new("undo_approval_replayed"));
    }
    let intent = Intent { manifest, admitted_at };
    let bytes = io(to_vec_serialize(&intent))?;
    publish(host, INTENT, &bytes)?;

    // Admission and durable writes can block. Revalidate after both.
    let journal = load(host, request, true)?;
    let now = recheck(&digest)?;
    if now < admitted_at {
        return Err(Rejected::new("undo_clock_reversed"));
    }
    evidence.check_approval(request, &intent.manifest, now)?;
    custody(host)?;
    let intent_pin = Pinned::record(host, INTENT, bytes.len(), &sha256_hex(&bytes))?;
    let journal_pin = Pinned::record(host, JOURNAL, JOURNAL_LIMITS.max_bytes, &request.applied_journal_sha256)?;
    let ready = Ready::check(host, request, &journal)?;
    // Hashing and journal I/O may have outlived approval. The last read
    // follows both hashes and precedes only descriptor and name checks.
    let commit_at = recheck(&digest)?;
    if commit_at < now {
        return Err(Rejected::new("undo_clock_reversed"));
    }
    evidence.check_approval(request, &intent.manifest, commit_at)?;
    let receipt = intent.receipt(request, commit_at, false, ReceiptId::new_v4())?;
    custody(host)?;
    if present(host, RECEIPT)? || present(host, &format!("undo-aborted-{digest}"))? {
        return Err(Rejected::new("undo_state_changed"));
    }
    intent_pin.still_named(&host.state, INTENT)?;
    journal_pin.still_named(&host.state, JOURNAL)?;
    pinned.unchanged(host, request)?;
    ready.unchanged(host, request)?;
    // One same-filesystem atomic replacement. The validated original inode
    // retains its owner and mode. There is no unlink or vacant-name window.
    io(fs::rename(fdpath(&host.state, VAULT), fdpath(&ready.parent, &ready.name)))?;
    finish(host, request, journal, receipt)
}

/// Resolution of an interrupted owner operation. Recovery never moves a
/// target or reuses authority. An unchanged target needs a fresh approval.
#[derive(Debug)]
pub enum Recovery {
    Unchanged,
    Restored(Box<Receipt>),
}

fn read_intent(host: &Confined, admitted_digest: &Sha256Hex) -> Result<Intent> {
    let raw = read_private(host, INTENT, Limits::MANIFEST.max_bytes)?;
    let intent: Intent = spud_proto::from_slice(&raw, &Limits::MANIFEST).map_err(|_| Rejected::new("undo_intent"))?;
    if &intent.digest()? != admitted_digest
        || io(to_vec_serialize(&intent))? != raw
        || intent.admitted_at < intent.manifest.signed_at
        || intent.admitted_at >= intent.manifest.not_after
    {
        return Err(Rejected::new("undo_intent"));
    }
    Ok(intent)
}

/// Supply the original admitted manifest digest from the independent nonce
/// ledger. A recovered receipt uses the trusted action-start timestamp. Only
/// the exact original inode at its intended path counts as a completed undo.
pub fn recover(
    host: &mut Confined,
    request: &Request,
    evidence: &UndoEvidence,
    admitted_digest: &Sha256Hex,
) -> Result<Recovery> {
    request.check_fix_receipt(&evidence.fix)?;
    if host.read_only {
        return Err(Rejected::new("confined_read_only"));
    }
    let journal = load(host, request, true)?;
    let intent = read_intent(host, admitted_digest)?;
    let raw = io(to_vec_serialize(&intent))?;
    evidence.check_approval(request, &intent.manifest, intent.admitted_at)?;
    if present(host, VAULT)? {
        Ready::check(host, request, &journal)?;
        let archived = format!("undo-aborted-{admitted_digest}");
        if !present(host, &archived)? {
            publish(host, &archived, &raw)?;
        }
        // A second crash may leave both names. Accept only our exact archive.
        if read_private(host, &archived, raw.len())? != raw || read_private(host, INTENT, raw.len())? != raw {
            return Err(Rejected::new("undo_recovery_conflict"));
        }
        io(fs::remove_file(fdpath(&host.state, INTENT)))?;
        io(host.state.sync_all())?;
        return Ok(Recovery::Unchanged);
    }
    let receipt = intent.receipt(request, intent.admitted_at, true, ReceiptId::new_v4())?;
    finish(host, request, journal, receipt).map(Box::new).map(Recovery::Restored)
}
