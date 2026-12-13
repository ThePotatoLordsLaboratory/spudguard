//! spudctl receipts: a hash chain of [`spud_proto::types::Receipt`] documents,
//! one owner-only file each (`<seq:08>-<kind>.json`, canonical JSON + `\n`) in
//! `<state_dir>/receipts`. Appends hold an exclusive lock on `.lock` and never
//! overwrite. `spudctl receipt verify` checks every file's shape, canonical
//! encoding, sequence and chain links.

use crate::error::{CtlError, Result, ensure, rej};
use spud_proto::strict::Limits;
use spud_proto::types::receipt::{RECEIPT_SCHEMA_V1, stderr_tail};
use spud_proto::types::{Receipt, ReceiptId, ReceiptResult, Timestamp};
use spud_proto::{Sha256Hex, Value};
use spud_store::fs::ModeRule;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Maximum bytes of one receipt file.
pub const MAX_RECEIPT_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum receipts in one chain.
pub const MAX_RECEIPTS: usize = 100_000;
/// Strict parser limits for receipts.
pub const RECEIPT_LIMITS: Limits = Limits::with_max_bytes(4 * 1024 * 1024);

/// A receipt being built.
#[derive(Clone, Debug)]
pub struct Draft {
    /// Kind code (`stage`, `qualify`, `promote`, `rollback`, `install`, `deadman_rollback`).
    pub kind: &'static str,
    /// Digest of the inputs.
    pub inputs_sha256: Sha256Hex,
    /// Digest of captured output, if any.
    pub captured_output_sha256: Option<Sha256Hex>,
    /// Raw stderr to tail (sanitised and bounded on build).
    pub stderr: Vec<u8>,
    /// Outcome.
    pub result: ReceiptResult,
    /// Reason code for refusals/failures.
    pub reason: Option<&'static str>,
    /// Release manifest / inventory digest.
    pub manifest_digest: Option<Sha256Hex>,
    /// Structured details (≤ 64 keys).
    pub details: BTreeMap<String, Value>,
}

/// The stderr bytes as the receipt shows them: characters that hide text or change its
/// reading order become `?`, as `stderr_tail` already does for control characters.
fn shown_stderr(raw: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(raw).chars().map(|c| if crate::text::is_format_char(c) { '?' } else { c }).collect::<String>().into_bytes()
}

impl Draft {
    /// New draft.
    pub fn new(kind: &'static str, inputs_sha256: Sha256Hex) -> Self {
        Draft {
            kind,
            inputs_sha256,
            captured_output_sha256: None,
            stderr: Vec::new(),
            result: ReceiptResult::Ok,
            reason: None,
            manifest_digest: None,
            details: BTreeMap::new(),
        }
    }

    /// Set a detail.
    pub fn set(&mut self, key: &str, v: impl Into<Value>) {
        self.details.insert(key.to_owned(), v.into());
    }

    /// Build the receipt.
    pub fn build(&self, now_unix: f64, prev: Sha256Hex) -> Result<Receipt> {
        let r = Receipt {
            schema: RECEIPT_SCHEMA_V1.into(),
            receipt_id: ReceiptId::new_v4(),
            kind: self.kind.into(),
            created_at: Timestamp::from_secs_f64(now_unix)?,
            inputs_sha256: self.inputs_sha256.clone(),
            captured_output_sha256: self.captured_output_sha256.clone(),
            stderr_tail: stderr_tail(&shown_stderr(&self.stderr)),
            result: self.result,
            reason: self.reason.map(str::to_owned),
            manifest_digest: self.manifest_digest.clone(),
            prev_receipt_sha256: prev,
            signer: None,
            details: self.details.clone(),
        };
        r.validate()?;
        Ok(r)
    }
}

/// One verified receipt in a chain.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Sequence number (1-based).
    pub seq: u64,
    /// File path.
    pub path: PathBuf,
    /// Parsed receipt.
    pub receipt: Receipt,
    /// Its digest (the next receipt's `prev_receipt_sha256`).
    pub digest: Sha256Hex,
}

/// Canonical bytes of a receipt as stored.
pub fn encode(r: &Receipt) -> Result<Vec<u8>> {
    let mut v = spud_proto::canonical::to_vec_serialize(r)?;
    v.push(b'\n');
    Ok(v)
}

/// Parse and check one stored receipt: strict JSON, exact fields, shape, and
/// byte-for-byte canonical encoding.
pub fn decode(bytes: &[u8]) -> Result<(Receipt, Sha256Hex)> {
    let r: Receipt = spud_proto::from_slice(bytes, &RECEIPT_LIMITS)?;
    r.validate()?;
    ensure(encode(&r)? == bytes, "receipt_not_canonical")?;
    let d = r.digest()?;
    Ok((r, d))
}

fn parse_name(name: &str) -> Option<(u64, &str)> {
    let stem = name.strip_suffix(".json")?;
    let (seq, kind) = stem.split_once('-')?;
    if seq.len() != 8 || !seq.bytes().all(|b| b.is_ascii_digit()) || !spud_proto::Rejected::is_valid_code(kind) {
        return None;
    }
    Some((seq.parse().ok()?, kind))
}

/// The receipt chain directory.
#[derive(Clone, Debug)]
pub struct ReceiptStore {
    dir: PathBuf,
}

impl ReceiptStore {
    /// Use an existing private directory (read-only use; never creates).
    pub fn open_existing(dir: &Path) -> Result<Self> {
        spud_store::fs::check_private_dir(dir)?;
        Ok(ReceiptStore { dir: dir.to_path_buf() })
    }

    /// Create the private (0700) directory if needed.
    pub fn open_or_create(dir: &Path) -> Result<Self> {
        spud_store::fs::ensure_private_dir(dir)?;
        Ok(ReceiptStore { dir: dir.to_path_buf() })
    }

    /// Directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Load and verify the whole chain.
    pub fn load(&self) -> Result<Vec<Entry>> {
        verify_dir(&self.dir)
    }

    fn lock(&self) -> Result<spud_store::fs::PrivateAppend> {
        let f = spud_store::fs::open_private_append(&self.dir.join(".lock"))?;
        f.lock()?;
        Ok(f)
    }

    /// Try to lock for up to `attempts` × `wait_ms` (the dead-man must never block forever).
    fn lock_bounded(&self, attempts: u32, wait: &mut dyn FnMut()) -> Result<spud_store::fs::PrivateAppend> {
        let f = spud_store::fs::open_private_append(&self.dir.join(".lock"))?;
        for _ in 0..attempts {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(std::fs::TryLockError::WouldBlock) => wait(),
                Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
            }
        }
        Err(rej("receipt_lock_busy"))
    }

    /// Append under the lock: verify the chain, link, write `O_EXCL`-fresh, fsync.
    pub fn append(&self, draft: &Draft, now_unix: f64) -> Result<Entry> {
        let _guard = self.lock()?;
        self.append_locked(draft, now_unix)
    }

    /// Append with a bounded lock wait.
    pub fn append_bounded(&self, draft: &Draft, now_unix: f64, attempts: u32, wait: &mut dyn FnMut()) -> Result<Entry> {
        let _guard = self.lock_bounded(attempts, wait)?;
        self.append_locked(draft, now_unix)
    }

    fn append_locked(&self, draft: &Draft, now_unix: f64) -> Result<Entry> {
        let chain = self.load()?;
        ensure(chain.len() < MAX_RECEIPTS, "receipt_chain_full")?;
        let (seq, prev) = match chain.last() {
            Some(e) => (e.seq.saturating_add(1), e.digest.clone()),
            None => (1, Sha256Hex::zero()),
        };
        let receipt = draft.build(now_unix, prev)?;
        let bytes = encode(&receipt)?;
        let path = self.dir.join(format!("{seq:08}-{}.json", draft.kind));
        // Under the writer lock nothing else creates receipt files; refuse if one exists anyway.
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(rej("receipt_exists")),
        }
        spud_store::fs::write_private_file_atomic(&path, &bytes)?;
        let digest = receipt.digest()?;
        Ok(Entry { seq, path, receipt, digest })
    }
}

/// Verify a receipt directory: names `<seq:08>-<kind>.json` contiguous from 1, each
/// file private, strict, canonical and valid, its kind matching the name, and each
/// `prev_receipt_sha256` equal to the previous digest. Dotfiles (`.lock`, temporaries)
/// are ignored; any other file is refused.
pub fn verify_dir(dir: &Path) -> Result<Vec<Entry>> {
    spud_store::fs::check_private_dir(dir)?;
    let mut names: Vec<(u64, String)> = Vec::new();
    for ent in std::fs::read_dir(dir)? {
        let ent = ent?;
        let name = ent.file_name().into_string().map_err(|_| rej("receipt_unexpected_file"))?;
        if name.starts_with('.') {
            continue;
        }
        let (seq, _) = parse_name(&name).ok_or_else(|| rej("receipt_unexpected_file"))?;
        names.push((seq, name));
        ensure(names.len() <= MAX_RECEIPTS, "receipt_chain_full")?;
    }
    names.sort();
    let mut out: Vec<Entry> = Vec::with_capacity(names.len());
    for (i, (seq, name)) in names.into_iter().enumerate() {
        ensure(seq == (i as u64).saturating_add(1), "receipt_sequence_gap")?;
        let path = dir.join(&name);
        let bytes = spud_store::fs::read_private_file_bounded(&path, MAX_RECEIPT_BYTES, ModeRule::OwnerOnly)?;
        let (receipt, digest) = decode(&bytes)?;
        let kind = parse_name(&name).map(|(_, k)| k).unwrap_or("");
        ensure(receipt.kind == kind, "receipt_kind_mismatch")?;
        receipt.follows(out.last().map(|e| &e.receipt))?;
        out.push(Entry { seq, path, receipt, digest });
    }
    Ok(out)
}

/// Verify one receipt file (shape, canonical form) and optionally its digest.
pub fn verify_file(path: &Path, expect: Option<&Sha256Hex>) -> Result<Entry> {
    let bytes = spud_store::fs::read_private_file_bounded(path, MAX_RECEIPT_BYTES, ModeRule::OwnerOnly)?;
    let (receipt, digest) = decode(&bytes)?;
    if let Some(e) = expect {
        ensure(&digest == e, "receipt_digest_mismatch")?;
    }
    let seq = path.file_name().and_then(|n| n.to_str()).and_then(parse_name).map(|(s, _)| s).unwrap_or(0);
    Ok(Entry { seq, path: path.to_path_buf(), receipt, digest })
}

/// A detail value as a string.
pub fn detail_str<'a>(r: &'a Receipt, key: &str) -> Option<&'a str> {
    r.details.get(key).and_then(Value::as_str)
}

/// The latest receipt of `kind` matching `pred`.
pub fn latest<'a>(chain: &'a [Entry], kind: &str, pred: impl Fn(&Receipt) -> bool) -> Option<&'a Entry> {
    chain.iter().rev().find(|e| e.receipt.kind == kind && pred(&e.receipt))
}

/// Convert a store/proto error for a receipt into the crate error (helper for `?`).
pub fn as_ctl(e: impl Into<CtlError>) -> CtlError {
    e.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    fn draft(kind: &'static str) -> Draft {
        let mut d = Draft::new(kind, spud_proto::digest::sha256_hex(b"inputs"));
        d.set("release_id", "ab".repeat(32));
        d
    }

    #[test]
    fn chain_appends_and_verifies() {
        let d = dir();
        let store = ReceiptStore::open_existing(d.path()).unwrap();
        let a = store.append(&draft("stage"), 1_700_000_000.5).unwrap();
        let b = store.append(&draft("qualify"), 1_700_000_001.25).unwrap();
        assert_eq!(a.seq, 1);
        assert_eq!(b.seq, 2);
        assert_eq!(b.receipt.prev_receipt_sha256, a.digest);
        let chain = verify_dir(d.path()).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(verify_file(&b.path, Some(&b.digest)).unwrap().seq, 2);
        assert_eq!(verify_file(&b.path, Some(&a.digest)).unwrap_err().code(), "receipt_digest_mismatch");
        let mode = std::fs::metadata(&a.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn tampered_reordered_or_missing_receipts_fail_verification() {
        let d = dir();
        let store = ReceiptStore::open_existing(d.path()).unwrap();
        let a = store.append(&draft("stage"), 1_700_000_000.0).unwrap();
        let b = store.append(&draft("promote"), 1_700_000_100.0).unwrap();
        // Tamper with the first receipt's details, keeping canonical form: the chain breaks.
        let mut r = a.receipt.clone();
        r.details.insert("release_id".into(), Value::from("cd".repeat(32)));
        spud_store::fs::write_private_file_atomic(&a.path, &encode(&r).unwrap()).unwrap();
        assert_eq!(verify_dir(d.path()).unwrap_err().code(), "receipt_chain_break");
        // Non-canonical bytes are refused.
        let mut bytes = encode(&b.receipt).unwrap();
        bytes.insert(1, b' ');
        spud_store::fs::write_private_file_atomic(&b.path, &bytes).unwrap();
        assert_eq!(verify_file(&b.path, None).unwrap_err().code(), "receipt_not_canonical");
        // A gap in the sequence is refused.
        std::fs::remove_file(&a.path).unwrap();
        assert_eq!(verify_dir(d.path()).unwrap_err().code(), "receipt_sequence_gap");
    }

    #[test]
    fn unexpected_files_and_wide_modes_are_refused() {
        let d = dir();
        let store = ReceiptStore::open_existing(d.path()).unwrap();
        let a = store.append(&draft("stage"), 1_700_000_000.0).unwrap();
        std::fs::set_permissions(&a.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(verify_dir(d.path()).unwrap_err().code(), "file_permissions");
        std::fs::set_permissions(&a.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(d.path().join("notes.txt"), b"x").unwrap();
        assert_eq!(verify_dir(d.path()).unwrap_err().code(), "receipt_unexpected_file");
    }

    #[test]
    fn failed_receipts_require_a_reason() {
        let mut d = draft("promote");
        d.result = ReceiptResult::Failed;
        assert_eq!(d.build(1.0, Sha256Hex::zero()).unwrap_err().code(), "receipt_reason_required");
        d.reason = Some("drain_timeout");
        assert!(d.build(1.0, Sha256Hex::zero()).is_ok());
    }

    #[test]
    fn bounded_lock_gives_up() {
        let d = dir();
        let store = ReceiptStore::open_existing(d.path()).unwrap();
        let held = store.lock().unwrap();
        let mut waits = 0;
        let r = store.append_bounded(&draft("deadman_rollback"), 1.0, 3, &mut || waits += 1);
        assert_eq!(r.unwrap_err().code(), "receipt_lock_busy");
        assert_eq!(waits, 3);
        drop(held);
        assert!(store.append_bounded(&draft("deadman_rollback"), 1.0, 3, &mut || ()).is_ok());
    }

    proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let _ = decode(&bytes);
        }

        #[test]
        fn receipt_names_parse_strictly(s in "[0-9a-z_.-]{0,32}") {
            if let Some((seq, kind)) = parse_name(&s) {
                prop_assert!(seq <= 99_999_999);
                prop_assert!(spud_proto::Rejected::is_valid_code(kind));
            }
        }
    }
}
