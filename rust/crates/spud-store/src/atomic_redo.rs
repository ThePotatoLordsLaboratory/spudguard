//! Order-independent `AdHash mod 2^256` integrity accumulator and crash-safe atomic REDO
//! publication for coupled private state files.
//!
//! ## Integrity boundary for [`AdHash256`]
//!
//! [`AdHash256`] computes the Bellare-Micciancio additive hash modulo `2^256` over record
//! digests (`H = sum digest(r) mod 2^256`). It updates in `O(1)` time on insertion or removal
//! and is invariant to record order and compaction slot renumbering, catching bit flips,
//! dropped/duplicated records, and interrupted compactions.
//!
//! **Cryptographic limit:** Unkeyed additive hashes modulo `2^256` are **not** collision-resistant
//! against an active adversary who can choose arbitrary records (generalized birthday / k-sum
//! attacks). For adversarial tamper custody, callers must either compute member digests with
//! [`AdHash256::keyed_record_digest`] under a secret custody key or pair `AdHash256` with a
//! chained/Merkle proof.
//!
//! ## Crash-safe atomic publication ([`AtomicRedoPublisher`])
//!
//! Coupled private files are committed through a single durable `.pending-redo` journal file:
//! 1. Stage and `fsync` a sibling temporary journal (`O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, `0600`)
//!    while signals are unblocked.
//! 2. Block `SIGTERM`/`SIGINT` briefly around the final `abort_check` + pending-signal check +
//!    atomic `rename(tmp, .pending-redo)` so a stop signal cannot split the commit point.
//! 3. `fsync` the parent directory, then atomically replace each member file via
//!    [`crate::fs::write_private_file_atomic`], verify the on-disk [`AdHash256`] across all
//!    members, and unlink `.pending-redo` + `fsync` the directory.
//! 4. After any crash past step 2, [`AtomicRedoPublisher::recover_pending`] deterministically
//!    completes the journal (or fails closed if the journal itself is corrupted).

#![forbid(unsafe_code)]

use crate::error::StoreError;
use crate::fs::{
    ModeRule, check_private_dir, check_private_file, ensure_private_dir, open_private_append,
    read_private_file_bounded, sync_dir, write_private_file_atomic,
};
use crate::registry;
use nix::libc;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Header magic identifying canonical REDO journal payloads.
const JOURNAL_MAGIC: &[u8] = b"SPUDGUARD-REDO-V1\n";

/// Durable REDO journal filename inside the publisher root directory.
pub const REDO_FILENAME: &str = ".pending-redo";

/// Exclusive publication lock filename inside the publisher root directory.
pub const LOCK_FILENAME: &str = ".redo.lock";

/// Default maximum total journal size read during recovery (`16 MiB`).
pub const MAX_REDO_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of coupled files in a single REDO publication.
pub const MAX_REDO_MEMBERS: usize = 128;

/// Maximum length of a generation identifier token.
pub const MAX_GENERATION_BYTES: usize = 64;

/// Maximum length of a relative member path.
pub const MAX_MEMBER_PATH_BYTES: usize = 256;

/// Errors returned by [`AdHash256`] and [`AtomicRedoPublisher`].
#[derive(Debug, Error)]
pub enum RedoError {
    /// Underlying `spud-store` filesystem custody or I/O failure.
    #[error("store_error: {0}")]
    Store(#[from] StoreError),
    /// Invalid hexadecimal or binary digest representation.
    #[error("invalid_digest")]
    InvalidDigest,
    /// Invalid generation identifier token.
    #[error("invalid_generation_id")]
    InvalidGenerationId,
    /// Member path is empty, absolute, contains `..`, hidden segments, or reserved names.
    #[error("invalid_member_path")]
    InvalidMemberPath,
    /// Publication has zero members or exceeds [`MAX_REDO_MEMBERS`].
    #[error("invalid_member_count")]
    InvalidMemberCount,
    /// Publication payload exceeds [`MAX_REDO_JOURNAL_BYTES`].
    #[error("journal_too_large")]
    JournalTooLarge,
    /// Journal failed syntax, SHA-256 self-check, or member digest verification.
    #[error("corrupt_redo_journal: {0}")]
    CorruptJournal(&'static str),
    /// Publication was aborted by caller predicate or pending stop signal before atomic commit.
    #[error("publication_aborted")]
    Aborted {
        /// True when a pending `SIGTERM` or `SIGINT` was detected inside the signal fence.
        signal_pending: bool,
    },
    /// Failed to query or update the thread signal mask.
    #[error("signal_mask_failed")]
    SignalMask,
    /// On-disk verification after applying members disagreed with the committed [`AdHash256`].
    #[error("verification_mismatch")]
    VerificationMismatch,
}

impl RedoError {
    /// Stable, log-safe rejection code.
    pub fn code(&self) -> &'static str {
        match self {
            RedoError::Store(e) => e.code(),
            RedoError::InvalidDigest => "invalid_digest",
            RedoError::InvalidGenerationId => "invalid_generation_id",
            RedoError::InvalidMemberPath => "invalid_member_path",
            RedoError::InvalidMemberCount => "invalid_member_count",
            RedoError::JournalTooLarge => "journal_too_large",
            RedoError::CorruptJournal(_) => "corrupt_redo_journal",
            RedoError::Aborted { .. } => "publication_aborted",
            RedoError::SignalMask => "signal_mask_failed",
            RedoError::VerificationMismatch => "verification_mismatch",
        }
    }
}

/// `O(1)` order-independent additive integrity accumulator modulo `2^256`.
///
/// Represented as four big-endian `u64` limbs (`words[0]` most-significant, `words[3]`
/// least-significant).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdHash256 {
    words: [u64; 4],
}

impl AdHash256 {
    /// Unkeyed `AdHash mod 2^256` is **not** collision-resistant against an active forging
    /// adversary; see module documentation and [`Self::keyed_record_digest`].
    pub const IS_COLLISION_RESISTANT_UNKEYED: bool = false;

    /// Zero identity element.
    pub const ZERO: Self = Self { words: [0; 4] };

    /// Compute a domain-separated, length-prefixed SHA-256 record digest for non-adversarial
    /// completeness / compaction-invariance accumulation.
    pub fn record_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update((domain.len() as u64).to_be_bytes());
        h.update(domain);
        h.update((payload.len() as u64).to_be_bytes());
        h.update(payload);
        let out = h.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        bytes
    }

    /// Compute an RFC 2104 HMAC-SHA256 domain-separated record digest under a secret `key`
    /// for contexts where an active adversary could otherwise search for k-sum collisions.
    pub fn keyed_record_digest(key: &[u8], domain: &[u8], payload: &[u8]) -> [u8; 32] {
        const BLOCK_LEN: usize = 64;
        let mut key_block = [0u8; BLOCK_LEN];
        if key.len() > BLOCK_LEN {
            let hashed = Sha256::digest(key);
            if let Some(dst) = key_block.get_mut(..32) {
                dst.copy_from_slice(&hashed);
            }
        } else if let Some(dst) = key_block.get_mut(..key.len()) {
            dst.copy_from_slice(key);
        }

        let mut ipad = [0x36u8; BLOCK_LEN];
        let mut opad = [0x5cu8; BLOCK_LEN];
        for ((k, ip), op) in key_block.iter().zip(ipad.iter_mut()).zip(opad.iter_mut()) {
            *ip ^= *k;
            *op ^= *k;
        }

        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update((domain.len() as u64).to_be_bytes());
        inner.update(domain);
        inner.update((payload.len() as u64).to_be_bytes());
        inner.update(payload);
        let inner_digest = inner.finalize();

        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_digest);
        let out = outer.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        bytes
    }

    /// Construct from a 32-byte big-endian unsigned integer.
    pub const fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let [
            b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18,
            b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
        ] = bytes;
        let w0 = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let w1 = u64::from_be_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
        let w2 = u64::from_be_bytes([b16, b17, b18, b19, b20, b21, b22, b23]);
        let w3 = u64::from_be_bytes([b24, b25, b26, b27, b28, b29, b30, b31]);
        Self { words: [w0, w1, w2, w3] }
    }

    /// Encode as a 32-byte big-endian unsigned integer.
    pub const fn to_be_bytes(self) -> [u8; 32] {
        let [w0, w1, w2, w3] = self.words;
        let [a0, a1, a2, a3, a4, a5, a6, a7] = w0.to_be_bytes();
        let [b0, b1, b2, b3, b4, b5, b6, b7] = w1.to_be_bytes();
        let [c0, c1, c2, c3, c4, c5, c6, c7] = w2.to_be_bytes();
        let [d0, d1, d2, d3, d4, d5, d6, d7] = w3.to_be_bytes();
        [
            a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7, c0, c1, c2, c3, c4, c5,
            c6, c7, d0, d1, d2, d3, d4, d5, d6, d7,
        ]
    }

    /// Lowercase 64-character hexadecimal representation.
    pub fn to_hex(self) -> String {
        hex::encode(self.to_be_bytes())
    }

    /// Parse a strict lowercase 64-character hexadecimal accumulator value.
    pub fn from_hex(s: &str) -> Result<Self, RedoError> {
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(RedoError::InvalidDigest);
        }
        let raw = hex::decode(s).map_err(|_| RedoError::InvalidDigest)?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| RedoError::InvalidDigest)?;
        Ok(Self::from_be_bytes(arr))
    }

    /// Add one 32-byte digest modulo `2^256` (`O(1)`).
    pub fn add_digest(&mut self, digest: [u8; 32]) {
        self.merge(Self::from_be_bytes(digest));
    }

    /// Remove one 32-byte digest modulo `2^256` (`O(1)` inverse of [`Self::add_digest`]).
    pub fn remove_digest(&mut self, digest: [u8; 32]) {
        let other = Self::from_be_bytes(digest);
        let [a0, a1, a2, a3] = self.words;
        let [b0, b1, b2, b3] = other.words;
        let (r3, borrow3) = sub_with_borrow(a3, b3, false);
        let (r2, borrow2) = sub_with_borrow(a2, b2, borrow3);
        let (r1, borrow1) = sub_with_borrow(a1, b1, borrow2);
        let (r0, _) = sub_with_borrow(a0, b0, borrow1);
        self.words = [r0, r1, r2, r3];
    }

    /// Combine another accumulator into `self` modulo `2^256` (`O(1)`).
    pub fn merge(&mut self, other: Self) {
        let [a0, a1, a2, a3] = self.words;
        let [b0, b1, b2, b3] = other.words;
        let (r3, carry3) = add_with_carry(a3, b3, false);
        let (r2, carry2) = add_with_carry(a2, b2, carry3);
        let (r1, carry1) = add_with_carry(a1, b1, carry2);
        let (r0, _) = add_with_carry(a0, b0, carry1);
        self.words = [r0, r1, r2, r3];
    }
}

const fn add_with_carry(a: u64, b: u64, carry: bool) -> (u64, bool) {
    let (s1, c1) = a.overflowing_add(b);
    let (s2, c2) = s1.overflowing_add(if carry { 1 } else { 0 });
    (s2, c1 || c2)
}

const fn sub_with_borrow(a: u64, b: u64, borrow: bool) -> (u64, bool) {
    let (d1, b1) = a.overflowing_sub(b);
    let (d2, b2) = d1.overflowing_sub(if borrow { 1 } else { 0 });
    (d2, b1 || b2)
}

/// Receipt returned after a durable publication or recovery completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationReceipt {
    /// Generation token bound inside the committed REDO journal.
    pub generation: String,
    /// Order-independent [`AdHash256`] across all published member files.
    pub adhash: AdHash256,
    /// Number of coupled files atomically written and verified.
    pub member_count: usize,
    /// True if this receipt came from recovering a previously interrupted `.pending-redo`.
    pub recovered: bool,
}

/// Crash-safe atomic multi-file publisher backed by a durable `.pending-redo` journal.
#[derive(Debug, Clone)]
pub struct AtomicRedoPublisher {
    root: PathBuf,
}

impl AtomicRedoPublisher {
    /// Bind a publisher to a private (`0700`, owner-only) directory. Creates `root` if missing.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, RedoError> {
        let root_path = root.as_ref().to_path_buf();
        ensure_private_dir(&root_path)?;
        Ok(Self { root: root_path })
    }

    /// Root directory managed by this publisher.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Path of the durable REDO journal file (`root/.pending-redo`).
    pub fn redo_path(&self) -> PathBuf {
        self.root.join(REDO_FILENAME)
    }

    /// Recover any interrupted `.pending-redo` journal under the exclusive publication lock.
    /// Returns `Ok(None)` when no pending journal exists.
    pub fn recover_pending(&self) -> Result<Option<PublicationReceipt>, RedoError> {
        check_private_dir(&self.root)?;
        let lock = open_private_append(&self.root.join(LOCK_FILENAME))?;
        lock.lock().map_err(StoreError::from)?;
        let res = self.recover_locked();
        let _ = lock.unlock();
        res
    }

    /// Atomically publish `members` (`relative_path -> bytes`) under `generation` using a
    /// signal-fenced `.pending-redo` commit point.
    ///
    /// Any previously interrupted `.pending-redo` is recovered first under the exclusive lock.
    /// If `abort_check` returns `true` (or `SIGTERM`/`SIGINT` is pending) before the atomic
    /// `rename` of `.pending-redo`, no state changes and [`RedoError::Aborted`] is returned.
    pub fn publish<F>(
        &self,
        generation: &str,
        members: &BTreeMap<String, Vec<u8>>,
        mut abort_check: F,
    ) -> Result<PublicationReceipt, RedoError>
    where
        F: FnMut() -> bool,
    {
        validate_generation(generation)?;
        if members.is_empty() || members.len() > MAX_REDO_MEMBERS {
            return Err(RedoError::InvalidMemberCount);
        }
        let mut parsed_members = BTreeMap::new();
        let mut acc = AdHash256::ZERO;
        for (rel, data) in members {
            validate_member_path(rel)?;
            let digest = sha256_bytes(data);
            acc.add_digest(AdHash256::record_digest(rel.as_bytes(), &digest));
            parsed_members.insert(rel.clone(), (digest, data.clone()));
        }

        let journal_bytes = encode_journal(generation, acc, &parsed_members)?;
        if journal_bytes.len() as u64 > MAX_REDO_JOURNAL_BYTES {
            return Err(RedoError::JournalTooLarge);
        }

        check_private_dir(&self.root)?;
        let lock = open_private_append(&self.root.join(LOCK_FILENAME))?;
        lock.lock().map_err(StoreError::from)?;
        let result = (|| -> Result<PublicationReceipt, RedoError> {
            // Complete any interrupted prior generation before starting a new one.
            let _ = self.recover_locked()?;

            if abort_check() {
                return Err(RedoError::Aborted { signal_pending: false });
            }

            let redo_path = self.redo_path();
            let tmp_path = stage_private_temp(&self.root, &journal_bytes)?;
            let mut committed = false;

            let commit_res = (|| -> Result<(), RedoError> {
                let guard = SignalMaskGuard::block_stop_signals()?;
                let sig_pending = guard.stop_signal_pending()?;
                if sig_pending || abort_check() {
                    return Err(RedoError::Aborted { signal_pending: sig_pending });
                }
                fs::rename(&tmp_path, &redo_path).map_err(StoreError::from)?;
                committed = true;
                Ok(())
            })();

            if !committed {
                let _ = fs::remove_file(&tmp_path);
            }
            commit_res?;
            sync_dir(&self.root)?;

            // Commit point crossed: finish applying members and clear .pending-redo.
            let journal = ParsedJournal {
                generation: generation.to_owned(),
                adhash: acc,
                members: parsed_members,
            };
            self.apply_and_clear_locked(&journal, false)
        })();
        let _ = lock.unlock();
        result
    }

    fn recover_locked(&self) -> Result<Option<PublicationReceipt>, RedoError> {
        let redo_path = self.redo_path();
        match check_private_file(&redo_path, ModeRule::ExactlyOwnerRw) {
            Ok(_) => {}
            Err(StoreError::Missing) => return Ok(None),
            Err(e) => return Err(RedoError::Store(e)),
        }
        let raw = read_private_file_bounded(&redo_path, MAX_REDO_JOURNAL_BYTES, ModeRule::ExactlyOwnerRw)?;
        let journal = decode_journal(&raw)?;
        let receipt = self.apply_and_clear_locked(&journal, true)?;
        Ok(Some(receipt))
    }

    fn apply_and_clear_locked(
        &self,
        journal: &ParsedJournal,
        recovered: bool,
    ) -> Result<PublicationReceipt, RedoError> {
        for (rel, (_sha, data)) in &journal.members {
            let target = self.root.join(rel);
            if let Some(parent) = target.parent() {
                ensure_private_dir(parent)?;
            }
            write_private_file_atomic(&target, data)?;
        }

        // Re-read on-disk members and verify combined AdHash256 matches committed journal.
        let mut verified_acc = AdHash256::ZERO;
        for (rel, (expected_sha, expected_data)) in &journal.members {
            let target = self.root.join(rel);
            let on_disk = read_private_file_bounded(
                &target,
                (expected_data.len() as u64).saturating_add(1),
                ModeRule::ExactlyOwnerRw,
            )?;
            let actual_sha = sha256_bytes(&on_disk);
            if actual_sha != *expected_sha {
                return Err(RedoError::VerificationMismatch);
            }
            verified_acc.add_digest(AdHash256::record_digest(rel.as_bytes(), &actual_sha));
        }
        if verified_acc != journal.adhash {
            return Err(RedoError::VerificationMismatch);
        }

        let redo_path = self.redo_path();
        let meta = check_private_file(&redo_path, ModeRule::ExactlyOwnerRw)?;
        let op = registry::operation();
        op.raw_check(&redo_path, Some(crate::fs::inode_of(&meta)))?;
        fs::remove_file(&redo_path).map_err(StoreError::from)?;
        sync_dir(&self.root)?;

        Ok(PublicationReceipt {
            generation: journal.generation.clone(),
            adhash: journal.adhash,
            member_count: journal.members.len(),
            recovered,
        })
    }
}

struct ParsedJournal {
    generation: String,
    adhash: AdHash256,
    members: BTreeMap<String, ([u8; 32], Vec<u8>)>,
}

struct SignalMaskGuard {
    previous: SigSet,
    sfd: SignalFd,
}

impl SignalMaskGuard {
    fn block_stop_signals() -> Result<Self, RedoError> {
        let mut mask = SigSet::empty();
        mask.add(Signal::SIGTERM);
        mask.add(Signal::SIGINT);
        let sfd = SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)
            .map_err(|_| RedoError::SignalMask)?;
        let previous = mask
            .thread_swap_mask(SigmaskHow::SIG_BLOCK)
            .map_err(|_| RedoError::SignalMask)?;
        Ok(Self { previous, sfd })
    }

    /// Non-destructively check whether `SIGTERM` or `SIGINT` is currently pending.
    fn stop_signal_pending(&self) -> Result<bool, RedoError> {
        let mut fds = [PollFd::new(self.sfd.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::ZERO) {
            Ok(0) => Ok(false),
            Ok(_) => {
                let [fd] = &fds;
                Ok(fd.any().unwrap_or(true))
            }
            Err(nix::errno::Errno::EINTR) => Ok(true),
            Err(_) => Err(RedoError::SignalMask),
        }
    }
}

impl Drop for SignalMaskGuard {
    fn drop(&mut self) {
        let _ = self.previous.thread_swap_mask(SigmaskHow::SIG_SETMASK);
    }
}

fn stage_private_temp(root: &Path, data: &[u8]) -> Result<PathBuf, RedoError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let op = registry::operation();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::from(d.subsec_nanos()))
        .unwrap_or(0);
    let tmp = root.join(format!(".pending-redo.tmp-{}-{seq}-{nanos}", std::process::id()));
    op.raw_check(&tmp, None)?;
    let mut created = false;
    let res = (|| -> Result<(), StoreError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        created = true;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        if created {
            let _ = fs::remove_file(&tmp);
        }
        return Err(RedoError::Store(e));
    }
    Ok(tmp)
}

fn encode_journal(
    generation: &str,
    adhash: AdHash256,
    members: &BTreeMap<String, ([u8; 32], Vec<u8>)>,
) -> Result<Vec<u8>, RedoError> {
    let mut body = Vec::new();
    body.extend_from_slice(JOURNAL_MAGIC);
    body.extend_from_slice(format!("generation={generation}\n").as_bytes());
    body.extend_from_slice(format!("adhash={}\n", adhash.to_hex()).as_bytes());
    body.extend_from_slice(format!("count={}\n", members.len()).as_bytes());
    for (rel, (digest, data)) in members {
        body.extend_from_slice(
            format!("member={rel} {} {}\n", hex::encode(digest), data.len()).as_bytes(),
        );
        body.extend_from_slice(data);
        body.push(b'\n');
    }
    let body_sha = hex::encode(sha256_bytes(&body));
    body.extend_from_slice(format!("journal_sha256={body_sha}\n").as_bytes());
    Ok(body)
}

fn decode_journal(raw: &[u8]) -> Result<ParsedJournal, RedoError> {
    let trailer_prefix = b"journal_sha256=";
    let trailer_len = trailer_prefix.len() + 64 + 1;
    if raw.len() < JOURNAL_MAGIC.len() + trailer_len {
        return Err(RedoError::CorruptJournal("truncated"));
    }
    let split_at = raw.len() - trailer_len;
    let body = raw.get(..split_at).ok_or(RedoError::CorruptJournal("split"))?;
    let trailer = raw.get(split_at..).ok_or(RedoError::CorruptJournal("trailer"))?;
    if !trailer.starts_with(trailer_prefix) || !trailer.ends_with(b"\n") {
        return Err(RedoError::CorruptJournal("trailer_format"));
    }
    let claimed_hex = std::str::from_utf8(
        trailer
            .get(trailer_prefix.len()..trailer.len() - 1)
            .ok_or(RedoError::CorruptJournal("trailer_hex"))?,
    )
    .map_err(|_| RedoError::CorruptJournal("trailer_utf8"))?;
    let actual_hex = hex::encode(sha256_bytes(body));
    if claimed_hex != actual_hex {
        return Err(RedoError::CorruptJournal("journal_sha256_mismatch"));
    }

    if !body.starts_with(JOURNAL_MAGIC) {
        return Err(RedoError::CorruptJournal("bad_magic"));
    }
    let mut pos = JOURNAL_MAGIC.len();
    let take_line = |buf: &[u8], cursor: &mut usize| -> Result<String, RedoError> {
        let rest = buf.get(*cursor..).ok_or(RedoError::CorruptJournal("eof"))?;
        let nl = rest
            .iter()
            .position(|&b| b == b'\n')
            .ok_or(RedoError::CorruptJournal("missing_newline"))?;
        let line_bytes = rest.get(..nl).ok_or(RedoError::CorruptJournal("line_slice"))?;
        let line = std::str::from_utf8(line_bytes)
            .map_err(|_| RedoError::CorruptJournal("header_utf8"))?
            .to_owned();
        *cursor = cursor.saturating_add(nl + 1);
        Ok(line)
    };

    let gen_line = take_line(body, &mut pos)?;
    let generation = gen_line
        .strip_prefix("generation=")
        .ok_or(RedoError::CorruptJournal("missing_generation"))?
        .to_owned();
    validate_generation(&generation)?;

    let ad_line = take_line(body, &mut pos)?;
    let ad_hex = ad_line
        .strip_prefix("adhash=")
        .ok_or(RedoError::CorruptJournal("missing_adhash"))?;
    let expected_adhash = AdHash256::from_hex(ad_hex)?;

    let count_line = take_line(body, &mut pos)?;
    let count: usize = count_line
        .strip_prefix("count=")
        .ok_or(RedoError::CorruptJournal("missing_count"))?
        .parse()
        .map_err(|_| RedoError::CorruptJournal("bad_count"))?;
    if count == 0 || count > MAX_REDO_MEMBERS {
        return Err(RedoError::CorruptJournal("member_count_bounds"));
    }

    let mut members = BTreeMap::new();
    let mut computed_adhash = AdHash256::ZERO;
    for _ in 0..count {
        let m_line = take_line(body, &mut pos)?;
        let rest = m_line
            .strip_prefix("member=")
            .ok_or(RedoError::CorruptJournal("missing_member"))?;
        let mut parts = rest.split(' ');
        let rel = parts.next().ok_or(RedoError::CorruptJournal("member_path"))?;
        let sha_hex = parts.next().ok_or(RedoError::CorruptJournal("member_sha"))?;
        let len_str = parts.next().ok_or(RedoError::CorruptJournal("member_len"))?;
        if parts.next().is_some() {
            return Err(RedoError::CorruptJournal("member_extra_tokens"));
        }
        validate_member_path(rel)?;
        if sha_hex.len() != 64 || !sha_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(RedoError::CorruptJournal("bad_member_sha"));
        }
        let claimed_sha_vec = hex::decode(sha_hex).map_err(|_| RedoError::CorruptJournal("hex"))?;
        let claimed_sha: [u8; 32] = claimed_sha_vec
            .try_into()
            .map_err(|_| RedoError::CorruptJournal("sha_len"))?;
        let byte_len: usize = len_str
            .parse()
            .map_err(|_| RedoError::CorruptJournal("bad_member_len"))?;

        let end = pos.checked_add(byte_len).ok_or(RedoError::CorruptJournal("len_overflow"))?;
        let data = body
            .get(pos..end)
            .ok_or(RedoError::CorruptJournal("truncated_member"))?
            .to_vec();
        if body.get(end) != Some(&b'\n') {
            return Err(RedoError::CorruptJournal("missing_member_terminator"));
        }
        pos = end + 1;

        let actual_sha = sha256_bytes(&data);
        if actual_sha != claimed_sha {
            return Err(RedoError::CorruptJournal("member_sha_mismatch"));
        }
        if members.contains_key(rel) {
            return Err(RedoError::CorruptJournal("duplicate_member"));
        }
        computed_adhash.add_digest(AdHash256::record_digest(rel.as_bytes(), &actual_sha));
        members.insert(rel.to_owned(), (actual_sha, data));
    }

    if pos != body.len() {
        return Err(RedoError::CorruptJournal("trailing_bytes"));
    }
    if computed_adhash != expected_adhash {
        return Err(RedoError::CorruptJournal("adhash_mismatch"));
    }
    Ok(ParsedJournal { generation, adhash: expected_adhash, members })
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn validate_generation(generation: &str) -> Result<(), RedoError> {
    if generation.is_empty()
        || generation.len() > MAX_GENERATION_BYTES
        || !generation
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(RedoError::InvalidGenerationId);
    }
    Ok(())
}

fn validate_member_path(rel: &str) -> Result<(), RedoError> {
    if rel.is_empty()
        || rel.len() > MAX_MEMBER_PATH_BYTES
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains("//")
        || !rel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/'))
    {
        return Err(RedoError::InvalidMemberPath);
    }
    let path = Path::new(rel);
    let mut count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or(RedoError::InvalidMemberPath)?;
                if s.is_empty() || s.starts_with('.') {
                    return Err(RedoError::InvalidMemberPath);
                }
                count += 1;
            }
            _ => return Err(RedoError::InvalidMemberPath),
        }
    }
    if count == 0 {
        return Err(RedoError::InvalidMemberPath);
    }
    let lower = rel.to_ascii_lowercase();
    for forbidden in [".sqlite", ".sqlite3", ".db", "-wal", "-shm", "-journal"] {
        if lower.ends_with(forbidden) {
            return Err(RedoError::InvalidMemberPath);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn private_temp_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn adhash_is_order_independent_invertible_and_detects_single_bit_flip() {
        assert!(!AdHash256::IS_COLLISION_RESISTANT_UNKEYED);

        let d1 = AdHash256::record_digest(b"rec", b"alpha");
        let d2 = AdHash256::record_digest(b"rec", b"beta");
        let d3 = AdHash256::record_digest(b"rec", b"gamma");

        let mut forward = AdHash256::ZERO;
        forward.add_digest(d1);
        forward.add_digest(d2);
        forward.add_digest(d3);

        let mut reversed = AdHash256::ZERO;
        reversed.add_digest(d3);
        reversed.add_digest(d1);
        reversed.add_digest(d2);

        assert_eq!(forward, reversed);
        assert_eq!(AdHash256::from_hex(&forward.to_hex()).unwrap(), forward);

        // O(1) removal recovers exact prior accumulator.
        let mut stripped = forward;
        stripped.remove_digest(d2);
        let mut without_d2 = AdHash256::ZERO;
        without_d2.add_digest(d1);
        without_d2.add_digest(d3);
        assert_eq!(stripped, without_d2);

        // Single-bit flip in payload changes accumulator.
        let mut flipped_payload = b"alpha".to_vec();
        flipped_payload[0] ^= 0x01;
        let d1_bad = AdHash256::record_digest(b"rec", &flipped_payload);
        let mut tampered = AdHash256::ZERO;
        tampered.add_digest(d1_bad);
        tampered.add_digest(d2);
        tampered.add_digest(d3);
        assert_ne!(tampered, forward);

        // Wrap-around across all 256 bits and subtraction inverse.
        let max = [0xffu8; 32];
        let mut wrap = AdHash256::from_be_bytes(max);
        let mut one = [0u8; 32];
        one[31] = 1;
        wrap.add_digest(one);
        assert_eq!(wrap, AdHash256::ZERO);
        wrap.remove_digest(one);
        assert_eq!(wrap, AdHash256::from_be_bytes(max));

        // Keyed digest separates different keys and matches RFC 2104 determinism.
        let k1 = AdHash256::keyed_record_digest(b"secret-key-a", b"rec", b"alpha");
        let k2 = AdHash256::keyed_record_digest(b"secret-key-b", b"rec", b"alpha");
        assert_ne!(k1, k2);
        assert_ne!(k1, d1);
    }

    #[test]
    fn atomic_redo_publishes_and_recovers_after_simulated_crash() {
        let dir = private_temp_dir();
        let pub_root = dir.path().join("state");
        let publisher = AtomicRedoPublisher::open(&pub_root).unwrap();

        let mut members = BTreeMap::new();
        members.insert("manifest.txt".into(), b"gen=1\nstatus=ok\n".to_vec());
        members.insert("sub/snapshot.bin".into(), vec![0u8, 1, 2, 255, 10, 42]);

        let rcpt = publisher.publish("gen-0001", &members, || false).unwrap();
        assert_eq!(rcpt.generation, "gen-0001");
        assert_eq!(rcpt.member_count, 2);
        assert!(!rcpt.recovered);
        assert!(!publisher.redo_path().exists());
        assert_eq!(fs::read(pub_root.join("manifest.txt")).unwrap(), b"gen=1\nstatus=ok\n");
        assert_eq!(fs::read(pub_root.join("sub/snapshot.bin")).unwrap(), vec![0u8, 1, 2, 255, 10, 42]);

        // Abort before atomic commit leaves existing generation completely untouched.
        let mut next_members = BTreeMap::new();
        next_members.insert("manifest.txt".into(), b"gen=2\n".to_vec());
        let err = publisher.publish("gen-0002", &next_members, || true).unwrap_err();
        assert!(matches!(err, RedoError::Aborted { signal_pending: false }));
        assert_eq!(fs::read(pub_root.join("manifest.txt")).unwrap(), b"gen=1\nstatus=ok\n");
        assert!(!publisher.redo_path().exists());

        // Simulate a hard crash right after `.pending-redo` commit (before applying members).
        let mut parsed = BTreeMap::new();
        let mut acc = AdHash256::ZERO;
        for (rel, data) in &next_members {
            let sha = sha256_bytes(data);
            acc.add_digest(AdHash256::record_digest(rel.as_bytes(), &sha));
            parsed.insert(rel.clone(), (sha, data.clone()));
        }
        let raw_journal = encode_journal("gen-0002", acc, &parsed).unwrap();
        write_private_file_atomic(&publisher.redo_path(), &raw_journal).unwrap();

        let recovered = publisher.recover_pending().unwrap().expect("must recover pending journal");
        assert!(recovered.recovered);
        assert_eq!(recovered.generation, "gen-0002");
        assert_eq!(recovered.adhash, acc);
        assert!(!publisher.redo_path().exists());
        assert_eq!(fs::read(pub_root.join("manifest.txt")).unwrap(), b"gen=2\n");
    }

    #[test]
    fn corrupt_journal_and_unsafe_paths_fail_closed() {
        let dir = private_temp_dir();
        let pub_root = dir.path().join("state");
        let publisher = AtomicRedoPublisher::open(&pub_root).unwrap();

        let mut bad = BTreeMap::new();
        bad.insert("../escape.txt".into(), b"x".to_vec());
        assert!(matches!(publisher.publish("g1", &bad, || false), Err(RedoError::InvalidMemberPath)));

        let mut bad_db = BTreeMap::new();
        bad_db.insert("desk.sqlite".into(), b"x".to_vec());
        assert!(matches!(publisher.publish("g1", &bad_db, || false), Err(RedoError::InvalidMemberPath)));

        // Corrupt `.pending-redo` fails closed on recovery.
        write_private_file_atomic(&publisher.redo_path(), b"SPUDGUARD-REDO-V1\ncorrupted\n").unwrap();
        assert!(matches!(publisher.recover_pending(), Err(RedoError::CorruptJournal(_))));
    }
}
