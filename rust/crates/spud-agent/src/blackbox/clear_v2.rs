//! Local v2 transaction. Ticket admission has no production caller yet.
//!
//! The ring directory is private to the sensor's account (mode 0700, files
//! 0600, checked on open). A party able to create or alter a file there can
//! delete any segment directly; it is a compromised sensor, the same boundary
//! as for the proof reports. A key held by the same account
//! would add nothing against that party. What recovery must still guarantee
//! is against ACCIDENT, not forgery.
//!
//! Delivery requirements:
//! D1. Every opener holds exclusive ownership from startup cleanup through Drop.
//!     Out-of-instance ring mutation, including legacy staging where it takes
//!     part in custody, and hold, pull and proof publication (including proof
//!     invalidation) serialize through the intent commit.
//! D2. Admission runs only on the supervisor's ring owner.
//! D3. Measure one sealed-segment rehash and synchronous writes against the turn,
//!     half a CPU core and 32,000,000 bytes combined RSS before adding a caller.
//! D4. Prevent rollback of rings with a v2 journal to readers that reject it,
//!     through a compatible on-disk shape or an installer fence.
//! D5. Define manager reporting for local holds, unresolved outcomes and
//!     retention of only eight receipts.
//! D6. The supervisor reopens the ring after quarantine. Delivery decides
//!     what that reopen counts as (clean or unclean for the epoch).

use super::{proof::clear_v2 as proof_cut, *};
use nix::{
    errno::Errno,
    fcntl::{AtFlags, OFlag, open, openat, renameat},
    sys::stat::{FileStat, Mode, SFlag, fstat, fstatat},
    unistd::{UnlinkatFlags, unlinkat},
};
use spud_wire::clear_v2::{
    BlackboxClearResultV2 as Receipt, BlackboxClearTicketV2 as Ticket, CLEAR_RESULT_V2_SCHEMA, ClearRefusal as Refusal,
    ClearResultStatus as Status, MAX_CLEAR_V2_BYTES,
};

const INTENT: &str = "clear-intent-v2.json";
const HOLD: &str = "clear-hold-v2";
pub(super) const FORMAT_LATCH: &str = "clear-v2-custody-required";
const FORMAT_VERSION: &[u8] = b"spudguard.blackbox.custody.v1\n";
const DAY_MS: i64 = 86_400_000;
const JOURNAL_LEN: usize = 8;
// Bound the independent rolling charge history even if a caller sets an unusually high quota.
const MAX_CHARGES: usize = 1024;
const MAX_INTENT: u64 = (2 * MAX_CLEAR_V2_BYTES + 4096) as u64;
const MAX_REFUSAL_PREFIX: usize = 128;

fn report_admission_table_exists(db: &Connection) -> Result<bool, AgentError> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='blackbox_report_admission')",
        [],
        |row| row.get(0),
    )?)
}

pub(super) fn report_admitted(
    db: &Connection,
    epoch: &str,
    rseq: u64,
    event: &AgentEvent,
) -> Result<bool, AgentError> {
    if rseq == 0 || !report_admission_table_exists(db)? {
        return Ok(false);
    }
    let rseq = i64::try_from(rseq).map_err(|_| reject("blackbox_report_seq"))?;
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM blackbox_report_admission
         WHERE box_epoch=?1 AND report_no=?2 AND event_id=?3)",
        (epoch, rseq, event.id().as_str()),
        |row| row.get(0),
    )?)
}

pub(super) fn record_report_admission(
    tx: &Connection,
    epoch: &str,
    rseq: u64,
    event: &AgentEvent,
) -> Result<(), AgentError> {
    let rseq = i64::try_from(rseq).map_err(|_| reject("blackbox_report_seq"))?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS blackbox_report_admission (
            box_epoch TEXT NOT NULL,
            report_no INTEGER NOT NULL,
            event_id TEXT NOT NULL,
            PRIMARY KEY (box_epoch, report_no)
        ) WITHOUT ROWID",
    )?;
    tx.execute(
        "INSERT INTO blackbox_report_admission(box_epoch,report_no,event_id) VALUES(?1,?2,?3)",
        (epoch, rseq, event.id().as_str()),
    )?;
    Ok(())
}

pub(super) fn prune_report_admissions(db: &Connection, manifest: &Manifest) -> Result<(), AgentError> {
    if !report_admission_table_exists(db)? {
        return Ok(());
    }
    let mut keys = Vec::new();
    for report in manifest.unreported.iter().filter(|report| report.rseq != 0) {
        // The event ID covers the payload and report number, independent of time.
        let event = report.event(&manifest.epoch, report.rseq, 0)?;
        keys.push((report.rseq, event.id().as_str().to_owned()));
    }
    if let Some(result) = &manifest.clear_v2_result {
        keys.push((result.report_seq, result.event_id.clone()));
    }
    let keys = serde_json::to_string(&keys).map_err(|_| reject("blackbox_report_admission_keys"))?;
    db.execute(
        "DELETE FROM blackbox_report_admission WHERE box_epoch<>?1 OR (report_no,event_id) NOT IN
         (SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]') FROM json_each(?2))",
        (&manifest.epoch, keys),
    )?;
    Ok(())
}

pub(super) enum OpenMode<'a> {
    Ordinary,
    Custody {
        device: DeviceId,
        recovery_spool: &'a dyn Fn() -> Result<SpoolSink<'a>, AgentError>,
    },
}

pub(crate) struct RingOwner {
    dir: File,
    pub(super) latched: bool,
    /// Ancestry observed at startup. Slice 6 must refuse to write the marker when false.
    /// Later opens resolve their paths independently.
    pub(super) state_path_trusted: bool,
}

impl RingOwner {
    #[cfg(test)]
    pub(super) fn acquire(path: &Path, state_path_trusted: bool) -> Result<Self, AgentError> {
        Self::acquire_with_ancestry(path, Ok(state_path_trusted))
    }

    pub(super) fn acquire_with_ancestry(
        path: &Path,
        ancestry: std::io::Result<bool>,
    ) -> Result<Self, AgentError> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY | nix::libc::O_CLOEXEC)
            .open(path)?;
        dir.try_lock().map_err(|_| reject("blackbox_clear_writer_busy"))?;
        #[cfg(test)]
        AFTER_RING_LOCK.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook(path);
            }
        });
        // The marker is looked for in the directory this owner holds, never by the name
        // again: whatever the name points at meanwhile cannot change the answer.
        let latched = marker_in(&dir)?;
        let state_path_trusted = if latched { ancestry? } else { ancestry.unwrap_or(false) };
        if latched && marker_content(&dir).as_deref() != Some(FORMAT_VERSION) {
            return Err(reject("blackbox_clear_format_latch"));
        }
        // Presence and content are facts about the held directory. The owner is the ring's
        // owner only while the name is still this very directory.
        let held = fstat(&dir)?;
        if !nix::sys::stat::lstat(path).is_ok_and(|named| named.st_dev == held.st_dev && named.st_ino == held.st_ino) {
            return Err(reject("blackbox_clear_ring_changed"));
        }
        Ok(Self { dir, latched, state_path_trusted })
    }

    pub(super) fn validate_recovery(&self, path: &Path, config: &BlackboxConfig) -> Result<(), AgentError> {
        if self.latched {
            if !config.enabled || !config.proof_reports || config.on_full != OnFull::KeepOldest
                || config.clear_key.is_none()
            {
                return Err(reject("blackbox_clear_recovery_config"));
            }
            if entry_present(&path.join(CLEAR_INTENT_FILE))? {
                return Err(reject("blackbox_clear_legacy_intent"));
            }
        }
        Ok(())
    }

    pub(super) fn into_custody(self, device: DeviceId) -> Box<Custody> {
        Box::new(Custody {
            dir: self.dir,
            latched: self.latched,
            state_path_trusted: self.state_path_trusted,
            result_admitted: false,
            last_health: None,
            device,
            proof_db: None,
            manifest_unreadable_at_open: false,
            pending: None,
            intent_may_be_absent: false,
            reopen_required: false,
        })
    }
}

fn entry_present(path: &Path) -> Result<bool, AgentError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// What lies at the ring's name.
pub(super) enum RingName {
    /// Nothing.
    Absent,
    /// Something that is neither a directory nor a link: nothing can lie under it, so there
    /// is no marker, as in a state directory with no ring.
    NotADirectory,
    /// A directory, with or without the marker in it.
    Directory { marked: bool },
    /// A link. No owner can hold it, and this read does not look through it.
    Link,
}

/// Read what lies at the ring's name from ONE opened entry. The kind of the entry and the
/// marker's presence are answered by that entry, never by a second lookup of the name, so a
/// name that changes between two looks cannot make a marked ring read as unmarked.
pub(super) fn ring_name(dir: &Path) -> std::io::Result<RingName> {
    let entry = match open(dir, OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::empty()) {
        Ok(entry) => entry,
        Err(Errno::ENOENT) => return Ok(RingName::Absent),
        Err(error) => return Err(error.into()),
    };
    let kind = SFlag::from_bits_truncate(fstat(&entry)?.st_mode) & SFlag::S_IFMT;
    if kind == SFlag::S_IFDIR {
        Ok(RingName::Directory { marked: marker_in(&entry)? })
    } else if kind == SFlag::S_IFLNK {
        Ok(RingName::Link)
    } else {
        Ok(RingName::NotADirectory)
    }
}

/// Is the marker present in this very directory?
fn marker_in(dir: &impl std::os::fd::AsFd) -> std::io::Result<bool> {
    match fstatat(dir, FORMAT_LATCH, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::ENOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// The marker's bytes, read under a store lease from this very directory.
/// `None` for anything other than a private, single-link file of bounded length.
fn marker_content(dir: &impl std::os::fd::AsFd) -> Option<Vec<u8>> {
    let file = spud_store::fs::open_regular_reader_at(dir.as_fd(), std::ffi::OsStr::new(FORMAT_LATCH)).ok()?;
    let meta = file.metadata().ok()?;
    check_private_meta(&meta, ModeRule::ExactlyOwnerRw).ok()?;
    if meta.len() > FORMAT_VERSION.len() as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(FORMAT_VERSION.len() as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= FORMAT_VERSION.len()).then_some(bytes)
}

pub(super) fn format_latch_present(dir: &Path) -> Result<bool, AgentError> {
    match ring_name(dir)? {
        RingName::Absent | RingName::NotADirectory => Ok(false),
        RingName::Directory { marked } => Ok(marked),
        // A link is read as it always was: through the name, any failure an error.
        RingName::Link => entry_present(&dir.join(FORMAT_LATCH)),
    }
}

impl OpenMode<'_> {
    #[cfg(test)]
    fn lock(&self, path: &Path) -> Result<Option<Box<Custody>>, AgentError> {
        let Self::Custody { device, .. } = self else { return Ok(None) };
        Ok(Some(RingOwner::acquire(path, false)?.into_custody(*device)))
    }
}

pub(super) struct Custody {
    dir: File,
    pub(super) latched: bool,
    /// Ancestry observed at startup. Slice 6 must refuse to write the marker when false.
    /// Later opens resolve their paths independently.
    #[allow(dead_code)] // Used by fixtures until slice 6 can publish the marker.
    pub(super) state_path_trusted: bool,
    result_admitted: bool,
    last_health: Option<CustodyHealth>,
    device: DeviceId,
    proof_db: Option<spud_store::DbPath>,
    manifest_unreadable_at_open: bool,
    pending: Option<Blocked>,
    // Established by publication, unlink, or verified no-intent recovery.
    intent_may_be_absent: bool,
    reopen_required: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CustodyHealth {
    held: Option<bool>,
    fenced: bool,
    report_pending: bool,
    retained_receipts: usize,
}

impl Custody {
    fn stat(&self, name: &str) -> nix::Result<FileStat> {
        fstatat(&self.dir, name, AtFlags::AT_SYMLINK_NOFOLLOW)
    }

    fn present(&self, name: &str) -> Result<bool, AgentError> {
        match self.stat(name) {
            Ok(_) => Ok(true),
            Err(Errno::ENOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn open(&self, name: &str, mode: ModeRule) -> Result<CheckedFile, AgentError> {
        let fd = openat(
            &self.dir,
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        ).map_err(|e| {
            if e == Errno::ELOOP { reject("blackbox_clear_file_type") } else { e.into() }
        })?;
        let file = File::from(fd);
        let identity = fstat(&file)?;
        check_private_meta(&file.metadata()?, mode)?;
        if !same_file(&identity, &fstat(&file)?) {
            return Err(reject("blackbox_clear_file_changed"));
        }
        Ok(CheckedFile { file, identity })
    }

    fn read(&self, name: &str, max: u64, mode: ModeRule) -> Result<(CheckedFile, Vec<u8>), AgentError> {
        let checked = self.open(name, mode)?;
        #[cfg(test)]
        if READ_FAULT.get() == Some(name) {
            READ_FAULT.set(None);
            return Err(Errno::EIO.into());
        }
        if u64::try_from(checked.identity.st_size).map_or(true, |size| size > max) {
            return Err(reject("blackbox_clear_file_size"));
        }
        let mut bytes = Vec::new();
        (&checked.file).take(max + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max || !checked.check_name(self, name)? {
            return Err(reject("blackbox_clear_file_changed"));
        }
        Ok((checked, bytes))
    }

    fn load_image(&self) -> Result<(CheckedFile, Manifest, String), AgentError> {
        let (file, bytes) = self.read(MANIFEST_FILE, MAX_MANIFEST_BYTES, ModeRule::OwnerOnly)?;
        Ok((file, decode_manifest(&bytes)?, image_digest(&bytes)))
    }

    pub(super) fn load_open_manifest(&mut self, db: &Connection) -> Result<Option<Manifest>, AgentError> {
        self.proof_db = db.path().and_then(|path| spud_store::DbPath::new(path).ok());
        let loaded = self.load_manifest();
        if loaded.is_err() {
            self.manifest_unreadable_at_open = true;
            self.reopen_required = true;
        }
        loaded
    }

    fn load_manifest(&self) -> Result<Option<Manifest>, AgentError> {
        match self.read(MANIFEST_FILE, MAX_MANIFEST_BYTES, ModeRule::OwnerOnly) {
            Ok((_, bytes)) => decode_manifest(&bytes).map(Some),
            Err(AgentError::Os(Errno::ENOENT)) if !self.present(MANIFEST_FILE)? => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(super) fn require_reopen(&mut self) {
        self.reopen_required = true;
    }

    pub(super) fn verify_complete_links(&self, manifest: &Manifest, preserve_side: bool) -> Result<(), AgentError> {
        self.pending_admission(manifest, preserve_side).map(|_| ())
    }

    fn pending_admission(
        &self,
        manifest: &Manifest,
        preserve_side: bool,
    ) -> Result<Option<proof_cut::PendingAdmission>, AgentError> {
        let mut complete = manifest.clear_v2.complete_links().peekable();
        if complete.peek().is_none() {
            return Ok(None);
        }
        let side = if preserve_side {
            self.read(proof::FILE, proof_cut::MAX_IMAGE_BYTES, ModeRule::ExactlyOwnerRw)
                .ok().map(|(_, bytes)| bytes)
        } else {
            None
        };
        proof_cut::verify_complete_links(side.as_deref(), self.proof_db.as_ref(), &manifest.epoch, &manifest.chain, complete)
    }

    fn prune_evicted_admissions(&self, manifest: &Manifest) -> Result<(), AgentError> {
        let path = self.proof_db.as_ref().ok_or_else(|| reject("blackbox_proof_db"))?;
        let options = spud_store::OpenOptions {
            busy_timeout: Duration::ZERO,
            cache_size_kib: Some(64),
            create: spud_store::Create::Never,
            journal_mode: spud_store::JournalMode::Preserve,
            ..spud_store::OpenOptions::rust_owned()
        };
        let db = spud_store::open_rw(path, &options)?;
        proof_cut::prune_admissions(&db, &manifest.epoch, &manifest.clear_v2)
    }

    fn sync_image(&self, name: &str, file: &CheckedFile) -> Result<(), AgentError> {
        atomic_fault(name, SyncPoint::File)?;
        file.file.sync_all()?;
        if !file.still_named(self, name) {
            return Err(reject("blackbox_clear_file_changed"));
        }
        atomic_fault(name, SyncPoint::Directory)?;
        self.dir.sync_all()?;
        Ok(())
    }

    fn recovery_proof(
        &self,
        receipt: &Receipt,
        preimage: &ProofPreimage,
        allow_after: bool,
    ) -> Result<Option<proof_cut::Staged>, AgentError> {
        let (file, raw) = match self.read(proof::FILE, proof_cut::MAX_IMAGE_BYTES, ModeRule::ExactlyOwnerRw) {
            Ok(image) => image,
            Err(error) if retryable_io(&error) => return Err(error),
            Err(_) => return Ok(None),
        };
        let digest = image_digest(&raw);
        let staged = if digest == preimage.images.before {
            proof_cut::prepare(&raw, receipt, Some(preimage.cursor)).ok().filter(|staged| {
                staged.bytes.as_ref().is_some_and(|bytes| image_digest(bytes) == preimage.images.after)
            })
        } else if allow_after && digest == preimage.images.after {
            proof_cut::prepare(&raw, receipt, None).ok().filter(|staged| staged.bytes.is_none())
        } else {
            None
        };
        let staged = staged.filter(|staged| preimage.link.as_ref().is_none_or(|link| *link == staged.link));
        if staged.is_some() {
            self.sync_image(proof::FILE, &file)?;
        }
        Ok(staged)
    }

    fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), AgentError> {
        match self.open(name, ModeRule::OwnerOnly) {
            Ok(_) | Err(AgentError::Os(Errno::ENOENT)) => {}
            Err(e) => return Err(e),
        }
        let temporary = format!(".{name}.tmp-{}", uuid::Uuid::new_v4());
        let mut file = File::from(openat(
            &self.dir,
            temporary.as_str(),
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )?);
        let result = (|| {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(bytes)?;
            atomic_fault(name, SyncPoint::File)?;
            file.sync_all()?;
            #[cfg(test)]
            if name == INTENT && let Some(hook) = PUBLISH_HOOK.take() {
                hook();
            }
            renameat(&self.dir, temporary.as_str(), &self.dir, name)?;
            atomic_fault(name, SyncPoint::Directory)?;
            self.dir.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = self.unlink(&temporary);
        }
        result
    }

    fn unlink(&self, name: &str) -> Result<(), AgentError> {
        unlinkat(&self.dir, name, UnlinkatFlags::NoRemoveDir)?;
        Ok(())
    }
}

struct CheckedFile {
    file: File,
    identity: FileStat,
}

impl CheckedFile {
    fn still_named(&self, custody: &Custody, name: &str) -> bool {
        self.check_name(custody, name).unwrap_or(false)
    }

    fn check_name(&self, custody: &Custody, name: &str) -> Result<bool, AgentError> {
        if !same_file(&self.identity, &fstat(&self.file)?) {
            return Ok(false);
        }
        match custody.stat(name) {
            Ok(named) => Ok(same_file(&self.identity, &named)),
            Err(Errno::ENOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

fn same_file(before: &FileStat, after: &FileStat) -> bool {
    before.st_dev == after.st_dev
        && before.st_ino == after.st_ino
        && before.st_size == after.st_size
        && (before.st_mtime, before.st_mtime_nsec) == (after.st_mtime, after.st_mtime_nsec)
        && (before.st_ctime, before.st_ctime_nsec) == (after.st_ctime, after.st_ctime_nsec)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncPoint {
    File,
    Directory,
}

#[cfg(test)]
type RingLockHook = Box<dyn FnOnce(&Path)>;
#[cfg(test)]
thread_local! {
    /// Runs once, after an owner has opened and locked its directory and before it reads the marker.
    pub(super) static AFTER_RING_LOCK: std::cell::RefCell<Option<RingLockHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static SYNC_FAULT: std::cell::Cell<Option<(&'static str, SyncPoint)>> = const { std::cell::Cell::new(None) };
    static HASH_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    static COMMIT_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    static PUBLISH_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    static READ_FAULT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    static PAUSE_AFTER_RECOVERY_ADMISSION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn atomic_fault(name: &str, point: SyncPoint) -> Result<(), AgentError> {
    #[cfg(test)]
    if SYNC_FAULT.get().is_some_and(|fault| fault == (name, point)) {
        return Err(reject("test_clear_v2_sync"));
    }
    let _ = (name, point);
    Ok(())
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResultReport {
    report_seq: u64,
    observed_ms: i64,
    event_id: String,
    result: Receipt,
}

impl ResultReport {
    fn event(&self) -> Result<AgentEvent, AgentError> {
        if self.report_seq == 0 || i64::try_from(self.report_seq).is_err() || self.observed_ms <= 0 {
            return Err(reject("blackbox_clear_result_report"));
        }
        self.result.encode().map_err(|e| reject(e.code()))?;
        let data = Map::from([
            ("kind".to_owned(), Value::from("blackbox_clear_v2_result")),
            ("report_seq".to_owned(), uint(self.report_seq)),
            ("box_epoch".to_owned(), Value::from(self.result.box_epoch.as_str())),
            ("result".to_owned(), spud_proto::to_value(&self.result).map_err(|_| reject("blackbox_clear_result_report"))?),
        ]);
        let event = AgentEvent::build(Source::Blackbox, Route::RetainOnly, self.observed_ms, data)?;
        if !crate::spool::wire_record_fits(&event) {
            return Err(reject("blackbox_clear_result_report"));
        }
        Ok(event)
    }

    pub(super) fn valid(&self, manifest: &Manifest) -> bool {
        self.result.box_epoch == manifest.epoch
            && self.report_seq < manifest.next_report_seq
            && self.event().is_ok_and(|event| self.event_id == event.id().as_str())
            && (self.result.status == Status::Refused
                || manifest.clear_v2.complete_links().any(|(receipt, _)| receipt == &self.result))
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CheckpointWitness {
    pub(super) clear_accepted_no: i64,
    clear_settlement_digest: Option<String>,
    clear_key_id: String,
    pub(super) clear_held: bool,
}

impl CheckpointWitness {
    pub(super) fn valid(&self) -> bool {
        self.clear_key_id.len() == 16
            && self.clear_key_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && match self.clear_accepted_no {
                0 => self.clear_settlement_digest.is_none(),
                1.. => self.clear_settlement_digest.as_deref().is_some_and(is_digest),
                _ => false,
            }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal {
    mark: i64,
    charges: Vec<i64>,
    settlements: VecDeque<Settlement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blocked: Option<Blocked>,
}

impl Journal {
    pub(super) fn decode_present<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let journal = Self::deserialize(decoder)?;
        if journal.is_empty() {
            return Err(serde::de::Error::custom("explicit empty clear journal"));
        }
        Ok(journal)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.mark == 0 && self.charges.is_empty() && self.settlements.is_empty() && self.blocked.is_none()
    }

    pub(super) fn valid(&self) -> bool {
        self.charges.len() <= MAX_CHARGES
            && self.settlements.len() <= JOURNAL_LEN
            && self.charges.iter().all(|&ms| ms > 0)
            && self.charges.is_sorted()
            && self.settlements.iter().all(|s| valid_settlement(s.receipt()))
            && self
                .settlements
                .iter()
                .zip(self.settlements.iter().skip(1))
                .all(|(left, right)| {
                    !matches!(left, Settlement::Recorded(RecordedSettlement::PendingProof { .. }))
                        && left.receipt().ticket_no < right.receipt().ticket_no
                })
            && self.mark == self.settlements.back().map_or(0, |s| s.receipt().ticket_no)
            && self.charges.last().copied() == self.settlements.back().and_then(|s| s.receipt().accepted_ms)
            && self.pending_proof().is_none_or(|(_, proof)| proof.images.valid())
            && self.blocked.as_ref().and_then(|b| b.intent.as_ref()).is_none_or(IntentIdentity::valid)
    }

    fn last_complete(&self) -> Option<&Receipt> {
        match self.settlements.back()? {
            Settlement::Recorded(RecordedSettlement::Complete { receipt, .. }) => Some(receipt),
            _ => None,
        }
    }

    pub(super) fn complete_links(&self) -> impl Iterator<Item = (&Receipt, Option<&proof_cut::LinkLocation>)> {
        self.settlements.iter().filter_map(|settlement| match settlement {
            Settlement::Recorded(RecordedSettlement::Complete { receipt, link }) => Some((receipt, link.as_ref())),
            _ => None,
        })
    }

    pub(super) fn retained_keys(&self) -> impl Iterator<Item = &str> {
        self.settlements.iter().map(|settlement| settlement.receipt().ticket_digest.as_str())
    }

    fn pending_proof(&self) -> Option<(&Receipt, &ProofPreimage)> {
        match self.settlements.back()? {
            Settlement::Recorded(RecordedSettlement::PendingProof { receipt, proof }) => Some((receipt, proof)),
            _ => None,
        }
    }

    fn rate_available(&self, now: i64, max: usize) -> bool {
        // A requalified forward wall-clock step can age charges early. This
        // sensor quota backs the manager quota, and control of this clock
        // already implies control of the sensor. Regressions release nothing.
        self.charges.last().is_none_or(|&last| now >= last)
            && self.charges.iter().rev().take_while(|&&at| now.saturating_sub(at) < DAY_MS).count()
                < max.min(MAX_CHARGES)
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum Settlement {
    Recorded(RecordedSettlement),
    // Preserve provisional journals from before explicit completion. Their
    // receipts alone do not establish that the corresponding proof was synced.
    Legacy(Receipt),
}

impl Settlement {
    fn receipt(&self) -> &Receipt {
        match self {
            Self::Recorded(RecordedSettlement::PendingProof { receipt, .. } | RecordedSettlement::Complete { receipt, .. })
            | Self::Legacy(receipt) => receipt,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum RecordedSettlement {
    PendingProof { receipt: Receipt, proof: ProofPreimage },
    Complete {
        receipt: Receipt,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link: Option<proof_cut::LinkLocation>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProofPreimage {
    images: ImageDigests,
    cursor: u64,
    ticket_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<proof_cut::LinkLocation>,
}

impl ProofPreimage {
    fn valid(&self) -> bool {
        self.images.valid() && self.link.as_ref().is_none_or(proof_cut::LinkLocation::valid)
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct Blocked {
    // An unreadable file may hide the digest. In that case no incoming
    // envelope can be proved distinct from the unresolved acceptance.
    intent: Option<IntentIdentity>,
    // Unauthenticated framing cannot prove another digest is distinct.
    #[serde(default, skip_serializing_if = "super::is_false")]
    authenticated: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IntentIdentity {
    epoch: String,
    ticket_no: i64,
    request_id: String,
    digest: String,
    segment: i64,
    accepted_ms: Option<i64>,
}

impl IntentIdentity {
    fn from_receipt(receipt: &Receipt) -> Self {
        Self {
            epoch: receipt.box_epoch.clone(),
            ticket_no: receipt.ticket_no,
            request_id: receipt.request_id.clone(),
            digest: receipt.ticket_digest.clone(),
            segment: receipt.segment,
            accepted_ms: receipt.accepted_ms,
        }
    }

    fn valid(&self) -> bool {
        is_digest(&self.digest)
            && self.epoch.len() == 16
            && self.request_id.len() == 32
            && self.ticket_no > 0
            && self.segment > 0
            && self.accepted_ms.is_some_and(|ms| ms > 0)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Policy {
    pub lookback_ms: i64,
    pub lookahead_ms: i64,
    pub clock_error_max_ms: i64,
    pub retain_min_ms: i64,
    pub max_per_24h: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            lookback_ms: DAY_MS,
            lookahead_ms: 3_600_000,
            clock_error_max_ms: 0,
            retain_min_ms: DAY_MS,
            max_per_24h: 1,
        }
    }
}

#[derive(Debug)]
#[allow(dead_code)] // Read by the future adapter or the in-crate fixtures.
pub(super) enum Outcome {
    Settled(Receipt),
    Refused(Receipt),
    Diagnostic { code: Refusal, correlation: Correlation },
    Unresolved { ticket_digest: String, intent: Option<IntentIdentity> },
}

#[derive(Debug, Default)]
#[allow(dead_code)] // For the adapter that will consume local diagnostics.
pub(super) struct Correlation {
    device: Option<String>,
    box_epoch: Option<String>,
    request_id: Option<String>,
    ticket_no: Option<i64>,
    ticket_digest: Option<String>,
}

impl Correlation {
    fn from_bytes(bytes: &[u8]) -> Self {
        // This parse never establishes ticket identity. It only extracts
        // bounded scalar fields for a local diagnostic.
        let limits = Limits::with_max_bytes(MAX_CLEAR_V2_BYTES).max_depth(spud_proto::canonical::v2::MAX_DEPTH);
        let Ok(value) = spud_proto::strict::parse(bytes, &limits) else { return Self::default() };
        let Some(body) = value.get("body") else { return Self::default() };
        let text = |key, len| body.get(key).and_then(Value::as_str).filter(|text| text.len() <= len).map(str::to_owned);
        Self {
            device: text("device", 64),
            box_epoch: text("box_epoch", 16),
            request_id: text("request_id", 32),
            ticket_no: body.get("ticket_no").and_then(Value::as_i64),
            ticket_digest: None,
        }
    }

    fn from_ticket(ticket: &Ticket, digest: String) -> Self {
        Self {
            device: Some(ticket.body.device.to_string()),
            box_epoch: Some(ticket.body.box_epoch.clone()),
            request_id: Some(ticket.body.request_id.clone()),
            ticket_no: Some(ticket.body.ticket_no),
            ticket_digest: Some(digest),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Accepted {
    receipt: Receipt,
    seal_head: String,
    seal_bytes: u64,
    manifest: ImageDigests,
    manifest_complete: String,
    proof: ProofPreimage,
    progress: ManifestProgress,
}

/// Report admissions and counters may advance between manifest saves.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ManifestProgress {
    stats: BlackboxStats,
    next_report_seq: u64,
    drained_reports: usize,
}

impl ManifestProgress {
    fn apply(&self, manifest: &mut Manifest) -> bool {
        if self.drained_reports > manifest.unreported.len() {
            return false;
        }
        manifest.unreported.drain(..self.drained_reports);
        manifest.stats = self.stats.clone();
        manifest.next_report_seq = self.next_report_seq;
        true
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct ImageDigests {
    before: String,
    after: String,
}

impl ImageDigests {
    fn valid(&self) -> bool {
        is_digest(&self.before) && is_digest(&self.after)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    accepted: Accepted,
    checksum: String,
}

impl Intent {
    fn new(accepted: Accepted) -> Result<Self, AgentError> {
        let checksum = image_digest(&encode(&accepted)?);
        Ok(Self { accepted, checksum })
    }

    fn valid(&self) -> bool {
        valid_settlement(&self.accepted.receipt)
            && is_digest(&self.accepted.seal_head)
            && self.accepted.seal_bytes > 0
            && self.accepted.manifest.valid()
            && is_digest(&self.accepted.manifest_complete)
            && self.accepted.proof.valid()
            && encode(&self.accepted).is_ok_and(|bytes| self.checksum == image_digest(&bytes))
    }

    fn authentic(&self, config: &BlackboxConfig, device: &DeviceId) -> bool {
        authenticated_ticket(&self.accepted.proof.ticket_hex, &self.accepted.receipt, config, device).is_some_and(|ticket| {
            ticket.body.through_chain == self.accepted.seal_head
                && u64::try_from(ticket.body.file_bytes).ok() == Some(self.accepted.seal_bytes)
        })
    }
}

fn authenticated_ticket(raw_hex: &str, r: &Receipt, config: &BlackboxConfig, device: &DeviceId) -> Option<Ticket> {
    let key = config.clear_key.as_deref().filter(|_| config.proof_reports)?;
    let at = r.accepted_ms?;
    if raw_hex.len() > 2 * MAX_CLEAR_V2_BYTES {
        return None;
    }
    let ticket = Ticket::decode(&hex::decode(raw_hex).ok()?).ok()?;
    (ticket.verify(key, device, at).is_ok()
        && ticket.digest().is_ok_and(|digest| digest == r.ticket_digest)
        && signed_fields_match(&ticket, r))
        .then_some(ticket)
}

fn signed_fields_match(ticket: &Ticket, r: &Receipt) -> bool {
    let t = &ticket.body;
    t.device == r.device
        && t.box_epoch == r.box_epoch
        && t.request_id == r.request_id
        && t.ticket_no == r.ticket_no
        && t.segment == r.segment
        && t.file_sha256 == r.file_sha256
        && Some(t.proof_seq) == r.pre_seq
        && Some(&t.proof_head) == r.pre_head.as_ref()
}

// The receipt both identifies the ticket and completely specifies its single link.
fn valid_settlement(r: &Receipt) -> bool {
    r.validate().is_ok()
        && r.status == Status::Applied
        && r.accepted_ms.is_some_and(|ms| ms > 0)
        && r.pre_seq.is_some_and(|seq| seq > 0 && seq.checked_add(1) == r.post_seq)
        && r.pre_head.as_ref().zip(r.post_head.as_ref()).is_some_and(|(pre, post)| {
            *post == chain_link(pre, r.post_seq.unwrap_or_default() as u64, "clear", r.segment as u64, &r.ticket_digest)
        })
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, AgentError> {
    spud_proto::canonical::to_vec_serialize(value).map_err(|_| reject("blackbox_clear_encode"))
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn image_digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn retryable_io(error: &AgentError) -> bool {
    matches!(error, AgentError::Io(_) | AgentError::Os(_) | AgentError::Store(spud_store::StoreError::Io(_)))
}

fn exact_hash(file: &File, len: u64) -> Result<String, AgentError> {
    let before = fstat(file)?;
    if u64::try_from(before.st_size).ok() != Some(len) {
        return Err(reject("blackbox_clear_seal_length"));
    }
    let mut reader = file.take(len);
    let mut digest = Sha256::new();
    let mut window = vec![0; 64 * 1024];
    while reader.limit() != 0 {
        let count = reader.read(&mut window)?;
        if count == 0 {
            return Err(reject("blackbox_clear_seal_length"));
        }
        digest.update(window.get(..count).ok_or_else(|| reject("blackbox_clear_seal_length"))?);
        #[cfg(test)]
        if let Some(hook) = HASH_HOOK.take() {
            hook();
        }
    }
    if !same_file(&before, &fstat(file)?) {
        return Err(reject("blackbox_clear_seal_length"));
    }
    Ok(hex::encode(digest.finalize()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    BeforeIntent,
    Intent,
    Unlink,
    Directory,
    Manifest,
    Proof,
    Complete,
    RemoveIntent,
    Done,
}

impl Blackbox {
    pub(crate) fn report_custody_health(&mut self) {
        if !self.custody_latched() {
            return;
        }
        let fenced = self.check_clear_v2_custody().is_err();
        let journal = &self.manifest.clear_v2;
        let pending_result = journal.last_complete().is_some() || self.manifest.clear_v2_result.is_some();
        let retained_receipts = journal.settlements.len();
        let Some(custody) = &mut self.clear_v2_custody else { return };
        let health = CustodyHealth {
            held: custody.present(HOLD).ok(),
            fenced,
            report_pending: pending_result && !custody.result_admitted,
            retained_receipts,
        };
        if custody.last_health != Some(health) {
            tracing::info!(
                held = ?health.held,
                health.fenced,
                health.report_pending,
                health.retained_receipts,
                "blackbox_clear_custody_health",
            );
            custody.last_health = Some(health);
        }
    }

    pub(super) fn custody_checkpoint_state(&self) -> Result<Option<(i64, bool)>, AgentError> {
        if !self.custody_latched() {
            return Ok(None);
        }
        Ok(Some((self.manifest.clear_v2.mark, self.custody()?.present(HOLD)?)))
    }

    pub(super) fn custody_witness(&self, state: Option<(i64, bool)>) -> Result<Option<Box<CheckpointWitness>>, AgentError> {
        let Some((mark, held)) = state else { return Ok(None) };
        let journal = &self.manifest.clear_v2;
        let settlement_digest = match journal.last_complete() {
            Some(receipt) if receipt.ticket_no == journal.mark => {
                let normalized = Receipt { status: Status::Applied, ..receipt.clone() };
                Some(image_digest(&normalized.encode().map_err(|e| reject(e.code()))?))
            }
            None if journal.mark == 0 => None,
            _ => return Err(reject("blackbox_clear_settlement_unverified")),
        };
        let key = self.config.clear_key.as_deref().ok_or_else(|| reject("blackbox_clear_recovery_config"))?;
        Ok(Some(Box::new(CheckpointWitness {
            clear_accepted_no: mark,
            clear_settlement_digest: settlement_digest,
            clear_key_id: spud_wire::clear::clear_key_id(key),
            clear_held: held,
        })))
    }

    // A refusal caller must independently verify ticket and session provenance,
    // consume the offer, and establish that its intent never published.
    fn persist_clear_v2_result(&mut self, result: Receipt, observed_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        let custody = self.custody()?;
        let journal = &self.manifest.clear_v2;
        let earlier = self.manifest.clear_v2_result.as_ref();
        if !custody.latched || result.device != custody.device || result.box_epoch != self.manifest.epoch
            || earlier.is_some_and(|report| report.result.ticket_no >= result.ticket_no)
        {
            return Err(reject("blackbox_clear_result_report"));
        }
        if result.status == Status::Refused {
            if result.ticket_no <= journal.mark
                || (!custody.result_admitted && (earlier.is_some() || journal.last_complete().is_some()))
            {
                return Err(reject("blackbox_clear_result_report"));
            }
        } else if journal.last_complete() != Some(&result) {
            return Err(reject("blackbox_clear_result_report"));
        }

        let report_seq = self.manifest.next_report_seq.max(1);
        let mut report = ResultReport { report_seq, observed_ms, event_id: String::new(), result };
        report.event_id = report.event()?.id().as_str().to_owned();
        self.take_report_seq();
        self.manifest.clear_v2_result = Some(report);
        self.custody_mut()?.result_admitted = false;
        if let Err(error) = self.save_manifest() {
            self.custody_mut()?.require_reopen();
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn report_clear_v2_result(&mut self, spool: &SpoolSink<'_>, now_ms: i64) -> Result<(), AgentError> {
        if !self.custody_latched() || self.custody()?.result_admitted {
            return Ok(());
        }
        self.check_clear_v2_custody()?;
        if spool.device() != self.custody()?.device {
            return Err(reject("blackbox_clear_custody_device"));
        }
        if let Some(receipt) = self.manifest.clear_v2.last_complete()
            && self.manifest.clear_v2_result.as_ref().is_none_or(|report| report.result.ticket_no < receipt.ticket_no)
        {
            // The synced complete journal survives a stop before there is an outbox.
            let observed_ms = now_ms.max(receipt.accepted_ms.ok_or_else(|| reject("blackbox_clear_result_report"))?);
            self.persist_clear_v2_result(receipt.clone(), observed_ms)?;
        }
        let Some(report) = &self.manifest.clear_v2_result else { return Ok(()) };
        let event = report.event()?;
        let epoch = &self.manifest.epoch;
        let report_seq = report.report_seq;
        if !report_admitted(spool.db(), epoch, report_seq, &event)? {
            spool.admit_custody_result(std::slice::from_ref(&event), |tx| {
                record_report_admission(tx, epoch, report_seq, &event)?;
                set_report_mark(tx, report_seq)
            })?;
        }
        self.custody_mut()?.result_admitted = true;
        prune_report_admissions(spool.db(), &self.manifest)
    }

    /// The caller owns this ring's exclusive writer and holds its mutable turn
    /// across the complete call. If publication may have left an incomplete
    /// transaction, ordinary ring operations require a fresh open.
    #[allow(dead_code)] // The only callers this round are fixtures.
    pub(super) fn accept_clear_v2(
        &mut self,
        raw: &[u8],
        device: &DeviceId,
        policy: Option<Policy>,
        turn_ms: i64,
    ) -> Result<Outcome, AgentError> {
        let custody = self.custody()?;
        if custody.device != *device {
            return Err(reject("blackbox_clear_custody_device"));
        }
        let ticket = match Ticket::decode(raw) {
            Ok(ticket) => ticket,
            Err(e) => {
                return Ok(Outcome::Diagnostic { code: wire_refusal(&e), correlation: Correlation::from_bytes(raw) });
            }
        };
        let digest = ticket.digest().map_err(|_| reject("blackbox_clear_encode"))?;
        if self.custody()?.manifest_unreadable_at_open {
            return Ok(Outcome::Unresolved { ticket_digest: digest, intent: None });
        }
        self.try_clear_v2_recovery(false);
        let blocked = self.custody()?.pending.as_ref().or(self.manifest.clear_v2.blocked.as_ref());
        if let Some(blocked) = blocked
            && (!blocked.authenticated || blocked.intent.as_ref().is_none_or(|earlier| earlier.digest == digest))
        {
            return Ok(Outcome::Unresolved { ticket_digest: digest, intent: blocked.intent.clone() });
        }
        let Ok(Some(durable)) = self.custody()?.load_manifest() else {
            self.custody_mut()?.reopen_required = true;
            return Ok(Outcome::Unresolved { ticket_digest: digest, intent: None });
        };
        let journal = &durable.clear_v2;
        if !journal.valid() {
            return Ok(Outcome::Unresolved { ticket_digest: digest, intent: None });
        }
        if let Some(settlement) = journal.settlements.iter().find(|s| s.receipt().ticket_digest == digest) {
            return Ok(match settlement {
                Settlement::Recorded(RecordedSettlement::Complete { receipt, .. })
                    if signed_fields_match(&ticket, receipt)
                        && self.custody()?.verify_complete_links(&durable, true).is_ok() =>
                {
                    Outcome::Settled(Receipt { status: Status::AlreadyApplied, ..receipt.clone() })
                }
                _ => {
                    self.custody_mut()?.reopen_required = true;
                    Outcome::Unresolved {
                        ticket_digest: digest,
                        intent: Some(IntentIdentity::from_receipt(settlement.receipt())),
                    }
                }
            });
        }
        if ticket.body.ticket_no <= journal.mark
            || (self.custody_latched()
                && durable.clear_v2_result.as_ref().is_some_and(|report| report.result.ticket_no >= ticket.body.ticket_no))
        {
            return Ok(Outcome::Diagnostic {
                code: Refusal::Replayed,
                correlation: Correlation::from_ticket(&ticket, digest),
            });
        }
        if durable.stats.manifest_rebuilt != 0 {
            return Ok(Outcome::Unresolved { ticket_digest: digest, intent: None });
        }
        let reopen_required = self.custody()?.reopen_required;
        if !reopen_required && (journal != &self.manifest.clear_v2 || durable.epoch != self.manifest.epoch) {
            return Err(reject("blackbox_clear_writer_stale"));
        }

        if self.custody_latched() && !self.custody()?.result_admitted
            && (journal.last_complete().is_some() || durable.clear_v2_result.is_some())
        {
            return Ok(Outcome::Unresolved { ticket_digest: digest, intent: None });
        }

        let result = if reopen_required {
            // Recovery and receipt lookup can finish here, but new work must
            // wait for the supervisor to open a fresh instance.
            Err(Refusal::IntentPending)
        } else {
            self.check_clear_v2(&ticket, raw, digest.clone(), device, policy, turn_ms)?
        };
        match result {
            Ok(receipt) => Ok(Outcome::Settled(receipt)),
            Err(code @ Refusal::TooLarge) => {
                Ok(Outcome::Diagnostic { code, correlation: Correlation::from_ticket(&ticket, digest) })
            }
            Err(code) => {
                let receipt = self.clear_v2_refusal(&ticket, digest, code);
                if receipt.validate().is_ok() {
                    Ok(Outcome::Refused(receipt))
                } else {
                    Ok(Outcome::Diagnostic {
                        code,
                        correlation: Correlation::from_ticket(&ticket, receipt.ticket_digest),
                    })
                }
            }
        }
    }

    fn check_clear_v2(
        &mut self,
        ticket: &Ticket,
        raw: &[u8],
        digest: String,
        device: &DeviceId,
        policy: Option<Policy>,
        turn_ms: i64,
    ) -> Result<Result<Receipt, Refusal>, AgentError> {
        macro_rules! require {
            ($condition:expr, $code:ident) => {
                if !$condition {
                    return Ok(Err(Refusal::$code));
                }
            };
        }

        let t = &ticket.body;
        let Some(key) = self.config.clear_key.as_deref() else { return Ok(Err(Refusal::NoKey)) };
        let Some(policy) = policy else { return Ok(Err(Refusal::Disabled)) };
        require!(
            self.config.enabled
                && self.config.on_full == OnFull::KeepOldest
                && self.config.proof_reports
                && policy.lookback_ms >= 0
                && policy.lookahead_ms >= 0
                && policy.clock_error_max_ms >= 0
                && policy.retain_min_ms >= 0,
            Disabled
        );
        let Some(proof) = self.proof.as_deref().filter(|proof| proof.clear_v2_started()) else {
            return Ok(Err(Refusal::Disabled));
        };
        // The frozen verifier combines authenticity and lease checking. Its
        // issued endpoint is in-range by construction, so first verify identity.
        if let Err(e) = ticket.verify(key, device, t.issued_ms) {
            return Ok(Err(wire_refusal(&e)));
        }
        let Some(now) = proof.clear_v2_time(turn_ms) else { return Ok(Err(Refusal::ClockUnqualified)) };
        require!(now >= t.issued_ms, NotYetValid);
        require!(now < t.expires_ms, Expired);
        let custody = self.custody()?;
        require!(self.check_clear_v2_custody().is_ok() && !custody.present(CLEAR_INTENT_FILE)?, IntentPending);
        require!(!custody.present(HOLD)?, OperatorHold);
        require!(self.pull.active.is_none() && !custody.present(INBOX_PULL_FILE)?, PullActive);
        require!(self.manifest.epoch == t.box_epoch, Epoch);
        require!(self.manifest.stats.unclean_starts == 0 && !proof.clear_v2_has_gap(), EpochUnclean);
        let Ok((side, raw_side)) = custody.read(proof::FILE, proof_cut::MAX_IMAGE_BYTES, ModeRule::ExactlyOwnerRw)
        else {
            return Ok(Err(Refusal::ProofUnready));
        };
        require!(proof.clear_v2_ready(self, &raw_side)?, ProofUnready);

        if let Err(code) = self.clear_v2_floor() {
            return Ok(Err(code));
        }
        let chain = &self.manifest.chain;
        let (state, cause, eligible) = self.clear_v2_pressure();
        require!(chain.head == t.proof_head, HeadMismatch);
        require!(i64::try_from(chain.seq).ok() == Some(t.proof_seq), SeqMismatch);
        require!(state == t.state.code(), StateMismatch);
        require!(cause == t.cause.map(|value| value.code()), CauseMismatch);
        require!(eligible, PressureUnproven);

        let Some(seg) = self.manifest.segments.iter().filter(|s| s.closed).min_by_key(|s| s.id) else {
            return Ok(Err(Refusal::Bounds));
        };
        require!(
            seg.id == t.segment as u64
                && seg.bytes <= self.max_bytes()
                && seg.file == segment_file_name(seg.id)
                && self.manifest.segments.iter().filter(|s| s.id == seg.id).count() == 1,
            Bounds
        );
        require!(seg.chain.as_deref() == Some(t.through_chain.as_str()), ChainMismatch);
        require!(seg.bytes == t.file_bytes as u64 && seg.sha256.as_deref() == Some(t.file_sha256.as_str()), SealDigest);
        let Ok(file) = custody.open(&seg.file, ModeRule::OwnerOnly) else { return Ok(Err(Refusal::SealUnreadable)) };
        let Ok(hash) = exact_hash(&file.file, seg.bytes) else { return Ok(Err(Refusal::SealUnreadable)) };
        require!(file.still_named(custody, &seg.file), SealUnreadable);
        require!(hash == t.file_sha256, SealDigest);

        require!(
            seg.records != 0
                && seg.min_ms > 0
                && seg.max_ms >= seg.min_ms
                && seg.min_ms.checked_sub(policy.lookback_ms) == Some(t.protected_from_ms)
                && seg.max_ms.checked_add(policy.lookahead_ms) == Some(t.protected_to_ms),
            WindowMismatch
        );
        require!(t.clock_error_ms <= policy.clock_error_max_ms, ClockUnqualified);
        require!(
            now.checked_sub(t.clock_error_ms)
                .and_then(|earliest| earliest.checked_sub(seg.max_ms))
                .is_some_and(|age| age >= policy.retain_min_ms),
            RetentionWindow
        );
        require!(self.manifest.clear_v2.rate_available(now, policy.max_per_24h), RateLimit);
        let Some(post_seq) = t.proof_seq.checked_add(1) else { return Ok(Err(Refusal::ProofUnready)) };
        let post_head = chain_link(&chain.head, post_seq as u64, "clear", seg.id, &digest);

        let Some(accepted_ms) = proof.clear_v2_time(turn_ms) else { return Ok(Err(Refusal::ClockUnqualified)) };
        require!(accepted_ms >= now, ClockUnqualified);
        require!((t.issued_ms..t.expires_ms).contains(&accepted_ms), Expired);
        let receipt = Receipt {
            status: Status::Applied,
            refusal: None,
            removed: 1,
            post_seq: Some(post_seq),
            post_head: Some(post_head),
            accepted_ms: Some(accepted_ms),
            ..self.clear_v2_refusal(ticket, digest, Refusal::Invalid)
        };
        let Ok((_, mut pre_manifest, manifest_digest)) = custody.load_image() else {
            return Ok(Err(Refusal::ProofUnready));
        };
        // Carry live progress in the intent so recovery produces the same image.
        let drained_reports = pre_manifest.unreported.len().saturating_sub(self.manifest.unreported.len());
        pre_manifest.unreported.drain(..drained_reports);
        pre_manifest.stats = self.manifest.stats.clone();
        pre_manifest.next_report_seq = self.manifest.next_report_seq;
        require!(pre_manifest == self.manifest, ProofUnready);
        if let Some(text) = &mut pre_manifest.stats.last_clear_refusal && text.len() > MAX_REFUSAL_PREFIX {
            *text = text[..text.floor_char_boundary(MAX_REFUSAL_PREFIX)].to_owned();
        }
        let progress = ManifestProgress {
            stats: pre_manifest.stats.clone(),
            next_report_seq: self.manifest.next_report_seq,
            drained_reports,
        };
        let mut next = pre_manifest;
        let cursor = proof.clear_v2_receipt_cursor();
        let Ok(staged) = proof_cut::prepare(&raw_side, &receipt, Some(cursor)) else {
            return Ok(Err(Refusal::ProofUnready));
        };
        let Some(proof_bytes) = staged.bytes else { return Ok(Err(Refusal::ProofUnready)) };
        let preimage = ProofPreimage {
            images: ImageDigests { before: image_digest(&raw_side), after: image_digest(&proof_bytes) },
            cursor,
            ticket_hex: hex::encode(raw),
            link: Some(staged.link),
        };
        apply_to_manifest(&mut next, &receipt, preimage.clone())?;
        let pending_bytes = encode(&next)?;
        complete_manifest(&mut next, &receipt)?;
        let complete_bytes = encode(&next)?;
        let pending_readable = decode_manifest(&pending_bytes).is_ok();
        let complete_readable = decode_manifest(&complete_bytes).is_ok();
        require!(pending_readable && complete_readable, TooLarge);
        let intent = Intent::new(Accepted {
            receipt: receipt.clone(),
            seal_head: t.through_chain.clone(),
            seal_bytes: seg.bytes,
            manifest: ImageDigests { before: manifest_digest, after: image_digest(&pending_bytes) },
            manifest_complete: image_digest(&complete_bytes),
            proof: preimage,
            progress,
        })?;
        let encoded = encode(&intent)?;
        self.clear_v2_step(Step::BeforeIntent)?;
        #[cfg(test)]
        if let Some(hook) = COMMIT_HOOK.take() {
            hook();
        }
        // The final qualified sample authorizes this acceptance even if the
        // synchronous intent write completes after the lease expires.
        let Some(final_ms) = proof.clear_v2_time(turn_ms) else { return Ok(Err(Refusal::ClockUnqualified)) };
        require!(final_ms >= accepted_ms, ClockUnqualified);
        require!((t.issued_ms..t.expires_ms).contains(&final_ms), Expired);
        if let Err(code) = self.clear_v2_floor() {
            return Ok(Err(code));
        }
        require!(!custody.present(HOLD)?, OperatorHold);
        require!(self.pull.active.is_none() && !custody.present(INBOX_PULL_FILE)?, PullActive);
        require!(
            side.still_named(custody, proof::FILE) && proof.clear_v2_database_matches(staged.marks).unwrap_or(false),
            ProofUnready
        );
        let Ok((_, durable, digest)) = custody.load_image() else { return Ok(Err(Refusal::ProofUnready)) };
        require!(durable.epoch == t.box_epoch, Epoch);
        require!(durable.chain.head == t.proof_head, HeadMismatch);
        require!(i64::try_from(durable.chain.seq).ok() == Some(t.proof_seq), SeqMismatch);
        require!(durable.segments.iter().try_fold(0u64, |sum, seg| sum.checked_add(seg.bytes)).is_some(), Bounds);
        let (state, cause, eligible) = self.clear_v2_pressure_for(&durable);
        require!(state == t.state.code(), StateMismatch);
        require!(cause == t.cause.map(|value| value.code()), CauseMismatch);
        require!(eligible, PressureUnproven);
        require!(durable.clear_v2 == self.manifest.clear_v2, IntentPending);
        require!(
            durable.segments.iter().filter(|s| s.closed).min_by_key(|s| s.id) == Some(seg)
                && durable.segments.iter().filter(|s| s.id == seg.id).count() == 1,
            Bounds
        );
        require!(digest == intent.accepted.manifest.before, ProofUnready);
        require!(encoded.len() as u64 <= MAX_INTENT, TooLarge);
        let segment_name = seg.file.clone();
        self.enter_clear_v2_custody(
            Blocked { intent: Some(IntentIdentity::from_receipt(&receipt)), authenticated: true },
            true,
        )?;
        // The descriptor check is the last guard before publication. On
        // failure we can abandon the in-memory draft because no write ran.
        if !file.still_named(self.custody()?, &segment_name) {
            self.leave_clear_v2_custody()?;
            return Ok(Err(Refusal::SealUnreadable));
        }
        let published = (|| {
            self.custody()?.write_atomic(INTENT, &encoded)?;
            self.custody_mut()?.intent_may_be_absent = false;
            self.clear_v2_step(Step::Intent)?;
            self.settle_clear_v2(
                receipt.segment as u64,
                Some((&pending_bytes, &Target::Present(file))),
                Some(&proof_bytes),
                Some(&complete_bytes),
            )
        })();
        if let Err(error) = published {
            self.custody_mut()?.reopen_required = true;
            return Err(error);
        }
        if self.manifest.clear_v2.settlements.len() == JOURNAL_LEN
            && let Err(error) = self.custody()?.prune_evicted_admissions(&next)
        {
            self.custody_mut()?.require_reopen();
            return Err(error);
        }
        self.manifest = next;
        self.manifest_len = complete_bytes.len() as u64;
        self.custody_mut()?.result_admitted = false;
        if let Some(proof) = &mut self.proof {
            proof.clear_v2_link(&receipt, &self.manifest.chain);
        }
        Ok(Ok(receipt))
    }

    fn clear_v2_floor(&self) -> Result<(), Refusal> {
        if self.manifest.stats.pause_reason.is_some() {
            return Err(Refusal::Paused);
        }
        let Ok(reading) = (self.free_space)(&self.dir) else { return Err(Refusal::FloorUnknown) };
        if reading.total == 0 || reading.avail > reading.total {
            return Err(Refusal::FloorUnknown);
        }
        if reading.avail < self.floor(reading.total) { Err(Refusal::Paused) } else { Ok(()) }
    }

    fn clear_v2_refusal(&self, ticket: &Ticket, ticket_digest: String, refusal: Refusal) -> Receipt {
        let body = &ticket.body;
        let chain = &self.manifest.chain;
        let pre_seq = i64::try_from(chain.seq).ok().filter(|&seq| seq > 0 && is_digest(&chain.head));
        Receipt {
            schema: CLEAR_RESULT_V2_SCHEMA.to_owned(),
            device: body.device,
            box_epoch: body.box_epoch.clone(),
            request_id: body.request_id.clone(),
            ticket_no: body.ticket_no,
            ticket_digest,
            segment: body.segment,
            file_sha256: body.file_sha256.clone(),
            status: Status::Refused,
            refusal: Some(refusal),
            removed: 0,
            pre_seq,
            pre_head: pre_seq.map(|_| chain.head.clone()),
            post_seq: None,
            post_head: None,
            accepted_ms: None,
        }
    }

    fn custody(&self) -> Result<&Custody, AgentError> {
        self.clear_v2_custody.as_deref().ok_or_else(|| reject("blackbox_clear_custody_required"))
    }

    fn custody_mut(&mut self) -> Result<&mut Custody, AgentError> {
        self.clear_v2_custody.as_deref_mut().ok_or_else(|| reject("blackbox_clear_custody_required"))
    }

    pub(super) fn check_clear_v2_custody(&self) -> Result<(), AgentError> {
        if self.clear_v2_custody.as_ref().is_some_and(|custody| {
            self.clear_v2_publication_uncertain || custody.reopen_required || self.manifest.clear_v2.blocked.is_some()
        }) {
            return Err(reject("blackbox_clear_custody"));
        }
        Ok(())
    }

    fn enter_clear_v2_custody(&mut self, pending: Blocked, may_be_absent: bool) -> Result<(), AgentError> {
        let custody = self.custody_mut()?;
        custody.pending = Some(pending);
        custody.intent_may_be_absent = may_be_absent;
        self.clear_v2_publication_uncertain = true;
        Ok(())
    }

    fn leave_clear_v2_custody(&mut self) -> Result<(), AgentError> {
        let custody = self.custody_mut()?;
        custody.pending = None;
        custody.intent_may_be_absent = false;
        self.clear_v2_publication_uncertain = false;
        Ok(())
    }

    pub(super) fn recover_clear_v2_on_open(&mut self) {
        if self.clear_v2_custody.as_ref().is_some_and(|custody| custody.manifest_unreadable_at_open) {
            // The in-memory placeholder must never be reconciled or saved.
            return;
        }
        // Initialize from disk before any ordinary work. A retry on an
        // established instance never adopts the recovered image.
        if let Some((manifest, len)) = self.try_clear_v2_recovery(true) {
            self.manifest = manifest;
            self.manifest_len = len;
        }
        if self.manifest.clear_v2.blocked.is_some() && let Some(custody) = &mut self.clear_v2_custody {
            custody.reopen_required = true;
        }
    }

    pub(super) fn prepare_clear_v2_reconciliation<'a>(
        &mut self,
        recovery_spool: &dyn Fn() -> Result<SpoolSink<'a>, AgentError>,
    ) -> Result<(), AgentError> {
        if self.manifest.clear_v2.complete_links().next().is_none() {
            return Ok(());
        }
        if self.reconciliation_can_advance()? {
            let pending = self.custody()?.pending_admission(&self.manifest, true)?;
            let admitting = pending.is_some();
            if let Some(pending) = pending {
                let spool = recovery_spool()?;
                if spool.device() != self.custody()?.device {
                    return Err(reject("blackbox_clear_custody_device"));
                }
                self.spool_queued_recovery_reports(&spool)?;
                pending.admit(&spool, &mut self.manifest)?;
                #[cfg(test)]
                if PAUSE_AFTER_RECOVERY_ADMISSION.replace(false) {
                    return Err(reject("test_clear_v2_after_recovery_admission"));
                }
            }
            self.custody()?.verify_complete_links(&self.manifest, false)?;
            if admitting {
                // Each entry has committed its own admission or was proved
                // admitted. Keep the evidence until the queue removal is durable.
                self.manifest.unreported.clear();
            }
        }
        Ok(())
    }

    fn spool_queued_recovery_reports(&mut self, spool: &SpoolSink<'_>) -> Result<(), AgentError> {
        use crate::clock::{Clock, SystemClock};

        let now_ms = SystemClock::default().now_ms();
        let mut next = self.manifest.next_report_seq;
        for report in &self.manifest.unreported {
            let rseq = if report.rseq == 0 {
                // Older manifests can carry unnumbered reports.
                let rseq = next;
                next = next.saturating_add(1);
                rseq
            } else {
                report.rseq
            };
            let event = report.event(&self.manifest.epoch, rseq, now_ms)?;
            if report_admitted(spool.db(), &self.manifest.epoch, report.rseq, &event)? {
                continue;
            }
            spool.admit_checkpoint(std::slice::from_ref(&event), |tx| {
                // A newly numbered legacy report can precede older numbers
                // still in the queue. The later proof commits its watermark.
                if report.rseq == 0 {
                    return Ok(());
                }
                record_report_admission(tx, &self.manifest.epoch, rseq, &event)?;
                set_report_mark(tx, rseq)
            })?;
        }
        self.manifest.next_report_seq = next;
        Ok(())
    }

    pub(super) fn prune_clear_v2_admissions_on_open(&self, db: &Connection) -> Result<(), AgentError> {
        if self.clear_v2_custody.is_some() {
            proof_cut::prune_admissions(db, &self.manifest.epoch, &self.manifest.clear_v2)?;
            prune_report_admissions(db, &self.manifest)?;
        }
        Ok(())
    }

    // This read-only preflight is conservative. Reconciliation can append
    // loss or recovered-member links, seal older open segments, or finish a
    // legacy intent. Check before any of those paths can mutate the ring.
    fn reconciliation_can_advance(&self) -> Result<bool, AgentError> {
        if self.intent_outstanding()? {
            return Ok(true);
        }
        let segments = &self.manifest.segments;
        // Reconciliation sorts by id. A recovered image can list them out of order.
        let newest = segments.iter().enumerate().max_by_key(|(_, seg)| seg.id).map(|(index, _)| index);
        for (index, seg) in segments.iter().enumerate() {
            if (!seg.closed && seg.bytes > 0 && Some(index) != newest)
                || match check_private_file(&self.dir.join(&seg.file), ModeRule::ExactlyOwnerRw) {
                    Ok(meta) => meta.len() != seg.bytes,
                    Err(spud_store::StoreError::Missing) => true,
                    Err(e) => return Err(e.into()),
                }
            {
                return Ok(true);
            }
        }
        let listed: BTreeSet<u64> = segments.iter().map(|seg| seg.id).collect();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            if let Some(id) = name.to_str().and_then(parse_segment_id)
                && !listed.contains(&id)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn fence_clear_v2_reconciliation(&mut self) {
        if let Some(custody) = &mut self.clear_v2_custody {
            custody.require_reopen();
            custody.pending = Some(Blocked { intent: None, authenticated: false });
        }
    }

    fn try_clear_v2_recovery(&mut self, on_open: bool) -> Option<(Manifest, u64)> {
        match self.recover_clear_v2(on_open) {
            Ok(image) => image,
            Err(error) => {
                if !self.clear_v2_publication_uncertain {
                    let _ = self.enter_clear_v2_custody(Blocked { intent: None, authenticated: false }, false);
                }
                if let Some(custody) = &mut self.clear_v2_custody {
                    custody.reopen_required = true;
                }
                tracing::warn!(code = error.code(), "blackbox_clear_recovery_pending");
                None
            }
        }
    }

    fn recover_clear_v2(&mut self, on_open: bool) -> Result<Option<(Manifest, u64)>, AgentError> {
        let has_intent = self.custody()?.present(INTENT)?;
        let recovered = if has_intent {
            self.recover_with_clear_v2_intent(on_open)?
        } else {
            self.recover_without_clear_v2_intent(on_open)?
        };
        // Intent recovery has already synced the just-completed link.
        // Check the rest of the retained journal before starting proof.
        if has_intent && on_open
            && let Some((manifest, _)) = &recovered
            && manifest.clear_v2.blocked.is_none()
            && let Err(error) = self.custody()?.verify_complete_links(manifest, true)
        {
            self.enter_clear_v2_custody(Blocked { intent: None, authenticated: false }, true)?;
            return Err(error);
        }
        if !on_open
            && let Some((manifest, _)) = &recovered
            && manifest.clear_v2.blocked.is_none()
            && self.manifest.clear_v2.retained_keys().any(|key| !manifest.clear_v2.retained_keys().any(|kept| kept == key))
        {
            self.custody()?.prune_evicted_admissions(manifest)?;
        }
        Ok(recovered)
    }

    fn recover_with_clear_v2_intent(&mut self, on_open: bool) -> Result<Option<(Manifest, u64)>, AgentError> {
        if !on_open {
            self.custody_mut()?.reopen_required = true;
        }
        self.custody_mut()?.intent_may_be_absent = false;
        let custody = self.custody()?;
        // A previous rename may be visible even when its directory sync failed.
        let (manifest_file, manifest, manifest_digest) = custody.load_image()?;
        if let Some(blocked) = manifest.clear_v2.blocked.clone() {
            custody.sync_image(MANIFEST_FILE, &manifest_file)?;
            let len = manifest_file.identity.st_size as u64;
            self.leave_clear_v2_custody()?;
            self.custody_mut()?.pending = Some(blocked);
            return Ok(Some((manifest, len)));
        }
        let intent = match custody.read(INTENT, MAX_INTENT, ModeRule::OwnerOnly) {
            Ok((file, bytes)) => {
                spud_proto::from_slice::<Intent>(&bytes, &Limits::with_max_bytes(MAX_INTENT as usize))
                    .ok()
                    .filter(Intent::valid)
                    .map(|intent| (file, intent))
            }
            Err(error) if retryable_io(&error) => return Err(error),
            Err(_) => None,
        };
        let pending = Blocked {
            intent: intent.as_ref().map(|(_, intent)| IntentIdentity::from_receipt(&intent.accepted.receipt)),
            authenticated: intent.as_ref().is_some_and(|(_, intent)| intent.authentic(&self.config, &custody.device)),
        };
        self.enter_clear_v2_custody(pending.clone(), false)?;
        let Some((intent_file, intent)) = intent else { return self.block_clear_v2(manifest, pending) };
        let accepted = &intent.accepted;
        let r = &accepted.receipt;
        let custody = self.custody()?;
        if !pending.authenticated || r.box_epoch != manifest.epoch || !manifest.clear_v2.valid() {
            return self.block_clear_v2(manifest, Blocked { authenticated: false, ..pending });
        }
        custody.sync_image(INTENT, &intent_file)?;
        let pending_image = manifest_digest == accepted.manifest.after
            && manifest.clear_v2.pending_proof() == Some((r, &accepted.proof));
        let complete_image = manifest_digest == accepted.manifest_complete
            && matches!(manifest.clear_v2.settlements.back(),
                Some(Settlement::Recorded(RecordedSettlement::Complete { receipt, link }))
                    if receipt == r && link == &accepted.proof.link);
        let post_cut = pending_image || complete_image;
        if post_cut {
            if !post_cut_matches(custody, &manifest, r)? {
                return self.block_clear_v2(manifest, pending);
            }
            custody.sync_image(MANIFEST_FILE, &manifest_file)?;
        } else if manifest_digest != accepted.manifest.before {
            return self.block_clear_v2(manifest, pending);
        }
        let Some(staged) = custody.recovery_proof(r, &accepted.proof, post_cut)? else {
            return self.block_clear_v2(manifest, pending);
        };
        if complete_image {
            if staged.bytes.is_some() {
                return self.block_clear_v2(manifest, pending);
            }
            self.settle_clear_v2(r.segment as u64, None, None, None)?;
            return Ok(Some((manifest, manifest_file.identity.st_size as u64)));
        }
        let mut next = manifest.clone();
        let cut = if pending_image {
            None
        } else {
            let Some(target) = self.clear_v2_recovery_target(&manifest, accepted)? else {
                return self.block_clear_v2(manifest, pending);
            };
            if !accepted.progress.apply(&mut next) || apply_to_manifest(&mut next, r, accepted.proof.clone()).is_err() {
                return self.block_clear_v2(manifest, pending);
            }
            let bytes = encode_manifest(&next)?;
            if image_digest(&bytes) != accepted.manifest.after {
                return self.block_clear_v2(manifest, pending);
            }
            Some((bytes, target))
        };
        complete_manifest(&mut next, r)?;
        let complete = encode_manifest(&next)?;
        if image_digest(&complete) != accepted.manifest_complete {
            return self.block_clear_v2(manifest, pending);
        }
        self.settle_clear_v2(
            r.segment as u64,
            cut.as_ref().map(|(bytes, target)| (bytes.as_slice(), target)),
            staged.bytes.as_deref(),
            Some(&complete),
        )?;
        Ok(Some((next, complete.len() as u64)))
    }

    fn recover_without_clear_v2_intent(&mut self, on_open: bool) -> Result<Option<(Manifest, u64)>, AgentError> {
        if !(self.clear_v2_publication_uncertain || on_open && !self.manifest.clear_v2.is_empty()) {
            return Ok(None);
        }
        let custody = self.custody()?;
        let (file, mut manifest, _) = custody.load_image()?;
        if !manifest.clear_v2.valid()
            || manifest.clear_v2.settlements.iter().any(|s| matches!(s, Settlement::Legacy(_)))
        {
            return Err(reject("blackbox_clear_settlement_unverified"));
        }
        if let Some((receipt, preimage)) = manifest.clear_v2.pending_proof() {
            let receipt = receipt.clone();
            let preimage = preimage.clone();
            let authenticated = authenticated_ticket(&preimage.ticket_hex, &receipt, &self.config, &custody.device)
                .is_some();
            self.enter_clear_v2_custody(
                Blocked { intent: Some(IntentIdentity::from_receipt(&receipt)), authenticated },
                true,
            )?;
            self.custody_mut()?.reopen_required = true;
            let custody = self.custody()?;
            if !authenticated || !preimage.valid()
                || manifest.clear_v2.blocked.is_some() || !post_cut_matches(custody, &manifest, &receipt)?
            {
                return Err(reject("blackbox_clear_settlement_unverified"));
            }
            custody.sync_image(MANIFEST_FILE, &file)?;
            let staged = custody.recovery_proof(&receipt, &preimage, true)?
                .ok_or_else(|| reject("blackbox_clear_proof_image"))?;
            complete_manifest(&mut manifest, &receipt)?;
            let complete = encode_manifest(&manifest)?;
            self.commit_clear_v2_proof(staged.bytes.as_deref(), Some(&complete))?;
            self.leave_clear_v2_custody()?;
            return Ok(Some((manifest, complete.len() as u64)));
        }
        if self.clear_v2_publication_uncertain && !custody.intent_may_be_absent {
            return Err(reject("blackbox_clear_intent_missing"));
        }
        if let Some(Settlement::Recorded(RecordedSettlement::Complete { receipt, .. })) =
            manifest.clear_v2.settlements.back()
        {
            if manifest.clear_v2.blocked.is_some() || !cut_target_absent(custody, &manifest, receipt)? {
                return Err(reject("blackbox_clear_settlement_unverified"));
            }
            // Record the verified no-intent/target-absent state before the
            // sync, so a failure here can be retried on this fenced instance.
            self.enter_clear_v2_custody(
                Blocked { intent: Some(IntentIdentity::from_receipt(receipt)), authenticated: false },
                true,
            )?;
        }
        let custody = self.custody()?;
        // A completion rename may be visible after a failed directory sync.
        custody.sync_image(MANIFEST_FILE, &file)?;
        custody.verify_complete_links(&manifest, true)?;
        self.leave_clear_v2_custody()?;
        Ok(Some((manifest, file.identity.st_size as u64)))
    }

    fn clear_v2_recovery_target(&self, manifest: &Manifest, accepted: &Accepted) -> Result<Option<Target>, AgentError> {
        let r = &accepted.receipt;
        if r.ticket_no <= manifest.clear_v2.mark
            || manifest.clear_v2.charges.last().copied() > r.accepted_ms
            || Some(manifest.chain.seq as i64) != r.pre_seq
            || Some(&manifest.chain.head) != r.pre_head.as_ref()
        {
            return Ok(None);
        }
        let Some(seg) = manifest.segments.iter().filter(|s| s.closed).min_by_key(|s| s.id) else {
            return Ok(None);
        };
        if seg.id != r.segment as u64
            || seg.file != segment_file_name(seg.id)
            || seg.chain.as_ref() != Some(&accepted.seal_head)
            || seg.sha256.as_ref() != Some(&r.file_sha256)
            || seg.bytes != accepted.seal_bytes
            || seg.bytes > MAX_MAX_BYTES
            || manifest.segments.iter().filter(|s| s.id == seg.id).count() != 1
        {
            return Ok(None);
        }
        let custody = self.custody()?;
        let file = match custody.open(&seg.file, ModeRule::OwnerOnly) {
            // The live lock and verified acceptance preimages explain absence.
            Err(AgentError::Os(Errno::ENOENT)) => return Ok(Some(Target::Absent)),
            Ok(file) => file,
            Err(error) if retryable_io(&error) => return Err(error),
            Err(_) => return Ok(None),
        };
        let hash = match exact_hash(&file.file, seg.bytes) {
            Ok(hash) => hash,
            Err(error) if retryable_io(&error) => return Err(error),
            Err(_) => return Ok(None),
        };
        Ok((hash == r.file_sha256 && file.check_name(custody, &seg.file)?).then_some(Target::Present(file)))
    }

    fn block_clear_v2(
        &mut self,
        mut manifest: Manifest,
        blocked: Blocked,
    ) -> Result<Option<(Manifest, u64)>, AgentError> {
        // Keep correlation in the recovery state, even if saving the block fails.
        self.custody_mut()?.pending = Some(blocked.clone());
        manifest.clear_v2.blocked = Some(blocked);
        manifest.stats.intents_unreadable = manifest.stats.intents_unreadable.saturating_add(1);
        let bytes = encode_manifest(&manifest)?;
        self.custody()?.write_atomic(MANIFEST_FILE, &bytes)?;
        Ok(Some((manifest, bytes.len() as u64)))
    }

    fn settle_clear_v2(
        &mut self,
        segment: u64,
        next: Option<(&[u8], &Target)>,
        proof_bytes: Option<&[u8]>,
        complete: Option<&[u8]>,
    ) -> Result<(), AgentError> {
        if let Some((bytes, target)) = next {
            let name = segment_file_name(segment);
            let custody = self.custody()?;
            match target {
                Target::Present(file) if file.check_name(custody, &name)? => custody.unlink(&name)?,
                Target::Absent if !custody.present(&name)? => {}
                _ => return Err(reject("blackbox_clear_file_changed")),
            }
            self.clear_v2_step(Step::Unlink)?;
            custody.dir.sync_all()?;
            self.clear_v2_step(Step::Directory)?;
            custody.write_atomic(MANIFEST_FILE, bytes)?;
            self.clear_v2_step(Step::Manifest)?;
        }
        self.commit_clear_v2_proof(proof_bytes, complete)?;
        self.custody()?.unlink(INTENT)?;
        self.custody_mut()?.intent_may_be_absent = true;
        self.clear_v2_step(Step::RemoveIntent)?;
        self.custody()?.dir.sync_all()?;
        self.clear_v2_step(Step::Done)?;
        self.leave_clear_v2_custody()
    }

    fn commit_clear_v2_proof(&self, proof_bytes: Option<&[u8]>, complete: Option<&[u8]>) -> Result<(), AgentError> {
        if let Some(bytes) = proof_bytes {
            self.custody()?.write_atomic(proof::FILE, bytes)?;
        }
        self.clear_v2_step(Step::Proof)?;
        if let Some(bytes) = complete {
            self.custody()?.write_atomic(MANIFEST_FILE, bytes)?;
            self.clear_v2_step(Step::Complete)?;
        }
        Ok(())
    }

    fn clear_v2_step(&self, step: Step) -> Result<(), AgentError> {
        #[cfg(test)]
        if self.clear_v2_fault == Some(step) {
            return Err(reject("test_clear_v2_fault"));
        }
        let _ = step;
        Ok(())
    }
}

enum Target {
    Present(CheckedFile),
    Absent,
}

fn post_cut_matches(custody: &Custody, manifest: &Manifest, receipt: &Receipt) -> Result<bool, AgentError> {
    Ok(manifest.epoch == receipt.box_epoch
        && Some(manifest.chain.seq as i64) == receipt.post_seq
        && Some(&manifest.chain.head) == receipt.post_head.as_ref()
        && Some(&manifest.chain.prev) == receipt.pre_head.as_ref()
        && cut_target_absent(custody, manifest, receipt)?)
}

fn cut_target_absent(custody: &Custody, manifest: &Manifest, receipt: &Receipt) -> Result<bool, AgentError> {
    let segment = receipt.segment as u64;
    Ok(!manifest.segments.iter().any(|s| s.id == segment)
        && !custody.present(&segment_file_name(segment))?)
}

fn complete_manifest(manifest: &mut Manifest, receipt: &Receipt) -> Result<(), AgentError> {
    let Some(last) = manifest.clear_v2.settlements.back_mut() else {
        return Err(reject("blackbox_clear_settlement_unverified"));
    };
    let Settlement::Recorded(RecordedSettlement::PendingProof { receipt: pending, proof }) = last else {
        return Err(reject("blackbox_clear_settlement_unverified"));
    };
    if pending != receipt {
        return Err(reject("blackbox_clear_settlement_unverified"));
    }
    *last = Settlement::Recorded(RecordedSettlement::Complete { receipt: receipt.clone(), link: proof.link.clone() });
    Ok(())
}

fn apply_to_manifest(next: &mut Manifest, r: &Receipt, proof: ProofPreimage) -> Result<(), AgentError> {
    let journal = &mut next.clear_v2;
    let ms = r.accepted_ms.ok_or_else(|| reject("blackbox_clear_intent"))?;
    let seq = r.post_seq.ok_or_else(|| reject("blackbox_clear_intent"))?;
    journal.charges.retain(|&at| ms.saturating_sub(at) < DAY_MS);
    if journal.charges.len() >= MAX_CHARGES {
        return Err(reject("blackbox_clear_quota"));
    }
    journal.charges.push(ms);
    journal.mark = r.ticket_no;
    if journal.settlements.len() == JOURNAL_LEN {
        journal.settlements.pop_front();
    }
    journal.settlements.push_back(Settlement::Recorded(RecordedSettlement::PendingProof { receipt: r.clone(), proof }));
    next.segments.retain(|s| s.id != r.segment as u64);
    next.chain = ChainState {
        seq: seq as u64,
        prev: r.pre_head.clone().ok_or_else(|| reject("blackbox_clear_intent"))?,
        head: r.post_head.clone().ok_or_else(|| reject("blackbox_clear_intent"))?,
    };
    next.stats.cleared_segments = next.stats.cleared_segments.saturating_add(1);
    next.stats.last_removal = Some("clear".to_owned());
    next.stats.last_removal_ms = Some(ms);
    next.stats.full_since_ms = None;
    next.stats.full_cause = None;
    Ok(())
}

fn encode_manifest(manifest: &Manifest) -> Result<Vec<u8>, AgentError> {
    let bytes = encode(manifest)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(reject("blackbox_manifest_too_large"));
    }
    Ok(bytes)
}

fn wire_refusal(error: &spud_wire::error::WireError) -> Refusal {
    Refusal::parse(error.code()).unwrap_or(Refusal::Invalid)
}

#[cfg(test)]
mod tests;
