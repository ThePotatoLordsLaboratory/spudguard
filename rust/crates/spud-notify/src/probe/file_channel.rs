//! The production [`AckChannel`]: reads the phone's answers from files in an inbox directory.
//!
//! Whatever fetches the acknowledgement topic writes each answer as one file `<name>.json`, best
//! under a temporary name (with a leading dot) that is then renamed:
//!
//! ```json
//! {"schema":"spudguard.handset-ack-receipt.v1","code":"<the code>","received_at":1765000000}
//! ```
//!
//! Rules:
//! - **Custody is the only reason to believe a file.** The inbox must be this user's alone (mode
//!   0700 and nothing more, no symbolic link on the way), and a receipt a regular file of this user
//!   with mode 0600, one link and at most [`MAX_RECEIPT_BYTES`]. One inbox serves one
//!   acknowledgement topic.
//! - What is checked is what is read: a poll opens the inbox once and goes through that descriptor
//!   from then on, and a receipt is held to the rules, read and remembered by its own. Whatever is
//!   moved or linked into place meanwhile is for the next poll.
//! - **`received_at` is read off this machine's wall clock**, the one the channel is given, when the
//!   fetcher has the answer: never the push server's time nor the handset's, which can be anything.
//!   With one clock, no receipt is from the future. One that says so (by more than
//!   [`CLOCK_TOLERANCE_SECONDS`]) came from a fetcher that breaks this rule, or the clock was set
//!   back since. It is refused, and stays refused when the clock gets there: a file is judged once,
//!   and a time known to be wrong does not come right by waiting. If the answer still counts, the
//!   fetcher writes the file anew with the right time.
//! - What a file says is no evidence of where it came from: a member that claims more than the
//!   three above refuses it. Whether the code is right, expired or used is for the ledger to say
//!   ([`crate::handset_ack::record_handset_receipt`]).
//! - A bad file never hides a good one: it is refused by a fixed code ([`FileAckChannel::refusals`]).
//!   An inbox that is not in order fails the whole poll.
//! - The inbox is only read: nothing is written, renamed or deleted, whatever became of it. A file
//!   is judged once, and again if it changes.
//! - **So somebody else must clean up.** The fetcher, or a job beside it (M2), has to keep the inbox
//!   at [`MAX_INBOX_FILES`] entries or fewer, all counted: answered and refused receipts, temporary
//!   and other dotfiles, directories. With one more, every poll fails
//!   (`handset_ack_inbox_crowded`) and no answer is read until some are removed.

use super::{AckChannel, AckChannelError, AckFrame};
use crate::backlog::{AckCode, CLOCK_TOLERANCE_SECONDS, ReceiptSource};
use crate::config::Topic;
use crate::error::{NotifyError, Result};
use serde::Deserialize;
use spud_proto::strict::{Limits, from_slice};
use spud_store::StoreError;
use spud_store::fs::{LeasedFile, ModeRule, ReaderDirectory, check_private_meta, current_uid, inode_of, perm_bits};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::Metadata;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// The `schema` of a receipt file.
pub const RECEIPT_SCHEMA: &str = "spudguard.handset-ack-receipt.v1";
/// Largest receipt file.
pub const MAX_RECEIPT_BYTES: u64 = 4096;
/// Most entries an inbox may hold, of any name and kind: more fail the poll. Whoever fills the inbox
/// must keep to it ([module documentation](self)).
pub const MAX_INBOX_FILES: usize = 256;
/// Shortest wait before a poll.
pub const MIN_POLL_WAIT: Duration = Duration::from_secs(1);
/// Longest wait before a poll.
pub const MAX_POLL_WAIT: Duration = Duration::from_secs(60);

const RECEIPT_LIMITS: Limits = Limits {
    max_bytes: MAX_RECEIPT_BYTES as usize,
    max_depth: 1,
    max_string_bytes: 64,
    max_container_items: 3,
    max_total_values: 4,
    allow_floats: false,
};

const FORMAT: &str = "handset_ack_receipt_format";
const STALE: &str = "handset_ack_receipt_stale";
const FUTURE: &str = "handset_ack_receipt_in_future";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: String,
    code: String,
    received_at: u64,
}

/// One state of one file. The name alone would hide that it was replaced.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct FileState {
    name: OsString,
    inode: (u64, u64),
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileState {
    fn new(name: &OsStr, meta: &Metadata) -> Self {
        FileState {
            name: name.to_owned(),
            inode: inode_of(meta),
            size: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

/// What one name in the inbox turned out to be.
struct Found {
    /// Of the file in `file`, if there is one.
    state: FileState,
    /// Open and held to the rules, or why it is refused.
    file: std::result::Result<LeasedFile, &'static str>,
}

/// See the [module documentation](self).
pub struct FileAckChannel<C> {
    inbox: PathBuf,
    wait: Duration,
    clock: C,
    /// Nothing received before this answers a probe that had not begun.
    opened_at: f64,
    judged: BTreeSet<FileState>,
    refusals: BTreeMap<&'static str, u64>,
}

fn inbox_error(e: &StoreError) -> AckChannelError {
    AckChannelError {
        code: match e {
            StoreError::Missing => "handset_ack_inbox_missing",
            StoreError::Io(_) => "handset_ack_inbox_unreadable",
            _ => "handset_ack_inbox_custody",
        },
    }
}

/// Whether the inbox is this user's alone: by its descriptor, not its name.
fn check_inbox(inbox: &ReaderDirectory) -> std::result::Result<(), StoreError> {
    let meta = inbox.metadata()?;
    if meta.is_dir() && meta.uid() == current_uid() && perm_bits(&meta) == 0o700 {
        Ok(())
    } else {
        Err(StoreError::ParentDirectory)
    }
}

/// `None` if it is gone, or changed while it was looked at: if it comes back, the next poll has it.
fn find(inbox: &ReaderDirectory, name: &OsStr) -> Option<Found> {
    let allowed = |meta: &Metadata| check_private_meta(meta, ModeRule::ExactlyOwnerRw).map_err(|e| e.code());
    // Only to leave closed what is no receipt anyway: a pipe, a link, another user's file.
    let listed = inbox.member_lstat(name).ok()?;
    if let Err(why) = allowed(&listed) {
        return Some(Found { state: FileState::new(name, &listed), file: Err(why) });
    }
    let file = match inbox.member(Path::new(name)) {
        Ok(file) => file,
        Err(StoreError::PathChanged | StoreError::NotRegular) => return None,
        Err(StoreError::Io(e)) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => return Some(Found { state: FileState::new(name, &listed), file: Err(e.code()) }),
    };
    // From here on only what was opened counts.
    let opened = file.metadata().ok().filter(|meta| meta.nlink() > 0)?;
    Some(Found { state: FileState::new(name, &opened), file: allowed(&opened).map(|()| file) })
}

fn is_time(t: f64) -> bool {
    t.is_finite() && t >= 0.0
}

impl<C: FnMut() -> f64> FileAckChannel<C> {
    /// A channel on `inbox` that waits `wait` before every poll. Open it before the probe it is
    /// for, with the probe's own clock: a receipt from earlier is refused.
    ///
    /// The inbox is not looked at yet. Errors: `handset_ack_inbox_path` (not absolute, or with
    /// `..`), `handset_probe_policy` ([`MIN_POLL_WAIT`], [`MAX_POLL_WAIT`]),
    /// `invalid_notification_time`.
    pub fn new(inbox: &Path, wait: Duration, mut clock: C) -> Result<Self> {
        let plain = inbox.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
        if !inbox.is_absolute() || !plain || inbox.as_os_str().len() > 4096 {
            return Err(NotifyError::rejected("handset_ack_inbox_path"));
        }
        if !(MIN_POLL_WAIT..=MAX_POLL_WAIT).contains(&wait) {
            return Err(NotifyError::rejected("handset_probe_policy"));
        }
        let opened_at = clock();
        if !is_time(opened_at) {
            return Err(NotifyError::rejected("invalid_notification_time"));
        }
        Ok(FileAckChannel {
            // Without a trailing `/`, which would make the checks look through a link.
            inbox: inbox.components().collect(),
            wait,
            clock,
            opened_at,
            judged: BTreeSet::new(),
            refusals: BTreeMap::new(),
        })
    }

    /// Files refused so far, by fixed code: a storage code ([`StoreError::code`]),
    /// `handset_ack_receipt_format`, `handset_ack_receipt_stale` or
    /// `handset_ack_receipt_in_future`. No name and no content.
    pub fn refusals(&self) -> &BTreeMap<&'static str, u64> {
        &self.refusals
    }

    /// Opens the inbox for one poll, if it is this user's alone.
    fn pin(&self) -> Result<ReaderDirectory, AckChannelError> {
        let inbox = ReaderDirectory::open_without_links(&self.inbox).map_err(|e| inbox_error(&e))?;
        check_inbox(&inbox).map_err(|e| inbox_error(&e))?;
        Ok(inbox)
    }

    fn read(&self, file: LeasedFile, now: f64) -> std::result::Result<AckFrame, &'static str> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_RECEIPT_BYTES as usize + 1));
        file.take(MAX_RECEIPT_BYTES + 1).read_to_end(&mut bytes).map_err(|e| StoreError::from(e).code())?;
        if bytes.len() as u64 > MAX_RECEIPT_BYTES {
            return Err(StoreError::TooLarge.code());
        }
        let receipt: Receipt = from_slice(&bytes, &RECEIPT_LIMITS).map_err(|_| FORMAT)?;
        let code = AckCode::new(&Zeroizing::new(receipt.code)).map_err(|_| FORMAT)?;
        if receipt.schema != RECEIPT_SCHEMA {
            return Err(FORMAT);
        }
        let received_at = receipt.received_at as f64;
        if received_at < self.opened_at - CLOCK_TOLERANCE_SECONDS {
            return Err(STALE);
        }
        if received_at > now + CLOCK_TOLERANCE_SECONDS {
            return Err(FUTURE);
        }
        Ok(AckFrame { source: ReceiptSource::Handset, code: Some(code) })
    }

    fn look(&mut self, now: f64, max_frames: usize) -> Result<Vec<AckFrame>, AckChannelError> {
        if !is_time(now) {
            return Err(AckChannelError { code: "handset_ack_clock_invalid" });
        }
        let inbox = self.pin()?;
        self.take(&inbox, now, max_frames)
    }

    fn take(&mut self, inbox: &ReaderDirectory, now: f64, max_frames: usize) -> Result<Vec<AckFrame>, AckChannelError> {
        let mut names = inbox.names(MAX_INBOX_FILES).map_err(|e| match e {
            StoreError::TooLarge => AckChannelError { code: "handset_ack_inbox_crowded" },
            e => inbox_error(&e),
        })?;
        names.retain(|name| {
            !name.as_encoded_bytes().starts_with(b".") && Path::new(name).extension().is_some_and(|e| e == "json")
        });
        names.sort();

        let (mut frames, mut judged, mut refused) = (Vec::new(), BTreeSet::new(), Vec::new());
        for name in names {
            let Some(Found { state, file }) = find(inbox, &name) else { continue };
            if !self.judged.contains(&state) {
                if frames.len() >= max_frames {
                    continue;
                }
                match file.and_then(|file| self.read(file, now)) {
                    Ok(frame) => frames.push(frame),
                    Err(why) => refused.push(why),
                }
            }
            judged.insert(state);
        }
        // Opened up to others meanwhile: nothing read above can be trusted.
        check_inbox(inbox).map_err(|e| inbox_error(&e))?;
        self.judged = judged;
        for why in refused {
            *self.refusals.entry(why).or_default() += 1;
        }
        Ok(frames)
    }
}

impl<C: FnMut() -> f64> AckChannel for FileAckChannel<C> {
    /// `topic` is not read: the inbox belongs to one.
    fn poll(&mut self, _topic: &Topic, max_frames: usize) -> Result<Vec<AckFrame>, AckChannelError> {
        std::thread::sleep(self.wait);
        let now = (self.clock)();
        self.look(now, max_frames)
    }
}

#[cfg(test)]
mod tests;
