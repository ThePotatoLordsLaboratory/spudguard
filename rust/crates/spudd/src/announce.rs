//! Telling the manager beforehand about a file change the owner is about to make, such as
//! replacing the manager program itself.
//!
//! **Why.** The agent's file watch reports every change to a watched file, and each becomes a
//! would-be case (or a case). An upgrade of the manager changes several watched files on a real
//! machine at once. These must not be hidden: they are decided exactly as before. What the
//! owner can do is say beforehand which change is coming, so the decision carries a marker and
//! is counted apart.
//!
//! **The note.** `spudd announce-change --state DIR --asset ID --path PATH --sha256 HEX
//! --valid-seconds N --reason TEXT` writes one entry to [`FILE`] in the state directory
//! (owner-only, `0600`, replaced atomically): the machine's agent id, the absolute path, the
//! sha256 of the new content, the window (from now for `N` seconds, at most
//! [`MAX_VALID_SECONDS`]) and a short reason. At most [`MAX_LIVE`] entries whose window has not
//! ended are kept; ended ones are dropped when the next one is written. The note is signed by
//! nobody: whoever can write the owner-only state directory can write it, which is the owner
//! (and root). It changes no decision's rule, level or outcome, so a forged note can only add
//! a marker and stop a file change from counting as a first appearance for closing, which is
//! still held by its other facts (a change to keys, tasks, services or accounts never closes).
//!
//! **Matching.** A file-change record (the `syscheck` member of a projected record) of exactly
//! that machine and path is `announced`, with the entry's reason, when **any** entry for that
//! machine and path has the record's new content hash (`sha256_after`) and its window holds
//! the record: the time the manager stored it, or the time the machine observed it (a record
//! observed inside the window and delivered later, for example after the manager restarted
//! for the very upgrade it announced, still matches). Several entries for one path are normal
//! (a first attempt failed, a second wrote other content). Any other record of an announced
//! machine and path is `announcement_mismatch`, with a reason code and the reason text of the
//! entry it was held against (an entry whose window holds the record, the newest such; else
//! the newest entry for the path):
//! - `outside_window`: no entry's window holds it (by stored or observed time);
//! - `removed`: the record is a removal (no new entry) of other content than announced, for
//!   example the first half of a replacement done as a removal and a creation more than the
//!   watch's quiet second apart. A removal of exactly the announced content (`sha256_before` is
//!   the entry's hash: a temporary file announced by its hash and renamed onto the real path, or a
//!   file announced to be removed) is `announced` (since the 2026-11-27 fix round);
//! - `no_content_hash`: the file is there but the agent sent no content hash (too large, a
//!   key file, more than one link, or changing while it was read; the agent's own
//!   `hash_status` is kept beside the marker);
//! - `content_unchanged`: the new hash equals the old one: the path's metadata changed (a
//!   hard link, a change of mode or owner) and its content did not, so the announced content
//!   has not arrived yet;
//! - `still_being_written`: the agent says the file was still open (`settled` is `open`: no
//!   close came within its wait) and the hash is not the announced one, so the content was not
//!   final;
//! - `other_content`: any other hash (a partial write seen before it was complete, a failed
//!   attempt, or content that was not announced).
//!
//! **A removal that an announced replacement completes.** A replacement done as a removal and a
//! creation more than the watch's quiet second apart is two records. The removal is decided
//! first and stays a `removed` mismatch: a decision is never rewritten. When a later record of
//! that machine and path is `announced` and the agent says it replaces a removed file
//! (`replaces.how` is `remove_then_add`, with the removal's time and the old file's hash), and
//! the removal is the one the agent means (the same path, its record's time is the stated
//! removal time, within the agent's own window of 60 seconds before, and the old hash is the one
//! the removal carried), the later record is still `announced` as always and also names the
//! removal's record. Health counts such a pair apart from the true mismatches. Nothing else
//! changes: a removal no announced replacement follows, or one the agent does not link, stays a
//! mismatch.
//!
//! **A symbolic link.** A link has no content: for a link the agent sends, in its own record
//! (`data.new.link_sha256`, beside `kind` `symlink` and `hash_status` `link`), the sha256 of
//! the link's target exactly as the link holds it, and no content hash. `spudd announce-change
//! ... --link-target TARGET` (in place of `--sha256`; exactly one of the two) announces a link
//! at `--path` pointing to `TARGET`, which must be absolute (as `systemctl enable` writes it),
//! at most [`MAX_PATH_BYTES`] bytes, with no control character and no empty, `.` or `..` part.
//! The entry is written with the same six members as any other: its `sha256` member is the
//! link key, [`link_key`] of the target's sha256 (a hash under a name of its own,
//! [`LINK_DOMAIN`]), not a content hash. A record matches it only when the agent says the new
//! entry is a link, sent no content hash and sent a target hash whose link key is the entry's.
//! So a link to another target does not match, a regular file never matches a link entry (its
//! content hash is not a link key), and a link never matches an entry announced by content
//! hash. Such a record is a mismatch with the reasons above, exactly as before: a link that is
//! not announced with its target is `no_content_hash`, with the agent's `hash_status` `link`
//! kept beside it. An older build reads the same note and takes a link entry for an ordinary
//! entry whose hash no record has, so under it the announced link is `no_content_hash` as
//! before and nothing else changes.
//!
//! Records of a path nobody announced have no marker, even when they belong to an announced
//! replacement (a temporary file renamed onto the announced path, a dated copy of the old
//! file): announce those paths too, or expect them to be decided as unannounced changes.
//!
//! **Ended entries are kept a day.** A record is matched when it is decided, which may be
//! later than when it was stored (a backlog, a burst). So a writer keeps ended entries for
//! [`KEEP_ENDED_SECONDS`], and drops the oldest ended one first when the note is full; the note
//! never holds more than [`MAX_LIVE`] entries in all, which an older build also reads.
//!
//! **Two writers.** Two `announce-change` runs at the same moment can lose one of the two
//! entries (the last rename wins). The change it named is then decided without a marker,
//! which is the safe direction. Run them one after another.
use crate::{Error, Result};
use spud_proto::{Map, Value};
use std::path::Path;

/// The note's file in the state directory.
pub const FILE: &str = "change-announcements.json";
/// The note's schema name.
pub const SCHEMA: &str = "spudguard.change-announcements.v1";
/// Entries whose window has not ended, at most; also the most entries the note holds in all.
pub const MAX_LIVE: usize = 64;
/// Seconds an ended entry is kept for records decided after their window, when there is room.
pub const KEEP_ENDED_SECONDS: i64 = 86_400;
/// The longest window, in seconds.
pub const MAX_VALID_SECONDS: u64 = 900;
/// Longest path accepted, in bytes.
pub const MAX_PATH_BYTES: usize = 1024;
/// Longest reason accepted, in characters.
pub const MAX_REASON_CHARS: usize = 200;
/// Largest note read.
const MAX_FILE_BYTES: u64 = 256 * 1024;
/// The name a link key is hashed under, so that no content hash is a link key.
pub const LINK_DOMAIN: &str = "spudguard.change-announcement.link-target.v1\n";

/// The link key of a link whose target has the sha256 `target_sha256` (lowercase hex, as the
/// agent sends it): the sha256 of [`LINK_DOMAIN`] followed by that hex text. This is what a link
/// announcement writes in its entry's `sha256` member.
pub fn link_key(target_sha256: &str) -> String {
    let mut text = String::with_capacity(LINK_DOMAIN.len() + target_sha256.len());
    text.push_str(LINK_DOMAIN);
    text.push_str(target_sha256);
    spud_proto::digest::sha256_hex(text.as_bytes()).as_str().to_owned()
}

/// One announced change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub asset: String,
    pub path: String,
    pub sha256: String,
    /// The window, manager seconds: `[from, until]`.
    pub from: i64,
    pub until: i64,
    pub reason: String,
}

/// What a file-change record is, against the note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Marker {
    /// Machine, path, new content hash and window all match; the entry's reason.
    Announced(String),
    /// Machine and path match an entry, but the hash or the window does not: the reason code
    /// ([`MISMATCH_CODES`]) and the reason text of the entry it was held against.
    Mismatch { code: &'static str, reason: String },
}

/// Why a record of an announced path is a mismatch.
pub const MISMATCH_CODES: [&str; 6] =
    ["outside_window", "removed", "no_content_hash", "content_unchanged", "other_content", "still_being_written"];
/// The reason codes an exported decision line of the older schema (version 3) may carry.
pub const MISMATCH_CODES_V3: [&str; 5] = ["outside_window", "removed", "no_content_hash", "content_unchanged", "other_content"];
/// The agent's `hash_status` values that mean it sent no content hash because it does not or
/// could not hash the file: its own rule for a folder reported without content
/// (`metadata_only`), a file too large, unreadable or changing while read, a directory. A link
/// (`link`) is matched by its target and stays a mismatch.
pub const NOT_COMPARED_STATUSES: [&str; 5] = ["metadata_only", "oversize", "unreadable", "unstable", "dir"];

/// For a `no_content_hash` mismatch whose kept `hash_status` is one of [`NOT_COMPARED_STATUSES`]:
/// that status. Such an announced change could not be compared, which is not a mismatch (review
/// 2026-11-27, C2). `None` for every other marker, and for a row written without a status.
pub fn not_compared(mismatch: Option<&str>, hash_status: Option<&str>) -> Option<&'static str> {
    if mismatch != Some("no_content_hash") {
        return None;
    }
    NOT_COMPARED_STATUSES.into_iter().find(|s| Some(*s) == hash_status)
}

/// The agent's window for pairing an addition with the removal before it, in milliseconds
/// (`REPLACE_WINDOW_MS` of the agent's file watch).
pub const REPLACE_WINDOW_MS: i64 = 60_000;
/// Removals of announced paths remembered for pairing, at most.
const MAX_REMOVALS: usize = 256;

impl Marker {
    /// Stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Marker::Announced(_) => "announced",
            Marker::Mismatch { .. } => "announcement_mismatch",
        }
    }
    /// The announcement's reason text.
    pub fn reason(&self) -> &str {
        match self {
            Marker::Announced(reason) | Marker::Mismatch { reason, .. } => reason,
        }
    }
    /// The mismatch's reason code, if it is one.
    pub fn mismatch(&self) -> Option<&'static str> {
        match self {
            Marker::Announced(_) => None,
            Marker::Mismatch { code, .. } => Some(code),
        }
    }
}

/// A file-change record as matching sees it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Change<'a> {
    pub path: &'a str,
    /// New content hash, if the agent sent one.
    pub after: Option<&'a str>,
    /// Old content hash, if the agent sent one.
    pub before: Option<&'a str>,
    /// A removal (no new entry).
    pub removed: bool,
    /// Manager seconds when the record was stored.
    pub stored: f64,
    /// The machine's observation time, seconds.
    pub observed: f64,
    /// The agent says the writer had not closed the file (`settled` is `open`).
    pub open: bool,
}

pub(crate) fn asset_ok(asset: &str) -> bool {
    (3..=8).contains(&asset.len()) && asset.bytes().all(|b| b.is_ascii_digit())
}

fn path_ok(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= MAX_PATH_BYTES
        && !path.chars().any(char::is_control)
        && path.split('/').skip(1).all(|part| !part.is_empty() && part != "." && part != "..")
}

fn hash_ok(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn reason_ok(reason: &str) -> bool {
    let n = reason.chars().count();
    (1..=MAX_REASON_CHARS).contains(&n)
        && reason.trim() == reason
        && spud_proto::types::text::label(reason, MAX_REASON_CHARS).is_ok()
}

impl Entry {
    fn check(&self) -> bool {
        asset_ok(&self.asset)
            && path_ok(&self.path)
            && hash_ok(&self.sha256)
            && reason_ok(&self.reason)
            && self.from >= 0
            && self.until >= self.from
            && u64::try_from(self.until - self.from).is_ok_and(|w| w <= MAX_VALID_SECONDS)
    }

    fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("asset".into(), Value::from(self.asset.as_str()));
        m.insert("from".into(), Value::from(self.from));
        m.insert("path".into(), Value::from(self.path.as_str()));
        m.insert("reason".into(), Value::from(self.reason.as_str()));
        m.insert("sha256".into(), Value::from(self.sha256.as_str()));
        m.insert("until".into(), Value::from(self.until));
        Value::Object(m)
    }

    fn from_value(v: &Value) -> Option<Self> {
        let m = v.as_object()?;
        if m.len() != 6 {
            return None;
        }
        let text = |k: &str| m.get(k).and_then(Value::as_str).map(str::to_owned);
        let entry = Entry {
            asset: text("asset")?,
            path: text("path")?,
            sha256: text("sha256")?,
            from: m.get("from")?.as_i64()?,
            until: m.get("until")?.as_i64()?,
            reason: text("reason")?,
        };
        entry.check().then_some(entry)
    }
}

fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("entries".into(), Value::Array(entries.iter().map(Entry::to_value).collect()));
    m.insert("schema".into(), Value::from(SCHEMA));
    spud_proto::canonical::to_vec(&Value::Object(m))
}

/// Read the note strictly: exactly the canonical text this module writes, every entry valid,
/// at most [`MAX_LIVE`] entries (the writer drops ended ones before it adds one).
/// The note's entries as they are now, read-only (evidence version 2's `baseline_context`
/// `announced`). Empty when there is no note or it cannot be read.
pub(crate) fn entries(state: &Path) -> Vec<Entry> {
    let file = state.join(FILE);
    match spud_store::fs::read_private_file_bounded(&file, MAX_FILE_BYTES, spud_store::fs::ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => decode(&bytes).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

fn decode(bytes: &[u8]) -> Result<Vec<Entry>> {
    let limits = spud_proto::strict::Limits::with_max_bytes(MAX_FILE_BYTES as usize);
    let v = spud_proto::strict::parse(bytes, &limits).map_err(|_| Error::new("announcements_invalid"))?;
    let m = v.as_object().ok_or(Error::new("announcements_invalid"))?;
    if m.len() != 2 || m.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(Error::new("announcements_invalid"));
    }
    let list = m.get("entries").and_then(Value::as_array).ok_or(Error::new("announcements_invalid"))?;
    if list.len() > MAX_LIVE {
        return Err(Error::new("announcements_invalid"));
    }
    let entries: Vec<Entry> =
        list.iter().map(Entry::from_value).collect::<Option<_>>().ok_or(Error::new("announcements_invalid"))?;
    if encode(&entries) != bytes {
        return Err(Error::new("announcements_invalid"));
    }
    Ok(entries)
}

/// What `spudd announce-change` asks for.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    pub asset: &'a str,
    pub path: &'a str,
    pub sha256: &'a str,
    pub valid_seconds: u64,
    pub reason: &'a str,
}

/// What `spudd announce-change --link-target` asks for: a symbolic link at `path` whose target
/// is `link_target`.
#[derive(Clone, Debug)]
pub struct LinkRequest<'a> {
    pub asset: &'a str,
    pub path: &'a str,
    pub link_target: &'a str,
    pub valid_seconds: u64,
    pub reason: &'a str,
}

/// Write one announcement into the state directory's note. Returns the entries whose window has
/// not ended, this one included (ended ones kept a day are not counted). Refuses (nothing written) a bad argument, a note that cannot
/// be read, or a note that already holds [`MAX_LIVE`] live entries.
pub fn announce(state: &Path, request: &Request<'_>, now: i64) -> Result<usize> {
    write_entry(state, request.asset, request.path, request.sha256, request.valid_seconds, request.reason, now)
}

/// Write one link announcement into the state directory's note: an entry whose `sha256` member
/// is the [`link_key`] of the target's sha256. Returns what [`announce`] returns. Refuses
/// (`announce_link_target`, nothing written) a target that is not absolute, is longer than
/// [`MAX_PATH_BYTES`], holds a control character or has an empty, `.` or `..` part.
pub fn announce_link(state: &Path, request: &LinkRequest<'_>, now: i64) -> Result<usize> {
    check_request(request.asset, request.path, request.reason)?;
    if !path_ok(request.link_target) {
        return Err(Error::new("announce_link_target"));
    }
    let key = link_key(spud_proto::digest::sha256_hex(request.link_target.as_bytes()).as_str());
    write_entry(state, request.asset, request.path, &key, request.valid_seconds, request.reason, now)
}

fn check_request(asset: &str, path: &str, reason: &str) -> Result<()> {
    for (ok, code) in [(asset_ok(asset), "announce_asset"), (path_ok(path), "announce_path"), (reason_ok(reason), "announce_reason")] {
        if !ok {
            return Err(Error::new(code));
        }
    }
    Ok(())
}

fn write_entry(state: &Path, asset: &str, path: &str, sha256: &str, valid_seconds: u64, reason: &str, now: i64) -> Result<usize> {
    let request = Request { asset, path, sha256, valid_seconds, reason };
    crate::agent_decide::check_state_path(state)?;
    spud_store::fs::check_private_dir(state)?;
    let valid = i64::try_from(request.valid_seconds).map_err(|_| Error::new("announce_valid_seconds"))?;
    if !(1..=MAX_VALID_SECONDS).contains(&request.valid_seconds) {
        return Err(Error::new("announce_valid_seconds"));
    }
    if now < 0 {
        return Err(Error::new("announce_clock"));
    }
    let entry = Entry {
        asset: request.asset.to_owned(),
        path: request.path.to_owned(),
        sha256: request.sha256.to_owned(),
        from: now,
        until: now.saturating_add(valid),
        reason: request.reason.to_owned(),
    };
    for (ok, code) in [
        (asset_ok(&entry.asset), "announce_asset"),
        (path_ok(&entry.path), "announce_path"),
        (hash_ok(&entry.sha256), "announce_sha256"),
        (reason_ok(&entry.reason), "announce_reason"),
    ] {
        if !ok {
            return Err(Error::new(code));
        }
    }
    let file = state.join(FILE);
    let mut entries = match spud_store::fs::read_private_file_bounded(&file, MAX_FILE_BYTES, spud_store::fs::ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => decode(&bytes)?,
        Err(_) if !file.try_exists()? => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    entries.retain(|e| e.until.saturating_add(KEEP_ENDED_SECONDS) >= now);
    if entries.iter().filter(|e| e.until >= now).count() >= MAX_LIVE {
        return Err(Error::new("announcements_full"));
    }
    // Room for one: the entry that ended first goes first (only ended ones can be left here).
    while entries.len() >= MAX_LIVE {
        let Some(first) = entries.iter().enumerate().filter(|(_, e)| e.until < now).min_by_key(|(_, e)| e.until).map(|(i, _)| i)
        else {
            return Err(Error::new("announcements_full"));
        };
        entries.remove(first);
    }
    entries.push(entry);
    if !file.try_exists()? {
        spud_store::fs::create_private_file_excl(&file)?;
    }
    spud_store::fs::write_private_file_atomic(&file, &encode(&entries))?;
    Ok(entries.iter().filter(|e| e.until >= now).count())
}

/// What says an announcement note changed: device, inode, modification and change times (ns)
/// and length. Every writer replaces a note by rename, so a rewrite has a new inode even when its
/// length and modification time are the old ones (intake review F6).
pub(crate) type NoteKey = (u64, u64, i128, i128, u64);

/// The [`NoteKey`] of a note's `symlink_metadata`.
pub(crate) fn note_key(meta: &std::fs::Metadata) -> NoteKey {
    use std::os::unix::fs::MetadataExt;
    let ns = |secs: i64, nsec: i64| i128::from(secs).saturating_mul(1_000_000_000).saturating_add(i128::from(nsec));
    (meta.dev(), meta.ino(), ns(meta.mtime(), meta.mtime_nsec()), ns(meta.ctime(), meta.ctime_nsec()), meta.len())
}

/// The note as the deciding step holds it: read again only when the file changed.
#[derive(Debug, Default)]
pub(crate) struct Notes {
    entries: Vec<Entry>,
    /// The file last read, as [`crate::announce::note_key`] sees it.
    seen: Option<crate::announce::NoteKey>,
    pub(crate) last_error: Option<&'static str>,
}

impl Notes {
    /// Read the note if it changed since the last look. A note that cannot be read leaves no
    /// entry in force (so no marker) and its reason is kept. Never fails.
    pub(crate) fn refresh(&mut self, state: &Path) {
        let file = state.join(FILE);
        let meta = match std::fs::symlink_metadata(&file) {
            Ok(meta) => meta,
            Err(_) => {
                self.entries.clear();
                self.seen = None;
                self.last_error = None;
                return;
            }
        };
        let key = crate::announce::note_key(&meta);
        if self.seen == Some(key) {
            return;
        }
        self.seen = Some(key);
        let read = spud_store::fs::read_private_file_bounded(&file, MAX_FILE_BYTES, spud_store::fs::ModeRule::ExactlyOwnerRw)
            .map_err(Error::from)
            .and_then(|bytes| decode(&bytes));
        match read {
            Ok(entries) => {
                self.entries = entries;
                self.last_error = None;
            }
            Err(error) => {
                self.entries.clear();
                self.last_error = Some(error.code());
            }
        }
    }

    /// Entries whose window has not ended at `now`.
    pub(crate) fn live(&self, now: i64) -> usize {
        self.entries.iter().filter(|e| e.until >= now).count()
    }

    /// The marker of a file-change record of `asset` that is not a link.
    #[cfg(test)]
    pub(crate) fn check(&self, asset: &str, change: &Change<'_>) -> Option<Marker> {
        self.check_link(asset, change, None)
    }

    /// The marker of a file-change record of `asset` whose new entry may be a symbolic link:
    /// `link` is the [`link_key`] of the target hash the agent sent ([`link_key_from_data`]),
    /// `None` for anything that is not a link. It only adds a way to be `announced`; the
    /// mismatch reasons are decided from `change` alone, as for any record.
    pub(crate) fn check_link(&self, asset: &str, change: &Change<'_>, link: Option<&str>) -> Option<Marker> {
        let same: Vec<&Entry> = self.entries.iter().filter(|e| e.asset == asset && e.path == change.path).collect();
        if same.is_empty() {
            return None;
        }
        let holds = |e: &Entry, t: f64| t.is_finite() && t >= e.from as f64 && t <= e.until as f64;
        let inside: Vec<&Entry> = same.iter().copied().filter(|e| holds(e, change.stored) || holds(e, change.observed)).collect();
        if let Some(e) = inside.iter().find(|e| change.after == Some(e.sha256.as_str()) || link == Some(e.sha256.as_str())) {
            return Some(Marker::Announced(e.reason.clone()));
        }
        // The removal of exactly the content announced for this path in the window: the file
        // announced by its hash is the one that went (a temporary file renamed onto the real
        // path, or a file announced to be removed). Announced (task C2 of the 2026-11-27 round).
        if change.removed
            && let Some(e) = inside.iter().find(|e| change.before == Some(e.sha256.as_str()))
        {
            return Some(Marker::Announced(e.reason.clone()));
        }
        let newest = |list: &[&Entry]| list.iter().max_by_key(|e| (e.from, e.until)).map(|e| e.reason.clone());
        let Some(reason) = newest(&inside) else {
            return Some(Marker::Mismatch { code: "outside_window", reason: newest(&same).unwrap_or_default() });
        };
        let code = if change.removed {
            "removed"
        } else if change.after.is_none() {
            "no_content_hash"
        } else if change.after == change.before {
            "content_unchanged"
        } else if change.open {
            "still_being_written"
        } else {
            "other_content"
        };
        Some(Marker::Mismatch { code, reason })
    }
}

/// What the agent's file-change record says about how the path settled and what it replaced.
/// Both members are absent in a record of an older agent, and then this is the default (nothing
/// known), so matching is exactly what it was.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Replacement {
    /// `settled` is `open`.
    pub open: bool,
    /// `replaces.how` is `remove_then_add`: the removal and the addition are two records.
    pub remove_then_add: bool,
    /// The old file's hash, as the agent says.
    pub old_sha256: Option<String>,
    /// When the agent recorded the removal (ms), if it made a record of it.
    pub removed_ms: Option<i64>,
}

impl Replacement {
    /// Read `settled` and `replaces` from the stored record's `data`. A member of another shape
    /// counts as absent.
    pub(crate) fn from_data(data: Option<&Value>) -> Self {
        let Some(data) = data else { return Self::default() };
        let open = data.get("settled").and_then(Value::as_str) == Some("open");
        let Some(replaces) = data.get("replaces").filter(|r| r.as_object().is_some()) else {
            return Self { open, ..Self::default() };
        };
        let remove_then_add = replaces.get("how").and_then(Value::as_str) == Some("remove_then_add");
        Self {
            open,
            remove_then_add,
            old_sha256: replaces.get("sha256").and_then(Value::as_str).map(str::to_owned),
            // Only a time in the valid range (as `agent_watch` reads times); anything else is absent.
            removed_ms: replaces
                .get("removed_ms")
                .and_then(Value::as_i64)
                .filter(|ms| (0..=crate::agent_watch::MAX_TIME_MS).contains(ms)),
        }
    }
}

/// The removals of announced paths decided so far that a later record may complete.
#[derive(Debug, Default)]
pub(crate) struct Removals {
    /// By machine and path: the removal's record, observation time (ms) and old hash.
    by_path: std::collections::BTreeMap<(String, String), (i64, i64, Option<String>)>,
}

impl Removals {
    /// Remember a removal that was decided as a `removed` mismatch.
    pub(crate) fn note(&mut self, asset: &str, path: &str, record: i64, observed_ms: i64, old_sha256: Option<String>) {
        if self.by_path.len() >= MAX_REMOVALS
            && let Some(oldest) = self.by_path.iter().min_by_key(|(_, v)| v.0).map(|(k, _)| k.clone())
        {
            self.by_path.remove(&oldest);
        }
        self.by_path.insert((asset.to_owned(), path.to_owned()), (record, observed_ms, old_sha256));
    }

    /// The removal an announced addition completes, if it is the one the addition's
    /// `replaces` names; that removal is not offered again.
    pub(crate) fn complete(&mut self, asset: &str, path: &str, observed_ms: i64, replaces: &Replacement) -> Option<i64> {
        if !replaces.remove_then_add {
            return None;
        }
        let removed_ms = replaces.removed_ms?;
        let key = (asset.to_owned(), path.to_owned());
        let (record, at, old) = self.by_path.get(&key)?;
        let in_window = (0..=REPLACE_WINDOW_MS).contains(&observed_ms.saturating_sub(*at));
        // `abs_diff` cannot overflow, whatever the sensor sent (release builds keep overflow checks).
        if !in_window || removed_ms.abs_diff(*at) > 1000 || *old != replaces.old_sha256 {
            return None;
        }
        let record = *record;
        self.by_path.remove(&key);
        Some(record)
    }
}

/// The [`link_key`] of the new entry of the agent's file-change record (the stored record's
/// `data`), when the agent says it is a symbolic link (`new.kind` is `symlink`), sent no content
/// hash (`new.sha256` absent or null) and sent the target's sha256 (`new.link_sha256`, 64
/// lowercase hex digits). `None` otherwise, so a regular file, a removal, a link whose target
/// could not be read and a record of another shape are matched exactly as before.
pub(crate) fn link_key_from_data(data: Option<&Value>) -> Option<String> {
    let new = data?.get("new")?.as_object()?;
    if new.get("kind").and_then(Value::as_str) != Some("symlink") || new.get("sha256").is_some_and(|v| !v.is_null()) {
        return None;
    }
    let target = new.get("link_sha256").and_then(Value::as_str).filter(|h| hash_ok(h))?;
    Some(link_key(target))
}

/// The marker of a projected record, if it is a file change: from its `syscheck` member
/// (`path`, `event`, `sha256_after`, `sha256_before`), the machine's agent id, the record's
/// stored and observed times (seconds), what the agent says about how the file settled, and the
/// link key of a new symbolic link ([`link_key_from_data`]).
pub(crate) fn marker_for(
    notes: &Notes,
    asset: &str,
    record: &Value,
    stored: f64,
    observed: f64,
    settled: &Replacement,
    link: Option<&str>,
) -> Option<Marker> {
    let syscheck = record.get("syscheck")?;
    let change = Change {
        path: syscheck.get("path").and_then(Value::as_str)?,
        after: syscheck.get("sha256_after").and_then(Value::as_str),
        before: syscheck.get("sha256_before").and_then(Value::as_str),
        removed: syscheck.get("event").and_then(Value::as_str) == Some("deleted"),
        stored,
        observed,
        open: settled.open,
    };
    notes.check_link(asset, &change, link)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const HASH: &str = "d7bc5c3474ca76a295fc7fd82453e93fd9d46d0b159938ea657eea14e2ec760e";

    fn state() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("shadow-manager-test");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(state.join("SHADOW-LIVE"), b"").unwrap();
        (dir, state)
    }

    fn request<'a>(path: &'a str, reason: &'a str) -> Request<'a> {
        Request { asset: "002", path, sha256: HASH, valid_seconds: 600, reason }
    }

    #[test]
    fn an_announcement_is_written_owner_only_and_matched_exactly() {
        let (_dir, state) = state();
        assert_eq!(announce(&state, &request("/usr/local/bin/spudd", "upgrade"), 1000).unwrap(), 1);
        let mode = std::fs::metadata(state.join(FILE)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let mut notes = Notes::default();
        notes.refresh(&state);
        assert_eq!(notes.live(1000), 1);
        let change = |path: &'static str, after: Option<&'static str>, stored: f64| Change {
            path,
            after,
            before: None,
            removed: false,
            stored,
            observed: stored,
            open: false,
        };
        let at = |path: &'static str, hash: Option<&'static str>, stored: f64| notes.check("002", &change(path, hash, stored));
        let mismatch = |code: &'static str| Some(Marker::Mismatch { code, reason: "upgrade".into() });
        let other = "0000000000000000000000000000000000000000000000000000000000000000";
        assert_eq!(at("/usr/local/bin/spudd", Some(HASH), 1300.0), Some(Marker::Announced("upgrade".into())));
        assert_eq!(at("/usr/local/bin/spudd", Some(other), 1300.0), mismatch("other_content"));
        assert_eq!(at("/usr/local/bin/spudd", None, 1300.0), mismatch("no_content_hash"), "no new hash cannot match");
        assert_eq!(at("/usr/local/bin/spudd", Some(HASH), 1601.0), mismatch("outside_window"), "after the window");
        assert_eq!(at("/usr/local/bin/spudd", Some(HASH), 999.0), mismatch("outside_window"), "before the window");
        assert_eq!(at("/usr/local/bin/other", Some(HASH), 1300.0), None);
        assert_eq!(notes.check("003", &change("/usr/local/bin/spudd", Some(HASH), 1300.0)), None, "another machine");
        // Observed inside the window, stored after it (delivered late): still announced.
        let late = Change { observed: 1300.0, ..change("/usr/local/bin/spudd", Some(HASH), 5000.0) };
        assert_eq!(notes.check("002", &late), Some(Marker::Announced("upgrade".into())));
        // A removal, and a metadata change that kept the old content.
        let removed = Change { removed: true, ..change("/usr/local/bin/spudd", None, 1300.0) };
        assert_eq!(notes.check("002", &removed), mismatch("removed"));
        // The removal of exactly the announced content (a temporary file announced by its hash,
        // then renamed onto the real path; or a file announced by hash to be removed): announced
        // (task C2). Of other content, or outside the window: as before.
        let gone = Change { removed: true, before: Some(HASH), ..change("/usr/local/bin/spudd", None, 1300.0) };
        assert_eq!(notes.check("002", &gone), Some(Marker::Announced("upgrade".into())));
        let other_gone = Change { removed: true, before: Some(other), ..change("/usr/local/bin/spudd", None, 1300.0) };
        assert_eq!(notes.check("002", &other_gone), mismatch("removed"));
        let late_gone = Change { removed: true, before: Some(HASH), ..change("/usr/local/bin/spudd", None, 1601.0) };
        assert_eq!(notes.check("002", &late_gone), mismatch("outside_window"));
        let same = Change { before: Some(other), ..change("/usr/local/bin/spudd", Some(other), 1300.0) };
        assert_eq!(notes.check("002", &same), mismatch("content_unchanged"));
    }

    #[test]
    fn any_live_announcement_of_a_path_matches_and_ended_ones_are_kept_a_day() {
        const SECOND: &str = "1111111111111111111111111111111111111111111111111111111111111111";
        const THIRD: &str = "2222222222222222222222222222222222222222222222222222222222222222";
        let (_dir, state) = state();
        announce(&state, &request("/usr/local/bin/spudd", "first attempt"), 1000).unwrap();
        let second = Request { sha256: SECOND, ..request("/usr/local/bin/spudd", "second attempt") };
        assert_eq!(announce(&state, &second, 1200).unwrap(), 2);
        let mut notes = Notes::default();
        notes.refresh(&state);
        let at = |hash: &'static str, t: f64| {
            notes.check("002", &Change { path: "/usr/local/bin/spudd", after: Some(hash), before: None, removed: false, stored: t, observed: t, open: false })
        };
        assert_eq!(at(HASH, 1300.0), Some(Marker::Announced("first attempt".into())));
        assert_eq!(at(SECOND, 1300.0), Some(Marker::Announced("second attempt".into())));
        // Held against the newest entry whose window holds it.
        assert_eq!(at(THIRD, 1300.0), Some(Marker::Mismatch { code: "other_content", reason: "second attempt".into() }));
        // A later write keeps ended entries for a day, so a record decided late is still judged
        // against them; after the day they go.
        assert_eq!(announce(&state, &request("/other", "later"), 2000).unwrap(), 1);
        notes.refresh(&state);
        assert_eq!((notes.live(2000), notes.entries.len()), (1, 3));
        announce(&state, &request("/other", "much later"), 1800 + KEEP_ENDED_SECONDS + 1).unwrap();
        notes.refresh(&state);
        assert_eq!(notes.entries.len(), 2, "windows that ended more than a day ago are gone");
    }

    #[test]
    fn an_open_file_with_other_content_is_its_own_reason_and_a_matching_one_is_announced() {
        let (_dir, state) = state();
        announce(&state, &request("/usr/local/bin/spudd", "upgrade"), 1000).unwrap();
        let mut notes = Notes::default();
        notes.refresh(&state);
        let other = "0000000000000000000000000000000000000000000000000000000000000000";
        let change = |after: Option<&'static str>, before: Option<&'static str>, open: bool| Change {
            path: "/usr/local/bin/spudd",
            after,
            before,
            removed: false,
            stored: 1300.0,
            observed: 1300.0,
            open,
        };
        let mismatch = |code: &'static str| Some(Marker::Mismatch { code, reason: "upgrade".into() });
        assert_eq!(notes.check("002", &change(Some(other), None, true)), mismatch("still_being_written"));
        assert_eq!(notes.check("002", &change(Some(other), None, false)), mismatch("other_content"));
        assert_eq!(notes.check("002", &change(Some(HASH), None, true)), Some(Marker::Announced("upgrade".into())));
        // The other reasons keep their place before it.
        assert_eq!(notes.check("002", &change(None, None, true)), mismatch("no_content_hash"));
        assert_eq!(notes.check("002", &change(Some(other), Some(other), true)), mismatch("content_unchanged"));
    }

    #[test]
    fn a_record_of_an_older_agent_has_nothing_to_read_and_a_removal_is_completed_once() {
        let parse = |text: &str| {
            let v = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
            Replacement::from_data(Some(&v))
        };
        assert_eq!(parse(r#"{"kind":"fim_extended"}"#), Replacement::default());
        assert_eq!(Replacement::from_data(None), Replacement::default());
        // Members of another shape count as absent.
        assert_eq!(parse(r#"{"settled":5,"replaces":"rename"}"#), Replacement::default());
        let r = parse(r#"{"settled":"open","replaces":{"how":"remove_then_add","sha256":null,"inode":3,"removed_ms":5000}}"#);
        assert_eq!(r, Replacement { open: true, remove_then_add: true, old_sha256: None, removed_ms: Some(5000) });
        let mut removals = Removals::default();
        removals.note("002", "/a", 7, 5000, None);
        // A rename, a removal time that is not the record's, the wrong old hash, and too late.
        assert_eq!(removals.complete("002", "/a", 6000, &Replacement { remove_then_add: false, ..r.clone() }), None);
        assert_eq!(removals.complete("002", "/a", 6000, &Replacement { removed_ms: Some(7000), ..r.clone() }), None);
        assert_eq!(removals.complete("002", "/a", 6000, &Replacement { old_sha256: Some(HASH.into()), ..r.clone() }), None);
        assert_eq!(removals.complete("002", "/a", 5000 + REPLACE_WINDOW_MS + 1, &r), None);
        assert_eq!(removals.complete("003", "/a", 6000, &r), None, "another machine");
        assert_eq!(removals.complete("002", "/b", 6000, &r), None, "another path");
        assert_eq!(removals.complete("002", "/a", 6000, &Replacement { removed_ms: None, ..r.clone() }), None);
        assert_eq!(removals.complete("002", "/a", 6000, &r), Some(7));
        assert_eq!(removals.complete("002", "/a", 6000, &r), None, "a removal is completed once");
    }

    #[test]
    fn an_extreme_removal_time_from_a_sensor_is_refused_without_a_panic() {
        let parse = |text: &str| {
            let v = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
            Replacement::from_data(Some(&v))
        };
        // A time outside the valid range is read as absent.
        for bad in ["-9223372036854775808", "9223372036854775807", "-1", "253402300800000"] {
            let r = parse(&format!(r#"{{"replaces":{{"how":"remove_then_add","removed_ms":{bad}}}}}"#));
            assert_eq!(r.removed_ms, None, "{bad}");
        }
        // Even a value that reaches `complete` directly cannot overflow.
        for (at, removed) in [(5000, i64::MIN), (5000, i64::MAX), (0, i64::MIN), (i64::MAX, i64::MIN)] {
            let mut removals = Removals::default();
            removals.note("002", "/a", 7, at, None);
            let r = Replacement { remove_then_add: true, removed_ms: Some(removed), ..Replacement::default() };
            assert_eq!(removals.complete("002", "/a", at, &r), None, "{at} {removed}");
            assert_eq!(removals.complete("002", "/a", i64::MIN, &r), None, "{at} {removed}");
        }
    }

    fn link_request<'a>(path: &'a str, target: &'a str) -> LinkRequest<'a> {
        LinkRequest { asset: "002", path, link_target: target, valid_seconds: 600, reason: "enable at boot" }
    }

    /// The agent's record `data` of a new entry: a link to `target`, or a regular file.
    fn data_of(new: &str) -> Value {
        let text = format!(r#"{{"kind":"fim_extended","change":"added","old":null,"new":{new}}}"#);
        spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap()
    }

    fn link_data(target: &str) -> Value {
        let hash = spud_proto::digest::sha256_hex(target.as_bytes());
        data_of(&format!(r#"{{"kind":"symlink","sha256":null,"link_sha256":"{}","hash_status":"link"}}"#, hash.as_str()))
    }

    #[test]
    fn a_link_announced_with_its_target_matches_and_nothing_else_does() {
        const LINK: &str = "/etc/systemd/system/multi-user.target.wants/spudguard-gateway.service";
        const TARGET: &str = "/etc/systemd/system/spudguard-gateway.service";
        let (_dir, state) = state();
        assert_eq!(announce_link(&state, &link_request(LINK, TARGET), 1000).unwrap(), 1);
        // A path announced by content hash, beside it.
        announce(&state, &request("/etc/example.conf", "upgrade"), 1000).unwrap();
        let mut notes = Notes::default();
        notes.refresh(&state);
        assert_eq!(notes.last_error, None);
        // A new entry as the agent sends it: no content hash, at most a target hash.
        let change = |path: &'static str, after: Option<&'static str>| Change {
            path,
            after,
            before: None,
            removed: false,
            stored: 1300.0,
            observed: 1300.0,
            open: false,
        };
        let at = |path: &'static str, data: &Value| {
            let link = link_key_from_data(Some(data));
            let after = data.get("new").and_then(|n| n.get("sha256")).and_then(Value::as_str).map(|_| HASH);
            notes.check_link("002", &change(path, after), link.as_deref())
        };
        let mismatch = |code: &'static str, reason: &str| Some(Marker::Mismatch { code, reason: reason.into() });
        assert_eq!(at(LINK, &link_data(TARGET)), Some(Marker::Announced("enable at boot".into())));
        // Another target, a target with one byte more, and a relative spelling of the same one.
        assert_eq!(at(LINK, &link_data("/etc/systemd/system/other.service")), mismatch("no_content_hash", "enable at boot"));
        assert_eq!(at(LINK, &link_data(&format!("{TARGET}/"))), mismatch("no_content_hash", "enable at boot"));
        assert_eq!(at(LINK, &link_data("../spudguard-gateway.service")), mismatch("no_content_hash", "enable at boot"));
        // A regular file where a link was announced, whatever its content.
        let file = data_of(&format!(r#"{{"kind":"file","sha256":"{HASH}","link_sha256":null,"hash_status":"hashed"}}"#));
        assert_eq!(link_key_from_data(Some(&file)), None);
        assert_eq!(at(LINK, &file), mismatch("other_content", "enable at boot"));
        // A link where a file was announced by its content hash, even a link whose target is
        // that very hash's text.
        assert_eq!(at("/etc/example.conf", &link_data(HASH)), mismatch("no_content_hash", "upgrade"));
        assert_eq!(at("/etc/example.conf", &link_data(TARGET)), mismatch("no_content_hash", "upgrade"));
        // Another machine, and a link whose kind or hashes say something else.
        let link = link_key_from_data(Some(&link_data(TARGET)));
        assert_eq!(notes.check_link("003", &change(LINK, None), link.as_deref()), None);
        let target_hash = spud_proto::digest::sha256_hex(TARGET.as_bytes());
        for new in [
            format!(r#"{{"kind":"file","sha256":null,"link_sha256":"{}"}}"#, target_hash.as_str()),
            format!(r#"{{"kind":"symlink","sha256":"{HASH}","link_sha256":"{}"}}"#, target_hash.as_str()),
            r#"{"kind":"symlink","sha256":null,"link_sha256":null,"hash_status":"metadata_only"}"#.to_owned(),
            format!(r#"{{"kind":"symlink","sha256":null,"link_sha256":"{}"}}"#, target_hash.as_str().to_uppercase()),
        ] {
            assert_eq!(link_key_from_data(Some(&data_of(&new))), None, "{new}");
        }
        assert_eq!(link_key_from_data(Some(&data_of("null"))), None, "a removal");
        assert_eq!(link_key_from_data(None), None);
    }

    #[test]
    fn a_link_entry_is_an_ordinary_entry_to_an_older_reader() {
        let (_dir, state) = state();
        // A note as an older build writes it is read as before.
        let older = format!(
            r#"{{"entries":[{{"asset":"002","from":1000,"path":"/usr/local/bin/spudd","reason":"upgrade","sha256":"{HASH}","until":1600}}],"schema":"{SCHEMA}"}}"#
        );
        std::fs::write(state.join(FILE), older.as_bytes()).unwrap();
        std::fs::set_permissions(state.join(FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut notes = Notes::default();
        notes.refresh(&state);
        assert_eq!((notes.live(1000), notes.last_error), (1, None));
        // A link entry added to it has the same six members, with a hash in `sha256`, so the
        // older reader's strict rules (which this build's decode keeps unchanged) accept it.
        announce_link(&state, &link_request("/etc/systemd/system/a.target.wants/x.service", "/etc/systemd/system/x.service"), 1100)
            .unwrap();
        let bytes = std::fs::read(state.join(FILE)).unwrap();
        let entries = decode(&bytes).unwrap();
        assert_eq!(entries.len(), 2);
        let v = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::EVENT).unwrap();
        for e in v.get("entries").and_then(Value::as_array).unwrap() {
            assert_eq!(e.as_object().unwrap().len(), 6);
            assert!(hash_ok(e.get("sha256").and_then(Value::as_str).unwrap()));
        }
        assert_eq!(entries.get(1).unwrap().sha256, link_key(spud_proto::digest::sha256_hex(b"/etc/systemd/system/x.service").as_str()));
        // To a reader that knows no link keys it is an entry no content hash has.
        notes.refresh(&state);
        let plain = Change {
            path: "/etc/systemd/system/a.target.wants/x.service",
            after: None,
            before: None,
            removed: false,
            stored: 1200.0,
            observed: 1200.0,
            open: false,
        };
        assert_eq!(notes.check("002", &plain), Some(Marker::Mismatch { code: "no_content_hash", reason: "enable at boot".into() }));
    }

    #[test]
    fn a_hostile_link_target_is_refused_and_nothing_is_written() {
        let (_dir, state) = state();
        let long = format!("/{}", "a".repeat(MAX_PATH_BYTES));
        for target in [
            "",
            "relative/target",
            "../spudguard-gateway.service",
            "/a/../b",
            "/a//b",
            "/a/./b",
            "/a/",
            "/a\nb",
            "/a\u{1b}[2Jb",
            "/a\u{7f}b",
            "/a\0b",
            long.as_str(),
        ] {
            let error = announce_link(&state, &link_request("/etc/x.wants/y.service", target), 10).unwrap_err();
            assert_eq!(error.code(), "announce_link_target", "{target:?}");
        }
        assert!(!state.join(FILE).exists(), "nothing was written");
        // The other arguments are refused as for a content announcement.
        let mut bad = link_request("relative", "/t");
        assert_eq!(announce_link(&state, &bad, 10).unwrap_err().code(), "announce_path");
        bad = LinkRequest { asset: "2", ..link_request("/x", "/t") };
        assert_eq!(announce_link(&state, &bad, 10).unwrap_err().code(), "announce_asset");
        bad = LinkRequest { valid_seconds: MAX_VALID_SECONDS + 1, ..link_request("/x", "/t") };
        assert_eq!(announce_link(&state, &bad, 10).unwrap_err().code(), "announce_valid_seconds");
        // The longest accepted target is accepted.
        let longest = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
        assert_eq!(announce_link(&state, &link_request("/x", &longest), 10).unwrap(), 1);
    }

    #[test]
    fn bad_requests_are_refused_and_the_note_is_bounded() {
        let (_dir, state) = state();
        let mut bad = request("/x", "r");
        for (field, code) in [
            ("asset", "announce_asset"),
            ("path", "announce_path"),
            ("sha256", "announce_sha256"),
            ("reason", "announce_reason"),
        ] {
            let mut r = request("/x", "r");
            match field {
                "asset" => r.asset = "02",
                "path" => r.path = "relative/path",
                "sha256" => r.sha256 = "ABC",
                _ => r.reason = "",
            }
            assert_eq!(announce(&state, &r, 10).unwrap_err().code(), code);
        }
        for path in ["/a/../b", "/a//b", "/a/", "/a\nb"] {
            assert_eq!(announce(&state, &request(path, "r"), 10).unwrap_err().code(), "announce_path", "{path:?}");
        }
        bad.valid_seconds = MAX_VALID_SECONDS + 1;
        assert_eq!(announce(&state, &bad, 10).unwrap_err().code(), "announce_valid_seconds");
        bad.valid_seconds = 0;
        assert_eq!(announce(&state, &bad, 10).unwrap_err().code(), "announce_valid_seconds");
        for n in 0..MAX_LIVE {
            let path = format!("/p{n}");
            announce(&state, &request(&path, "r"), 10).unwrap();
        }
        assert_eq!(announce(&state, &request("/last", "r"), 10).unwrap_err().code(), "announcements_full");
        // Ended windows are dropped when the next one is written.
        assert_eq!(announce(&state, &request("/later", "r"), 10_000).unwrap(), 1);
        // A note that is not exactly what this writes is no note at all.
        std::fs::write(state.join(FILE), b"{\"entries\":[],\"schema\":\"other\"}").unwrap();
        let mut notes = Notes::default();
        notes.refresh(&state);
        assert_eq!((notes.live(0), notes.last_error), (0, Some("announcements_invalid")));
        assert!(announce(&state, &request("/x", "r"), 10).is_err());
        // A path in the state directory that is not a shadow state is refused.
        let plain = state.parent().unwrap().join("other");
        std::fs::create_dir(&plain).unwrap();
        assert!(announce(&plain, &request("/x", "r"), 10).is_err());
    }
}
