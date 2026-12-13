//! "I am changing the gateway's (or the storage server's) settings": the owner tells the manager
//! beforehand that a settings change of one kind is coming within a window, so the record feeds'
//! playbooks ([`crate::record_feeds`], `gateway_settings_change`) list the change daily instead of
//! telling it now. Shadow only, like every playbook outcome. **It never closes anything**: the
//! playbooks it lowers have `daily` as their lowest outcome, and storage deletes are told now
//! whatever the note says (it is only recorded beside them).
//!
//! **The note.** `spudd announce-settings --state DIR --kind KIND (--hours N | --until TIME)
//! --reason TEXT` writes one window to [`FILE`] in the state directory (owner-only, `0600`,
//! replaced atomically, canonical JSON): from now until `TIME`, at most [`MAX_WINDOW_SECONDS`]
//! ahead. `--done` instead ends every window of that kind still running, now. Kinds:
//! [`KINDS`]. A file of its own, so an older build never reads it. At most [`MAX_ENTRIES`]
//! windows are kept; one that ended more than [`KEEP_ENDED_SECONDS`] ago goes first. Whoever can
//! write the owner-only state directory can write it, which is the owner (and root), as for the
//! file-change announcements ([`crate::announce`]).
//!
//! **What the manager reads.** The note again whenever the file changes ([`Notes::refresh`]). A
//! change is covered when a window of its kind overlaps the span it happened in (a gateway
//! settings change happened between the two daily reads that bracket it); not covered otherwise;
//! unknown when the note cannot be read (which lowers nothing).
use crate::{Error, Result, announce::reason_ok, playbook::Answer};
use spud_proto::{Map, Value};
use std::path::Path;

/// The note's file in the state directory.
pub const FILE: &str = "settings-announcements.json";
/// The note's schema name.
pub const SCHEMA: &str = "spudguard.settings-announcements.v1";
/// The kinds of settings change a window can name.
pub const KINDS: [&str; 2] = ["gateway_settings", "storage"];
/// Windows kept at most.
pub const MAX_ENTRIES: usize = 32;
/// The longest window, in seconds (seven days).
pub const MAX_WINDOW_SECONDS: i64 = 7 * 86_400;
/// Seconds an ended window is kept (the gateway is read once a day, so a change shows up to a
/// day after it was made; thirty days keeps them for the record).
pub const KEEP_ENDED_SECONDS: i64 = 30 * 86_400;
/// Largest note read.
const MAX_FILE_BYTES: u64 = 32 * 1024;

/// One window, manager seconds: `[from, until)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: String,
    pub from: i64,
    pub until: i64,
    pub reason: String,
}

impl Entry {
    fn check(&self) -> bool {
        KINDS.contains(&self.kind.as_str())
            && reason_ok(&self.reason)
            && self.from >= 0
            && self.until >= self.from
            && self.until - self.from <= MAX_WINDOW_SECONDS
    }

    fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("from".into(), Value::from(self.from));
        m.insert("kind".into(), Value::from(self.kind.as_str()));
        m.insert("reason".into(), Value::from(self.reason.as_str()));
        m.insert("until".into(), Value::from(self.until));
        Value::Object(m)
    }

    fn from_value(v: &Value) -> Option<Self> {
        let m = v.as_object()?;
        if m.len() != 4 {
            return None;
        }
        let entry = Entry {
            kind: m.get("kind")?.as_str()?.to_owned(),
            from: m.get("from")?.as_i64()?,
            until: m.get("until")?.as_i64()?,
            reason: m.get("reason")?.as_str()?.to_owned(),
        };
        entry.check().then_some(entry)
    }

    /// Whether the window overlaps `[from, to]`.
    pub fn overlaps(&self, from: i64, to: i64) -> bool {
        self.from <= to && from < self.until
    }
}

fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("entries".into(), Value::Array(entries.iter().map(Entry::to_value).collect()));
    m.insert("schema".into(), Value::from(SCHEMA));
    spud_proto::canonical::to_vec(&Value::Object(m))
}

/// Read the note strictly: exactly the canonical text this module writes, every entry valid.
fn decode(bytes: &[u8]) -> Result<Vec<Entry>> {
    let invalid = || Error::new("settings_announcements_invalid");
    let limits = spud_proto::strict::Limits::with_max_bytes(MAX_FILE_BYTES as usize);
    let v = spud_proto::strict::parse(bytes, &limits).map_err(|_| invalid())?;
    let m = v.as_object().ok_or_else(invalid)?;
    if m.len() != 2 || m.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(invalid());
    }
    let list = m.get("entries").and_then(Value::as_array).ok_or_else(invalid)?;
    if list.len() > MAX_ENTRIES {
        return Err(invalid());
    }
    let entries: Vec<Entry> = list.iter().map(Entry::from_value).collect::<Option<_>>().ok_or_else(invalid)?;
    if encode(&entries) != bytes {
        return Err(invalid());
    }
    Ok(entries)
}

/// What `spudd announce-settings` asks for.
#[derive(Clone, Copy, Debug)]
pub enum Request<'a> {
    /// A change of `kind` may come from now until this time (manager seconds).
    Until { kind: &'a str, until: i64, reason: &'a str },
    /// Done: every window of `kind` still running ends now.
    Done { kind: &'a str, reason: &'a str },
}

/// What the note holds after a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// The end of the window of the request's kind running now, if any.
    pub open_until: Option<i64>,
    pub windows: usize,
}

fn read_note(file: &Path) -> Result<Vec<Entry>> {
    match spud_store::fs::read_private_file_bounded(file, MAX_FILE_BYTES, spud_store::fs::ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => decode(&bytes),
        Err(_) if !file.try_exists()? => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

/// Write one request into the state directory's note. Refuses (nothing written) a bad argument
/// or a note that cannot be read.
pub fn announce(state: &Path, request: Request<'_>, now: i64) -> Result<Written> {
    crate::agent_decide::check_state_path(state)?;
    spud_store::fs::check_private_dir(state)?;
    if now < 0 {
        return Err(Error::new("announce_clock"));
    }
    let (kind, reason) = match request {
        Request::Until { kind, reason, .. } | Request::Done { kind, reason } => (kind, reason),
    };
    if !KINDS.contains(&kind) {
        return Err(Error::new("announce_settings_kind"));
    }
    if !reason_ok(reason) {
        return Err(Error::new("announce_reason"));
    }
    let file = state.join(FILE);
    let mut entries = read_note(&file)?;
    entries.retain(|e| e.until.saturating_add(KEEP_ENDED_SECONDS) >= now);
    match request {
        Request::Until { until, .. } => {
            if until <= now || until - now > MAX_WINDOW_SECONDS {
                return Err(Error::new("announce_settings_until"));
            }
            while entries.len() >= MAX_ENTRIES {
                let Some(first) = entries.iter().enumerate().min_by_key(|(_, e)| e.until).map(|(i, _)| i) else { break };
                entries.remove(first);
            }
            entries.push(Entry { kind: kind.to_owned(), from: now, until, reason: reason.to_owned() });
        }
        Request::Done { .. } => {
            for e in entries.iter_mut().filter(|e| e.kind == kind && e.from <= now && now < e.until) {
                e.until = now.max(e.from);
            }
        }
    }
    if !file.try_exists()? {
        spud_store::fs::create_private_file_excl(&file)?;
    }
    spud_store::fs::write_private_file_atomic(&file, &encode(&entries))?;
    let open_until = entries.iter().filter(|e| e.kind == kind && e.from <= now && now < e.until).map(|e| e.until).max();
    Ok(Written { open_until, windows: entries.len() })
}

/// The note as the manager holds it: read again only when the file changed.
#[derive(Debug, Default)]
pub struct Notes {
    entries: Vec<Entry>,
    /// The file last read, as [`crate::announce::note_key`] sees it.
    seen: Option<crate::announce::NoteKey>,
    pub last_error: Option<&'static str>,
}

impl Notes {
    /// Read the note if it changed since the last look. A note that cannot be read leaves no
    /// window in force and keeps its reason (the check then answers unknown). Never fails.
    pub fn refresh(&mut self, state: &Path) {
        let file = state.join(FILE);
        let Ok(meta) = std::fs::symlink_metadata(&file) else {
            self.entries.clear();
            self.seen = None;
            self.last_error = None;
            return;
        };
        let key = crate::announce::note_key(&meta);
        if self.seen == Some(key) {
            return;
        }
        self.seen = Some(key);
        match read_note(&file) {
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

    /// Whether a window of `kind` overlaps `[from, to]`, with its reason code.
    pub fn covers(&self, kind: &str, from: i64, to: i64) -> (Answer, &'static str) {
        if self.last_error.is_some() {
            return (Answer::Unknown, "announcement_note_unreadable");
        }
        if self.entries.iter().any(|e| e.kind == kind && e.overlaps(from, to)) {
            (Answer::Yes, "announced_settings")
        } else {
            (Answer::No, "settings_not_announced")
        }
    }

    /// The end of the window of `kind` open at `now`, if one is (none when the note cannot be
    /// read).
    pub fn open_until(&self, kind: &str, now: i64) -> Option<i64> {
        if self.last_error.is_some() {
            return None;
        }
        self.entries.iter().filter(|e| e.kind == kind && e.from <= now && now < e.until).map(|e| e.until).max()
    }

    /// Windows held now.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const NOW: i64 = 1_800_000_000;

    fn state() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("shadow-manager-test");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(state.join("SHADOW-LIVE"), "").unwrap();
        (dir, state)
    }

    #[test]
    fn a_window_covers_its_kind_over_the_span_and_done_ends_it() {
        let (_d, state) = state();
        let mut notes = Notes::default();
        notes.refresh(&state);
        assert_eq!(notes.covers("gateway_settings", NOW, NOW + 60), (Answer::No, "settings_not_announced"));
        let w = announce(&state, Request::Until { kind: "gateway_settings", until: NOW + 7_200, reason: "new game forward" }, NOW)
            .unwrap();
        assert_eq!(w, Written { open_until: Some(NOW + 7_200), windows: 1 });
        notes.refresh(&state);
        // The daily read a day later still sees the change as covered: its span reaches back.
        assert_eq!(notes.covers("gateway_settings", NOW - 80_000, NOW + 6_400), (Answer::Yes, "announced_settings"));
        assert_eq!(notes.covers("storage", NOW - 80_000, NOW + 6_400), (Answer::No, "settings_not_announced"), "another kind");
        assert_eq!(notes.covers("gateway_settings", NOW + 7_200, NOW + 90_000).0, Answer::No, "after its end");
        let w = announce(&state, Request::Done { kind: "gateway_settings", reason: "done" }, NOW + 600).unwrap();
        assert_eq!(w.open_until, None);
        notes.refresh(&state);
        assert_eq!(notes.covers("gateway_settings", NOW + 700, NOW + 800).0, Answer::No);
    }

    /// A rewrite of the same length within the same timestamp tick (a script running `--done`
    /// right after the write) is still read: the key holds the device, the inode and the change
    /// time too, and every writer replaces the note by rename (intake review F6).
    #[test]
    fn a_rewrite_of_the_same_length_and_time_is_read_again() {
        let (_d, state) = state();
        let mut notes = Notes::default();
        announce(&state, Request::Until { kind: "gateway_settings", until: NOW + 7_200, reason: "new game forward" }, NOW).unwrap();
        notes.refresh(&state);
        assert_eq!(notes.covers("gateway_settings", NOW + 3_600, NOW + 3_600).0, Answer::Yes);
        let file = state.join(FILE);
        let before = std::fs::metadata(&file).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        let (old, new) = ((NOW + 7_200).to_string(), (NOW + 600).to_string());
        assert_eq!(old.len(), new.len());
        let lowered = text.replace(&old, &new);
        assert_eq!(lowered.len(), text.len());
        let temp = state.join("note.tmp");
        std::fs::write(&temp, &lowered).unwrap();
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600)).unwrap();
        let handle = std::fs::OpenOptions::new().write(true).open(&temp).unwrap();
        handle.set_modified(before.modified().unwrap()).unwrap();
        drop(handle);
        std::fs::rename(&temp, &file).unwrap();
        let after = std::fs::metadata(&file).unwrap();
        assert_eq!((after.modified().unwrap(), after.len()), (before.modified().unwrap(), before.len()));
        notes.refresh(&state);
        assert_eq!(notes.covers("gateway_settings", NOW + 3_600, NOW + 3_600).0, Answer::No, "the lowered window is read");
    }

    #[test]
    fn bad_requests_and_a_broken_note_are_refused_and_lower_nothing() {
        let (_d, state) = state();
        let bad = [
            ("gateway_settings", NOW, "x"),
            ("gateway_settings", NOW + MAX_WINDOW_SECONDS + 1, "x"),
            ("firewall", NOW + 60, "x"),
            ("storage", NOW + 60, ""),
        ];
        for (kind, until, reason) in bad {
            assert!(announce(&state, Request::Until { kind, until, reason }, NOW).is_err(), "{kind} {until} {reason:?}");
        }
        assert!(!state.join(FILE).exists());
        spud_store::fs::create_private_file_excl(&state.join(FILE)).unwrap();
        spud_store::fs::write_private_file_atomic(&state.join(FILE), b"{\"schema\":\"other\"}").unwrap();
        let mut notes = Notes::default();
        notes.refresh(&state);
        assert_eq!(notes.covers("storage", NOW, NOW).0, Answer::Unknown);
    }
}
