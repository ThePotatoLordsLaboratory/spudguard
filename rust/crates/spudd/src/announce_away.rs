//! "I am away" (decision 12 of the playbook research): the owner tells the manager beforehand that
//! they are away until a given time, so the plays that are more sensitive while the owner is away
//! raise their outcome ([`crate::playbook`]'s `owner_away` check). **Away only raises**: the check
//! may only appear where a yes makes an outcome stricter (an `escalate` condition on yes, or an
//! `inform` check), so no setting of this note can lower, close or excuse anything. Shadow only,
//! like every playbook outcome.
//!
//! **The note.** `spudd announce-away --state DIR --until TIME --reason TEXT` (or `--hours N`)
//! writes one period to [`FILE`] in the state directory (owner-only, `0600`, replaced
//! atomically, canonical JSON): from now until `TIME`, at most [`MAX_AWAY_SECONDS`] ahead.
//! `spudd announce-away --state DIR --back --reason TEXT` ends every period still running, now.
//! It is a file of its own, like the restart note ([`crate::announce_restart`]), so an older
//! build never reads it and an older note format is never touched. At most [`MAX_ENTRIES`]
//! periods are kept; a period that ended more than [`KEEP_ENDED_SECONDS`] ago goes first. The
//! note is signed by nobody: whoever can write the owner-only state directory can write it, which
//! is the owner (and root). Since away only raises, a forged note can only make a play stricter,
//! and removing a note only returns the plays to their ordinary outcome.
//!
//! **What the manager reads.** The note again whenever the file changes ([`Notes::refresh`]). The
//! check answers yes inside a period, no outside every period or with no note, and unknown when the
//! note cannot be read (which raises nothing).
use crate::{Error, Result, announce::reason_ok, playbook::Answer};
use spud_proto::{Map, Value};
use std::path::Path;

/// The note's file in the state directory.
pub const FILE: &str = "away-announcements.json";
/// The note's schema name.
pub const SCHEMA: &str = "spudguard.away-announcements.v1";
/// Periods kept at most.
pub const MAX_ENTRIES: usize = 16;
/// The longest period, in seconds (thirty days).
pub const MAX_AWAY_SECONDS: i64 = 30 * 86_400;
/// Seconds an ended period is kept, for the record.
pub const KEEP_ENDED_SECONDS: i64 = 30 * 86_400;
/// Largest note read.
const MAX_FILE_BYTES: u64 = 16 * 1024;

/// One away period, manager seconds: `[from, until)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub from: i64,
    pub until: i64,
    pub reason: String,
}

impl Entry {
    fn check(&self) -> bool {
        reason_ok(&self.reason) && self.from >= 0 && self.until >= self.from && self.until - self.from <= MAX_AWAY_SECONDS
    }

    fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("from".into(), Value::from(self.from));
        m.insert("reason".into(), Value::from(self.reason.as_str()));
        m.insert("until".into(), Value::from(self.until));
        Value::Object(m)
    }

    fn from_value(v: &Value) -> Option<Self> {
        let m = v.as_object()?;
        if m.len() != 3 {
            return None;
        }
        let entry = Entry {
            from: m.get("from")?.as_i64()?,
            until: m.get("until")?.as_i64()?,
            reason: m.get("reason")?.as_str()?.to_owned(),
        };
        entry.check().then_some(entry)
    }

    /// Whether `now` lies inside the period.
    pub fn holds(&self, now: i64) -> bool {
        self.from <= now && now < self.until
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
    let invalid = || Error::new("away_announcements_invalid");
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

/// What `spudd announce-away` asks for.
#[derive(Clone, Copy, Debug)]
pub enum Request<'a> {
    /// Away from now until this time (manager seconds).
    Until { until: i64, reason: &'a str },
    /// Back now: every period still running ends now.
    Back { reason: &'a str },
}

/// What the note holds after a request: the end of the period running now, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    pub away_until: Option<i64>,
    pub periods: usize,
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
    let file = state.join(FILE);
    let mut entries = read_note(&file)?;
    entries.retain(|e| e.until.saturating_add(KEEP_ENDED_SECONDS) >= now);
    match request {
        Request::Until { until, reason } => {
            if !reason_ok(reason) {
                return Err(Error::new("announce_reason"));
            }
            if until <= now || until - now > MAX_AWAY_SECONDS {
                return Err(Error::new("announce_away_until"));
            }
            while entries.len() >= MAX_ENTRIES {
                let Some(first) = entries.iter().enumerate().min_by_key(|(_, e)| e.until).map(|(i, _)| i) else { break };
                entries.remove(first);
            }
            entries.push(Entry { from: now, until, reason: reason.to_owned() });
        }
        Request::Back { reason } => {
            if !reason_ok(reason) {
                return Err(Error::new("announce_reason"));
            }
            for e in entries.iter_mut().filter(|e| e.holds(now)) {
                e.until = now.max(e.from);
            }
        }
    }
    if !file.try_exists()? {
        spud_store::fs::create_private_file_excl(&file)?;
    }
    spud_store::fs::write_private_file_atomic(&file, &encode(&entries))?;
    let away_until = entries.iter().filter(|e| e.holds(now)).map(|e| e.until).max();
    Ok(Written { away_until, periods: entries.len() })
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
    /// period in force and keeps its reason (the check then answers unknown). Never fails.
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

    /// Whether the owner is away at `now`, with its reason code: yes inside a period, no outside
    /// every period, unknown when the note cannot be read.
    pub fn away(&self, now: f64) -> (Answer, &'static str) {
        if self.last_error.is_some() {
            return (Answer::Unknown, "away_note_unreadable");
        }
        let now = now.floor() as i64;
        if self.entries.iter().any(|e| e.holds(now)) { (Answer::Yes, "owner_away") } else { (Answer::No, "owner_here") }
    }

    /// The end of the period running at `now`, if any.
    pub fn until(&self, now: f64) -> Option<i64> {
        let now = now.floor() as i64;
        self.entries.iter().filter(|e| e.holds(now)).map(|e| e.until).max()
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DD` (the start of that day, UTC) in seconds, for the verb.
pub fn parse_until(text: &str) -> Option<i64> {
    crate::freshness::parse_expires(text)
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
    fn away_holds_until_its_end_and_back_ends_it_now() {
        let (_d, state) = state();
        let mut notes = Notes::default();
        notes.refresh(&state);
        assert_eq!(notes.away(NOW as f64), (Answer::No, "owner_here"), "no note: here");
        let w = announce(&state, Request::Until { until: NOW + 3 * 86_400, reason: "travel" }, NOW).unwrap();
        assert_eq!(w, Written { away_until: Some(NOW + 3 * 86_400), periods: 1 });
        notes.refresh(&state);
        assert_eq!(notes.away((NOW + 3_600) as f64), (Answer::Yes, "owner_away"));
        assert_eq!(notes.away((NOW + 3 * 86_400) as f64), (Answer::No, "owner_here"), "the end is not inside");
        assert_eq!(notes.until((NOW + 3_600) as f64), Some(NOW + 3 * 86_400));
        // Back early: ended now, kept for the record.
        let w = announce(&state, Request::Back { reason: "home early" }, NOW + 7_200).unwrap();
        assert_eq!(w, Written { away_until: None, periods: 1 });
        notes.refresh(&state);
        assert_eq!(notes.away((NOW + 7_300) as f64), (Answer::No, "owner_here"));
        assert_eq!(notes.away((NOW + 3_600) as f64), (Answer::Yes, "owner_away"), "the period before the return stays");
    }

    #[test]
    fn bad_requests_and_a_broken_note_are_refused_and_raise_nothing() {
        let (_d, state) = state();
        for (until, reason) in [(NOW, "travel"), (NOW + MAX_AWAY_SECONDS + 1, "travel"), (NOW + 60, ""), (NOW + 60, " x")] {
            assert!(announce(&state, Request::Until { until, reason }, NOW).is_err(), "{until} {reason:?}");
        }
        assert!(!state.join(FILE).exists());
        spud_store::fs::create_private_file_excl(&state.join(FILE)).unwrap();
        spud_store::fs::write_private_file_atomic(&state.join(FILE), b"{\"schema\":\"other\"}").unwrap();
        let mut notes = Notes::default();
        notes.refresh(&state);
        assert_eq!(notes.away(NOW as f64), (Answer::Unknown, "away_note_unreadable"));
        assert!(announce(&state, Request::Until { until: NOW + 60, reason: "travel" }, NOW).is_err(), "never over a broken note");
        assert_eq!(parse_until("2027-03-01T12:00:00Z"), crate::freshness::parse_expires("2027-03-01T12:00:00Z"));
    }
}
