//! Telling the manager beforehand that a machine's sensor is about to be restarted (installed,
//! upgraded, reconfigured), so the faults that restart itself latches on the sensor are shown as
//! "restarted as announced" and not counted as faults in the brief and the daily message.
//!
//! **Why.** A sensor latches a fault for a day after any restart of itself, and it is right to: its
//! file watch could not see while it was down, a new sensor is refused by the gateway until it is
//! enrolled. On a day of installs every sensor is flagged, and the phone message cannot be told
//! from trouble. Nothing here changes the sensor: its flag, its conditions and their day of quiet
//! stay exactly as it reports them, and health still shows them. Only how the manager counts
//! them in the brief and the daily message changes, and only for an announced restart. An
//! unannounced restart (a crash, a reboot) stays a fault.
//!
//! **The note.** `spudd announce-restart --state DIR --asset ID --valid-seconds N --reason TEXT`
//! writes one entry to [`FILE`] in the state directory (owner-only, `0600`, replaced
//! atomically): the machine's agent id, the window (from now for `N` seconds, at most
//! [`MAX_VALID_SECONDS`]) and a short reason. It is a file of its own and not a new kind of entry
//! in `change-announcements.json`: an older build reads that note strictly (every entry exactly
//! the six members of a file change) and would refuse the whole note, losing every announced file
//! change with it. An older build never looks at this file, so it counts every latched sensor as a
//! fault, as before. At most [`MAX_LIVE`] entries whose window has not ended, and at most
//! [`MAX_ENTRIES`] in all: an ended entry is kept [`KEEP_ENDED_SECONDS`] (longer than a condition
//! stays latched after its last time, a day of running quiet), and the one that ended first goes
//! first when room is needed. An entry dropped while its condition is still latched explains
//! nothing any more, so that condition is a fault again: the safe direction. The manager reads
//! the note again whenever the file changes. The note is signed by nobody: whoever can write the
//! owner-only state directory can write it, which is the owner (and root). It changes no decision,
//! case, flag or latch, so a forged note can only move a sensor from "with a fault" to "restarted
//! as announced" in the brief, and only for the conditions listed below, inside its windows.
//!
//! **What a restart explains.** A latched condition is "after an announced restart" when all of:
//! - its code is one of [`RESTART_CODES`], the conditions a restart of the sensor itself causes:
//!   - `fim_loss`: the file watch says it could not see for a while (its watches are set again
//!     and its first scan runs after a start);
//!   - `uplink_incomplete`: two delivery attempts in a row failed (a sensor started before the
//!     gateway accepts it, a new sensor not enrolled yet, or the network not up yet at start);
//!   - `source_loss`, only beside an explained `fim_loss` of the same sensor: every gap of the
//!     file watch also latches `source_loss` (the sensor's `record_gap`), so the file watch's
//!     restart gap always comes with one. Alone it is a log, journal or file-watch loss of another
//!     cause and stays a fault.
//!
//!   Not in the list, so always a fault: `journal_loss` (a journal reader resumes from its saved
//!   place; a loss means the journal dropped records before they were read), `scheduling_clock_uncertain`
//!   (the clock went back, which a restart does not cause), `source_incomplete`, `health_incomplete`,
//!   `audit_incomplete`, `audit_retirement_incomplete`, and any code the manager does not know;
//! - its first and its last time (the sensor's clock, ms) both lie inside one announced window of
//!   that machine, from the window's start to its end plus [`GRACE_SECONDS`] (time for the first
//!   scan, an enrolment or a slow uplink after a restart late in the window). A condition that is
//!   seen again after that is a fault again from then on, though its first time stays inside;
//! - the manager knows it: the sensor lists at most 8 conditions in its rich record, sent every
//!   fifteen minutes and when its fault state changes, and counts all of them in every record.
//!   Conditions counted but not listed are not explained. When the newest record says a condition
//!   was seen later than any the list holds, the list is out of date and nothing of that sensor is
//!   explained until the next rich record. A sensor that sends no detail (older than the detail)
//!   has nothing explained.
//!
//! The sensor's clock is not the manager's. A sensor whose clock is ahead by more than the grace,
//! or behind by more than the time between the announcement and the restart, has its conditions
//! fall outside the window: they stay faults, the safe direction.
//!
//! **Two writers.** As for change announcements, two runs at the same moment can lose one entry
//! (the last rename wins); that restart is then counted as a fault. Run them one after another.
use crate::{
    Error, Result,
    agent_watch::LatchEntry,
    announce::{asset_ok, reason_ok},
};
use spud_proto::{Map, Value};
use std::path::Path;

/// The note's file in the state directory.
pub const FILE: &str = "restart-announcements.json";
/// The note's schema name.
pub const SCHEMA: &str = "spudguard.restart-announcements.v1";
/// Entries whose window has not ended, at most.
pub const MAX_LIVE: usize = 64;
/// Entries the note holds in all, at most.
pub const MAX_ENTRIES: usize = 128;
/// Seconds an ended entry is kept: two days, longer than a condition stays latched after it was
/// last seen while the sensor runs.
pub const KEEP_ENDED_SECONDS: i64 = 2 * 86_400;
/// The longest window, in seconds.
pub const MAX_VALID_SECONDS: u64 = 900;
/// Seconds after a window's end in which a condition's last time still counts as inside it.
pub const GRACE_SECONDS: i64 = 300;
/// The latched-condition codes a restart of the sensor itself causes (see the module notes).
pub const RESTART_CODES: [&str; 3] = ["fim_loss", "uplink_incomplete", "source_loss"];
/// Largest note read.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// One announced restart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub asset: String,
    /// The window, manager seconds: `[from, until]`.
    pub from: i64,
    pub until: i64,
    pub reason: String,
}

impl Entry {
    fn check(&self) -> bool {
        asset_ok(&self.asset)
            && reason_ok(&self.reason)
            && self.from >= 0
            && self.until >= self.from
            && u64::try_from(self.until - self.from).is_ok_and(|w| w <= MAX_VALID_SECONDS)
    }

    fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("asset".into(), Value::from(self.asset.as_str()));
        m.insert("from".into(), Value::from(self.from));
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
            asset: m.get("asset")?.as_str()?.to_owned(),
            from: m.get("from")?.as_i64()?,
            until: m.get("until")?.as_i64()?,
            reason: m.get("reason")?.as_str()?.to_owned(),
        };
        entry.check().then_some(entry)
    }

    /// Whether a condition first seen at `first_ms` and last seen at `last_ms` (the sensor's
    /// clock) lies inside this window and its grace.
    fn holds(&self, first_ms: i64, last_ms: i64) -> bool {
        let start = self.from.saturating_mul(1000);
        let end = self.until.saturating_add(GRACE_SECONDS).saturating_mul(1000);
        first_ms <= last_ms && first_ms >= start && last_ms <= end
    }
}

fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("entries".into(), Value::Array(entries.iter().map(Entry::to_value).collect()));
    m.insert("schema".into(), Value::from(SCHEMA));
    spud_proto::canonical::to_vec(&Value::Object(m))
}

/// Read the note strictly: exactly the canonical text this module writes, every entry valid, at
/// most [`MAX_ENTRIES`] entries.
fn decode(bytes: &[u8]) -> Result<Vec<Entry>> {
    let invalid = || Error::new("restart_announcements_invalid");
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

/// What `spudd announce-restart` asks for.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    pub asset: &'a str,
    pub valid_seconds: u64,
    pub reason: &'a str,
}

/// Write one restart announcement into the state directory's note. Returns the entries whose
/// window has not ended, this one included. Refuses (nothing written) a bad argument, a note that
/// cannot be read, or a note that already holds [`MAX_LIVE`] live entries.
pub fn announce(state: &Path, request: &Request<'_>, now: i64) -> Result<usize> {
    crate::agent_decide::check_state_path(state)?;
    spud_store::fs::check_private_dir(state)?;
    if !(1..=MAX_VALID_SECONDS).contains(&request.valid_seconds) {
        return Err(Error::new("announce_valid_seconds"));
    }
    let valid = i64::try_from(request.valid_seconds).map_err(|_| Error::new("announce_valid_seconds"))?;
    if now < 0 {
        return Err(Error::new("announce_clock"));
    }
    if !asset_ok(request.asset) {
        return Err(Error::new("announce_asset"));
    }
    if !reason_ok(request.reason) {
        return Err(Error::new("announce_reason"));
    }
    let entry =
        Entry { asset: request.asset.to_owned(), from: now, until: now.saturating_add(valid), reason: request.reason.to_owned() };
    let file = state.join(FILE);
    let mut entries = match spud_store::fs::read_private_file_bounded(&file, MAX_FILE_BYTES, spud_store::fs::ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => decode(&bytes)?,
        Err(_) if !file.try_exists()? => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    entries.retain(|e| e.until.saturating_add(KEEP_ENDED_SECONDS) >= now);
    if entries.iter().filter(|e| e.until >= now).count() >= MAX_LIVE {
        return Err(Error::new("restart_announcements_full"));
    }
    // Room for one: the entry that ended first goes first (at most MAX_LIVE - 1 are live here).
    while entries.len() >= MAX_ENTRIES {
        let Some(first) = entries.iter().enumerate().filter(|(_, e)| e.until < now).min_by_key(|(_, e)| e.until).map(|(i, _)| i)
        else {
            return Err(Error::new("restart_announcements_full"));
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

/// How many of one sensor's latched conditions an announced restart explains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explained {
    pub explained: u64,
    pub not_explained: u64,
    /// The start (manager seconds) of the newest window that explains one, if any does.
    pub announced_at: Option<i64>,
}

/// The note as the manager holds it: read again only when the file changed.
#[derive(Debug, Default)]
pub(crate) struct Notes {
    entries: Vec<Entry>,
    /// The file last read, as [`crate::announce::note_key`] sees it.
    seen: Option<crate::announce::NoteKey>,
    pub(crate) last_error: Option<&'static str>,
}

impl Notes {
    /// Read the note if it changed since the last look. A note that cannot be read leaves no
    /// entry in force (so nothing is explained) and its reason is kept. Never fails.
    pub(crate) fn refresh(&mut self, state: &Path) {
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

    /// Entries held (live and ended).
    pub(crate) fn held(&self) -> usize {
        self.entries.len()
    }

    /// How many of the `latched` conditions of `asset`'s sensor an announced restart explains.
    /// `listed` is the newest rich record's list of them; `None` when no list is known or it is
    /// out of date (then nothing is explained). Conditions counted but not listed are not
    /// explained; when fewer are counted than listed (some cleared since), the ones not
    /// explained are assumed to be the ones still latched.
    pub(crate) fn explain(&self, asset: &str, latched: u64, listed: Option<&[LatchEntry]>) -> Explained {
        let none = Explained { explained: 0, not_explained: latched, announced_at: None };
        let Some(listed) = listed else { return none };
        let windows: Vec<&Entry> = self.entries.iter().filter(|e| e.asset == asset).collect();
        if latched == 0 || windows.is_empty() {
            return none;
        }
        let window_of = |e: &LatchEntry| -> Option<&Entry> {
            windows.iter().copied().filter(|w| w.holds(e.first_ms, e.last_ms)).max_by_key(|w| (w.from, w.until))
        };
        let fim = listed.iter().filter(|e| e.code == "fim_loss").find_map(window_of);
        let mut explained = 0u64;
        let mut at: Option<i64> = None;
        for entry in listed {
            let window = match entry.code {
                "fim_loss" | "uplink_incomplete" => window_of(entry),
                // Only beside an explained file-watch loss, which always latches it too.
                "source_loss" if fim.is_some() => window_of(entry),
                _ => None,
            };
            if let Some(w) = window {
                explained = explained.saturating_add(1);
                at = at.max(Some(w.from));
            }
        }
        let listed_count = listed.len() as u64;
        let not_explained = latched.min((listed_count - explained).saturating_add(latched.saturating_sub(listed_count)));
        let explained = latched - not_explained;
        Explained { explained, not_explained, announced_at: at.filter(|_| explained > 0) }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn state() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("shadow-manager-test");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(state.join("SHADOW-LIVE"), b"").unwrap();
        (dir, state)
    }

    fn request(asset: &str) -> Request<'_> {
        Request { asset, valid_seconds: 600, reason: "sensor upgrade" }
    }

    fn latch(code: &'static str, first_s: i64, last_s: i64) -> LatchEntry {
        LatchEntry { code, first_ms: first_s * 1000, last_ms: last_s * 1000, seen: 1, mark: 0 }
    }

    fn notes(state: &Path) -> Notes {
        let mut notes = Notes::default();
        notes.refresh(state);
        notes
    }

    #[test]
    fn a_restart_explains_only_its_own_codes_inside_its_window_and_grace() {
        let (_dir, state) = state();
        assert_eq!(announce(&state, &request("002"), 1000).unwrap(), 1);
        let mode = std::fs::metadata(state.join(FILE)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let n = notes(&state);
        assert_eq!((n.live(1000), n.live(1601), n.last_error), (1, 0, None));
        let ex = |list: &[LatchEntry]| n.explain("002", list.len() as u64, Some(list));
        let all = |k: u64| Explained { explained: k, not_explained: 0, announced_at: Some(1000) };
        // Inside the window, and its last time inside the grace after it.
        assert_eq!(ex(&[latch("fim_loss", 1010, 1020)]), all(1));
        assert_eq!(ex(&[latch("uplink_incomplete", 1500, 1600 + GRACE_SECONDS)]), all(1));
        assert_eq!(ex(&[latch("fim_loss", 1010, 1020), latch("source_loss", 1010, 1020)]), all(2));
        // Not explained: other codes, before the window, past the grace, a code not known.
        for list in [
            vec![latch("journal_loss", 1010, 1020)],
            vec![latch("scheduling_clock_uncertain", 1010, 1020)],
            vec![latch("other", 1010, 1020)],
            vec![latch("fim_loss", 999, 1020)],
            vec![latch("fim_loss", 1010, 1601 + GRACE_SECONDS)],
            // A source loss alone is not the file watch's restart gap.
            vec![latch("source_loss", 1010, 1020)],
        ] {
            assert_eq!(ex(&list), Explained { explained: 0, not_explained: 1, announced_at: None }, "{list:?}");
        }
        // One explained and one not, on the same sensor.
        assert_eq!(
            ex(&[latch("fim_loss", 1010, 1020), latch("journal_loss", 1010, 1020)]),
            Explained { explained: 1, not_explained: 1, announced_at: Some(1000) }
        );
        // Another machine's announcement explains nothing.
        assert_eq!(n.explain("003", 1, Some(&[latch("fim_loss", 1010, 1020)])).explained, 0);
        // No list known, or out of date: nothing.
        assert_eq!(n.explain("002", 1, None).not_explained, 1);
        // Counted but not listed: not explained. Fewer counted than listed: the unexplained ones
        // are taken to be the ones left.
        assert_eq!(n.explain("002", 3, Some(&[latch("fim_loss", 1010, 1020)])), Explained {
            explained: 1,
            not_explained: 2,
            announced_at: Some(1000)
        });
        let list = [latch("fim_loss", 1010, 1020), latch("journal_loss", 1010, 1020), latch("uplink_incomplete", 1010, 1020)];
        assert_eq!(n.explain("002", 1, Some(&list)), Explained { explained: 0, not_explained: 1, announced_at: None });
        assert_eq!(n.explain("002", 2, Some(&list)).explained, 1);
        assert_eq!(n.explain("002", 0, Some(&list)), Explained { explained: 0, not_explained: 0, announced_at: None });
    }

    #[test]
    fn a_condition_must_lie_inside_one_window_and_recurring_after_it_is_a_fault_again() {
        let (_dir, state) = state();
        announce(&state, &request("002"), 1000).unwrap();
        announce(&state, &Request { valid_seconds: 60, ..request("002") }, 5000).unwrap();
        let n = notes(&state);
        // Each inside its own window; the newest window is the one named.
        let both = [latch("fim_loss", 1010, 1020), latch("uplink_incomplete", 5001, 5002)];
        assert_eq!(n.explain("002", 2, Some(&both)), Explained { explained: 2, not_explained: 0, announced_at: Some(5000) });
        // First in one window, last in the other: seen between them, not explained.
        assert_eq!(n.explain("002", 1, Some(&[latch("fim_loss", 1010, 5001)])).explained, 0);
        // Seen again after the window: its first time is still inside, its last is not.
        assert_eq!(n.explain("002", 1, Some(&[latch("fim_loss", 1010, 3000)])).explained, 0);
    }

    #[test]
    fn hostile_or_oversized_notes_explain_nothing_and_the_writer_is_bounded() {
        let (_dir, state) = state();
        for (asset, valid, reason, code) in [
            ("02", 60, "r", "announce_asset"),
            ("abc", 60, "r", "announce_asset"),
            ("002", 0, "r", "announce_valid_seconds"),
            ("002", MAX_VALID_SECONDS + 1, "r", "announce_valid_seconds"),
            ("002", 60, "", "announce_reason"),
            ("002", 60, " padded", "announce_reason"),
            ("002", 60, "line\nbreak", "announce_reason"),
        ] {
            let r = Request { asset, valid_seconds: valid, reason };
            assert_eq!(announce(&state, &r, 10).unwrap_err().code(), code, "{asset} {valid} {reason:?}");
        }
        assert!(!state.join(FILE).exists(), "nothing written");
        for _ in 0..MAX_LIVE {
            announce(&state, &request("002"), 10).unwrap();
        }
        assert_eq!(announce(&state, &request("002"), 10).unwrap_err().code(), "restart_announcements_full");
        // Ended ones are kept two days, then dropped; the note never holds more than MAX_ENTRIES.
        assert_eq!(announce(&state, &request("002"), 10_000).unwrap(), 1);
        assert_eq!(notes(&state).held(), MAX_LIVE + 1);
        for k in 0..MAX_ENTRIES {
            announce(&state, &request("002"), 20_000 + 1000 * k as i64).unwrap();
        }
        assert_eq!(notes(&state).held(), MAX_ENTRIES);
        announce(&state, &request("002"), 10_000_000).unwrap();
        assert_eq!(notes(&state).held(), 1, "windows that ended more than two days ago are gone");
        // Hostile notes: not exactly what this writes is no note at all, and it is said.
        let good = std::fs::read(state.join(FILE)).unwrap();
        let text = String::from_utf8(good.clone()).unwrap();
        let huge = format!("{{\"entries\":[{}],\"schema\":\"{SCHEMA}\"}}", vec![r#"{"asset":"002","from":1,"reason":"r","until":2}"#; MAX_ENTRIES + 1].join(","));
        for bad in [
            b"{\"entries\":[],\"schema\":\"other\"}".to_vec(),
            text.replace("\"until\"", "\"extra\":1,\"until\"").into_bytes(),
            text.replace(r#""asset":"002""#, r#""asset":"9""#).into_bytes(),
            text.replace("}],", "},{\"asset\":\"002\",\"from\":5,\"reason\":\"r\",\"until\":5000}],").into_bytes(),
            format!("{text} ").into_bytes(),
            huge.into_bytes(),
            vec![b'['; 300 * 1024],
            b"\xff\xfe".to_vec(),
        ] {
            std::fs::write(state.join(FILE), &bad).unwrap();
            let n = notes(&state);
            let shown = String::from_utf8_lossy(bad.get(..bad.len().min(120)).unwrap_or_default()).into_owned();
            assert_eq!(n.held(), 0, "{shown}");
            assert!(n.last_error.is_some(), "{shown}");
            assert_eq!(n.explain("002", 1, Some(&[latch("fim_loss", 10_000_010, 10_000_020)])).explained, 0);
            assert!(announce(&state, &request("002"), 10).is_err(), "a bad note is not overwritten");
        }
        std::fs::write(state.join(FILE), &good).unwrap();
        std::fs::set_permissions(state.join(FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(notes(&state).last_error.is_some(), "a note others can read is refused");
        // A path that is not a shadow state is refused.
        let plain = state.parent().unwrap().join("other");
        std::fs::create_dir(&plain).unwrap();
        assert!(announce(&plain, &request("002"), 10).is_err());
    }

    #[test]
    fn an_older_change_note_is_untouched_and_this_note_is_not_one() {
        // The two notes are separate files with separate schemas: a change note reader refuses
        // this note's text, and this reader refuses a change note's.
        let (_dir, state) = state();
        announce(&state, &request("002"), 1000).unwrap();
        let ours = std::fs::read(state.join(FILE)).unwrap();
        assert!(!state.join(crate::announce::FILE).exists(), "the change note is not written");
        std::fs::write(state.join(crate::announce::FILE), &ours).unwrap();
        std::fs::set_permissions(state.join(crate::announce::FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut change = crate::announce::Notes::default();
        change.refresh(&state);
        assert_eq!(change.last_error, Some("announcements_invalid"));
        let change_note = format!("{{\"entries\":[],\"schema\":\"{}\"}}", crate::announce::SCHEMA);
        assert!(decode(change_note.as_bytes()).is_err());
    }
}
