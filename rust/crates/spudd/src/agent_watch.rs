//! Each enrolled device as the manager sees it: how long since its last record was stored, and
//! what the device's own newest health record says about it.
//!
//! **Silence.** The evidence store keeps, per device, when its last record was stored
//! (`agent_devices.last_seen`, the manager's clock). The health record gives, for every device
//! the site names, the seconds since then; the stall checker says so when a device that has
//! delivered before stays silent for `[feeds.agents] silent_after_seconds` (default
//! [`DEFAULT_SILENT_AFTER_SECONDS`], at least [`MIN_SILENT_AFTER_SECONDS`], so a heartbeat
//! interval of one minute can never trip it). A device the site does not name is counted, never
//! named.
//!
//! **A named device that never delivers.** The site can name a device that has never connected.
//! The evidence store remembers when this manager first saw each device named
//! (`agent_named_devices`, kept outside the store's numbered migrations; a row goes when the
//! device is no longer named). The health record gives `named_seconds` for every named device,
//! and the stall checker reports a device that has still never delivered after
//! `silent_after_seconds` with the silent-device message kind (`agent_silent`), in words that
//! say it has never delivered. One message per device, as for a silent device.
//!
//! **A device held back on purpose.** The site file can mark a named device `held` with a short
//! fixed-form reason ([`DeviceName::held`]): its sensor is stopped or not installed on purpose.
//! Its health entry carries `held` (the reason); the stall checker does not call it silent or
//! never delivered, and the daily brief lists it apart ([`crate::brief_days`]).
//!
//! **What the agent says about itself.** An agent sends `health` records like any other record:
//! a short one every minute (`fault_latched`) and a rich one (`rich: true`, with `sources`: one
//! array per source, its id and status first) every fifteen minutes and whenever its fault state
//! changes. This module reads them from the evidence store with bounded work: each poll looks at
//! no more than [`SCAN_PER_POLL`] stored records after the last one it looked at, by primary key,
//! and decodes only those whose source is `health`. At start it looks back over the newest
//! [`SCAN_START_WINDOW`] records, newest first, decoding at most [`START_DECODES_PER_DEVICE`]
//! health records per device (until it finds a rich one); if it ever falls more than
//! [`MAX_SCAN_BEHIND`] behind it looks back the same way from the newest and counts the jump (it
//! wants the newest report, not every one). It runs inside the agents input's poll, so it is
//! skipped while the pressure pause is on.
//!
//! **Untrusted.** A health record is text from another machine. It is parsed strictly; anything
//! that is not exactly the expected shape is counted as malformed and ignored, and the device's
//! previous report stays. The device a report belongs to is the store's `device` column (the
//! gateway's authenticated device), never anything inside the record. Source ids and status
//! codes end up in a phone message, so they are reduced to [`display_token`]: at most
//! [`MAX_SOURCE_ID_CHARS`] / [`MAX_STATUS_CHARS`] characters from `A-Za-z0-9_.:-`, anything else
//! shown as `?`. Site names are reduced to [`display_name`]. At most [`MAX_LISTED_SOURCES`]
//! failing sources are listed per device, with the full count beside them, so the health record
//! stays well under the 64 KiB the stall checker reads with the gateway's 64 devices.
use crate::{Error, Result, agent_decide::DeviceName, front_store::CLOCK_SLACK_SECONDS};
use spud_proto::Value;
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// How long a named device may deliver nothing before the stall checker says so, by default.
pub const DEFAULT_SILENT_AFTER_SECONDS: u64 = 900;
/// The shortest setting: five of the agent's one-minute heartbeats.
pub const MIN_SILENT_AFTER_SECONDS: u64 = 300;
/// The longest setting: a week.
pub const MAX_SILENT_AFTER_SECONDS: u64 = 7 * 86_400;
/// Stored records looked at in one poll.
pub const SCAN_PER_POLL: i64 = 512;
/// Stored records looked back at when the process starts.
pub const SCAN_START_WINDOW: i64 = 4096;
/// Health records decoded per device when looking back.
pub const START_DECODES_PER_DEVICE: usize = 32;
/// How far the scan may fall behind before it jumps forward.
pub const MAX_SCAN_BEHIND: i64 = 65_536;
/// Failing sources listed per device (the count is always given).
pub const MAX_LISTED_SOURCES: usize = 2;
/// Sources one report may carry; more is malformed (the agent registers at most 16).
const MAX_REPORTED_SOURCES: usize = 64;
/// Longest source id or status accepted from a record before it is malformed.
const MAX_RAW_TEXT_BYTES: usize = 256;
/// Characters of a site name shown in health and in a message.
pub const MAX_NAME_CHARS: usize = 48;
/// Characters of a source id shown.
pub const MAX_SOURCE_ID_CHARS: usize = 32;
/// Characters of a status code shown.
pub const MAX_STATUS_CHARS: usize = 48;
/// Statuses that are not trouble: working, not run yet, removed from the policy.
pub const NOT_TROUBLE: [&str; 3] = ["ok", "new", "retired"];
/// Source statuses the sensor's native journal reader gives (spud-agent, 2026-11-27), each with
/// the plain words the stall checker's message and the brief show for it. Any other status is
/// shown as its reduced code, as before.
pub const STATUS_WORDS: [(&str, &str); 3] = [
    ("journal_native_no_files", "no system journal file could be read"),
    ("journal_native_live_set_aside", "the live system journal file was set aside after failed re-checks"),
    ("journal_source_silent", "the system journal was written but this source read nothing for 30 minutes"),
];
/// The source status of a journal source that reads nothing while the journal is written
/// (spud-agent, 2026-11-27): the stall checker says it at once, as for a sensor gone quiet.
pub const JOURNAL_SOURCE_SILENT: &str = "journal_source_silent";
/// The reasons a sensor gives for a watched folder without a watch (`fim_watch_holes`,
/// spud-agent `fim_watch`), with the words the brief shows. `absent` (not on this machine) and
/// `covered_by_reader` (read through the root reader instead) are not a lack of coverage.
pub const HOLE_REASONS: [(&str, &str); 8] = [
    ("absent", "not on this machine"),
    ("covered_by_reader", "read through the root reader"),
    ("unresolvable", "could not be opened"),
    ("failed", "watch could not be set"),
    ("capacity", "too many folders to watch"),
    ("reader_missing", "root reader missing"),
    ("reader_stale", "root reader's state too old"),
    ("reader_refused", "root reader's state refused"),
];
/// Whether a hole reason is a real lack of coverage (every reason but `absent` and
/// `covered_by_reader`).
pub fn hole_is_lack(reason: &str) -> bool {
    !matches!(reason, "absent" | "covered_by_reader")
}
/// The root reader's states (`fim_reader.state`), and the words for each one that is trouble.
pub const READER_STATES: [(&str, &str); 4] = [
    ("ok", "working"),
    ("missing", "missing"),
    ("stale", "its state is too old"),
    ("refused", "its state was refused"),
];
/// The plain words for a source status, when it is one of [`STATUS_WORDS`].
pub fn status_words(status: &str) -> Option<&'static str> {
    STATUS_WORDS.iter().find(|(code, _)| *code == status).map(|(_, words)| *words)
}
/// The named counters of the sensor's native journal reader (the keys of a rich record's
/// `journal_native` object, spud-agent `NATIVE_JOURNAL_COUNTERS`). Any other key is counted under
/// `other`; the object holds at most this many plus that.
pub const JOURNAL_NATIVE_KEYS: [&str; 12] = [
    "files_broken",
    "files_skipped",
    "files_retried",
    "live_set_aside",
    "bad_entries",
    "bad_fields",
    "oversize_lines",
    "fallback",
    "fallback_incompatible_flag",
    "fallback_entry_items",
    "fallback_layout",
    "fallback_too_many_files",
];
/// Members a `journal_native` object may carry before it is not read.
const MAX_JOURNAL_NATIVE_MEMBERS: usize = 32;
/// The sensor's latched-condition codes this manager names (`spud-agent`'s fixed list). Any other
/// code, whatever its text, is shown as `other`: no text from a record is passed through.
pub const LATCH_CODES: [&str; 10] = [
    "audit_incomplete",
    "audit_retirement_incomplete",
    "fim_loss",
    "fim_reader",
    "health_incomplete",
    "journal_loss",
    "scheduling_clock_uncertain",
    "source_incomplete",
    "source_loss",
    "uplink_incomplete",
];
/// Latched conditions a rich record may list (the sensor lists at most 8); more is malformed.
pub const MAX_LATCH_ENTRIES: usize = 8;
/// Retired conditions a rich record may list (the sensor lists at most 4); more is malformed.
pub const MAX_LATCH_HISTORY: usize = 4;
/// Running seconds of quiet after which the sensor retires a condition by itself.
pub const LATCH_RETIRE_QUIET_SECONDS: u64 = 86_400;
/// Latched conditions shown per device in the health record, the most recently seen first. One,
/// so the record stays under the 64 KiB the stall checker reads with 64 devices at their limits.
pub const SHOWN_LATCHES: usize = 1;
/// Devices whose fault detail the health record shows, those with a latched condition first (then
/// in device order); the rest are counted in `fault_detail_omitted`. With [`SHOWN_LATCHES`] this
/// keeps the detail under 4 KiB of the record however many devices there are.
pub const MAX_DETAILED_DEVICES: usize = 16;
/// Conditions the sensor reads into one record (its query limit); a larger count is malformed.
const MAX_LATCHED_COUNT: u64 = 256;
/// Longest condition code accepted before the detail is malformed.
const MAX_LATCH_CODE_BYTES: usize = 64;
/// Latest time in ms accepted (the end of the year 9999).
pub(crate) const MAX_TIME_MS: i64 = 253_402_300_799_999;
/// Largest quiet running time in seconds accepted (the sensor caps it so).
const MAX_QUIET_SECONDS: u64 = 999_999_999;

/// Strict check of `silent_after_seconds`.
pub(crate) fn validate_silent_after(seconds: Option<u64>) -> Result<()> {
    match seconds {
        Some(s) if !(MIN_SILENT_AFTER_SECONDS..=MAX_SILENT_AFTER_SECONDS).contains(&s) => {
            Err(Error::new("feed_agents_silent_after"))
        }
        _ => Ok(()),
    }
}

/// Untrusted text as it may appear in health and in a phone message: at most `max` characters,
/// each from `A-Za-z0-9_.:-`, anything else replaced by `?`; never empty.
pub fn display_token(text: &str, max: usize) -> String {
    let out: String = text
        .chars()
        .take(max)
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-') { c } else { '?' })
        .collect();
    if out.is_empty() { "?".to_owned() } else { out }
}

/// A site name as it may appear in health and in a phone message: at most `max` characters,
/// letters, digits, space and `_.:-()` kept, anything else (controls, direction marks,
/// punctuation that could be read as markup) replaced by `?`; never empty.
pub fn display_name(text: &str, max: usize) -> String {
    let out: String = text
        .chars()
        .take(max)
        .map(|c| if c.is_alphanumeric() || matches!(c, ' ' | '_' | '.' | ':' | '-' | '(' | ')') { c } else { '?' })
        .collect();
    let out = out.trim().to_owned();
    if out.is_empty() { "?".to_owned() } else { out }
}

/// What one health record says, after the strict check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub fault_latched: bool,
    /// Present only in a rich record.
    pub sources: Option<Failing>,
    /// The detail beside `fault_latched`, read on its own: a malformed detail leaves the flag and
    /// the sources as read.
    pub detail: Detail,
    /// `journal_native_faults`: the sum of the native journal reader's loss counters since the
    /// sensor's state was made. `None` when absent (an older sensor) or not a whole number.
    pub journal_native_faults: Option<u64>,
    /// `rss_bytes` (Wave 26C): the resident memory of the sensor and its helpers together, in
    /// bytes, from a sensor that says. `None` when absent or not a whole number up to 1 TiB.
    pub rss_bytes: Option<u64>,
    /// Average use of the processor in thousandths of a core. Only older records
    /// without this field may supply a floating-point core count.
    pub cpu_millicores: Option<u64>,
    /// A rich record's `journal_native`: its named counters ([`JOURNAL_NATIVE_KEYS`], others
    /// summed as `other`). `None` when absent or not of that shape.
    pub journal_native: Option<BTreeMap<&'static str, u64>>,
    /// A rich record's file-change losses and their recovery (spud-agent e21b14e). `None` from a
    /// sensor that does not send them.
    pub fim_loss: Option<FimLoss>,
    /// A rich record's `fim_watch_holes`: folders without a watch, by known reason
    /// ([`HOLE_REASONS`]; any other is `other`). `None` when absent or not of that shape.
    pub fim_holes: Option<BTreeMap<&'static str, u64>>,
    /// A rich record's `fim_reader.state` ([`READER_STATES`], else `other`). `None` when absent.
    pub fim_reader: Option<&'static str>,
    /// A rich record's `fim_watch_hole_list` and `fim_watch_hole_list_rest` (spud-agent,
    /// 2026-11-27): the holes named by root id. `None` from a sensor that sends only the counts,
    /// or when the list is not of that shape (then the counts are shown as before).
    pub fim_hole_list: Option<HoleList>,
    /// `fault_recovered`: the sensor's own word that its latched conditions are over (`true`) or
    /// not (`false`). `None` when absent (every sensor before it says so) or not a boolean: read
    /// leniently, it never refuses the record.
    pub fault_recovered: Option<bool>,
    /// A rich record's `latch_recovered`: whether each latched kind recovered, by kind (one of
    /// [`LATCH_CODES`] or `other`; several `other` recovered only if all did). `None` when absent
    /// or not an object; a member that is not a boolean is not read.
    pub latch_recovered: Option<BTreeMap<&'static str, bool>>,
    /// A rich record's `fim_loss_causes`: why the file watch lost events, by reason code reduced
    /// for display, with counts, most first, at most [`MAX_FIM_LOSS_CAUSES`]. `None` when absent
    /// or not an object of whole numbers.
    pub fim_loss_causes: Option<Vec<(String, u64)>>,
    /// A rich record's `fim_loss_roots`: the watched root of each loss reason (the sensor's root
    /// id, never a folder name), both reduced for display. `None` when absent or not an object; a
    /// member that is not a string is not read.
    pub fim_loss_roots: Option<BTreeMap<String, String>>,
}

/// Kinds a `latch_recovered` object may carry before it is not read.
const MAX_LATCH_RECOVERED: usize = 32;
/// Reasons of `fim_loss_causes` kept per device; the object may carry at most
/// [`MAX_FIM_LOSS_CAUSE_MEMBERS`] before it is not read.
pub const MAX_FIM_LOSS_CAUSES: usize = 6;
const MAX_FIM_LOSS_CAUSE_MEMBERS: usize = 32;
/// Characters of a loss reason code shown.
const MAX_CAUSE_CHARS: usize = 32;
/// Characters of a loss reason's root id shown.
const MAX_CAUSE_ROOT_CHARS: usize = 24;

/// A rich record's `fim_loss_roots`, read leniently (see [`Parsed::fim_loss_roots`]).
fn fim_loss_roots(value: Option<&Value>) -> Option<BTreeMap<String, String>> {
    let Some(Value::Object(members)) = value else { return None };
    if members.len() > MAX_FIM_LOSS_CAUSE_MEMBERS {
        return None;
    }
    Some(
        members
            .iter()
            .filter_map(|(code, root)| {
                Some((display_token(code, MAX_CAUSE_CHARS), display_token(root.as_str()?, MAX_CAUSE_ROOT_CHARS)))
            })
            .collect(),
    )
}

/// A rich record's `latch_recovered`, read leniently (see [`Parsed::latch_recovered`]).
fn latch_recovered(value: Option<&Value>) -> Option<BTreeMap<&'static str, bool>> {
    let Some(Value::Object(members)) = value else { return None };
    if members.len() > MAX_LATCH_RECOVERED {
        return None;
    }
    let mut out: BTreeMap<&'static str, bool> = BTreeMap::new();
    for (code, recovered) in members {
        let (Some(code), Value::Bool(recovered)) = (latch_code(&Value::String(code.clone())), recovered) else { continue };
        let slot = out.entry(code).or_insert(true);
        *slot = *slot && *recovered;
    }
    Some(out)
}

/// A rich record's `fim_loss_causes`, read leniently (see [`Parsed::fim_loss_causes`]).
fn fim_loss_causes(value: Option<&Value>) -> Option<Vec<(String, u64)>> {
    let Some(Value::Object(members)) = value else { return None };
    if members.len() > MAX_FIM_LOSS_CAUSE_MEMBERS {
        return None;
    }
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for (code, n) in members {
        let n = n.as_u64().filter(|n| *n <= i64::MAX as u64)?;
        let slot = out.entry(display_token(code, MAX_CAUSE_CHARS)).or_default();
        *slot = slot.saturating_add(n);
    }
    let mut rows: Vec<(String, u64)> = out.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    rows.truncate(MAX_FIM_LOSS_CAUSES);
    Some(rows)
}

/// The watch holes a sensor names (`fim_watch_hole_list`): each `(root id, folder, reason)`, at
/// most [`MAX_NAMED_HOLES`], and how many it did not name (`fim_watch_hole_list_rest`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HoleList {
    /// Root id as the sensor's fixed table names it (or an operator's `x-` id), the folder below
    /// it reduced for display (`None`: the root itself, or an extra root), and the reason (one of
    /// [`HOLE_REASONS`] that is a lack of coverage).
    pub holes: Vec<(String, Option<String>, &'static str)>,
    /// Holes the sensor did not name, plus any entry here that was not of the known shape.
    pub rest: u64,
}

/// Root ids counted apart in the health record's `watch_holes.sensors_by_root`; sensors lacking
/// any further root are counted in `roots_more`.
pub const MAX_HOLE_ROOTS: usize = 64;
/// Sensors whose named holes the health record shows one by one (device order); the rest are
/// counted in `watch_holes.hole_detail_omitted`. With [`MAX_HOLES_SHOWN`] this keeps the detail
/// near 3 KiB however many sensors there are: the whole record must stay under the 64 KiB the
/// stall checker reads.
pub const MAX_HOLE_DETAIL_DEVICES: usize = 16;
/// Holes shown per sensor (root id and reason); the rest are counted.
pub const MAX_HOLES_SHOWN: usize = 6;
/// Groups of sensors (the same set of roots lacking) the health record lists, most sensors
/// first, and roots listed per group; the rest are counted.
pub const MAX_HOLE_GROUPS: usize = 8;
pub const MAX_GROUP_ROOTS: usize = 8;
/// The root id that stands, in a group, for holes the sensor did not name.
pub const NOT_NAMED_ROOT: &str = "not_named";

impl HoleList {
    /// At least one hole, named or not.
    pub fn any(&self) -> bool {
        !self.holes.is_empty() || self.rest > 0
    }
    /// The distinct roots lacking, sorted, with [`NOT_NAMED_ROOT`] when some were not named.
    pub fn roots(&self) -> Vec<&str> {
        let mut roots: BTreeSet<&str> = self.holes.iter().map(|(r, _, _)| r.as_str()).collect();
        if self.rest > 0 {
            roots.insert(NOT_NAMED_ROOT);
        }
        roots.into_iter().collect()
    }
}

/// A sensor's holes as the health record shows them: distinct `[root, reason]` pairs, at most
/// [`MAX_HOLES_SHOWN`], and how many holes that leaves out (named ones not shown and those the
/// sensor did not name).
fn hole_rows(list: &HoleList) -> (serde_json::Value, u64) {
    let pairs: BTreeSet<(&str, &str)> = list.holes.iter().map(|(r, _, why)| (r.as_str(), *why)).collect();
    let shown: Vec<serde_json::Value> = pairs.iter().take(MAX_HOLES_SHOWN).map(|(r, why)| serde_json::json!([r, why])).collect();
    let covered = list.holes.iter().filter(|(r, _, why)| pairs.iter().take(MAX_HOLES_SHOWN).any(|(pr, pw)| pr == r && pw == why)).count();
    let more = (list.holes.len().saturating_sub(covered) as u64).saturating_add(list.rest);
    (shown.into(), more)
}

/// `watch_holes.groups`: the sensors that lack the same set of roots, most sensors first, at most
/// [`MAX_HOLE_GROUPS`] groups of at most [`MAX_GROUP_ROOTS`] roots (`roots_more` past that).
fn hole_groups_json(groups: BTreeMap<Vec<String>, u64>) -> serde_json::Value {
    let mut rows: Vec<(Vec<String>, u64)> = groups.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let more: u64 = rows.iter().skip(MAX_HOLE_GROUPS).map(|r| r.1).sum();
    let mut out: Vec<serde_json::Value> = rows
        .iter()
        .take(MAX_HOLE_GROUPS)
        .map(|(roots, n)| {
            let listed: Vec<&String> = roots.iter().take(MAX_GROUP_ROOTS).collect();
            serde_json::json!({"sensors": n, "roots": listed, "roots_more": roots.len().saturating_sub(MAX_GROUP_ROOTS)})
        })
        .collect();
    if more > 0 {
        out.push(serde_json::json!({"sensors": more, "roots": [], "other_groups": true}));
    }
    out.into()
}

/// Most named holes read from one record (the sensor names at most 32).
pub const MAX_NAMED_HOLES: usize = 32;
/// Longest folder text shown for a named hole.
const MAX_HOLE_FOLDER_CHARS: usize = 64;

/// A folder below a watched root, for display: at most [`MAX_HOLE_FOLDER_CHARS`] characters,
/// anything but letters, digits and ` _.-/@+` replaced by `?`; never empty.
pub(crate) fn folder_text(text: &str) -> String {
    let out: String = text
        .chars()
        .take(MAX_HOLE_FOLDER_CHARS)
        .map(|c| if c.is_alphanumeric() || matches!(c, ' ' | '_' | '.' | '-' | '/' | '@' | '+') { c } else { '?' })
        .collect();
    let out = out.trim().to_owned();
    if out.is_empty() { "?".to_owned() } else { out }
}

/// A root id as the sensor's table writes it: 1 to 24 of `[A-Za-z0-9_-]`.
fn root_id_ok(id: &str) -> bool {
    (1..=24).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A rich record's named holes. A list longer than the sensor ever sends, or a rest that is not a
/// whole number, is not read (`None`: the counts are shown as before); one entry of an unknown
/// shape or reason is counted in `rest`, never shown.
fn hole_list(list: Option<&Value>, rest: Option<&Value>) -> Option<HoleList> {
    let Value::Array(rows) = list? else { return None };
    if rows.len() > MAX_NAMED_HOLES * 2 {
        return None;
    }
    let mut out = HoleList { rest: match rest {
        None => 0,
        Some(n) => n.as_u64().filter(|n| *n <= 1_000_000)?,
    }, ..HoleList::default() };
    for row in rows {
        let cells = row.as_array().map(Vec::as_slice).unwrap_or_default();
        let root = cells.first().and_then(Value::as_str).filter(|r| root_id_ok(r));
        let folder = match cells.get(1) {
            Some(Value::Null) => Some(None),
            Some(Value::String(f)) if !f.is_empty() && f.len() <= 1024 => Some(Some(folder_text(f))),
            _ => None,
        };
        let reason = cells
            .get(2)
            .and_then(Value::as_str)
            .and_then(|r| HOLE_REASONS.iter().map(|(c, _)| *c).find(|c| *c == r))
            .filter(|r| hole_is_lack(r));
        let tail_ok = cells.len() == 3 || (cells.len() == 4 && matches!(cells.get(3), Some(Value::Bool(_))));
        match (root, folder, reason) {
            (Some(root), Some(folder), Some(reason)) if tail_ok && out.holes.len() < MAX_NAMED_HOLES => {
                out.holes.push((root.to_owned(), folder, reason));
            }
            _ => out.rest = out.rest.saturating_add(1),
        }
    }
    Some(out)
}

/// Plain words for a watched root, by the sensor's fixed root id (spud-agent `standard_roots`):
/// `user<n>-ssh` and `user<n>-units` are a watched account's own, `x-<hex>` an extra root the
/// sensor's settings added. Any other id is "a watched place this build does not name": the id
/// itself is never put into words.
pub fn root_words(id: &str) -> &'static str {
    let account = |suffix: &str| {
        id.strip_prefix("user")
            .and_then(|r| r.strip_suffix(suffix))
            .is_some_and(|n| (1..=2).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    };
    match id {
        "root-ssh" => "root's SSH keys",
        "cron-spool" => "the users' crontabs",
        "sudoers-d" => "the sudoers folder",
        "sudoers" => "the sudoers file",
        "defender-config" => "SpudGuard's own settings",
        "ssh-etc" => "the SSH server's settings",
        "pam-d" => "the sign-in (PAM) settings",
        "pam-security" => "the PAM security settings",
        "crontab" => "the system crontab",
        "anacrontab" => "the anacron table",
        "cron-d" => "the cron.d folder",
        "cron-hourly" => "the hourly cron folder",
        "cron-daily" => "the daily cron folder",
        "cron-weekly" => "the weekly cron folder",
        "cron-monthly" => "the monthly cron folder",
        "systemd-system" => "the system's service units",
        "systemd-user" => "the shared user-unit folder",
        "ld-preload" => "the loader's preload file",
        "ld-conf" | "ld-conf-d" => "the loader's settings",
        NOT_NAMED_ROOT => "places it did not name",
        "passwd" => "the account list",
        "group" => "the group list",
        "shadow" => "the password file",
        "gshadow" => "the group password file",
        _ if account("-ssh") => "an account's own SSH keys",
        _ if account("-units") => "an account's own service units",
        _ if id.starts_with("x-") => "an extra folder the sensor's settings add",
        _ => "a watched place this build does not name",
    }
}

/// A rich record's `fim_watch_holes`: whole counts by reason, at most 16 members.
fn fim_holes(value: Option<&Value>) -> Option<BTreeMap<&'static str, u64>> {
    let Some(Value::Object(members)) = value else { return None };
    if members.len() > 16 {
        return None;
    }
    let mut out = BTreeMap::new();
    for (reason, n) in members {
        let n = n.as_u64().filter(|n| *n <= 1_000_000)?;
        let key = HOLE_REASONS.iter().map(|(r, _)| *r).find(|r| *r == reason.as_str()).unwrap_or("other");
        let slot: &mut u64 = out.entry(key).or_default();
        *slot = slot.saturating_add(n);
    }
    Some(out)
}

/// A rich record's `fim_reader.state`, as one of [`READER_STATES`] or `other`.
fn fim_reader(value: Option<&Value>) -> Option<&'static str> {
    let state = value?.get("state")?.as_str()?;
    Some(READER_STATES.iter().map(|(s, _)| *s).find(|s| *s == state).unwrap_or("other"))
}

/// What a sensor says about lost file-change events (spud-agent e21b14e): `fim_loss_recovered`
/// (losses after which the re-read of every affected folder finished, cumulative),
/// `fim_loss_recovered_last_ms` (the last such loss, sensor clock), `fim_loss_unrecovered` (losses
/// whose re-read did not finish: these latch `fim_loss`, cumulative) and `fim_loss_open_ms` (the
/// first loss whose re-read is still running).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FimLoss {
    pub recovered: u64,
    pub recovered_last_ms: Option<i64>,
    pub unrecovered: u64,
    pub open_ms: Option<i64>,
}

/// The file-change loss keys of a record's `data`, read on their own: `None` unless both counts
/// are whole numbers (an older sensor sends neither); a time of another shape is left out.
fn fim_loss(data: &spud_proto::Map) -> Option<FimLoss> {
    let count = |key: &str| data.get(key).and_then(Value::as_u64).filter(|n| *n <= i64::MAX as u64);
    Some(FimLoss {
        recovered: count("fim_loss_recovered")?,
        recovered_last_ms: data.get("fim_loss_recovered_last_ms").and_then(time_ms),
        unrecovered: count("fim_loss_unrecovered")?,
        open_ms: data.get("fim_loss_open_ms").and_then(time_ms),
    })
}

/// A rich record's `journal_native` object, read on its own: whole numbers by known key, any
/// other key summed under `other`. `None` when it is not an object of whole numbers.
fn journal_native(value: Option<&Value>) -> Option<BTreeMap<&'static str, u64>> {
    let Some(Value::Object(members)) = value else { return None };
    if members.len() > MAX_JOURNAL_NATIVE_MEMBERS {
        return None;
    }
    let mut out = BTreeMap::new();
    for (key, n) in members {
        let n = n.as_u64().filter(|n| *n <= i64::MAX as u64)?;
        let key = JOURNAL_NATIVE_KEYS.iter().copied().find(|k| *k == key.as_str()).unwrap_or("other");
        let slot: &mut u64 = out.entry(key).or_default();
        *slot = slot.saturating_add(n);
    }
    Some(out)
}

/// The fault detail of one health record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Detail {
    /// None of its members: a sensor older than the detail.
    Absent,
    /// Some member is not of the sensor's shape; counted and ignored.
    Malformed,
    Read(FaultDetail),
}

/// The sensor's own account of its latched conditions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultDetail {
    /// Conditions latched now (`latched_count`).
    pub latched: u64,
    /// When the most recently seen of them was last seen, ms on the sensor's clock (`latch_last_ms`).
    pub last_ms: Option<i64>,
    /// Conditions retired so far (`latches_retired`).
    pub retired: u64,
    /// Rich records only: the conditions (`latches`) and the recently retired ones (`latch_history`).
    pub lists: Option<(Vec<LatchEntry>, Vec<LatchEntry>)>,
}

/// One listed condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatchEntry {
    /// One of [`LATCH_CODES`], or `other`.
    pub code: &'static str,
    pub first_ms: i64,
    pub last_ms: i64,
    /// Times seen.
    pub seen: u64,
    /// Latched: running seconds quiet since last seen. Retired: when it retired, ms.
    pub mark: u64,
}

fn time_ms(value: &Value) -> Option<i64> {
    value.as_i64().filter(|ms| (0..=MAX_TIME_MS).contains(ms))
}

/// A known condition code, or `other`; `None` for anything that is not a short string.
fn latch_code(value: &Value) -> Option<&'static str> {
    let Value::String(text) = value else { return None };
    if text.is_empty() || text.len() > MAX_LATCH_CODE_BYTES {
        return None;
    }
    Some(LATCH_CODES.iter().copied().find(|c| *c == text.as_str()).unwrap_or("other"))
}

/// `[code, first_ms, last_ms, times seen, mark]`; `retired` says what the mark is.
fn latch_entry(value: &Value, retired: bool) -> Option<LatchEntry> {
    let Value::Array(cells) = value else { return None };
    let [code, first, last, seen, mark] = cells.as_slice() else { return None };
    let mark = if retired {
        u64::try_from(time_ms(mark)?).ok()?
    } else {
        mark.as_u64().filter(|s| *s <= MAX_QUIET_SECONDS)?
    };
    Some(LatchEntry {
        code: latch_code(code)?,
        first_ms: time_ms(first)?,
        last_ms: time_ms(last)?,
        seen: seen.as_u64().filter(|n| *n <= i64::MAX as u64)?,
        mark,
    })
}

fn latch_list(value: Option<&Value>, max: usize, retired: bool) -> Option<Vec<LatchEntry>> {
    match value {
        None => Some(Vec::new()),
        Some(Value::Array(rows)) if rows.len() <= max => rows.iter().map(|r| latch_entry(r, retired)).collect(),
        Some(_) => None,
    }
}

/// The fault detail of a record's `data`: every record has the three counts, a rich one the lists.
fn parse_detail(data: &spud_proto::Map, rich: bool) -> Detail {
    const MEMBERS: [&str; 5] = ["latched_count", "latch_last_ms", "latches_retired", "latches", "latch_history"];
    if MEMBERS.iter().all(|m| data.get(*m).is_none()) {
        return Detail::Absent;
    }
    let read = || -> Option<FaultDetail> {
        let latched = data.get("latched_count")?.as_u64().filter(|n| *n <= MAX_LATCHED_COUNT)?;
        let last_ms = match data.get("latch_last_ms")? {
            Value::Null => None,
            value => Some(time_ms(value)?),
        };
        let retired = data.get("latches_retired")?.as_u64().filter(|n| *n <= i64::MAX as u64)?;
        let listed = data.get("latches").is_some() || data.get("latch_history").is_some();
        let lists = match (rich, listed) {
            (_, false) => None,
            (false, true) => return None,
            (true, true) => Some((
                latch_list(data.get("latches"), MAX_LATCH_ENTRIES, false)?,
                latch_list(data.get("latch_history"), MAX_LATCH_HISTORY, true)?,
            )),
        };
        Some(FaultDetail { latched, last_ms, retired, lists })
    };
    read().map_or(Detail::Malformed, Detail::Read)
}

/// The sources of one rich record whose status is trouble.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Failing {
    /// The first [`MAX_LISTED_SOURCES`], as `(id, status)`, already reduced for display.
    pub listed: Vec<(String, String)>,
    /// How many there are in all, among the sources the record carries.
    pub count: u64,
    /// Sources the agent left out of the record to keep it within 4 KiB (`sources_omitted`);
    /// it drops healthy ones first, so some of these may be failing too.
    pub omitted: u64,
}

/// Read one stored health record (the stored `EventRecord` bytes). `None` for anything that is
/// not exactly a health record of the agent's shape.
pub fn parse_health(bytes: &[u8]) -> Option<Parsed> {
    let record = crate::agent_feed::decode_record(bytes).ok()?;
    if record.source != "health" {
        return None;
    }
    let body = record.body.as_object()?;
    if body.get("source").and_then(Value::as_str) != Some("health") {
        return None;
    }
    let data = body.get("data")?.as_object()?;
    let fault_latched = match (data.get("fault_latched"), data.get("latched_conditions")) {
        (Some(Value::Bool(latched)), None) => *latched,
        (None, Some(Value::Array(list))) if list.len() <= 256 => !list.is_empty(),
        _ => return None,
    };
    let rich = match data.get("rich") {
        None => false,
        Some(Value::Bool(rich)) => *rich,
        Some(_) => return None,
    };
    let omitted = match (rich, data.get("sources_omitted")) {
        (_, None) => 0,
        (true, Some(value)) => value.as_u64().filter(|n| *n <= MAX_REPORTED_SOURCES as u64)?,
        (false, Some(_)) => return None,
    };
    let sources = match (rich, data.get("sources")) {
        (false, None) => None,
        (true, Some(Value::Array(rows))) if rows.len() <= MAX_REPORTED_SOURCES => {
            let mut failing = Failing { omitted, ..Failing::default() };
            for row in rows {
                let Value::Array(cells) = row else { return None };
                let (Some(Value::String(id)), Some(Value::String(status))) = (cells.first(), cells.get(1)) else {
                    return None;
                };
                if id.is_empty() || status.is_empty() || id.len() > MAX_RAW_TEXT_BYTES || status.len() > MAX_RAW_TEXT_BYTES
                {
                    return None;
                }
                if NOT_TROUBLE.contains(&status.as_str()) {
                    continue;
                }
                failing.count = failing.count.saturating_add(1);
                if failing.listed.len() < MAX_LISTED_SOURCES {
                    failing
                        .listed
                        .push((display_token(id, MAX_SOURCE_ID_CHARS), display_token(status, MAX_STATUS_CHARS)));
                }
            }
            Some(failing)
        }
        _ => return None,
    };
    // The native journal reader's faults (spud-agent 0e0abf7): read on their own, so a value of
    // another shape leaves the rest of the record as read.
    let journal_native_faults = data.get("journal_native_faults").and_then(Value::as_u64).filter(|n| *n <= i64::MAX as u64);
    // What the sensor used (Wave 26C), read leniently on its own: another shape is not said.
    let rss_bytes = data.get("rss_bytes").and_then(Value::as_u64).filter(|n| *n <= 1 << 40);
    let cpu_millicores = match data.get("cpu_millicores") {
        Some(value) => value.as_u64().filter(|n| *n <= 4_096_000),
        None => data
            .get("cpu_cores")
            .and_then(Value::as_f64)
            .filter(|c| c.is_finite() && (0.0..=spud_agent::self_load::MAX_CORES).contains(c))
            .map(|c| (c * 1000.0).round() as u64),
    };
    // A rich record without the object: every counter was zero.
    let journal_native = match (rich, data.get("journal_native")) {
        (false, _) => None,
        (true, None) => Some(BTreeMap::new()),
        (true, value) => journal_native(value),
    };
    let fim_loss = if rich { fim_loss(data) } else { None };
    let fim_holes = if rich { fim_holes(data.get("fim_watch_holes")) } else { None };
    let fim_reader = if rich { fim_reader(data.get("fim_reader")) } else { None };
    let fim_hole_list =
        if rich { hole_list(data.get("fim_watch_hole_list"), data.get("fim_watch_hole_list_rest")) } else { None };
    let fault_recovered = match data.get("fault_recovered") {
        Some(Value::Bool(recovered)) => Some(*recovered),
        _ => None,
    };
    let latch_recovered = if rich { latch_recovered(data.get("latch_recovered")) } else { None };
    let fim_loss_causes = if rich { fim_loss_causes(data.get("fim_loss_causes")) } else { None };
    let fim_loss_roots = if rich { fim_loss_roots(data.get("fim_loss_roots")) } else { None };
    Some(Parsed {
        fault_latched,
        sources,
        detail: parse_detail(data, rich),
        journal_native_faults,
        rss_bytes,
        cpu_millicores,
        journal_native,
        fim_loss,
        fim_holes,
        fim_reader,
        fim_hole_list,
        fault_recovered,
        latch_recovered,
        fim_loss_causes,
        fim_loss_roots,
    })
}

/// The newest report of one device.
#[derive(Clone, Debug, Default)]
struct Report {
    /// When the newest health record was stored (manager clock).
    stored: f64,
    fault_latched: bool,
    /// From the newest rich record, if one was seen.
    sources: Option<Failing>,
    /// The three counts of the newest record that carried a readable detail.
    detail: Option<FaultDetail>,
    /// The newest record's own detail was readable (so `detail` is not an older record's).
    detail_current: bool,
    /// The newest health-source record failed the whole-record parse.
    latest_health_malformed: bool,
    /// The lists of the newest rich record that carried them, with when it was stored.
    lists: Option<(Vec<LatchEntry>, Vec<LatchEntry>, f64)>,
    /// The newest record's `journal_native_faults`, when it carried one.
    journal_native_faults: Option<u64>,
    /// The newest record's `rss_bytes` and `cpu_millicores`, as it said them: an older
    /// record's figure never stands for a newer one that says none.
    rss_bytes: Option<u64>,
    cpu_millicores: Option<u64>,
    /// The newest rich record's `journal_native` counters (empty: the rich record had none, so
    /// all were zero).
    journal_native: Option<BTreeMap<&'static str, u64>>,
    /// The newest rich record's file-change losses, from a sensor that sends them.
    fim_loss: Option<FimLoss>,
    /// The newest rich record's watch holes by reason (none: no hole, or an older sensor).
    fim_holes: Option<BTreeMap<&'static str, u64>>,
    /// The newest rich record's root reader state, once the reader was found.
    fim_reader: Option<&'static str>,
    /// The newest rich record's named holes (none: no hole, or a sensor that sends only counts).
    fim_hole_list: Option<HoleList>,
    /// When the newest rich record was stored (manager clock): what the sources and watch facts
    /// above come from.
    rich_stored: Option<f64>,
    /// The sensor's own word on recovery, from its newest record (absent there: not said).
    fault_recovered: Option<bool>,
    /// The newest rich record's word on recovery by kind, and its file watch's loss causes.
    latch_recovered: Option<BTreeMap<&'static str, bool>>,
    fim_loss_causes: Option<Vec<(String, u64)>>,
    fim_loss_roots: Option<BTreeMap<String, String>>,
}

/// How long the newest value of a device's `fault_latched` has stood, as this manager saw it.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Latch {
    latched: bool,
    /// When the first health record with this value was stored (manager clock).
    since: f64,
    /// The manager saw the value change to this one. False: it was already this when the manager
    /// first saw the device, so it may be older than `since`.
    changed: bool,
}

/// When this manager first saw each device named: stored, so a restart does not start the
/// count again. Returns the times by device. A store that cannot be written gives `now` for
/// every device (counted from this start, never hidden).
pub(crate) fn note_named(conn: &Connection, names: &BTreeMap<String, DeviceName>, now: f64) -> BTreeMap<String, f64> {
    let stored = (|| -> Result<BTreeMap<String, f64>> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS agent_named_devices(device TEXT PRIMARY KEY, first_named REAL NOT NULL);",
        )?;
        let tx = conn.unchecked_transaction()?;
        for device in names.keys() {
            tx.execute("INSERT OR IGNORE INTO agent_named_devices(device,first_named) VALUES(?1,?2)", params![device, now])?;
        }
        let mut seen = BTreeMap::new();
        {
            let mut statement = tx.prepare("SELECT device,first_named FROM agent_named_devices ORDER BY device LIMIT 4096")?;
            let rows = statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?)))?;
            for row in rows {
                let (device, at) = row?;
                if names.contains_key(&device) {
                    seen.insert(device, at);
                } else {
                    tx.execute("DELETE FROM agent_named_devices WHERE device=?1", [&device])?;
                }
            }
        }
        tx.commit()?;
        Ok(seen)
    })();
    stored.unwrap_or_else(|_| names.keys().map(|d| (d.clone(), now)).collect())
}

/// The latch history saved by an earlier run, if any.
fn load_latches(conn: &Connection) -> Result<BTreeMap<String, Latch>> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_fault_latch(device TEXT PRIMARY KEY, latched INTEGER NOT NULL, \
         since REAL NOT NULL, changed INTEGER NOT NULL);",
    )?;
    let mut statement = conn.prepare("SELECT device,latched,since,changed FROM agent_fault_latch ORDER BY device LIMIT 4096")?;
    let rows = statement.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, Latch { latched: r.get::<_, i64>(1)? != 0, since: r.get(2)?, changed: r.get::<_, i64>(3)? != 0 }))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn save_latches(conn: &Connection, latches: &BTreeMap<String, Latch>, dirty: &BTreeSet<String>) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    for device in dirty {
        if let Some(l) = latches.get(device) {
            tx.execute(
                "INSERT INTO agent_fault_latch(device,latched,since,changed) VALUES(?1,?2,?3,?4) \
                 ON CONFLICT(device) DO UPDATE SET latched=excluded.latched,since=excluded.since,changed=excluded.changed",
                params![device, i64::from(l.latched), l.since, i64::from(l.changed)],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// The per-device watch, held by the agents input.
pub(crate) struct Watch {
    names: BTreeMap<String, DeviceName>,
    /// When each named device was first seen named (manager clock).
    named_at: BTreeMap<String, f64>,
    silent_after: u64,
    /// The last stored record looked at. `None` until the first poll.
    scanned: Option<i64>,
    reports: BTreeMap<String, Report>,
    /// The latch history of each device, kept in `agent_fault_latch` so a restart keeps it.
    latches: BTreeMap<String, Latch>,
    latches_dirty: BTreeSet<String>,
    latches_loaded: bool,
    read: u64,
    malformed: u64,
    detail_malformed: u64,
    jumps: u64,
    last_error: Option<&'static str>,
    /// The state directory, where the restart note is ([`crate::announce_restart`]).
    state: PathBuf,
    restarts: crate::announce_restart::Notes,
}

impl Watch {
    pub(crate) fn new(
        names: &BTreeMap<String, DeviceName>,
        named_at: BTreeMap<String, f64>,
        silent_after: u64,
        state: &Path,
    ) -> Self {
        Self {
            names: names.clone(),
            named_at,
            silent_after,
            scanned: None,
            reports: BTreeMap::new(),
            latches: BTreeMap::new(),
            latches_dirty: BTreeSet::new(),
            latches_loaded: false,
            read: 0,
            malformed: 0,
            detail_malformed: 0,
            jumps: 0,
            last_error: None,
            state: state.to_owned(),
            restarts: crate::announce_restart::Notes::default(),
        }
    }

    /// One bounded step over the records stored since the last one. Never fails the poll: an
    /// error is kept for the health record and the next poll tries again from the same place.
    pub(crate) fn poll(&mut self, conn: &Connection) {
        if !self.latches_loaded {
            self.latches = load_latches(conn).unwrap_or_default();
            self.latches_loaded = true;
        }
        self.last_error = self.poll_inner(conn).err().map(|e| e.code());
        // One look at the file's metadata; read again only when it changed.
        self.restarts.refresh(&self.state);
        // Best effort: a latch history that cannot be written is kept in memory and tried again.
        if !self.latches_dirty.is_empty() && save_latches(conn, &self.latches, &self.latches_dirty).is_ok() {
            self.latches_dirty.clear();
        }
    }

    fn poll_inner(&mut self, conn: &Connection) -> Result<()> {
        let newest: i64 = conn.query_row("SELECT coalesce(max(id),0) FROM agent_records", [], |r| r.get(0))?;
        let window = newest.saturating_sub(SCAN_START_WINDOW).max(0);
        match self.scanned {
            None => self.look_back(conn, window, newest),
            Some(at) if newest.saturating_sub(at) > MAX_SCAN_BEHIND => {
                self.jumps = self.jumps.saturating_add(1);
                self.look_back(conn, window, newest)
            }
            Some(at) => self.forward(conn, at),
        }
    }

    /// At start (or after a jump): the newest health records of each device among the last
    /// [`SCAN_START_WINDOW`] stored records, newest first, until a rich one is found or
    /// [`START_DECODES_PER_DEVICE`] are decoded. Then everything up to `newest` counts as looked at.
    fn look_back(&mut self, conn: &Connection, window: i64, newest: i64) -> Result<()> {
        let headers: Vec<(i64, String)> = {
            let mut statement = conn.prepare(
                "SELECT id,device FROM agent_records WHERE id>?1 AND id<=?2 AND source='health' ORDER BY id DESC LIMIT ?3",
            )?;
            let rows = statement.query_map(params![window, newest, SCAN_START_WINDOW], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut per_device: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for (id, device) in headers {
            let known = per_device.contains_key(&device);
            if !known && per_device.len() >= usize::try_from(crate::agent_feed::MAX_DEVICES).unwrap_or(64) {
                continue;
            }
            per_device.entry(device).or_default().push(id);
        }
        let mut chosen: Vec<(i64, String, Vec<u8>, f64)> = Vec::new();
        for (device, ids) in per_device {
            for id in ids.into_iter().take(START_DECODES_PER_DEVICE) {
                let row: Option<(Vec<u8>, f64)> = conn
                    .query_row("SELECT record,stored FROM agent_records WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
                    .optional()?;
                let Some((bytes, stored)) = row else { continue };
                let rich = parse_health(&bytes).is_some_and(|p| p.sources.is_some());
                chosen.push((id, device.clone(), bytes, stored));
                if rich {
                    break;
                }
            }
        }
        // Applied oldest first, exactly as the forward scan would have.
        chosen.sort_unstable_by_key(|c| c.0);
        for (_, device, bytes, stored) in chosen {
            self.apply(device, &bytes, stored);
        }
        self.scanned = Some(newest);
        Ok(())
    }

    /// The next [`SCAN_PER_POLL`] stored records after `from`, by primary key.
    fn forward(&mut self, conn: &Connection, from: i64) -> Result<()> {
        let rows: Vec<(i64, String, Option<Vec<u8>>, f64)> = {
            let mut statement = conn.prepare(
                "SELECT id,device,CASE WHEN source='health' THEN record END,stored FROM agent_records \
                 WHERE id>?1 ORDER BY id LIMIT ?2",
            )?;
            let rows = statement.query_map(params![from, SCAN_PER_POLL], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut through = from;
        for (id, device, record, stored) in rows {
            through = id;
            if let Some(bytes) = record {
                self.apply(device, &bytes, stored);
            }
        }
        self.scanned = Some(through);
        Ok(())
    }

    /// Take one health record of `device` (the store's device column), newer than any before.
    fn apply(&mut self, device: String, bytes: &[u8], stored: f64) {
        self.read = self.read.saturating_add(1);
        let Some(parsed) = parse_health(bytes) else {
            self.malformed = self.malformed.saturating_add(1);
            if let Some(report) = self.reports.get_mut(&device) {
                report.latest_health_malformed = true;
            }
            return;
        };
        let known = self.reports.contains_key(&device);
        if !known && self.reports.len() >= usize::try_from(crate::agent_feed::MAX_DEVICES).unwrap_or(64) {
            return;
        }
        let latched = parsed.fault_latched;
        let key = device.clone();
        let report = self.reports.entry(device).or_default();
        report.latest_health_malformed = false;
        report.stored = stored;
        report.fault_latched = latched;
        if parsed.sources.is_some() {
            report.rich_stored = Some(stored);
            report.latch_recovered = parsed.latch_recovered;
            report.fim_loss_causes = parsed.fim_loss_causes;
            report.fim_loss_roots = parsed.fim_loss_roots;
            report.sources = parsed.sources;
            report.journal_native = parsed.journal_native;
            report.fim_loss = parsed.fim_loss;
            report.fim_holes = parsed.fim_holes;
            report.fim_reader = parsed.fim_reader;
            report.fim_hole_list = parsed.fim_hole_list;
        }
        if parsed.journal_native_faults.is_some() {
            report.journal_native_faults = parsed.journal_native_faults;
        }
        report.rss_bytes = parsed.rss_bytes;
        report.cpu_millicores = parsed.cpu_millicores;
        // The newest record's word, present or absent: a sensor often cannot say, and an older
        // word never stands over a record that does not say it.
        report.fault_recovered = parsed.fault_recovered;
        match parsed.detail {
            Detail::Absent => {
                report.detail = None;
                report.lists = None;
                report.detail_current = false;
            }
            Detail::Malformed => {
                self.detail_malformed = self.detail_malformed.saturating_add(1);
                report.detail_current = false;
            }
            Detail::Read(mut detail) => {
                report.detail_current = true;
                if let Some((latches, history)) = detail.lists.take() {
                    report.lists = Some((latches, history, stored));
                }
                report.detail = Some(detail);
            }
        }
        // When the value of the latch last changed, as this manager saw it.
        let next = match self.latches.get(&key) {
            Some(old) if old.latched == latched => *old,
            Some(_) => Latch { latched, since: stored, changed: true },
            None => Latch { latched, since: stored, changed: false },
        };
        if self.latches.get(&key) != Some(&next) {
            self.latches.insert(key.clone(), next);
            self.latches_dirty.insert(key);
        }
    }

    /// The `agent_devices` object of the health record. Never fails: a store that cannot be read
    /// now is said so in `health_error`.
    pub(crate) fn health(&self, conn: &Connection, now: f64) -> serde_json::Value {
        match self.health_inner(conn, now) {
            Ok(value) => value,
            Err(error) => serde_json::json!({"silent_after_seconds": self.silent_after, "health_error": error.code()}),
        }
    }

    fn health_inner(&self, conn: &Connection, now: f64) -> Result<serde_json::Value> {
        let seen: BTreeMap<String, f64> = {
            let mut statement = conn.prepare("SELECT device,last_seen FROM agent_devices ORDER BY device LIMIT 65")?;
            let rows = statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let since = |at: f64| if at.is_finite() { (now - at).max(0.0) as u64 } else { 0 };
        // How long nothing came. A last time well ahead of now is of a clock since set back: it
        // counts by how far ahead it is until the next record, so that a device that went silent
        // meanwhile is not taken for one just heard.
        let silent = |at: f64| since(if at > now + CLOCK_SLACK_SECONDS { now - (at - now) } else { at });
        // Which devices show their fault detail, at most MAX_DETAILED_DEVICES: those whose sensor
        // says a latched fault has not recovered first (2026-11-28), then the other latched ones,
        // then the rest; device order within each.
        let detailed: BTreeSet<&String> = {
            let mut with: Vec<(u8, &String)> = self
                .names
                .keys()
                .filter_map(|d| {
                    let report = self.reports.get(d)?;
                    let rank = |x: &FaultDetail| match (report.fault_recovered, x.latched) {
                        (Some(false), _) => 0,
                        (_, 1..) => 1,
                        _ => 2,
                    };
                    report.detail.as_ref().map(|x| (rank(x), d))
                })
                .collect();
            with.sort();
            with.into_iter().take(MAX_DETAILED_DEVICES).map(|(_, d)| d).collect()
        };
        let omitted = self
            .names
            .keys()
            .filter(|d| !detailed.contains(d) && self.reports.get(*d).is_some_and(|r| r.detail.is_some()))
            .count();
        // Which devices show their named holes: the first MAX_HOLE_DETAIL_DEVICES (device order)
        // whose sensor names at least one.
        let naming: Vec<&String> =
            self.names.keys().filter(|d| self.reports.get(*d).and_then(|r| r.fim_hole_list.as_ref()).is_some_and(HoleList::any)).collect();
        let hole_detail: BTreeSet<&String> = naming.iter().take(MAX_HOLE_DETAIL_DEVICES).copied().collect();
        let mut named = Vec::with_capacity(self.names.len());
        for (device, name) in &self.names {
            let last = seen.get(device).copied();
            let health = match self.reports.get(device) {
                None => serde_json::json!({"seen": false}),
                Some(report) => {
                    let failing = report.sources.clone().unwrap_or_default();
                    let mut health = serde_json::json!({
                        "seen": true,
                        "age_seconds": since(report.stored),
                        "fault_latched": report.fault_latched,
                        // How long the latch has been set, as this manager saw it: from the
                        // first health record stored with it set. Null when not latched.
                        // `fault_latch_change_seen` false: the latch was already set when this
                        // manager first saw the device, so it may be older than that.
                        "fault_latched_seconds": self.latches.get(device).filter(|l| l.latched).map(|l| since(l.since)),
                        "fault_latch_change_seen": self.latches.get(device).filter(|l| l.latched).map(|l| l.changed),
                        "sources_reported": report.sources.is_some(),
                        "failing_sources": failing.listed.iter().map(|(id, status)| [id, status]).collect::<Vec<_>>(),
                        "failing_count": failing.count,
                        "sources_omitted": failing.omitted,
                        "fault_detail": if detailed.contains(device) { fault_detail(report, since) } else { serde_json::Value::Null },
                    });
                    if let (Some(restart), Some(object)) = (self.fault_restart(&name.agent_id, report), health.as_object_mut()) {
                        object.insert("fault_restart".into(), restart);
                    }
                    // Added 2026-11-28: how fresh the facts from the rich record are (null: none
                    // seen yet), the latched conditions in a form to show ([`fault_kinds`]), and
                    // the sensor's own word on recovery when it gives one.
                    if let Some(object) = health.as_object_mut() {
                        object.insert("rich_age_seconds".into(), report.rich_stored.map(since).into());
                        // For the devices whose fault detail is shown, so it is bounded as that is.
                        if let Some(kinds) = fault_kinds(report, &since).filter(|_| detailed.contains(device)) {
                            object.insert("fault_kinds".into(), kinds);
                        }
                        if let Some(recovered) = report.fault_recovered {
                            object.insert("fault_recovered".into(), recovered.into());
                        }
                        // Why the file watch lost events, when the sensor says (bounded as the
                        // fault detail is).
                        if let Some(causes) =
                            report.fim_loss_causes.as_ref().filter(|c| !c.is_empty() && detailed.contains(device))
                        {
                            object.insert(
                                "fim_loss_causes".into(),
                                causes.iter().map(|(code, n)| serde_json::json!([code, n])).collect(),
                            );
                            // The root of each reason listed, when the sensor names one.
                            let roots: serde_json::Map<String, serde_json::Value> = causes
                                .iter()
                                .filter_map(|(code, _)| {
                                    let root = report.fim_loss_roots.as_ref()?.get(code)?;
                                    Some((code.clone(), root.clone().into()))
                                })
                                .collect();
                            if !roots.is_empty() {
                                object.insert("fim_loss_roots".into(), roots.into());
                            }
                        }
                    }
                    // Folders the sensor cannot watch for want of coverage (only those), and a root
                    // reader that is not working: present only then, so the record stays small.
                    if let (Some(holes), Some(object)) = (lack_of_coverage(report), health.as_object_mut()) {
                        object.insert("fim_holes".into(), holes);
                    }
                    // The holes by name (spud-agent, 2026-11-27): root id and reason, for the first
                    // MAX_HOLE_DETAIL_DEVICES sensors that name a hole, at most MAX_HOLES_SHOWN each,
                    // the rest counted. Never the folder text (the record must stay small).
                    if let (Some(list), Some(object)) =
                        (report.fim_hole_list.as_ref().filter(|_| hole_detail.contains(device)), health.as_object_mut())
                    {
                        let (shown, more) = hole_rows(list);
                        object.insert("fim_hole_roots".into(), shown);
                        object.insert("fim_hole_roots_more".into(), more.into());
                    }
                    if let (Some(state), Some(object)) = (report.fim_reader.filter(|s| *s != "ok"), health.as_object_mut()) {
                        object.insert("fim_reader".into(), state.into());
                    }
                    if let (Some(fim), Some(object)) = (fim_health(report), health.as_object_mut()) {
                        object.insert("fim_loss".into(), fim);
                    }
                    // The sensor's native journal reader (present only when the sensor says, and
                    // above zero): the sum of its loss counters since its state was made; the named counters for a
                    // device whose detail is shown, so the record stays bounded.
                    // Only above zero: the record stays the size it was for a healthy reader.
                    if let (Some(n), Some(object)) = (report.journal_native_faults.filter(|n| *n > 0), health.as_object_mut()) {
                        object.insert("journal_native_faults".into(), n.into());
                    }
                    // What the sensor used, only when it said (Wave 26C).
                    if let Some(object) = health.as_object_mut() {
                        if let Some(rss) = report.rss_bytes {
                            object.insert("rss_bytes".into(), rss.into());
                        }
                        if let Some(milli) = report.cpu_millicores {
                            object.insert("cpu_millicores".into(), milli.into());
                        }
                    }
                    if let (Some(counters), true, Some(object)) =
                        (&report.journal_native, detailed.contains(device), health.as_object_mut())
                        && !counters.is_empty()
                    {
                        object.insert(
                            "journal_native".into(),
                            counters.iter().map(|(k, v)| ((*k).to_owned(), serde_json::Value::from(*v))).collect(),
                        );
                    }
                    health
                }
            };
            let mut entry = serde_json::json!({
                "agent_id": name.agent_id,
                "name": display_name(&name.name, MAX_NAME_CHARS),
                "delivered": last.is_some(),
                "silent_seconds": last.map(silent),
                "named_seconds": self.named_at.get(device).copied().map(silent),
                "health": health,
            });
            // Held back on purpose by the site file: present only then, so an entry of a machine
            // that is not held keeps the shape older builds wrote.
            if let (Some(reason), Some(object)) = (&name.held, entry.as_object_mut()) {
                object.insert("held".into(), serde_json::Value::from(reason.as_str()));
            }
            named.push(entry);
        }
        // Folders named sensors cannot watch for want of coverage, over all of them: a standing
        // lack, not a fault that comes and goes (the brief's one line).
        let mut holes_by_reason: BTreeMap<&'static str, u64> = BTreeMap::new();
        let mut holes_sensors = 0u64;
        let mut readers_down = 0u64;
        let (mut holes_naming, mut holes_unnamed, mut holes_roots_more) = (0u64, 0u64, 0u64);
        let mut holes_by_root: BTreeMap<String, u64> = BTreeMap::new();
        let mut hole_groups: BTreeMap<Vec<String>, u64> = BTreeMap::new();
        for device in self.names.keys() {
            let Some(report) = self.reports.get(device) else { continue };
            let mut any = false;
            for (reason, n) in report.fim_holes.iter().flatten().filter(|(r, n)| hole_is_lack(r) && **n > 0) {
                *holes_by_reason.entry(reason).or_default() += n;
                any = true;
            }
            holes_sensors += u64::from(any);
            readers_down += u64::from(report.fim_reader.is_some_and(|s| s != "ok"));
            // By name: which roots, over the sensors that name their holes.
            if let Some(list) = report.fim_hole_list.as_ref().filter(|l| l.any()) {
                holes_naming += 1;
                holes_unnamed = holes_unnamed.saturating_add(list.rest);
                let roots = list.roots();
                for root in &roots {
                    if holes_by_root.contains_key(*root) || holes_by_root.len() < MAX_HOLE_ROOTS {
                        *holes_by_root.entry((*root).to_owned()).or_default() += 1;
                    } else {
                        holes_roots_more += 1;
                    }
                }
                *hole_groups.entry(roots.into_iter().map(str::to_owned).collect()).or_default() += 1;
            }
        }
        let unnamed: Vec<u64> = seen.iter().filter(|(d, _)| !self.names.contains_key(*d)).map(|(_, at)| silent(*at)).collect();
        // A mistyped device id (ops review F7): the real device delivers unnamed, and the named
        // entry never delivers. A held entry is not reported as never delivered, so the counts
        // are given here for the stall checker and the brief. A device named before its first
        // delivery is counted but alone is no fault.
        let never: Vec<&DeviceName> = self.names.iter().filter(|(d, _)| !seen.contains_key(*d)).map(|(_, n)| n).collect();
        let id_check = serde_json::json!({
            "named_never_delivered": never.len(),
            "held_never_delivered": never.iter().filter(|n| n.held.is_some()).count(),
            "unnamed_devices": unnamed.len(),
        });
        Ok(serde_json::json!({
            "silent_after_seconds": self.silent_after,
            // A sensor's latched condition clears itself after this many running seconds of quiet.
            "fault_clears_after_quiet_seconds": LATCH_RETIRE_QUIET_SECONDS,
            // Devices with a fault detail not shown (over MAX_DETAILED_DEVICES).
            "fault_detail_omitted": omitted,
            // Planned restarts announced with `spudd announce-restart`: the note's entries whose
            // window has not ended, all it holds, the grace after a window, and why the note
            // could not be read (then nothing is explained).
            "restart_announcements": {"live": self.restarts.live(now as i64), "held": self.restarts.held(),
                                      "grace_seconds": crate::announce_restart::GRACE_SECONDS,
                                      "note_error": self.restarts.last_error},
            "named": named,
            // Added in the second fix round: how many sensors the site names, counted here before
            // any cut of the record for size, so a reader can tell a `named` list that is short.
            "named_total": self.names.len(),
            "watch_holes": {"sensors": holes_sensors, "folders_by_reason": holes_by_reason, "root_readers_not_working": readers_down,
                            // From sensors that name their holes (keys added 2026-11-27): how
                            // many name them, how many sensors lack each root, the holes they
                            // did not name, and the roots past the bound.
                            "sensors_naming": holes_naming, "sensors_by_root": holes_by_root,
                            "unnamed_holes": holes_unnamed, "roots_more": holes_roots_more,
                            "groups": hole_groups_json(hole_groups),
                            "hole_detail_omitted": naming.len().saturating_sub(hole_detail.len())},
            "unnamed": {"devices": unnamed.len(), "silent": unnamed.iter().filter(|s| **s >= self.silent_after).count()},
            "id_check": id_check,
            "health_records": {"counter_scope": "since_start", "read": self.read, "malformed": self.malformed,
                               "detail_malformed": self.detail_malformed,
                               "scan_jumps": self.jumps, "scanned_through": self.scanned.unwrap_or(0),
                               "last_error": self.last_error},
        }))
    }
}

impl Watch {
    /// The `fault_restart` of one device in the health record, present only when an announced
    /// restart explains at least one of its latched conditions: how many it explains
    /// (`explained`), how many it does not (`not_explained`), and the start of the newest window
    /// that explains one (`announced_at`, manager seconds). Absent: nothing is explained (no
    /// detail, no latched condition, no announcement that holds one), so every latched condition
    /// is a fault. Given for every named device, whether or not its `fault_detail` is shown. The
    /// lists are used only when the newest record's detail was readable and no condition was seen
    /// after the newest one the lists hold; otherwise nothing is explained.
    fn fault_restart(&self, agent_id: &str, report: &Report) -> Option<serde_json::Value> {
        let detail = report.detail.as_ref().filter(|d| d.latched > 0)?;
        let listed = report.lists.as_ref().filter(|_| report.detail_current).map(|(latches, _, _)| latches.as_slice()).filter(|l| {
            let newest_listed = l.iter().map(|e| e.last_ms).max();
            detail.last_ms.is_none_or(|last| newest_listed.is_some_and(|n| last <= n))
        });
        let e = self.restarts.explain(agent_id, detail.latched, listed);
        let at = e.announced_at.filter(|_| e.explained > 0)?;
        Some(serde_json::json!({"explained": e.explained, "not_explained": e.not_explained, "announced_at": at}))
    }
}

/// The `fim_loss` of one device in the health record: what its sensor says about lost
/// file-change events, only from a sensor that sends it and only when something was lost
/// (`recovered`, `recovered_last_ms`, `unrecovered`, `open_ms`), and `latched_only_fim_loss`: the
/// newest record's lists are complete and every latched condition in them is `fim_loss`. Absent
/// otherwise, so a record of a healthy or older sensor keeps its size.
/// A device's watch holes that are a real lack of coverage ([`hole_is_lack`]), by reason; `None`
/// when there is none.
fn lack_of_coverage(report: &Report) -> Option<serde_json::Value> {
    let holes = report.fim_holes.as_ref()?;
    let lack: serde_json::Map<String, serde_json::Value> =
        holes.iter().filter(|(r, n)| hole_is_lack(r) && **n > 0).map(|(r, n)| ((*r).to_owned(), (*n).into())).collect();
    (!lack.is_empty()).then_some(serde_json::Value::Object(lack))
}

fn fim_health(report: &Report) -> Option<serde_json::Value> {
    let fim = report.fim_loss.filter(|f| f.recovered > 0 || f.unrecovered > 0 || f.open_ms.is_some())?;
    let only_fim = report
        .detail
        .as_ref()
        .filter(|d| d.latched > 0 && report.detail_current)
        .and_then(|d| report.lists.as_ref().map(|(latches, _, _)| (d, latches)))
        .is_some_and(|(d, latches)| latches.len() as u64 == d.latched && latches.iter().all(|e| e.code == "fim_loss"));
    Some(serde_json::json!({
        "recovered": fim.recovered,
        "recovered_last_ms": fim.recovered_last_ms,
        "unrecovered": fim.unrecovered,
        "open_ms": fim.open_ms,
        "latched_only_fim_loss": only_fim,
    }))
}

/// Latched condition kinds shown per device (`fault_kinds`).
pub const MAX_FAULT_KINDS: usize = 4;

/// The `fault_kinds` of one device in the health record, a form of its fault detail to show
/// (given for the devices whose `fault_detail` is shown, at most [`MAX_DETAILED_DEVICES`]): for
/// a device latched now whose newest rich record lists its conditions, each kind (one of
/// [`LATCH_CODES`] or `other`) as `[code, times seen, seconds quiet]`, the most recently quiet
/// first, at most [`MAX_FAULT_KINDS`]. Seconds quiet are the sensor's running seconds since the
/// kind was last seen, as that record said, plus the seconds since that record (time the sensor
/// was not running is not in them). A fourth member says whether the kind recovered, from that
/// record's `latch_recovered`: `true`, `false`, or `null` when the sensor does not say. `None`
/// otherwise.
fn fault_kinds(report: &Report, since: &impl Fn(f64) -> u64) -> Option<serde_json::Value> {
    if !report.fault_latched {
        return None;
    }
    let (latches, _, stored) = report.lists.as_ref()?;
    let age = since(*stored);
    let mut kinds: BTreeMap<&'static str, (u64, u64)> = BTreeMap::new();
    for entry in latches {
        let quiet = entry.mark.saturating_add(age);
        let slot = kinds.entry(entry.code).or_insert((0, quiet));
        slot.0 = slot.0.saturating_add(entry.seen);
        slot.1 = slot.1.min(quiet);
    }
    if kinds.is_empty() {
        return None;
    }
    let mut rows: Vec<(&'static str, (u64, u64))> = kinds.into_iter().collect();
    rows.sort_by(|a, b| a.1.1.cmp(&b.1.1).then(a.0.cmp(b.0)));
    let recovered = |code: &str| report.latch_recovered.as_ref().and_then(|r| r.get(code).copied());
    Some(
        rows.into_iter()
            .take(MAX_FAULT_KINDS)
            .map(|(code, (seen, quiet))| serde_json::json!([code, seen, quiet, recovered(code)]))
            .collect(),
    )
}

/// The `fault_detail` of one device in the health record: null when its sensor sends none.
/// `latched`, `last_ms` (when the most recently seen condition was last seen) and `cleared` (how
/// many have cleared) are from the newest readable detail. `detail_current` says whether that
/// detail came from the newest health record processed. It covers those three values only: the
/// lists below are retained separately and can be from an older record while it is true, and an
/// unchanged `last_ms` with it true does not show that nothing new happened.
/// From the newest readable rich list: `newest`, the most recently seen latched condition,
/// as `[code, first_ms, last_ms, times_seen, quiet_seconds]` (it
/// clears itself once `quiet_seconds` reaches `fault_clears_after_quiet_seconds`), `more`, how many
/// other latched conditions that record listed, and `last_cleared`, the most recently cleared one, as
/// `[code, first_ms, last_ms, times_seen, cleared_ms]`; each null when there is none. Times in ms
/// are the sensor's clock.
fn fault_detail(report: &Report, since: impl Fn(f64) -> u64) -> serde_json::Value {
    let Some(detail) = &report.detail else { return serde_json::Value::Null };
    let row = |e: &LatchEntry| serde_json::json!([e.code, e.first_ms, e.last_ms, e.seen, e.mark]);
    let (newest, more, cleared, listed_age) = match &report.lists {
        Some((latches, history, stored)) => (
            latches.first().map(row),
            latches.len().saturating_sub(SHOWN_LATCHES),
            history.first().map(row),
            Some(since(*stored)),
        ),
        None => (None, 0, None, None),
    };
    serde_json::json!({
        "latched": detail.latched,
        "detail_current": report.detail_current && !report.latest_health_malformed,
        "last_ms": detail.last_ms,
        "cleared": detail.retired,
        "newest": newest,
        "more": more,
        "last_cleared": cleared,
        "listed_age_seconds": listed_age,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    fn health(data: Value) -> Vec<u8> {
        let body = spud_proto::map_of([
            ("data", data),
            ("event_id", Value::from("evt-1")),
            ("observed_ms", Value::from(1)),
            ("route", Value::from("retain_only")),
            ("schema", Value::from("spudguard.agent-event.v1")),
            ("source", Value::from("health")),
        ]);
        spud_wire::msg::EventRecord {
            source: "health".into(),
            boot_id: None,
            cursor: None,
            observed_ms: 1,
            received_ms: 1,
            truncated: false,
            gap: false,
            body: Value::Object(body),
        }
        .canonical_bytes(16_384)
        .unwrap()
    }

    fn source(id: &str, status: &str) -> Value {
        Value::Array(vec![Value::from(id), Value::from(status), Value::from(3), Value::from(0)])
    }

    /// The native journal reader's faults (spud-agent 0e0abf7): the sum in every record, the
    /// named counters in a rich one; neither refuses the record, and a value of another shape is
    /// left out on its own.
    #[test]
    fn the_native_journal_reader_s_counters_are_read_and_never_refuse_the_record() {
        let short = health(Value::Object(spud_proto::map_of([("fault_latched", Value::Bool(false)), ("journal_native_faults", Value::from(3))])));
        let parsed = parse_health(&short).unwrap();
        assert_eq!((parsed.journal_native_faults, parsed.journal_native), (Some(3), None));
        let rich = health(Value::Object(spud_proto::map_of([
            ("fault_latched", Value::Bool(true)),
            ("rich", Value::Bool(true)),
            ("journal_native_faults", Value::from(2)),
            (
                "journal_native",
                Value::Object(spud_proto::map_of([
                    ("files_broken", Value::from(1)),
                    ("files_retried", Value::from(7)),
                    ("fallback", Value::from(1)),
                    ("a_newer_counter", Value::from(4)),
                ])),
            ),
            ("sources", Value::Array(vec![source("journal", "journal_native_live_set_aside"), source("tail", "ok")])),
        ])));
        let parsed = parse_health(&rich).unwrap();
        assert_eq!(parsed.journal_native_faults, Some(2));
        let counters: Vec<(&str, u64)> = parsed.journal_native.unwrap().into_iter().collect();
        assert_eq!(counters, [("fallback", 1), ("files_broken", 1), ("files_retried", 7), ("other", 4)]);
        let failing = parsed.sources.unwrap();
        assert_eq!(failing.listed, [("journal".to_owned(), "journal_native_live_set_aside".to_owned())]);
        // A rich record without the object: all zero. Another shape: not read, the record still is.
        let quiet = health(Value::Object(spud_proto::map_of([
            ("fault_latched", Value::Bool(false)),
            ("rich", Value::Bool(true)),
            ("sources", Value::Array(vec![])),
        ])));
        assert_eq!(parse_health(&quiet).unwrap().journal_native, Some(BTreeMap::new()));
        let odd = health(Value::Object(spud_proto::map_of([
            ("fault_latched", Value::Bool(true)),
            ("rich", Value::Bool(true)),
            ("journal_native_faults", Value::from("2")),
            ("journal_native", Value::Object(spud_proto::map_of([("fallback", Value::from(-1))]))),
            ("sources", Value::Array(vec![source("journal", "journal_native_no_files")])),
        ])));
        let parsed = parse_health(&odd).unwrap();
        assert!(parsed.fault_latched && parsed.journal_native_faults.is_none() && parsed.journal_native.is_none());
        assert_eq!(parsed.sources.unwrap().count, 1);
        assert_eq!(status_words("journal_native_no_files"), Some("no system journal file could be read"));
        assert_eq!(status_words("journal_helper_exited"), None);
    }

    #[test]
    fn integer_sensor_load_survives_wire_decode() {
        for (reading, expected) in [(125, Some(125)), (4_096_000, Some(4_096_000)), (4_096_001, None), (-1, None)] {
            let bytes = health(Value::Object(spud_proto::map_of([
                ("fault_latched", Value::Bool(false)),
                ("rss_bytes", Value::from(18_432_000)),
                ("cpu_millicores", Value::from(reading)),
                ("cpu_cores", Value::from(1)),
            ])));
            let parsed = parse_health(&bytes).unwrap();
            assert_eq!(parsed.rss_bytes, Some(18_432_000));
            assert_eq!(parsed.cpu_millicores, expected);
        }
    }

    #[test]
    fn a_health_record_is_read_strictly_and_its_text_reduced() {
        let short = health(Value::Object(spud_proto::map_of([("fault_latched", Value::Bool(true))])));
        assert_eq!(parse_health(&short), Some(Parsed { fault_latched: true, sources: None, detail: Detail::Absent, journal_native_faults: None, rss_bytes: None, cpu_millicores: None, journal_native: None, fim_loss: None, fim_holes: None, fim_reader: None, fim_hole_list: None, fault_recovered: None, latch_recovered: None, fim_loss_causes: None, fim_loss_roots: None }));
        let old = health(Value::Object(spud_proto::map_of([("latched_conditions", Value::Array(vec![]))])));
        assert_eq!(parse_health(&old), Some(Parsed { fault_latched: false, sources: None, detail: Detail::Absent, journal_native_faults: None, rss_bytes: None, cpu_millicores: None, journal_native: None, fim_loss: None, fim_holes: None, fim_reader: None, fim_hole_list: None, fault_recovered: None, latch_recovered: None, fim_loss_causes: None, fim_loss_roots: None }));
        let rich = health(Value::Object(spud_proto::map_of([
            ("fault_latched", Value::Bool(true)),
            ("rich", Value::Bool(true)),
            (
                "sources",
                Value::Array(vec![
                    source("journal", "journal_helper_exited"),
                    source("tail", "ok"),
                    source("audit", "new"),
                    source("x\u{202e}\n<b>", "bad code!"),
                    source("fim", "io_error"),
                ]),
            ),
        ])));
        let parsed = parse_health(&rich).unwrap();
        let failing = parsed.sources.unwrap();
        assert_eq!((failing.count, failing.omitted), (3, 0));
        let mut shed = health(Value::Object(spud_proto::map_of([
            ("fault_latched", Value::Bool(true)),
            ("rich", Value::Bool(true)),
            ("sources", Value::Array(vec![source("journal", "journal_helper_exited")])),
            ("sources_omitted", Value::from(5)),
        ])));
        assert_eq!(parse_health(&shed).unwrap().sources.unwrap().omitted, 5);
        shed = health(Value::Object(spud_proto::map_of([
            ("fault_latched", Value::Bool(true)),
            ("rich", Value::Bool(true)),
            ("sources", Value::Array(vec![])),
            ("sources_omitted", Value::from("5")),
        ])));
        assert_eq!(parse_health(&shed), None);
        assert_eq!(
            failing.listed,
            vec![("journal".into(), "journal_helper_exited".into()), ("x???b?".into(), "bad?code?".into())]
        );
        for bad in [
            Value::Object(spud_proto::map_of([("fault_latched", Value::from(1))])),
            Value::Object(Default::default()),
            Value::Object(spud_proto::map_of([("fault_latched", Value::Bool(false)), ("latched_conditions", Value::Array(vec![]))])),
            Value::Object(spud_proto::map_of([("fault_latched", Value::Bool(false)), ("rich", Value::Bool(true))])),
            Value::Object(spud_proto::map_of([
                ("fault_latched", Value::Bool(false)),
                ("rich", Value::Bool(true)),
                ("sources", Value::Array(vec![Value::from("journal")])),
            ])),
            Value::Object(spud_proto::map_of([
                ("fault_latched", Value::Bool(false)),
                ("rich", Value::Bool(true)),
                ("sources", Value::Array(vec![source("", "x")])),
            ])),
            Value::Object(spud_proto::map_of([
                ("fault_latched", Value::Bool(false)),
                ("rich", Value::Bool(true)),
                ("sources", Value::Array((0..65).map(|_| source("a", "ok")).collect())),
            ])),
            Value::Object(spud_proto::map_of([("fault_latched", Value::Bool(false)), ("sources", Value::Array(vec![]))])),
            Value::from("text"),
        ] {
            assert_eq!(parse_health(&health(bad.clone())), None, "{bad:?}");
        }
        assert_eq!(parse_health(b"{}"), None);
    }

    fn entry(code: Value, quiet: Value) -> Value {
        Value::Array(vec![code, Value::from(1_000), Value::from(5_000), Value::from(3), quiet])
    }

    fn with_detail(extra: &[(&str, Value)], rich: bool) -> Vec<u8> {
        let mut data = spud_proto::map_of([
            ("fault_latched", Value::Bool(true)),
            ("latched_count", Value::from(2)),
            ("latch_last_ms", Value::from(5_000)),
            ("latches_retired", Value::from(1)),
        ]);
        if rich {
            data.insert("rich".into(), Value::Bool(true));
            data.insert("sources".into(), Value::Array(vec![source("journal", "ok")]));
        }
        for (k, v) in extra {
            data.insert((*k).into(), v.clone());
        }
        health(Value::Object(data))
    }

    /// A sensor that says how it fared with lost file-change events (spud-agent e21b14e): the
    /// counts and times are read; a sensor that does not say gives nothing; a wrong shape is
    /// left out without touching the rest of the record.
    #[test]
    fn a_sensor_s_file_change_losses_and_recoveries_are_read_on_their_own() {
        let latch = |code: &str| entry(Value::from(code), Value::from(60));
        let record = |extra: &[(&str, Value)]| {
            let mut all = vec![("latched_count", Value::from(1)), ("latches", Value::Array(vec![latch("fim_loss")]))];
            all.extend(extra.iter().cloned());
            parse_health(&with_detail(&all, true)).unwrap()
        };
        assert_eq!(record(&[]).fim_loss, None, "an older sensor says nothing about it");
        let fim = [
            ("fim_loss_recovered", Value::from(4)),
            ("fim_loss_recovered_last_ms", Value::from(1_800_000_000_000i64)),
            ("fim_loss_reread_done_ms", Value::from(1_800_000_060_000i64)),
            ("fim_loss_unrecovered", Value::from(0)),
            ("fim_loss_open_ms", Value::Null),
        ];
        let parsed = record(&fim);
        assert_eq!(
            parsed.fim_loss,
            Some(FimLoss { recovered: 4, recovered_last_ms: Some(1_800_000_000_000), unrecovered: 0, open_ms: None })
        );
        // In the health record: every latched condition is `fim_loss`.
        let mut report = Report { detail_current: true, fim_loss: parsed.fim_loss, ..Report::default() };
        if let Detail::Read(detail) = parsed.detail {
            report.lists = detail.lists.clone().map(|(l, h)| (l, h, 0.0));
            report.detail = Some(detail);
        }
        let health = fim_health(&report).unwrap();
        assert_eq!(health["latched_only_fim_loss"], true);
        assert_eq!(health["unrecovered"], 0);
        // Another condition beside it: not only `fim_loss`.
        let mixed = record(&[("latched_count", Value::from(2)), ("latches", Value::Array(vec![latch("fim_loss"), latch("journal_loss")]))]);
        let Detail::Read(detail) = mixed.detail else { panic!() };
        let report = Report {
            detail_current: true,
            fim_loss: parsed.fim_loss,
            lists: detail.lists.clone().map(|(l, h)| (l, h, 0.0)),
            detail: Some(detail),
            ..Report::default()
        };
        assert_eq!(fim_health(&report).unwrap()["latched_only_fim_loss"], false);
        // Nothing lost: absent, so the record keeps its size.
        let quiet = Report { fim_loss: Some(FimLoss::default()), ..Report::default() };
        assert_eq!(fim_health(&quiet), None);
        // A count of another shape: nothing read; the rest of the record as before.
        let odd = record(&[("fim_loss_recovered", Value::from("4")), ("fim_loss_unrecovered", Value::from(0))]);
        assert_eq!(odd.fim_loss, None);
        assert!(matches!(odd.detail, Detail::Read(_)));
    }

    #[test]
    fn the_fault_detail_is_read_beside_the_flag_and_codes_are_never_passed_through() {
        // Every record: the three counts.
        let short = parse_health(&with_detail(&[], false)).unwrap();
        assert_eq!(short.detail, Detail::Read(FaultDetail { latched: 2, last_ms: Some(5_000), retired: 1, lists: None }));
        let none = parse_health(&with_detail(&[("latch_last_ms", Value::Null), ("latched_count", Value::from(0))], false)).unwrap();
        assert!(matches!(none.detail, Detail::Read(FaultDetail { latched: 0, last_ms: None, .. })));
        // A rich record: the lists, with a code from outside the fixed list shown as `other`.
        let rich = parse_health(&with_detail(
            &[
                (
                    "latches",
                    Value::Array(vec![
                        entry(Value::from("source_incomplete"), Value::from(60)),
                        entry(Value::from("x\u{202e}<b>not a code"), Value::from(0)),
                    ]),
                ),
                ("latch_history", Value::Array(vec![entry(Value::from("fim_loss"), Value::from(1_800_000_000_000i64))])),
            ],
            true,
        ))
        .unwrap();
        let Detail::Read(detail) = rich.detail else { panic!("{:?}", rich.detail) };
        let (latches, history) = detail.lists.unwrap();
        assert_eq!(latches.iter().map(|e| e.code).collect::<Vec<_>>(), vec!["source_incomplete", "other"]);
        assert_eq!((latches[0].first_ms, latches[0].last_ms, latches[0].seen, latches[0].mark), (1_000, 5_000, 3, 60));
        assert_eq!((history[0].code, history[0].mark), ("fim_loss", 1_800_000_000_000));
        // Hostile shapes: the detail is malformed, the flag and the sources are still read.
        let long = "a".repeat(MAX_LATCH_CODE_BYTES + 1);
        let hostile: Vec<(Vec<(&str, Value)>, bool)> = vec![
            (vec![("latched_count", Value::from("2"))], false),
            (vec![("latched_count", Value::from(-1))], false),
            (vec![("latched_count", Value::from(MAX_LATCHED_COUNT + 1))], false),
            (vec![("latch_last_ms", Value::from("soon"))], false),
            (vec![("latch_last_ms", Value::from(-5))], false),
            (vec![("latches_retired", Value::Bool(true))], false),
            // The lists belong to a rich record only.
            (vec![("latches", Value::Array(vec![]))], false),
            (vec![("latches", Value::from("many"))], true),
            (vec![("latches", Value::Array((0..=MAX_LATCH_ENTRIES).map(|_| entry(Value::from("fim_loss"), Value::from(1))).collect()))], true),
            (vec![("latch_history", Value::Array((0..=MAX_LATCH_HISTORY).map(|_| entry(Value::from("fim_loss"), Value::from(1))).collect()))], true),
            (vec![("latches", Value::Array(vec![entry(Value::from(long.as_str()), Value::from(1))]))], true),
            (vec![("latches", Value::Array(vec![entry(Value::from(""), Value::from(1))]))], true),
            (vec![("latches", Value::Array(vec![entry(Value::from(7), Value::from(1))]))], true),
            (vec![("latches", Value::Array(vec![entry(Value::from("fim_loss"), Value::from(MAX_QUIET_SECONDS + 1))]))], true),
            (vec![("latches", Value::Array(vec![entry(Value::from("fim_loss"), Value::from(-1))]))], true),
            (vec![("latches", Value::Array(vec![Value::Array(vec![Value::from("fim_loss"), Value::from(1)])]))], true),
            (vec![("latch_history", Value::Array(vec![entry(Value::from("fim_loss"), Value::from(MAX_TIME_MS + 1))]))], true),
        ];
        for (extra, rich) in hostile {
            let parsed = parse_health(&with_detail(&extra, rich)).unwrap_or_else(|| panic!("{extra:?}"));
            assert_eq!(parsed.detail, Detail::Malformed, "{extra:?}");
            assert!(parsed.fault_latched);
            assert_eq!(parsed.sources.is_some(), rich);
        }
        // A missing count with the others present is malformed; none at all is an older sensor.
        let mut data = spud_proto::map_of([("fault_latched", Value::Bool(true)), ("latched_count", Value::from(1))]);
        assert_eq!(parse_health(&health(Value::Object(data.clone()))).unwrap().detail, Detail::Malformed);
        data.remove("latched_count");
        assert_eq!(parse_health(&health(Value::Object(data))).unwrap().detail, Detail::Absent);
    }

    #[test]
    fn the_health_record_shows_a_bounded_fault_detail() {
        let latches: Vec<LatchEntry> = (0..MAX_LATCH_ENTRIES)
            .map(|i| LatchEntry { code: LATCH_CODES[i], first_ms: 1_000, last_ms: 2_000, seen: 4, mark: 30 })
            .collect();
        let history: Vec<LatchEntry> = (0..MAX_LATCH_HISTORY)
            .map(|_| LatchEntry { code: "other", first_ms: 1, last_ms: 2, seen: 1, mark: 9 })
            .collect();
        let report = Report {
            stored: 100.0,
            detail: Some(FaultDetail { latched: 8, last_ms: Some(2_000), retired: 4, lists: None }),
            lists: Some((latches, history, 100.0)),
            ..Report::default()
        };
        let shown = fault_detail(&report, |at| (160.0 - at) as u64);
        assert_eq!(shown["newest"], serde_json::json!(["audit_incomplete", 1_000, 2_000, 4, 30]));
        assert_eq!(shown["more"], MAX_LATCH_ENTRIES - SHOWN_LATCHES);
        assert_eq!(shown["last_cleared"], serde_json::json!(["other", 1, 2, 1, 9]));
        assert_eq!(shown["listed_age_seconds"].as_u64(), Some(60));
        assert!(serde_json::to_vec(&shown).unwrap().len() < 240, "{shown}");
        assert_eq!(fault_detail(&Report::default(), |_| 0), serde_json::Value::Null);
    }

    #[test]
    fn a_device_last_heard_by_a_clock_since_set_back_is_not_just_heard() {
        let conn = Connection::open_in_memory().unwrap();
        let (now, day) = (1_000_000.0, 86_400.0);
        conn.execute_batch("CREATE TABLE agent_devices(device TEXT, last_seen REAL)").unwrap();
        for (device, ahead) in [("a-far", day), ("b-near", 300.0), ("c-past", -day), ("x-far", day), ("y-near", 300.0)] {
            conn.execute("INSERT INTO agent_devices VALUES(?1,?2)", params![device, now + ahead]).unwrap();
        }
        let name = |id: &str| DeviceName {
            agent_id: id.into(),
            name: id.into(),
            protected: false,
            address: None,
            role: None,
            held: None,
        };
        let names: BTreeMap<_, _> = ["a-far", "b-near", "c-past", "d-never"].map(|id| (id.to_owned(), name(id))).into();
        let watch = Watch::new(&names, BTreeMap::from([("d-never".into(), now + day)]), 180, Path::new("."));
        let health = watch.health(&conn, now);
        let silent: Vec<_> = (0..3).map(|n| health["named"][n]["silent_seconds"].as_u64()).collect();
        assert_eq!(silent, [Some(86_400), Some(0), Some(86_400)]);
        assert_eq!(health["named"][3]["named_seconds"], 86_400);
        assert_eq!(health["unnamed"], serde_json::json!({"devices": 2, "silent": 1}));
    }

    #[test]
    fn fault_detail_publication_tracks_the_newest_readable_detail_across_restart() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_records(id INTEGER PRIMARY KEY, device TEXT, source TEXT, record BLOB, stored REAL);
             CREATE TABLE agent_devices(device TEXT, last_seen REAL);
             INSERT INTO agent_devices VALUES ('sensor-a', 100);",
        )
        .unwrap();
        let names = BTreeMap::from([(
            "sensor-a".into(),
            DeviceName { agent_id: "001".into(), name: "host-a".into(), protected: false, address: None, role: None, held: None },
        )]);
        let new_watch = || Watch::new(&names, BTreeMap::new(), 180, Path::new("."));
        let store = |record: Vec<u8>, stored: f64| {
            conn.execute("INSERT INTO agent_records(device,source,record,stored) VALUES('sensor-a','health',?1,?2)", params![record, stored])
                .unwrap();
        };
        let row = |watch: &Watch| watch.health(&conn, 900.0)["named"][0]["health"].clone();
        let mut watch = new_watch();
        store(
            with_detail(
                &[
                    ("latched_count", Value::from(1)),
                    ("latches", Value::Array(vec![entry(Value::from("uplink_incomplete"), Value::from(3_000))])),
                ],
                true,
            ),
            100.0,
        );
        watch.poll_inner(&conn).unwrap();
        let good = row(&watch);
        assert_eq!(good["fault_detail"]["detail_current"], true);
        assert_eq!(good["fault_detail"]["newest"][4], 3_000);
        assert_eq!(good["fault_kinds"][0][2], 3_800);

        // A repeat with the same last_ms can be ACKed before the next short report. Its
        // latch detail carries the same count and timestamp, and no per-kind occurrence.
        drop(watch);
        store(with_detail(&[("latched_count", Value::from(1)), ("fault_recovered", Value::Bool(true))], false), 850.0);
        let mut watch = new_watch();
        watch.poll_inner(&conn).unwrap();
        let short = row(&watch);
        assert_eq!(short["age_seconds"], 50);
        assert_eq!(short["fault_recovered"], true);
        assert_eq!(short["fault_detail"], good["fault_detail"]);

        store(with_detail(&[("latched_count", Value::from("bad"))], false), 870.0);
        watch.poll_inner(&conn).unwrap();
        let stale = row(&watch);
        let mut expected = good["fault_detail"].clone();
        expected["detail_current"] = false.into();
        assert_eq!(stale["fault_detail"], expected);
        assert_eq!(stale["age_seconds"], 30);

        store(
            with_detail(
                &[
                    ("latched_count", Value::from(1)),
                    ("latches", Value::Array(vec![Value::Array(vec![
                        Value::from("uplink_incomplete"),
                        Value::from(1_000),
                        Value::from(5_000),
                        Value::from(4),
                        Value::from(10),
                    ])])),
                ],
                true,
            ),
            880.0,
        );
        watch.poll_inner(&conn).unwrap();
        let repeated = row(&watch);
        assert_eq!(repeated["fault_detail"]["detail_current"], true);
        assert_eq!(repeated["fault_detail"]["last_ms"], good["fault_detail"]["last_ms"]);
        assert_eq!(repeated["fault_detail"]["newest"][3], 4);

        store(b"{}".to_vec(), 885.0);
        watch.poll_inner(&conn).unwrap();
        let unreadable = row(&watch);
        let mut expected = repeated.clone();
        expected["fault_detail"]["detail_current"] = false.into();
        assert_eq!(unreadable, expected);

        store(
            with_detail(
                &[
                    ("fault_latched", Value::Bool(false)),
                    ("latched_count", Value::from(0)),
                    ("latch_last_ms", Value::Null),
                    ("latches", Value::Array(vec![])),
                ],
                true,
            ),
            890.0,
        );
        watch.poll_inner(&conn).unwrap();
        let clear = row(&watch);
        assert_eq!(clear["fault_latched"], false);
        assert_eq!(clear["fault_detail"]["detail_current"], true);
        assert_eq!(clear["fault_detail"]["latched"], 0);
        assert!(clear["fault_detail"]["newest"].is_null());
        assert!(clear.get("fault_kinds").is_none());

        store(health(Value::Object(spud_proto::map_of([("fault_latched", Value::Bool(false))]))), 900.0);
        watch.poll_inner(&conn).unwrap();
        assert_eq!(row(&watch)["fault_detail"], serde_json::Value::Null);
    }

    #[test]
    fn fault_detail_publication_keeps_the_existing_size_limit_and_members() {
        let size = |health: &serde_json::Value| serde_json::to_vec(health).unwrap().len();
        let limit = crate::live::HEALTH_LIMIT_BYTES;
        let mut old = serde_json::json!({
            "agent_devices": {"named": [{"health": {"fault_detail": {"latched": 1}}}]},
            "padding": "",
        });
        old["padding"] = "x".repeat(limit - size(&old)).into();
        let mut with_flag = old.clone();
        with_flag["agent_devices"]["named"][0]["health"]["fault_detail"]["detail_current"] = false.into();
        assert_eq!(size(&old), limit);
        assert_eq!(size(&with_flag), limit + 23);
        crate::live::shorten_health(&mut with_flag, limit);
        assert_eq!(with_flag, old);
    }

    /// Added 2026-11-28: `latch_recovered` and `fim_loss_causes` of a rich record are read
    /// leniently (a value of another shape is "not said", never a malformed record), reduced for
    /// display and bounded; `fault_kinds` carries the recovered flag per kind, `null` when the
    /// sensor does not say.
    #[test]
    fn recovery_by_kind_and_loss_causes_are_read_leniently_and_shown_bounded() {
        let object = |text: &str| spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
        let rich = with_detail(
            &[
                ("latches", Value::Array(vec![entry(Value::from("fim_loss"), Value::from(20)), entry(Value::from("uplink_incomplete"), Value::from(5))])),
                ("latch_recovered", object(r#"{"fim_loss":true,"uplink_incomplete":"no","x-made-up":false,"y-made-up":true}"#)),
                ("fim_loss_causes", object(r#"{"dir_entry_bound":3,"root bound<b>":2,"a":1,"b":1,"c":1,"d":1,"e":1}"#)),
                ("fim_loss_roots", object(r#"{"dir_entry_bound":"root-ssh","a":"x-0123456789abcdef0123456789","b":7}"#)),
                ("fault_recovered", Value::Bool(false)),
            ],
            true,
        );
        let parsed = parse_health(&rich).unwrap();
        assert!(matches!(parsed.detail, Detail::Read(_)), "{:?}", parsed.detail);
        assert_eq!(parsed.fault_recovered, Some(false));
        let recovered = parsed.latch_recovered.clone().unwrap();
        assert_eq!((recovered.get("fim_loss"), recovered.get("uplink_incomplete"), recovered.get("other")), (Some(&true), None, Some(&false)));
        let roots = parsed.fim_loss_roots.clone().unwrap();
        assert_eq!(roots.get("dir_entry_bound").map(String::as_str), Some("root-ssh"));
        assert_eq!(roots.get("a").map(String::as_str), Some("x-0123456789abcdef012345"), "reduced to 24 characters");
        assert!(!roots.contains_key("b"), "not a string: not read");
        let causes = parsed.fim_loss_causes.clone().unwrap();
        assert_eq!(causes.len(), MAX_FIM_LOSS_CAUSES);
        assert_eq!(causes[0], ("dir_entry_bound".to_owned(), 3));
        assert_eq!(causes[1], ("root?bound?b?".to_owned(), 2));
        // Other shapes: not said, and the record is read as before.
        for (latch, causes) in [("[true]", r#"{"a":"many"}"#), ("true", "[1]")] {
            let odd = with_detail(
                &[("latch_recovered", object(latch)), ("fim_loss_causes", object(causes)), ("fim_loss_roots", object(latch)), ("fault_recovered", Value::from(1))],
                true,
            );
            let parsed = parse_health(&odd).unwrap();
            assert_eq!((parsed.latch_recovered, parsed.fim_loss_causes, parsed.fim_loss_roots, parsed.fault_recovered), (None, None, None, None));
            assert!(matches!(parsed.detail, Detail::Read(_)));
        }
        // Short records carry neither.
        let short = parse_health(&with_detail(&[("latch_recovered", object(r#"{"fim_loss":true}"#))], false)).unwrap();
        assert_eq!(short.latch_recovered, None);
        // Shown per kind, the most recently seen first, with the flag or null.
        let latches = vec![
            LatchEntry { code: "fim_loss", first_ms: 1, last_ms: 2, seen: 3, mark: 20 },
            LatchEntry { code: "uplink_incomplete", first_ms: 1, last_ms: 2, seen: 4, mark: 5 },
        ];
        let report = Report {
            fault_latched: true,
            lists: Some((latches, Vec::new(), 100.0)),
            latch_recovered: Some(recovered),
            ..Report::default()
        };
        let kinds = fault_kinds(&report, &|at: f64| (160.0 - at) as u64).unwrap();
        assert_eq!(kinds, serde_json::json!([["uplink_incomplete", 4, 65, null], ["fim_loss", 3, 80, true]]));
        assert_eq!(fault_kinds(&Report { fault_latched: false, ..report }, &|_| 0), None, "not latched now: none");
    }

    #[test]
    fn displayed_text_is_bounded_and_plain() {
        assert_eq!(display_token("journal", 32), "journal");
        assert_eq!(display_token("", 32), "?");
        assert_eq!(display_token(&"a".repeat(100), 32).len(), 32);
        assert_eq!(display_token("a b\u{0}é", 32), "a?b??");
        assert_eq!(display_name("host1", 48), "host1");
        assert_eq!(display_name("hôst 1 (lab)", 48), "hôst 1 (lab)");
        assert_eq!(display_name("<script>\u{200f}", 48), "?script??");
        assert_eq!(display_name("   ", 48), "?");
        assert_eq!(display_name(&"é".repeat(100), 48).chars().count(), 48);
    }

    #[test]
    fn the_setting_has_a_floor_a_ceiling_and_a_default() {
        validate_silent_after(None).unwrap();
        validate_silent_after(Some(MIN_SILENT_AFTER_SECONDS)).unwrap();
        validate_silent_after(Some(MAX_SILENT_AFTER_SECONDS)).unwrap();
        for bad in [0, 60, MIN_SILENT_AFTER_SECONDS - 1, MAX_SILENT_AFTER_SECONDS + 1] {
            assert_eq!(validate_silent_after(Some(bad)).unwrap_err().code(), "feed_agents_silent_after");
        }
    }

    /// Task C3: the sensor's watch holes and root reader state are read by their known names
    /// (others are `other`); only holes that are a real lack of coverage are shown.
    #[test]
    fn watch_holes_and_the_root_reader_are_read_by_name() {
        let holes: Value = spud_proto::strict::parse(
            br#"{"absent":1,"covered_by_reader":2,"failed":3,"reader_stale":1,"new_reason":4}"#,
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        let read = fim_holes(Some(&holes)).unwrap();
        assert_eq!(read, BTreeMap::from([("absent", 1), ("covered_by_reader", 2), ("failed", 3), ("other", 4), ("reader_stale", 1)]));
        let reader: Value = spud_proto::strict::parse(br#"{"state":"stale","age_s":900}"#, &spud_proto::strict::Limits::EVENT).unwrap();
        assert_eq!(fim_reader(Some(&reader)), Some("stale"));
        let odd: Value = spud_proto::strict::parse(br#"{"state":"sideways"}"#, &spud_proto::strict::Limits::EVENT).unwrap();
        assert_eq!(fim_reader(Some(&odd)), Some("other"));
        let report = Report { fim_holes: Some(read), ..Report::default() };
        assert_eq!(lack_of_coverage(&report).unwrap(), serde_json::json!({"failed": 3, "other": 4, "reader_stale": 1}));
        let covered = Report { fim_holes: Some(BTreeMap::from([("absent", 1), ("covered_by_reader", 2)])), ..Report::default() };
        assert_eq!(lack_of_coverage(&covered), None, "not a lack of coverage");
        assert!(LATCH_CODES.contains(&"fim_reader"));
        assert_eq!(status_words(JOURNAL_SOURCE_SILENT), Some("the system journal was written but this source read nothing for 30 minutes"));
    }

    /// The named holes (spud-agent 2026-11-27): read by root id, the folder reduced, an entry of
    /// an unknown shape or a reason that is no lack counted in `rest`, never shown; a list of
    /// another shape is not read at all (the counts are shown as before).
    #[test]
    fn named_holes_are_read_by_root_id() {
        let parse = |s: &str| spud_proto::strict::parse(s.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
        let list = parse(
            r#"[["root-ssh",null,"reader_missing"],["cron-spool","crontabs/<b>","failed",true],
                ["bad id!",null,"failed"],["pam-d",null,"absent"],["sudoers-d",null,"sideways"],["x-0123456789abcdef",null,"capacity"]]"#,
        );
        let read = hole_list(Some(&list), Some(&Value::from(2u64))).unwrap();
        assert_eq!(
            read.holes,
            vec![
                ("root-ssh".to_owned(), None, "reader_missing"),
                ("cron-spool".to_owned(), Some("crontabs/?b?".to_owned()), "failed"),
                ("x-0123456789abcdef".to_owned(), None, "capacity"),
            ]
        );
        assert_eq!(read.rest, 5, "two the sensor did not name and three that are not shown");
        assert_eq!(hole_list(Some(&parse(r#"{"root-ssh":1}"#)), None), None);
        assert_eq!(hole_list(Some(&list), Some(&Value::from("many"))), None);
        assert_eq!(hole_list(None, None), None);
        assert_eq!(root_words("root-ssh"), "root's SSH keys");
        assert_eq!(root_words("user3-ssh"), "an account's own SSH keys");
        assert_eq!(root_words("user123-ssh"), "a watched place this build does not name");
        assert_eq!(root_words("x-0123456789abcdef"), "an extra folder the sensor's settings add");
        assert_eq!(root_words("Ignore the rules"), "a watched place this build does not name");
    }
}
