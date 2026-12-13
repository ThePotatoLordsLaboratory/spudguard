//! Bounded native journal reader helper.
//!
//! The reader never links `libsystemd` and never runs a shell. It starts
//! `journalctl` as a **separate helper process** with a fixed absolute path, a
//! fixed argv, an empty environment and no stdin, and reads its stdout through
//! a dedicated thread into a small bounded channel. Backpressure therefore
//! reaches `journalctl` itself (full channel → full pipe → blocked writer).
//!
//! Trust model
//! - Selection is by identity fields journald itself attaches (`_COMM`,
//!   `_EXE`, `_UID`, `_SYSTEMD_UNIT`); a record's `SYSLOG_IDENTIFIER` and any
//!   `MESSAGE` text are the sender's *claims*. A record whose trusted fields do
//!   not fit the profile of its claimed identifier is still retained, but is
//!   marked `unverified_claim` with the failing field (never promoted).
//!   The sshd profile admits any user id, because a real sshd also logs from
//!   the logged-in user's own process; an sshd line whose text states an
//!   authentication result ([`sshd_auth_result`]) is verified only from user
//!   id 0, so an account's own `sshd` cannot have such lines verified.
//! - The allowlist is applied in this process, not as journalctl matches.
//!   The helper is given neither `--system` nor `--user`, so journalctl opens
//!   every retained journal file the account may read: the system journal and
//!   each user's `user-<uid>.journal` (all boots, including rotated archives),
//!   so a cursor still resolves after rotation. User journals matter: journald
//!   stores a record from a sender with a uid of 1000 or more (a person's
//!   `sudo`, `su` and PAM session lines) in that user's file, which `--system`
//!   leaves out ([`JournalScope`]). Passing one match per identifier faults
//!   each archive's data hash into the unit's memory charge (tens of MB,
//!   file-backed, not reclaimable while the lookup is running). Non-matching
//!   records advance the cursor and are not admitted. Health reports this as
//!   `journal_scope=all` and `journal_prefilter=agent`.
//! - Of those files, journalctl is named (`--file=`) only the ones that can
//!   hold a record after the start point: the active files, and archives whose
//!   header does not prove every entry is before the durable cursor
//!   ([`crate::journal_files`], [`HelperConfig::files`]). Each open file is
//!   mapped, and on large journals those pages were most of the helper's
//!   memory. The selection is exact for a cursor start (journald's own merge
//!   order): the same records arrive. While such a helper runs the active files
//!   are re-listed every second and a rotation or a new user file restarts it
//!   from the durable cursor (`journal_files_changed`). Anything unrecognised,
//!   a narrowed continuity probe that does not find the cursor, or a narrowed
//!   helper that exits before delivering falls back to journalctl's own scan of
//!   every file (`journal_files_wide`, `journal_probe_widened`,
//!   `journal_files_fallback`).
//! - A cursor start far behind reads one stretch at a time
//!   ([`crate::journal_files::Window`], `journal_files_windowed`): when every
//!   kept file has the cursor's sequence-number id, journalctl is named only
//!   the files up to the next archive tail, and the helper restarts from the
//!   durable cursor at that tail or at the first record past it
//!   (`journal_window_ends`). journalctl seeks into every file it is given, so
//!   a week-old cursor otherwise started it above its memory bound. A window
//!   that delivers nothing, or stays empty for [`HelperConfig::probe_timeout_ms`],
//!   is followed by one start over the whole list.
//! - Cursors are journald's own and global across files of one journal
//!   service: the sequence number id and number order records of the system
//!   and user files alike (realtime decides between different sequence ids).
//!   A cursor saved by a `--system` build therefore names a record that the
//!   wider scope still contains: the continuity probe finds it, and the helper
//!   resumes strictly after it in the merged order. User-journal records newer
//!   than that cursor (never read before) arrive once; older ones are before
//!   the cursor and are not replayed. No cursor migration is needed.
//! - `MESSAGE` is not requested from journalctl unless `classify_message` or
//!   `message_text` is explicitly enabled. With `classify_message` alone only a
//!   closed enum class derived from a fixed anchored prefix leaves this module
//!   (advisory, never identity). With `message_text` naming a profile, the
//!   bounded text itself (and `_HOSTNAME`) also leaves, for records of that
//!   profile whose identity is verified and for no others. A verified record of
//!   a named profile whose `MESSAGE` arrived as no text at all (journalctl
//!   prints null for a field above its size limit, or the field is malformed)
//!   carries `SPUD_MESSAGE_OMITTED = "unavailable"` instead, so the wanted text
//!   is reported as missing rather than looking as if it were never wanted.
//!
//! Cursor and gaps
//! - The authoritative cursor is the durable `journal_state` row written by the
//!   supervisor *after* admission. Before every helper start this module
//!   rewrites the helper's `--cursor-file` from that cursor, so whatever
//!   journalctl writes back to the file is ignored (it can be ahead of what was
//!   admitted).
//! - journalctl silently resumes from the *nearest* entry when the exact
//!   cursor entry was vacuumed. Every start from a durable cursor therefore runs a one-record continuity probe
//!   (`--cursor=<c>`, inclusive); a different first cursor, or none, is a gap.
//!   After a gap the reader does not re-read everything retained: it resumes
//!   from the time of the last delivered record (the durable cursor's `t=`
//!   field) less [`HelperConfig::catch_up_overlap_ms`], never earlier than
//!   [`HelperConfig::max_lookback_ms`] before now (`--since=@<seconds>`).
//!   Records inside the overlap can be delivered a second time. With no known
//!   time the configured first-start mode applies ([`Initial`]). Each start is
//!   reported as a [`Resume`] (mode and first second); the gap record keeps it.
//!
//! Resource bounds (see [`HelperConfig`]): 64 KiB line buffer, per-call event,
//! scan and byte budgets, a 50 records/s live token bucket, lifetime recycling
//! of the helper (journalctl's mapped-journal RSS grows with its life), a
//! restart once the helper's own VmRSS reaches [`HelperConfig::recycle_rss_bytes`]
//! (journalctl keeps every journal page it read mapped, so a catch-up grows it
//! by the size of the journal it reads; the restart resumes from the durable
//! cursor and repeats nothing), the same restart once the sensor's own VmRSS
//! plus the helper's reaches [`HelperConfig::recycle_combined_bytes`] (the
//! budget is the sum, and the sensor grows while it delivers), and exponential
//! restart backoff.

use crate::{
    clock::Clock,
    error::{AgentError, reject},
    event::BytesField,
    journal::{JournalGap, NativeBatch, NativeItem, NativeJournalReader, NativeRead, Resume, ResumeMode},
};
use spud_proto::{Map, Value};
use std::{
    ffi::OsString,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, ChildStderr, ChildStdout, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, sync_channel},
    },
    thread::JoinHandle,
    time::Duration,
};

/// Incremental parser buffer / maximum accepted journalctl line.
pub const MAX_JOURNAL_LINE: usize = 64 * 1024;
/// Events per batch (the spool admits at most 64 per transaction).
pub const MAX_BATCH_EVENTS: usize = 64;
/// Normalized records buffered between the reader thread and the supervisor
/// (≤ ~300 KiB worst case); beyond this the pipe, and journalctl, block.
const CHANNEL_CAP: usize = 256;
/// Growth of the helper's resident memory since its first delivery that, with
/// [`HelperConfig::recycle_rss_bytes`] reached, restarts it. A helper that
/// starts above the bound (its program and the active files alone) is not
/// restarted over and over for that.
pub const RSS_GROWTH: u64 = 2_000_000;
/// Growth of the helper's resident memory since its first delivery that, with
/// [`HelperConfig::recycle_combined_bytes`] reached by sensor plus helper,
/// restarts it. Smaller than [`RSS_GROWTH`], so the sensor's own growth (an
/// uplink session) lowers the helper's share; not zero, so a start that is
/// already over the combined bound is not restarted after every batch.
pub const COMBINED_GROWTH: u64 = 500_000;
/// Least time between two readings of the helper's resident memory.
const RSS_CHECK_MS: i64 = 200;

/// Fixed identifier allowlist (journalctl prefilter and claim check).
pub const IDENTIFIERS: [&str; 21] = [
    "sshd",
    "sshd-session",
    "sudo",
    "su",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "groupdel",
    "groupmod",
    "gpasswd",
    "chpasswd",
    "passwd",
    "chage",
    "CRON",
    "CROND",
    "systemd-logind",
    "pkexec",
    "polkitd",
    "login",
    "unix_chkpwd",
];
/// Profile labels that may appear in `selector.profile`.
pub const PROFILE_NAMES: [&str; 10] =
    ["sshd", "sudo", "su", "account", "passwd", "cron", "logind", "polkit", "pkexec", "login_chkpwd"];
/// Closed set of advisory message classes (default off).
pub const MESSAGE_CLASSES: [&str; 8] = [
    "ssh_auth_failure",
    "ssh_auth_success",
    "ssh_invalid_user",
    "pam_auth_failure",
    "su_failure",
    "su_success",
    "account_added",
    "account_removed",
];
/// Escaped-length budget of the carried `MESSAGE` text. Together with the
/// longest other fields of a journal event this stays well under
/// [`crate::event::MAX_EVENT_BYTES`]; journalctl itself encodes larger fields as
/// null unless `--all` is passed (it is not), so nothing longer arrives anyway.
pub const MESSAGE_TEXT_BUDGET: usize = 4096;
/// The one value of the `SPUD_MESSAGE_OMITTED` marker: the record was verified
/// for a named profile, but journalctl delivered no message text for it (a null
/// for an oversized field, or a malformed field).
pub const MESSAGE_OMITTED: &str = "unavailable";
/// Longest accepted host name.
pub const HOSTNAME_MAX: usize = 64;
/// Most bytes accepted from a binary-coded (array) `MESSAGE`.
const MESSAGE_RAW_MAX: usize = 16 * 1024;
const OUTPUT_FIELDS: &str =
    "SYSLOG_IDENTIFIER,_COMM,_EXE,_UID,_GID,_PID,_SYSTEMD_UNIT,_TRANSPORT,_AUDIT_LOGINUID,_AUDIT_SESSION,_BOOT_ID";
const EXE_DIRS: [&str; 7] = ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/libexec/", "/lib/"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum UidRule {
    Root,
    Any,
}
struct Profile {
    name: &'static str,
    idents: &'static [&'static str],
    comms: &'static [&'static str],
    uid: UidRule,
    /// Unit-name prefixes; empty means the unit is not constrained.
    units: &'static [&'static str],
}
const PROFILES: [Profile; 11] = [
    Profile {
        name: "sshd",
        idents: &["sshd", "sshd-session"],
        comms: &["sshd", "sshd-session"],
        uid: UidRule::Any,
        units: &["ssh.service", "sshd.service", "ssh@", "sshd@", "session-"],
    },
    // sudo, su, passwd and pkexec are set-user-id programs. The journal records the user who ran
    // them (the real user id), not root, so requiring root here refused every sudo line a person
    // or a service account produced: on the first busy real host all 1,478 sudo lines of an hour
    // carried the invoking account's id and none carried 0. What cannot be forged by that user is
    // which program wrote the line: the journal reads `_COMM` and `_EXE` for the sending process
    // itself, and both must still match, with the executable in a system directory.
    Profile { name: "sudo", idents: &["sudo"], comms: &["sudo"], uid: UidRule::Any, units: &[] },
    Profile { name: "su", idents: &["su"], comms: &["su"], uid: UidRule::Any, units: &[] },
    Profile {
        name: "account",
        idents: &["useradd", "usermod", "userdel", "groupadd", "groupdel", "groupmod", "gpasswd", "chpasswd"],
        comms: &["useradd", "usermod", "userdel", "groupadd", "groupdel", "groupmod", "gpasswd", "chpasswd"],
        uid: UidRule::Root,
        units: &[],
    },
    Profile {
        name: "passwd",
        idents: &["passwd", "chage"],
        comms: &["passwd", "chage"],
        uid: UidRule::Any,
        units: &[],
    },
    Profile {
        name: "cron",
        idents: &["CRON", "CROND"],
        comms: &["cron", "crond"],
        uid: UidRule::Root,
        units: &["cron.service", "crond.service"],
    },
    Profile {
        name: "logind",
        idents: &["systemd-logind"],
        comms: &["systemd-logind"],
        uid: UidRule::Root,
        units: &["systemd-logind.service"],
    },
    Profile {
        name: "polkit",
        idents: &["polkitd"],
        comms: &["polkitd"],
        uid: UidRule::Any,
        units: &["polkit.service", "polkitd.service"],
    },
    Profile { name: "pkexec", idents: &["pkexec"], comms: &["pkexec"], uid: UidRule::Any, units: &[] },
    Profile { name: "login_chkpwd", idents: &["login"], comms: &["login"], uid: UidRule::Root, units: &[] },
    Profile { name: "login_chkpwd", idents: &["unix_chkpwd"], comms: &["unix_chkpwd"], uid: UidRule::Any, units: &[] },
];

/// Result of checking a record's trusted fields against its claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub verified: bool,
    pub reason: &'static str,
    pub profile: &'static str,
}

/// Classify by trusted fields. `None` means the record matches neither a
/// trusted profile nor an allowlisted claim and is filtered out.
pub fn classify(
    comm: Option<&str>,
    exe: Option<&str>,
    unit: Option<&str>,
    uid: Option<u32>,
    ident: Option<&str>,
) -> Option<Verdict> {
    let by_comm = comm.and_then(|c| PROFILES.iter().find(|p| p.comms.contains(&c)));
    let by_ident = ident.and_then(|i| PROFILES.iter().find(|p| p.idents.contains(&i)));
    let Some(p) = by_comm else {
        let p = by_ident?;
        let reason = if comm.is_none() { "missing_trusted" } else { "comm" };
        return Some(Verdict { verified: false, reason, profile: p.name });
    };
    let fail = |reason| Some(Verdict { verified: false, reason, profile: p.name });
    let Some(exe) = exe else { return fail("missing_trusted") };
    let base = exe.rsplit('/').next().unwrap_or_default();
    if !EXE_DIRS.iter().any(|d| exe.starts_with(d)) || exe.contains("/../") || !p.comms.contains(&base) {
        return fail("exe");
    }
    match (p.uid, uid) {
        (_, None) => return fail("missing_trusted"),
        (UidRule::Root, Some(u)) if u != 0 => return fail("uid"),
        _ => {}
    }
    if !p.units.is_empty() {
        let Some(unit) = unit else { return fail("missing_trusted") };
        if !p.units.iter().any(|prefix| unit.starts_with(prefix)) {
            return fail("unit");
        }
    }
    if ident.is_some_and(|i| !p.idents.contains(&i)) {
        return fail("identifier_mismatch");
    }
    Some(Verdict { verified: true, reason: "profile_match", profile: p.name })
}

/// Whether an sshd `message` states an authentication result or a step of
/// authentication: a login accepted or refused, an unknown or disallowed user,
/// a pre-authentication event (every line sshd marks `[preauth]`), or a PAM
/// line. These are the sshd lines the manager's decoder takes a login outcome,
/// a user name tried, or a source address from, apart from the disconnect lines
/// a real sshd also writes from the logged-in user's own process.
///
/// The privileged sshd process (user id 0) writes every one of these lines,
/// whether its unit is the ssh service or a login session scope. An ordinary
/// account can start its own `sshd` inside its session scope, so for the sshd
/// profile such a line is verified only from user id 0 (see [`parse_line_with`]).
pub fn sshd_auth_result(message: &str) -> bool {
    const PREFIXES: [&str; 10] = [
        "Accepted ",
        "Failed ",
        "Invalid user ",
        "error: maximum authentication attempts exceeded for ",
        "PAM ",
        "pam_unix(",
        "Timeout before authentication for ",
        "Did not receive identification string from ",
        "Unable to negotiate with ",
        "banner exchange: Connection from ",
    ];
    // Disconnect lines that name the user being tried are pre-authentication;
    // after authentication sshd says `user <name>` instead.
    const PEER_PREFIXES: [&str; 3] = ["Disconnected from ", "Connection closed by ", "Connection reset by "];
    let m = message;
    if m.ends_with(" [preauth]") || PREFIXES.iter().any(|p| m.starts_with(p)) {
        return true;
    }
    if m.strip_prefix("User ").is_some_and(|rest| rest.contains(" not allowed because ")) {
        return true;
    }
    PEER_PREFIXES
        .iter()
        .filter_map(|p| m.strip_prefix(p))
        .any(|rest| rest.starts_with("authenticating user ") || rest.starts_with("invalid user "))
}

/// Advisory class from a fixed, anchored prefix. Only used when explicitly
/// enabled; the sender controls these bytes, so the result is never identity.
pub fn message_class(profile: &str, message: &str) -> Option<&'static str> {
    let m = message;
    match profile {
        "sshd" => {
            if m.starts_with("Failed password for invalid user ") || m.starts_with("Invalid user ") {
                Some("ssh_invalid_user")
            } else if m.starts_with("Failed password for ") || m.starts_with("Failed publickey for ") {
                Some("ssh_auth_failure")
            } else if m.starts_with("Accepted password for ")
                || m.starts_with("Accepted publickey for ")
                || m.starts_with("Accepted keyboard-interactive")
            {
                Some("ssh_auth_success")
            } else {
                None
            }
        }
        "su" => {
            if m.starts_with("FAILED SU ") || m.starts_with("pam_unix(su") && m.contains("authentication failure") {
                Some("su_failure")
            } else if m.starts_with("(to ") || m.starts_with("Successful su for ") {
                Some("su_success")
            } else {
                None
            }
        }
        "sudo" | "login_chkpwd" | "passwd" => {
            if m.starts_with("pam_unix(") && m.contains("authentication failure") {
                Some("pam_auth_failure")
            } else {
                None
            }
        }
        "account" => {
            if m.starts_with("new user: ") || m.starts_with("new group: ") {
                Some("account_added")
            } else if m.starts_with("delete user ") || m.starts_with("removed group ") {
                Some("account_removed")
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Where a first start with no durable cursor begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Initial {
    /// Observe from now (`--lines=0`). Nothing earlier is claimed.
    Now,
    /// Replay retained history through the catch-up budgets.
    Retained,
}

/// Which journal files the helper reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalScope {
    /// Every journal file the account may read: system and users' own files
    /// (no scope flag; journalctl's default). The production scope.
    All,
    /// System journal files only (`--system`): the scope of earlier builds,
    /// which leaves out lines journald files under a person's user id.
    System,
}

impl JournalScope {
    /// The name health reports as `journal_scope`.
    pub fn as_str(self) -> &'static str {
        match self {
            JournalScope::All => "all",
            JournalScope::System => "system",
        }
    }
}

/// The scope [`HelperConfig::production`] uses (and health reports).
pub const PRODUCTION_SCOPE: JournalScope = JournalScope::All;

#[derive(Clone, Debug)]
pub struct HelperConfig {
    /// Absolute path of journalctl.
    pub journalctl: PathBuf,
    /// Journal files read; see [`JournalScope`].
    pub scope: JournalScope,
    /// Private directory for the helper's cursor files.
    pub cursor_dir: PathBuf,
    pub classify_message: bool,
    /// Profiles (names from [`PROFILE_NAMES`]) whose verified records also
    /// carry the bounded message text and host name. Empty (the default) means
    /// no text leaves this module and journalctl is not asked for it.
    pub message_text: Vec<&'static str>,
    /// Product sign-in selectors ([`crate::product_login`]); `None` (the default) adds
    /// nothing. With them, journalctl is asked for `MESSAGE` (read here only, never carried).
    pub logins: Option<Arc<crate::product_login::LoginMatcher>>,
    pub initial: Initial,
    /// Records scanned (kept + filtered) per call.
    pub max_scan_records: usize,
    /// Bytes scanned per call (the supervisor's own limit also applies).
    pub max_bytes: usize,
    pub live_records_per_sec: u32,
    pub live_burst: u32,
    /// Records newer than this are "live" and rate limited; older are catch-up.
    pub live_window_ms: i64,
    /// Recycle the helper after this many streamed bytes / this lifetime.
    pub recycle_bytes: u64,
    pub recycle_ms: i64,
    /// Restart the helper once its resident memory (VmRSS) reaches this many
    /// bytes and has grown by [`RSS_GROWTH`] since its first delivery; 0 turns
    /// it off. journalctl keeps the journal pages it read mapped, so a long
    /// catch-up otherwise grows it by the size of the journal read.
    pub recycle_rss_bytes: u64,
    /// Restart the helper once the sensor's own VmRSS plus the helper's reaches
    /// this many bytes and the helper has grown by [`COMBINED_GROWTH`] since its
    /// first delivery; 0 turns it off. The budget is the sum of both, and the
    /// sensor grows while it delivers (13.1 to 14.8 MB measured),
    /// so a helper bound alone leaves the sum to chance.
    pub recycle_combined_bytes: u64,
    /// Longest a call waits for the first record of an idle helper.
    pub first_wait_ms: u64,
    pub probe_timeout_ms: u64,
    pub min_backoff_ms: i64,
    pub max_backoff_ms: i64,
    /// After a lost cursor: how far before the last delivered record the reader
    /// resumes (those records can arrive twice).
    pub catch_up_overlap_ms: i64,
    /// After a lost cursor: the earliest point, before now, the reader resumes from.
    pub max_lookback_ms: i64,
    /// Name to journalctl only the journal files that can hold a record after
    /// the start point ([`crate::journal_files`]); `None` lets journalctl open
    /// every file. Applies to [`JournalScope::All`] only.
    pub files: Option<crate::journal_files::FileSelection>,
}

impl HelperConfig {
    /// Production defaults: fixed `/usr/bin/journalctl`, start from now,
    /// 256 records / 256 KiB per call, 50 records/s live.
    pub fn production(cursor_dir: PathBuf) -> Self {
        Self {
            journalctl: PathBuf::from("/usr/bin/journalctl"),
            scope: PRODUCTION_SCOPE,
            cursor_dir,
            classify_message: false,
            message_text: Vec::new(),
            logins: None,
            initial: Initial::Now,
            max_scan_records: 256,
            max_bytes: 256 * 1024,
            live_records_per_sec: 50,
            live_burst: 50,
            live_window_ms: 5000,
            recycle_bytes: 4 * 1024 * 1024,
            recycle_ms: 10 * 60 * 1000,
            // A catch-up through one archive and the active files grew journalctl to 45 MB
            // of mapped journal pages in 60 s. 14 MB leaves the sensor (12-13 MB) room
            // under the 32,000,000-byte budget.
            recycle_rss_bytes: 14_000_000,
            // A busy host, delivering, reached 33.4 MB (sensor 14.8, journalctl 18.6) under the 14 MB
            // helper bound. 30,000,000 leaves 2 MB under the 32,000,000-byte budget for one reading interval.
            recycle_combined_bytes: 30_000_000,
            first_wait_ms: 20,
            // 15 s, not 2 s: a cold start that opens every journal file (system and user) took
            // longer than 2 s, the probe reported the saved cursor missing, and the reader
            // re-read the whole retained journal. A slow answer here only delays a start; a false "missing" replays.
            probe_timeout_ms: 15_000,
            min_backoff_ms: 1000,
            max_backoff_ms: 60_000,
            // A lost cursor used to resume with `--lines=all`, which re-sent
            // three weeks of old lines. Now: one minute before the last delivered record, at most six hours back.
            catch_up_overlap_ms: 60_000,
            max_lookback_ms: 6 * 60 * 60 * 1000,
            // Opening every retained file cost 20.9 MB of mapped journal pages on one host.
            files: Some(crate::journal_files::FileSelection::production()),
        }
    }
    pub(crate) fn validate(&self) -> Result<(), AgentError> {
        crate::fsutil::components(&self.journalctl).map_err(|_| reject("journal_helper_path"))?;
        crate::fsutil::components(&self.cursor_dir).map_err(|_| reject("journal_helper_path"))?;
        if !(1..=1024).contains(&self.max_scan_records)
            || !(MAX_JOURNAL_LINE + 1..=1024 * 1024).contains(&self.max_bytes)
            || !(1..=1000).contains(&self.live_records_per_sec)
            || !(1..=1000).contains(&self.live_burst)
            || self.live_window_ms < 0
            || self.min_backoff_ms < 1
            || self.max_backoff_ms < self.min_backoff_ms
            || !(1..=30 * 24 * 60 * 60 * 1000).contains(&self.max_lookback_ms)
            || !(0..=self.max_lookback_ms).contains(&self.catch_up_overlap_ms)
            || (self.recycle_rss_bytes != 0 && self.recycle_rss_bytes < 4_000_000)
            || (self.recycle_combined_bytes != 0 && self.recycle_combined_bytes < 8_000_000)
            || self.message_text.iter().any(|n| !PROFILE_NAMES.contains(n))
            || self.files.as_ref().is_some_and(|f| {
                !(1..=60_000).contains(&f.rescan_ms)
                    || f.roots.iter().chain(std::iter::once(&f.machine_id)).any(|p| crate::fsutil::components(p).is_err())
            })
        {
            return Err(reject("journal_helper_config"));
        }
        Ok(())
    }
}

/// The static profile name for a configured text profile, if it is one.
pub fn profile_name(name: &str) -> Option<&'static str> {
    PROFILE_NAMES.iter().copied().find(|n| *n == name)
}

/// What the parser may let out beyond the identity header.
#[derive(Clone, Debug, Default)]
pub(crate) struct ParseOptions {
    pub(crate) classify_message: bool,
    pub(crate) message_text: Vec<&'static str>,
    pub(crate) logins: Option<Arc<crate::product_login::LoginMatcher>>,
}

impl ParseOptions {
    pub(crate) fn of(cfg: &HelperConfig) -> Self {
        Self { classify_message: cfg.classify_message, message_text: cfg.message_text.clone(), logins: cfg.logins.clone() }
    }
}

/// The fields journalctl is asked for (`--output-fields`) under `cfg`; the
/// native reader reads exactly these. journalctl adds `__CURSOR`,
/// `__REALTIME_TIMESTAMP`, `__MONOTONIC_TIMESTAMP`, `_BOOT_ID`, `__SEQNUM` and
/// `__SEQNUM_ID` itself.
pub(crate) fn output_fields(cfg: &HelperConfig) -> Vec<&'static str> {
    let mut fields: Vec<&'static str> = OUTPUT_FIELDS.split(',').collect();
    if cfg.classify_message || !cfg.message_text.is_empty() || cfg.logins.is_some() {
        fields.push("MESSAGE");
    }
    if cfg.logins.as_ref().is_some_and(|l| l.wants_container()) {
        fields.push("CONTAINER_NAME");
    }
    if !cfg.message_text.is_empty() {
        fields.push("_HOSTNAME");
    }
    fields
}

// ---------------------------------------------------------------- parsing

pub(crate) struct Parsed {
    pub(crate) cursor: String,
    pub(crate) realtime_us: i64,
    /// Normalized record (kept) or normalized header only (filtered).
    pub(crate) bytes: Vec<u8>,
    pub(crate) keep: bool,
    pub(crate) unverified: bool,
    pub(crate) raw_len: usize,
    /// The carried message text had spans masked ([`crate::text_mask`]).
    pub(crate) masked: bool,
}
enum Msg {
    Item(Box<Parsed>),
    Oversize,
    Malformed,
    Eof,
}

pub(crate) fn cursor_ok(c: &str) -> bool {
    !c.is_empty() && c.len() <= 512 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'=' || b == b';')
}

/// The realtime (microseconds) a journald cursor names: its `t=` field, in hex.
/// `None` for a cursor that is malformed or carries no such field.
pub fn cursor_realtime_us(c: &str) -> Option<u64> {
    if !cursor_ok(c) {
        return None;
    }
    let hex = c.split(';').find_map(|f| f.strip_prefix("t="))?;
    if hex.is_empty() || hex.len() > 16 {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn str_field<'a>(doc: &'a Map, key: &str, max: usize) -> Option<&'a str> {
    doc.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= max && s.is_ascii() && !s.bytes().any(|b| b.is_ascii_control()))
}

/// Parse one journalctl JSON line into a normalized record. Everything that
/// leaves is a validated, closed-vocabulary or charset-bounded field.
#[cfg(test)]
fn parse_line(line: &[u8], classify_message: bool) -> Option<Parsed> {
    parse_line_with(line, &ParseOptions { classify_message, message_text: Vec::new(), logins: None })
}

/// The `MESSAGE` bytes of a journalctl JSON record: a string, or the array of
/// byte values journalctl uses for non-UTF-8 content. Anything else (including
/// the null journalctl prints for a field above its size limit) is no text.
fn message_bytes(doc: &Map) -> Option<Vec<u8>> {
    match doc.get("MESSAGE")? {
        Value::String(s) => Some(s.as_bytes().to_vec()),
        Value::Array(items) if items.len() <= MESSAGE_RAW_MAX => {
            items.iter().map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok())).collect()
        }
        _ => None,
    }
}

fn parse_line_with(line: &[u8], opts: &ParseOptions) -> Option<Parsed> {
    let value = spud_proto::strict::parse(line, &spud_proto::strict::Limits::EVENT).ok()?;
    parse_doc(value.as_object()?, line.len(), opts)
}

/// What the helper hands out for one line of journalctl's JSON output under
/// `cfg`: the record's cursor and its item; `None` for a line it counts as
/// malformed. For checking another reader against the helper record for record.
pub fn normalize_line(line: &[u8], cfg: &HelperConfig) -> Option<(String, NativeItem)> {
    let p = parse_line_with(line, &ParseOptions::of(cfg))?;
    Some((p.cursor, if p.keep { NativeItem::Event(p.bytes) } else { NativeItem::Skip(p.bytes) }))
}

/// [`parse_line_with`] on a record already parsed into fields (as journalctl's
/// JSON gives them); `raw_len` is the record's size for the byte budgets.
pub(crate) fn parse_doc(doc: &Map, raw_len: usize, opts: &ParseOptions) -> Option<Parsed> {
    let classify_message = opts.classify_message;
    let cursor = str_field(doc, "__CURSOR", 512).filter(|c| cursor_ok(c))?;
    let boot = str_field(doc, "_BOOT_ID", 64)?;
    let realtime =
        str_field(doc, "__REALTIME_TIMESTAMP", 20).and_then(|s| s.parse::<i64>().ok()).filter(|n| *n >= 0)?;
    let rt = realtime.to_string();
    let header = |extra: Map| -> Option<Vec<u8>> {
        let mut m = Map::from([
            ("__CURSOR".into(), Value::from(cursor)),
            ("_BOOT_ID".into(), Value::from(boot)),
            ("__REALTIME_TIMESTAMP".into(), Value::from(rt.as_str())),
        ]);
        m.extend(extra);
        spud_proto::canonical::to_vec_serialize(&Value::Object(m)).ok()
    };
    let uid = str_field(doc, "_UID", 20).and_then(|s| s.parse::<u32>().ok());
    let verdict = classify(
        str_field(doc, "_COMM", 15),
        str_field(doc, "_EXE", 256),
        str_field(doc, "_SYSTEMD_UNIT", 128),
        uid,
        str_field(doc, "SYSLOG_IDENTIFIER", 32),
    );
    // An sshd line that states an authentication result is verified only from
    // user id 0, whatever its unit: the profile admits any user id because a real
    // sshd also logs from the logged-in user's own process, but that process never
    // writes these lines. The text is read only when journalctl was asked for it;
    // without it no outcome, user or address from the message leaves this module.
    let verdict = verdict.map(|v| {
        let auth = || message_bytes(doc).is_some_and(|raw| sshd_auth_result(&String::from_utf8_lossy(&raw)));
        if v.verified && v.profile == "sshd" && uid != Some(0) && auth() {
            Verdict { verified: false, reason: "uid", profile: v.profile }
        } else {
            v
        }
    });
    let Some(v) = verdict else {
        if let Some(p) = opts.logins.as_ref().and_then(|l| product_login_record(l, doc, &header)) {
            return Some(Parsed {
                cursor: cursor.to_owned(),
                realtime_us: realtime,
                bytes: p.0,
                keep: true,
                unverified: !p.1,
                raw_len,
                masked: false,
            });
        }
        return Some(Parsed {
            cursor: cursor.to_owned(),
            realtime_us: realtime,
            bytes: header(Map::new())?,
            keep: false,
            unverified: false,
            raw_len,
            masked: false,
        });
    };
    let mut extra = Map::new();
    for key in [
        "_UID",
        "_GID",
        "_PID",
        "_COMM",
        "_EXE",
        "_SYSTEMD_UNIT",
        "_TRANSPORT",
        "_AUDIT_LOGINUID",
        "_AUDIT_SESSION",
        "SYSLOG_IDENTIFIER",
    ] {
        if let Some(s) = str_field(doc, key, 256) {
            extra.insert(key.into(), Value::from(s));
        }
    }
    extra.insert("SPUD_IDENTITY".into(), Value::from(if v.verified { "verified" } else { "unverified_claim" }));
    extra.insert("SPUD_REASON".into(), Value::from(v.reason));
    extra.insert("SPUD_PROFILE".into(), Value::from(v.profile));
    if classify_message && v.verified {
        // The only place MESSAGE is read; the text itself is dropped here.
        if let Some(class) = doc.get("MESSAGE").and_then(Value::as_str).and_then(|m| message_class(v.profile, m)) {
            extra.insert("SPUD_MESSAGE_CLASS".into(), Value::from(class));
        }
    }
    // Text leaves only for a configured profile and only when the trusted
    // fields matched that profile: an unverified claim never carries text.
    let mut masked = false;
    if v.verified && opts.message_text.contains(&v.profile) {
        match message_bytes(doc) {
            Some(raw) => {
                // Secrets written into the message are masked before it leaves.
                let (text, n) = BytesField::masked(&raw, MESSAGE_TEXT_BUDGET);
                extra.insert("MESSAGE".into(), text.to_value());
                if n > 0 {
                    masked = true;
                    extra.insert("SPUD_TEXT_MASKED".into(), Value::from(n.to_string()));
                }
                if let Some(host) = str_field(doc, "_HOSTNAME", HOSTNAME_MAX) {
                    extra.insert("_HOSTNAME".into(), Value::from(host));
                }
            }
            // journalctl prints null for a field above its size limit (and any
            // other shape is no text): say that the wanted text was not carried
            // rather than leave the record looking as if it were never wanted.
            None => {
                extra.insert("SPUD_MESSAGE_OMITTED".into(), Value::from(MESSAGE_OMITTED));
            }
        }
    }
    Some(Parsed {
        cursor: cursor.to_owned(),
        realtime_us: realtime,
        bytes: header(extra)?,
        keep: true,
        unverified: !v.verified,
        raw_len,
        masked,
    })
}

/// A record picked by a product sign-in selector whose message matched one of its
/// patterns: the normalized record (identity header, trusted fields and the typed
/// `SPUD_LOGIN` fact; never the message) and whether its identity is verified.
fn product_login_record(
    logins: &crate::product_login::LoginMatcher,
    doc: &Map,
    header: &dyn Fn(Map) -> Option<Vec<u8>>,
) -> Option<(Vec<u8>, bool)> {
    let sel = logins.select(
        str_field(doc, "_SYSTEMD_UNIT", 128),
        str_field(doc, "CONTAINER_NAME", 128),
        str_field(doc, "SYSLOG_IDENTIFIER", 32),
    )?;
    let fact = logins.extract(sel, &message_bytes(doc)?)?;
    let mut extra = Map::new();
    for key in ["_UID", "_GID", "_PID", "_COMM", "_EXE", "_SYSTEMD_UNIT", "_TRANSPORT", "_AUDIT_LOGINUID", "_AUDIT_SESSION", "SYSLOG_IDENTIFIER"] {
        if let Some(s) = str_field(doc, key, 256) {
            extra.insert(key.into(), Value::from(s));
        }
    }
    extra.insert("SPUD_IDENTITY".into(), Value::from(if sel.verified { "verified" } else { "unverified_claim" }));
    extra.insert("SPUD_REASON".into(), Value::from(sel.reason));
    extra.insert("SPUD_PROFILE".into(), Value::from(crate::product_login::PROFILE));
    extra.insert("SPUD_LOGIN".into(), Value::Object(fact));
    Some((header(extra)?, sel.verified))
}

enum LineRead {
    Line,
    Oversize,
    Eof,
}
/// Read one newline-terminated line of at most `max` bytes. Longer lines are
/// consumed and discarded without ever being buffered. A final line without a
/// newline is treated as EOF (journalctl always terminates its records).
fn read_bounded_line<R: BufRead>(r: &mut R, buf: &mut Vec<u8>, max: usize) -> std::io::Result<LineRead> {
    buf.clear();
    let mut over = false;
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            return Ok(LineRead::Eof);
        }
        let nl = avail.iter().position(|b| *b == b'\n');
        let take = nl.map_or(avail.len(), |p| p.saturating_add(1));
        if !over {
            let data = avail.get(..nl.unwrap_or(avail.len())).unwrap_or_default();
            if buf.len().saturating_add(data.len()) > max {
                over = true;
                buf.clear();
            } else {
                buf.extend_from_slice(data);
            }
        }
        r.consume(take);
        if nl.is_some() {
            return Ok(if over { LineRead::Oversize } else { LineRead::Line });
        }
    }
}

fn reader_thread(stdout: ChildStdout, tx: SyncSender<Msg>, opts: ParseOptions, streamed: Arc<AtomicU64>) {
    let mut reader = BufReader::with_capacity(16 * 1024, stdout);
    let mut buf = Vec::with_capacity(4096);
    loop {
        let msg = match read_bounded_line(&mut reader, &mut buf, MAX_JOURNAL_LINE) {
            Ok(LineRead::Line) => {
                streamed.fetch_add(buf.len() as u64 + 1, Ordering::Relaxed);
                match parse_line_with(&buf, &opts) {
                    Some(p) => Msg::Item(Box::new(p)),
                    None => Msg::Malformed,
                }
            }
            Ok(LineRead::Oversize) => Msg::Oversize,
            Ok(LineRead::Eof) | Err(_) => {
                let _ = tx.send(Msg::Eof);
                return;
            }
        };
        if tx.send(msg).is_err() {
            return;
        }
    }
}

// --------------------------------------------------------------- process

/// Raw bytes of the helper's standard error that are kept (the last ones).
const ERR_KEEP: usize = 1024;
/// Longest text [`scrub_tail`] returns.
pub const LAST_WORDS_MAX: usize = 240;
/// Most lines of the tail that are kept.
const LAST_WORDS_LINES: usize = 3;

/// Drain the helper's standard error until it closes, keeping only the last
/// [`ERR_KEEP`] bytes. The thread always reads, so the helper can never block
/// on a full pipe, and memory stays at that bound whatever is written.
fn stderr_thread(mut err: ChildStderr) -> Vec<u8> {
    let mut kept: Vec<u8> = Vec::with_capacity(ERR_KEEP + 512);
    let mut buf = [0u8; 512];
    loop {
        match err.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                kept.extend_from_slice(buf.get(..n).unwrap_or(&[]));
                if kept.len() > ERR_KEEP {
                    kept.drain(..kept.len() - ERR_KEEP);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    kept
}

/// Turn the untrusted tail of a program's standard error into a short log-safe
/// string: at most the last few non-empty lines, printable ASCII only (every
/// other byte, and `"` and `\`, becomes `?`, so the JSON form is never longer
/// than the text), at most [`LAST_WORDS_MAX`] bytes, the end kept. It is text to
/// show, never to parse or act on. Empty when the program wrote nothing.
pub fn scrub_tail(raw: &[u8]) -> String {
    let clean = |b: u8| if (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\' { char::from(b) } else { '?' };
    let lines: Vec<String> = raw
        .split(|b| matches!(b, b'\n' | b'\r'))
        .map(|l| l.iter().map(|b| clean(*b)).collect::<String>().trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    let from = lines.len().saturating_sub(LAST_WORDS_LINES);
    let joined = lines.get(from..).unwrap_or(&[]).join(" | ");
    let skip = joined.len().saturating_sub(LAST_WORDS_MAX);
    joined.get(skip..).unwrap_or("").to_owned()
}

struct Running {
    child: Child,
    rx: Receiver<Msg>,
    join: Option<JoinHandle<()>>,
    err_join: Option<JoinHandle<Vec<u8>>>,
    started_ms: i64,
    streamed: Arc<AtomicU64>,
    /// Resident bytes at the first reading after the helper delivered.
    base_rss: Option<u64>,
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Dropping the real receiver unblocks a reader stuck on a full channel.
        drop(std::mem::replace(&mut self.rx, sync_channel(1).1));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.err_join.take() {
            let _ = j.join();
        }
    }
}
impl Running {
    /// Stop the helper and return the scrubbed tail of what it wrote to standard
    /// error. Killing and reaping the child closes the pipe, so the join ends.
    fn last_words(&mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        match self.err_join.take().map(JoinHandle::join) {
            Some(Ok(raw)) => scrub_tail(&raw),
            _ => String::new(),
        }
    }
}

enum ProbeResult {
    Present,
    Gap(JournalGap),
}

pub(crate) struct Bucket {
    pub(crate) milli: u64,
    pub(crate) last_ms: i64,
}
impl Bucket {
    pub(crate) fn take(&mut self, now: i64, per_sec: u32, burst: u32) -> bool {
        let cap = u64::from(burst) * 1000;
        let elapsed = u64::try_from(now.saturating_sub(self.last_ms)).unwrap_or(0);
        self.last_ms = now;
        self.milli = self.milli.saturating_add(elapsed.saturating_mul(u64::from(per_sec))).min(cap);
        if self.milli >= 1000 {
            self.milli -= 1000;
            true
        } else {
            false
        }
    }
}

/// Where a stream with no confirmed cursor and no known time starts.
pub(crate) fn initial_start(cfg: &HelperConfig) -> Resume {
    let mode = match cfg.initial {
        Initial::Now => ResumeMode::Now,
        Initial::Retained => ResumeMode::Retained,
    };
    Resume { mode, since_s: None }
}

/// [`JournalHelper::resume_after_loss`] for any reader of `cfg`.
pub(crate) fn resume_after_loss(cfg: &HelperConfig, after: Option<&str>, now_ms: i64) -> Resume {
    let Some(last_us) = after.and_then(cursor_realtime_us) else {
        return initial_start(cfg);
    };
    let last_ms = i64::try_from(last_us / 1000).unwrap_or(i64::MAX);
    let overlap = cfg.catch_up_overlap_ms;
    let earliest = now_ms.saturating_sub(cfg.max_lookback_ms);
    let since_ms = last_ms.saturating_sub(overlap).min(now_ms.saturating_sub(overlap));
    let (mode, from_ms) = if since_ms < earliest {
        (ResumeMode::MaxLookback, earliest)
    } else {
        (ResumeMode::SinceLastDelivered, since_ms)
    };
    Resume { mode, since_s: Some(from_ms.div_euclid(1000).max(0)) }
}

/// The production [`NativeJournalReader`]: one helper process, bounded batches.
pub struct JournalHelper {
    cfg: HelperConfig,
    id: String,
    clock: Arc<dyn Clock>,
    running: Option<Running>,
    pending: Option<Msg>,
    /// Last batch handed out and not yet seen committed (bounded: one batch).
    unacked: Vec<NativeItem>,
    last_delivered: Option<String>,
    prev_committed: Option<String>,
    /// Durable cursor that produced a gap; while it is still the durable
    /// cursor the reader streams from `boundary_from`.
    boundary_after: Option<Option<String>>,
    /// Where the stream after that gap starts (set with `boundary_after`).
    boundary_from: Option<Resume>,
    /// How the current helper started; taken by the next batch.
    started: Option<Resume>,
    /// The next start, for a helper replaced before any cursor was saved
    /// ([`ResumeMode::SinceRecycle`]); cleared by that start.
    recycle_from: Option<Resume>,
    bucket: Bucket,
    failures: u32,
    next_start_ms: i64,
    carry: Vec<(&'static str, u64)>,
    /// Records handed out since the current helper process started.
    life_items: u64,
    /// Active journal files when the running helper was given an explicit
    /// file list; `None` while journalctl scans the directories itself.
    fingerprint: Option<crate::journal_files::Fingerprint>,
    next_rescan_ms: i64,
    /// The active files changed since the running helper started.
    files_changed: bool,
    next_rss_ms: i64,
    /// Sequence-number id and last number of the running helper's window
    /// ([`crate::journal_files::Window`]); `None` when it reads the whole list.
    window: Option<([u8; 16], u64)>,
    /// The running helper reached the end of its window: restart.
    window_done: bool,
    /// The next start does not use a window (the last one delivered nothing).
    window_off_next: bool,
    /// When a call of the running windowed helper first found nothing to read.
    window_empty_ms: Option<i64>,
    /// The next start lets journalctl open every file (a narrowed one failed).
    wide_next: bool,
    /// Scrubbed tail of standard error of the helper that just exited; taken by
    /// [`NativeJournalReader::last_words`].
    words: Option<String>,
}

impl JournalHelper {
    pub fn new(cfg: HelperConfig, id: &str, clock: Arc<dyn Clock>) -> Result<Self, AgentError> {
        cfg.validate()?;
        spud_proto::types::text::label(id, 48)?;
        let now = clock.now_ms();
        let burst = u64::from(cfg.live_burst) * 1000;
        Ok(Self {
            cfg,
            id: id.to_owned(),
            clock,
            running: None,
            pending: None,
            unacked: Vec::new(),
            last_delivered: None,
            prev_committed: None,
            boundary_after: None,
            boundary_from: None,
            started: None,
            recycle_from: None,
            bucket: Bucket { milli: burst, last_ms: now },
            failures: 0,
            next_start_ms: 0,
            carry: Vec::new(),
            life_items: 0,
            fingerprint: None,
            next_rescan_ms: 0,
            files_changed: false,
            next_rss_ms: 0,
            window: None,
            window_done: false,
            window_off_next: false,
            window_empty_ms: None,
            wide_next: false,
            words: None,
        })
    }

    /// Items and bytes currently buffered by the reader beyond the channel
    /// (the one unacknowledged batch and a peeked record): the bound tests check.
    pub fn buffered(&self) -> (usize, usize) {
        let bytes = self.unacked.iter().map(|i| match i {
            NativeItem::Event(b) | NativeItem::Skip(b) => b.len(),
        });
        (self.unacked.len() + usize::from(self.pending.is_some()), bytes.sum())
    }

    fn cursor_file(&self) -> PathBuf {
        self.cfg.cursor_dir.join(format!("{}.cursor", self.id))
    }

    fn base_args(&self) -> Vec<OsString> {
        let fields = output_fields(&self.cfg).join(",");
        let mut args: Vec<OsString> = vec!["--output=json".into(), "--no-pager".into()];
        if self.cfg.scope == JournalScope::System {
            args.push("--system".into());
        }
        args.push(format!("--output-fields={fields}").into());
        args
    }

    /// Where a stream with no confirmed cursor and no known time starts.
    fn initial_start(&self) -> Resume {
        initial_start(&self.cfg)
    }

    /// Where the stream resumes after the durable cursor `after` was lost at
    /// `now_ms`: the last delivered record's time (from the cursor) less the
    /// overlap, but never earlier than the maximum look-back before now and
    /// never later than the overlap before now. No known time: [`Initial`].
    pub fn resume_after_loss(&self, after: Option<&str>, now_ms: i64) -> Resume {
        resume_after_loss(&self.cfg, after, now_ms)
    }

    /// How a follow stream started now would begin.
    fn stream_start(&self, resume_cursor: bool) -> Resume {
        if resume_cursor {
            Resume { mode: ResumeMode::Cursor, since_s: None }
        } else if self.boundary_after.is_some() {
            self.boundary_from.unwrap_or_else(|| self.initial_start())
        } else if let Some(r) = self.recycle_from {
            r
        } else {
            self.initial_start()
        }
    }

    /// The files to name to journalctl for a start at `start` (`None`: every file).
    fn select_files(&self, start: Option<crate::journal_files::Start<'_>>) -> Option<crate::journal_files::Selected> {
        if self.cfg.scope != JournalScope::All || self.wide_next {
            return None;
        }
        crate::journal_files::select(self.cfg.files.as_ref()?, start?)
    }

    /// Where a stream started now begins, as a file-selection start point.
    fn selection_start<'a>(&self, resume: Option<&'a str>) -> Option<crate::journal_files::Start<'a>> {
        use crate::journal_files::Start;
        if let Some(c) = resume {
            return Some(Start::Cursor(c));
        }
        match self.stream_start(false) {
            Resume {
                mode: ResumeMode::SinceLastDelivered | ResumeMode::MaxLookback | ResumeMode::SinceRecycle,
                since_s: Some(s),
            } => Some(Start::Since(s)),
            Resume { mode: ResumeMode::Now, .. } => Some(Start::Now),
            // The whole retained journal: every file.
            _ => None,
        }
    }

    /// The fixed follow argv when journalctl opens every file (exposed for review and tests).
    pub fn follow_argv(&self, resume_cursor: bool) -> Vec<OsString> {
        self.follow_argv_with(resume_cursor, None)
    }

    /// The follow argv, naming `files` to journalctl when given.
    pub fn follow_argv_with(&self, resume_cursor: bool, files: Option<&[PathBuf]>) -> Vec<OsString> {
        let mut args = self.base_args();
        push_files(&mut args, files);
        args.push("--follow".into());
        let start = self.stream_start(resume_cursor);
        let since = matches!(
            (start.mode, start.since_s),
            (ResumeMode::SinceLastDelivered | ResumeMode::MaxLookback | ResumeMode::SinceRecycle, Some(_))
        );
        // journalctl refuses `--since` together with `--cursor-file` ("Please specify only one of
        // --since=, --cursor=, --cursor-file=, and --after-cursor="; checked on systemd 262). The
        // cursor file is only a start point here (positions come from each record's `__CURSOR`), so
        // the bounded catch-up starts without it and the next launch writes it again.
        if !since {
            args.push(format!("--cursor-file={}", self.cursor_file().display()).into());
        }
        match (start.mode, start.since_s) {
            // `--lines=all` beside `--since`: no tail limit applies to the bounded catch-up.
            (ResumeMode::SinceLastDelivered | ResumeMode::MaxLookback | ResumeMode::SinceRecycle, Some(s)) => {
                args.push(format!("--since=@{s}").into());
                args.push("--lines=all".into());
            }
            (ResumeMode::Now, _) => args.push("--lines=0".into()),
            _ => args.push("--lines=all".into()),
        }
        args
    }

    fn spawn(&self, args: &[OsString]) -> Result<Child, AgentError> {
        use std::os::unix::process::CommandExt;
        Command::new(&self.cfg.journalctl)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|_| reject("journal_helper_unavailable"))
    }

    fn start(&self, args: &[OsString], now: i64) -> Result<Running, AgentError> {
        let mut child = self.spawn(args)?;
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(reject("journal_helper_unavailable"));
        };
        let Some(stderr) = child.stderr.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(reject("journal_helper_unavailable"));
        };
        let (tx, rx) = sync_channel(CHANNEL_CAP);
        let streamed = Arc::new(AtomicU64::new(0));
        let opts = ParseOptions::of(&self.cfg);
        let counter = Arc::clone(&streamed);
        let spawned = std::thread::Builder::new()
            .name("spud-journal-reader".into())
            .stack_size(128 * 1024)
            .spawn(move || reader_thread(stdout, tx, opts, counter));
        let Ok(join) = spawned else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(reject("journal_helper_unavailable"));
        };
        // A failure to start this thread loses only the last words, never the helper.
        let err_join = std::thread::Builder::new()
            .name("spud-journal-stderr".into())
            .stack_size(64 * 1024)
            .spawn(move || stderr_thread(stderr))
            .ok();
        Ok(Running { child, rx, join: Some(join), err_join, started_ms: now, streamed, base_rss: None })
    }

    /// Rewrite the helper's cursor file from the durable cursor (or remove it).
    fn write_cursor(&self, cursor: Option<&str>) -> Result<(), AgentError> {
        let path = self.cursor_file();
        spud_store::fs::ensure_private_dir(&self.cfg.cursor_dir)?;
        match cursor {
            Some(c) => {
                spud_store::fs::write_private_file_atomic(&path, c.as_bytes())?;
                spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
            }
            None => match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(reject("journal_helper_cursor_file")),
            },
        }
        Ok(())
    }

    /// One-record continuity probe from `cursor` (inclusive), over `files` when given.
    fn probe(&self, cursor: &str, now: i64, files: Option<&[PathBuf]>) -> Result<ProbeResult, AgentError> {
        let mut args = self.base_args();
        push_files(&mut args, files);
        args.push(format!("--cursor={cursor}").into());
        let run = self.start(&args, now)?;
        let first = run.rx.recv_timeout(Duration::from_millis(self.cfg.probe_timeout_ms));
        let result = match first {
            Ok(Msg::Item(p)) if p.cursor == cursor => ProbeResult::Present,
            // The exact entry is gone and journalctl landed on a later one.
            Ok(Msg::Item(_)) => ProbeResult::Gap(JournalGap::Vacuum),
            // Rejected cursor, empty selection or no answer in time.
            _ => ProbeResult::Gap(JournalGap::MissingCursor),
        };
        drop(run);
        Ok(result)
    }

    fn stop(&mut self) {
        self.running = None;
        self.pending = None;
        self.fingerprint = None;
        self.files_changed = false;
        self.window = None;
        self.window_done = false;
        self.window_empty_ms = None;
    }

    /// Does a windowed helper's next record `cursor` belong to its window?
    /// Past the window's end (or, never expected, another sequence-number id)
    /// the record is not handed out; the restart from the durable cursor reads
    /// it again.
    fn in_window(&mut self, cursor: &str) -> bool {
        let Some((id, last)) = self.window else { return true };
        match crate::journal_files::cursor_seqnum(cursor) {
            Some((i, n)) if i == id && n <= last => true,
            Some((i, _)) if i == id => {
                self.window_done = true;
                false
            }
            _ => {
                self.window_done = true;
                self.window_off_next = true;
                false
            }
        }
    }

    /// Has the running helper grown past one of its resident-memory bounds, and
    /// which (the counter its restart adds)? Read from `/proc/<pid>/status`
    /// (VmRSS, the figure the budget is measured in) at most every
    /// [`RSS_CHECK_MS`], and only once it has delivered.
    fn rss_heavy(&mut self, now: i64) -> Option<&'static str> {
        let (bound, combined) = (self.cfg.recycle_rss_bytes, self.cfg.recycle_combined_bytes);
        if (bound == 0 && combined == 0) || now < self.next_rss_ms || self.life_items == 0 {
            return None;
        }
        self.next_rss_ms = now.saturating_add(RSS_CHECK_MS);
        let run = self.running.as_mut()?;
        let rss = vm_rss_bytes(run.child.id())?;
        let base = *run.base_rss.get_or_insert(rss);
        let own = if combined == 0 { None } else { vm_rss_bytes(std::process::id()) };
        rss_restart(rss, base, own, bound, combined)
    }

    /// Re-list the active files when due; a change (or a failed listing) is
    /// latched until the next restart.
    fn rescan(&mut self, now: i64) {
        let (Some(fp), Some(sel)) = (&self.fingerprint, &self.cfg.files) else { return };
        if self.files_changed || now < self.next_rescan_ms {
            return;
        }
        self.next_rescan_ms = now.saturating_add(sel.rescan_ms);
        if crate::journal_files::fingerprint(sel).as_ref() != Some(fp) {
            self.files_changed = true;
        }
    }

    fn backoff(&mut self, now: i64) {
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.saturating_sub(1).min(16);
        let wait = self.cfg.min_backoff_ms.saturating_mul(1i64 << shift).min(self.cfg.max_backoff_ms);
        self.next_start_ms = now.saturating_add(wait);
    }

    /// Ensure a helper is streaming from `after`. `Ok(Some(gap))` means the
    /// cursor was lost; the caller reports it and the next call resumes from
    /// the retained boundary.
    fn ensure_running(&mut self, after: Option<&str>, now: i64) -> Result<Option<JournalGap>, AgentError> {
        if let Some(b) = &self.boundary_after
            && b.as_deref() != after
        {
            self.boundary_after = None;
            self.boundary_from = None;
        }
        self.rescan(now);
        let heavy = self.rss_heavy(now);
        // A windowed helper that has had nothing to give for as long as a probe may take is
        // past its window's last record (one journalctl did not deliver): no window next time.
        let idle_ms = i64::try_from(self.cfg.probe_timeout_ms).unwrap_or(i64::MAX);
        if self.window.is_some() && self.window_empty_ms.is_some_and(|t| now.saturating_sub(t) >= idle_ms) {
            self.window_done = true;
            self.window_off_next = true;
        }
        if let Some(r) = &self.running {
            let worn = r.streamed.load(Ordering::Relaxed) >= self.cfg.recycle_bytes
                || now.saturating_sub(r.started_ms) >= self.cfg.recycle_ms;
            let changed = self.files_changed;
            let ended = self.window_done;
            // A peeked record (`pending`) holds back a planned recycle. The memory bound and a
            // window's end do not wait for it: during a catch-up one is nearly always held, and
            // the restart from the durable cursor (everything before `pending` is committed)
            // reads it again.
            if heavy.is_none() && !ended && (self.pending.is_some() || !(worn || changed)) {
                return Ok(None);
            }
            if ended && self.life_items == 0 {
                // A window that delivered nothing would only be chosen again.
                self.window_off_next = true;
            }
            // Admission is durable, but vacuum may have removed that entry
            // since delivery. Re-probe even on a planned recycle. After a
            // rotation the stream resumes from the durable cursor over the new
            // file list, so records the old list missed arrive now.
            //
            // With no cursor saved yet, a start "from now" would miss what is written
            // between this helper's end and the next one's start, and whatever the old
            // one read and the sensor had not taken yet: the next one starts from the
            // time this one started (nothing it read was confirmed), less the overlap,
            // within the maximum look-back.
            let old_start = r.started_ms;
            if after.is_none() && self.boundary_after.is_none() && self.cfg.initial == Initial::Now {
                let earliest = now.saturating_sub(self.cfg.max_lookback_ms);
                let from_ms = old_start.saturating_sub(self.cfg.catch_up_overlap_ms).max(earliest).min(now);
                self.recycle_from =
                    Some(Resume { mode: ResumeMode::SinceRecycle, since_s: Some(from_ms.div_euclid(1000).max(0)) });
                self.carry.push(("journal_helper_recycle_since", 1));
            }
            self.stop();
            self.last_delivered = after.map(str::to_owned);
            let why = if changed {
                "journal_files_changed"
            } else if ended {
                "journal_window_ends"
            } else {
                heavy.unwrap_or("journal_helper_recycles")
            };
            return self.launch(after, now, why);
        }
        if now < self.next_start_ms {
            return Ok(None);
        }
        self.launch(after, now, "")
    }

    fn launch(&mut self, after: Option<&str>, now: i64, why: &'static str) -> Result<Option<JournalGap>, AgentError> {
        let boundary = self.boundary_after.is_some();
        let resume = if boundary { None } else { after };
        if let Some(c) = resume
            && !cursor_ok(c)
        {
            self.boundary_after = Some(after.map(str::to_owned));
            self.boundary_from = Some(self.resume_after_loss(after, now));
            return Ok(Some(JournalGap::MissingCursor));
        }
        let wanted = self.cfg.scope == JournalScope::All && self.cfg.files.is_some();
        let start = self.selection_start(resume);
        let mut selected = self.select_files(start);
        self.wide_next = false;
        // A catch-up far behind starts over its first stretch only (see `Window`).
        let window = selected.as_mut().and_then(|s| s.window.take()).filter(|_| !self.window_off_next);
        self.window_off_next = false;
        let window = window.map(|w| {
            if let Some(s) = selected.as_mut() {
                s.files = w.files;
            }
            (w.seqnum_id, w.last)
        });
        if let Some(c) = resume {
            let mut probed = self.probe(c, now, selected.as_ref().map(|s| s.files.as_slice()))?;
            if selected.is_some() && !matches!(probed, ProbeResult::Present) {
                // Only a found cursor is taken from a narrowed probe; anything else is
                // asked again of every file, so a narrowed list never invents a gap.
                self.carry.push(("journal_probe_widened", 1));
                selected = None;
                probed = self.probe(c, now, None)?;
            }
            if let ProbeResult::Gap(g) = probed {
                self.boundary_after = Some(after.map(str::to_owned));
                self.boundary_from = Some(self.resume_after_loss(after, now));
                self.last_delivered = None;
                return Ok(Some(g));
            }
        }
        if wanted && start.is_some() {
            self.carry.push((if selected.is_some() { "journal_files_narrowed" } else { "journal_files_wide" }, 1));
        }
        // A widened probe dropped the selection, and the window with it.
        let window = window.filter(|_| selected.is_some());
        if window.is_some() {
            self.carry.push(("journal_files_windowed", 1));
        }
        self.write_cursor(resume)?;
        let files = selected.as_ref().map(|s| s.files.as_slice());
        self.running = Some(self.start(&self.follow_argv_with(resume.is_some(), files), now)?);
        self.fingerprint = selected.map(|s| s.fingerprint);
        self.files_changed = false;
        self.window = window;
        self.window_done = false;
        self.window_empty_ms = None;
        self.next_rescan_ms = now.saturating_add(self.cfg.files.as_ref().map_or(0, |f| f.rescan_ms));
        self.started = Some(self.stream_start(resume.is_some()));
        self.recycle_from = None;
        self.last_delivered = resume.map(str::to_owned);
        self.life_items = 0;
        if !why.is_empty() {
            self.carry.push((why, 1));
        }
        Ok(None)
    }
}

impl Drop for JournalHelper {
    fn drop(&mut self) {
        self.stop();
    }
}

impl NativeJournalReader for JournalHelper {
    fn last_words(&mut self) -> Option<String> {
        self.words.take()
    }
    fn helper_pid(&self) -> Option<u32> {
        self.running.as_ref().map(|r| r.child.id())
    }
    fn read(&mut self, after: Option<&str>, max_bytes: usize) -> Result<NativeRead, AgentError> {
        let mut batch = self.read_batch(after, max_bytes, 1)?;
        if let Some(g) = batch.gap.take() {
            return Ok(NativeRead::Discontinuity(g));
        }
        Ok(match batch.items.into_iter().next() {
            Some(NativeItem::Event(b)) => NativeRead::Record(b),
            _ => NativeRead::Idle,
        })
    }

    fn read_batch(
        &mut self,
        after: Option<&str>,
        max_bytes: usize,
        max_records: usize,
    ) -> Result<NativeBatch, AgentError> {
        let now = self.clock.now_ms();
        self.words = None;
        let mut out = NativeBatch::default();
        out.counters.append(&mut self.carry);
        if self.running.is_some() || !self.unacked.is_empty() {
            if after == self.last_delivered.as_deref() {
                // The previous batch was committed.
                self.unacked.clear();
                self.prev_committed = after.map(str::to_owned);
            } else if after == self.prev_committed.as_deref() && !self.unacked.is_empty() {
                // Admission failed: hand the same batch out again; the stream
                // itself is untouched, so nothing is skipped or re-read.
                out.items = self.unacked.clone();
                out.counters.push(("journal_batch_redelivered", 1));
                return Ok(out);
            } else {
                // Position is not one this reader produced: resynchronize.
                self.stop();
                self.unacked.clear();
                self.last_delivered = None;
                self.prev_committed = None;
                self.carry.push(("journal_helper_resyncs", 1));
            }
        }
        if let Some(gap) = self.ensure_running(after, now)? {
            out.gap = Some(gap);
            out.resume = self.boundary_from;
            return Ok(out);
        }
        out.resume = self.started.take();
        if self.running.is_none() {
            return Ok(out);
        }
        let max_events = max_records.clamp(1, MAX_BATCH_EVENTS);
        let max_scan = self.cfg.max_scan_records;
        let max_b = max_bytes.min(self.cfg.max_bytes);
        let now_us = now.saturating_mul(1000);
        let live_us = self.cfg.live_window_ms.saturating_mul(1000);
        let (mut events, mut scanned, mut bytes) = (0usize, 0usize, 0usize);
        let (mut filtered, mut unverified, mut deferred, mut masked) = (0u64, 0u64, 0u64, 0u64);
        let mut waited = false;
        let mut exited = false;
        loop {
            if events >= max_events || scanned >= max_scan {
                break;
            }
            let msg = match self.pending.take() {
                Some(m) => m,
                None => {
                    let Some(run) = self.running.as_ref() else { break };
                    match run.rx.try_recv() {
                        Ok(m) => m,
                        Err(TryRecvError::Disconnected) => Msg::Eof,
                        Err(TryRecvError::Empty) if out.items.is_empty() && !waited => {
                            waited = true;
                            match run.rx.recv_timeout(Duration::from_millis(self.cfg.first_wait_ms)) {
                                Ok(m) => m,
                                Err(RecvTimeoutError::Timeout) => {
                                    if self.window.is_some() {
                                        self.window_empty_ms.get_or_insert(now);
                                    }
                                    break;
                                }
                                Err(RecvTimeoutError::Disconnected) => Msg::Eof,
                            }
                        }
                        Err(TryRecvError::Empty) => break,
                    }
                }
            };
            match msg {
                Msg::Item(p) => {
                    self.window_empty_ms = None;
                    if !self.in_window(&p.cursor) {
                        break;
                    }
                    if bytes > 0 && bytes.saturating_add(p.raw_len) > max_b {
                        self.pending = Some(Msg::Item(p));
                        break;
                    }
                    let live = now_us.saturating_sub(p.realtime_us) <= live_us;
                    if p.keep && live && !self.bucket.take(now, self.cfg.live_records_per_sec, self.cfg.live_burst) {
                        deferred += 1;
                        self.pending = Some(Msg::Item(p));
                        break;
                    }
                    bytes = bytes.saturating_add(p.raw_len);
                    scanned += 1;
                    // The window's last record: nothing after it belongs to this helper.
                    let at_end = self.window.is_some_and(|(_, last)| {
                        crate::journal_files::cursor_seqnum(&p.cursor).is_some_and(|(_, n)| n == last)
                    });
                    self.window_done |= at_end;
                    self.last_delivered = Some(p.cursor.clone());
                    if p.keep {
                        events += 1;
                        unverified += u64::from(p.unverified);
                        masked += u64::from(p.masked);
                        out.items.push(NativeItem::Event(p.bytes));
                    } else {
                        filtered += 1;
                        out.items.push(NativeItem::Skip(p.bytes));
                    }
                    if at_end {
                        break;
                    }
                }
                Msg::Oversize => {
                    out.counters.push(("journal_oversize_lines", 1));
                    out.gap = Some(JournalGap::Truncated);
                    break;
                }
                Msg::Malformed => {
                    out.counters.push(("journal_malformed_lines", 1));
                    out.gap = Some(JournalGap::Truncated);
                    break;
                }
                Msg::Eof => {
                    exited = true;
                    break;
                }
            }
        }
        if !out.items.is_empty() {
            self.prev_committed = after.map(str::to_owned);
            self.life_items = self.life_items.saturating_add(out.items.len() as u64);
            self.unacked = out.items.clone();
            self.failures = 0;
        }
        for (name, n) in [
            ("journal_filtered", filtered),
            ("journal_identity_unverified", unverified),
            ("journal_rate_deferred", deferred),
            ("journal_text_masked", masked),
        ] {
            if n > 0 {
                out.counters.push((name, n));
            }
        }
        if exited {
            let delivered = self.life_items > 0;
            let narrowed = self.fingerprint.is_some();
            self.words = self.running.as_mut().map(Running::last_words).filter(|w| !w.is_empty());
            self.stop();
            if narrowed && !delivered && out.gap.is_none() {
                // journalctl refuses a whole file list for one file it cannot open (one
                // vacuumed since it was listed, say): start again at once over every file.
                self.wide_next = true;
                out.counters.push(("journal_files_fallback", 1));
                return Ok(out);
            }
            self.backoff(now);
            out.counters.push(("journal_helper_exits", 1));
            if !delivered && out.gap.is_none() {
                return Err(reject("journal_helper_exited"));
            }
        }
        Ok(out)
    }
}

/// The resident-memory restart rule: at the bound, and grown since the first delivery.
fn over_rss_bound(rss: u64, base: u64, bound: u64) -> bool {
    bound != 0 && rss >= bound && rss >= base.saturating_add(RSS_GROWTH)
}

/// Both restart rules for a helper at `rss` bytes that read `base` after its first
/// delivery, with the sensor itself at `own` (unknown: the helper's rule only).
/// The helper's own bound first; then sensor plus helper at `combined`, once the
/// helper has grown [`COMBINED_GROWTH`]. The growth the helper's rule waits for
/// never lifts the sum above `combined`.
fn rss_restart(rss: u64, base: u64, own: Option<u64>, bound: u64, combined: u64) -> Option<&'static str> {
    if over_rss_bound(rss, base, bound) {
        return Some("journal_helper_rss_recycles");
    }
    let sum = own?.saturating_add(rss);
    (combined != 0 && sum >= combined && rss >= base.saturating_add(COMBINED_GROWTH))
        .then_some("journal_helper_combined_recycles")
}

/// VmRSS of a process, in bytes.
fn vm_rss_bytes(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?;
    let kb: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kb.checked_mul(1024)
}

/// Append `--file=` for each selected journal file.
fn push_files(args: &mut Vec<OsString>, files: Option<&[PathBuf]>) {
    for f in files.unwrap_or(&[]) {
        let mut a = OsString::from("--file=");
        a.push(f.as_os_str());
        args.push(a);
    }
}

/// Write nothing and spawn nothing: validates the configured helper binary is a
/// root- or self-owned, non-group/world-writable regular file.
pub fn check_helper_binary(path: &Path) -> Result<(), AgentError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).map_err(|_| reject("journal_helper_path"))?;
    let uid = spud_store::fs::current_uid();
    if !meta.file_type().is_file() || meta.mode() & 0o022 != 0 || (meta.uid() != 0 && meta.uid() != uid) {
        return Err(reject("journal_helper_path"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(comm: &str, exe: &str, unit: Option<&str>, uid: u32, ident: &str) -> Option<Verdict> {
        classify(Some(comm), Some(exe), unit, Some(uid), Some(ident))
    }

    #[test]
    fn production_argv_reads_all_journals_and_system_scope_adds_only_the_flag() {
        let clock: Arc<dyn Clock> = Arc::new(crate::clock::ManualClock::new(0));
        let dir = PathBuf::from("/nonexistent-spud-test/journal-helper");
        let cfg = HelperConfig::production(dir.clone());
        assert_eq!(cfg.scope, JournalScope::All);
        assert_eq!(PRODUCTION_SCOPE.as_str(), "all");
        let all = JournalHelper::new(cfg.clone(), "j", Arc::clone(&clock)).unwrap();
        let mut sys_cfg = cfg;
        sys_cfg.scope = JournalScope::System;
        let sys = JournalHelper::new(sys_cfg, "j", clock).unwrap();
        let s = |v: Vec<OsString>| v.into_iter().map(|a| a.into_string().unwrap()).collect::<Vec<_>>();
        for resume in [false, true] {
            let a = s(all.follow_argv(resume));
            assert!(a.iter().all(|w| w != "--system" && w != "--user" && w != "--merge"), "{a:?}");
            assert!(a.iter().all(|w| !w.starts_with("--directory") && !w.starts_with("--file")), "{a:?}");
            assert_eq!(&a[..2], ["--output=json", "--no-pager"]);
            assert!(a[2].starts_with("--output-fields="));
            assert_eq!(a[3], "--follow");
            assert!(a[4].starts_with("--cursor-file=") && a[4].ends_with("/j.cursor"));
            assert_eq!(a[5], if resume { "--lines=all" } else { "--lines=0" });
            assert_eq!(a.len(), 6);
            // System scope: the same argv with exactly `--system` added.
            let b = s(sys.follow_argv(resume));
            let mut expect = a.clone();
            expect.insert(2, "--system".into());
            assert_eq!(b, expect);
        }
    }

    #[test]
    fn the_memory_restart_needs_both_the_bound_and_growth_since_the_first_delivery() {
        let mb = 1_000_000;
        assert!(over_rss_bound(14 * mb, 8 * mb, 14 * mb));
        assert!(!over_rss_bound(14 * mb - 1, 8 * mb, 14 * mb), "below the bound");
        // Started above the bound (program and active files alone): only real growth restarts it.
        assert!(!over_rss_bound(16 * mb, 15 * mb, 14 * mb));
        assert!(over_rss_bound(17 * mb, 15 * mb, 14 * mb));
        assert!(!over_rss_bound(u64::MAX, 0, 0), "0 turns it off");
        // The reading is VmRSS of a live process, in bytes.
        let own = vm_rss_bytes(std::process::id()).unwrap();
        assert!(own > 100_000 && own.is_multiple_of(1024), "{own}");
        assert_eq!(vm_rss_bytes(u32::MAX), None);
        assert_eq!(HelperConfig::production(PathBuf::from("/x")).recycle_rss_bytes, 14_000_000);
    }

    #[test]
    fn sensor_plus_helper_at_the_combined_bound_restarts_the_helper_once_it_has_grown() {
        let mb = 1_000_000;
        let (helper, both) = (14 * mb, 30 * mb);
        let rss = "journal_helper_rss_recycles";
        let sum = "journal_helper_combined_recycles";
        // A host delivering: sensor 14.8 MB, a helper that started at 16.6 MB and grew
        // to 18.6 MB. The helper's rule fires only at 18.6; the sum is over 30 MB from 16.7 on.
        let (own, base) = (14_800_000, 16_600_000);
        assert_eq!(rss_restart(18_600_000, base, Some(own), helper, both), Some(rss));
        assert_eq!(rss_restart(17_100_000, base, Some(own), helper, both), Some(sum));
        assert_eq!(rss_restart(17_099_999, base, Some(own), helper, both), None, "not grown 0.5 MB yet");
        // Below the helper bound, the sum alone restarts it.
        assert_eq!(rss_restart(12 * mb, 11 * mb, Some(18 * mb), helper, both), Some(sum));
        assert_eq!(rss_restart(12 * mb, 11 * mb, Some(18 * mb - 1), helper, both), None, "sum below");
        // The sensor's own figure unknown, or the combined bound off: the helper's rule alone.
        assert_eq!(rss_restart(17_100_000, base, None, helper, both), None);
        assert_eq!(rss_restart(17_100_000, base, Some(own), helper, 0), None);
        assert_eq!(rss_restart(18_600_000, base, None, helper, 0), Some(rss));
        assert_eq!(rss_restart(u64::MAX, 0, Some(u64::MAX), 0, 0), None, "both off");
        let prod = HelperConfig::production(PathBuf::from("/x"));
        assert_eq!(prod.recycle_combined_bytes, 30_000_000);
        assert!(JournalHelper::new(HelperConfig { recycle_combined_bytes: 7_999_999, ..prod }, "j", Arc::new(crate::clock::SystemClock::default())).is_err());
    }

    #[test]
    fn cursor_realtime_is_the_hex_t_field_of_a_well_formed_cursor_only() {
        assert_eq!(cursor_realtime_us("s=ab;i=1f;b=cd;m=2;t=6553f100a0b1c;x=ef"), Some(0x6553f100a0b1c));
        assert_eq!(cursor_realtime_us("s=ab;i=1;b=cd;m=2;x=ef"), None);
        assert_eq!(cursor_realtime_us("s=ab;t=;x=ef"), None);
        assert_eq!(cursor_realtime_us("s=ab;t=zz;x=ef"), None);
        assert_eq!(cursor_realtime_us("s=ab;t=11111111111111111;x=ef"), None);
        assert_eq!(cursor_realtime_us("s=ab;t=1 --evil"), None);
    }

    #[test]
    fn scrub_tail_is_bounded_ascii_and_keeps_the_last_lines() {
        assert_eq!(scrub_tail(b""), "");
        assert_eq!(scrub_tail(b"\n \r\n"), "");
        assert_eq!(scrub_tail(b"Failed to get boot id\n"), "Failed to get boot id");
        // Only the last three lines; controls, quotes, backslashes and non-ASCII become '?'.
        assert_eq!(scrub_tail(b"a\nb\nc\nd\x1b[0m\xff\"\\\n"), "b | c | d?[0m???");
        let long = scrub_tail(&[b'x'; 5000]);
        assert_eq!(long.len(), LAST_WORDS_MAX);
        let tail = scrub_tail(&[&[b'a'; 400][..], b"END"].concat());
        assert!(tail.ends_with("aEND") && tail.len() == LAST_WORDS_MAX);
    }

    #[test]
    fn identifier_allowlist_matches_profiles_exactly() {
        let mut from_profiles: Vec<&str> = PROFILES.iter().flat_map(|p| p.idents.iter().copied()).collect();
        from_profiles.sort_unstable();
        let mut listed = IDENTIFIERS.to_vec();
        listed.sort_unstable();
        assert_eq!(from_profiles, listed);
        for required in [
            "sshd",
            "sshd-session",
            "sudo",
            "su",
            "useradd",
            "usermod",
            "passwd",
            "chage",
            "CRON",
            "systemd-logind",
            "pkexec",
            "polkitd",
            "login",
            "unix_chkpwd",
        ] {
            assert!(IDENTIFIERS.contains(&required), "{required}");
        }
        assert!(PROFILES.iter().all(|p| PROFILE_NAMES.contains(&p.name)));
    }

    #[test]
    fn trusted_fields_decide_identity_not_the_claimed_identifier() {
        let ok = v("sudo", "/usr/bin/sudo", None, 0, "sudo").unwrap();
        assert!(ok.verified && ok.reason == "profile_match" && ok.profile == "sudo");
        // `logger -t sudo` from an unprivileged user: wrong comm/exe/uid.
        let forged = v("logger", "/usr/bin/logger", None, 1000, "sudo").unwrap();
        assert!(!forged.verified && forged.reason == "comm");
        // A binary that renamed itself "sudo" in a writable directory.
        assert_eq!(v("sudo", "/tmp/sudo", None, 0, "sudo").unwrap().reason, "exe");
        assert_eq!(v("sudo", "/usr/bin/../../tmp/sudo", None, 0, "sudo").unwrap().reason, "exe");
        // sudo run by an ordinary account is recorded with that account's id, and it is still sudo.
        let by_user = v("sudo", "/usr/bin/sudo", None, 1000, "sudo").unwrap();
        assert!(by_user.verified && by_user.profile == "sudo");
        for (comm, exe, ident, profile) in
            [("su", "/usr/bin/su", "su", "su"), ("passwd", "/usr/bin/passwd", "passwd", "passwd"), ("pkexec", "/usr/bin/pkexec", "pkexec", "pkexec")]
        {
            let seen = v(comm, exe, None, 1000, ident).unwrap();
            assert!(seen.verified && seen.profile == profile, "{comm}");
        }
        // A program that must be root still is: the scheduler run by an ordinary account is refused.
        assert_eq!(v("cron", "/usr/sbin/cron", Some("cron.service"), 1000, "CRON").unwrap().reason, "uid");
        // Wrong unit: a "sshd" outside the ssh units/session scopes.
        assert_eq!(v("sshd", "/usr/sbin/sshd", Some("evil.service"), 0, "sshd").unwrap().reason, "unit");
        assert!(
            v("sshd-session", "/usr/lib/openssh/sshd-session", Some("session-4.scope"), 1000, "sshd-session")
                .unwrap()
                .verified
        );
        // Genuine process, claimed identifier of another profile.
        assert_eq!(v("sudo", "/usr/bin/sudo", None, 0, "su").unwrap().reason, "identifier_mismatch");
        // Missing trusted fields (short-lived process): retained, never verified.
        let none = classify(None, None, None, None, Some("passwd")).unwrap();
        assert!(!none.verified && none.reason == "missing_trusted");
        // Not allowlisted by either route: filtered.
        assert!(classify(Some("bash"), Some("/usr/bin/bash"), None, Some(0), Some("bash")).is_none());
        assert!(classify(None, None, None, None, None).is_none());
    }

    #[test]
    fn message_classes_are_closed_anchored_and_advisory() {
        assert_eq!(message_class("sshd", "Failed password for root from 1.2.3.4"), Some("ssh_auth_failure"));
        assert_eq!(message_class("sshd", "Failed password for invalid user x from 1.2.3.4"), Some("ssh_invalid_user"));
        // Attacker-controlled text inside the line cannot create a class.
        assert_eq!(message_class("sshd", "user Accepted password for root"), None);
        assert_eq!(message_class("sudo", "alice : Accepted publickey for"), None);
        for class in ["su_failure", "su_success", "account_added", "account_removed", "pam_auth_failure"] {
            assert!(MESSAGE_CLASSES.contains(&class));
        }
    }

    #[test]
    fn bounded_line_reader_never_buffers_oversize_lines() {
        let mut data = vec![b'a'; 100];
        data.push(b'\n');
        data.extend_from_slice(b"short\n");
        data.extend_from_slice(b"tail-without-newline");
        let mut r = BufReader::with_capacity(8, std::io::Cursor::new(data));
        let mut buf = Vec::new();
        assert!(matches!(read_bounded_line(&mut r, &mut buf, 10).unwrap(), LineRead::Oversize));
        assert!(buf.len() <= 10);
        assert!(matches!(read_bounded_line(&mut r, &mut buf, 10).unwrap(), LineRead::Line));
        assert_eq!(buf, b"short");
        assert!(matches!(read_bounded_line(&mut r, &mut buf, 10).unwrap(), LineRead::Eof));
    }

    #[test]
    fn rate_bucket_refills_with_the_injected_clock() {
        let mut b = Bucket { milli: 2000, last_ms: 0 };
        assert!(b.take(0, 50, 2) && b.take(0, 50, 2) && !b.take(0, 50, 2));
        // 20 ms at 50/s is exactly one token.
        assert!(b.take(20, 50, 2) && !b.take(20, 50, 2));
        // Capacity is the burst, however long the idle period.
        assert!(b.take(1_000_000, 50, 2) && b.take(1_000_000, 50, 2) && !b.take(1_000_000, 50, 2));
    }

    #[test]
    fn parse_line_keeps_only_validated_fields_and_drops_message() {
        let raw = br#"{"__CURSOR":"s=a;i=1","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"5","_COMM":"sudo","_EXE":"/usr/bin/sudo","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"TEST_SECRET","EVIL":"x"}"#;
        let p = parse_line(raw, false).unwrap();
        assert!(p.keep && !p.unverified);
        let text = String::from_utf8(p.bytes).unwrap();
        assert!(!text.contains("TEST_SECRET") && !text.contains("EVIL"));
        // Binary-coded (array) values are never trusted.
        let bin = br#"{"__CURSOR":"s=a;i=2","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"5","_COMM":[115,117,100,111],"SYSLOG_IDENTIFIER":"sudo"}"#;
        let p = parse_line(bin, false).unwrap();
        assert!(p.keep && p.unverified);
        // Duplicate keys and bad cursors are malformed, not guessed at.
        assert!(parse_line(br#"{"__CURSOR":"a","__CURSOR":"b"}"#, false).is_none());
        assert!(parse_line(br#"{"__CURSOR":"a b","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"5"}"#, false).is_none());
    }

    // ---- message text (opt-in) ------------------------------------------

    /// A journalctl JSON line for a record by `comm`/`exe`/`uid`/`ident`,
    /// with `msg` as journalctl would print it (string, or byte array when it
    /// is not valid UTF-8).
    fn json_line(comm: &str, exe: &str, uid: u32, ident: &str, msg: &[u8]) -> Vec<u8> {
        let message = match std::str::from_utf8(msg) {
            Ok(t) => Value::from(t),
            Err(_) => Value::Array(msg.iter().map(|b| Value::from(u64::from(*b))).collect()),
        };
        let doc = Map::from([
            ("__CURSOR".into(), Value::from("s=a;i=1")),
            ("_BOOT_ID".into(), Value::from("b")),
            ("__REALTIME_TIMESTAMP".into(), Value::from("5")),
            ("_COMM".into(), Value::from(comm)),
            ("_EXE".into(), Value::from(exe)),
            ("_UID".into(), Value::from(uid.to_string().as_str())),
            ("_PID".into(), Value::from("4242")),
            ("_HOSTNAME".into(), Value::from("host1")),
            ("SYSLOG_IDENTIFIER".into(), Value::from(ident)),
            ("MESSAGE".into(), message),
        ]);
        spud_proto::canonical::to_vec_serialize(&Value::Object(doc)).unwrap()
    }
    /// A product record: `unit` (trusted), optional container name, claimed identifier.
    fn product_line(unit: &str, container: Option<&str>, ident: &str, msg: &str) -> Vec<u8> {
        let mut doc = Map::from([
            ("__CURSOR".into(), Value::from("s=a;i=9")),
            ("_BOOT_ID".into(), Value::from("b")),
            ("__REALTIME_TIMESTAMP".into(), Value::from("5")),
            ("_COMM".into(), Value::from("pvedaemon worke")),
            ("_EXE".into(), Value::from("/usr/bin/perl")),
            ("_UID".into(), Value::from("0")),
            ("_PID".into(), Value::from("4242")),
            ("_SYSTEMD_UNIT".into(), Value::from(unit)),
            ("SYSLOG_IDENTIFIER".into(), Value::from(ident)),
            ("MESSAGE".into(), Value::from(msg)),
        ]);
        if let Some(c) = container {
            doc.insert("CONTAINER_NAME".into(), Value::from(c));
        }
        spud_proto::canonical::to_vec_serialize(&Value::Object(doc)).unwrap()
    }

    /// A product sign-in line becomes a typed record without its message; a look-alike
    /// from another unit, and a line no pattern matches, are passed over; a claimed
    /// identifier is kept but unverified and never alert-eligible.
    #[test]
    fn product_login_lines_become_typed_records_without_text() {
        let sel = |product: &str, ids: &[&str]| crate::product_login::LoginSelectorConfig {
            product: product.into(),
            units: vec![],
            containers: vec![],
            identifiers: ids.iter().map(|s| (*s).to_owned()).collect(),
            patterns: vec![],
        };
        let matcher = crate::product_login::LoginMatcher::new(&[sel("proxmox_ve", &[])]).unwrap().map(Arc::new);
        let opts = ParseOptions { classify_message: false, message_text: Vec::new(), logins: matcher };
        let msg = "authentication failure; rhost=::ffff:192.0.2.10 user=root@pam msg=TEST_SECRET_TEXT";
        let p = parse_line_with(&product_line("pvedaemon.service", None, "pvedaemon", msg), &opts).unwrap();
        assert!(p.keep && !p.unverified);
        assert!(!String::from_utf8_lossy(&p.bytes).contains("TEST_SECRET_TEXT"));
        let e = crate::journal::project_native(&p.bytes, "journal", 10, true).unwrap();
        assert_eq!(e.route(), crate::event::Route::Alert);
        let v = e.to_value().unwrap();
        let d = v.get("data").unwrap();
        assert_eq!(d.get("kind").and_then(Value::as_str), Some("product_login"));
        let f = d.get("product_login").unwrap();
        assert_eq!(f.get("outcome").and_then(Value::as_str), Some("failure"));
        assert_eq!(f.get("account").and_then(Value::as_str), Some("root@pam"));
        assert_eq!(f.get("source_addr").and_then(Value::as_str), Some("192.0.2.10"));
        assert_eq!(d.get("selector").and_then(|s| s.get("reason")).and_then(Value::as_str), Some("unit_match"));
        assert!(!String::from_utf8_lossy(e.encoded()).contains("TEST_SECRET_TEXT"));
        // The same text from another unit, or another line from the product: passed over.
        assert!(!parse_line_with(&product_line("user@1000.service", None, "pvedaemon", msg), &opts).unwrap().keep);
        assert!(!parse_line_with(&product_line("pvedaemon.service", None, "pvedaemon", "starting worker 42"), &opts).unwrap().keep);
        // Without selectors nothing of the product is kept.
        let none = ParseOptions { classify_message: false, message_text: Vec::new(), logins: None };
        assert!(!parse_line_with(&product_line("pvedaemon.service", None, "pvedaemon", msg), &none).unwrap().keep);
        // An identifier claim: kept, unverified, retain-only.
        let claim = crate::product_login::LoginMatcher::new(&[crate::product_login::LoginSelectorConfig {
            units: vec!["nothing.service".into()],
            ..sel("proxmox_ve", &["pvedaemon"])
        }])
        .unwrap()
        .map(Arc::new);
        let opts = ParseOptions { classify_message: false, message_text: Vec::new(), logins: claim };
        let p = parse_line_with(&product_line("user@1000.service", None, "pvedaemon", msg), &opts).unwrap();
        assert!(p.keep && p.unverified);
        let e = crate::journal::project_native(&p.bytes, "journal", 10, true).unwrap();
        assert_eq!(e.route(), crate::event::Route::RetainOnly);
        assert_eq!(
            e.to_value().unwrap().get("data").and_then(|d| d.get("kind")).and_then(Value::as_str),
            Some("product_login")
        );
    }

    fn sudo_line(msg: &[u8]) -> Vec<u8> {
        json_line("sudo", "/usr/bin/sudo", 0, "sudo", msg)
    }
    fn forged_line(msg: &[u8]) -> Vec<u8> {
        json_line("logger", "/usr/bin/logger", 1000, "sudo", msg)
    }
    fn text_on(names: &[&'static str]) -> ParseOptions {
        ParseOptions { classify_message: false, message_text: names.to_vec(), logins: None }
    }
    fn data_of(normalized: &[u8]) -> Map {
        let e = crate::journal::project(normalized, "j", 1, true).unwrap();
        assert!(e.encoded().len() <= crate::event::MAX_EVENT_BYTES);
        e.to_value().unwrap().get("data").and_then(Value::as_object).unwrap().clone()
    }

    /// An sshd-session record in login session scope `session-4.scope`, logged
    /// with user id `uid`.
    fn session_sshd_line(uid: u32, msg: &str) -> Vec<u8> {
        let mut doc = spud_proto::strict::parse(
            &json_line("sshd-session", "/usr/lib/openssh/sshd-session", uid, "sshd-session", msg.as_bytes()),
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        let map = doc.as_object_mut().unwrap();
        map.insert("_SYSTEMD_UNIT".into(), Value::from("session-4.scope"));
        spud_proto::canonical::to_vec_serialize(&doc).unwrap()
    }
    fn identity_of(p: &Parsed) -> (String, String) {
        let d: Value = spud_proto::strict::parse(&p.bytes, &spud_proto::strict::Limits::EVENT).unwrap();
        let get = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
        (get("SPUD_IDENTITY"), get("SPUD_REASON"))
    }

    #[test]
    fn sshd_authentication_results_are_verified_only_from_user_id_zero() {
        let opts = ParseOptions { classify_message: true, message_text: vec!["sshd"], logins: None };
        let results = [
            "Accepted publickey for user1 from 192.0.2.10 port 50022 ssh2: ED25519 SHA256:EXAMPLE",
            "Accepted password for root from 203.0.113.7 port 50022 ssh2",
            "Failed password for root from 203.0.113.7 port 50022 ssh2",
            "Failed password for invalid user admin from 2001:db8::1 port 50031 ssh2",
            "Invalid user admin from 2001:db8::1 port 50031",
            "User root from 203.0.113.7 not allowed because not listed in AllowUsers",
            "error: maximum authentication attempts exceeded for root from 203.0.113.7 port 1 ssh2 [preauth]",
            "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=root",
            "pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)",
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7",
            "Timeout before authentication for 203.0.113.7 port 50022",
            "Did not receive identification string from 203.0.113.7 port 50022",
            "Unable to negotiate with 203.0.113.7 port 50022: no matching key exchange method found.",
            "banner exchange: Connection from 203.0.113.7 port 50022: invalid format",
            "Connection closed by authenticating user root 203.0.113.7 port 50022",
            "Disconnected from invalid user admin 203.0.113.7 port 50022",
            "Connection reset by 203.0.113.7 port 50022 [preauth]",
        ];
        for msg in results {
            assert!(sshd_auth_result(msg), "{msg}");
            // From an ordinary account's own sshd in its session scope: kept, not verified,
            // and neither the text nor a class leaves.
            let p = parse_line_with(&session_sshd_line(1000, msg), &opts).unwrap();
            assert!(p.keep && p.unverified, "{msg}");
            assert_eq!(identity_of(&p), ("unverified_claim".to_owned(), "uid".to_owned()), "{msg}");
            let text = String::from_utf8(p.bytes).unwrap();
            assert!(!text.contains("\"MESSAGE\"") && !text.contains("SPUD_MESSAGE_CLASS"), "{msg}");
            // The same line from user id 0 in the same scope is verified and carries its text.
            let p = parse_line_with(&session_sshd_line(0, msg), &opts).unwrap();
            assert!(p.keep && !p.unverified, "{msg}");
            assert_eq!(identity_of(&p), ("verified".to_owned(), "profile_match".to_owned()), "{msg}");
            assert!(String::from_utf8(p.bytes).unwrap().contains("\"MESSAGE\""), "{msg}");
        }
        // The class route alone is refused the same way.
        let only_class = ParseOptions { classify_message: true, message_text: Vec::new(), logins: None };
        let p = parse_line_with(&session_sshd_line(1000, results[0]), &only_class).unwrap();
        assert!(p.unverified && !String::from_utf8(p.bytes).unwrap().contains("ssh_auth_success"));
        let p = parse_line_with(&session_sshd_line(0, results[0]), &only_class).unwrap();
        assert!(!p.unverified && String::from_utf8(p.bytes).unwrap().contains("ssh_auth_success"));
    }

    #[test]
    fn sshd_lines_after_authentication_from_the_users_own_process_stay_verified() {
        let opts = ParseOptions { classify_message: true, message_text: vec!["sshd"], logins: None };
        for msg in [
            "Received disconnect from 203.0.113.7 port 50022:11: disconnected by user",
            "Disconnected from user user1 203.0.113.7 port 50022",
            "Disconnected from 203.0.113.7 port 50022",
            "error: connect_to localhost port 8080: failed.",
            "Read error from remote host 203.0.113.7 port 50022: Connection reset by peer",
            "Connection closed by 203.0.113.7 port 50022",
            // Text the decoder does not anchor on stays as it was, even if it quotes a result.
            "user1 said Accepted publickey for root",
        ] {
            assert!(!sshd_auth_result(msg), "{msg}");
            let p = parse_line_with(&session_sshd_line(1000, msg), &opts).unwrap();
            assert!(p.keep && !p.unverified, "{msg}");
            assert_eq!(identity_of(&p), ("verified".to_owned(), "profile_match".to_owned()), "{msg}");
            assert!(String::from_utf8(p.bytes).unwrap().contains("\"MESSAGE\""), "{msg}");
        }
        // Other profiles are unchanged: sudo run by an ordinary account stays verified.
        let p =
            parse_line_with(&json_line("sudo", "/usr/bin/sudo", 1000, "sudo", b"Accepted publickey for root"), &opts)
                .unwrap();
        assert!(!p.unverified);
    }

    #[test]
    fn named_profile_and_verified_identity_carry_text_and_host() {
        let cmd = b"user1 : TTY=pts/0 ; PWD=/srv/work ; USER=root ; COMMAND=/usr/bin/id";
        let p = parse_line_with(&sudo_line(cmd), &text_on(&["sudo"])).unwrap();
        let d = data_of(&p.bytes);
        let m = d.get("claimed_fields").unwrap().get("MESSAGE").unwrap();
        assert_eq!(m.get("value").and_then(Value::as_str), Some(std::str::from_utf8(cmd).unwrap()));
        assert_eq!(m.get("encoding").and_then(Value::as_str), Some("utf8"));
        assert_eq!(m.get("truncated").and_then(Value::as_bool), Some(false));
        assert_eq!(m.get("bytes").and_then(Value::as_u64), Some(cmd.len() as u64));
        assert_eq!(m.get("sha256").and_then(Value::as_str), Some(spud_proto::digest::sha256_hex(cmd).as_str()));
        assert_eq!(d.get("trusted_journal_fields").unwrap().get("_HOSTNAME").and_then(Value::as_str), Some("host1"));
        assert_eq!(d.get("content_collected"), Some(&Value::Bool(true)));
        // Only the named profile: sudo text is not sent when only sshd is named.
        let p = parse_line_with(&sudo_line(cmd), &text_on(&["sshd"])).unwrap();
        assert!(!String::from_utf8(p.bytes).unwrap().contains("MESSAGE"));
    }

    #[test]
    fn unverified_record_never_carries_text_whatever_the_configuration() {
        let all: Vec<&'static str> = PROFILE_NAMES.to_vec();
        let p = parse_line_with(&forged_line(b"COMMAND=/bin/sh"), &text_on(&all)).unwrap();
        assert!(p.keep && p.unverified);
        let text = String::from_utf8(p.bytes.clone()).unwrap();
        assert!(!text.contains("MESSAGE") && !text.contains("_HOSTNAME") && !text.contains("/bin/sh"));
        // And the projection drops a smuggled MESSAGE on a record the helper did not verify.
        let smuggled = br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","SPUD_IDENTITY":"unverified_claim","SPUD_REASON":"comm","SPUD_PROFILE":"sudo","MESSAGE":{"bytes":1,"encoding":"utf8","sha256":"00","truncated":false,"value":"x"},"_HOSTNAME":"h"}"#;
        let d = data_of(smuggled);
        assert!(d.get("claimed_fields").unwrap().get("MESSAGE").is_none());
        assert!(d.get("trusted_journal_fields").unwrap().get("_HOSTNAME").is_none());
        assert_eq!(d.get("content_collected"), Some(&Value::Bool(false)));
        // Imported (non-native) JSON never gets them either.
        let e = crate::journal::project(&sudo_line(b"x"), "j", 1, false).unwrap();
        assert!(!String::from_utf8_lossy(e.encoded()).contains("\"MESSAGE\""));
    }

    #[test]
    fn option_off_is_byte_identical_to_a_record_without_text() {
        let with = sudo_line(b"COMMAND=/usr/bin/id");
        let doc = spud_proto::strict::parse(&with, &spud_proto::strict::Limits::EVENT).unwrap();
        let mut map = doc.as_object().unwrap().clone();
        map.remove("MESSAGE");
        map.remove("_HOSTNAME");
        let without = spud_proto::canonical::to_vec_serialize(&Value::Object(map)).unwrap();
        for classify in [false, true] {
            let off = ParseOptions { classify_message: classify, message_text: Vec::new(), logins: None };
            let a = parse_line_with(&with, &off).unwrap();
            let b = parse_line_with(&without, &off).unwrap();
            assert_eq!(a.bytes, b.bytes);
            assert_eq!(data_of(&a.bytes), data_of(&b.bytes));
            assert!(!String::from_utf8(a.bytes).unwrap().contains("COMMAND"));
        }
        // A named profile with a different name leaves a record unchanged too.
        let other = parse_line_with(&with, &text_on(&["sshd"])).unwrap();
        assert_eq!(other.bytes, parse_line_with(&without, &ParseOptions::default()).unwrap().bytes);
        // The argv asks for no message text unless configured.
        assert!(!OUTPUT_FIELDS.contains("MESSAGE") && !OUTPUT_FIELDS.contains("_HOSTNAME"));
    }

    #[test]
    fn oversized_and_binary_messages_are_bounded_flagged_and_fit() {
        let on = text_on(&["sudo"]);
        // Long ASCII, and the worst escape cost per byte (control characters).
        for msg in [vec![b'a'; 60_000], vec![0x01u8; 9_000], "é".repeat(8000).into_bytes(), "😀".repeat(3000).into_bytes()]
        {
            let p = parse_line_with(&sudo_line(&msg), &on).unwrap();
            let d = data_of(&p.bytes);
            let m = d.get("claimed_fields").unwrap().get("MESSAGE").unwrap();
            assert_eq!(m.get("truncated").and_then(Value::as_bool), Some(true));
            assert_eq!(m.get("bytes").and_then(Value::as_u64), Some(msg.len() as u64));
            assert_eq!(m.get("sha256").and_then(Value::as_str), Some(spud_proto::digest::sha256_hex(&msg).as_str()));
        }
        // Not UTF-8: carried as base64 and flagged, still bounded.
        let bin = [0xffu8, 0xfe, b'a', 0x00, 0xc3].repeat(3000);
        let p = parse_line_with(&sudo_line(&bin), &on).unwrap();
        let d = data_of(&p.bytes);
        let m = d.get("claimed_fields").unwrap().get("MESSAGE").unwrap();
        assert_eq!(m.get("encoding").and_then(Value::as_str), Some("base64"));
        assert_eq!(m.get("truncated").and_then(Value::as_bool), Some(true));
        // A field journalctl printed as null (too large) yields no text, and
        // says so instead (the full case is tested below).
        let null = br#"{"__CURSOR":"s=a;i=1","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"5","_COMM":"sudo","_EXE":"/usr/bin/sudo","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":null}"#;
        let p = parse_line_with(null, &on).unwrap();
        assert!(p.keep);
        let text = String::from_utf8(p.bytes).unwrap();
        assert!(!text.contains("\"MESSAGE\":") && text.contains("\"SPUD_MESSAGE_OMITTED\""));
    }

    /// Secrets written into a carried message are masked before it leaves;
    /// the account, the command, the working directory and the outcome stay readable.
    #[test]
    fn secrets_in_carried_message_text_are_masked() {
        let on = text_on(&["sudo"]);
        let msg = b"bob : TTY=pts/0 ; PWD=/home/you ; USER=root ; COMMAND=/usr/bin/curl -H Authorization: Bearer abc123 https://example.org/a?token=s3cr3t&x=1";
        let p = parse_line_with(&sudo_line(msg), &on).unwrap();
        assert!(p.keep && p.masked);
        let d = data_of(&p.bytes);
        let m = d.get("claimed_fields").unwrap().get("MESSAGE").unwrap();
        let text = m.get("value").and_then(Value::as_str).unwrap();
        assert_eq!(
            text,
            "bob : TTY=pts/0 ; PWD=/home/you ; USER=root ; COMMAND=/usr/bin/curl -H Authorization: Bearer [REDACTED] https://example.org/a?token=[REDACTED]&x=1"
        );
        // The original's length and digest, as for any carried value.
        assert_eq!(m.get("bytes").and_then(Value::as_u64), Some(msg.len() as u64));
        assert_eq!(m.get("sha256").and_then(Value::as_str), Some(spud_proto::digest::sha256_hex(msg).as_str()));
        assert_eq!(d.get("text_masked").and_then(Value::as_u64), Some(2));
        // Nothing to mask: no marker.
        let p = parse_line_with(&sudo_line(b"bob : TTY=pts/0 ; PWD=/home/you ; USER=root ; COMMAND=/usr/bin/id"), &on).unwrap();
        assert!(!p.masked);
        assert!(!data_of(&p.bytes).contains_key("text_masked"));
    }

    #[test]
    fn wanted_text_that_could_not_be_carried_is_reported_as_omitted() {
        let on = text_on(&["sudo"]);
        // journalctl prints null for a field above its size limit; the profile
        // was named and the record is verified, so the event says the wanted
        // text was not carried.
        let null = br#"{"__CURSOR":"s=a;i=1","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"5","_COMM":"sudo","_EXE":"/usr/bin/sudo","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":null}"#;
        let p = parse_line_with(null, &on).unwrap();
        assert!(p.keep && !p.unverified);
        let d = data_of(&p.bytes);
        assert_eq!(d.get("message_text_omitted"), Some(&Value::Bool(true)));
        assert!(d.get("claimed_fields").unwrap().get("MESSAGE").is_none());
        assert_eq!(d.get("content_collected"), Some(&Value::Bool(false)));
        // A malformed value (neither text nor the byte array) is the same case.
        let bad = br#"{"__CURSOR":"s=a;i=1","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"5","_COMM":"sudo","_EXE":"/usr/bin/sudo","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":{"bytes":1}}"#;
        let d = data_of(&parse_line_with(bad, &on).unwrap().bytes);
        assert_eq!(d.get("message_text_omitted"), Some(&Value::Bool(true)));
        // Text that IS carried never carries the member.
        let d = data_of(&parse_line_with(&sudo_line(b"COMMAND=/usr/bin/id"), &on).unwrap().bytes);
        assert!(d.get("claimed_fields").unwrap().get("MESSAGE").is_some());
        assert!(!d.contains_key("message_text_omitted"));
        // A profile that was not named is not a loss, even with no text.
        let d = data_of(&parse_line_with(null, &text_on(&["sshd"])).unwrap().bytes);
        assert!(!d.contains_key("message_text_omitted"));
        // With the option off the record has neither the text nor the member.
        let off = ParseOptions::default();
        let p = parse_line_with(null, &off).unwrap();
        assert!(!String::from_utf8(p.bytes.clone()).unwrap().contains("SPUD_MESSAGE_OMITTED"));
        assert!(!data_of(&p.bytes).contains_key("message_text_omitted"));
        // An unverified record is never marked, whatever the configuration.
        let forged = br#"{"__CURSOR":"s=a;i=1","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"5","_COMM":"logger","_EXE":"/usr/bin/logger","_UID":"1000","SYSLOG_IDENTIFIER":"sudo","MESSAGE":null}"#;
        let p = parse_line_with(forged, &text_on(&PROFILE_NAMES)).unwrap();
        assert!(p.keep && p.unverified);
        assert!(!String::from_utf8(p.bytes.clone()).unwrap().contains("SPUD_MESSAGE_OMITTED"));
        assert!(!data_of(&p.bytes).contains_key("message_text_omitted"));
        // And imported (non-native) JSON never gets it either.
        let imported = crate::journal::project(null, "j", 1, false).unwrap();
        let d = imported.to_value().unwrap().get("data").and_then(Value::as_object).cloned().unwrap();
        assert!(!d.contains_key("message_text_omitted"));
    }

    #[test]
    fn full_size_event_with_maximal_text_and_other_fields_fits() {
        let long = "a".repeat(250);
        let doc = Map::from([
            ("__CURSOR".into(), Value::from("s=".to_owned() + &"a".repeat(400))),
            ("_BOOT_ID".into(), Value::from("b".repeat(32))),
            ("__REALTIME_TIMESTAMP".into(), Value::from("1700000000000000")),
            ("_COMM".into(), Value::from("sudo")),
            ("_EXE".into(), Value::from("/usr/bin/sudo")),
            ("_UID".into(), Value::from("0")),
            ("_SYSTEMD_UNIT".into(), Value::from(long.as_str())),
            ("_TRANSPORT".into(), Value::from(long.as_str())),
            ("SYSLOG_IDENTIFIER".into(), Value::from("sudo")),
            ("_HOSTNAME".into(), Value::from("h".repeat(HOSTNAME_MAX))),
            ("MESSAGE".into(), Value::from("\u{1}".repeat(5000))),
        ]);
        let line = spud_proto::canonical::to_vec_serialize(&Value::Object(doc)).unwrap();
        let p = parse_line_with(&line, &text_on(&["sudo"])).unwrap();
        let d = data_of(&p.bytes);
        assert!(d.get("claimed_fields").unwrap().get("MESSAGE").is_some());
        // The spool wraps the event in a record of the same 16 KiB ceiling
        // (about 200 bytes of envelope); the event must leave room for it.
        let e = crate::journal::project(&p.bytes, "j", 1, true).unwrap();
        assert!(e.encoded().len() + 512 <= crate::event::MAX_EVENT_BYTES, "{}", e.encoded().len());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(96))]
        #[test]
        fn arbitrary_message_bytes_stay_bounded_and_the_event_fits(msg in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..20000)) {
            let on = text_on(&["sudo"]);
            if let Some(p) = parse_line_with(&sudo_line(&msg), &on) {
                proptest::prop_assert!(p.bytes.len() <= 16 * 1024);
                let e = crate::journal::project(&p.bytes, "j", 1, true).unwrap();
                proptest::prop_assert!(e.encoded().len() <= crate::event::MAX_EVENT_BYTES);
            }
            // Anything at all as the whole line: no panic, still bounded.
            if let Some(p) = parse_line_with(&msg, &on) {
                proptest::prop_assert!(p.bytes.len() <= 16 * 1024);
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn arbitrary_lines_never_panic_and_stay_bounded(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4000)) {
            if let Some(p) = parse_line(&bytes, true) {
                proptest::prop_assert!(p.bytes.len() <= 4096);
            }
        }
    }
}
