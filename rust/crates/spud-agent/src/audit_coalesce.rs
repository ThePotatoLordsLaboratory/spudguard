//! Repeated audit records: send every new record group in full, count the
//! repeats (the `audit_exec` option `coalesce_seconds`, off by default).
//!
//! A busy machine runs the same few commands many times a second, mostly inside
//! short SSH sessions of a few service accounts, and writes session accounting,
//! unit starts and stops and watched system calls for each of them. Sending
//! each one in full fills the manager's store in days; dropping by an
//! allow-list of programs would hide an attacker who runs an allowed program.
//! Instead, with the option on, the first record group of each *identity* in a
//! window is sent in full at once, exactly as without the option, and later ones
//! of the same identity in that window are counted. When the window ends (and at
//! a clean stop) one summary per identity that had repeats is sent. With the
//! option off nothing here runs: no table is created and every record is byte
//! for byte what it was.
//!
//! # What may be counted: an allow-list of record-type sets
//!
//! A group may be counted only when its record types match one of the sets in
//! [`COUNTABLE`]; a group of any other shape, including one carrying a record
//! type nobody listed, is always sent in full. The sets:
//!
//! A system call group is closed by its `PROCTITLE` (the audit daemon's log has
//! no `EOE`) or, in a feed that carries one, by its `EOE` (see
//! [`crate::audit_exec`]); either may be counted, and `EOE` is then allowed but
//! not required.
//!
//! * `command`: an `execve`/`execveat` group with SYSCALL and EXECVE and
//!   otherwise only CWD, PATH, PROCTITLE, EOE and BPRM_FCAPS records (the kernel
//!   adds BPRM_FCAPS when the program file carries capabilities; its masks are in
//!   the event as `bprm_fcaps` and so in the identity: other capabilities, other
//!   identity);
//! * `exec_not_found`: a failed `execve`/`execveat` group with SYSCALL and otherwise
//!   only CWD, PATH, PROCTITLE and EOE (no EXECVE: the kernel writes none for a
//!   call that never loaded a program) whose exit is exactly -2, "no such file or
//!   directory". This is the one failure that is counted, and the reason is narrow:
//!   a shell or `env` looking a program up along `PATH` tries every directory before
//!   the one that has it, and each try that misses is such a call; the same miss by
//!   the same caller for the same path is not new information. Its identity is that
//!   of a command (the calling program, every id, the session flag, the terminal
//!   kind, the key, the working directory, the path that was tried and its PATH
//!   records, the exit code), so a miss for another path, by another caller or
//!   account, is sent in full at once. Every other failed exec ("permission
//!   denied" -13, "operation not permitted" -1, any other code) is never counted;
//! * `syscall`: any other system call group with SYSCALL and otherwise only CWD,
//!   PATH, PROCTITLE and EOE (no EXECVE; a successful exec without its EXECVE
//!   record is never complete, so it cannot get here);
//! * `bpf`: a `bpf` call group with BPF and SYSCALL and otherwise only PROCTITLE
//!   and EOE; or a single `BPF` record written on its own (no
//!   SYSCALL, no EOE: the kernel does this when no audit rule covers the call, and
//!   when a program is unloaded outside a system call). The kernel writes no result
//!   in a BPF record, only the program number and the operation, so success is
//!   implied; the operation must be `LOAD` or `UNLOAD` and is part of the identity;
//! * `login`: the kernel's `LOGIN` record with the call that set the login id
//!   (`LOGIN, SYSCALL, PROCTITLE`, `EOE` allowed), the call successful as for
//!   `syscall` and the `LOGIN` record saying `res=1`. Its identity has the old and
//!   new login id, the result, the calling program, the terminal kind and every
//!   id; the old and new session numbers (`login_record.old_ses`, `.ses`) are
//!   reduced to set or unset, and the summary lists the distinct new session
//!   numbers as for commands;
//! * `session`: a single session accounting or credential record, one of
//!   `USER_ACCT`, `USER_START`, `USER_END`, `CRED_ACQ`, `CRED_DISP`, `CRED_REFR`;
//! * `unit`: a single `SERVICE_START` or `SERVICE_STOP` record;
//! * `user_cmd`: a single `USER_CMD` record (a command run through sudo). Its
//!   identity has the account and every id it ran with, the command (redacted, as
//!   every command), the working directory, the terminal kind, the program and the
//!   result. A `USER_CMD` record with a member this parser does not read is never
//!   counted: what it said could not be part of its identity.
//!
//! On top of its shape a group must be complete and successful: assembled
//! complete (`assembly_complete`), no decode error, rendered at full size
//! (`truncated` false), no capture-all record; a system call group must report
//! `success` = yes and, for `command`, exit 0, for the others an exit that is not
//! negative (there the exit is the call's return value, such as a file
//! descriptor, not a status; it stays in the identity), except `exec_not_found`
//! above; a single record must say `res=success` (a lone `BPF` record: see
//! above). So these are always sent in full: any failure (`res=failed`,
//! `success=no` other than the program not found, a negative or, for a command,
//! non-zero exit, a `LOGIN` record with `res=0`, or no result at
//! all); every account and group change (`ADD_USER`, `DEL_USER`, `ADD_GROUP`,
//! `DEL_GROUP`, `USER_MGMT`, `GRP_MGMT`, `USER_CHAUTHTOK`, `CHUSER_ID`,
//! `CHGRP_ID`, ...); every anomaly and integrity record (`ANOM_*`, including the
//! capture-all `ANOM_PROMISCUOUS`, `INTEGRITY_*`, `AVC`, `SECCOMP`,
//! `KERN_MODULE`, `CONFIG_CHANGE`, `DAEMON_*`, `SYSTEM_BOOT`, `SYSTEM_SHUTDOWN`,
//! `TIME_*`); the other login and authentication records (`USER_LOGIN`,
//! `USER_LOGOUT`, `USER_AUTH`, `USER_ERR`, `CRYPTO_*`, ...); the kernel's `LOGIN`
//! record written alone; a group with any further record type (`SOCKADDR`, ...);
//! the rest of a call whose leading record was sent as written alone
//! (`after_lone_record`); and everything that was never counted: an incomplete,
//! timed-out, evicted, truncated or failed-assembly group, an orphan and a late
//! component.
//!
//! # Identity
//!
//! Everything a rule or a person could tell apart. The identity is the SHA-256
//! (`identity_sha256`) of the full event's own `data` (the exact record the
//! manager would have received, at its full size) with only the members changed
//! that differ for every occurrence and on whose value no rule can match:
//!
//! * removed, all sets: `serial` (the audit serial number, a counter the kernel
//!   increments for every audit event); `start_offset` and `epoch` (where the
//!   group sits in the log file); `process.pid` and `process.ppid` (process ids);
//! * replaced, all sets: `process.ses`, the session number. The kernel gives
//!   every login a new number from one counter, so a service account that logs in
//!   every few seconds runs the same command under a new number each time. The
//!   identity keeps only whether there is a session: `"set"`, or `"unset"` when
//!   the record says 4294967295 (no session) or has none. `auid`, the account
//!   that logged in, and every other id stay as they are;
//! * replaced, `login`: `login_record.ses` and `login_record.old_ses`, the same
//!   way (the session it set is new every time);
//! * reduced, all sets: a pseudo-terminal number (`pts3`, `/dev/pts/3`), which
//!   is handed out per login like the session number, becomes its kind (`pts#`,
//!   `/dev/pts/#`), in `process.tty`, `user_record.terminal` and
//!   `login_record.tty`. Every other terminal (`(none)`, `ssh`, `cron`, `tty1`,
//!   ...) stays as it is.
//!
//! No other per-occurrence counter reaches the event: the `BPF` record's
//! `prog-id` (a counter per loaded program) and the system call arguments
//! (`a0`..`a3`) are not read into it. A `SERVICE_START`/`SERVICE_STOP` event
//! carries the unit's name (`user_record.unit`), so each unit is its own
//! identity and a newly installed unit's first start is sent in full at once.
//!
//! So the identity covers, among the rest: the record types present
//! (`record_types`) and their count (`records`); the program (`executable.path`,
//! `process.comm`, `path_matches_comm`, and the executed file's `inode`, `dev`,
//! `mode`, owner and name, so a replaced binary is a new identity); every id
//! (`auid`, `uid`, `euid`, `suid`, `fsuid`, `gid`, `egid`, `sgid`, `fsgid`); the
//! terminal kind; the audit key (`key`); `arch` and `syscall`; success and the
//! exit code; the working directory (`cwd`); the argument record (`argc`, the
//! kept redacted arguments, their count, the redaction counts, and
//! `argv.redacted_sha256`); every PATH item; and for a session record the
//! operation, the account, the program, the terminal kind, the remote address
//! and host name and the result, so a login from another address or to another
//! account is a new identity and is sent in full at once; the redaction policy;
//! the collector and boot ids.
//!
//! # Bounds
//!
//! At most [`MAX_IDENTITIES`] identities are tracked per source (a busy host has
//! 650 or more live identities an hour, most of them once each). A row costs
//! about 2 KB of state (the identity's fields, about the size of the full event)
//! and about 0.3 KB of memory (the stored fields are read only for rows due a
//! summary), so a full table is about 4 MB of state and 0.6 MB of memory. The
//! supervisor keeps the table in memory from one collection to the next while
//! each collection commits it (so it is what the state file holds); it then reads
//! only the fields of the rows due a summary, and a collection writes only the
//! rows it created, changed or removed. A collection that does not commit, and a
//! clean stop, drop the kept table, and the next collection reads it again. When the table is full a new identity is sent in full and
//! not tracked (never dropped), and counted as `untracked` in the source's
//! health (`audit_coalesce` in the rich health record). At most
//! [`FLUSH_PER_POLL`] window summaries are sent per collection, oldest window
//! first; a later summary waits for the next one.
//!
//! # A summary
//!
//! An `audit` event, always retain-only (never eligible for detection by
//! itself, whatever `detect` says), with `record` = `coalesced_summary`;
//! `coalesce_set`, the set it was counted under; the identity's fields
//! (`identity`, the full event's data with the members above changed; when that
//! would not fit the event size, only the record types, program, ids, terminal,
//! key, working directory, session record and login record, with `identity_truncated` = true);
//! `identity_sha256`; `repeats_event_id`, the event id of the full event that
//! opened the window; `repeat_count`, the groups counted (not including that full
//! one); `first_ms` and `last_ms`, the audit time stamps of the first and last
//! counted group; `window_start_ms` and `window_end_ms` (the agent's clock);
//! `closed_by`, `window_end` or `stop`; and the sessions of the counted groups:
//! `sessions`, the number of distinct session numbers, `session_list`, the first
//! [`MAX_LISTED_SESSIONS`] of them in the order seen, `sessions_more`, true when
//! there were more than listed, and `sessions_exact`. The count is exact while
//! every number seen is listed, or when each new one is higher than all before
//! (the kernel hands them out in rising order); it remembers also the last
//! [`MAX_LISTED_SESSIONS`] distinct numbers, and a lower number that is in
//! neither list cannot be told from one seen before: it is then not counted
//! again and `sessions_exact` is false (the count is then a lower bound). A
//! group without a session adds nothing (`sessions` 0, an empty list). For a
//! `login` group the session is the one its `LOGIN` record set.
//!
//! # Nothing is ever unaccounted for
//!
//! Every record group read from the log that may be counted ends up in an event
//! that was sent in full or in a summary that is sent, after a crash at any
//! point. The argument uses only the durability the source already has: one
//! collection is (1) read and decide in memory, (2) admit the events to the
//! spool in one transaction, (3) commit the cursor together with this table, in
//! one transaction ([`crate::tail::LineConsumer::checkpoint`]).
//!
//! * A count is durable only in the transaction that moves the cursor past the
//!   record it counts. A crash before (3) loses the in-memory counts *and*
//!   leaves the cursor before those records, so they are read again.
//! * A full event is admitted in (2), before the cursor passes its record in (3).
//!   A counted group's full event is never built: its decision needs only its
//!   data, which is rendered exactly as the full event's.
//! * A summary is built only from the table as it was committed (the windows
//!   that ended before this collection read anything, or that a stop sealed),
//!   or, when a later record of the same identity closes a window, from that
//!   committed row plus the counts of records earlier in the same read. It is
//!   admitted in (2); its row is deleted in (3). A crash between the two leaves
//!   the row; the next collection builds the identical summary (same content,
//!   same event id), which the spool de-duplicates.
//! * The cursor of an audit source can be held behind records that were
//!   already decided (an earlier record group still assembling). Those records
//!   are read again by the next collection, which neither counts nor sends them
//!   again: the source saves, in the same transaction, where it stopped reading
//!   and which groups it left open, and a group closed before that point is
//!   passed over before it reaches this table ([`crate::audit_exec`] explains
//!   why that is exact). An earlier version saved each decision instead
//!   (`endpoint_audit_coalesce_decided`); rows it left are still honoured and
//!   are deleted once the cursor passes them, and no new ones are written.
//! * A clean stop first marks every row sealed (committed), then admits their
//!   summaries, then deletes the rows. A crash after the first step leaves
//!   sealed rows, which the next collection summarizes first (`closed_by` =
//!   `stop`, the same content as at the stop); after the second, the repeat is
//!   de-duplicated.
//! * The session numbers are part of the same row and are saved in the same
//!   transaction as the count, so a crash loses none of them either: a session
//!   is missing from `session_list` only because the list is full
//!   (`sessions_more`), and from the count only as said above
//!   (`sessions_exact` false). When a repeated collection sends in full a group
//!   that a first attempt had counted (below), that group's session is in the
//!   full event, not in a summary.
//!
//! Decisions depend only on the committed table, the records read and the
//! collection time, and a later time can only end more windows. A collection
//! repeated after a crash at a later time can therefore count a record that
//! the first attempt sent in full, or the reverse when a window ended between
//! the two: a record can then be represented twice (in full and in a count),
//! never zero times. Turning the option off, or removing the source, sends the
//! summaries of the rows left behind.
use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, EventSink, MAX_EVENT_BYTES, Route, Source, int, uint},
};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};

/// Shortest and longest window (`coalesce_seconds`; 0 is off).
pub const MIN_SECONDS: u32 = 60;
pub const MAX_SECONDS: u32 = 3600;
/// Identities tracked per source.
pub const MAX_IDENTITIES: usize = 2048;
/// Window summaries sent per collection.
pub const FLUSH_PER_POLL: usize = 8;
/// Decisions kept for record groups the cursor has not yet passed.
pub const MAX_DECIDED: usize = 1024;
/// Session numbers listed in a summary (and the recent ones remembered).
pub const MAX_LISTED_SESSIONS: usize = 8;
/// The audit value for "no session".
const NO_SESSION: u64 = 4_294_967_295;

/// One record-type set whose complete, successful groups may be counted.
#[derive(Debug)]
pub struct Countable {
    /// Its name, carried in the summary (`coalesce_set`).
    pub name: &'static str,
    /// How the group may have been closed (`completion`): by its `PROCTITLE` or
    /// its `EOE` for a system call group, `single` for a record written alone.
    pub completions: &'static [&'static str],
    /// Record types the group must have.
    pub required: &'static [&'static str],
    /// The only record types it may have (for a single record: one of these).
    pub allowed: &'static [&'static str],
    /// What the group must say on top of its shape.
    pub rule: Rule,
}

/// What a group of a countable set must say on top of its record types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// A system call group whose call succeeded: `success` yes, and exit 0 for an
    /// exec (`exec`), otherwise an exit that is not negative. `exec` says whether
    /// the call must be an exec or must not be one.
    Call { exec: bool },
    /// A failed exec that did not find its program: `success` no and exit exactly
    /// -2 ("no such file or directory"). Every other failure is never counted.
    ExecNotFound,
    /// The kernel's `LOGIN` record with the call that set the login id: the call
    /// succeeded (as for [`Rule::Call`]) and the `LOGIN` record says `res=1`.
    Login,
    /// One record written alone that says `res=success`.
    Single,
    /// One `BPF` record written alone, `op` `LOAD` or `UNLOAD`.
    LoneBpf,
}

/// How a system call group may have been closed to be counted.
const CALL_END: &[&str] = &["proctitle", "eoe"];

/// The allow-list. A group that matches none of these is always sent in full.
pub const COUNTABLE: [Countable; 9] = [
    Countable {
        name: "command",
        completions: CALL_END,
        required: &["EXECVE", "SYSCALL"],
        allowed: &["BPRM_FCAPS", "CWD", "EOE", "EXECVE", "PATH", "PROCTITLE", "SYSCALL"],
        rule: Rule::Call { exec: true },
    },
    Countable {
        name: "exec_not_found",
        completions: CALL_END,
        required: &["SYSCALL"],
        allowed: &["CWD", "EOE", "PATH", "PROCTITLE", "SYSCALL"],
        rule: Rule::ExecNotFound,
    },
    Countable {
        name: "syscall",
        completions: CALL_END,
        required: &["SYSCALL"],
        allowed: &["CWD", "EOE", "PATH", "PROCTITLE", "SYSCALL"],
        rule: Rule::Call { exec: false },
    },
    Countable {
        name: "bpf",
        completions: CALL_END,
        required: &["BPF", "SYSCALL"],
        allowed: &["BPF", "EOE", "PROCTITLE", "SYSCALL"],
        rule: Rule::Call { exec: false },
    },
    Countable {
        name: "login",
        completions: CALL_END,
        required: &["LOGIN", "SYSCALL"],
        allowed: &["EOE", "LOGIN", "PROCTITLE", "SYSCALL"],
        rule: Rule::Login,
    },
    Countable {
        name: "bpf",
        completions: &["single"],
        required: &[],
        allowed: &["BPF"],
        rule: Rule::LoneBpf,
    },
    Countable {
        name: "session",
        completions: &["single"],
        required: &[],
        allowed: &["CRED_ACQ", "CRED_DISP", "CRED_REFR", "USER_ACCT", "USER_END", "USER_START"],
        rule: Rule::Single,
    },
    Countable {
        name: "unit",
        completions: &["single"],
        required: &[],
        allowed: &["SERVICE_START", "SERVICE_STOP"],
        rule: Rule::Single,
    },
    Countable {
        name: "user_cmd",
        completions: &["single"],
        required: &[],
        allowed: &["USER_CMD"],
        rule: Rule::Single,
    },
];

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS endpoint_audit_coalesce(source TEXT NOT NULL,identity TEXT NOT NULL,full_event_id TEXT NOT NULL,window_start_ms INTEGER NOT NULL,window_end_ms INTEGER NOT NULL,count INTEGER NOT NULL CHECK(count>=0),first_ms INTEGER,last_ms INTEGER,sealed INTEGER NOT NULL DEFAULT 0,fields BLOB NOT NULL,kind TEXT NOT NULL DEFAULT 'command',sessions INTEGER NOT NULL DEFAULT 0,ses_listed TEXT NOT NULL DEFAULT '',ses_recent TEXT NOT NULL DEFAULT '',ses_high INTEGER,ses_inexact INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(source,identity)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS endpoint_audit_coalesce_decided(source TEXT NOT NULL,epoch INTEGER NOT NULL,start INTEGER NOT NULL,counted INTEGER NOT NULL,PRIMARY KEY(source,epoch,start)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS endpoint_audit_coalesce_stats(source TEXT PRIMARY KEY,untracked INTEGER NOT NULL DEFAULT 0,summaries INTEGER NOT NULL DEFAULT 0,repeats INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;";
/// Columns added after the first version of the table (added in place to a table
/// written by it; its rows were all plain commands with no session list).
const ADDED: [(&str, &str); 6] = [
    ("kind", "TEXT NOT NULL DEFAULT 'command'"),
    ("sessions", "INTEGER NOT NULL DEFAULT 0"),
    ("ses_listed", "TEXT NOT NULL DEFAULT ''"),
    ("ses_recent", "TEXT NOT NULL DEFAULT ''"),
    ("ses_high", "INTEGER"),
    ("ses_inexact", "INTEGER NOT NULL DEFAULT 0"),
];
/// The row's columns after `identity`, in [`Entry`] order.
const COLS: &str = "full_event_id,window_start_ms,window_end_ms,count,first_ms,last_ms,sealed,kind,sessions,ses_listed,ses_recent,ses_high,ses_inexact";

fn ensure_schema(db: &Connection) -> Result<(), AgentError> {
    db.execute_batch(SCHEMA)?;
    let have: Vec<String> = {
        let mut st = db.prepare("SELECT name FROM pragma_table_info('endpoint_audit_coalesce')")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    for (name, def) in ADDED {
        if !have.iter().any(|h| h == name) {
            db.execute_batch(&format!("ALTER TABLE endpoint_audit_coalesce ADD COLUMN {name} {def};"))?;
        }
    }
    Ok(())
}

/// Whether the coalescing tables exist (they never do unless the option was on).
pub fn present(db: &Connection) -> Result<bool, AgentError> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='endpoint_audit_coalesce')",
        [],
        |r| r.get(0),
    )?)
}

/// The set a group, rendered at full size, may be counted under; `None` means it
/// is always sent in full. `reason` is how it was closed, `exec` whether its
/// system call is an exec.
pub fn eligible(data: &Map, reason: &str, exec: bool) -> Option<&'static Countable> {
    let types: Vec<&str> = match data.get("record_types") {
        Some(Value::Array(t)) => t.iter().map(Value::as_str).collect::<Option<_>>()?,
        _ => return None,
    };
    let common = data.get("completion").and_then(Value::as_str) == Some(reason)
        && data.get("assembly_complete") == Some(&Value::Bool(true))
        && data.get("truncated") == Some(&Value::Bool(false))
        && data.get("decode_errors").and_then(Value::as_i64) == Some(0)
        && data.get("promiscuous").is_none()
        && data.get("after_lone_record").is_none();
    if !common || types.is_empty() {
        return None;
    }
    // The first set whose shape fits and whose kind of call (an exec or not) is this
    // group's; its rule then decides.
    let set = COUNTABLE.iter().find(|s| {
        s.completions.contains(&reason)
            && types.iter().all(|t| s.allowed.contains(t))
            && s.required.iter().all(|r| types.contains(r))
            && match s.rule {
                Rule::Call { exec: must } => must == exec,
                Rule::ExecNotFound => exec,
                Rule::Login => !exec,
                Rule::Single | Rule::LoneBpf => types.len() == 1,
            }
    })?;
    let process = match data.get("process") {
        Some(Value::Object(p)) => p,
        _ => return None,
    };
    let exit = process.get("exit").and_then(Value::as_i64);
    let succeeded = process.get("success") == Some(&Value::Bool(true));
    let ok = match set.rule {
        Rule::Call { exec } => {
            data.get("user_record").is_none()
                && succeeded
                && if exec { exit == Some(0) } else { exit.is_some_and(|e| e >= 0) }
        }
        // The one failure that is counted: the program was not found (see the module
        // comment). No argument record, no other exit code, no other failure.
        Rule::ExecNotFound => {
            data.get("user_record").is_none()
                && data.get("argv").is_none()
                && process.get("success") == Some(&Value::Bool(false))
                && exit == Some(-2)
        }
        Rule::Login => {
            succeeded
                && exit.is_some_and(|e| e >= 0)
                && matches!(data.get("login_record"), Some(Value::Object(l))
                    if l.get("res").and_then(Value::as_str) == Some("success"))
        }
        // A lone BPF record carries no result: the kernel writes it only for a
        // program that was loaded or unloaded, so success is implied. Its
        // operation must be one of the two.
        Rule::LoneBpf => {
            data.get("records").and_then(Value::as_u64) == Some(1)
                && data.get("user_record").is_none()
                && matches!(data.get("bpf_record"), Some(Value::Object(b))
                    if matches!(b.get("op").and_then(Value::as_str), Some("LOAD" | "UNLOAD")))
        }
        Rule::Single => {
            data.get("records").and_then(Value::as_u64) == Some(1)
                && matches!(data.get("user_record"), Some(Value::Object(u))
                    if u.get("res").and_then(Value::as_str) == Some("success"))
        }
    };
    ok.then_some(set)
}

/// Whether an event's system call is `execve` or `execveat` (by its `process.arch`
/// and `process.syscall`), as [`eligible`] wants it.
pub fn exec_call(data: &Map) -> bool {
    let process = data.get("process");
    let arch = process.and_then(|p| p.get("arch")).and_then(Value::as_str);
    let nr = process.and_then(|p| p.get("syscall")).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
    crate::audit_exec::is_exec_syscall(arch, nr)
}

/// The session number of a group, when it has one: the new one a `LOGIN` record
/// set, otherwise the process's own.
pub fn session_of(data: &Map) -> Option<u32> {
    let ses = match data.get("login_record").and_then(|l| l.get("ses")) {
        Some(s) => s.as_u64()?,
        None => data.get("process")?.get("ses")?.as_u64()?,
    };
    (ses != NO_SESSION).then(|| u32::try_from(ses).ok()).flatten()
}
/// `"set"` or `"unset"` for a session number member.
fn set_or_unset(v: Option<&Value>) -> Value {
    let set = v.and_then(Value::as_u64).is_some_and(|s| s != NO_SESSION);
    Value::from(if set { "set" } else { "unset" })
}

/// A pseudo-terminal number reduced to its kind (`pts3` to `pts#`,
/// `/dev/pts/3` to `/dev/pts/#`); `None` for every other terminal.
fn terminal_kind(t: &str) -> Option<String> {
    let stem = t.trim_end_matches(|c: char| c.is_ascii_digit());
    (stem.len() < t.len() && (stem.ends_with("pts") || stem.ends_with("pts/"))).then(|| format!("{stem}#"))
}

/// The full event's data with the members that differ for every occurrence
/// removed or reduced (see the module comment).
pub fn identity_fields(data: &Map) -> Map {
    let mut fields = data.clone();
    for k in ["serial", "start_offset", "epoch"] {
        fields.remove(k);
    }
    if let Some(Value::Object(p)) = fields.get_mut("process") {
        p.remove("pid");
        p.remove("ppid");
        let ses = set_or_unset(p.get("ses"));
        p.insert("ses".into(), ses);
        if let Some(k) = p.get("tty").and_then(Value::as_str).and_then(terminal_kind) {
            p.insert("tty".into(), Value::from(k));
        }
    }
    if let Some(Value::Object(u)) = fields.get_mut("user_record")
        && let Some(k) = u.get("terminal").and_then(Value::as_str).and_then(terminal_kind)
    {
        u.insert("terminal".into(), Value::from(k));
    }
    if let Some(Value::Object(l)) = fields.get_mut("login_record") {
        for k in ["ses", "old_ses"] {
            let v = set_or_unset(l.get(k));
            l.insert(k.into(), v);
        }
        if let Some(k) = l.get("tty").and_then(Value::as_str).and_then(terminal_kind) {
            l.insert("tty".into(), Value::from(k));
        }
    }
    fields
}

/// Schema of the stored identity fields (the canonical encoder needs one).
const FIELDS_SCHEMA: &str = "spudguard.agent.coalesce_fields.v1";
fn encode(fields: &Map) -> Result<Vec<u8>, AgentError> {
    let limits = spud_proto::canonical::v2::V2Limits { max_bytes: MAX_EVENT_BYTES, ..Default::default() };
    let doc = Map::from([
        ("schema".into(), Value::from(FIELDS_SCHEMA)),
        ("fields".into(), Value::Object(fields.clone())),
    ]);
    Ok(spud_proto::canonical::v2::to_vec(&Value::Object(doc), &limits)?)
}
fn decode(bytes: &[u8]) -> Result<Map, AgentError> {
    let limits = spud_proto::strict::Limits::with_max_bytes(MAX_EVENT_BYTES)
        .max_depth(spud_proto::canonical::v2::MAX_DEPTH);
    let doc = spud_proto::strict::parse(bytes, &limits).map_err(|_| reject("audit_coalesce_state_invalid"))?;
    match (doc.get("schema").and_then(Value::as_str), doc.get("fields")) {
        (Some(FIELDS_SCHEMA), Some(Value::Object(m))) => Ok(m.clone()),
        _ => Err(reject("audit_coalesce_state_invalid")),
    }
}

/// The session numbers of one window's counted groups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Sessions {
    /// Distinct session numbers counted (a lower bound when not `exact`).
    count: u64,
    /// The first ones, in the order seen.
    listed: Vec<u32>,
    /// The last distinct ones seen, oldest first.
    recent: Vec<u32>,
    /// The highest seen.
    high: Option<u32>,
    exact: bool,
}
impl Sessions {
    fn note(&mut self, s: u32) {
        if self.listed.contains(&s) || self.recent.contains(&s) {
            return;
        }
        // Every number seen so far is listed, or this one is higher than all of
        // them: it is certainly new. Otherwise it cannot be told from one seen
        // before and is not counted again.
        let all_listed = usize::try_from(self.count).is_ok_and(|c| c <= self.listed.len());
        if all_listed || self.high.is_none_or(|h| s > h) {
            self.count = self.count.saturating_add(1);
            if self.listed.len() < MAX_LISTED_SESSIONS {
                self.listed.push(s);
            }
        } else {
            self.exact = false;
        }
        self.high = Some(self.high.map_or(s, |h| h.max(s)));
        self.recent.push(s);
        if self.recent.len() > MAX_LISTED_SESSIONS {
            self.recent.remove(0);
        }
    }
    fn more(&self) -> bool {
        usize::try_from(self.count).map_or(true, |c| c > self.listed.len())
    }
}
fn join(list: &[u32]) -> String {
    list.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
}
fn split(text: &str) -> Result<Vec<u32>, AgentError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let list = text
        .split(',')
        .map(|n| (n.len() <= 10).then(|| n.parse::<u32>().ok()).flatten())
        .collect::<Option<Vec<u32>>>()
        .ok_or_else(|| reject("audit_coalesce_state_invalid"))?;
    if list.len() > MAX_LISTED_SESSIONS {
        return Err(reject("audit_coalesce_state_invalid"));
    }
    Ok(list)
}

#[derive(Debug, Clone)]
struct Entry {
    full_event_id: String,
    window_start_ms: i64,
    window_end_ms: i64,
    count: u64,
    first_ms: Option<i64>,
    last_ms: Option<i64>,
    sealed: bool,
    kind: String,
    sessions: Sessions,
}

/// One row as read: the columns of [`COLS`] after the identity.
type RawRow = (String, i64, i64, i64, Option<i64>, Option<i64>, bool, String, i64, String, String, Option<i64>, bool);
fn raw_row(r: &spud_store::rusqlite::Row<'_>, at: usize) -> spud_store::rusqlite::Result<RawRow> {
    Ok((
        r.get(at)?,
        r.get(at + 1)?,
        r.get(at + 2)?,
        r.get(at + 3)?,
        r.get(at + 4)?,
        r.get(at + 5)?,
        r.get(at + 6)?,
        r.get(at + 7)?,
        r.get(at + 8)?,
        r.get(at + 9)?,
        r.get(at + 10)?,
        r.get(at + 11)?,
        r.get(at + 12)?,
    ))
}
fn entry(raw: RawRow) -> Result<Entry, AgentError> {
    let (full_event_id, window_start_ms, window_end_ms, count, first_ms, last_ms, sealed, kind, sessions, listed, recent, high, inexact) =
        raw;
    let bad = || reject("audit_coalesce_state_invalid");
    if !COUNTABLE.iter().any(|s| s.name == kind) {
        return Err(bad());
    }
    let sessions = Sessions {
        count: u64::try_from(sessions).map_err(|_| bad())?,
        listed: split(&listed)?,
        recent: split(&recent)?,
        high: high.map(u32::try_from).transpose().map_err(|_| bad())?,
        exact: !inexact,
    };
    Ok(Entry {
        full_event_id,
        window_start_ms,
        window_end_ms,
        count: u64::try_from(count).unwrap_or(0),
        first_ms,
        last_ms,
        sealed,
        kind,
        sessions,
    })
}

/// What to do with one eligible group.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Send it in full (first of its window, untracked, or decided so before).
    Send,
    /// Counted in its identity's window; nothing is sent for it.
    Counted,
}

/// One source's coalescing table for the length of one collection.
pub struct Coalescer {
    source: String,
    boot: String,
    /// 0: draining only (the option was turned off): nothing new is tracked.
    window_ms: i64,
    entries: BTreeMap<String, Entry>,
    /// Encoded identity fields: rows that may be summarized in this collection
    /// (loaded), and rows created by it (to insert).
    fields: BTreeMap<String, Vec<u8>>,
    created: BTreeSet<String>,
    dirty: BTreeSet<String>,
    removed: BTreeSet<String>,
    /// Decisions an earlier version saved for groups behind a held cursor (read
    /// only: they are no longer written, see "Nothing is ever unaccounted for").
    decided: BTreeMap<(i64, u64), bool>,
    flushed: bool,
    /// The configured window in seconds (to tell whether a kept table still fits).
    seconds: u32,
    /// Set when [`Self::checkpoint`] wrote this collection's changes.
    saved: bool,
    /// Position the cursor commits to: decisions before it are no longer needed.
    commit: Option<(i64, u64)>,
    untracked: u64,
    summaries: u64,
    repeats: u64,
}

impl Coalescer {
    /// Load the committed table of `source` as of collection time `now`.
    /// `seconds` is the configured window, or 0 to send what is left and track nothing.
    pub fn load(db: &Connection, source: &str, boot: &str, seconds: u32, now: i64) -> Result<Self, AgentError> {
        if seconds != 0 && !(MIN_SECONDS..=MAX_SECONDS).contains(&seconds) {
            return Err(reject("audit_coalesce_config"));
        }
        ensure_schema(db)?;
        let mut c = Self {
            source: source.to_owned(),
            boot: boot.to_owned(),
            window_ms: i64::from(seconds) * 1000,
            entries: BTreeMap::new(),
            fields: BTreeMap::new(),
            created: BTreeSet::new(),
            dirty: BTreeSet::new(),
            removed: BTreeSet::new(),
            decided: BTreeMap::new(),
            flushed: false,
            seconds,
            saved: false,
            commit: None,
            untracked: 0,
            summaries: 0,
            repeats: 0,
        };
        let rows: Vec<(String, RawRow)> = {
            let mut st = db.prepare(&format!(
                "SELECT identity,{COLS} FROM endpoint_audit_coalesce WHERE source=?1 ORDER BY identity LIMIT ?2"
            ))?;
            let limit = i64::try_from(MAX_IDENTITIES + 1).unwrap_or(i64::MAX);
            let rows = st.query_map(params![source, limit], |r| Ok((r.get::<_, String>(0)?, raw_row(r, 1)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        if rows.len() > MAX_IDENTITIES {
            return Err(reject("audit_coalesce_state_invalid"));
        }
        for (identity, raw) in rows {
            c.entries.insert(identity, entry(raw)?);
        }
        c.load_due(db, now)?;
        let mut st = db.prepare(
            "SELECT epoch,start,counted FROM endpoint_audit_coalesce_decided WHERE source=?1 ORDER BY epoch,start LIMIT ?2",
        )?;
        let limit = i64::try_from(MAX_DECIDED + 1).unwrap_or(i64::MAX);
        let rows =
            st.query_map(params![source, limit], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, bool>(2)?)))?;
        for row in rows {
            let (epoch, start, counted) = row?;
            c.decided.insert((epoch, u64::try_from(start).map_err(|_| reject("audit_coalesce_state_invalid"))?), counted);
        }
        if c.decided.len() > MAX_DECIDED {
            return Err(reject("audit_coalesce_state_invalid"));
        }
        Ok(c)
    }

    /// Only a row whose window has ended (or that a stop sealed) can be summarized
    /// in this collection, so only those fields are read.
    fn load_due(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        let due: Vec<String> = self
            .entries
            .iter()
            .filter(|(k, e)| self.closed(e, now) && e.count > 0 && !self.fields.contains_key(*k))
            .map(|(k, _)| k.clone())
            .collect();
        for identity in due {
            let blob: Vec<u8> = db.query_row(
                "SELECT fields FROM endpoint_audit_coalesce WHERE source=?1 AND identity=?2",
                params![self.source, identity],
                |r| r.get(0),
            )?;
            self.fields.insert(identity, blob);
        }
        Ok(())
    }

    /// Whether a table kept from the last collection can serve `source` now.
    pub fn reusable(&self, source: &str, boot: &str, seconds: u32) -> bool {
        self.saved && self.source == source && self.boot == boot && self.seconds == seconds && seconds > 0
    }

    /// Whether this collection's changes were written by [`Self::checkpoint`].
    pub fn saved(&self) -> bool {
        self.saved
    }

    /// Start a collection with a table kept in memory since the last one, which
    /// committed it (so it equals the state file). Reads only the fields of the
    /// rows due a summary at `now`.
    pub fn begin(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        self.saved = false;
        self.flushed = false;
        self.commit = None;
        self.untracked = 0;
        self.summaries = 0;
        self.repeats = 0;
        self.created.clear();
        self.dirty.clear();
        self.removed.clear();
        self.fields.clear();
        self.load_due(db, now)
    }

    fn closed(&self, e: &Entry, now: i64) -> bool {
        self.window_ms == 0 || e.sealed || now >= e.window_end_ms || now < e.window_start_ms
    }

    /// Summaries of windows that ended before this collection read anything (at
    /// most [`FLUSH_PER_POLL`], oldest first, sealed ones before all), and the
    /// removal of ended windows that had no repeats. Runs once per collection.
    pub fn flush(&mut self, now: i64) -> Result<Vec<AgentEvent>, AgentError> {
        if self.flushed {
            return Ok(Vec::new());
        }
        self.flushed = true;
        let mut ended: Vec<(bool, i64, String)> = self
            .entries
            .iter()
            .filter(|(_, e)| self.closed(e, now))
            .map(|(k, e)| (!e.sealed, e.window_end_ms, k.clone()))
            .collect();
        ended.sort();
        let mut out = Vec::new();
        for (_, _, identity) in ended {
            let Some(entry) = self.entries.get(&identity) else { continue };
            if entry.count == 0 {
                self.remove(&identity);
                continue;
            }
            if out.len() >= FLUSH_PER_POLL {
                continue;
            }
            out.push(self.summary(&identity, now)?);
            self.remove(&identity);
        }
        Ok(out)
    }

    fn remove(&mut self, identity: &str) {
        self.entries.remove(identity);
        self.dirty.remove(identity);
        if !self.created.remove(identity) {
            self.removed.insert(identity.to_owned());
        }
    }

    fn summary(&mut self, identity: &str, now: i64) -> Result<AgentEvent, AgentError> {
        let entry = self.entries.get(identity).ok_or_else(|| reject("audit_coalesce_state_invalid"))?;
        let fields = match self.fields.get(identity) {
            Some(b) => decode(b)?,
            None => return Err(reject("audit_coalesce_state_invalid")),
        };
        let e = summary_event(&self.source, &self.boot, identity, entry, fields, now)?;
        self.summaries = self.summaries.saturating_add(1);
        Ok(e)
    }

    /// Decide one eligible group. `at` is the group's position, `data` the full
    /// event's data, `set` what [`eligible`] returned for it, `full` builds the full
    /// event (called only when it opens a window, which needs its id; a group that
    /// is counted is never built), `audit_ms` the group's audit time. A window this
    /// group closes yields its summary in `out`. Returns the decision and the full
    /// event when it was built.
    #[allow(clippy::too_many_arguments)]
    pub fn decide(
        &mut self,
        at: (i64, u64),
        data: &Map,
        set: &Countable,
        full: &mut dyn FnMut() -> Result<AgentEvent, AgentError>,
        audit_ms: Option<i64>,
        now: i64,
        out: &mut Vec<AgentEvent>,
    ) -> Result<(Decision, Option<AgentEvent>), AgentError> {
        if let Some(counted) = self.decided.get(&at) {
            return Ok((if *counted { Decision::Counted } else { Decision::Send }, None));
        }
        let fields = identity_fields(data);
        let identity = spud_proto::digest::digest_map(&fields).as_str().to_owned();
        if let Some(entry) = self.entries.get(&identity)
            && self.closed(entry, now)
        {
            if entry.count > 0 {
                out.push(self.summary(&identity, now)?);
            }
            self.remove(&identity);
        }
        if let Some(entry) = self.entries.get_mut(&identity) {
            entry.count = entry.count.saturating_add(1);
            if let Some(t) = audit_ms {
                entry.first_ms = Some(entry.first_ms.map_or(t, |f| f.min(t)));
                entry.last_ms = Some(entry.last_ms.map_or(t, |l| l.max(t)));
            }
            if let Some(s) = session_of(data) {
                entry.sessions.note(s);
            }
            self.dirty.insert(identity);
            self.repeats = self.repeats.saturating_add(1);
            return Ok((Decision::Counted, None));
        }
        if self.window_ms == 0 {
            return Ok((Decision::Send, None));
        }
        if self.entries.len() >= MAX_IDENTITIES {
            self.untracked = self.untracked.saturating_add(1);
            return Ok((Decision::Send, None));
        }
        let full = full()?;
        let entry = Entry {
            full_event_id: full.id().as_str().to_owned(),
            window_start_ms: now,
            window_end_ms: now.saturating_add(self.window_ms),
            count: 0,
            first_ms: None,
            last_ms: None,
            sealed: false,
            kind: set.name.to_owned(),
            sessions: Sessions { exact: true, ..Sessions::default() },
        };
        self.fields.insert(identity.clone(), encode(&fields)?);
        self.entries.insert(identity.clone(), entry);
        self.created.insert(identity.clone());
        self.dirty.insert(identity);
        Ok((Decision::Send, Some(full)))
    }


    /// Where the cursor commits to after this collection (epoch, offset).
    pub fn set_commit(&mut self, epoch: i64, offset: u64) {
        self.commit = Some((epoch, offset));
    }

    /// Save the table in the cursor's transaction: only the rows this collection
    /// created, changed or removed.
    pub fn checkpoint(&mut self, db: &Connection) -> Result<(), AgentError> {
        for identity in &self.removed {
            db.prepare_cached("DELETE FROM endpoint_audit_coalesce WHERE source=?1 AND identity=?2")?
                .execute(params![self.source, identity])?;
        }
        for identity in &self.dirty {
            let Some(e) = self.entries.get(identity) else { continue };
            let count = i64::try_from(e.count).unwrap_or(i64::MAX);
            let s = &e.sessions;
            let sessions = i64::try_from(s.count).unwrap_or(i64::MAX);
            let (listed, recent) = (join(&s.listed), join(&s.recent));
            if self.created.contains(identity) {
                let blob = self.fields.get(identity).ok_or_else(|| reject("audit_coalesce_state_invalid"))?;
                db.prepare_cached(&format!("INSERT INTO endpoint_audit_coalesce(source,identity,{COLS},fields) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16) ON CONFLICT(source,identity) DO UPDATE SET full_event_id=excluded.full_event_id,window_start_ms=excluded.window_start_ms,window_end_ms=excluded.window_end_ms,count=excluded.count,first_ms=excluded.first_ms,last_ms=excluded.last_ms,sealed=excluded.sealed,kind=excluded.kind,sessions=excluded.sessions,ses_listed=excluded.ses_listed,ses_recent=excluded.ses_recent,ses_high=excluded.ses_high,ses_inexact=excluded.ses_inexact,fields=excluded.fields"))?.execute(
                    params![
                        self.source,
                        identity,
                        e.full_event_id,
                        e.window_start_ms,
                        e.window_end_ms,
                        count,
                        e.first_ms,
                        e.last_ms,
                        e.sealed,
                        e.kind,
                        sessions,
                        listed,
                        recent,
                        s.high,
                        !s.exact,
                        blob
                    ],
                )?;
            } else {
                db.prepare_cached(
                    "UPDATE endpoint_audit_coalesce SET count=?3,first_ms=?4,last_ms=?5,sessions=?6,ses_listed=?7,ses_recent=?8,ses_high=?9,ses_inexact=?10 WHERE source=?1 AND identity=?2",
                )?
                .execute(params![self.source, identity, count, e.first_ms, e.last_ms, sessions, listed, recent, s.high, !s.exact])?;
            }
        }
        if let Some((epoch, offset)) = self.commit.filter(|_| !self.decided.is_empty()) {
            db.execute(
                "DELETE FROM endpoint_audit_coalesce_decided WHERE source=?1 AND (epoch<?2 OR (epoch=?2 AND start<?3))",
                params![self.source, epoch, i64::try_from(offset).unwrap_or(i64::MAX)],
            )?;
            self.decided.retain(|(e, s), _| (*e, *s) >= (epoch, offset));
        }
        if self.untracked + self.summaries + self.repeats > 0 {
            db.execute(
                "INSERT INTO endpoint_audit_coalesce_stats(source,untracked,summaries,repeats) VALUES(?1,?2,?3,?4) ON CONFLICT(source) DO UPDATE SET untracked=untracked+excluded.untracked,summaries=summaries+excluded.summaries,repeats=repeats+excluded.repeats",
                params![
                    self.source,
                    i64::try_from(self.untracked).unwrap_or(i64::MAX),
                    i64::try_from(self.summaries).unwrap_or(i64::MAX),
                    i64::try_from(self.repeats).unwrap_or(i64::MAX)
                ],
            )?;
            crate::state::bump(db, "audit_coalesce_untracked", self.untracked)?;
        }
        // What the table now holds once the transaction commits: nothing pending.
        // The fields of the new rows are in the state file; a summary reads them
        // from there when it is due.
        self.created.clear();
        self.dirty.clear();
        self.removed.clear();
        self.fields.clear();
        self.saved = true;
        Ok(())
    }
}

/// Build one summary. Its content depends only on the row (and its fields), so a
/// repeat after a crash has the same event id.
fn summary_event(
    source: &str,
    boot: &str,
    identity: &str,
    e: &Entry,
    fields: Map,
    now: i64,
) -> Result<AgentEvent, AgentError> {
    let opt = |v: Option<i64>| v.map_or(Value::Null, int);
    // The boot id the groups were recorded under (the configured one otherwise).
    let boot = fields.get("boot_id").and_then(Value::as_str).unwrap_or(boot).to_owned();
    let boot = boot.as_str();
    let mut data = Map::new();
    data.insert("collector_id".into(), Value::from(source));
    data.insert("boot_id".into(), Value::from(boot));
    data.insert("record".into(), Value::from("coalesced_summary"));
    data.insert("coalesce_set".into(), Value::from(e.kind.as_str()));
    data.insert("identity_sha256".into(), Value::from(identity));
    data.insert("repeats_event_id".into(), Value::from(e.full_event_id.as_str()));
    data.insert("repeat_count".into(), uint(e.count));
    data.insert("first_ms".into(), opt(e.first_ms));
    data.insert("last_ms".into(), opt(e.last_ms));
    data.insert("window_start_ms".into(), int(e.window_start_ms));
    data.insert("window_end_ms".into(), int(e.window_end_ms));
    data.insert("closed_by".into(), Value::from(if e.sealed { "stop" } else { "window_end" }));
    data.insert("sessions".into(), uint(e.sessions.count));
    data.insert(
        "session_list".into(),
        Value::Array(e.sessions.listed.iter().map(|s| Value::from(*s)).collect()),
    );
    data.insert("sessions_more".into(), Value::Bool(e.sessions.more()));
    data.insert("sessions_exact".into(), Value::Bool(e.sessions.exact));
    let mut whole = data.clone();
    whole.insert("identity".into(), Value::Object(fields.clone()));
    whole.insert("identity_truncated".into(), Value::Bool(false));
    match AgentEvent::build(Source::Audit, Route::RetainOnly, now, whole) {
        Ok(ev) => return Ok(ev),
        Err(err) if err.code() == "v2_too_large" => {}
        Err(err) => return Err(err),
    }
    // Too large with every field: keep the ones an operator looks for first. The
    // digest still covers them all.
    let mut short = Map::new();
    for k in ["record_types", "cwd", "process", "executable", "user_record", "login_record"] {
        if let Some(v) = fields.get(k) {
            short.insert(k.into(), v.clone());
        }
    }
    data.insert("identity".into(), Value::Object(short));
    data.insert("identity_truncated".into(), Value::Bool(true));
    AgentEvent::build(Source::Audit, Route::RetainOnly, now, data)
}

/// A clean stop: send the summary of every window of `source` that had repeats.
/// Rows are sealed first (committed), then summarized and admitted, then deleted,
/// in batches the spool admits in one transaction. Returns the summaries admitted.
pub fn drain(db: &Connection, sink: &mut dyn EventSink, source: &str, boot: &str, now: i64) -> Result<usize, AgentError> {
    if !present(db)? {
        return Ok(0);
    }
    ensure_schema(db)?;
    db.execute("UPDATE endpoint_audit_coalesce SET sealed=1 WHERE source=?1 AND sealed=0", [source])?;
    db.execute("DELETE FROM endpoint_audit_coalesce WHERE source=?1 AND count=0", [source])?;
    let mut total = 0usize;
    for _ in 0..MAX_IDENTITIES {
        let rows: Vec<(String, RawRow, Vec<u8>)> = {
            let mut st = db.prepare(&format!(
                "SELECT identity,{COLS},fields FROM endpoint_audit_coalesce WHERE source=?1 ORDER BY window_end_ms,identity LIMIT 32"
            ))?;
            let rows = st.query_map([source], |r| Ok((r.get::<_, String>(0)?, raw_row(r, 1)?, r.get::<_, Vec<u8>>(14)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        if rows.is_empty() {
            break;
        }
        let mut events = Vec::with_capacity(rows.len());
        for (identity, raw, blob) in &rows {
            let mut e = entry(raw.clone())?;
            e.sealed = true;
            events.push(summary_event(source, boot, identity, &e, decode(blob)?, now)?);
        }
        sink.admit(&events)?;
        let tx = spud_store::rusqlite::Transaction::new_unchecked(db, spud_store::rusqlite::TransactionBehavior::Immediate)?;
        for (identity, _, _) in &rows {
            tx.execute("DELETE FROM endpoint_audit_coalesce WHERE source=?1 AND identity=?2", params![source, identity])?;
        }
        tx.execute(
            "INSERT INTO endpoint_audit_coalesce_stats(source,summaries) VALUES(?1,?2) ON CONFLICT(source) DO UPDATE SET summaries=summaries+excluded.summaries",
            params![source, i64::try_from(rows.len()).unwrap_or(i64::MAX)],
        )?;
        tx.commit()?;
        total += rows.len();
    }
    Ok(total)
}

/// Sources with rows in the table (for draining sources that are no longer configured).
pub fn sources_with_rows(db: &Connection) -> Result<Vec<String>, AgentError> {
    if !present(db)? {
        return Ok(Vec::new());
    }
    let mut st = db.prepare("SELECT DISTINCT source FROM endpoint_audit_coalesce ORDER BY source LIMIT 64")?;
    let rows = st.query_map([], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// `(source, tracked, untracked, summaries, repeats)`.
pub type HealthRow = (String, i64, i64, i64, i64);
/// Per-source figures for the rich health record: `(source, tracked, untracked,
/// summaries, repeats)`, at most four sources. Empty when the option was never on.
pub fn health_rows(db: &Connection) -> Result<Vec<HealthRow>, AgentError> {
    if !present(db)? {
        return Ok(Vec::new());
    }
    let mut st = db.prepare(
        "SELECT s.source,(SELECT count(*) FROM endpoint_audit_coalesce c WHERE c.source=s.source),s.untracked,s.summaries,s.repeats FROM endpoint_audit_coalesce_stats s ORDER BY s.source LIMIT 4",
    )?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Whether `source` has a row (used to keep draining after the option is turned off).
pub fn has_rows(db: &Connection, source: &str) -> Result<bool, AgentError> {
    if !present(db)? {
        return Ok(false);
    }
    Ok(db
        .query_row("SELECT 1 FROM endpoint_audit_coalesce WHERE source=?1 LIMIT 1", [source], |r| r.get::<_, i64>(0))
        .optional()?
        .is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(list: &[u32]) -> Sessions {
        let mut s = Sessions { exact: true, ..Sessions::default() };
        for n in list {
            s.note(*n);
        }
        s
    }

    #[test]
    fn sessions_are_counted_exactly_when_they_rise_or_are_remembered() {
        let s = seen(&[5, 5, 6, 5, 7]);
        assert_eq!((s.count, s.listed.clone(), s.more(), s.exact), (3, vec![5, 6, 7], false, true));
        // Rising past the listed eight: still exact, the rest is "more".
        let s = seen(&(100..120).collect::<Vec<_>>());
        assert_eq!((s.count, s.listed.len(), s.more(), s.exact), (20, 8, true, true));
        // A recent one again: not new.
        let mut s = seen(&(100..120).collect::<Vec<_>>());
        s.note(115);
        assert_eq!((s.count, s.exact), (20, true));
        // A lower one in neither list: it may have been seen, so not counted, and inexact.
        s.note(109);
        assert_eq!((s.count, s.exact), (20, false));
        // A lower one while every seen one is listed: certainly new.
        let s = seen(&[9, 3]);
        assert_eq!((s.count, s.listed.clone(), s.exact), (2, vec![9, 3], true));
    }

    #[test]
    fn a_table_from_the_first_version_is_upgraded_in_place() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE endpoint_audit_coalesce(source TEXT NOT NULL,identity TEXT NOT NULL,full_event_id TEXT NOT NULL,window_start_ms INTEGER NOT NULL,window_end_ms INTEGER NOT NULL,count INTEGER NOT NULL CHECK(count>=0),first_ms INTEGER,last_ms INTEGER,sealed INTEGER NOT NULL DEFAULT 0,fields BLOB NOT NULL,PRIMARY KEY(source,identity)) WITHOUT ROWID;").unwrap();
        let fields = encode(&Map::from([("cwd".into(), Value::from("/"))])).unwrap();
        db.execute(
            "INSERT INTO endpoint_audit_coalesce VALUES('exec','d1','e1',0,60000,3,1,2,0,?1)",
            params![fields],
        )
        .unwrap();
        let c = Coalescer::load(&db, "exec", "boot", 60, 1000).unwrap();
        assert_eq!(c.entries.get("d1").map(|e| (e.count, e.kind.as_str(), e.sessions.count)), Some((3, "command", 0)));
        let mut sink = crate::event::MemorySink::with_capacity(4);
        assert_eq!(drain(&db, &mut sink, "exec", "boot", 2000).unwrap(), 1);
    }

    #[test]
    fn terminal_numbers_become_their_kind() {
        assert_eq!(terminal_kind("pts3").as_deref(), Some("pts#"));
        assert_eq!(terminal_kind("/dev/pts/12").as_deref(), Some("/dev/pts/#"));
        assert_eq!(terminal_kind("pts/0").as_deref(), Some("pts/#"));
        for t in ["ssh", "(none)", "tty1", "cron", "pts", "/dev/pts/"] {
            assert_eq!(terminal_kind(t), None, "{t}");
        }
    }
}
