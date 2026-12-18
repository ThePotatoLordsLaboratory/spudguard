//! One event, one case: related agent records of one machine folded into one case
//! (`[feeds.agents] fold`, default `true`).
//!
//! One thing that happened on a machine often arrives as several log lines: a login is the
//! accepted (or failed) authentication line, the session-opened line and the session-closed
//! line; a sudo run is the command line and its session lines; an upgrade is a burst of file
//! changes. Each line that reaches an alerting rule used to become its own case. This step sits
//! after the deciding step's judgement ([`crate::agent_decide`]) and before a case is made: it
//! only changes how many cases are made from the records that would each have been one.
//!
//! **What never changes.** Every record keeps its stored row and its own decision row exactly as
//! before (rule, level, outcome); a folded record's decision says `case` or `would_be_case` as it
//! did. Only a record whose outcome is a case or a would-be case is offered: routine
//! classification comes first and a routine record is never folded. With `fold = false` this
//! module does not exist for the deciding step and nothing differs from the build before.
//!
//! **Episodes.** Records of one machine (the asset id) are tied by what they carry:
//! - *login*: program `sshd` or `sshd-session` (the line's `program_name`). Tied by the process
//!   id in the line's header (`program[pid]:`), the agent's boot id (journal records; none for
//!   tailed lines) and the accounts the lines name (`dstuser`, `srcuser`): a line naming an
//!   account the episode does not have does not join it. Parts: an `Accepted ...` line, a failed
//!   authentication line (`Failed ...`, `Invalid user ...`, `error: PAM: Authentication ...`,
//!   `... authentication failure ...`), `pam_unix(...): session opened for user` and
//!   `... session closed for user`, and any other line of the same process. At most one accepted
//!   line per episode.
//! - *sudo*: program `sudo`, tied the same way (process id, boot id, accounts: the command
//!   line's invoking account and target account, the session lines' `by` and target accounts).
//!   At most one command line per episode.
//! - *files*: file changes (`syscheck`) under one watched folder (the agent's watched root,
//!   else the changed file's parent directory), each within [`BURST_SECONDS`] of the one before
//!   and within [`BURST_CAP_SECONDS`] of the first.
//! - Without a process id in the header (an older agent, a tailed line without one) a login or
//!   sudo line is tied by machine, boot id, program and account (`dstuser` else `srcuser` for a
//!   login, the invoking `srcuser` for sudo) and only to a line at most [`NO_PID_SECONDS`]
//!   before it; a sudo session-closed line without a process id names no invoking account and
//!   stays on its own.
//! - Every other record is an episode of one.
//!
//! When one part never arrives the episode is made without it after its hold
//! ([`HOLD_SECONDS`] after its last member, in event time or in manager time, whichever comes
//! first; [`EPISODE_CAP_SECONDS`] after its first member at most). A session-closed line ends its
//! episode at once.
//!
//! **Repeats.** When an episode is made, an earlier case of the same shape on the same machine
//! may take it instead: same kind, same naming rule and the same distinguishing members of the
//! naming record ([`repeat_key`]: source address, accounts, command, program, URL, file path
//! (the watched folder for a burst), and for audit records the executable, key and login id;
//! whichever the record carries; the source port is not one of them), its first member at most
//! [`REPEAT_SECONDS`] after that case's last member and its last member at most
//! [`REPEAT_SPAN_SECONDS`] after that case's first. A case named by `sg-privilege-denied-v1`
//! is keyed by machine and the record's `uid` alone (the tool and command do not count), so a
//! person's repeated refused sudo requests make one case with a count (under the same windows:
//! while they go on, at most one new case an hour). A repeat is counted with the case (count,
//! first and last time in [`STORE`]'s key rows and the members table); the case record itself
//! is fixed when it is made, because its digest is its identity.
//!
//! **Never folded.** A record at high or critical level (rule or native level 10 or more) is its
//! own case at once and waits for nothing. A repeat or a late member is taken only when it is no
//! worse than the case it would join: no higher level, no record fact that would put a case on
//! the closing never-list that the case lacks, no rule and no native finding the case does not
//! already have (so a first appearance always opens its own case), an announced case takes only
//! announced members.
//!
//! **The case takes the worst of its members.** It is named by its most significant member (the
//! highest level; on a tie an accepted login or a sudo command before the session lines; then
//! the earliest). Its record facts are the worst of the members' (a "yes" before "not supplied"
//! before "no"; too long to read if any is; announced only if every member is). The member rules
//! and native codes travel with the case (`manager_fold.rules`, `manager_fold.native`): the
//! closing step counts it a first appearance when any member rule is one on that machine, and
//! keeps it on the never-list for any member rule that is on it. A case of more than one member
//! carries `manager_fold` (kind, count, first and last time, plain words, rules, a bounded list
//! of members, and for a burst the paths, bounded, with their count and how many were
//! announced); the normaliser copies a compact form to `source_metadata.folded`, which the model
//! reviewer is shown. A case of one member is exactly the record it was before.
//!
//! **Late members.** A session line of a login or sudo with a process id that arrives after its
//! episode was made, within [`LATE_SECONDS`] of the episode's last member, is attached to the
//! case already made (role `late`) when it is no worse; otherwise it is its own case at once
//! (role `late_own`, naming the earlier case in `late_of`).
//!
//! **Bounds and crash safety.** Open episodes are kept in the evidence store (`agent_fold_open`),
//! at most [`MAX_OPEN_PER_MACHINE`] per machine and [`MAX_OPEN`] in all, with at most
//! [`MAX_MEMBERS`] members and [`MAX_RULES`] distinct rules each; when full, the oldest episode is
//! made as it is (`forced_closes`). Cases that may still take repeats or late members are kept in
//! `agent_fold_keys` (at most [`MAX_KEYS`]; the one that ends first goes first). Every change is
//! written in the deciding batch's own transaction ([`Writes`]), so the position, the decisions,
//! the open episodes and the made cases move together: a crash before the commit decides the
//! same records again into the same episodes; a crash after it finds the episode already made.
//! A case to be admitted (`cases = "on"`) is the decision row of its first member, held as
//! `admission = 'open'` (no body) while the episode gathers and set to `pending` with the case
//! record in the batch that makes it; the other members' rows say `folded`. A clean shutdown
//! makes every open episode as it is (`shutdown_closes`).
use crate::{Error, Result, closing::RecordFacts};
use serde::{Deserialize, Serialize};
use spud_cases::autoclose::Fact;
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::{BTreeMap, BTreeSet};

/// A login or sudo episode stays open this long after its last member when its session has not
/// closed (seconds, event time or manager time, whichever first).
pub const HOLD_SECONDS: i64 = 90;
/// A line without a process id joins only a line at most this long before it.
pub const NO_PID_SECONDS: i64 = 5;
/// A login or sudo episode is made at most this long after its first member.
pub const EPISODE_CAP_SECONDS: i64 = 600;
/// File changes under one folder join a burst within this long of the one before.
pub const BURST_SECONDS: i64 = 60;
/// A burst is made at most this long after its first change.
pub const BURST_CAP_SECONDS: i64 = 300;
/// A session line arriving after its episode was made is attached within this long.
pub const LATE_SECONDS: i64 = 6 * 3600;
/// A repeat joins a case when its first member is at most this long after the case's last.
pub const REPEAT_SECONDS: i64 = 600;
/// A repeat joins a case only while its last member is at most this long after the case's first.
pub const REPEAT_SPAN_SECONDS: i64 = 3600;
/// Records one case takes at most (repeats included).
pub const MAX_CASE_RECORDS: u64 = 10_000;
/// Open episodes per machine.
pub const MAX_OPEN_PER_MACHINE: usize = 64;
/// Open episodes in all.
pub const MAX_OPEN: usize = 512;
/// Made cases that may still take repeats or late members.
pub const MAX_KEYS: usize = 4096;
/// Members of one open episode.
pub const MAX_MEMBERS: usize = 64;
/// Distinct rules of one case.
pub const MAX_RULES: usize = 8;
/// Members listed in a case record.
pub const MAX_LISTED: usize = 8;
/// Paths listed in a burst's case record.
pub const MAX_PATHS: usize = 20;
/// Level from which a record is high (the alert file's mapping; 13 is critical).
pub const HIGH_LEVEL: u8 = 10;
/// Schema of the `manager_fold` member a case of several records carries.
pub const FOLD_SCHEMA: &str = "spudguard.fold.v1";
/// The member a folded case record carries (and its queue event, copied by the normaliser).
pub const FOLD_MEMBER: &str = "manager_fold";
/// The tables of this step, in the evidence store, outside its numbered migrations (an older
/// build ignores them). A record's membership row is kept as long as the record is kept
/// ([`forget_expired`]), at most [`MAX_MEMBER_ROWS`] rows; day counts are kept [`KEEP_DAYS`] days.
pub const STORE: &str = "agent_fold_open, agent_fold_keys, agent_fold_members, agent_fold_seen, agent_fold_days";
/// Machine and rule pairs remembered as already part of a case (the closing step's own bound).
pub const MAX_SEEN: usize = 4096;
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS agent_fold_members(record INTEGER PRIMARY KEY, case_record INTEGER NOT NULL, \
     role TEXT NOT NULL, kind TEXT NOT NULL, late_of INTEGER, day INTEGER NOT NULL);\
     CREATE INDEX IF NOT EXISTS agent_fold_members_case ON agent_fold_members(case_record);\
     CREATE INDEX IF NOT EXISTS agent_fold_members_day ON agent_fold_members(day);\
     CREATE TABLE IF NOT EXISTS agent_fold_open(case_record INTEGER PRIMARY KEY, asset TEXT NOT NULL, body TEXT NOT NULL, \
     day INTEGER NOT NULL);\
     CREATE TABLE IF NOT EXISTS agent_fold_keys(key TEXT PRIMARY KEY, case_record INTEGER NOT NULL, until_ms INTEGER NOT NULL, \
     body TEXT NOT NULL, day INTEGER NOT NULL);\
     CREATE TABLE IF NOT EXISTS agent_fold_seen(asset TEXT NOT NULL, rule TEXT NOT NULL, at_ms INTEGER NOT NULL, \
     PRIMARY KEY(asset,rule));\
     CREATE TABLE IF NOT EXISTS agent_fold_days(day INTEGER NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL, \
     PRIMARY KEY(day,name));";
/// Days of day counts kept: as long as the daily brief keeps its briefs, so a brief for any day
/// still kept can be made again with its folding counts.
pub const KEEP_DAYS: i64 = crate::daily_brief::KEEP_BRIEFS as i64;
/// Membership rows kept at most. Every folded record is a case or would-be-case record, which the
/// ageing step keeps for ever (a kept part never expires), so the rows would otherwise grow with
/// every alerting record; past this bound the rows of the lowest record numbers go first, counted
/// as `members_over_bound`. About 70 bytes a row with its indexes: some 70 MB of the store.
pub const MAX_MEMBER_ROWS: i64 = 1_000_000;
/// The kinds of episode, as counted and exported.
pub const KINDS: [&str; 5] = ["login", "sudo", "files", "single", "alone"];
/// The roles a record has in its case, as exported.
pub const ROLES: [&str; 6] = ["alone", "opened", "member", "repeat", "late", "late_own"];

/// What the deciding step knows of a record that the projected record does not carry.
#[derive(Clone, Debug, Default)]
pub(crate) struct Hint {
    /// The agent's boot id (journal records).
    pub boot: Option<String>,
    /// The watched root of a file change.
    pub root: Option<String>,
}

impl Hint {
    pub(crate) fn from_body(body: &Value) -> Self {
        let data = body.get("data");
        let word = |key: &str| {
            data.and_then(|d| d.get(key))
                .and_then(Value::as_str)
                .filter(|s| (1..=512).contains(&s.len()) && !s.chars().any(char::is_control))
                .map(str::to_owned)
        };
        Self { boot: word("boot_id"), root: word("root_path").or_else(|| word("root_id")) }
    }
}

/// One record offered: its outcome is a case or a would-be case.
pub(crate) struct Offer<'a> {
    pub record: i64,
    pub asset: &'a str,
    pub observed_ms: i64,
    pub value: &'a Value,
    pub facts: RecordFacts,
    /// The native finding beside the decision: its code and level.
    pub native: Option<(&'static str, u8)>,
    pub hint: &'a Hint,
    /// `cases = "on"` at the time of the decision.
    pub on: bool,
    /// The action step counts this record as a failed login ([`crate::actions::login_of`]).
    pub login_failure: bool,
}

/// A case made: the record to admit or decide as a would-be case, and its facts.
pub(crate) struct Made {
    pub case: i64,
    /// The stored record whose case record this is (the naming member).
    pub named: i64,
    pub record: Value,
    pub facts: RecordFacts,
    pub on: bool,
}

/// What happened to the offered record's own decision row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Placed {
    /// It opened a case (alone, or the first of an episode): its row holds the case (`cases =
    /// "on"`: `open`, then `pending` with the case record when the case is made).
    Opened,
    /// It was folded into another record's case (`cases = "on"`: `folded`).
    Folded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Part {
    Close,
    Open,
    Other,
    File,
    AuthFail,
    AuthOk,
    Command,
}

impl Part {
    fn words(self) -> &'static str {
        match self {
            Self::Close => "session closed",
            Self::Open => "session opened",
            Self::Other => "other line",
            Self::File => "file change",
            Self::AuthFail => "failed authentication",
            Self::AuthOk => "accepted login",
            Self::Command => "command",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Member {
    record: i64,
    rule: String,
    level: u8,
    part: Part,
    at: i64,
    announced: bool,
    /// A failed login the action step counts: an episode with one is never taken as a repeat.
    #[serde(default)]
    failure: bool,
}

/// An episode still gathering members. Stored as JSON in `agent_fold_open`.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Episode {
    case: i64,
    asset: String,
    kind: String,
    key: String,
    pid: bool,
    on: bool,
    first_ms: i64,
    last_ms: i64,
    opened_s: i64,
    touched_s: i64,
    users: BTreeSet<String>,
    closed: bool,
    members: Vec<Member>,
    /// Index of the naming member in `members`.
    named: usize,
    /// The naming member's case record, canonical.
    record: String,
    facts: String,
    rules: BTreeSet<String>,
    native: BTreeSet<String>,
    folder: Option<String>,
    paths: Vec<String>,
    path_count: u64,
}

/// A made case that may still take repeats (`repeat|...`) or late members (`late|...`). Stored
/// as JSON in `agent_fold_keys`.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Keyed {
    case: i64,
    asset: String,
    kind: String,
    level: u8,
    facts: String,
    rules: BTreeSet<String>,
    native: BTreeSet<String>,
    first_ms: i64,
    last_ms: i64,
    records: u64,
    until_ms: i64,
    /// The accounts the case's episode named (a late member must name only these).
    #[serde(default)]
    users: BTreeSet<String>,
}

/// One member row: record, case, role, kind, late_of.
pub(crate) type MemberRow = (i64, i64, &'static str, &'static str, Option<i64>);

/// What one deciding batch writes, in its own transaction.
#[derive(Default)]
pub(crate) struct Writes {
    open_put: Vec<(i64, String, String)>,
    open_del: Vec<i64>,
    key_put: Vec<(String, i64, i64, String)>,
    key_del: Vec<String>,
    members: Vec<MemberRow>,
    /// `cases = "on"`: the first member's row gets the case record (`open` to `pending`).
    bodies: Vec<(i64, i64, Vec<u8>)>,
    /// `cases = "on"`: the first member's row of an episode taken as a repeat (`open` to `folded`).
    folded: Vec<i64>,
    seen_put: Vec<(String, String, i64)>,
    seen_del: Vec<(String, String)>,
    counts: BTreeMap<String, u64>,
    /// The first batch of a day: keep the membership rows within [`MAX_MEMBER_ROWS`].
    check_bound: bool,
}

impl Writes {
    pub(crate) fn is_empty(&self) -> bool {
        self.open_put.is_empty()
            && self.open_del.is_empty()
            && self.key_put.is_empty()
            && self.key_del.is_empty()
            && self.members.is_empty()
            && self.bodies.is_empty()
            && self.folded.is_empty()
            && self.seen_put.is_empty()
            && self.seen_del.is_empty()
            && self.counts.is_empty()
    }

    /// Write after the batch's decisions, in the same transaction.
    pub(crate) fn apply(
        &self,
        tx: &Transaction<'_>,
        day: i64,
        admission_facts: &mut BTreeMap<i64, crate::agent_decide::PendingAdmissionFacts>,
    ) -> Result<()> {
        // Nothing to write (always so with `fold = false`, whose state has none of these tables).
        if self.is_empty() && !self.check_bound {
            return Ok(());
        }
        for (case, asset, body) in &self.open_put {
            tx.execute(
                "INSERT INTO agent_fold_open(case_record,asset,body,day) VALUES(?1,?2,?3,?4) \
                 ON CONFLICT(case_record) DO UPDATE SET body=excluded.body,day=excluded.day",
                params![case, asset, body, day],
            )?;
        }
        for case in &self.open_del {
            tx.execute("DELETE FROM agent_fold_open WHERE case_record=?1", [case])?;
        }
        for (key, case, until, body) in &self.key_put {
            tx.execute(
                "INSERT INTO agent_fold_keys(key,case_record,until_ms,body,day) VALUES(?1,?2,?3,?4,?5) \
                 ON CONFLICT(key) DO UPDATE SET case_record=excluded.case_record,until_ms=excluded.until_ms,\
                 body=excluded.body,day=excluded.day",
                params![key, case, until, body, day],
            )?;
        }
        for key in &self.key_del {
            tx.execute("DELETE FROM agent_fold_keys WHERE key=?1", [key])?;
        }
        for (record, case, role, kind, late_of) in &self.members {
            tx.execute(
                "INSERT OR IGNORE INTO agent_fold_members(record,case_record,role,kind,late_of,day) VALUES(?1,?2,?3,?4,?5,?6)",
                params![record, case, role, kind, late_of, day],
            )?;
        }
        for (opener, named, body) in &self.bodies {
            let snapshot =
                admission_facts.remove(opener).ok_or(crate::Error::new("agent_admission_snapshot_missing"))?;
            let changed = tx.execute(
                "UPDATE agent_decisions SET admission='pending', body=?2, pending_named=?3,
                 pending_digest=(SELECT digest FROM agent_records WHERE id=?3),
                 pending_facts=?4, pending_shape=?5, pending_authenticated=?6 WHERE record=?1 AND admission='open'",
                params![opener, body, named, snapshot.facts.to_text(), snapshot.shape, snapshot.authenticated],
            )?;
            if changed != 1 {
                let decided =
                    tx.query_row("SELECT EXISTS(SELECT 1 FROM agent_decisions WHERE record=?1)", [opener], |r| {
                        r.get::<_, bool>(0)
                    })?;
                if !decided {
                    return Err(crate::Error::new("agent_admission_snapshot_not_written"));
                }
                // Replaying a decision leaves the existing body and snapshot intact.
                bump(tx, day, "body_without_row", 1)?;
            }
        }
        for record in &self.folded {
            tx.execute("UPDATE agent_decisions SET admission='folded' WHERE record=?1 AND admission='open'", [record])?;
        }
        for (asset, rule, at) in &self.seen_put {
            tx.execute(
                "INSERT INTO agent_fold_seen(asset,rule,at_ms) VALUES(?1,?2,?3) \
                 ON CONFLICT(asset,rule) DO UPDATE SET at_ms=max(at_ms,excluded.at_ms)",
                params![asset, rule, at],
            )?;
        }
        for (asset, rule) in &self.seen_del {
            tx.execute("DELETE FROM agent_fold_seen WHERE asset=?1 AND rule=?2", params![asset, rule])?;
        }
        for (name, n) in &self.counts {
            bump(tx, day, name, *n)?;
        }
        tx.execute("DELETE FROM agent_fold_days WHERE day<?1", [day.saturating_sub(KEEP_DAYS)])?;
        // Membership rows are not aged by day: they go with their record ([`forget_expired`]).
        if self.check_bound {
            keep_members_within(tx, MAX_MEMBER_ROWS, day)?;
        }
        Ok(())
    }
}

/// Keep at most `max` membership rows: the rows of the lowest record numbers go first, counted on
/// `day` as `members_over_bound`. Returns how many went.
fn keep_members_within(conn: &Connection, max: i64, day: i64) -> Result<u64> {
    let rows: i64 = conn.query_row("SELECT count(*) FROM agent_fold_members", [], |r| r.get(0))?;
    let over = rows.saturating_sub(max);
    if over <= 0 {
        return Ok(0);
    }
    let removed = conn.execute(
        "DELETE FROM agent_fold_members WHERE record IN (SELECT record FROM agent_fold_members ORDER BY record LIMIT ?1)",
        [over],
    )?;
    bump(conn, day, "members_over_bound", removed as u64)?;
    Ok(removed as u64)
}

/// The ageing step removes an ordinary part's records for good (`agent_age`, part `part`, stored
/// records `lo..=hi`): forget the membership of those records, in the same transaction. A row
/// stays while its record is still hot or any other part not yet expired covers its number (a
/// kept part never expires), so a membership never goes before its record. Counted on `day` as
/// `members_forgotten`. Nothing without this step's table.
pub(crate) fn forget_expired(tx: &Transaction<'_>, part: i64, lo: i64, hi: i64, day: i64) -> Result<u64> {
    let present: bool = tx
        .query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_fold_members'", [], |r| {
            r.get::<_, i64>(0)
        })
        .optional()?
        .is_some();
    if !present {
        return Ok(0);
    }
    let removed = tx.execute(
        "DELETE FROM agent_fold_members WHERE record BETWEEN ?2 AND ?3 \
         AND NOT EXISTS (SELECT 1 FROM agent_records r WHERE r.id=agent_fold_members.record) \
         AND NOT EXISTS (SELECT 1 FROM agent_parts p WHERE p.id<>?1 AND p.phase IN ('prepared','sealed','expiring') \
                         AND agent_fold_members.record BETWEEN p.lo AND p.hi)",
        params![part, lo, hi],
    )?;
    bump(tx, day, "members_forgotten", removed as u64)?;
    Ok(removed as u64)
}

fn bump(conn: &Connection, day: i64, name: &str, n: u64) -> Result<()> {
    if n > 0 {
        conn.execute(
            "INSERT INTO agent_fold_days(day,name,value) VALUES(?1,?2,?3) \
             ON CONFLICT(day,name) DO UPDATE SET value=value+excluded.value",
            params![day, name, i64::try_from(n).map_err(|_| Error::new("agent_store_range"))?],
        )?;
    }
    Ok(())
}

/// The folding step's memory. The deciding step holds one when `fold` is on.
pub(crate) struct Folder {
    open: BTreeMap<i64, Episode>,
    by_key: BTreeMap<String, i64>,
    keys: BTreeMap<String, Keyed>,
    /// The newest observation time seen per machine.
    clock: BTreeMap<String, i64>,
    /// Machine and rule pairs already part of a made case, with the newest time: such a rule is
    /// no first appearance on that machine.
    seen: BTreeMap<(String, String), i64>,
    dirty_open: BTreeSet<i64>,
    dirty_keys: BTreeSet<String>,
    writes: Writes,
    /// Since start, for health.
    forced: u64,
    keys_evicted: u64,
    load_errors: u64,
    /// The manager's day of the latest [`Folder::expire`], and the day the membership bound was
    /// last checked.
    today: i64,
    bound_day: i64,
}

fn count(writes: &mut Writes, name: &str, n: u64) {
    if n > 0 {
        *writes.counts.entry(name.to_owned()).or_default() += n;
    }
}

fn level_of(value: &Value) -> u8 {
    value
        .get("rule")
        .and_then(|r| r.get("level"))
        .and_then(Value::as_i64)
        .and_then(|l| u8::try_from(l).ok())
        .unwrap_or(0)
}

fn rule_of(value: &Value) -> String {
    match value.get("rule").and_then(|r| r.get("id")) {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_canonical_string(),
        None => "unknown".to_owned(),
    }
}

fn text<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut at = value;
    for key in path {
        at = at.get(key)?;
    }
    at.as_str().filter(|s| !s.is_empty())
}

/// The process id in a line's header: `program[pid]:`.
fn header_pid<'a>(full_log: &'a str, program: &str) -> Option<&'a str> {
    let marker = format!(" {program}[");
    let start = full_log.find(&marker)? + marker.len();
    let rest = full_log.get(start..)?;
    let end = rest.find("]:")?;
    let pid = rest.get(..end)?;
    ((1..=10).contains(&pid.len()) && pid.bytes().all(|b| b.is_ascii_digit())).then_some(pid)
}

/// The message after the header, or the whole line.
fn message<'a>(full_log: &'a str, program: &str) -> &'a str {
    let with_pid = format!(" {program}[");
    if let Some(at) = full_log.find(&with_pid)
        && let Some(rest) = full_log.get(at..)
        && let Some(colon) = rest.find("]: ")
    {
        return rest.get(colon + 3..).unwrap_or("");
    }
    let plain = format!(" {program}: ");
    match full_log.find(&plain) {
        Some(at) => full_log.get(at + plain.len()..).unwrap_or(""),
        None => full_log,
    }
}

struct Shape {
    kind: &'static str,
    key: Option<String>,
    part: Part,
    users: BTreeSet<String>,
    pid: bool,
    folder: Option<String>,
    path: Option<String>,
}

fn shape(asset: &str, value: &Value, hint: &Hint) -> Shape {
    let mut out = Shape {
        kind: "single",
        key: None,
        part: Part::Other,
        users: BTreeSet::new(),
        pid: false,
        folder: None,
        path: None,
    };
    if text(value, &["location"]) == Some(spud_ingest::agent_alert::SYSCHECK_LOCATION) {
        out.part = Part::File;
        let Some(path) = text(value, &["syscheck", "path"]) else { return out };
        out.path = Some(path.to_owned());
        let folder = hint.root.clone().or_else(|| {
            std::path::Path::new(path).parent().and_then(|p| p.to_str()).filter(|p| !p.is_empty()).map(str::to_owned)
        });
        if let Some(folder) = folder {
            out.kind = "files";
            out.key = Some(format!("files|{asset}|{folder}"));
            out.folder = Some(folder);
        }
        return out;
    }
    let Some(program) = text(value, &["predecoder", "program_name"]) else { return out };
    let family = match program {
        "sshd" | "sshd-session" => "login",
        "sudo" => "sudo",
        _ => return out,
    };
    let full_log = text(value, &["full_log"]).unwrap_or("");
    let said = message(full_log, program);
    let data = |key: &str| text(value, &["data", key]);
    out.part = if said.contains("): session opened for user ") {
        Part::Open
    } else if said.contains("): session closed for user ") {
        Part::Close
    } else if family == "sudo" && data("command").is_some() {
        Part::Command
    } else if family == "login" && said.starts_with("Accepted ") {
        Part::AuthOk
    } else if family == "login"
        && (said.starts_with("Failed ")
            || said.starts_with("Invalid user ")
            || said.starts_with("error: PAM: Authentication")
            || said.contains("authentication failure"))
    {
        Part::AuthFail
    } else {
        Part::Other
    };
    for key in ["dstuser", "srcuser"] {
        if let Some(user) = data(key) {
            out.users.insert(user.to_owned());
        }
    }
    let boot = hint.boot.as_deref().unwrap_or("-");
    out.kind = family;
    match header_pid(full_log, program) {
        Some(pid) => {
            out.pid = true;
            out.key = Some(format!("{family}|{asset}|{boot}|{pid}"));
        }
        None => {
            // Without a process id the account is part of the key, and only a line a few seconds
            // before can be joined.
            let user = if family == "login" { data("dstuser").or(data("srcuser")) } else { data("srcuser") };
            match user {
                Some(user) => out.key = Some(format!("{family}|{asset}|{boot}|-|{user}")),
                None => out.kind = "single",
            }
        }
    }
    out
}

fn journalctl_is_readonly(args: &[&str]) -> bool {
    const FORBIDDEN: &[&str] = &[
        "--rotate",
        "--flush",
        "--sync",
        "--relinquish-var",
        "--smart-relinquish-var",
        "--setup-keys",
        "--update-catalog",
        "--header",
        "--file",
        "--directory",
        "--root",
        "--image",
        "--verify-key",
    ];
    for arg in args {
        if arg.starts_with("--vacuum") || arg.starts_with("-D") {
            return false;
        }
        if FORBIDDEN.iter().any(|f| arg.strip_prefix(f).is_some_and(|rest| rest.is_empty() || rest.starts_with('='))) {
            return false;
        }
    }
    true
}

fn smartctl_is_readonly(args: &[&str]) -> bool {
    // Positive allowlist of read-only query flags; any write/test/self-test flag fails closed.
    let mut expect_value = false;
    for arg in args {
        if expect_value {
            expect_value = false;
            continue;
        }
        if !arg.starts_with('-') {
            continue;
        }
        let flag = arg.split_once('=').map_or(*arg, |(f, _)| f);
        let takes_val = matches!(
            flag,
            "-l" | "--log"
                | "-d"
                | "--device"
                | "-q"
                | "--quietmode"
                | "-n"
                | "--nocheck"
                | "-f"
                | "--format"
                | "-g"
                | "--get"
        );
        let read_only = takes_val
            || matches!(
                flag,
                "-a" | "--all"
                    | "-x"
                    | "--xall"
                    | "-H"
                    | "--health"
                    | "-i"
                    | "--info"
                    | "-A"
                    | "--attributes"
                    | "-c"
                    | "--capabilities"
                    | "-j"
                    | "--json"
                    | "--scan"
                    | "--scan-open"
            );
        if !read_only {
            return false;
        }
        if takes_val && !arg.contains('=') {
            expect_value = true;
        }
    }
    true
}

fn btrfs_readonly_key(args: &[&str]) -> Option<String> {
    let group = *args.first()?;
    let verb = *args.get(1)?;
    let allowed = matches!(
        (group, verb),
        ("subvolume", "list" | "show")
            | ("filesystem", "usage" | "df" | "show" | "du")
            | ("device", "stats" | "usage")
            | ("property", "get")
            | ("scrub", "status")
            | ("balance", "status")
            | ("qgroup", "show")
    );
    allowed.then(|| format!("diag:btrfs:{group}:{verb}"))
}

/// Normalize strictly read-only system diagnostic commands invoked via low-level sudo (`5402` or
/// `5407`) so varying timestamps, device names, or non-sensitive paths during a maintenance burst
/// fold into one case per tool/account/hour instead of opening dozens of separate cases.
///
/// Fails closed (`None`, keeping the exact full command string) for shells, interpreters,
/// file-content readers, mutating flags, destructive subcommands, non-system executable paths,
/// shell metacharacters, or any argument referencing sensitive paths or credential names.
fn readonly_sudo_repeat_command(command: &str) -> Option<String> {
    if command.is_empty()
        || command.bytes().any(|b| b < 0x20 || b == 0x7f || matches!(b, b';' | b'|' | b'&' | b'`' | b'$' | b'>' | b'<'))
    {
        return None;
    }
    let mut tokens = command.split_whitespace();
    let exe = tokens.next()?;
    let base = exe
        .strip_prefix("/usr/bin/")
        .or_else(|| exe.strip_prefix("/bin/"))
        .or_else(|| exe.strip_prefix("/usr/sbin/"))
        .or_else(|| exe.strip_prefix("/sbin/"))?;
    if base.is_empty() || base.contains('/') {
        return None;
    }
    let args: Vec<&str> = tokens.collect();
    // Never fold commands touching sensitive paths or credential/key material.
    const SENSITIVE: &[&str] = &[
        "shadow",
        "sudoers",
        "passwd",
        ".ssh",
        "authorized_keys",
        ".gnupg",
        "/root",
        "secret",
        "token",
        "private",
        "id_rsa",
        "id_ed25519",
        "keytab",
        ".pem",
        ".key",
    ];
    for arg in &args {
        let lower = arg.to_ascii_lowercase();
        if SENSITIVE.iter().any(|s| lower.contains(s)) {
            return None;
        }
    }
    match base {
        "ls" | "stat" | "df" | "du" | "lsblk" | "free" | "uptime" | "ps" => Some(format!("diag:{base}")),
        "journalctl" => journalctl_is_readonly(&args).then(|| "diag:journalctl".to_owned()),
        "smartctl" => smartctl_is_readonly(&args).then(|| "diag:smartctl".to_owned()),
        "btrfs" => btrfs_readonly_key(&args),
        _ => None,
    }
}

/// The repeat key of a case: kind, machine, naming rule and the naming record's distinguishing
/// members (whichever it carries), as a digest. For a burst the watched folder stands for the path.
pub(crate) fn repeat_key(kind: &str, asset: &str, rule: &str, value: &Value, folder: Option<&str>) -> String {
    let mut members = Map::new();
    // A refused privilege request repeats per machine and account: one case, with a count, for
    // a person who mistypes a password again and again, whatever the command or tool.
    if rule == spud_detect::Rule::PrivilegeDenied.code()
        && let Some(uid) = text(value, &["data", "audit", "uid"])
    {
        members.insert("audit_uid".to_owned(), Value::from(uid));
        let digest = spud_proto::digest::digest_value(&Value::Object(members));
        return format!("repeat|{kind}|{asset}|{rule}|{}", digest.as_str());
    }
    for key in ["srcip", "srcuser", "dstuser", "command", "url"] {
        if let Some(v) = text(value, &["data", key]) {
            if key == "command"
                && kind == "sudo"
                && matches!(rule, "5402" | "5407")
                && let Some(norm) = readonly_sudo_repeat_command(v)
            {
                members.insert(key.to_owned(), Value::from(norm));
            } else {
                members.insert(key.to_owned(), Value::from(v));
            }
        }
    }
    if let Some(v) = text(value, &["predecoder", "program_name"]) {
        members.insert("program".to_owned(), Value::from(v));
    }
    match folder {
        Some(folder) if kind == "files" => {
            members.insert("folder".to_owned(), Value::from(folder));
        }
        _ => {
            if let Some(v) = text(value, &["syscheck", "path"]) {
                members.insert("path".to_owned(), Value::from(v));
            }
        }
    }
    for (key, name) in [("exe", "audit_exe"), ("key", "audit_key"), ("auid", "audit_auid")] {
        if let Some(v) = text(value, &["data", "audit", key]) {
            members.insert(name.to_owned(), Value::from(v));
        }
    }
    let digest = spud_proto::digest::digest_value(&Value::Object(members));
    format!("repeat|{kind}|{asset}|{rule}|{}", digest.as_str())
}

fn fact_rank(fact: Fact) -> u8 {
    match fact {
        Fact::No => 0,
        Fact::NotSupplied => 1,
        Fact::Yes => 2,
    }
}

fn worst_fact(a: Fact, b: Fact) -> Fact {
    if fact_rank(b) > fact_rank(a) { b } else { a }
}

/// The worst of two members' record facts.
pub(crate) fn merge_facts(a: RecordFacts, b: RecordFacts) -> RecordFacts {
    RecordFacts {
        persistence_change: worst_fact(a.persistence_change, b.persistence_change),
        sensor_problem: worst_fact(a.sensor_problem, b.sensor_problem),
        message_too_long: a.message_too_long || b.message_too_long,
        announced: a.announced && b.announced,
    }
}

/// True when `member` would make a case with `case` facts worse.
pub(crate) fn worse(case: RecordFacts, member: RecordFacts) -> bool {
    fact_rank(member.persistence_change) > fact_rank(case.persistence_change)
        || fact_rank(member.sensor_problem) > fact_rank(case.sensor_problem)
        || (member.message_too_long && !case.message_too_long)
        || (case.announced && !member.announced)
}

/// A rule that puts a case on the closing never-list by its number alone.
fn never_rule(rule: &str) -> bool {
    rule.parse::<u32>()
        .is_ok_and(|id| id == crate::closing::NEVER_LOGIN_RULE || id == crate::closing::ROOT_SHELL_WITHOUT_SESSION_RULE)
}

fn hold_ms(kind: &str, pid: bool) -> i64 {
    1000 * match kind {
        "files" => BURST_SECONDS,
        _ if !pid => NO_PID_SECONDS,
        _ => HOLD_SECONDS,
    }
}

fn cap_ms(kind: &str) -> i64 {
    1000 * if kind == "files" { BURST_CAP_SECONDS } else { EPISODE_CAP_SECONDS }
}

fn kind_code(kind: &str) -> &'static str {
    KINDS.iter().copied().find(|k| *k == kind).unwrap_or("single")
}

impl Folder {
    /// Create this step's tables if absent and load what a previous run left.
    pub(crate) fn open(conn: &Connection) -> Result<Self> {
        conn.execute_batch(SCHEMA)?;
        let mut folder = Self {
            open: BTreeMap::new(),
            by_key: BTreeMap::new(),
            keys: BTreeMap::new(),
            clock: BTreeMap::new(),
            seen: BTreeMap::new(),
            dirty_open: BTreeSet::new(),
            dirty_keys: BTreeSet::new(),
            writes: Writes::default(),
            forced: 0,
            keys_evicted: 0,
            load_errors: 0,
            today: 0,
            bound_day: i64::MIN,
        };
        {
            let mut statement =
                conn.prepare("SELECT case_record,body FROM agent_fold_open ORDER BY case_record LIMIT ?1")?;
            let rows = statement.query_map([MAX_OPEN as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (case, body) = row?;
                match serde_json::from_str::<Episode>(&body) {
                    Ok(episode) if episode.case == case && episode.members.get(episode.named).is_some() => {
                        folder.by_key.insert(episode.key.clone(), case);
                        folder.open.insert(case, episode);
                    }
                    _ => folder.load_errors = folder.load_errors.saturating_add(1),
                }
            }
        }
        {
            let mut statement =
                conn.prepare("SELECT asset,rule,at_ms FROM agent_fold_seen ORDER BY at_ms DESC LIMIT ?1")?;
            let rows = statement.query_map([MAX_SEEN as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
            })?;
            for row in rows {
                let (asset, rule, at) = row?;
                folder.seen.insert((asset, rule), at);
            }
        }
        let mut statement = conn.prepare("SELECT key,body FROM agent_fold_keys ORDER BY until_ms DESC LIMIT ?1")?;
        let rows = statement.query_map([MAX_KEYS as i64], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (key, body) = row?;
            match serde_json::from_str::<Keyed>(&body) {
                Ok(keyed) => {
                    folder.keys.insert(key, keyed);
                }
                Err(_) => folder.load_errors = folder.load_errors.saturating_add(1),
            }
        }
        Ok(folder)
    }

    pub(crate) fn open_len(&self) -> usize {
        self.open.len()
    }

    /// Every decided record moves its machine's event clock, offered or not.
    pub(crate) fn observe(&mut self, asset: &str, observed_ms: i64) {
        let at = self.clock.entry(asset.to_owned()).or_insert(observed_ms);
        *at = (*at).max(observed_ms);
    }

    /// Offer one record whose outcome is a case or a would-be case. Cases made now (this record's
    /// own, or an episode it ended or pushed out) are appended to `made`.
    pub(crate) fn offer(&mut self, offer: &Offer<'_>, now_s: i64, made: &mut Vec<Made>) -> Placed {
        self.observe(offer.asset, offer.observed_ms);
        let rule = rule_of(offer.value);
        let level = level_of(offer.value);
        let native_level = offer.native.map_or(0, |n| n.1);
        let member = |part: Part| Member {
            record: offer.record,
            rule: rule.clone(),
            level,
            part,
            at: offer.observed_ms,
            announced: offer.facts.announced,
            failure: offer.login_failure,
        };
        if level.max(native_level) >= HIGH_LEVEL {
            // High and critical never wait and are never folded.
            count(&mut self.writes, "records", 1);
            count(&mut self.writes, "records_alone", 1);
            let episode = self.new_episode(
                offer,
                "alone",
                String::new(),
                false,
                member(Part::Other),
                BTreeSet::new(),
                None,
                None,
                now_s,
            );
            self.make(episode, made);
            return Placed::Opened;
        }
        let shape = shape(offer.asset, offer.value, offer.hint);
        count(&mut self.writes, "records", 1);
        count(&mut self.writes, &format!("records_{}", shape.kind), 1);
        let Some(key) = shape.key.clone() else {
            let episode = self.new_episode(
                offer,
                "single",
                String::new(),
                false,
                member(shape.part),
                shape.users,
                None,
                None,
                now_s,
            );
            self.make(episode, made);
            return Placed::Opened;
        };
        // An open episode of the same key: join it if the record fits, else make it as it is.
        let mut misfit = false;
        if let Some(case) = self.by_key.get(&key).copied() {
            let fits = self.open.get(&case).is_some_and(|e| fits(e, offer, &rule, &shape));
            if fits {
                if let Some(episode) = self.open.get_mut(&case) {
                    join(episode, offer, member(shape.part), &shape, now_s);
                    let closed = episode.closed;
                    self.dirty_open.insert(case);
                    if closed && let Some(episode) = self.take_open(case) {
                        self.make(episode, made);
                    }
                }
                return Placed::Folded;
            }
            if let Some(episode) = self.take_open(case) {
                self.make(episode, made);
            }
            misfit = true;
        }
        // A session line after its episode was made: attached to that case when no worse.
        let late = format!("late|{key}");
        if !misfit
            && shape.pid
            && matches!(shape.part, Part::Open | Part::Close | Part::Other)
            && let Some(keyed) = self
                .keys
                .get(&late)
                .filter(|k| {
                    k.until_ms >= offer.observed_ms && offer.observed_ms >= k.first_ms.saturating_sub(EARLIER_MS)
                })
                .cloned()
            && shape.users.iter().all(|u| keyed.users.contains(u))
        {
            // A rule the case lacks is taken only when an earlier case on this machine already
            // had it (so it is no first appearance), and never a rule on the never-list.
            let known = keyed.rules.contains(&rule) || self.known(offer.asset, &rule);
            let native_ok = offer.native.is_none_or(|n| keyed.native.contains(n.0));
            let no_worse =
                level <= keyed.level && known && native_ok && !worse(RecordFacts::from_text(&keyed.facts), offer.facts);
            let kind = kind_code(&keyed.kind);
            if no_worse {
                self.writes.members.push((offer.record, keyed.case, "late", kind, None));
                count(&mut self.writes, "late_members", 1);
                self.add_rule(keyed.case, &rule);
                self.note_seen(offer.asset, &rule, offer.observed_ms);
                return Placed::Folded;
            }
            let episode =
                self.new_episode(offer, shape.kind, key, true, member(shape.part), shape.users, None, None, now_s);
            count(&mut self.writes, "late_own", 1);
            self.make_late_own(episode, keyed.case, made);
            return Placed::Opened;
        }
        self.make_room(offer.asset, made);
        let episode = self.new_episode(
            offer,
            shape.kind,
            key.clone(),
            shape.pid,
            member(shape.part),
            shape.users,
            shape.folder,
            shape.path,
            now_s,
        );
        let case = episode.case;
        if episode.closed {
            self.make(episode, made);
        } else {
            self.by_key.insert(key, case);
            self.open.insert(case, episode);
            self.dirty_open.insert(case);
        }
        Placed::Opened
    }

    #[allow(clippy::too_many_arguments)]
    fn new_episode(
        &self,
        offer: &Offer<'_>,
        kind: &str,
        key: String,
        pid: bool,
        first: Member,
        users: BTreeSet<String>,
        folder: Option<String>,
        path: Option<String>,
        now_s: i64,
    ) -> Episode {
        fresh_episode(offer, kind, key, pid, first, users, folder, path, now_s)
    }

    fn take_open(&mut self, case: i64) -> Option<Episode> {
        let episode = self.open.remove(&case)?;
        if self.by_key.get(&episode.key) == Some(&case) {
            self.by_key.remove(&episode.key);
        }
        self.dirty_open.insert(case);
        Some(episode)
    }

    /// Before an episode is opened: when its machine or the whole store is at its bound, the
    /// oldest open episode is made as it is.
    fn make_room(&mut self, asset: &str, made: &mut Vec<Made>) {
        let oldest = |open: &BTreeMap<i64, Episode>, only: Option<&str>| {
            open.values()
                .filter(|e| only.is_none_or(|a| e.asset == a))
                .min_by_key(|e| (e.first_ms, e.case))
                .map(|e| e.case)
        };
        loop {
            let here = self.open.values().filter(|e| e.asset == asset).count();
            let victim = if here >= MAX_OPEN_PER_MACHINE {
                oldest(&self.open, Some(asset))
            } else if self.open.len() >= MAX_OPEN {
                oldest(&self.open, None)
            } else {
                None
            };
            let Some(case) = victim else { return };
            if let Some(episode) = self.take_open(case) {
                self.forced = self.forced.saturating_add(1);
                count(&mut self.writes, "forced_closes", 1);
                self.make(episode, made);
            } else {
                return;
            }
        }
    }

    /// Make every open episode whose hold has run out (event time on its machine, or manager
    /// time), and drop made cases that can no longer take repeats or late members.
    pub(crate) fn expire(&mut self, now_s: i64, made: &mut Vec<Made>) {
        self.today = now_s.div_euclid(86_400);
        let due: Vec<i64> = self
            .open
            .values()
            .filter(|e| {
                let clock = self.clock.get(&e.asset).copied().unwrap_or(e.last_ms);
                let hold = hold_ms(&e.kind, e.pid);
                let cap = cap_ms(&e.kind);
                e.closed
                    || clock.saturating_sub(e.last_ms) > hold
                    || now_s.saturating_sub(e.touched_s).saturating_mul(1000) >= hold
                    || clock.saturating_sub(e.first_ms) > cap
                    || now_s.saturating_sub(e.opened_s).saturating_mul(1000) >= cap
            })
            .map(|e| e.case)
            .collect();
        for case in due {
            if let Some(episode) = self.take_open(case) {
                self.make(episode, made);
            }
        }
        let gone: Vec<String> = self
            .keys
            .iter()
            .filter(|(_, k)| self.clock.get(&k.asset).is_some_and(|c| *c > k.until_ms))
            .map(|(key, _)| key.clone())
            .collect();
        for key in gone {
            self.keys.remove(&key);
            self.dirty_keys.insert(key);
        }
    }

    /// Clean shutdown: make every open episode as it is.
    pub(crate) fn close_all(&mut self, made: &mut Vec<Made>) {
        let all: Vec<i64> = self.open.keys().copied().collect();
        for case in all {
            if let Some(episode) = self.take_open(case) {
                count(&mut self.writes, "shutdown_closes", 1);
                self.make(episode, made);
            }
        }
    }

    /// A rule that is already part of a case on this machine, and not one the never-list holds by
    /// its number: taking a member with it hides no first appearance and no never-list rule.
    fn known(&self, asset: &str, rule: &str) -> bool {
        !never_rule(rule) && self.seen.contains_key(&(asset.to_owned(), rule.to_owned()))
    }

    fn note_seen(&mut self, asset: &str, rule: &str, at_ms: i64) {
        let key = (asset.to_owned(), rule.to_owned());
        if !self.seen.contains_key(&key) {
            while self.seen.len() >= MAX_SEEN {
                let Some(oldest) = self.seen.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone()) else { break };
                self.seen.remove(&oldest);
                self.writes.seen_del.push(oldest);
            }
        }
        let at = self.seen.entry(key).or_insert(at_ms);
        *at = (*at).max(at_ms);
        self.writes.seen_put.push((asset.to_owned(), rule.to_owned(), *at));
    }

    /// A late member's rule becomes one of its case's rules (for later repeats and late members).
    fn add_rule(&mut self, case: i64, rule: &str) {
        let keys: Vec<String> = self.keys.iter().filter(|(_, k)| k.case == case).map(|(key, _)| key.clone()).collect();
        for key in keys {
            if let Some(keyed) = self.keys.get_mut(&key)
                && keyed.rules.len() < MAX_RULES
                && keyed.rules.insert(rule.to_owned())
            {
                self.dirty_keys.insert(key);
            }
        }
    }

    fn put_key(&mut self, key: String, keyed: Keyed) {
        if !self.keys.contains_key(&key) {
            while self.keys.len() >= MAX_KEYS {
                let Some(first) = self.keys.iter().min_by_key(|(_, k)| (k.until_ms, k.case)).map(|(k, _)| k.clone())
                else {
                    break;
                };
                self.keys.remove(&first);
                self.dirty_keys.insert(first);
                self.keys_evicted = self.keys_evicted.saturating_add(1);
            }
        }
        self.dirty_keys.insert(key.clone());
        self.keys.insert(key, keyed);
    }

    /// A late member that would make the made case worse: its own case at once.
    fn make_late_own(&mut self, episode: Episode, late_of: i64, made: &mut Vec<Made>) {
        let kind = kind_code(&episode.kind);
        self.writes.members.push((episode.case, episode.case, "late_own", kind, Some(late_of)));
        for rule in &episode.rules {
            self.note_seen(&episode.asset, rule, episode.last_ms);
        }
        count(&mut self.writes, "cases", 1);
        count(&mut self.writes, &format!("cases_{kind}"), 1);
        if let Some(out) = self.case_of(&episode) {
            made.push(out);
        }
    }

    fn case_of(&mut self, episode: &Episode) -> Option<Made> {
        let Some((record, facts, named)) = case_record(episode) else {
            self.load_errors = self.load_errors.saturating_add(1);
            count(&mut self.writes, "record_unreadable", 1);
            return None;
        };
        if episode.on {
            self.writes.bodies.push((episode.case, named, spud_proto::canonical::to_vec(&record)));
        }
        Some(Made { case: episode.case, named, record, facts, on: episode.on })
    }

    /// Make an episode: taken by an earlier case of the same shape as a repeat, or a case of its own.
    fn make(&mut self, episode: Episode, made: &mut Vec<Made>) {
        let kind = kind_code(&episode.kind);
        let level = episode.members.iter().map(|m| m.level).max().unwrap_or(0);
        let named = episode.members.get(episode.named).cloned();
        let record: Option<Value> =
            spud_proto::strict::parse(episode.record.as_bytes(), &spud_proto::strict::Limits::EVENT).ok();
        let facts = RecordFacts::from_text(&episode.facts);
        // The action step decides a case when it is made and is never shown a repeat attached
        // later, so failed logins (which it counts towards blocking an address) are never folded
        // into a case already made: each connection's episode stays a case of its own.
        let failures = episode.members.iter().any(|m| m.failure);
        let repeat = match (&named, &record) {
            (Some(named), Some(record)) if kind != "alone" && !failures => {
                Some(repeat_key(kind, &episode.asset, &named.rule, record, episode.folder.as_deref()))
            }
            _ => None,
        };
        let records = episode.members.len() as u64;
        // A repeat of a case already made?
        if let Some(key) = &repeat
            && let Some(group) = self.keys.get(key).cloned()
            && group.kind == kind
            && group.until_ms >= episode.first_ms
            && episode.first_ms >= group.first_ms.saturating_sub(EARLIER_MS)
            && episode.last_ms.saturating_sub(group.first_ms) <= REPEAT_SPAN_SECONDS * 1000
            && level <= group.level
            && episode.rules.iter().all(|r| group.rules.contains(r) || self.known(&episode.asset, r))
            && episode.native.is_subset(&group.native)
            && !worse(RecordFacts::from_text(&group.facts), facts)
            && group.records.saturating_add(records) <= MAX_CASE_RECORDS
        {
            for m in &episode.members {
                self.writes.members.push((m.record, group.case, "repeat", kind, None));
            }
            if episode.on {
                self.writes.folded.push(episode.case);
            }
            count(&mut self.writes, "repeat_episodes", 1);
            count(&mut self.writes, "repeat_records", records);
            for rule in &episode.rules {
                self.note_seen(&episode.asset, rule, episode.last_ms);
            }
            let last_ms = group.last_ms.max(episode.last_ms);
            let mut rules = group.rules.clone();
            for rule in &episode.rules {
                if rules.len() < MAX_RULES {
                    rules.insert(rule.clone());
                }
            }
            let updated = Keyed {
                rules,
                last_ms,
                records: group.records.saturating_add(records),
                until_ms: last_ms
                    .saturating_add(REPEAT_SECONDS * 1000)
                    .min(group.first_ms.saturating_add(REPEAT_SPAN_SECONDS * 1000)),
                ..group.clone()
            };
            self.put_key(key.clone(), updated);
            if episode.pid && !episode.closed {
                self.put_key(
                    format!("late|{}", episode.key),
                    Keyed { until_ms: episode.last_ms.saturating_add(LATE_SECONDS * 1000), ..group },
                );
            }
            return;
        }
        // A case of its own.
        for (i, m) in episode.members.iter().enumerate() {
            let role = if kind == "alone" {
                "alone"
            } else if i == 0 {
                "opened"
            } else {
                "member"
            };
            self.writes.members.push((m.record, episode.case, role, kind, None));
        }
        count(&mut self.writes, "cases", 1);
        count(&mut self.writes, &format!("cases_{kind}"), 1);
        for rule in &episode.rules {
            self.note_seen(&episode.asset, rule, episode.last_ms);
        }
        let keyed = Keyed {
            case: episode.case,
            asset: episode.asset.clone(),
            kind: kind.to_owned(),
            level,
            facts: episode.facts.clone(),
            rules: episode.rules.clone(),
            native: episode.native.clone(),
            first_ms: episode.first_ms,
            last_ms: episode.last_ms,
            records,
            users: episode.users.clone(),
            until_ms: episode
                .last_ms
                .saturating_add(REPEAT_SECONDS * 1000)
                .min(episode.first_ms.saturating_add(REPEAT_SPAN_SECONDS * 1000)),
        };
        if episode.pid && !episode.closed {
            self.put_key(
                format!("late|{}", episode.key),
                Keyed { until_ms: episode.last_ms.saturating_add(LATE_SECONDS * 1000), ..keyed.clone() },
            );
        }
        if let Some(key) = repeat {
            self.put_key(key, keyed);
        }
        if let Some(out) = self.case_of(&episode) {
            made.push(out);
        }
    }

    /// Hand over what this batch must write; the batch keeps it until it commits.
    pub(crate) fn drain(&mut self) -> Writes {
        let mut writes = std::mem::take(&mut self.writes);
        if self.today != self.bound_day {
            writes.check_bound = true;
            self.bound_day = self.today;
        }
        for case in std::mem::take(&mut self.dirty_open) {
            match self.open.get(&case) {
                Some(episode) => match serde_json::to_string(episode) {
                    Ok(body) => writes.open_put.push((case, episode.asset.clone(), body)),
                    Err(_) => self.load_errors = self.load_errors.saturating_add(1),
                },
                None => writes.open_del.push(case),
            }
        }
        for key in std::mem::take(&mut self.dirty_keys) {
            match self.keys.get(&key) {
                Some(keyed) => match serde_json::to_string(keyed) {
                    Ok(body) => writes.key_put.push((key, keyed.case, keyed.until_ms, body)),
                    Err(_) => self.load_errors = self.load_errors.saturating_add(1),
                },
                None => writes.key_del.push(key),
            }
        }
        writes
    }

    /// The `fold` object of `agent_cases` in the health record.
    pub(crate) fn health(&self, conn: &Connection, today: i64) -> Result<serde_json::Value> {
        let day = day_counts(conn, today)?;
        let mut by_kind = serde_json::Map::new();
        for kind in KINDS {
            let open = self.open.values().filter(|e| e.kind == kind).count();
            by_kind.insert(
                kind.to_owned(),
                serde_json::json!({
                    "records": day.get(&format!("records_{kind}")).copied().unwrap_or(0),
                    "cases": day.get(&format!("cases_{kind}")).copied().unwrap_or(0),
                    "open": open,
                }),
            );
        }
        let get = |name: &str| day.get(name).copied().unwrap_or(0);
        Ok(serde_json::json!({
            "enabled": true,
            "open_episodes": self.open.len(),
            "attachable": self.keys.len(),
            "today": {
                "alerting_records": get("records"),
                "cases": get("cases"),
                "by_kind": by_kind,
                "repeat_episodes": get("repeat_episodes"),
                "repeat_records": get("repeat_records"),
                "late_members": get("late_members"),
                "late_own_cases": get("late_own"),
                "forced_closes": get("forced_closes"),
                "shutdown_closes": get("shutdown_closes"),
            },
            "since_start": {"forced_closes": self.forced, "keys_evicted": self.keys_evicted, "load_errors": self.load_errors},
            "bounds": {
                "hold_seconds": HOLD_SECONDS,
                "no_pid_seconds": NO_PID_SECONDS,
                "episode_cap_seconds": EPISODE_CAP_SECONDS,
                "burst_seconds": BURST_SECONDS,
                "burst_cap_seconds": BURST_CAP_SECONDS,
                "late_seconds": LATE_SECONDS,
                "repeat_seconds": REPEAT_SECONDS,
                "repeat_span_seconds": REPEAT_SPAN_SECONDS,
                "open_per_machine": MAX_OPEN_PER_MACHINE,
                "open": MAX_OPEN,
            },
        }))
    }
}

/// One day's counts of this step, by name. Empty when the table does not exist.
pub(crate) fn day_counts(conn: &Connection, day: i64) -> Result<BTreeMap<String, u64>> {
    let present: bool = conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_fold_days'", [], |r| {
            r.get::<_, i64>(0)
        })
        .optional()?
        .is_some();
    if !present {
        return Ok(BTreeMap::new());
    }
    let mut statement = conn.prepare("SELECT name,value FROM agent_fold_days WHERE day=?1 ORDER BY name LIMIT 128")?;
    let rows = statement.query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (name, value) = row?;
        out.insert(name, u64::try_from(value).unwrap_or(0));
    }
    Ok(out)
}

/// A new episode of one member (also used by [`replay`]).
#[allow(clippy::too_many_arguments)]
fn fresh_episode(
    offer: &Offer<'_>,
    kind: &str,
    key: String,
    pid: bool,
    first: Member,
    users: BTreeSet<String>,
    folder: Option<String>,
    path: Option<String>,
    now_s: i64,
) -> Episode {
    let closed = first.part == Part::Close;
    let rules = BTreeSet::from([first.rule.clone()]);
    let native = offer.native.map(|n| BTreeSet::from([n.0.to_owned()])).unwrap_or_default();
    Episode {
        case: offer.record,
        asset: offer.asset.to_owned(),
        kind: kind.to_owned(),
        key,
        pid,
        on: offer.on,
        first_ms: offer.observed_ms,
        last_ms: offer.observed_ms,
        opened_s: now_s,
        touched_s: now_s,
        users,
        closed,
        members: vec![first],
        named: 0,
        record: spud_proto::canonical::to_string(offer.value),
        facts: offer.facts.to_text(),
        rules,
        native,
        folder,
        paths: path.into_iter().collect(),
        path_count: 1,
    }
}

/// The case record an episode makes, its facts and the record that names it; `None` when the
/// kept record cannot be read.
fn case_record(episode: &Episode) -> Option<(Value, RecordFacts, i64)> {
    let mut record = spud_proto::strict::parse(episode.record.as_bytes(), &spud_proto::strict::Limits::EVENT).ok()?;
    if episode.members.len() > 1
        && let Value::Object(map) = &mut record
    {
        map.insert(FOLD_MEMBER.to_owned(), Value::Object(fold_member(episode)));
    }
    let named = episode.members.get(episode.named).map_or(episode.case, |m| m.record);
    Some((record, RecordFacts::from_text(&episode.facts), named))
}

/// Make again, read-only, the case record of a case made of `offers` (`spudd
/// export-review-cases`): its members in the order they joined, the first the one that opened
/// it, `alone` for a high or critical record that never waited. The members are joined as the
/// folding step joined them ([`join`]) without its checks of time and fit, which already held
/// when the case was made. Returns the case record and the record that names it; `None` for no
/// members or a record that cannot be read.
pub(crate) fn replay(offers: &[Offer<'_>], alone: bool) -> Option<(Value, RecordFacts, i64)> {
    let (first, rest) = offers.split_first()?;
    let member = |offer: &Offer<'_>, part: Part| Member {
        record: offer.record,
        rule: rule_of(offer.value),
        level: level_of(offer.value),
        part,
        at: offer.observed_ms,
        announced: offer.facts.announced,
        failure: offer.login_failure,
    };
    let opened = shape(first.asset, first.value, first.hint);
    let mut episode = if alone {
        fresh_episode(first, "alone", String::new(), false, member(first, Part::Other), BTreeSet::new(), None, None, 0)
    } else {
        let pid = opened.pid && opened.key.is_some();
        let key = opened.key.unwrap_or_default();
        fresh_episode(
            first,
            opened.kind,
            key,
            pid,
            member(first, opened.part),
            opened.users,
            opened.folder,
            opened.path,
            0,
        )
    };
    for offer in rest {
        let joined = shape(offer.asset, offer.value, offer.hint);
        join(&mut episode, offer, member(offer, joined.part), &joined, 0);
    }
    case_record(&episode)
}

/// The shape of a case for spreading an export over many shapes: [`repeat_key`] of its naming
/// record (kind, machine, naming rule and its distinguishing members: source address,
/// accounts, command, program, path or watched folder).
pub(crate) fn shape_key(asset: &str, value: &Value, hint: &Hint) -> String {
    let found = shape(asset, value, hint);
    repeat_key(kind_code(found.kind), asset, &rule_of(value), value, found.folder.as_deref())
}

/// What one member of a case is, in the folding step's own words (`command`, `session opened`,
/// `file change`, ...), and for a file change its path: evidence version 2's `case_members`.
pub(crate) fn part_of(asset: &str, value: &Value, hint: &Hint) -> (&'static str, Option<String>) {
    let found = shape(asset, value, hint);
    (found.part.words(), found.path)
}

/// How far before an episode or a made case began a record of the same key may still be observed
/// and join it: the largest reorder window a site may set. A record observed earlier than that (a
/// backlog after an outage, a process id used again) is about something else and makes its own
/// case (review 2026-11-27, decisions F5).
pub const EARLIER_MS: i64 = crate::agent_decide::MAX_REORDER_SECONDS as i64 * 1000;

fn fits(episode: &Episode, offer: &Offer<'_>, rule: &str, shape: &Shape) -> bool {
    if offer.observed_ms < episode.first_ms.saturating_sub(EARLIER_MS) {
        return false;
    }
    let gap = offer.observed_ms.saturating_sub(episode.last_ms);
    let span = episode.last_ms.max(offer.observed_ms).saturating_sub(episode.first_ms.min(offer.observed_ms));
    if episode.closed
        || episode.members.len() >= MAX_MEMBERS
        || gap > hold_ms(&episode.kind, episode.pid)
        || span > cap_ms(&episode.kind)
        || (!episode.rules.contains(rule) && episode.rules.len() >= MAX_RULES)
    {
        return false;
    }
    // One accepted login and one sudo command per episode: a second one is a new run. No
    // authentication line follows an accepted login on one connection.
    let has = |part: Part| episode.members.iter().any(|m| m.part == part);
    if matches!(shape.part, Part::AuthOk | Part::Command) && has(shape.part) {
        return false;
    }
    if matches!(shape.part, Part::AuthOk | Part::AuthFail) && has(Part::AuthOk) {
        return false;
    }
    // Every account the line names must be one the episode has.
    episode.users.is_empty() || shape.users.iter().all(|u| episode.users.contains(u))
}

fn join(episode: &mut Episode, offer: &Offer<'_>, member: Member, shape: &Shape, now_s: i64) {
    let named = episode.members.get(episode.named);
    let better = named.is_none_or(|n| (member.level, member.part) > (n.level, n.part));
    if member.part == Part::Close {
        episode.closed = true;
    }
    episode.last_ms = episode.last_ms.max(offer.observed_ms);
    episode.first_ms = episode.first_ms.min(offer.observed_ms);
    episode.touched_s = now_s;
    if episode.users.is_empty() {
        episode.users.extend(shape.users.iter().cloned());
    }
    episode.rules.insert(member.rule.clone());
    if let Some((code, _)) = offer.native {
        episode.native.insert(code.to_owned());
    }
    episode.facts = merge_facts(RecordFacts::from_text(&episode.facts), offer.facts).to_text();
    if let Some(path) = &shape.path {
        episode.path_count = episode.path_count.saturating_add(1);
        if episode.paths.len() < MAX_PATHS && !episode.paths.contains(path) {
            episode.paths.push(path.clone());
        }
    }
    episode.members.push(member);
    if better {
        episode.named = episode.members.len().saturating_sub(1);
        episode.record = spud_proto::canonical::to_string(offer.value);
    }
}

/// The plain words of a case made of several records.
fn words(episode: &Episode) -> String {
    let n = episode.members.len();
    let parts = |part: Part| episode.members.iter().filter(|m| m.part == part).count();
    let session = match (parts(Part::Open) > 0, parts(Part::Close) > 0) {
        (true, true) => ", session opened and closed",
        (true, false) => ", session opened",
        (false, true) => ", session closed",
        (false, false) => "",
    };
    let records = |n: usize| if n == 1 { "1 record".to_owned() } else { format!("{n} records") };
    match episode.kind.as_str() {
        "login" => {
            let (ok, failed) = (parts(Part::AuthOk), parts(Part::AuthFail));
            let head = match (ok, failed) {
                (0, 0) => "SSH session lines of one connection".to_owned(),
                (0, 1) => "SSH login failed".to_owned(),
                (0, f) => format!("SSH login failed {f} times"),
                (_, 0) => "SSH login by a user".to_owned(),
                (_, 1) => "SSH login by a user after 1 failed attempt".to_owned(),
                (_, f) => format!("SSH login by a user after {f} failed attempts"),
            };
            format!("{head}{session}: {}", records(n))
        }
        "sudo" => {
            let head = if parts(Part::Command) > 0 { "sudo command run by a user" } else { "sudo lines of one run" };
            format!("{head}{session}: {}", records(n))
        }
        "files" => {
            let seconds = episode.last_ms.saturating_sub(episode.first_ms).div_euclid(1000);
            let announced = episode.members.iter().filter(|m| m.announced).count();
            let marked = match announced {
                0 => String::new(),
                a if a == n => ", all announced".to_owned(),
                a => format!(", {a} of {n} announced (mixed)"),
            };
            format!("{n} file changes under one watched folder within {seconds} seconds{marked}")
        }
        _ => format!("{} of one kind on one machine", records(n)),
    }
}

fn fold_member(episode: &Episode) -> Map {
    let mut listed: Vec<String> = episode
        .members
        .iter()
        .take(MAX_LISTED)
        .map(|m| format!("record {} rule {} level {} {}", m.record, m.rule, m.level, m.part.words()))
        .collect();
    if episode.members.len() > MAX_LISTED {
        listed.push(format!("and {} more", episode.members.len() - MAX_LISTED));
    }
    let mut map = Map::new();
    map.insert("schema".into(), Value::from(FOLD_SCHEMA));
    map.insert("kind".into(), Value::from(kind_code(&episode.kind)));
    map.insert("case_record".into(), Value::from(episode.case));
    map.insert("records".into(), Value::from(episode.members.len() as u64));
    map.insert("text".into(), Value::from(words(episode)));
    map.insert("first_ms".into(), Value::from(episode.first_ms));
    map.insert("last_ms".into(), Value::from(episode.last_ms));
    map.insert("rules".into(), Value::Array(episode.rules.iter().map(|r| Value::from(r.as_str())).collect()));
    map.insert("native".into(), Value::Array(episode.native.iter().map(|r| Value::from(r.as_str())).collect()));
    map.insert("members".into(), Value::Array(listed.into_iter().map(Value::from).collect()));
    if episode.kind == "files" {
        map.insert("paths".into(), Value::Array(episode.paths.iter().map(|p| Value::from(p.as_str())).collect()));
        map.insert("path_count".into(), Value::from(episode.path_count));
        map.insert("announced".into(), Value::from(episode.members.iter().filter(|m| m.announced).count() as u64));
    }
    map
}

/// The compact form of a folded case that its queue event carries in `source_metadata.folded`
/// (the model reviewer is shown it): kind, count, words, rules, first and last time, at most
/// [`MAX_LISTED`] members, at most three paths.
pub(crate) fn compact(fold: &Map) -> Map {
    let mut out = Map::new();
    for key in ["kind", "records", "text", "rules", "first_ms", "last_ms", "path_count", "announced"] {
        if let Some(v) = fold.get(key) {
            out.insert(key.to_owned(), v.clone());
        }
    }
    if let Some(Value::Array(members)) = fold.get("members") {
        out.insert("members".into(), Value::Array(members.iter().take(MAX_LISTED + 1).cloned().collect()));
    }
    if let Some(Value::Array(paths)) = fold.get("paths") {
        out.insert("paths".into(), Value::Array(paths.iter().take(3).cloned().collect()));
    }
    out
}

/// The member rules a folded case carries (at most [`MAX_RULES`], each a plain rule text).
pub(crate) fn member_rules(event: &Map) -> Vec<&str> {
    let Some(Value::Array(rules)) = event.get(FOLD_MEMBER).and_then(|f| f.get("rules")) else { return Vec::new() };
    rules
        .iter()
        .take(MAX_RULES)
        .filter_map(Value::as_str)
        .filter(|r| {
            (1..=64).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    fn line(program: &str, pid: Option<u32>, text: &str, data: &[(&str, &str)], rule: (&str, i64)) -> Value {
        let header = match pid {
            Some(pid) => format!("Nov 12 10:00:00 host1 {program}[{pid}]: {text}"),
            None => format!("Nov 12 10:00:00 host1 {program}: {text}"),
        };
        let mut map = Map::new();
        map.insert("location".into(), Value::from("journald"));
        map.insert("full_log".into(), Value::from(header));
        map.insert("predecoder".into(), Value::Object(Map::from([("program_name".to_owned(), Value::from(program))])));
        map.insert(
            "data".into(),
            Value::Object(data.iter().map(|(k, v)| ((*k).to_owned(), Value::from(*v))).collect()),
        );
        map.insert(
            "rule".into(),
            Value::Object(Map::from([
                ("id".to_owned(), Value::from(rule.0)),
                ("level".to_owned(), Value::from(rule.1)),
            ])),
        );
        Value::Object(map)
    }

    fn facts() -> RecordFacts {
        RecordFacts {
            persistence_change: Fact::No,
            sensor_problem: Fact::No,
            message_too_long: false,
            announced: false,
        }
    }

    struct Run {
        folder: Folder,
        made: Vec<Made>,
        hint: Hint,
    }

    impl Run {
        fn new() -> Self {
            let conn = Connection::open_in_memory().unwrap();
            Self {
                folder: Folder::open(&conn).unwrap(),
                made: Vec::new(),
                hint: Hint { boot: Some("b".into()), root: None },
            }
        }
        fn offer(&mut self, record: i64, at_s: i64, value: &Value) -> Placed {
            let offer = Offer {
                record,
                asset: "002",
                observed_ms: at_s * 1000,
                value,
                facts: facts(),
                native: None,
                hint: &self.hint,
                on: false,
                login_failure: false,
            };
            self.folder.offer(&offer, at_s, &mut self.made)
        }
    }

    fn login(pid: u32, user: &str, from: &str) -> [Value; 3] {
        [
            line(
                "sshd",
                Some(pid),
                &format!("Accepted publickey for {user} from {from} port 5{pid} ssh2"),
                &[("dstuser", user), ("srcip", from)],
                ("5715", 3),
            ),
            line(
                "sshd",
                Some(pid),
                &format!("pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)"),
                &[("dstuser", user), ("uid", "0")],
                ("5501", 3),
            ),
            line(
                "sshd",
                Some(pid),
                &format!("pam_unix(sshd:session): session closed for user {user}"),
                &[("dstuser", user)],
                ("5502", 3),
            ),
        ]
    }

    #[test]
    fn the_three_lines_of_one_login_are_one_case_named_by_the_accepted_line() {
        let mut run = Run::new();
        let [a, b, c] = login(4100, "svc1", "192.0.2.10");
        assert_eq!(run.offer(1, 100, &a), Placed::Opened);
        assert_eq!(run.offer(2, 100, &b), Placed::Folded);
        assert!(run.made.is_empty(), "still gathering");
        assert_eq!(run.offer(3, 101, &c), Placed::Folded);
        assert_eq!(run.made.len(), 1, "the close ends the episode at once");
        let made = &run.made[0];
        assert_eq!(made.case, 1);
        let fold = made.record.get(FOLD_MEMBER).unwrap();
        assert_eq!(
            fold.get("text").and_then(Value::as_str),
            Some("SSH login by a user, session opened and closed: 3 records")
        );
        assert_eq!(made.record.get("rule").and_then(|r| r.get("id")).and_then(Value::as_str), Some("5715"));
        let writes = run.folder.drain();
        let roles: Vec<(i64, &str)> = writes.members.iter().map(|m| (m.0, m.2)).collect();
        assert_eq!(roles, [(1, "opened"), (2, "member"), (3, "member")]);
    }

    #[test]
    fn pending_fold_binds_the_naming_login_on_the_openers_row() {
        let mut conn = Connection::open_in_memory().unwrap();
        let mut folder = Folder::open(&conn).unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_records(id INTEGER PRIMARY KEY, digest TEXT);
             CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, admission TEXT, body BLOB, pending_named INTEGER, pending_digest TEXT, pending_facts TEXT, pending_shape INTEGER, pending_authenticated INTEGER);
             INSERT INTO agent_records VALUES(1,'open'),(2,'login'),(3,'close');
             INSERT INTO agent_decisions(record,admission) VALUES(1,'open'),(2,'folded'),(3,'folded');"
        ).unwrap();
        let [login, open, close] = login(4100, "svc1", "192.0.2.10");
        let hint = Hint { boot: Some("b".into()), root: None };
        let mut made = Vec::new();
        for (record, value) in [(1, &open), (2, &login), (3, &close)] {
            let offer = Offer {
                record,
                asset: "002",
                observed_ms: 100_000,
                value,
                facts: facts(),
                native: None,
                hint: &hint,
                on: true,
                login_failure: false,
            };
            folder.offer(&offer, 100, &mut made);
        }
        assert_eq!(made.iter().map(|m| (m.case, m.named)).collect::<Vec<_>>(), [(1, 2)]);
        let tx = conn.transaction().unwrap();
        let snapshot =
            crate::agent_decide::PendingAdmissionFacts { facts: made[0].facts, shape: Some(42), authenticated: true };
        let mut snapshots = BTreeMap::from([(1, snapshot)]);
        folder.drain().apply(&tx, 1, &mut snapshots).unwrap();
        assert!(snapshots.is_empty());
        let kept: (i64, i64, String) = tx
            .query_row(
                "SELECT record,pending_named,pending_digest FROM agent_decisions WHERE admission='pending'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(kept, (1, 2, "login".to_owned()));
        let kept: (String, i64, bool) = tx
            .query_row(
                "SELECT pending_facts,pending_shape,pending_authenticated FROM agent_decisions WHERE record=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(kept, (snapshot.facts.to_text(), 42, true));
    }

    #[test]
    fn another_process_or_account_is_another_episode_and_a_missing_close_is_made_after_the_hold() {
        let mut run = Run::new();
        let [a, b, _] = login(4100, "svc1", "192.0.2.10");
        let [x, _, _] = login(4200, "svc2", "192.0.2.11");
        run.offer(1, 100, &a);
        run.offer(2, 100, &x);
        // Same process id but another account: not joined, the open episode is made as it is.
        let odd = line(
            "sshd",
            Some(4100),
            "pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)",
            &[("dstuser", "root")],
            ("5501", 3),
        );
        run.offer(3, 101, &odd);
        assert_eq!(run.made.iter().map(|m| m.case).collect::<Vec<_>>(), [1]);
        // The session line of the first account now finds the root line's episode: not joined either.
        run.offer(4, 101, &b);
        assert_eq!(run.made.iter().map(|m| m.case).collect::<Vec<_>>(), [1, 3]);
        // 90 seconds of event time later the open ones are made.
        let mut made = Vec::new();
        run.folder.observe("002", (101 + HOLD_SECONDS + 1) * 1000);
        run.folder.expire(102, &mut made);
        assert_eq!(made.iter().map(|m| m.case).collect::<Vec<_>>(), [2, 4]);
    }

    #[test]
    fn a_late_close_is_attached_and_repeats_join_the_case_already_made() {
        let mut run = Run::new();
        let [a, b, c] = login(4100, "svc1", "192.0.2.10");
        run.offer(1, 100, &a);
        run.offer(2, 100, &b);
        let mut made = Vec::new();
        run.folder.observe("002", 300_000);
        run.folder.expire(300, &mut made);
        assert_eq!(made.len(), 1);
        // The close arrives 20 minutes later. No case on this machine had its rule yet, so it may
        // be a first appearance: its own case, naming the earlier one.
        assert_eq!(run.offer(3, 1300, &c), Placed::Opened);
        let writes = run.folder.drain();
        assert!(writes.members.iter().any(|m| m.0 == 3 && m.1 == 3 && m.2 == "late_own" && m.4 == Some(1)));
        // The next login's late close finds the rule known: attached to its case.
        let [a, b, c] = login(4300, "svc1", "192.0.2.10");
        run.offer(4, 2000, &a);
        run.offer(5, 2000, &b);
        let mut made = Vec::new();
        run.folder.observe("002", 2_200_000);
        run.folder.expire(2200, &mut made);
        assert_eq!(run.offer(6, 3000, &c), Placed::Folded);
        let writes = run.folder.drain();
        assert!(writes.members.iter().any(|m| m.0 == 6 && m.1 == 4 && m.2 == "late"), "{:?}", writes.members);
        // The next login of the same account from the same address, 5 minutes after the first:
        // a repeat of case 1... but the first case's last member is now 20 minutes old, so a new one.
        let mut run = Run::new();
        for (i, pid) in [4100u32, 4101, 4102].iter().enumerate() {
            let at = 100 + 120 * i64::try_from(i).unwrap();
            let lines = login(*pid, "svc1", "192.0.2.10");
            for (j, l) in lines.iter().enumerate() {
                run.offer(10 * (i64::try_from(i).unwrap() + 1) + i64::try_from(j).unwrap(), at + 1, l);
            }
        }
        assert_eq!(run.made.len(), 1, "three logins two minutes apart are one case");
        let writes = run.folder.drain();
        assert_eq!(writes.members.iter().filter(|m| m.2 == "repeat").count(), 6);
        assert_eq!(writes.counts.get("repeat_episodes"), Some(&2));
    }

    /// Review 2026-11-27, decisions F5: a record observed well before an episode or a made case
    /// began (a backlog after an outage, a process id used again) never joins it.
    #[test]
    fn an_older_record_of_the_same_key_opens_its_own_case() {
        let mut run = Run::new();
        // Every rule of a login known on the machine.
        for (i, l) in login(4100, "svc1", "192.0.2.10").iter().enumerate() {
            run.offer(1 + i64::try_from(i).unwrap(), 100, l);
        }
        // A made case; a close of the same process observed an hour before it began.
        let [a, b, c] = login(4300, "svc1", "192.0.2.10");
        run.offer(4, 5000, &a);
        run.offer(5, 5000, &b);
        let mut made = Vec::new();
        run.folder.observe("002", 5_200_000);
        run.folder.expire(5200, &mut made);
        assert_eq!(made.len(), 1);
        assert_eq!(run.offer(6, 5000 - 3600, &c), Placed::Opened, "not a late member of the later case");
        let writes = run.folder.drain();
        assert!(!writes.members.iter().any(|m| m.0 == 6 && m.2 == "late"), "{:?}", writes.members);
        // An open episode; a session line of the same process observed an hour before it began.
        let [a, b, _] = login(4400, "svc1", "192.0.2.10");
        run.offer(7, 9000, &a);
        assert_eq!(run.offer(8, 9000 - 3600, &b), Placed::Opened, "not a member of the later episode");
        // Within the reorder tolerance an earlier line still joins, and the episode's first time
        // moves back to it.
        let [a, b, c] = login(4500, "svc1", "192.0.2.10");
        run.offer(9, 12_000, &a);
        assert_eq!(run.offer(10, 12_000 - 30, &b), Placed::Folded);
        assert_eq!(run.offer(11, 12_001, &c), Placed::Folded);
        let fold = run.made.last().unwrap().record.get(FOLD_MEMBER).unwrap().clone();
        assert_eq!(fold.get("first_ms").and_then(Value::as_i64), Some((12_000 - 30) * 1000));
    }

    #[test]
    fn high_records_and_worse_members_are_never_folded() {
        let mut run = Run::new();
        let high = line(
            "sshd",
            Some(1),
            "Accepted password for root from 192.0.2.66 port 1 ssh2",
            &[("dstuser", "root")],
            ("40101", 12),
        );
        assert_eq!(run.offer(1, 100, &high), Placed::Opened);
        assert_eq!(run.made.len(), 1, "made at once");
        let writes = run.folder.drain();
        assert_eq!(writes.members.first().map(|m| m.2), Some("alone"));
        // A repeat with a rule the case does not have is not taken.
        let [a, b, c] = login(10, "svc1", "192.0.2.10");
        let mut run = Run::new();
        for (i, l) in [a.clone(), b.clone(), c.clone()].iter().enumerate() {
            run.offer(1 + i64::try_from(i).unwrap(), 100, l);
        }
        let [a2, _, c2] = login(11, "svc1", "192.0.2.10");
        let other = line(
            "sshd",
            Some(11),
            "pam_unix(sshd:session): session opened for user svc1(uid=1001) by (uid=0)",
            &[("dstuser", "svc1")],
            ("5599", 3),
        );
        run.offer(4, 160, &a2);
        run.offer(5, 160, &other);
        run.offer(6, 161, &c2);
        assert_eq!(run.made.len(), 2, "a member rule the first case lacks makes its own case");
    }

    /// An audit record as the projector writes it, named by `rule`.
    fn audit_record(rule: &str, uid: &str, auid: &str, exe: &str, comm: &str) -> Value {
        let mut audit = Map::from([
            ("type".to_owned(), Value::from("USER_CMD")),
            ("auid".to_owned(), Value::from(auid)),
            ("exe".to_owned(), Value::from(exe)),
            ("command".to_owned(), Value::from(comm)),
            ("res".to_owned(), Value::from("failed")),
        ]);
        if !uid.is_empty() {
            audit.insert("uid".to_owned(), Value::from(uid));
        }
        Value::Object(Map::from([
            ("data".to_owned(), Value::Object(Map::from([("audit".to_owned(), Value::Object(audit))]))),
            (
                "rule".to_owned(),
                Value::Object(Map::from([("id".to_owned(), Value::from(rule)), ("level".to_owned(), Value::from(5))])),
            ),
        ]))
    }

    const DENIED: &str = "sg-privilege-denied-v1";

    #[test]
    fn a_refused_privilege_request_repeats_per_machine_and_uid() {
        let a = audit_record(DENIED, "1000", "1000", "/usr/bin/sudo", "sudo");
        let b = audit_record(DENIED, "1000", "4294967295", "/usr/bin/su", "su");
        let other_uid = audit_record(DENIED, "1001", "1000", "/usr/bin/sudo", "sudo");
        assert_eq!(DENIED, spud_detect::Rule::PrivilegeDenied.code());
        let key = |asset: &str, rule: &str, v: &Value| repeat_key("single", asset, rule, v, None);
        assert_eq!(key("002", DENIED, &a), key("002", DENIED, &b));
        assert_ne!(key("002", DENIED, &a), key("002", DENIED, &other_uid));
        assert_ne!(key("002", DENIED, &a), key("003", DENIED, &a));
        // Without a uid the key is the usual one, which keeps the tool and login id.
        let no_uid = |exe: &str| audit_record(DENIED, "", "1000", exe, "sudo");
        assert_ne!(key("002", DENIED, &no_uid("/usr/bin/sudo")), key("002", DENIED, &no_uid("/usr/bin/su")));
        assert_ne!(key("002", DENIED, &no_uid("/usr/bin/sudo")), key("002", DENIED, &a));
        // Every other rule keeps the usual key too.
        let typed = |exe: &str| audit_record("80790", "1000", "1000", exe, "sudo");
        assert_ne!(key("002", "80790", &typed("/usr/bin/sudo")), key("002", "80790", &typed("/usr/bin/su")));
    }

    #[test]
    fn a_person_mistyping_sudo_again_and_again_is_one_case_with_a_count() {
        let mut run = Run::new();
        let offer = |run: &mut Run, record: i64, asset: &str, at_s: i64, value: &Value| {
            let offer = Offer {
                record,
                asset,
                observed_ms: at_s * 1000,
                value,
                facts: facts(),
                native: Some((DENIED, 5)),
                hint: &run.hint,
                on: false,
                login_failure: false,
            };
            run.folder.offer(&offer, at_s, &mut run.made)
        };
        let person = |exe: &str| audit_record(DENIED, "1000", "1000", exe, "sudo");
        offer(&mut run, 1, "002", 100, &person("/usr/bin/sudo"));
        assert_eq!(run.made.len(), 1, "the first refusal is a case");
        // The same account on the same machine, other tools, within the repeat windows.
        for (i, exe) in ["/usr/bin/sudo", "/usr/bin/su", "/usr/bin/sudo"].iter().enumerate() {
            offer(&mut run, 2 + i64::try_from(i).unwrap(), "002", 200 + 300 * i64::try_from(i).unwrap(), &person(exe));
        }
        assert_eq!(run.made.len(), 1, "repeats fold into the open case");
        // Another account, another machine: cases of their own.
        offer(&mut run, 5, "002", 900, &audit_record(DENIED, "1001", "1001", "/usr/bin/sudo", "sudo"));
        offer(&mut run, 6, "003", 900, &person("/usr/bin/sudo"));
        assert_eq!(run.made.len(), 3);
        // Refusals that go on every 500 seconds keep folding until the case is an hour old.
        for (i, at_s) in [1300, 1800, 2300, 2800, 3300].into_iter().enumerate() {
            offer(&mut run, 7 + i64::try_from(i).unwrap(), "002", at_s, &person("/usr/bin/sudo"));
        }
        assert_eq!(run.made.len(), 3);
        offer(&mut run, 12, "002", 100 + REPEAT_SPAN_SECONDS + 50, &person("/usr/bin/sudo"));
        assert_eq!(run.made.len(), 4, "past the repeat span: a new case");
        // After a quiet spell longer than the repeat gap: a new case too.
        offer(&mut run, 13, "002", 100 + REPEAT_SPAN_SECONDS + 50 + REPEAT_SECONDS + 1, &person("/usr/bin/sudo"));
        assert_eq!(run.made.len(), 5);
        let writes = run.folder.drain();
        let into_first: Vec<i64> = writes.members.iter().filter(|m| m.1 == 1 && m.2 == "repeat").map(|m| m.0).collect();
        assert_eq!(into_first, [2, 3, 4, 7, 8, 9, 10, 11], "eight repeats counted with the first case");
        let opened: Vec<i64> = writes.members.iter().filter(|m| m.2 == "opened").map(|m| m.0).collect();
        assert_eq!(opened, [1, 5, 6, 12, 13]);
    }

    #[test]
    fn merged_facts_take_the_worst_and_announced_needs_every_member() {
        let yes = RecordFacts { persistence_change: Fact::Yes, ..facts() };
        let unknown = RecordFacts { sensor_problem: Fact::NotSupplied, ..facts() };
        let merged = merge_facts(merge_facts(facts(), yes), unknown);
        assert_eq!(merged.persistence_change, Fact::Yes);
        assert_eq!(merged.sensor_problem, Fact::NotSupplied);
        let announced = RecordFacts { announced: true, ..facts() };
        assert!(!merge_facts(announced, facts()).announced);
        assert!(merge_facts(announced, announced).announced);
        assert!(worse(facts(), yes) && worse(announced, facts()) && !worse(yes, facts()));
    }

    #[test]
    fn readonly_sudo_diagnostics_fold_safely_and_fail_closed_for_sensitive_or_mutating_commands() {
        let sudo_val = |src: &str, dst: &str, cmd: &str| {
            Value::Object(Map::from([
                (
                    "data".to_owned(),
                    Value::Object(Map::from([
                        ("srcuser".to_owned(), Value::from(src)),
                        ("dstuser".to_owned(), Value::from(dst)),
                        ("command".to_owned(), Value::from(cmd)),
                    ])),
                ),
                ("predecoder".to_owned(), Value::Object(Map::from([("program_name".to_owned(), Value::from("sudo"))]))),
                (
                    "rule".to_owned(),
                    Value::Object(Map::from([
                        ("id".to_owned(), Value::from("5402")),
                        ("level".to_owned(), Value::from(3)),
                    ])),
                ),
            ]))
        };
        let key = |src: &str, dst: &str, cmd: &str| repeat_key("sudo", "002", "5402", &sudo_val(src, dst, cmd), None);

        // Benign read-only diagnostic bursts fold per tool, machine, and account pair.
        assert_eq!(
            key("alice", "root", "/usr/bin/journalctl -u smartd --since '10m ago'"),
            key("alice", "root", "/usr/bin/journalctl -u smartd --since '5m ago'")
        );
        assert_eq!(
            key("alice", "root", "/usr/bin/ls -lh /var/log/a"),
            key("alice", "root", "/usr/bin/ls -la /var/log/b")
        );
        assert_eq!(
            key("alice", "root", "/usr/bin/btrfs subvolume list -s /"),
            key("alice", "root", "/usr/bin/btrfs subvolume list -o /mnt/data")
        );
        assert_eq!(
            key("alice", "root", "/usr/sbin/smartctl -a /dev/nvme0n1"),
            key("alice", "root", "/usr/sbin/smartctl -H /dev/nvme1n1")
        );

        // Different users or target accounts never fold together.
        assert_ne!(key("alice", "root", "/usr/bin/ls /var/log"), key("bob", "root", "/usr/bin/ls /var/log"));
        assert_ne!(key("alice", "root", "/usr/bin/ls /var/log"), key("alice", "svc", "/usr/bin/ls /var/log"));

        // Fail-closed: different tools, mutating flags, destructive btrfs verbs, file readers,
        // shells, non-system paths, and sensitive targets stay distinct exact-command keys.
        assert_ne!(
            key("alice", "root", "/usr/bin/btrfs subvolume list /"),
            key("alice", "root", "/usr/bin/btrfs subvolume delete /mnt/snap")
        );
        assert_ne!(
            key("alice", "root", "/usr/bin/journalctl -u smartd"),
            key("alice", "root", "/usr/bin/journalctl --vacuum-time=1s")
        );
        assert_ne!(
            key("alice", "root", "/usr/sbin/smartctl -a /dev/nvme0n1"),
            key("alice", "root", "/usr/sbin/smartctl -t short /dev/nvme0n1")
        );
        assert_ne!(key("alice", "root", "/usr/bin/ls /var/log"), key("alice", "root", "/usr/bin/ls /root/.ssh"));
        assert_ne!(key("alice", "root", "/usr/bin/ls /var/log"), key("alice", "root", "/tmp/ls /var/log"));
        assert_ne!(key("alice", "root", "/usr/bin/cat /var/log/a"), key("alice", "root", "/usr/bin/cat /etc/shadow"));
        assert_ne!(key("alice", "root", "/usr/bin/bash -c id"), key("alice", "root", "/usr/bin/bash -c whoami"));
    }

    /// The fixture's accepted login and its session-opened line, projected, judged and folded,
    /// become a queue event whose review evidence shows what was folded and still fits the
    /// reviewer's summary (2,000 characters).
    #[test]
    fn a_folded_case_is_shown_to_the_reviewer_within_its_evidence_budget() {
        const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
        let events: Vec<Value> = FIXTURE
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| spud_proto::strict::parse(l.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap())
            .collect();
        let asset = spud_ingest::agent_alert::Asset { id: "002", name: "host1", manager: "manager1" };
        let judged = |event: &Value, id: u32, level: u8| {
            let spud_ingest::agent_alert::Projection::Candidate(map) =
                spud_ingest::agent_alert::project(&asset, event).unwrap()
            else {
                panic!("a candidate")
            };
            let mut value = Value::Object(map);
            crate::agent_decide::write_rule(&mut value, &spud_detect::RuleMatch { id, level, log: true }).unwrap();
            value
        };
        let accepted = judged(&events[0], 5715, 3);
        let opened = judged(&events[3], 5501, 3);
        let mut run = Run::new();
        run.offer(1, 1_700_000_000, &accepted);
        run.offer(4, 1_700_000_000, &opened);
        let mut made = Vec::new();
        run.folder.observe("002", 1_700_000_100_000);
        run.folder.expire(1_700_000_100, &mut made);
        let record = &made[0].record;
        use spud_core::recovery::Normalizer;
        let fixture = crate::fixture::PinnedFixture {
            collector: "collector1".into(),
            sha256: spud_proto::digest::digest_value(record).as_str().into(),
            records: Vec::new(),
            shadow: true,
            input: Some(crate::agent_decide::INPUT_NAME),
        };
        let event = crate::adapters::FixtureNormalizer(&fixture).normalize(record).unwrap();
        assert_eq!(event.get(FOLD_MEMBER).and_then(|f| f.get("records")).and_then(Value::as_u64), Some(2));
        struct Names;
        impl spud_ai::registry::AssetNames for Names {
            fn enrolled_name(&self, _: &Map) -> Option<String> {
                Some("host1".into())
            }
            fn is_flow_observation(&self, _: &Map) -> bool {
                false
            }
        }
        let evidence = spud_ai::projector::evidence_for(&event, &Names).unwrap();
        let message = evidence
            .data()
            .get("events")
            .and_then(|e| e.as_array())
            .and_then(|e| e.first())
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap()
            .to_owned();
        assert!(message.contains("SSH login by a user, session opened: 2 records"), "{message}");
        assert!(message.chars().count() <= 2000, "{}", message.len());
    }

    #[test]
    fn the_header_pid_and_message_are_read_from_the_line() {
        assert_eq!(header_pid("Nov 12 10:00:00 h sshd[42]: x", "sshd"), Some("42"));
        assert_eq!(header_pid("Nov 12 10:00:00 h sshd: x", "sshd"), None);
        assert_eq!(header_pid("Nov 12 10:00:00 h sshd[4a]: x", "sshd"), None);
        assert_eq!(message("Nov 12 10:00:00 h sudo[7]: a : b", "sudo"), "a : b");
        assert_eq!(message("Nov 12 10:00:00 h sudo: a", "sudo"), "a");
    }

    /// The folding tables and the ageing step's catalog and records, as far as they matter here.
    fn store() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_records(id INTEGER PRIMARY KEY);\
             CREATE TABLE agent_parts(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, phase TEXT NOT NULL, lo INTEGER NOT NULL, hi INTEGER NOT NULL);",
        )
        .unwrap();
        conn
    }

    fn member_rows(conn: &Connection) -> Vec<i64> {
        let mut s = conn.prepare("SELECT record FROM agent_fold_members ORDER BY record").unwrap();
        s.query_map([], |r| r.get(0)).unwrap().map(std::result::Result::unwrap).collect()
    }

    fn writes_with_member(record: i64) -> Writes {
        let mut w = Writes::default();
        w.members.push((record, record, "alone", "alone", None));
        w
    }

    #[test]
    fn membership_outlives_the_old_35_day_line_and_day_counts_are_kept_as_long_as_the_briefs() {
        let mut conn = store();
        let day = 20_000;
        let tx = conn.transaction().unwrap();
        writes_with_member(1).apply(&tx, day, &mut BTreeMap::new()).unwrap();
        bump(&tx, day, "cases", 1).unwrap();
        tx.commit().unwrap();
        // A year later, after many batches: the row is still there, and the day count went once
        // the briefs' own history no longer holds that day.
        for later in [day + 36, day + KEEP_DAYS, day + 365] {
            let tx = conn.transaction().unwrap();
            writes_with_member(later).apply(&tx, later, &mut BTreeMap::new()).unwrap();
            tx.commit().unwrap();
            assert!(member_rows(&conn).contains(&1), "day {later}");
            let kept = !day_counts(&conn, day).unwrap().is_empty();
            assert_eq!(kept, later - day <= KEEP_DAYS, "day {later}");
        }
        assert_eq!(KEEP_DAYS, 90);
    }

    #[test]
    fn membership_goes_with_its_record_and_never_before() {
        let mut conn = store();
        conn.execute_batch(
            "INSERT INTO agent_records(id) VALUES(6);\
             INSERT INTO agent_parts(id,kind,phase,lo,hi) VALUES(1,'ordinary','expiring',1,10),(2,'kept','sealed',7,8),\
             (3,'ordinary','expired',9,9);",
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        let mut w = Writes::default();
        for r in [5, 6, 7, 9, 20] {
            w.members.push((r, 5, "member", "login", None));
        }
        w.apply(&tx, 1, &mut BTreeMap::new()).unwrap();
        // Part 1's records are removed for good: 5 and 9 go (9's other part is expired too); 6 is
        // still hot, 7 is in a kept part, 20 is outside the part.
        assert_eq!(forget_expired(&tx, 1, 1, 10, 2).unwrap(), 2);
        tx.commit().unwrap();
        assert_eq!(member_rows(&conn), vec![6, 7, 20]);
        assert_eq!(day_counts(&conn, 2).unwrap().get("members_forgotten"), Some(&2));
        // Without the folding step's tables there is nothing to forget.
        let mut bare = Connection::open_in_memory().unwrap();
        let tx = bare.transaction().unwrap();
        assert_eq!(forget_expired(&tx, 1, 1, 10, 2).unwrap(), 0);
    }

    #[test]
    fn membership_rows_are_bounded_and_the_lowest_records_go_first() {
        let mut conn = store();
        let tx = conn.transaction().unwrap();
        let mut w = Writes::default();
        for r in 1..=12 {
            w.members.push((r, r, "alone", "alone", None));
        }
        w.apply(&tx, 1, &mut BTreeMap::new()).unwrap();
        assert_eq!(keep_members_within(&tx, 10, 1).unwrap(), 2);
        assert_eq!(keep_members_within(&tx, 10, 1).unwrap(), 0);
        tx.commit().unwrap();
        assert_eq!(member_rows(&conn), (3..=12).collect::<Vec<_>>());
        assert_eq!(day_counts(&conn, 1).unwrap().get("members_over_bound"), Some(&2));
        // The bound is checked on the first batch of each day.
        let mut folder = Folder::open(&conn).unwrap();
        folder.expire(86_400 * 3, &mut Vec::new());
        assert!(folder.drain().check_bound);
        assert!(!folder.drain().check_bound);
        folder.expire(86_400 * 4, &mut Vec::new());
        assert!(folder.drain().check_bound);
    }
}
