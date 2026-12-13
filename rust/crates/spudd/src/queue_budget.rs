//! The live manager's hot queue (`shadow-queue.sqlite`) and what may fill it.
//!
//! **Capacity.** The queue holds the cases and, beside them, the manager's own bookkeeping: the
//! model lines' answers and what they were shown, the action step's markers, the closing step's
//! facts, history and the owner's checks. It is opened with [`LIVE_QUEUE_BYTES`] as its byte
//! capacity and SQLite page limit (the offline replay queue and the gateway's store keep the
//! queue's default of 32 MiB for admission). An eighth of the capacity
//! ([`spud_core::queue::ordinary_reserve_bytes`]) is kept for high and critical alerts: ordinary
//! alerts are refused once the used bytes pass [`ordinary_byte_limit`]. The page limit is set on
//! every open and is not kept in the file, so a queue file written under the old 32 MiB opens as
//! it is and grows to the new limit; no migration is involved. The file grows only as far as it
//! is used: the capacity costs no memory (the page cache stays as it is) and no disk until used.
//!
//! **The budget.** Bookkeeping must never take the room cases need. Every bookkeeping table is
//! bounded ([`PARTS`]): by rows (oldest go first) and, where a row holds an event or a document,
//! by the bytes of those values. [`PARTS`] gives each table's row bound, how long its rows are
//! kept, the most bytes one row takes outside those values (measured by this module's tests on
//! rows of the largest shape) and the bound on the values. A table's worst case is
//! `rows * row_bytes + payload_bytes` and, for values spilling onto overflow pages, at most one
//! partly filled page per row (never more than the values themselves). The sum of every worst case
//! ([`bookkeeping_worst_bytes`]) and [`PLANNED_CASES`] cases of [`PLANNED_CASE_BYTES`] each stay
//! under the ordinary limit with at least [`MIN_MARGIN_BYTES`] to spare (checked by a test).
//! Tables whose [`Part::enforced`] is `false` are bounded only by time and use: their row
//! counts are estimates. The capacity is larger than the sum needs only because every table is
//! taken at its worst shape at once; in use the file stays near its measured size.
//!
//! A backup copies the queue inside its 1 s hold ([`crate::live_backup::MAX_HOLD`]); a queue
//! grown far towards the capacity would make that copy longer (`backup_busy`), never the manager.
//!
//! **Eviction** (`trim`, `trim_rows`) removes only the oldest bookkeeping rows of the table it is given (or,
//! for a table whose readers can do without the value, empties the value and keeps the row),
//! and counts each row in `manager_queue_evicted` by table; health shows the counts. Nothing
//! here touches a case, its evidence, a ledger or a failure counter.
use crate::Result;
use spud_store::rusqlite::{Connection, params};
use std::collections::BTreeMap;

const MIB: u64 = 1024 * 1024;
/// SQLite's page size of the queue (the default).
const PAGE_BYTES: u64 = 4096;
/// The live manager's queue: byte capacity and SQLite page limit.
pub const LIVE_QUEUE_BYTES: u64 = 656 * MIB;
/// The bytes one case is planned at, with its rows beside it (the event, its result, its replay
/// source): about eight times the average measured on the running manager (about 2 KB).
pub const PLANNED_CASE_BYTES: u64 = 16_384;
/// Cases the live queue may hold ([`crate::runtime::LIVE_MAX_EVENTS`]).
pub const PLANNED_CASES: u64 = crate::runtime::LIVE_MAX_EVENTS as u64;
/// Room left over when every case is at its planned size and every bookkeeping table at its
/// worst case, at least.
pub const MIN_MARGIN_BYTES: u64 = 32 * MIB;
/// Events and documents kept by a waiting table, in bytes, at most (each table its own).
pub const WAITING_PAYLOAD_BYTES: i64 = 4 * MIB as i64;
/// Seconds between two measurements of the queue's bytes by table (a read of every page).
pub const PARTS_EVERY_SECONDS: f64 = 600.0;

/// Used bytes past which the live queue refuses ordinary alerts.
pub const fn ordinary_byte_limit() -> u64 {
    LIVE_QUEUE_BYTES - spud_core::queue::ordinary_reserve_bytes(LIVE_QUEUE_BYTES)
}

/// One bounded bookkeeping table.
#[derive(Clone, Copy, Debug)]
pub struct Part {
    /// The group health reports it under.
    pub group: &'static str,
    pub table: &'static str,
    /// Rows at most.
    pub rows: u64,
    /// Whether `rows` is a bound the code holds (a row limit, or a rate limit over the time
    /// kept); `false` marks an estimate of a table bounded only by time and use.
    pub enforced: bool,
    /// How long rows are kept, and what bounds them.
    pub keep: &'static str,
    /// Most bytes one row takes (with its indexes) outside its bounded values: a measured row of
    /// the largest shape and a quarter more for pages part-filled by deletes.
    pub row_bytes: u64,
    /// Bound on the bytes of the events or documents its rows hold.
    pub payload_bytes: u64,
}
impl Part {
    pub const fn worst_bytes(&self) -> u64 {
        let slack = self.rows * PAGE_BYTES;
        self.rows * self.row_bytes
            + self.payload_bytes
            + if slack < self.payload_bytes { slack } else { self.payload_bytes }
    }
}
// Two optional attachments, plus the state and partial-index entry for each admitted revision.
const RECEIPTS: u64 = crate::live_front::receipt::MAX_ATTACHMENTS as u64
    * (2 * crate::live_front::receipt::MAX_RECEIPT_BYTES as u64 + 256);
const W: u64 = WAITING_PAYLOAD_BYTES as u64;
/// Not-screened receipts and the receipts staged for the archive file
/// ([`crate::live_front::receipt`]): the staging bound, then every receipt still held (they can
/// leave by the tables' own bounds while the archive file cannot be written).
const RECEIPT: u64 = crate::live_front::receipt::MAX_RECEIPT_BYTES as u64;
const UNSCREENED: u64 = crate::live_front::receipt::MAX_UNSCREENED as u64;
const STAGED: u64 =
    crate::live_front::receipt::MAX_STAGED as u64 + crate::live_front::receipt::MAX_ATTACHMENTS as u64 + UNSCREENED;
/// The harness door's row bounds ([`crate::live_action::door_store`]).
const LOOP_SESSIONS: u64 = crate::live_action::door_store::MAX_SESSION_ROWS as u64;
const LOOP_CALLS: u64 = crate::live_action::door_store::MAX_CALL_ROWS as u64;
/// Most bytes of an evidence document line 3 keeps ([`crate::action_store::MAX_DOCUMENT_BYTES`]).
const DOC: u64 = crate::action_store::MAX_DOCUMENT_BYTES as u64;
/// Every bookkeeping table of the live queue: group, table, rows, enforced, what keeps it,
/// bytes a row, bytes of values.
pub const PARTS: [Part; 59] = [
    // Line 1, the front line (`crate::front_store`).
    part("line1", "manager_front_answers", 24_576, true, "35 days; front_store::MAX_ROWS", 1_408, RECEIPTS),
    part("line1", "manager_front_unscreened", UNSCREENED, true, "receipt::MAX_UNSCREENED; case_receipt_keep_hours", 512, UNSCREENED * RECEIPT),
    part("line1", "manager_front_receipt_archive", STAGED, true, "until written to the archive file; receipt::MAX_STAGED", 320, STAGED * RECEIPT),
    part("line1", "manager_front_receipt_mark", 1, true, "one row: the archive file's committed length", 64, 0),
    part("line2", "manager_playbook_inputs", 32, true, "32 immutable revision inputs", 384, 32 * crate::review_store::MAX_SENT_BYTES as u64),
    part("line1", "manager_front_sent", 1_024, true, "35 days; front_store::MAX_SENT_ROWS, MAX_SENT_PAYLOAD", 512, W),
    part(
        "line1",
        "manager_front_waiting",
        4_096,
        true,
        "a day; front_store::MAX_WAITING_ROWS, MAX_WAITING_BYTES",
        672,
        W,
    ),
    part("line1", "manager_front_calls", 3_600, true, "an hour at live_front::MAX_PER_HOUR", 32, 0),
    part("line1", "manager_front_days", 2_048, false, "35 days of day counts by code", 160, 0),
    // Line 2, the reviewer (`crate::review_store`, `crate::qualify`).
    part("line2", "manager_reviews", 16_800, true, "35 days; review_store::MAX_REVIEW_ROWS", 1_536, 0),
    part(
        "line2",
        "manager_review_sent",
        16_800,
        true,
        "35 days; review_store::MAX_SENT_ROWS, MAX_SENT_PAYLOAD",
        512,
        W,
    ),
    // The documents of another instruction version than 1 (decision K6, 2026-11-29): inside
    // `manager_review_sent`'s bound, which the two tables share (`review_store::trim_sent`), so
    // planned there and nothing here.
    part("line2", "manager_review_sent_v2", 0, true, "35 days; shares manager_review_sent's MAX_SENT_ROWS, MAX_SENT_PAYLOAD", 512, 0),
    part("line2", "manager_review_advice", 2_048, true, "a day; review_store::MAX_ADVICE, MAX_ADVICE_BYTES", 672, W),
    part(
        "line2",
        "manager_review_would_be",
        2_048,
        true,
        "a day; review_store::MAX_WOULD_BE, MAX_WOULD_BE_BYTES",
        480,
        W,
    ),
    // Line 2's and line 3's calls of an hour, each at most live_review::MAX_PER_HOUR (3,600 since
    // Wave 34B; 120 before).
    part("line2", "live_review_calls", 7_200, true, "an hour at live_review::MAX_PER_HOUR, lines 2 and 3", 32, 0),
    part("line2", "manager_review_checks", 240, true, "an hour", 32, 0),
    part("line2", "manager_review_days", 8_192, false, "35 days of day counts by code", 160, 0),
    part("line2", "manager_qualification_runs", 64, false, "35 days of runs the owner starts", 1_824, 0),
    part("line2", "manager_qualification_asks", 16_384, false, "the asks of the runs kept", 800, 0),
    // Line 3, the action round (`crate::action_store`, `crate::live_action`).
    part(
        "line3",
        "manager_action_round_waiting",
        256,
        true,
        "a day; action_store::MAX_WAITING, MAX_WAITING_BYTES",
        480,
        W,
    ),
    part(
        "line3",
        "manager_action_rounds",
        1_728,
        true,
        "35 days at live_action::MAX_ROUNDS_PER_DAY; a document each",
        6_592,
        1_728 * DOC,
    ),
    part("line3", "manager_action_round_cases", 20_000, true, "a day; action_store::MAX_CASES_NOTED", 288, 0),
    part("line3", "manager_action_round_days", 4_096, false, "35 days of day counts by code", 160, 0),
    // The harness door, only with `[review.action] driver = "door"` (`crate::live_action::door_store`).
    part("line3", "manager_loop_sessions", LOOP_SESSIONS, true, "35 days; door_store::MAX_SESSION_ROWS", 5_184, 0),
    part("line3", "manager_loop_calls", LOOP_CALLS, true, "35 days; door_store::MAX_CALL_ROWS", 640, 0),
    // The action step (`crate::actions`).
    part("actions", "manager_action_decided", 32_768, true, "2 days; actions::MAX_DECIDED_ROWS", 256, 0),
    part("actions", "manager_action_logins", 20_000, true, "an hour; actions::MAX_LOGIN_ROWS", 736, 0),
    part("actions", "manager_action_sessions", 4_096, true, "a day; actions::MAX_SESSION_ROWS", 224, 0),
    part(
        "actions",
        "manager_action_evidence",
        4_096,
        false,
        "35 days, with the ledger's requests; 64 digests each",
        256,
        4_096 * 64 * 72,
    ),
    part("actions", "manager_action_waits", 1_024, false, "while the request waits", 224, 1_024 * 4_096),
    part("actions", "manager_action_days", 8_192, false, "35 days of day counts by code", 160, 0),
    // The closing step (`crate::closing`).
    part("closing", "manager_first_seen", 4_096, true, "closing::FIRST_SEEN_MAX", 544, 0),
    part("closing", "manager_case_facts", 12_000, true, "closing::MAX_CASE_FACTS", 608, 0),
    part("closing", "manager_first_parts", 32_768, true, "closing::FIRST_PARTS_MAX", 128, 0),
    part("closing", "manager_case_novelty", 12_000, true, "closing::MAX_CASE_NOVELTY", 128, 0),
    part("closing", "manager_closing_samples", 64, true, "closing_caps::KEEP_DAYS days of draws", 192, 0),
    part("closing", "manager_closing_sample_start", 1, true, "one row", 64, 0),
    part("closing", "manager_closing_days", 8_192, false, "35 days of day counts by code", 160, 0),
    // Playbooks in shadow (`crate::playbook_shadow`).
    part("playbooks", "manager_playbook_outcomes", 4_096, true, "playbook_shadow::MAX_OUTCOME_ROWS", 1_856, 0),
    part("playbooks", "manager_playbook_repeats", 16_384, true, "playbook_shadow::MAX_REPEAT_ROWS; two days", 160, 0),
    part("playbooks", "manager_playbook_days", 8_192, false, "35 days of day counts by playbook and outcome", 256, 0),
    part("playbooks", "manager_playbook_state", 2, true, "two fixed names", 128, 0),
    part("playbooks", "manager_playbook_proposals", 2_048, true, "playbook_shadow::MAX_PROPOSAL_ROWS", 640, 0),
    part("playbooks", "manager_playbook_seen", 4_096, true, "playbook_shadow::MAX_SEEN_ROWS", 192, 0),
    // History and the owner's answers and changes.
    part("history", "manager_case_endings", 20_000, true, "90 days; history::MAX_ENDING_ROWS", 608, 0),
    part("history", "manager_case_links", 65_536, true, "90 days; history::MAX_LINKS", 320, 0),
    part("owner", "manager_owner_checks", 20_000, true, "owner_checks::MAX_CHECKS", 1_312, 0),
    part("owner", "manager_console_changes", 10_000, false, "the console's inbox (10,000 at most)", 1_760, 0),
    // Checks by a person (`crate::checks`).
    part("checks", "manager_coordinator_checks", 2_048, true, "checks::MAX_COORDINATOR_CHECKS", 320, 0),
    part("checks", "manager_coordinator_inbox", 1, true, "one row", 64, 0),
    part("checks", "manager_check_cursor", 2, true, "one row per kind of person", 128, 0),
    part("checks", "manager_check_effects", 3_072, true, "checks::MAX_EFFECTS", 384, 0),
    part("checks", "manager_brake_draws", 32, true, "checks::KEEP_WEEKS weeks", 128, 0),
    part("checks", "manager_brake_sample", 560, true, "checks::KEEP_WEEKS weeks of checks::MAX_BRAKE_SAMPLE", 1_344, 0),
    part("checks", "manager_coordinator_brakes", 256, false, "a brake each time the owner disagrees with a sampled check", 256, 0),
    // Inputs (`crate::feeds`, `crate::durable`).
    part("feeds", "manager_feed_admissions", 8_640, true, "a day at 10 every 5 minutes for each of 3 formats", 448, 0),
    part(
        "feeds",
        "detection_evidence",
        1_000,
        true,
        "durable::MAX_DURABLE_EVIDENCE, MAX_EVIDENCE_BYTES each",
        544,
        1_000 * 2_048,
    ),
    part("feeds", "detection_findings", 1_000, false, "with the durable evidence", 5_248, 0),
    part(
        "feeds",
        "detection_checkpoint",
        1,
        true,
        "one row of durable::MAX_CHECKPOINT_BYTES",
        0,
        crate::durable::MAX_CHECKPOINT_BYTES as u64,
    ),
];
#[allow(clippy::too_many_arguments)]
const fn part(
    group: &'static str,
    table: &'static str,
    rows: u64,
    enforced: bool,
    keep: &'static str,
    row_bytes: u64,
    payload_bytes: u64,
) -> Part {
    Part { group, table, rows, enforced, keep, row_bytes, payload_bytes }
}

/// The sum of every bookkeeping table's worst case.
pub const fn bookkeeping_worst_bytes() -> u64 {
    // Increment over the previous three-column urgent ledger. At most 289 windows
    // (both day boundaries) at 30 entries per input. Allow 64 bytes for each
    // agent's integer and 32-byte SHA, and two NULL fields for three other inputs.
    let mut sum = 289 * crate::feeds::MAX_URGENT_PER_WINDOW as u64 * (64 + 3 * 2);
    let mut rest: &[Part] = &PARTS;
    while let [part, tail @ ..] = rest {
        sum += part.worst_bytes();
        rest = tail;
    }
    sum
}

/// The cases' tables: the queue's own, the outbox (rows of a case go with it) and the replay
/// sources beside them. Planned at [`PLANNED_CASE_BYTES`] a case, not bounded here.
pub const CASE_TABLES: [&str; 8] = [
    "events",
    "archived_events",
    "counters",
    "notifications",
    "notification_attempts",
    "notification_batches",
    "notification_counters",
    "manager_replay_sources",
];

// ------------------------------------------------------------------------------- eviction

/// What a bound does with a row it takes out.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Evict {
    /// The row goes.
    Delete,
    /// The row stays with these columns set (`SET` clause): its large value goes.
    Set(&'static str),
}

/// A bound on one table: at most `max_rows` rows, and at most `max_payload` bytes of
/// `payload` (an SQL expression of the row's large values), counting only the rows `filter`
/// selects; beyond either, the oldest of those rows (by `newest_first`, reversed) are evicted.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bound {
    pub table: &'static str,
    /// The name the evictions are counted under.
    pub counted_as: &'static str,
    pub filter: &'static str,
    /// `ORDER BY` terms putting the newest row first (a unique order: end with `rowid DESC`).
    pub newest_first: &'static str,
    pub max_rows: i64,
    pub payload: &'static str,
    pub max_payload: i64,
    pub evict: Evict,
}
const EVICTED_SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS manager_queue_evicted(name TEXT PRIMARY KEY, value INTEGER NOT NULL)";

/// Hold `bound`, in the caller's transaction: evict the oldest rows past it and count them in
/// `manager_queue_evicted`. Returns the rows evicted. Reads only a count when nothing is over.
pub(crate) fn trim(conn: &Connection, bound: &Bound) -> Result<u64> {
    let (rows, bytes): (i64, i64) = conn.query_row(
        &format!("SELECT count(*), coalesce(sum({}),0) FROM {} WHERE {}", bound.payload, bound.table, bound.filter),
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if rows <= bound.max_rows && bytes <= bound.max_payload {
        return Ok(0);
    }
    let over = format!(
        "SELECT r FROM (SELECT rowid AS r, row_number() OVER w AS n, sum({payload}) OVER w AS kept FROM {table} \
         WHERE {filter} WINDOW w AS (ORDER BY {order} ROWS UNBOUNDED PRECEDING)) WHERE n>?1 OR kept>?2",
        payload = bound.payload,
        table = bound.table,
        filter = bound.filter,
        order = bound.newest_first,
    );
    let n = match bound.evict {
        Evict::Delete => conn.execute(
            &format!("DELETE FROM {} WHERE rowid IN ({over})", bound.table),
            params![bound.max_rows, bound.max_payload],
        )?,
        Evict::Set(set) => conn.execute(
            &format!("UPDATE {} SET {set} WHERE rowid IN ({over})", bound.table),
            params![bound.max_rows, bound.max_payload],
        )?,
    };
    let n = n as u64;
    count_evicted(conn, bound.counted_as, n)?;
    Ok(n)
}

/// Keep at most `max_rows` rows of `table`, in the caller's transaction, right after inserting
/// the row whose rowid is `last` (the newest: a table whose rows are only ever inserted without
/// a rowid of their own gets them in rising order, so the oldest have the lowest). Deletes the
/// rows at or below `last - max_rows`, counted under `counted_as`; one indexed range, however
/// large the table. Returns the rows evicted.
pub(crate) fn trim_rows(conn: &Connection, table: &str, counted_as: &str, last: i64, max_rows: i64) -> Result<u64> {
    let n = conn.execute(&format!("DELETE FROM {table} WHERE rowid<=?1"), [last.saturating_sub(max_rows)])? as u64;
    count_evicted(conn, counted_as, n)?;
    Ok(n)
}

/// Count `n` evicted rows under `name`.
pub(crate) fn count_evicted(conn: &Connection, name: &str, n: u64) -> Result<()> {
    if n > 0 {
        conn.execute_batch(EVICTED_SCHEMA)?;
        conn.execute(
            "INSERT INTO manager_queue_evicted(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
            params![name, i64::try_from(n).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

/// Rows evicted by bound, by name (empty before the first).
pub(crate) fn evicted(conn: &Connection) -> Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    let present: bool = conn.query_row(
        "SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='manager_queue_evicted'",
        [],
        |r| r.get(0),
    )?;
    if present {
        let mut statement = conn.prepare("SELECT name,value FROM manager_queue_evicted ORDER BY name LIMIT 256")?;
        for row in statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (name, value) = row?;
            out.insert(name, u64::try_from(value).unwrap_or(0));
        }
    }
    Ok(out)
}

// --------------------------------------------------------------------------------- health

/// The group a table's bytes are reported under: `cases`, a [`Part`]'s group, or `other`.
pub(crate) fn group_of(table: &str) -> &'static str {
    if CASE_TABLES.contains(&table) {
        return "cases";
    }
    PARTS.iter().find(|p| p.table == table).map_or("other", |p| p.group)
}

/// The queue's used bytes by group (pages of each table and its indexes, read from `dbstat`:
/// every page is visited, so this is measured every [`PARTS_EVERY_SECONDS`] at most).
pub(crate) fn bytes_by_group(conn: &Connection) -> Result<BTreeMap<&'static str, u64>> {
    let mut out = BTreeMap::new();
    let mut statement = conn.prepare(
        "SELECT coalesce(m.tbl_name, d.name), sum(d.pgsize) FROM dbstat('main', 1) d \
         LEFT JOIN sqlite_master m ON m.name=d.name GROUP BY 1",
    )?;
    for row in statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (table, bytes) = row?;
        *out.entry(group_of(&table)).or_insert(0) += u64::try_from(bytes).unwrap_or(0);
    }
    Ok(out)
}

/// The queue's measured bytes by group, kept between measurements (taken in upkeep).
#[derive(Debug, Default)]
pub(crate) struct Parts {
    measured: Option<(f64, BTreeMap<&'static str, u64>)>,
    failures: u64,
}
impl Parts {
    /// Measure again when the last measurement is [`PARTS_EVERY_SECONDS`] old. Never fails:
    /// a failed measurement is counted and the last one kept.
    pub(crate) fn refresh(&mut self, conn: &Connection, now: f64) {
        if self.measured.as_ref().is_some_and(|(at, _)| now - at < PARTS_EVERY_SECONDS && now >= *at) {
            return;
        }
        match bytes_by_group(conn) {
            Ok(bytes) => self.measured = Some((now, bytes)),
            Err(_) => self.failures = self.failures.saturating_add(1),
        }
    }

    /// The health object: capacity, used bytes, the ordinary limit, bytes by group and evictions.
    pub(crate) fn health(&self, queue: &spud_core::queue::WorkQueue) -> serde_json::Value {
        let conn = queue.db().conn();
        let used = queue.used_bytes().ok();
        let evicted = evicted(conn).ok();
        serde_json::json!({
            "capacity_bytes": queue.capacity_bytes(),
            "used_bytes": used,
            "ordinary_byte_limit": queue.ordinary_byte_limit(),
            "ordinary_room_bytes": used.map(|u| queue.ordinary_byte_limit().saturating_sub(u)),
            "bytes_by_part": self.measured.as_ref().map(|(_, b)| b),
            "bytes_by_part_at": self.measured.as_ref().map(|(at, _)| at),
            "bytes_by_part_failures": self.failures,
            "evicted": evicted,
            "bookkeeping_worst_bytes": bookkeeping_worst_bytes(),
            "planned_case_bytes": PLANNED_CASE_BYTES,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_wrap)]
mod tests {
    use super::*;

    #[test]
    fn every_case_at_its_planned_size_and_every_table_at_its_worst_fit_under_the_ordinary_limit() {
        let cases = PLANNED_CASES * PLANNED_CASE_BYTES;
        let worst = bookkeeping_worst_bytes();
        assert_eq!(ordinary_byte_limit(), 574 * MIB);
        assert!(
            cases + worst + MIN_MARGIN_BYTES <= ordinary_byte_limit(),
            "cases {cases} + bookkeeping {worst} + margin {MIN_MARGIN_BYTES} > {}",
            ordinary_byte_limit()
        );
        let mut tables = PARTS.iter().map(|p| p.table).collect::<Vec<_>>();
        tables.sort_unstable();
        tables.dedup();
        assert_eq!(tables.len(), PARTS.len(), "each table once");
    }

    /// Columns of a bounded value (an event, a document, a checkpoint): left empty here and
    /// counted in the table's `payload_bytes`.
    const PAYLOAD: [(&str, &str); 15] = [
        ("manager_front_unscreened", "case_receipt"),
        ("manager_front_receipt_archive", "case_receipt"),
        ("manager_playbook_inputs", "document"),
        ("manager_front_sent", "document"),
        ("manager_front_waiting", "body"),
        ("manager_review_sent", "document"),
        ("manager_review_sent_v2", "document"),
        ("manager_review_advice", "body"),
        ("manager_review_would_be", "body"),
        ("manager_action_round_waiting", "body"),
        ("manager_action_rounds", "document"),
        ("manager_action_evidence", "evidence"),
        ("manager_action_waits", "facts"),
        ("detection_evidence", "body"),
        ("detection_checkpoint", "body"),
    ];
    /// Text and blob values wider than [`width`] gives by name.
    const WIDE: [(&str, &str, usize); 35] = [
        ("*", "facts", 128),
        ("manager_brake_sample", "reason", 4 * crate::checks::REASON_CHARS),
        ("manager_case_facts", "playbook", 112),
        ("manager_playbook_outcomes", "checks", 6 * 64),
        ("manager_playbook_outcomes", "reason", crate::playbook::MAX_REASON_BYTES),
        ("manager_playbook_outcomes", "playbook", 48),
        ("manager_playbook_outcomes", "real_end", crate::playbook_shadow::MAX_REAL_END_CHARS),
        ("manager_playbook_repeats", "key", 16),
        ("manager_playbook_repeats", "case_key", 16),
        ("manager_playbook_seen", "key", 16),
        ("manager_playbook_seen", "first_case", 16),
        ("manager_playbook_days", "name", 72),
        ("manager_playbook_proposals", "target", 64),
        ("manager_playbook_proposals", "playbook", 48),
        ("manager_action_rounds", "summary_untrusted", 4 * spud_proto::types::verdict::MAX_SUMMARY_CHARS),
        ("manager_action_rounds", "uncertainty_untrusted", 4 * spud_proto::types::verdict::MAX_SUMMARY_CHARS),
        ("manager_action_rounds", "triggers", 256),
        ("manager_action_rounds", "reasons", 256),
        ("manager_action_rounds", "result", 256),
        ("manager_action_rounds", "decision", 256),
        ("manager_loop_sessions", "session", 64),
        ("manager_loop_sessions", "refusal_codes", crate::live_action::door_store::MAX_REFUSAL_CODES_BYTES),
        ("manager_loop_sessions", "driver_claimed", 64),
        ("manager_loop_sessions", "driver_version_claimed", 64),
        ("manager_loop_sessions", "model_claimed", 64),
        ("manager_loop_sessions", "statement_untrusted", spud_ai::door::wire::STATEMENT_MAX),
        ("manager_loop_sessions", "uncertainty_untrusted", crate::live_action::door_store::MAX_UNCERTAINTY_BYTES),
        ("manager_loop_calls", "session", 64),
        ("manager_qualification_runs", "versions", 256),
        ("manager_qualification_runs", "result", 512),
        ("manager_qualification_asks", "answer", 384),
        ("manager_console_changes", "detail", 256),
        ("manager_console_changes", "previous", 256),
        ("manager_console_changes", "copy", 256),
        ("detection_findings", "body", 2_048),
    ];
    /// Bytes of a text or blob value not named in [`WIDE`]: an identifier (a case id is 68
    /// bytes, a digest 64) at 72; a name (a model, a machine, an account, an actor) at 64; any
    /// other value (a code from a fixed set, a version, a short list) at 32.
    fn width(table: &str, column: &str) -> usize {
        if let Some((_, _, w)) = WIDE.iter().find(|(t, c, _)| (*t == table || *t == "*") && *c == column) {
            return *w;
        }
        let identifier = ["id", "case", "fingerprint", "sha256", "digest", "key", "hash", "event", "first_case"];
        let name = [
            "model", "actor", "asset", "machine", "account", "device", "source", "rule", "address", "version",
            "format", "run",
        ];
        if identifier
            .iter()
            .any(|w| column == *w || column.ends_with(&format!("_{w}")) || column.starts_with(&format!("{w}_")))
        {
            72
        } else if name.iter().any(|w| column == *w || column.ends_with(&format!("_{w}"))) {
            64
        } else {
            32
        }
    }
    const SAMPLE: i64 = 2_000;

    fn schema(conn: &Connection) {
        for sql in [
            crate::front_store::SCHEMA,
            crate::action_store::SCHEMA,
            crate::live_action::door_store::SCHEMA,
            crate::actions::SCHEMA,
            crate::closing::SCHEMA,
            crate::closing_caps::SCHEMA,
            crate::playbook_shadow::SCHEMA,
            crate::history::SCHEMA,
            crate::owner_checks::SCHEMA,
            crate::checks::SCHEMA,
            crate::console_changes::SCHEMA,
            crate::qualify::SCHEMA,
            crate::durable::DDL,
        ] {
            conn.execute_batch(sql).unwrap();
        }
        // The columns later builds added to the closing step's facts (`record`, `shape`,
        // `playbook`), so their row is measured as the live queue holds it.
        crate::closing::upgrade_case_facts(conn).unwrap();
        crate::front_store::prepare(conn).unwrap();
        crate::live_front::receipt::prepare(conn).unwrap();
        crate::live_front::receipt::prepare_playbook(conn).unwrap();
        crate::review_store::prepare(conn).unwrap();
        crate::review_store::prepare_advice(conn).unwrap();
        crate::feeds::initialize(conn).unwrap();
    }

    fn used(conn: &Connection) -> u64 {
        let q = |p: &str| conn.query_row(&format!("PRAGMA {p}"), [], |r| r.get::<_, i64>(0)).unwrap() as u64;
        (q("page_count") - q("freelist_count")) * q("page_size")
    }

    /// `SAMPLE` rows of the largest shape (every value at its widest, payload empty) in `table`
    /// of a fresh queue file: bytes a row, indexes included.
    fn measured_row_bytes(dir: &std::path::Path, table: &str) -> u64 {
        use spud_store::rusqlite::types::Value as Sql;
        let conn = Connection::open(dir.join(format!("{table}.sqlite"))).unwrap();
        schema(&conn);
        let before = used(&conn);
        let mut columns = Vec::new();
        let mut statement = conn.prepare(&format!("SELECT name,type,pk FROM pragma_table_info('{table}')")).unwrap();
        for row in statement
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))
            .unwrap()
        {
            columns.push(row.unwrap());
        }
        drop(statement);
        let single = conn
            .query_row("SELECT sql FROM sqlite_master WHERE name=?1", [table], |r| r.get::<_, String>(0))
            .unwrap()
            .contains("CHECK(id=1)");
        let rows = if single { 1 } else { SAMPLE };
        let names = columns.iter().map(|c| c.0.as_str()).collect::<Vec<_>>().join(",");
        let marks = (1..=columns.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(",");
        let insert = format!("INSERT INTO {table}({names}) VALUES({marks})");
        conn.execute_batch("BEGIN").unwrap();
        for n in 0..rows {
            let values = columns
                .iter()
                .map(|(name, kind, pk)| {
                    let w = width(table, name);
                    // Only the bounded receipt subset has attachments, a state or an entry in
                    // the partial index. Charge their additional bytes to the payload allowance.
                    if table == "manager_front_answers" && matches!(name.as_str(),"case_receipt"|"playbook_receipt"|"playbook_state") {
                        return Sql::Null;
                    }
                    if PAYLOAD.contains(&(table, name.as_str())) {
                        return if kind == "BLOB" { Sql::Blob(Vec::new()) } else { Sql::Text(String::new()) };
                    }
                    match kind.as_str() {
                        "INTEGER" if *pk == 1 && single => Sql::Integer(1),
                        "INTEGER" if name == "counted" || name == "live_verified" => Sql::Integer(0),
                        "INTEGER" => Sql::Integer((1 << 60) + n),
                        "REAL" => Sql::Real(1.0e9 + n as f64 + 0.125),
                        "BLOB" => Sql::Blob(format!("{n:0>w$}").into_bytes()),
                        _ => Sql::Text(format!("{n:0>w$}")),
                    }
                })
                .collect::<Vec<_>>();
            conn.execute(&insert, spud_store::rusqlite::params_from_iter(values)).unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        (used(&conn) - before).div_ceil(rows as u64)
    }

    #[test]
    fn playbook_budget_matches_the_migrated_tables() {
        let dir = tempfile::tempdir().unwrap();
        for p in PARTS
            .iter()
            .filter(|p| matches!(p.table, "manager_front_answers" | "manager_playbook_inputs"))
        {
            let measured = measured_row_bytes(dir.path(), p.table);
            eprintln!("{} measured {measured}, budget {}", p.table, p.row_bytes);
            assert!((measured * 5 / 4..=measured * 5 / 4 + 64).contains(&p.row_bytes));
        }
        // Charge actual SQLite pages for a full batch of paired receipt attachments, with
        // their partial index and state codes, on pre-existing front answers.
        let conn = Connection::open(dir.path().join("manager_front_answers.sqlite")).unwrap();
        let before = used(&conn);
        let receipt = crate::live_front::receipt::MAX_RECEIPT_BYTES;
        let count = crate::live_front::receipt::MAX_ATTACHMENTS;
        conn.execute(
            "UPDATE manager_front_answers SET case_receipt=?1,playbook_receipt=?1,playbook_state=?2
            WHERE rowid IN (SELECT rowid FROM manager_front_answers LIMIT ?3)",
            params!["x".repeat(receipt), "x".repeat(48), count],
        )
        .unwrap();
        let delta = used(&conn) - before;
        let part = PARTS
            .iter()
            .find(|p| p.table == "manager_front_answers")
            .unwrap();
        eprintln!(
            "{count} paired attachments added {delta} SQLite bytes; planned bookkeeping {} bytes",
            bookkeeping_worst_bytes()
        );
        assert!(
            delta * 5 / 4 <= part.worst_bytes() - part.rows * part.row_bytes,
            "attachment bytes {delta}"
        );
        assert!(
            PLANNED_CASES * PLANNED_CASE_BYTES + bookkeeping_worst_bytes() + MIN_MARGIN_BYTES
                <= ordinary_byte_limit()
        );
    }

    /// Each table's `row_bytes` holds a measured row of the largest shape with a quarter to spare
    /// (pages left part-filled by deleting old rows).
    #[test]
    fn row_bytes_hold_measured_rows_of_the_largest_shape() {
        let dir = tempfile::tempdir().unwrap();
        let mut short = Vec::new();
        for p in PARTS {
            let measured = measured_row_bytes(dir.path(), p.table);
            println!(
                "{:<32} rows {:>6} measured {measured:>6} row_bytes {:>6} payload {:>9} worst {:>10}",
                p.table,
                p.rows,
                p.row_bytes,
                p.payload_bytes,
                p.worst_bytes()
            );
            if measured * 5 / 4 > p.row_bytes || p.row_bytes > measured * 5 / 4 + 64 {
                short.push((p.table, measured));
            }
        }
        assert!(short.is_empty(), "row_bytes not measured +25% (rounded up to 64 bytes): {short:?}");
    }

    // ------------------------------------------------------------- each bound evicts the oldest

    fn store() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open(dir.path().join("q.sqlite")).unwrap();
        schema(&conn);
        crate::front_store::prepare(&conn).unwrap();
        crate::action_store::prepare(&conn).unwrap();
        (dir, conn)
    }
    fn rows(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Decision K7: a store shaped like a rollback, 16,800 version 2 rows this build wrote on days
    /// 100 to 105 (places 1 to 16,800) and 50 version 1 rows an older build wrote afterwards, on
    /// day 110, numbered on its own from 1, is back within the shared bound after one start, the
    /// oldest written gone first: the 50 earliest version 2 rows, never the older build's.
    #[test]
    fn a_rollback_s_store_is_back_within_the_shared_bound_after_one_start() {
        use crate::review_store::MAX_SENT_ROWS;
        let (_d, conn) = store();
        let sha = "b".repeat(64);
        conn.execute_batch("BEGIN").unwrap();
        for n in 1..=MAX_SENT_ROWS {
            conn.execute(
                "INSERT INTO manager_review_sent_v2(seq,case_id,day,evidence_version,evidence_sha256,document,instruction_version) \
                 VALUES(?1,?2,?3,2,?4,'{}',2)",
                params![n, format!("v2-{n:060}"), 100 + (n - 1) * 6 / MAX_SENT_ROWS, sha],
            )
            .unwrap();
        }
        for n in 1..=50_i64 {
            conn.execute(
                "INSERT INTO manager_review_sent(seq,case_id,day,evidence_version,evidence_sha256,document) VALUES(?1,?2,110,2,?3,'{}')",
                params![n, format!("old-{n:060}"), sha],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        // One start.
        crate::review_store::prepare(&conn).unwrap();
        let both = "(SELECT case_id FROM manager_review_sent UNION ALL SELECT case_id FROM manager_review_sent_v2)";
        assert_eq!(rows(&conn, &format!("SELECT count(*) FROM {both}")), MAX_SENT_ROWS, "within the bound");
        assert_eq!(rows(&conn, "SELECT count(*) FROM manager_review_sent"), 50, "every row the older build wrote stays");
        assert_eq!(rows(&conn, "SELECT min(seq) FROM manager_review_sent_v2"), 51, "the 50 oldest written went");
        assert_eq!(evicted_as(&conn, "manager_review_sent_v2"), 50);
    }

    /// Decision K6: line 2's kept documents of version 1 and of version 2 are in two tables that
    /// share one bound, so the planned worst case is `manager_review_sent`'s alone: together at
    /// most `MAX_SENT_ROWS` rows (the oldest places go) and `MAX_SENT_PAYLOAD` bytes of documents;
    /// a case is in one of the two.
    #[test]
    fn the_two_tables_of_kept_documents_share_one_bound() {
        use crate::review_store::{KeptDocument, MAX_SENT_PAYLOAD, MAX_SENT_ROWS, keep_sent};
        let (_d, conn) = store();
        let sha = "b".repeat(64);
        let doc = |v: Option<i64>, text| Some(KeptDocument { text, instruction_version: v });
        // Full: the bound's rows, odd places in version 2's table, even in version 1's.
        conn.execute_batch("BEGIN").unwrap();
        for n in 1..=MAX_SENT_ROWS {
            let (table, extra, value) = if n % 2 == 1 { ("manager_review_sent_v2", ",instruction_version", ",2") } else { ("manager_review_sent", "", "") };
            conn.execute(
                &format!("INSERT INTO {table}(seq,case_id,day,evidence_version,evidence_sha256,document{extra}) VALUES(?1,?2,0,2,?3,'{{}}'{value})"),
                params![n, format!("old-{n:060}"), sha],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        for n in 0..4 {
            keep_sent(&conn, &format!("new-{n:060}"), T, 2, &sha, None, doc(if n % 2 == 0 { Some(2) } else { None }, "{}")).unwrap();
        }
        let both = "(SELECT seq,case_id,document FROM manager_review_sent UNION ALL SELECT seq,case_id,document FROM manager_review_sent_v2)";
        assert_eq!(rows(&conn, &format!("SELECT count(*) FROM {both}")), MAX_SENT_ROWS, "together at the bound");
        assert_eq!(rows(&conn, &format!("SELECT min(seq) FROM {both}")), 5, "the four oldest places went, from both tables");
        assert_eq!(evicted_as(&conn, "manager_review_sent") + evicted_as(&conn, "manager_review_sent_v2"), 4);
        assert_eq!((evicted_as(&conn, "manager_review_sent"), evicted_as(&conn, "manager_review_sent_v2")), (2, 2));
        assert_eq!(rows(&conn, &format!("SELECT max(seq) FROM {both}")), MAX_SENT_ROWS + 4, "places run on across both");
        // Documents by bytes, together: the oldest go first, their rows keep the fingerprint.
        let big = "d".repeat(16_000);
        for n in 0..400 {
            keep_sent(&conn, &format!("big-{n:060}"), T, 2, &sha, None, doc(if n % 3 == 0 { Some(2) } else { None }, &big)).unwrap();
        }
        let bytes = rows(&conn, &format!("SELECT sum(octet_length(document)) FROM {both}"));
        assert!(bytes <= MAX_SENT_PAYLOAD && bytes > MAX_SENT_PAYLOAD - 16_000, "{bytes}");
        assert_eq!(
            rows(&conn, &format!("SELECT max(seq) FROM {both} WHERE document IS NULL AND case_id LIKE 'big-%'")) + 1,
            rows(&conn, &format!("SELECT min(seq) FROM {both} WHERE document IS NOT NULL AND case_id LIKE 'big-%'")),
            "the oldest documents went, whichever table"
        );
        assert_eq!(rows(&conn, &format!("SELECT count(*) FROM {both}")), MAX_SENT_ROWS);
        // A case asked again in the other version moves: one row, in that version's table.
        keep_sent(&conn, "evt-again", T, 2, &sha, None, doc(Some(2), "{}")).unwrap();
        keep_sent(&conn, "evt-again", T, 2, &sha, None, doc(None, "{}")).unwrap();
        assert_eq!(rows(&conn, "SELECT count(*) FROM manager_review_sent WHERE case_id='evt-again'"), 1);
        assert_eq!(rows(&conn, "SELECT count(*) FROM manager_review_sent_v2 WHERE case_id='evt-again'"), 0);
    }
    fn real(conn: &Connection, sql: &str) -> f64 {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }
    fn evicted_as(conn: &Connection, name: &str) -> u64 {
        evicted(conn).unwrap().get(name).copied().unwrap_or(0)
    }
    /// An agent case (shown to the model lines) whose body is about `pad` bytes.
    fn event(n: u32, pad: usize) -> spud_proto::Map {
        let mut m = spud_proto::Map::new();
        m.insert("event_id".into(), format!("evt-{n:064}").into());
        m.insert(crate::agent_decide::INPUT_MEMBER.into(), crate::agent_decide::INPUT_NAME.into());
        m.insert("detector_severity_raw".into(), 5.into());
        m.insert("observed_at".into(), 1_000.into());
        m.insert("padding".into(), "x".repeat(pad).into());
        m
    }
    fn front_day(conn: &Connection, name: &str) -> i64 {
        crate::front_store::day_counts(conn, crate::front_store::day_of(T)).unwrap().get(name).copied().unwrap_or(0)
            as i64
    }
    const T: f64 = 1_794_560_400.0;

    #[test]
    fn line_1_answers_keep_the_newest_rows_and_count_the_rest() {
        use crate::front_store::{MAX_ROWS, Row, record};
        let (_d, conn) = store();
        let ids = (0..MAX_ROWS + 10).map(|n| format!("evt-{n:064}")).collect::<Vec<_>>();
        conn.execute_batch("BEGIN").unwrap();
        for (n, id) in ids.iter().enumerate() {
            let row = Row { case_id: id, outcome: "not_asked", code: "budget", ..Row::default() };
            record(&conn, &row, T + n as f64).unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        assert_eq!(rows(&conn, "SELECT count(*) FROM manager_front_answers"), MAX_ROWS);
        assert_eq!(rows(&conn, &format!("SELECT count(*) FROM manager_front_answers WHERE case_id='{}'", ids[9])), 0);
        assert_eq!(rows(&conn, &format!("SELECT count(*) FROM manager_front_answers WHERE case_id='{}'", ids[10])), 1);
        assert_eq!(evicted_as(&conn, "manager_front_answers"), 10);
        // The day's counts are kept apart and are whole.
        assert_eq!(front_day(&conn, "not_asked.budget"), MAX_ROWS + 10);
    }

    #[test]
    fn line_1_documents_keep_the_newest_by_rows_and_by_bytes() {
        use crate::front_store::{MAX_SENT_PAYLOAD, MAX_SENT_ROWS, keep_sent};
        let (_d, conn) = store();
        let sha = "a".repeat(64);
        for n in 0..MAX_SENT_ROWS + 5 {
            keep_sent(&conn, &format!("evt-{n:064}"), &sha, "{}", T).unwrap();
        }
        assert_eq!(rows(&conn, "SELECT count(*) FROM manager_front_sent"), MAX_SENT_ROWS);
        assert_eq!(rows(&conn, "SELECT min(seq) FROM manager_front_sent"), 6, "the oldest went");
        assert_eq!(evicted_as(&conn, "manager_front_sent"), 5);
        // Documents of 16,000 bytes: the bytes bind first.
        let doc = "d".repeat(16_000);
        for n in 0..300 {
            keep_sent(&conn, &format!("evt-big-{n:060}"), &sha, &doc, T).unwrap();
        }
        let bytes = rows(&conn, "SELECT sum(octet_length(document)) FROM manager_front_sent");
        assert!(bytes <= MAX_SENT_PAYLOAD && bytes > MAX_SENT_PAYLOAD - 16_000, "{bytes}");
        assert_eq!(
            rows(&conn, "SELECT count(*) FROM manager_front_sent WHERE case_id='evt-big-' || printf('%060d', 299)"),
            1
        );
        assert_eq!(
            rows(&conn, "SELECT count(*) FROM manager_front_sent WHERE length(document)=2"),
            0,
            "every small one older"
        );
    }

    #[test]
    fn line_1_waiting_events_are_dropped_to_budget_oldest_first_and_code_rows_are_bounded() {
        use crate::front_store::{MAX_WAITING_BYTES, MAX_WAITING_ROWS, Offer, offer};
        let (_d, conn) = store();
        let facts = crate::closing::RecordFacts::NOT_SUPPLIED;
        for n in 0..100 {
            let e = event(n, 60_000);
            let o = Offer { event: &e, would_be: true, facts, named: None, opened: T, rules_closed: false };
            offer(&conn, &o, T + f64::from(n)).unwrap();
        }
        let bytes =
            rows(&conn, "SELECT coalesce(sum(octet_length(body)),0) FROM manager_front_waiting WHERE pre IS NULL");
        assert!(bytes <= MAX_WAITING_BYTES, "{bytes}");
        let dropped = rows(&conn, "SELECT count(*) FROM manager_front_waiting WHERE pre='budget' AND body IS NULL");
        assert!(dropped > 0);
        assert!(
            real(&conn, "SELECT max(offered) FROM manager_front_waiting WHERE pre='budget'")
                < real(&conn, "SELECT min(offered) FROM manager_front_waiting WHERE pre IS NULL"),
            "the oldest events went"
        );
        assert_eq!(evicted_as(&conn, "manager_front_waiting.events"), dropped as u64);
        assert_eq!(front_day(&conn, "waiting_evicted"), dropped, "counted under the day as before");
        // Rows with a code: the oldest go past the bound.
        conn.execute_batch("BEGIN").unwrap();
        for n in 100..100 + MAX_WAITING_ROWS as u32 {
            let e = event(n, 10);
            let o = Offer { event: &e, would_be: true, facts, named: None, opened: T, rules_closed: true };
            offer(&conn, &o, T + f64::from(n)).unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        assert!(rows(&conn, "SELECT count(*) FROM manager_front_waiting") <= MAX_WAITING_ROWS);
        assert_eq!(
            rows(
                &conn,
                &format!(
                    "SELECT count(*) FROM manager_front_waiting WHERE case_id='evt-{:064}'",
                    100 + MAX_WAITING_ROWS - 1
                )
            ),
            1
        );
        assert!(evicted_as(&conn, "manager_front_waiting") > 0);
        assert!(rows(&conn, "SELECT count(*) FROM manager_front_waiting WHERE pre IS NULL") > 0, "events waiting stay");
    }

    #[test]
    fn line_2_rows_documents_and_waiting_events_keep_the_newest_and_count_the_rest() {
        use crate::review_store::*;
        let (_d, conn) = store();
        // Review rows: the newest MAX_REVIEW_ROWS.
        conn.execute_batch("BEGIN").unwrap();
        for n in 0..MAX_REVIEW_ROWS + 3 {
            let c = Candidate {
                case_id: format!("evt-{n:064}"),
                source: Source::Queue,
                agent: false,
                level: 5,
                at: T,
                observed: T,
            };
            begin(&conn, &c, None, None, T, T, 2, 2, None).unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        assert_eq!(rows(&conn, "SELECT count(*) FROM manager_reviews"), MAX_REVIEW_ROWS);
        assert_eq!(rows(&conn, &format!("SELECT count(*) FROM manager_reviews WHERE case_id='evt-{:064}'", 2)), 0);
        assert_eq!(evicted_as(&conn, "manager_reviews"), 3);
        // What was shown: rows bounded as before, documents by bytes (the row keeps its fingerprint).
        let sha = "b".repeat(64);
        let doc = "d".repeat(16_000);
        for n in 0..400 {
            keep_sent(&conn, &format!("evt-{n:064}"), T, 2, &sha, None, Some(crate::review_store::KeptDocument::v1(&doc))).unwrap();
        }
        assert_eq!(rows(&conn, "SELECT count(*) FROM manager_review_sent"), 400);
        let bytes = rows(&conn, "SELECT sum(octet_length(document)) FROM manager_review_sent");
        assert!(bytes <= MAX_SENT_PAYLOAD && bytes > MAX_SENT_PAYLOAD - 16_000, "{bytes}");
        let emptied = rows(&conn, "SELECT count(*) FROM manager_review_sent WHERE document IS NULL");
        assert_eq!(
            rows(&conn, "SELECT max(seq) FROM manager_review_sent WHERE document IS NULL") + 1,
            rows(&conn, "SELECT min(seq) FROM manager_review_sent WHERE document IS NOT NULL"),
            "the oldest documents went"
        );
        assert_eq!(evicted_as(&conn, "manager_review_sent.documents"), emptied as u64);
        assert_eq!(
            rows(&conn, "SELECT count(*) FROM manager_review_sent WHERE evidence_sha256<>''"),
            400,
            "every fingerprint stays"
        );
        // Would-be cases and ended cases for advice: events by bytes, oldest first.
        prepare_advice(&conn).unwrap();
        for n in 0..100u32 {
            let e = event(100_000 + n, 60_000);
            put_would_be(&conn, &e, Some(i64::from(n)), None, "{}", T + f64::from(n)).unwrap();
            let offer = AdviceOffer {
                event: &e,
                would_be: true,
                facts: crate::closing::RecordFacts::NOT_SUPPLIED,
                named: None,
                record: None,
                opened: T,
            };
            put_advice(&conn, &offer, T + f64::from(n)).unwrap();
        }
        for (table, column, name) in [
            ("manager_review_would_be", "at", "manager_review_would_be"),
            ("manager_review_advice", "offered", "manager_review_advice"),
        ] {
            let bytes = rows(&conn, &format!("SELECT sum(octet_length(body)) FROM {table}"));
            let kept = rows(&conn, &format!("SELECT count(*) FROM {table}"));
            assert!(bytes <= MAX_ADVICE_BYTES && kept < 100, "{table} {bytes}");
            assert_eq!(
                real(&conn, &format!("SELECT max({column}) FROM {table}")),
                T + 99.0,
                "{table}: the newest stays"
            );
            assert_eq!(
                real(&conn, &format!("SELECT min({column}) FROM {table}")),
                T + (100 - kept) as f64,
                "{table}: the oldest went"
            );
            assert_eq!(evicted_as(&conn, name), (100 - kept) as u64, "{table}");
        }
    }

    #[test]
    fn line_3_waiting_events_and_decided_markers_keep_the_newest() {
        let (_d, conn) = store();
        for n in 0..100u32 {
            let e = event(n, 60_000);
            let o = crate::action_store::Offer {
                event: &e,
                facts: crate::closing::RecordFacts::NOT_SUPPLIED,
                named: None,
                authenticated: false,
                opened: T,
                trigger: crate::action_store::Trigger::Actions,
            };
            crate::action_store::offer(&conn, &o, T + f64::from(n)).unwrap();
        }
        let kept = rows(&conn, "SELECT count(*) FROM manager_action_round_waiting");
        assert!(
            rows(&conn, "SELECT sum(octet_length(body)) FROM manager_action_round_waiting")
                <= crate::action_store::MAX_WAITING_BYTES
        );
        assert_eq!(real(&conn, "SELECT min(offered) FROM manager_action_round_waiting"), T + (100 - kept) as f64);
        assert_eq!(evicted_as(&conn, "manager_action_round_waiting"), (100 - kept) as u64);
        // Decided markers: the bound the deciding step holds as it writes each one.
        conn.execute_batch("BEGIN").unwrap();
        for n in 0..crate::actions::MAX_DECIDED_ROWS + 7 {
            conn.execute(
                "INSERT INTO manager_action_decided(key,day) VALUES(?1,1)",
                [format!("block_address:evt-{n:064}")],
            )
            .unwrap();
            trim_rows(
                &conn,
                "manager_action_decided",
                "manager_action_decided",
                conn.last_insert_rowid(),
                crate::actions::MAX_DECIDED_ROWS,
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        assert_eq!(rows(&conn, "SELECT count(*) FROM manager_action_decided"), crate::actions::MAX_DECIDED_ROWS);
        assert_eq!(
            rows(
                &conn,
                &format!("SELECT count(*) FROM manager_action_decided WHERE key='block_address:evt-{:064}'", 6)
            ),
            0
        );
        assert_eq!(evicted_as(&conn, "manager_action_decided"), 7);
    }

    #[test]
    fn bytes_are_reported_by_part() {
        let (_d, conn) = store();
        conn.execute_batch(spud_core::queue::SCHEMA).unwrap();
        let e = event(1, 60_000);
        crate::review_store::put_would_be(&conn, &e, Some(1), None, "{}", T).unwrap();
        let bytes = bytes_by_group(&conn).unwrap();
        assert!(bytes["line2"] > 60_000, "{bytes:?}");
        assert!(bytes.contains_key("cases") && bytes.contains_key("line1") && bytes.contains_key("other"), "{bytes:?}");
        let total: u64 = bytes.values().sum();
        assert_eq!(total, used(&conn), "every page is in one part");
    }

    #[test]
    fn health_reports_capacity_limit_parts_and_evictions() {
        let dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap();
        let queue = spud_core::queue::WorkQueue::open_with_hooks_and_limits(
            &dir.path().join("q.sqlite"),
            LIVE_MAX_EVENTS_FOR_TEST,
            3,
            Default::default(),
            LIVE_QUEUE_BYTES,
            LIVE_QUEUE_BYTES,
        )
        .unwrap();
        let conn = queue.db().conn();
        crate::front_store::prepare(conn).unwrap();
        let mut parts = Parts::default();
        let h = parts.health(&queue);
        assert_eq!(h["capacity_bytes"], LIVE_QUEUE_BYTES);
        assert_eq!(h["ordinary_byte_limit"], ordinary_byte_limit());
        assert!(h["used_bytes"].as_u64().unwrap() > 0);
        assert!(h["bytes_by_part"].is_null(), "not measured before upkeep");
        assert_eq!(h["evicted"], serde_json::json!({}));
        for n in 0..crate::front_store::MAX_SENT_ROWS + 2 {
            crate::front_store::keep_sent(conn, &format!("evt-{n:064}"), &"a".repeat(64), "{}", T).unwrap();
        }
        parts.refresh(conn, T);
        let h = parts.health(&queue);
        assert_eq!(h["evicted"]["manager_front_sent"], 2);
        assert!(h["bytes_by_part"]["line1"].as_u64().unwrap() > 0);
        assert!(h["bytes_by_part"]["cases"].as_u64().unwrap() > 0);
        assert_eq!(h["bytes_by_part_at"], T);
        let total: u64 = h["bytes_by_part"].as_object().unwrap().values().map(|v| v.as_u64().unwrap()).sum();
        assert_eq!(Some(total), h["used_bytes"].as_u64());
        assert_eq!(h["ordinary_room_bytes"].as_u64(), Some(ordinary_byte_limit() - total));
        // Measured again only after ten minutes.
        crate::front_store::keep_sent(conn, &"evt-x".repeat(13), &"a".repeat(64), &"d".repeat(9_000), T).unwrap();
        parts.refresh(conn, T + 60.0);
        assert_eq!(parts.health(&queue)["bytes_by_part_at"], T);
        parts.refresh(conn, T + PARTS_EVERY_SECONDS);
        assert_eq!(parts.health(&queue)["bytes_by_part_at"], T + PARTS_EVERY_SECONDS);
    }
    const LIVE_MAX_EVENTS_FOR_TEST: u32 = crate::runtime::LIVE_MAX_EVENTS;
}
