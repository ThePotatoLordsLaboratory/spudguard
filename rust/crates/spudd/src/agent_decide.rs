//! Cases from agent records: the step that decides, after transport has stored them.
//!
//! `[feeds.agents] cases` is `off` (the default: this module does nothing and the evidence store
//! keeps the schema it had), `shadow` (decide and record every decision, create nothing) or
//! `on` (create cases). Transport ([`crate::agent_feed`]) is unchanged: store, commit,
//! acknowledge. This step never acknowledges anything, so it can fall behind without the agents
//! losing data.
//!
//! **What it does.** It walks the stored records in the order they were stored (`agent_records.id`),
//! from its own saved position, at most [`DECIDE_PER_POLL`] per poll. For each: the device is
//! resolved to an asset (a device the site does not name gets an asset id made from its device id,
//! no routine binding can match it, and it is counted as unmapped); the record is projected
//! ([`spud_ingest::agent_alert::project`], injected so tests can hand in their own); a candidate is
//! evaluated by a rule engine that belongs to this input alone, with its own durable state
//! (`agent-detect.sqlite`); a match that is an alert gets its `rule` member ([`write_rule`]) and
//! then goes through the same normalisation and routine classification as the main input
//! ([`Classifier::classify`]). Every decision is a row of `agent_decisions`.
//!
//! **Time.** The engine runs on event time (`spud_detect::RuleEngine::with_event_time`) with a
//! reorder window of `[feeds.agents] reorder_seconds` (default [`DEFAULT_REORDER_SECONDS`], 0 to
//! [`MAX_REORDER_SECONDS`]). Each candidate is submitted with its stored record id as the token,
//! its observation time and the manager's time; the engine holds it until it is placed in
//! event-time order among its device's records (or its hold of the window, in manager seconds,
//! runs out: [`RuleEngine::release_due`](spud_detect::RuleEngine::release_due) runs every poll),
//! and the result may therefore come back in a later poll. Decisions are written per released
//! record, not per record read. Counting rules count each record at its own time, so a backlog
//! delivered after an outage cannot make a burst that did not happen. Each source of a device
//! (journal, audit, file watch, tailed files, the rest) is a stream of its own
//! ([`spud_detect::EventStream`], named from the stored envelope's source): a record more than
//! the window behind the newest record of its own source on its device, or behind one of that
//! source already judged, is `late`: judged for its direct match only, it takes no part in
//! counting. A source that is catching up in order (the journal after a sensor restart, the
//! audit reader at a first start) is therefore counted among itself at its own times, however
//! far the device's other sources are ahead; sources within the window of each other are still
//! judged in one time order. Health shows late records by source, the source furthest behind on
//! any device (`stream_lag`) and `merge_expired`; these restart with the process. A record observed after the
//! manager's clock is judged at the manager's clock and marked `ahead`. A record a buffer bound
//! pushed out early is marked `forced`. The engine's burst hold is on, as long as the window
//! ([`RuleEngine::with_burst_hold`](spud_detect::RuleEngine::with_burst_hold)): the per-machine
//! bound of 128 held records only pushes a record out once it has waited the window, up to the
//! hard bounds of 4,096 records or 4 MiB per machine and 8,192 records or 16 MiB in all. Health
//! shows the engine's `released_early` (let go because a buffer was full; harmless when the
//! source keeps its own order) apart from `order_lost` (judged without its place in the order;
//! the count to watch). Both restart at zero with the process.
//!
//! **Crash safety.** Exactly:
//! 1. *A decision and the position that covers it are saved together.* A batch's decisions, the new
//!    position, the engine clock, the routine-session state and the counters are written in one
//!    transaction of the evidence store. If that transaction fails the batch stays in memory and the
//!    same commit is tried first by the next poll; nothing more is decided until it succeeds.
//! 2. *Nothing stored is skipped.* The position only moves by committing a decision for every
//!    record up to it (`agent_decisions.record` is the primary key; the copy check counts them).
//! 3. *A case is never lost and never made twice.* A case is committed as a decision with
//!    `admission = 'pending'` and the exact case record, and only then admitted to the queue.
//!    Pending decisions are admitted first on every poll, so a crash between the commit and the
//!    admission admits it after the restart. Admission is idempotent by the case record's digest,
//!    so a crash after the admission and before the decision is marked only finds a duplicate
//!    (marked `duplicate`, with the one case already in the queue).
//! 4. *When the working store has no room the step holds its place.* In `on` mode nothing is
//!    decided unless the hot queue has room for the whole batch plus the headroom; a pending case
//!    the queue will not take now (full, busy, the extra inputs' 100-case limit or their
//!    ten-per-300-seconds budget) is retried first on every poll. While it waits for room (full,
//!    or the input's own limits), deciding goes on in the same stored order, so the rule engine
//!    sees the records exactly as before, until `waiting_cases_max` decided cases are
//!    pending; a high or critical one among them goes ahead into the room held back for it, the
//!    ordinary ones wait in decision order. While it waits for the store's condition (busy, disk)
//!    nothing more is decided. A refusal that is the case record's own fault is marked `refused`
//!    and counted.
//! 5. *A notification is never lost and never made twice* (`cases = "on"`). A case from agent
//!    records goes through the alert file's own notification step ([`crate::adapters`]): the
//!    queue's admission hook writes the notification row (`spud_notify::outbox::admit`, the same
//!    severity, freshness and provenance rules) in the same transaction as the case, after this
//!    input's admission limits. Case and notification are therefore committed together or not
//!    at all. A crash before that commit leaves the decision `pending` and admits case and
//!    notification together after the restart; a crash after it finds a duplicate, and a
//!    duplicate never runs the hook, so no second row. That is exactly the alert file's
//!    guarantee: one notification row per eligible case, no matter where the process stops;
//!    what happens to the row afterwards (sending, retries, rate limits, settling while
//!    publication is off) is the one outbox both inputs share. The notification follows the
//!    setting at the moment of admission: a case decided under `on` and admitted after a switch
//!    to `shadow` queues none.
//! 6. *The rule engine's counting state* has exactly the guarantee the main input has
//!    ([`crate::live`], [`crate::detect_state`]): its snapshot is saved only after the position that
//!    covers it is committed, never before, in batches (256 evaluated records or 30 seconds). After
//!    a crash the engine restarts from the last saved snapshot; no record is applied to the
//!    surviving state twice, and the records decided after that snapshot (fewer than 256, or 30
//!    seconds' worth) are missing from its counts: a frequency rule may fire later than it would
//!    have, a first-seen tuple may look new again. Their decisions are kept as recorded. The
//!    routine-session state is stronger than the main input's: it is in the same transaction as
//!    the position.
//! 7. *A held record is never skipped and never judged twice.* The saved position stays below
//!    the oldest record the engine still holds, because held records are not in its snapshot;
//!    records released ahead of a held one are committed beyond the position with their
//!    decisions. After a restart every stored record after the position that has no decision
//!    is submitted again in stored order, and none that has one; an engine result for a record
//!    that already has a decision is ignored and counted (`ignored_results`), and the store's
//!    primary key would refuse a second decision anyway. Its counting effects follow item 6: a
//!    record held at a crash was never in the snapshot, so submitting it again applies it once.
//!    The cost of a crash is that held records are judged after the restart, with the window
//!    starting again. If the engine fails in a way its contract does not describe, everything
//!    it holds is released and any record whose result did not come back is decided as no
//!    match with the error's code (a coverage gap each, `engine_errors`).
use crate::{
    Error, Result,
    agent_feed::{self, CrashPoint},
    detect_state::{DetectState, SavePolicy},
    live::{Refusal, UNCLEAR_HOLD_SECONDS, refusal},
    pipeline::{self, Classified, Classifier},
    runtime::{LIVE_MAX_EVENTS, Manager},
    site::SiteConfig,
};
use serde::{Deserialize, Serialize};
use spud_core::CoreResult;
use spud_ingest::agent_alert::{Asset, Projection};
use spud_proto::{Map, Rejected, Value, types::Timestamp};
use spud_store::{
    Db, DbPath, OpenOptions, open_ro,
    rusqlite::{self, Connection, OptionalExtension, Transaction, params},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Component, Path, PathBuf},
};

/// The agent input's own rule-engine state, beside the main input's `detect.sqlite`.
pub const DETECT_DB: &str = "agent-detect.sqlite";
/// The member a case from agent records carries, naming its input.
pub(crate) const INPUT_MEMBER: &str = "manager_input";
/// The source name of cases from agent records.
pub const INPUT_NAME: &str = "agent-records";
/// Stored records decided in one poll, so the main alert input is never starved.
pub const DECIDE_PER_POLL: usize = 64;
/// `[feeds.agents] reorder_seconds` by default: how long a record may wait for older records of
/// its device before the rules judge it.
pub const DEFAULT_REORDER_SECONDS: u64 = 20;
/// Largest `[feeds.agents] reorder_seconds` accepted.
pub const MAX_REORDER_SECONDS: u64 = 300;
/// Days of routine counts per binding kept.
const ROUTINE_KEEP_DAYS: i64 = 35;
/// Pending cases tried in one poll.
const ADMIT_PER_POLL: usize = 16;
/// Default and minimum `[feeds.agents] waiting_cases_max`, the threshold for continuing to
/// decide new records while ordinary cases wait for room.
pub const MAX_PENDING_WHILE_WAITING: i64 = 256;
// Reserve room for a fetch, closing open episodes, and settling decisions.
const WAITING_EVIDENCE_MARGIN: u64 = 64 * 1024 * 1024;
const WAITING_FILESYSTEM_MARGIN: u64 = 256 * 1024 * 1024;
/// Distinct evidence-only codes counted by name; later ones are counted as `other`.
const MAX_CODE_KEYS: usize = 16;
/// Largest stored case record (the main input's event limit).
const MAX_CASE_BYTES: usize = spud_proto::strict::Limits::EVENT.max_bytes;
/// Rows read by one export query.
const EXPORT_CHUNK: i64 = 5000;
/// Schema of one exported decision line. Version 2 adds `ahead`, `forced`, `named_by`,
/// `native_code` and `native_level`; version 3 adds `announcement`, `announcement_mismatch`,
/// `announcement_reason` and `announcement_hash_status`. [`parse_decision_line`] still reads
/// version 1 and 2 lines.
pub const DECISION_SCHEMA: &str = "spudguard.agent-decision.v3";
/// The decision line schema of a line that carries `announcement_completes` or the reason
/// `still_being_written`: a version 3 reader refuses such a line, and every other line is still
/// written as version 3.
pub const DECISION_SCHEMA_V4: &str = "spudguard.agent-decision.v4";
/// The decision line schema of a line that carries `reviewed` (a model's verdict on the case):
/// a version 4 reader refuses such a line, and every other line is written as before.
pub const DECISION_SCHEMA_V5: &str = "spudguard.agent-decision.v5";
/// The decision line schema of a line whose `reviewed` carries a version 2 verdict's two answers
/// (`rule_assessment`, `proposed_action`): a version 5 reader refuses such a line (its
/// `reviewed` has members it does not know), and every other line is written as before.
pub const DECISION_SCHEMA_V6: &str = "spudguard.agent-decision.v6";
/// The decision line schema of a line that says which case the record was folded into
/// (`fold_case`, `fold_role`, `fold_kind`, and for a late member with its own case `fold_late_of`;
/// [`crate::fold`]): a version 6 reader refuses such a line, and every other line is written as
/// before.
pub const DECISION_SCHEMA_V7: &str = "spudguard.agent-decision.v7";
/// The decision line schema of a line about a sensor's summary record (`repeat_count`: how many
/// repeats of one audit event the record stands for): a version 7 reader refuses such a line, and
/// every other line is written as before. It may carry everything a version 7 line may.
pub const DECISION_SCHEMA_V8: &str = "spudguard.agent-decision.v8";
/// Largest `repeat_count` an export line carries; a larger or malformed count is left out (the
/// line is then written as it was before version 8).
pub const MAX_REPEAT_COUNT: u64 = (1 << 53) - 1;
/// How far back, in stored records, the export looks for the full event a summary record repeats
/// (its `repeats_event_id`). The sensor sends that event first and its summary at most an hour
/// (the longest window) and a few collections later, so it is far fewer records back; the bound
/// keeps one lookup's cost fixed whatever the size of the store. An event further back is
/// treated as not found.
pub const REPEAT_LOOKBACK_RECORDS: i64 = 50_000;
/// Longest `repeats_event_id` looked up; a longer or empty one is not looked up.
const MAX_REPEAT_EVENT_ID: usize = 256;
/// The second decision line schema, still read.
pub const DECISION_SCHEMA_V2: &str = "spudguard.agent-decision.v2";
/// The first decision line schema, still read.
pub const DECISION_SCHEMA_V1: &str = "spudguard.agent-decision.v1";
/// Days a binding counts as unmatched in the health record when it matched nothing.
pub const BINDING_QUIET_DAYS: i64 = 7;
/// Tables of this step kept outside the store's numbered migrations (an older build ignores
/// them): routine matches per binding identifier per day, and the announcement marker of a
/// decided file change. Both keep [`ROUTINE_KEEP_DAYS`] days. The marker table gains two
/// columns in this build ([`MARKER_COLUMNS`]); an older build names its columns when it writes
/// and leaves them empty.
const SIDE_TABLES: &str = "CREATE TABLE IF NOT EXISTS agent_binding_days(day INTEGER NOT NULL, binding TEXT NOT NULL, \
     kind TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(day,binding));\
     CREATE TABLE IF NOT EXISTS agent_announced(record INTEGER PRIMARY KEY, \
     marker TEXT NOT NULL CHECK(marker IN ('announced','announcement_mismatch')), reason TEXT, day INTEGER NOT NULL);\
     CREATE INDEX IF NOT EXISTS agent_announced_day ON agent_announced(day);\
     CREATE TABLE IF NOT EXISTS agent_announced_removals(record INTEGER PRIMARY KEY, asset TEXT NOT NULL, \
     path TEXT NOT NULL, observed_ms INTEGER NOT NULL, sha256 TEXT, day INTEGER NOT NULL);";
/// Columns added to `agent_announced`: the mismatch's reason code, the agent's hash status
/// when it sent no content hash, and, for an announced replacement that completes an earlier
/// removal, that removal's record. The side table `agent_announced_removals` keeps the removals
/// that may still be completed across a restart (an older build ignores it and the column). `reason` holds the announcement's reason text for both
/// markers from this build on (an older build wrote it for `announced` only).
const MARKER_COLUMNS: [(&str, &str); 3] = [("mismatch", "TEXT"), ("hash_status", "TEXT"), ("completes", "INTEGER")];

/// Add the marker columns an older build's table lacks. Idempotent.
/// The deciding step's tables beside the numbered migrations, created when absent: its side
/// tables, the announcement marker's columns and the count tables. Also run by the upgrade
/// rehearsal on a copy of a store's layout ([`crate::rehearse`]).
pub(crate) fn create_tables(conn: &Connection, now: f64) -> Result<()> {
    conn.execute_batch(SIDE_TABLES)?;
    // Older writers name the columns they insert. Old pending rows have no known locator.
    for (column, kind) in [
        ("pending_named", "INTEGER"),
        ("pending_digest", "TEXT"),
        (
            "pending_facts",
            "TEXT CHECK (pending_facts IS NULL OR
            (typeof(pending_facts)='text' AND length(CAST(pending_facts AS BLOB))<=112))",
        ),
        ("pending_shape", "INTEGER CHECK (pending_shape IS NULL OR typeof(pending_shape)='integer')"),
        (
            "pending_authenticated",
            "INTEGER CHECK (pending_authenticated IS NULL OR
            (typeof(pending_authenticated)='integer' AND pending_authenticated IN (0,1)))",
        ),
    ] {
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('agent_decisions') WHERE name=?1)",
            [column],
            |r| r.get(0),
        )?;
        if !exists {
            conn.execute_batch(&format!("ALTER TABLE agent_decisions ADD COLUMN {column} {kind}"))?;
        }
    }
    conn.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS agent_decisions_clear_admission_facts
         AFTER UPDATE OF admission ON agent_decisions
         WHEN OLD.admission='pending' AND NEW.admission IS NOT 'pending'
          AND (NEW.pending_facts IS NOT NULL OR NEW.pending_shape IS NOT NULL OR NEW.pending_authenticated IS NOT NULL)
         BEGIN
            UPDATE agent_decisions SET pending_facts=NULL, pending_shape=NULL, pending_authenticated=NULL
            WHERE record=NEW.record;
         END;",
    )?;
    add_marker_columns(conn)?;
    crate::baseline::open(conn, now)
}

fn add_marker_columns(conn: &Connection) -> Result<()> {
    let have: BTreeSet<String> = {
        let mut statement = conn.prepare("SELECT name FROM pragma_table_info('agent_announced')")?;
        let rows = statement.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    for (name, kind) in MARKER_COLUMNS {
        if !have.contains(name) {
            conn.execute_batch(&format!("ALTER TABLE agent_announced ADD COLUMN {name} {kind}"))?;
        }
    }
    Ok(())
}

/// The removals of announced paths decided in the last two days that no announced replacement has
/// completed yet, read at start so a restart between a removal and its replacement does not
/// lose the pairing.
fn load_removals(conn: &Connection, now: f64) -> Result<crate::announce::Removals> {
    let day = (now.max(0.0) as i64).div_euclid(86_400);
    let mut removals = crate::announce::Removals::default();
    let mut statement = conn.prepare(
        "SELECT record,asset,path,observed_ms,sha256 FROM agent_announced_removals r WHERE day>=?1 \
         AND NOT EXISTS(SELECT 1 FROM agent_announced a WHERE a.completes=r.record) ORDER BY record LIMIT 256",
    )?;
    let rows = statement.query_map([day.saturating_sub(1)], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<String>>(4)?,
        ))
    })?;
    for row in rows {
        let (record, asset, path, observed_ms, sha256) = row?;
        removals.note(&asset, &path, record, observed_ms, sha256);
    }
    Ok(removals)
}

/// One stored record read for deciding: id, device, bytes, stored time, digest.
type Row = (i64, String, Vec<u8>, f64, String);

/// `[feeds.agents] cases`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CasesMode {
    /// Evidence only (the default).
    #[default]
    Off,
    /// Decide and record every decision; create nothing.
    Shadow,
    /// Create cases.
    On,
}

impl CasesMode {
    pub fn code(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Shadow => "shadow",
            Self::On => "on",
        }
    }
}

/// `[feeds.agents.devices."<device id>"]`: the names the site's bindings use for one device.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceName {
    /// The agent id the site's routine bindings use (3 to 8 digits).
    pub agent_id: String,
    /// The host label the site's routine bindings use.
    pub name: String,
    /// The site marks this machine protected: no case on it is ever closed by itself.
    /// `true` or `false`; default false.
    #[serde(default)]
    pub protected: bool,
    /// The machine's IP address, as the old alert shape carried the agent's address
    /// (`agent.ip`), so audit bindings that name an address can match. Written exactly as the
    /// address prints (for example `192.0.2.10` or `2001:db8::1`). Optional.
    #[serde(default)]
    pub address: Option<String>,
    /// What kind of machine it is, as the reviewer is told (evidence version 2): one of
    /// `workstation`, `server`, `guest`, `hypervisor`, `storage`, `gateway`, `manager`
    /// (`spud_ai::evidence_v2::MachineRole`). Optional; an unknown word is refused.
    #[serde(default)]
    pub role: Option<String>,
    /// The site holds this machine's sensor back on purpose (stopped, or not yet installed, for
    /// a reason the site gives), as one short fixed-form word: [`HELD_REASON_MAX`] characters at
    /// most from `a-z`, `0-9` and `_`, starting with a letter (for example
    /// `endpoint_resource_budget`). A held machine is not reported as silent or as never having
    /// delivered (the stall checker and the daily brief); the brief lists it on its own line, and
    /// says so if it delivers again. Optional; anything else is refused.
    #[serde(default)]
    pub held: Option<String>,
}

/// Longest `held` reason.
pub const HELD_REASON_MAX: usize = 48;

/// A `held` reason as the site file must write it: see [`DeviceName::held`].
pub fn held_reason_ok(reason: &str) -> bool {
    (1..=HELD_REASON_MAX).contains(&reason.len())
        && reason.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && reason.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Eight-digit agent ids starting with 9 are kept for devices the site does not name.
/// Open the agent input's rule-engine state (`agent-detect.sqlite` in `state`) as this build's
/// deciding step does when it starts, and nothing else: the upgrade rehearsal's check on a copy
/// ([`crate::rehearse`]). A state this build cannot restore (anything but "no state yet") is an
/// error, not the cold start the running manager would make of it.
pub(crate) fn open_detect_as_this_build(state: &std::path::Path, site: &SiteConfig, now: u64) -> Result<()> {
    let Some(input) = site.feeds().agents.as_ref().filter(|a| a.cases != CasesMode::Off) else { return Ok(()) };
    let window = input.reorder_window();
    let mut rules = spud_detect::RuleEngine::new(spud_detect::baseline_rules().map_err(|e| Error::new(e.code()))?)
        .and_then(|engine| engine.with_event_time(window))
        .and_then(|engine| engine.with_burst_hold(window))
        .map_err(|e| Error::new(e.code()))?;
    let (detect, cold) = DetectState::open(&state.join(DETECT_DB), &mut rules, now, SavePolicy::default())?;
    drop(detect);
    match cold {
        None | Some(crate::detect_state::ColdStart::NoState) => Ok(()),
        Some(other) => Err(Error::new(other.code())),
    }
}

/// A hold that means "no room in the hot queue" (rather than a fault).
fn waits_for_room(code: &str) -> bool {
    matches!(
        code,
        "queue_capacity_no_events_accepted" | "feed_pending_limit" | "feed_window_limit" | "feed_urgent_window_limit"
    ) || code == "store_disk_full"
        || code.contains("capacity")
}

fn reserved(agent_id: &str) -> bool {
    agent_id.len() == 8 && agent_id.starts_with('9')
}

/// Strict check of `[feeds.agents.devices]`.
pub(crate) fn validate_devices(devices: &BTreeMap<String, DeviceName>) -> Result<()> {
    if devices.len() > usize::try_from(agent_feed::MAX_DEVICES).unwrap_or(64) {
        return Err(Error::new("feed_agents_devices"));
    }
    let mut ids = BTreeSet::new();
    for (device, name) in devices {
        match spud_wire::ids::DeviceId::parse(device) {
            Ok(id) if id.to_string() == *device => {}
            _ => return Err(Error::new("feed_agents_device_id")),
        }
        let digits = (3..=8).contains(&name.agent_id.len()) && name.agent_id.bytes().all(|b| b.is_ascii_digit());
        if !digits || reserved(&name.agent_id) || !ids.insert(name.agent_id.as_str()) {
            return Err(Error::new("feed_agents_agent_id"));
        }
        let plain = !name.name.is_empty()
            && name.name.chars().count() <= 120
            && name.name.trim() == name.name
            && !name.name.chars().any(char::is_control);
        if !plain || spud_proto::types::text::label(&name.name, 120).is_err() {
            return Err(Error::new("feed_agents_device_name"));
        }
        if let Some(address) = &name.address
            && address.parse::<std::net::IpAddr>().map(|a| a.to_string()).as_deref() != Ok(address.as_str())
        {
            return Err(Error::new("feed_agents_device_address"));
        }
        if let Some(role) = &name.role
            && spud_ai::evidence_v2::MachineRole::parse(role).is_none()
        {
            return Err(Error::new("feed_agents_device_role"));
        }
        if name.held.as_deref().is_some_and(|r| !held_reason_ok(r)) {
            return Err(Error::new("feed_agents_device_held"));
        }
    }
    Ok(())
}

/// The asset id of a device the site does not name: `9` and seven digits from its device id.
pub fn unmapped_asset_id(device: &str) -> String {
    let digest = spud_proto::digest::sha256_hex(device.as_bytes());
    let head = digest.as_str().get(..8).and_then(|h| u32::from_str_radix(h, 16).ok()).unwrap_or(0);
    format!("9{:07}", head % 10_000_000)
}

fn unmapped_name(device: &str) -> String {
    format!("device-{}", device.get(..12).unwrap_or(device))
}

/// The projector the deciding step calls. Production passes [`spud_ingest::agent_alert::project`].
pub type Projector = fn(&Asset<'_>, &Value) -> std::result::Result<Projection, Rejected>;

/// Write the `rule` member a matched alert gives the record. Every case from agent records gets
/// its `rule` here and nowhere else.
pub(crate) fn write_rule(record: &mut Value, matched: &spud_detect::RuleMatch) -> Result<()> {
    let Value::Object(map) = record else { return Err(Error::new("invalid_record")) };
    // A routine classifier that compares the whole `rule` object gets exactly that object,
    // provided it describes the match the engine made.
    let id = matched.id.to_string();
    if let Some(fixed) = spud_ingest::routine::fixed_rule(&id)
        && fixed.get("level").and_then(Value::as_i64) == Some(i64::from(matched.level))
    {
        map.insert("rule".into(), Value::Object(fixed.clone()));
        return Ok(());
    }
    let label = spud_detect::rule_label(matched.id);
    let description = match label {
        Some(label) => label.description.to_owned(),
        None => format!("Rule {} matched.", matched.id),
    };
    let groups = label.map(|l| l.groups.iter().map(|g| Value::from(*g)).collect()).unwrap_or_default();
    map.insert(
        "rule".into(),
        Value::Object(crate::object([
            ("id", Value::from(id)),
            ("level", Value::from(i64::from(matched.level))),
            ("description", Value::from(description)),
            ("groups", Value::Array(groups)),
        ])),
    );
    Ok(())
}

/// The shape of the case named by stored record `named`: from this batch's decisions, else the
/// snapshot kept when it was decided.
fn named_shape(conn: &Connection, batch: &[Decision], named: i64) -> Option<i64> {
    match batch.iter().find(|d| d.record == named) {
        Some(d) => d.seen.as_ref().map(|s| s.keys.shape),
        None => crate::baseline::shape_of(conn, named).ok().flatten(),
    }
}

/// Whether a stored record came from a source a local account cannot forge
/// ([`crate::actions::source_authenticated`]); a record that cannot be read is not.
fn record_authenticated(conn: &Connection, record: i64) -> bool {
    conn.query_row("SELECT source FROM agent_records WHERE id=?1", [record], |r| r.get::<_, String>(0))
        .is_ok_and(|source| crate::actions::source_authenticated(&source))
}

/// One stored record's case record, made again read-only from the record and its decision row
/// (`spudd export-review-cases`), with what the folding step reads beside it.
pub(crate) struct Rebuilt {
    /// The record as the deciding step handed it to classification: projected, with the
    /// machine's address when the site gives one, and the rule member that named it.
    pub value: Value,
    pub facts: crate::closing::RecordFacts,
    pub hint: crate::fold::Hint,
    pub observed_ms: i64,
    /// The native finding beside the decision, as the decision row recorded it.
    pub native: Option<(&'static str, u8)>,
    /// The action step counts the record as a failed login.
    pub login_failure: bool,
}

/// Why a decided case cannot be made again from its stored record (`spudd export-review-cases`
/// counts each as `evidence_refused:case_not_rebuilt.<cause>`):
/// - `older_build`: the row names no opinion (a build before the second opinion wrote it) and
///   carries no rule that could have named the case;
/// - `rule_missing`: the row says a typed rule named the case but holds no rule;
/// - `finding_not_found`: a native finding or the unreadable-line finding named the case, and
///   this build, with the site as it is now, finds another or none (the rule pack changed, or
///   the site names the machine differently, which changes what is verified);
/// - `not_folded`: the folding step's members do not make a case again (no case record, no
///   event id, or the record that names it is not among them).
pub const CASE_NOT_REBUILT: [&str; 4] = [
    "case_not_rebuilt.older_build",
    "case_not_rebuilt.rule_missing",
    "case_not_rebuilt.finding_not_found",
    "case_not_rebuilt.not_folded",
];

/// Make again the case record of one decided record, exactly as [`Decider`] made it: the same
/// projector, the same machine member, the same rule member ([`write_rule`] for a typed match,
/// the second opinion's for one it named) and the same second opinion beside it: the native
/// pack's finding or the unreadable-line finding, whichever the row recorded. A journal line
/// whose text the sensor left out gets the smallest record shape, as the deciding step gave it
/// when the unreadable-line finding named it. Refused with `kind_not_built` when the record does
/// not project to a candidate and no such finding named it, and with one of
/// [`CASE_NOT_REBUILT`] when the decision cannot be made again. A row an older build wrote with
/// a rule and no opinion was named by that rule (before the second opinion only typed rules
/// named cases). The names come from the site as it is now: a site whose device names changed
/// since the decision gives another record.
/// `native` is the row's second opinion: its code and, when the row keeps it, its level.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rebuild_record(
    site: &SiteConfig,
    device: &str,
    bytes: &[u8],
    record: i64,
    rule: Option<(u32, u8)>,
    named_by: Option<&str>,
    native: Option<(&str, Option<u8>)>,
    announced: bool,
) -> Result<std::result::Result<Rebuilt, &'static str>> {
    use crate::agent_native::Opinion;
    let native_code = native.map(|n| n.0);
    let devices = site.feeds().agents.as_ref().map(|a| &a.devices);
    let named = devices.and_then(|d| d.get(device));
    let mapped = named.is_some();
    let (asset_id, name, address) = match named {
        Some(n) => (n.agent_id.clone(), n.name.clone(), n.address.clone()),
        None => (unmapped_asset_id(device), unmapped_name(device), None),
    };
    let manager = site.manager_name();
    let manager = if manager.is_empty() { "unspecified" } else { manager };
    let stored = agent_feed::decode_record(bytes)?;
    let mut facts = crate::closing::RecordFacts::from_record(&stored);
    facts.announced = announced;
    let asset = Asset { id: &asset_id, name: &name, manager };
    // The second opinion the row recorded: the native pack's finding, or the unreadable-line
    // finding (asked without the deciding step's once-a-minute limit: the row says it was
    // given).
    let native_found = crate::agent_native::finding(&stored, &asset_id, mapped).0.map(Opinion::Native);
    let unreadable_found = (native_code == Some(spud_detect::UNREADABLE_LINE_CODE))
        .then(|| {
            let mut limiter = spud_detect::UnreadableLineLimiter::new();
            crate::agent_native::unreadable(&stored, &asset_id, mapped, 0, &mut limiter).0.map(Opinion::Unreadable)
        })
        .flatten();
    let opinion = [native_found, unreadable_found].into_iter().flatten().find(|o| Some(o.code()) == native_code);
    // A finding of the detection the owner turned on is not found again (what it remembered is
    // gone): the row says it was given, and at which level.
    let opinion =
        opinion.or_else(|| native.and_then(|(code, level)| crate::opt_in::recorded(code, level?)).map(Opinion::OptIn));
    let agent = || {
        let mut agent = Map::new();
        agent.insert("id".into(), Value::from(asset_id.as_str()));
        agent.insert("name".into(), Value::from(name.as_str()));
        if let Some(address) = &address {
            agent.insert("ip".into(), Value::from(address.as_str()));
        }
        agent
    };
    let mut value = match spud_ingest::agent_alert::project(&asset, &stored.body) {
        Ok(Projection::Candidate(mut candidate)) => {
            if address.is_some() {
                candidate.insert("agent".into(), Value::Object(agent()));
            }
            Value::Object(candidate)
        }
        // A line that could not be read: the smallest record shape, as the deciding step made it.
        Ok(Projection::EvidenceOnly(_)) if matches!(opinion, Some(Opinion::Unreadable(_))) => {
            let event_id = record_event_id(&stored.body).unwrap_or_else(|| format!("record-{record}"));
            crate::agent_native::unreadable_record(agent(), manager, stored.observed_ms, &event_id)
        }
        Ok(Projection::EvidenceOnly(_)) if named_by == Some("native") && matches!(opinion, Some(Opinion::OptIn(_))) => {
            let event_id = record_event_id(&stored.body).unwrap_or_else(|| format!("record-{record}"));
            crate::opt_in::bare_record(agent(), manager, stored.observed_ms, &event_id)
        }
        // Only the unreadable-line finding names a record with no text: it is not found again.
        Ok(Projection::EvidenceOnly(_)) if named_by == Some("native") => {
            return Ok(Err("case_not_rebuilt.finding_not_found"));
        }
        _ => return Ok(Err("kind_not_built")),
    };
    // The manager's own finding for the sensor's typed facts, asked of the projected record.
    let opinion = opinion.or_else(|| {
        value
            .as_object()
            .and_then(crate::agent_native::sensor_finding)
            .filter(|f| Some(f.code) == native_code)
            .map(Opinion::Sensor)
    });
    let native = opinion.as_ref().map(|o| (o.code(), o.level()));
    match (named_by, &opinion) {
        (Some("typed"), _) => {
            let Some((id, level)) = rule else { return Ok(Err("case_not_rebuilt.rule_missing")) };
            write_rule(&mut value, &spud_detect::RuleMatch { id, level, log: true })?;
            // Raised to the second opinion's level when that is higher, as the deciding step does.
            if let Some(found) = &opinion {
                let why = crate::agent_native::raised_why(
                    found.code(),
                    Some(found.description()),
                    &stored.source,
                    stored.body.get("data"),
                );
                crate::agent_native::raise(&mut value, level, found.level(), &why)?;
            }
        }
        (Some("native"), Some(found)) => crate::agent_native::write_rule(&mut value, found)?,
        (Some("native"), None) => return Ok(Err("case_not_rebuilt.finding_not_found")),
        // Written before the second opinion: only a typed rule named a case then.
        (None, _) if native_code.is_none() && rule.is_some() => {
            let Some((id, level)) = rule else { return Ok(Err("case_not_rebuilt.rule_missing")) };
            write_rule(&mut value, &spud_detect::RuleMatch { id, level, log: true })?;
        }
        _ => return Ok(Err("case_not_rebuilt.older_build")),
    }
    let login_failure =
        crate::actions::login_of(record, &asset_id, rule, &value, stored.observed_ms, "", &stored.source)
            .is_some_and(|l| l.failure);
    Ok(Ok(Rebuilt {
        value,
        facts,
        hint: crate::fold::Hint::from_body(&stored.body),
        observed_ms: stored.observed_ms,
        native,
        login_failure,
    }))
}

/// True for a queue event that is a case from agent records.
pub(crate) fn is_agent_case(event: &Map) -> bool {
    event.get(INPUT_MEMBER).and_then(Value::as_str) == Some(INPUT_NAME)
}

/// The queue's admission hook for cases from agent records: a 100-case limit and a site-set
/// budget per 300 seconds (default ten), recorded in the same transaction as the case.
/// As for the other extra inputs, a high or critical case has
/// its own allowance (`feeds::URGENT_PENDING_EXTRA` more waiting cases, `feeds::MAX_URGENT_PER_WINDOW`
/// in the window), so lower cases cannot use it up and it is not counted against theirs. With
/// `cases = "on"` the caller then queues the notification exactly as for a case from the alert
/// file, in that same transaction. Called only for new events, after insertion.
pub(crate) fn admission(
    conn: &Connection,
    event: &Map,
    now: Timestamp,
    new_cases_per_window: Option<i64>,
    prepared: &PreparedAdmission,
) -> CoreResult<()> {
    use spud_ingest::native;
    let id = event.get("event_id").and_then(Value::as_str).unwrap_or("");
    let urgent = crate::feeds::event_rank(event).is_some_and(|r| r >= 2);
    let pending: i64 = conn.query_row(
        "SELECT count(*) FROM events WHERE state IN ('pending','processing') AND json_extract(body,'$.manager_input')=?1",
        [INPUT_NAME],
        |r| r.get(0),
    )?;
    let pending_limit = native::MAX_PENDING_PER_FORMAT + if urgent { crate::feeds::URGENT_PENDING_EXTRA } else { 0 };
    if pending > pending_limit as i64 {
        return Err(Rejected::new("feed_pending_limit").into());
    }
    let (window_start, window_end) = crate::feeds::admission_window(now);
    if urgent {
        let recent: i64 = conn.query_row(
            "SELECT count(*) FROM manager_feed_urgent WHERE admitted BETWEEN ?1 AND ?3 AND format=?2",
            params![window_start, INPUT_NAME, window_end],
            |r| r.get(0),
        )?;
        if recent >= crate::feeds::MAX_URGENT_PER_WINDOW as i64 {
            return Err(Rejected::new("feed_urgent_window_limit").into());
        }
        conn.execute(
            "INSERT OR IGNORE INTO manager_feed_urgent(id,format,admitted,named,record_digest)
             VALUES(?1,?2,?3,?4,unhex(?5))",
            params![id, INPUT_NAME, now.as_f64(), prepared.named, prepared.record_digest],
        )?;
    } else {
        // The lower ones of the window: high and critical ones are not counted here.
        let recent: i64 = conn.query_row(
            "SELECT count(*) FROM (SELECT id FROM events WHERE created BETWEEN ?1 AND ?3 AND json_extract(body,'$.manager_input')=?2
             UNION SELECT id FROM manager_feed_admissions WHERE admitted BETWEEN ?1 AND ?3 AND format=?2)
             WHERE id NOT IN (SELECT id FROM manager_feed_urgent WHERE format=?2 AND admitted BETWEEN ?1 AND ?3)",
            params![window_start, INPUT_NAME, window_end],
            |r| r.get(0),
        )?;
        if recent > new_cases_per_window.unwrap_or(native::MAX_NEW_PER_WINDOW as i64) {
            return Err(Rejected::new("feed_window_limit").into());
        }
    }
    conn.execute(
        "INSERT OR IGNORE INTO manager_feed_admissions VALUES(?1,?2,?3)",
        params![id, INPUT_NAME, now.as_f64()],
    )?;
    conn.execute(
        "DELETE FROM manager_feed_admissions WHERE admitted<?1",
        [now.as_f64() - native::ADMISSION_HISTORY_SECONDS as f64],
    )?;
    conn.execute(
        "DELETE FROM manager_feed_urgent WHERE admitted<?1",
        [now.as_f64() - native::ADMISSION_HISTORY_SECONDS as f64],
    )?;
    Ok(())
}

/// One decision, as it is written to `agent_decisions`.
#[derive(Clone, Debug)]
struct Decision {
    record: i64,
    device: String,
    asset: String,
    mapped: bool,
    event_id: Option<String>,
    observed_ms: i64,
    outcome: &'static str,
    code: Option<&'static str>,
    rule: Option<(u32, u8)>,
    routine: bool,
    late: bool,
    ahead: bool,
    /// Released by a buffer bound or an asset eviction rather than in event-time order.
    forced: bool,
    /// `typed` or `native`: which opinion named the case (or the routine or unclassified match).
    named_by: Option<&'static str>,
    /// The native finding beside the decision: its code and its level on the 0 to 15 scale.
    native: Option<(&'static str, u8)>,
    /// Why the second opinion would rate the record ([`crate::agent_native::raised_why`]), used
    /// when it raises a typed case's level.
    why: Option<String>,
    /// The fixed words of a chain the owner's detection found in this record
    /// ([`crate::opt_in::AgentRecords::chain`]); not stored with the decision.
    chain: Option<&'static str>,
    /// When the manager stored the record, unix seconds (bounds the baseline's first time).
    stored_s: f64,
    admission: Option<&'static str>,
    body: Option<Vec<u8>>,
    /// A file change against the owner's announcements (`spudd announce-change`).
    announcement: Option<crate::announce::Marker>,
    /// The agent's `hash_status` of the new file, kept for a mismatch without a content hash.
    announcement_hash_status: Option<String>,
    /// For an announced replacement: the record of the removal it completes.
    announcement_completes: Option<i64>,
    /// For a removal decided as a `removed` mismatch: its path and the old file's hash, kept so
    /// a later announced replacement can complete it.
    removal: Option<(String, Option<String>)>,
    /// The routine binding that matched, if the outcome is routine.
    binding: Option<spud_ingest::binding_id::BindingMatch>,
    /// The stored record's digest and source (not stored with the decision; read by the action
    /// step's login observations).
    digest: String,
    source: String,
    /// What the folding step needs that the projected record does not carry.
    hint: crate::fold::Hint,
    /// What the record is counted under for `baseline_context` ([`crate::baseline`]): every
    /// record a rule named that reached classification, routine ones included.
    seen: Option<crate::baseline::Seen>,
}

/// Facts fixed at decision time, including the aggregate of any folded members.
#[derive(Clone, Copy)]
pub(crate) struct PendingAdmissionFacts {
    pub(crate) facts: crate::closing::RecordFacts,
    pub(crate) shape: Option<i64>,
    pub(crate) authenticated: bool,
}

const SNAPSHOT_INTEGRITY: &str = "agent_admission_snapshot_invalid";
pub(crate) const HANDOFF_STORE: &str = "agent_admission_handoff_store";

enum PendingSnapshot {
    Stored(PendingAdmissionFacts),
    Legacy,
    Invalid,
}

impl PendingSnapshot {
    fn read(row: &spud_store::rusqlite::Row<'_>, col: usize) -> spud_store::rusqlite::Result<Self> {
        use spud_store::rusqlite::types::ValueRef::{Integer, Null, Text};
        let fields = (row.get_ref(col)?, row.get_ref(col + 1)?, row.get_ref(col + 2)?);
        let (facts, shape, authenticated) = match fields {
            (Null, Null, Null) => return Ok(Self::Legacy),
            (Text(text), shape @ (Integer(_) | Null), Integer(authenticated @ (0 | 1))) if text.len() <= 112 => {
                (text, if let Integer(shape) = shape { Some(shape) } else { None }, authenticated == 1)
            }
            _ => return Ok(Self::Invalid),
        };
        let Some(facts) = std::str::from_utf8(facts).ok().and_then(canonical_record_facts) else {
            return Ok(Self::Invalid);
        };
        Ok(Self::Stored(PendingAdmissionFacts { facts, shape, authenticated }))
    }
}

fn canonical_record_facts(text: &str) -> Option<crate::closing::RecordFacts> {
    let facts = crate::closing::RecordFacts::from_text(text);
    (facts.to_text() == text).then_some(facts)
}

/// Values handed from one waiting sensor row to its queue insertion.
pub(crate) struct PreparedAdmission {
    pub(crate) facts: Option<crate::closing::RecordFacts>,
    pub(crate) named: Option<i64>,
    record_digest: Option<String>,
    pub(crate) shape: Option<i64>,
    pub(crate) authenticated: bool,
    pub(crate) parts: Vec<(&'static str, i64)>,
    pub(crate) details: Option<String>,
}

/// Only the exact sensor case being replayed on this connection can use the handoff.
pub(crate) fn admitting(conn: &Connection, event: &Map) -> CoreResult<Option<PreparedAdmission>> {
    if !is_agent_case(event) || crate::feeds::is_native(event) || event.get("shadow_replay") != Some(&Value::Bool(true))
    {
        return Ok(None);
    }
    let digest = event.get("source_digest").and_then(Value::as_str);
    conn.query_row(
        "SELECT facts,named,shape,authenticated,parts,details,record_digest FROM temp.agent_admitting WHERE case_digest=?1",
        [digest],
        |row| {
            Ok((
                row.get::<_, Option<String>>(0)?, row.get(1)?, row.get(2)?,
                row.get::<_, bool>(3)?, row.get::<_, String>(4)?, row.get(5)?, row.get(6)?,
            ))
        },
    )
    .optional()
    .map_err(|_| Rejected::new(HANDOFF_STORE))?
    .map(|(facts, named, shape, authenticated, parts, details, record_digest)| {
        let facts = facts.as_deref().map(|text| canonical_record_facts(text).ok_or(Rejected::new(HANDOFF_STORE))).transpose()?;
        let part_values: [Option<i64>; crate::closing::NOVEL_PARTS.len()] =
            serde_json::from_str(&parts).map_err(|_| Rejected::new(HANDOFF_STORE))?;
        let parts = crate::closing::NOVEL_PARTS.into_iter().zip(part_values)
            .filter_map(|(kind, value)| value.map(|value| (kind, value))).collect();
        Ok(PreparedAdmission { facts, named, record_digest, shape, authenticated, parts, details })
    })
    .transpose()
}

fn verified_pending_record(
    conn: &Connection,
    named: Option<i64>,
    digest: Option<&str>,
) -> Result<Option<spud_wire::msg::EventRecord>> {
    let (Some(named), Some(digest)) = (named, digest) else { return Ok(None) };
    let raw: Option<(String, Vec<u8>)> = conn
        .query_row("SELECT source,record FROM agent_records WHERE id=?1 AND digest=?2", params![named, digest], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((source, bytes)) = raw else { return Ok(None) };
    if spud_proto::digest::sha256_hex(&bytes).as_str() != digest {
        return Ok(None);
    }
    let Ok(record) = agent_feed::decode_record(&bytes) else { return Ok(None) };
    if record.source != source
        || !record.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).is_ok_and(|raw| raw == bytes)
    {
        return Ok(None);
    }
    Ok(Some(record))
}

/// A known single member can supply its raw facts. An old fold's aggregate cannot be rebuilt
/// from its naming member. For file changes an absent historical marker proves nothing.
fn legacy_record_facts(
    conn: &Connection,
    opener: i64,
    named: Option<i64>,
    value: &Value,
    record: Option<&spud_wire::msg::EventRecord>,
) -> Result<Option<crate::closing::RecordFacts>> {
    let Some(record) = record else { return Ok(None) };
    if named != Some(opener) || value.get(crate::fold::FOLD_MEMBER).is_some() {
        return Ok(None);
    }
    let mut facts = crate::closing::RecordFacts::from_record(record);
    if value.get("syscheck").and_then(|s| s.get("path")).and_then(Value::as_str).is_some() {
        let marker: Option<(String, Option<String>, Option<String>)> = conn
            .query_row("SELECT marker,mismatch,hash_status FROM agent_announced WHERE record=?1", [opener], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((marker, mismatch, hash_status)) = marker else { return Ok(None) };
        facts.announced = marker == "announced"
            || crate::announce::not_compared(mismatch.as_deref(), hash_status.as_deref()).is_some();
    }
    Ok(Some(facts))
}

enum PendingAttempt {
    InvalidBody(Error),
    Replay(Result<crate::runtime::ReplayAck>),
}

/// Decisions made in memory whose commit has not succeeded yet.
struct Batch {
    decisions: Vec<Decision>,
    admission_facts: BTreeMap<i64, PendingAdmissionFacts>,
    position: i64,
    clock: u64,
    sessions: Vec<u8>,
    counts: BTreeMap<String, u64>,
    /// Routine matches per kind of binding, on the day of `decided`.
    routine: BTreeMap<&'static str, u64>,
    decided: f64,
    /// The folding step's writes (`fold = true`), in the same transaction.
    fold: crate::fold::Writes,
}

/// One record ready to be judged, with its second opinion and its record facts.
type Ready = (Decision, Option<Value>, Option<crate::agent_native::Opinion>, crate::closing::RecordFacts);

/// A record handed to the engine whose result has not come back yet. Held records are not in
/// the engine's snapshot; after a restart they are submitted again from the store.
struct Pending {
    decision: Decision,
    value: Value,
    native: Option<crate::agent_native::Opinion>,
    facts: crate::closing::RecordFacts,
    /// For the detection the owner turned on.
    step: crate::opt_in::Step,
}

/// The code a file-watch record is decided under when all it says is that the file's device
/// number changed (2026-12-02): after a restart a root filesystem can come back under another
/// device number, and the sensor, comparing (device, inode), then reports every watched file as
/// replaced although nothing on disk changed. Such a record is evidence only: no would-be case,
/// no level from either opinion ([`device_renumbering`]).
pub const DEVICE_RENUMBERED: &str = "fim_device_renumbered";

/// Whether a stored record is a device renumbering and nothing else: a file-watch record
/// (`fim`) with `change == "replaced"`, `changed` exactly `["inode"]`, `state` absent or
/// `"present"`, `replaces` absent or null, both `old` and `new` present, the same `inode`,
/// another `device`, both devices on a real block device (a major number other than 0), and every
/// other member of the two equal (compared with `device` taken out, so a member added later is
/// covered too).
///
/// Equal `ctime_ns` is what makes it safe, on a local block filesystem: every write, mode change
/// or rename into place gives a new change time, so an identical one with the same inode number is
/// the same object under a new device number. That holds only where the kernel's own filesystem
/// keeps those members. A FUSE or network filesystem mounted over a watched folder chooses every
/// member compared here (inode, both times, size, mode, owner, links) and could show the old ones;
/// such filesystems sit on anonymous devices (major number 0), so a record with major 0 on either
/// side is decided as before. That also leaves out filesystems that always sit on anonymous
/// devices (btrfs subvolumes, ZFS, overlay): accepted, they keep their would-be cases. The two
/// majors need not be equal: device-mapper's is given out at boot and may differ after a kernel
/// change.
pub(crate) fn device_renumbering(source: &str, body: &Value) -> bool {
    if source != "fim" {
        return false;
    }
    let Some(data) = body.get("data") else { return false };
    if data.get("change").and_then(Value::as_str) != Some("replaced") {
        return false;
    }
    let only_inode = data
        .get("changed")
        .and_then(Value::as_array)
        .is_some_and(|c| c.len() == 1 && c.first().and_then(Value::as_str) == Some("inode"));
    if !only_inode {
        return false;
    }
    let present = data.get("state").is_none_or(|s| s.as_str() == Some("present"));
    let replaces_nothing = data.get("replaces").is_none_or(|r| matches!(r, Value::Null));
    if !present || !replaces_nothing {
        return false;
    }
    let (Some(Value::Object(old)), Some(Value::Object(new))) = (data.get("old"), data.get("new")) else { return false };
    fn number<'a>(m: &'a Map, k: &str) -> Option<&'a Value> {
        m.get(k).filter(|v| v.as_u64().is_some())
    }
    let (Some(old_inode), Some(new_inode)) = (number(old, "inode"), number(new, "inode")) else { return false };
    let (Some(old_device), Some(new_device)) = (number(old, "device"), number(new, "device")) else { return false };
    if old_inode != new_inode || old_device == new_device {
        return false;
    }
    // Both on a real block device: major number not 0 (decoded as glibc's `gnu_dev_major`).
    let major = |d: u64| ((d >> 8) & 0xfff) | ((d >> 32) & !0xfff);
    let block = |d: &Value| d.as_u64().is_some_and(|d| major(d) != 0);
    if !block(old_device) || !block(new_device) {
        return false;
    }
    let without_device = |m: &Map| {
        let mut m = m.clone();
        m.remove("device");
        m
    };
    without_device(old) == without_device(new)
}

/// The second opinion on a record with a finding of the detection the owner turned on beside it:
/// the higher of the two (the one it had on a tie), noted on the decision as any second opinion
/// is.
fn add_opinion(
    decision: &mut Decision,
    native: Option<crate::agent_native::Opinion>,
    found: crate::agent_native::SensorFinding,
) -> Option<crate::agent_native::Opinion> {
    if native.as_ref().is_some_and(|o| o.level() >= found.level) {
        return native;
    }
    decision.native = Some((found.code, found.level));
    decision.why = Some(found.description.to_owned());
    Some(crate::agent_native::Opinion::OptIn(found))
}

/// The agent's own event id of a stored record, when it is one a case can carry.
fn record_event_id(body: &Value) -> Option<String> {
    body.get("event_id")
        .and_then(Value::as_str)
        .filter(|id| (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_owned)
}

/// The outcomes a decision can have.
pub const OUTCOMES: [&str; 6] = ["evidence_only", "no_match", "routine", "case", "would_be_case", "unclassified"];

fn add(tx: &Transaction<'_>, name: &str, amount: u64) -> Result<()> {
    if amount > 0 {
        tx.execute(
            "INSERT INTO agent_counters(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
            params![name, i64::try_from(amount).map_err(|_| Error::new("agent_store_range"))?],
        )?;
    }
    Ok(())
}

fn plain_code(code: &str) -> bool {
    (1..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn count(counts: &mut BTreeMap<String, u64>, name: &str) {
    *counts.entry(name.to_owned()).or_default() += 1;
}

struct WaitingEvidenceRoom {
    byte_limit: u64,
    stopped_polls: u64,
}

fn has_waiting_evidence_room(used_bytes: u64, evidence_limit: u64) -> bool {
    // The evidence store must not outgrow what its backup copies of one database.
    let limit = evidence_limit.min(crate::live_backup::MAX_DB_BYTES);
    used_bytes.saturating_add(WAITING_EVIDENCE_MARGIN) <= limit
}

fn has_waiting_write_room(used_bytes: u64, evidence_limit: u64, available_bytes: u64) -> bool {
    has_waiting_evidence_room(used_bytes, evidence_limit) && available_bytes >= WAITING_FILESYSTEM_MARGIN
}

/// The deciding step as the live loop holds it. Exists only when `cases` is not `off`.
pub(crate) struct Decider<'a> {
    mode: CasesMode,
    db: Db,
    devices: BTreeMap<String, DeviceName>,
    manager_name: String,
    collector: &'a str,
    classifier: Classifier<'a>,
    detect: DetectState,
    projector: Projector,
    /// Every stored record up to here has a decision (committed).
    position: i64,
    /// The highest stored record handed to the engine or decided since start.
    read_through: i64,
    /// Records the engine holds, by stored record id (the engine's token).
    held: BTreeMap<i64, Pending>,
    window: u64,
    /// The newest event time the engine has judged (saved with the position, for reports).
    clock: u64,
    unsaved: Option<Batch>,
    /// Why the step is holding its place in this poll, if it is.
    hold: Option<&'static str>,
    holds: u64,
    /// When admitting the first pending case first failed for an unclear reason.
    unclear_since: Option<f64>,
    /// Waiting for room in the hot queue since (the manager's clock), and the highest rank seen
    /// waiting (`None`: not known), for `input_waiting` in health like every other input.
    wait_since: Option<f64>,
    wait_rank: Option<u8>,
    /// The case at the head of the pending ones waits for room (a full queue or the input's own
    /// limits), not for the store's condition: deciding may go on below `waiting_cases_max`.
    waiting_for_room: bool,
    waiting_cases_max: i64,
    waiting_evidence_room: Option<WaitingEvidenceRoom>,
    /// Polls that decided records while ordinary cases waited for room.
    decided_while_waiting: u64,
    /// High and critical cases admitted ahead of ordinary ones that wait for room, since start.
    urgent_ahead: u64,
    last_error: Option<&'static str>,
    sessions_loaded: &'static str,
    /// Evidence-only code keys already in the store.
    code_keys: BTreeSet<String>,
    /// One limiter for the life of the process: a finding for a line that could not be read at
    /// most once a minute per machine and program.
    unreadable: spud_detect::UnreadableLineLimiter,
    /// Detection the owner turned on (`[detection]`); `None` with every flag off.
    opt_in: Option<Box<crate::opt_in::AgentRecords>>,
    /// The owner's announced file changes, read again when the file changes.
    notes: crate::announce::Notes,
    /// Removals of announced paths that a later announced replacement may complete.
    removals: crate::announce::Removals,
    state: PathBuf,
    /// Every routine binding of the site (kind and identifier), for the health record.
    bindings: Vec<spud_ingest::binding_id::BindingEntry>,
    /// Folding related records into one case (`[feeds.agents] fold`, default true).
    folder: Option<crate::fold::Folder>,
    /// The site, for the count tables' one-time fill ([`crate::baseline::fill_step`]).
    site: &'a SiteConfig,
    /// Why the last step of that fill failed, if it did (tried again next poll).
    fill_error: Option<&'static str>,
    /// Today's announcement marks as health shows them, read again only when the day or the
    /// marker counters change ([`AnnouncementCache`]).
    announcement_day: std::sync::Mutex<Option<AnnouncementCache>>,
    /// Flow-completed cross-source chain cases waiting for retryable admission (bounded at 64).
    pending_flow_chains: std::collections::VecDeque<Value>,
    flow_chains_admitted: u64,
    flow_chains_duplicates: u64,
    flow_chains_refused: u64,
    flow_chains_dropped: u64,
    last_flow_chain_error: Option<&'static str>,
}

const MAX_PENDING_FLOW_CHAINS: usize = 64;

fn is_retryable_flow_chain_error(code: &str) -> bool {
    matches!(
        code,
        "feed_pending_limit"
            | "feed_window_limit"
            | "feed_urgent_window_limit"
            | HANDOFF_STORE
            | "manager_store_failure"
            | "sqlite_error"
    ) || matches!(refusal(code), Refusal::Full | Refusal::Wait)
}

/// Unresolved announcement marks listed in health (`announcements.unresolved_list`).
pub const MAX_UNRESOLVED_LISTED: usize = 12;
/// Characters of a listed path shown (its end, where the file's own name is).
pub const MAX_LISTED_PATH_CHARS: usize = 64;

/// Today's announcement marks ([`crate::daily_brief::announcement_day`]) and the newest
/// unresolved ones with their paths, kept for `key`: the day and the two marker counters, which
/// change whenever a mark is written. So the day's marks are read once per change, not at every
/// health record.
struct AnnouncementCache {
    key: (i64, u64, u64),
    day: crate::daily_brief::AnnouncementDay,
    /// `[machine, path, reason code]` and the decision's time.
    listed: Vec<(String, Option<String>, &'static str, f64, i64)>,
}

/// A machine as health names it beside a would-be group or an unmatched change: the site's name
/// for the device, reduced for display, or for a device the site does not name its first 16
/// characters (one function, so a look names it exactly as the page showed it).
pub(crate) fn machine_label(devices: &BTreeMap<String, DeviceName>, device: &str) -> String {
    match devices.get(device) {
        Some(name) => crate::agent_watch::display_name(&name.name, crate::agent_watch::MAX_NAME_CHARS),
        None => crate::agent_watch::display_token(device, 16),
    }
}

/// The path of a file-change record as the sensor gave it (`root_path` and `path.value`), for
/// display: its last [`MAX_LISTED_PATH_CHARS`] characters, reduced as a watch hole's folder is
/// ([`crate::agent_watch::folder_text`]). `None` when the record is gone (sealed into a part) or
/// is not of that shape.
pub(crate) fn listed_path(conn: &Connection, record: i64) -> Result<Option<String>> {
    let bytes: Option<Vec<u8>> =
        conn.query_row("SELECT record FROM agent_records WHERE id=?1", [record], |r| r.get(0)).optional()?.flatten();
    let Some(stored) = bytes.and_then(|b| crate::agent_feed::decode_record(&b).ok()) else { return Ok(None) };
    let data = stored.body.get("data");
    let root = data.and_then(|d| d.get("root_path")).and_then(Value::as_str);
    let value = data.and_then(|d| d.get("path")).and_then(|p| p.get("value")).and_then(Value::as_str);
    let full = match (root, value) {
        (Some(root), Some(value)) if root.len() <= 4096 && value.len() <= 4096 => {
            format!("{}/{}", root.trim_end_matches('/'), value.trim_start_matches('/'))
        }
        _ => return Ok(None),
    };
    let count = full.chars().count();
    let tail: String = full.chars().skip(count.saturating_sub(MAX_LISTED_PATH_CHARS)).collect();
    Ok(Some(crate::agent_watch::folder_text(&tail)))
}

impl<'a> Decider<'a> {
    /// `None` unless the site has `[feeds.agents]` with `cases` other than `off`.
    pub(crate) fn open(site: &'a SiteConfig, state: &Path, collector: &'a str, now: Timestamp) -> Result<Option<Self>> {
        let Some(input) = site.feeds().agents.as_ref() else { return Ok(None) };
        if input.cases == CasesMode::Off {
            return Ok(None);
        }
        let db = agent_feed::open_for_decisions(state, input.bytes_limit(), now.as_f64())?;
        let saved: Option<(i64, i64, Vec<u8>)> = db
            .conn()
            .query_row("SELECT position,clock,sessions FROM agent_decide_state WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let (position, clock, sessions) = saved.unwrap_or((0, 0, Vec::new()));
        let clock = u64::try_from(clock).map_err(|_| Error::new("agent_decide_state_invalid"))?;
        if position < 0 {
            return Err(Error::new("agent_decide_state_invalid"));
        }
        let window = input.reorder_window();
        // Event time: the engine must be switched before its state is restored.
        let mut rules = spud_detect::RuleEngine::new(spud_detect::baseline_rules().map_err(|e| Error::new(e.code()))?)
            .and_then(|engine| engine.with_event_time(window))
            // The burst hold, as long as the window: a burst from one machine that arrives in its
            // own order waits for its turn instead of being released early, up to the engine's
            // hard bounds (4 MiB charged for one machine, 16 MiB in all). It is a setting of the
            // engine, not of its saved state, so an older build reads the state as before.
            .and_then(|engine| engine.with_burst_hold(window))
            .map_err(|e| Error::new(e.code()))?;
        let restore_at = (now.as_f64().max(0.0) as u64).max(clock);
        let (detect, _cold) = DetectState::open(&state.join(DETECT_DB), &mut rules, restore_at, SavePolicy::default())?;
        let mut classifier = Classifier::new(rules, site.routine(), collector);
        let sessions_loaded = if sessions.is_empty() {
            "none"
        } else if spud_proto::strict::parse(&sessions, &spud_proto::strict::Limits::EVENT)
            .is_ok_and(|value| classifier.restore_session_state(&value))
        {
            "loaded"
        } else {
            "rejected"
        };
        let code_keys = {
            let mut statement =
                db.conn().prepare("SELECT name FROM agent_counters WHERE name GLOB 'decide_code_*' LIMIT 64")?;
            let rows = statement.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<std::result::Result<BTreeSet<_>, _>>()?
        };
        create_tables(db.conn(), now.as_f64())?;
        let removals = load_removals(db.conn(), now.as_f64())?;
        let folder = if input.fold() { Some(crate::fold::Folder::open(db.conn())?) } else { None };
        let manager = site.manager_name();
        let waiting_cases_max = input.waiting_cases_max.unwrap_or(MAX_PENDING_WHILE_WAITING);
        Ok(Some(Self {
            mode: input.cases,
            db,
            devices: input.devices.clone(),
            manager_name: if manager.is_empty() { "unspecified".to_owned() } else { manager.to_owned() },
            collector,
            classifier,
            detect,
            projector: spud_ingest::agent_alert::project,
            position,
            read_through: position,
            held: BTreeMap::new(),
            window,
            clock,
            unsaved: None,
            hold: None,
            holds: 0,
            unclear_since: None,
            wait_since: None,
            wait_rank: None,
            waiting_for_room: false,
            waiting_cases_max,
            waiting_evidence_room: (waiting_cases_max > MAX_PENDING_WHILE_WAITING)
                .then(|| WaitingEvidenceRoom { byte_limit: input.bytes_limit(), stopped_polls: 0 }),
            decided_while_waiting: 0,
            urgent_ahead: 0,
            last_error: None,
            sessions_loaded,
            code_keys,
            unreadable: spud_detect::UnreadableLineLimiter::new(),
            opt_in: crate::opt_in::AgentRecords::open(site.detection(), input.devices.keys().map(String::as_str)),
            notes: crate::announce::Notes::default(),
            removals,
            state: state.to_owned(),
            bindings: spud_ingest::binding_id::list_bindings(site.routine()),
            folder,
            site,
            fill_error: None,
            announcement_day: std::sync::Mutex::new(None),
            pending_flow_chains: std::collections::VecDeque::new(),
            flow_chains_admitted: 0,
            flow_chains_duplicates: 0,
            flow_chains_refused: 0,
            flow_chains_dropped: 0,
            last_flow_chain_error: None,
        }))
    }

    pub(crate) fn set_projector(&mut self, projector: Projector) {
        self.projector = projector;
    }

    pub(crate) fn chains_enabled(&self) -> bool {
        self.opt_in.as_ref().is_some_and(|o| o.chains_enabled())
    }

    /// Feed newly admitted `spud-flow-alert-v1` events into the cross-source chain correlator
    /// (`[detection] enable_cross_source_chains = true`) for matching site machines, and admit any
    /// chain finding completed by the flow signal through the prepared `temp.agent_admitting` handoff.
    pub(crate) fn observe_flow_events(&mut self, manager: &mut Manager, events: &[spud_proto::Map], now: Timestamp) {
        if self.opt_in.as_ref().is_none_or(|o| !o.chains_enabled()) {
            return;
        }
        let Some(agents) = &self.site.feeds().agents else { return };
        let now_secs = now.as_f64().max(0.0) as u64;
        let mut newly_ready: Vec<Value> = Vec::new();
        if let Some(opt_in) = self.opt_in.as_deref_mut() {
            for ev in events {
                if ev.get("source_format").and_then(Value::as_str) != Some(crate::flow_alerts::FORMAT) {
                    continue;
                }
                let Some(kind) = ev.get("signature_id").and_then(Value::as_str) else { continue };
                let Some(src_ip) = ev.get("src_ip").and_then(Value::as_str) else { continue };
                let Some((_, dev)) = agents.devices.iter().find(|(_, d)| d.address.as_deref() == Some(src_ip)) else {
                    continue;
                };
                let observed = ev
                    .get("observed_at")
                    .and_then(Value::as_number)
                    .and_then(spud_proto::Number::to_f64_lossy)
                    .filter(|t| t.is_finite() && *t >= 0.0)
                    .map_or(now_secs, |t| t as u64);
                // Derive a deterministic negative sequence id per flow event so cross-poll correlation
                // never collides across polls or with positive agent evidence record numbers.
                let ev_key = ev.get("event_id").and_then(Value::as_str).unwrap_or(kind);
                let seq_hash = spud_proto::digest::sha256_hex(
                    format!("flow-chain:{}:{ev_key}:{observed}", dev.agent_id).as_bytes(),
                );
                let raw_seq = u64::from_str_radix(seq_hash.as_str().get(..15).unwrap_or("1"), 16).unwrap_or(1).max(1);
                let seq = -((raw_seq & 0x7fff_ffff_ffff_ffff) as i64);
                if let Some(found) = opt_in.observe_flow_alert(&dev.agent_id, kind, seq, observed, now_secs)
                    && self.mode == CasesMode::On
                {
                    let mut agent = Map::new();
                    agent.insert("id".into(), Value::from(dev.agent_id.as_str()));
                    agent.insert("name".into(), Value::from(dev.name.as_str()));
                    if let Some(addr) = dev.address.as_deref() {
                        agent.insert("ip".into(), Value::from(addr));
                    }
                    let chain_id_hash = spud_proto::digest::sha256_hex(
                        format!("chain-case:{}:{}:{ev_key}:{observed}", dev.agent_id, found.code).as_bytes(),
                    );
                    let chain_id =
                        format!("fc-{}", chain_id_hash.as_str().get(..24).unwrap_or(chain_id_hash.as_str()));
                    let observed_ms = i64::try_from(observed).unwrap_or(0).saturating_mul(1000);
                    let mut record = crate::opt_in::bare_record(agent, &self.manager_name, observed_ms, &chain_id);
                    let opinion = crate::agent_native::Opinion::OptIn(found);
                    if crate::agent_native::write_rule(&mut record, &opinion).is_ok() {
                        newly_ready.push(record);
                    } else {
                        self.flow_chains_refused = self.flow_chains_refused.saturating_add(1);
                        self.last_flow_chain_error = Some("flow_chain_record_build_failed");
                    }
                }
            }
        }
        for record in newly_ready {
            if self.pending_flow_chains.len() >= MAX_PENDING_FLOW_CHAINS {
                self.flow_chains_dropped = self.flow_chains_dropped.saturating_add(1);
                self.last_flow_chain_error = Some("flow_chain_pending_full");
                continue;
            }
            self.pending_flow_chains.push_back(record);
        }
        self.drain_pending_flow_chains(manager, now);
    }

    /// Admit one flow-completed cross-source chain case via the mandatory `temp.agent_admitting`
    /// handoff, keeping `authenticated = false` because the completing signal is a network flow alert.
    fn admit_flow_chain_record(
        &self,
        manager: &mut Manager,
        value: Value,
        now: Timestamp,
    ) -> Result<crate::runtime::ReplayAck> {
        let clear = |manager: &Manager| -> Result<usize> {
            let conn = manager.queue.0.db().conn();
            conn.execute("DELETE FROM temp.agent_admitting", []).map_err(|_| Error::new(HANDOFF_STORE))
        };
        clear(manager)?;
        let digest = spud_proto::digest::digest_value(&value);
        let parts = crate::closing::record_parts(&value);
        let parts = crate::closing::NOVEL_PARTS.map(|kind| parts.iter().find(|(k, _)| *k == kind).map(|(_, n)| *n));
        let parts = serde_json::to_string(&parts).map_err(|_| Error::new(HANDOFF_STORE))?;
        let details = crate::closing::playbooks_on(manager.closing_slot())?
            .then(|| crate::playbook::Details::from_record(&value).to_text());
        manager
            .queue
            .0
            .db()
            .conn()
            .execute(
                "INSERT INTO temp.agent_admitting(singleton,case_digest,named,record_digest,facts,shape,authenticated,parts,details)
                 VALUES(1,?1,NULL,NULL,NULL,NULL,0,?2,?3)",
                params![digest.as_str(), parts, details],
            )
            .map_err(|_| Error::new(HANDOFF_STORE))?;
        crate::actions::discard_drill(manager.actions_slot());
        let result = pipeline::admit_from(manager, self.collector, Some(INPUT_NAME), value, now);
        if result.is_ok() {
            crate::actions::flush_drill(manager.actions_slot());
        } else {
            crate::actions::discard_drill(manager.actions_slot());
        }
        let cleared = clear(manager);
        if result.is_ok() && cleared? != 1 {
            return Err(Error::new(HANDOFF_STORE));
        }
        result
    }

    /// Drain pending flow-completed chain cases, keeping retryable failures queued for later polls
    /// and counting permanent rejections explicitly.
    fn drain_pending_flow_chains(&mut self, manager: &mut Manager, now: Timestamp) {
        if self.mode != CasesMode::On {
            return;
        }
        let mut attempts = self.pending_flow_chains.len();
        while attempts > 0 {
            attempts -= 1;
            let Some(record) = self.pending_flow_chains.pop_front() else { break };
            match self.admit_flow_chain_record(manager, record.clone(), now) {
                Ok(ack) => {
                    if ack.accepted > 0 {
                        self.flow_chains_admitted = self.flow_chains_admitted.saturating_add(ack.accepted as u64);
                    }
                    if ack.duplicates > 0 {
                        self.flow_chains_duplicates = self.flow_chains_duplicates.saturating_add(ack.duplicates as u64);
                    }
                    self.last_flow_chain_error = None;
                }
                Err(error) if is_retryable_flow_chain_error(error.code()) => {
                    self.last_flow_chain_error = Some(error.code());
                    self.pending_flow_chains.push_front(record);
                    break;
                }
                Err(error) => {
                    self.flow_chains_refused = self.flow_chains_refused.saturating_add(1);
                    self.last_flow_chain_error = Some(error.code());
                }
            }
        }
    }

    /// One bounded pass. A failure is kept in `last_error` and the next poll tries again.
    pub(crate) fn poll(&mut self, manager: &mut Manager, now: Timestamp, headroom: u32) {
        self.hold = None;
        match self.poll_inner(manager, now, headroom) {
            Ok(()) => {
                if self.hold.is_none() {
                    self.last_error = None;
                }
            }
            Err(error) => self.last_error = Some(error.code()),
        }
        // Waiting for room, as every input says it (`input_waiting` in health).
        if matches!(self.hold, Some(code) if waits_for_room(code)) {
            self.wait_since.get_or_insert(now.as_f64());
        } else {
            self.wait_since = None;
            self.wait_rank = None;
        }
        if self.hold.is_some() {
            self.holds = self.holds.saturating_add(1);
        }
        // The count tables' one-time fill, a bounded step per poll; its failure never stops
        // the deciding step and is tried again next poll.
        if self.unsaved.is_none() {
            match crate::baseline::fill_step(&mut self.db, self.site, crate::baseline::FILL_PER_POLL, now.as_f64())
                .and_then(|_| self.history_fill(manager, now))
            {
                Ok(()) => self.fill_error = None,
                Err(error) => self.fill_error = Some(error.code()),
            }
        }
    }

    /// One bounded step of the endings' one-time fill ([`crate::history::fill_step`]), once the
    /// count tables' own fill is complete (it needs their snapshots), in one queue transaction.
    fn history_fill(&mut self, manager: &mut Manager, now: Timestamp) -> Result<()> {
        if !crate::baseline::fill_state(self.db.conn())?.is_some_and(|f| f.done) {
            return Ok(());
        }
        if crate::history::fill_state(manager.queue.0.db().conn())?.is_none_or(|f| f.done) {
            return Ok(());
        }
        let evidence = self.db.conn();
        let tx = manager.queue.0.db_mut().immediate()?;
        crate::history::fill_step(&tx, &mut |record| crate::baseline::kind_of(evidence, record), now.as_f64())?;
        tx.commit()?;
        Ok(())
    }

    fn poll_inner(&mut self, manager: &mut Manager, now: Timestamp, headroom: u32) -> Result<()> {
        // Retry any pending flow-completed cross-source chain cases first.
        self.drain_pending_flow_chains(manager, now);
        // Decisions made but not committed come first: nothing more is decided until they are.
        if let Some(batch) = self.unsaved.take() {
            self.commit(batch, now)?;
        }
        if !self.admit_pending(manager, now)? {
            // Ordinary cases wait for room. Deciding goes on, in the same stored order (the rule
            // engine sees every record in the order it always does; only the admission of the
            // waiting cases is later), so a high or critical record behind them is decided and
            // goes ahead into the room held back for it. A fetch starts only below the waiting
            // threshold, never while the wait is for the store's condition, and in `on` mode
            // never without room in the queue (below).
            if !self.waiting_for_room {
                return Ok(());
            }
            let pending = self.pending_count()?;
            if pending >= self.waiting_cases_max {
                return Ok(());
            }
            if pending >= MAX_PENDING_WHILE_WAITING
                && let Some(room) = &mut self.waiting_evidence_room
                && !has_waiting_write_room(
                    crate::agent_age::hot_bytes(self.db.conn())?,
                    room.byte_limit,
                    spud_store::capacity::available_bytes(self.db.path().parent()).unwrap_or(0),
                )
            {
                room.stopped_polls = room.stopped_polls.saturating_add(1);
                return Ok(());
            }
            self.decided_while_waiting = self.decided_while_waiting.saturating_add(1);
        }
        self.notes.refresh(&self.state);
        let rows = self.next_rows()?;
        if self.mode == CasesMode::On {
            // Every new row and every held record may come back as a case in this poll.
            let (states, _) = manager.hot_usage()?;
            let hot = u64::try_from(states.values().sum::<i64>()).unwrap_or(u64::MAX);
            let free = u64::from(LIVE_MAX_EVENTS).saturating_sub(hot);
            let open = self.folder.as_ref().map_or(0, crate::fold::Folder::open_len);
            let could = (rows.len() as u64).saturating_add(self.held.len() as u64).saturating_add(open as u64);
            if could > 0 && free < could.saturating_add(u64::from(headroom)) {
                self.hold = Some("queue_capacity_no_events_accepted");
                return Ok(());
            }
        }
        let (batch, would_be, logins) = self.decide(rows, now);
        if batch.decisions.is_empty() && batch.position == self.position && batch.fold.is_empty() && would_be.is_empty()
        {
            return Ok(());
        }
        self.finish_batch(manager, batch, would_be, &logins, now)
    }

    /// The action step, the closing step, the commit and the admission of one decided batch.
    fn finish_batch(
        &mut self,
        manager: &mut Manager,
        mut batch: Batch,
        would_be: Vec<crate::closing::WouldBe>,
        logins: &[crate::actions::Login],
        now: Timestamp,
    ) -> Result<()> {
        // The action step (shadow only): this batch's logins, then its would-be cases, in one
        // queue transaction before the batch commits. Keyed, so a batch decided again after a
        // crash records nothing twice.
        crate::actions::on_batch(manager, self.collector, logins, &would_be, now);
        // Would-be cases are decided by the closing step before the batch commits: its rows are
        // unique per case, so a batch decided again after a crash records nothing twice. A case
        // to be admitted is decided by the admission hook, in the transaction that stores it.
        let (cases, would_be): (Vec<_>, Vec<_>) = would_be.into_iter().partition(|w| w.case);
        for case in cases {
            let opener = case.record_id.ok_or(Error::new("agent_admission_snapshot_missing_opener"))?;
            let snapshot =
                PendingAdmissionFacts { facts: case.facts, shape: case.shape, authenticated: case.authenticated };
            if batch.admission_facts.insert(opener, snapshot).is_some() {
                return Err(Error::new("agent_admission_snapshot_duplicate"));
            }
        }
        crate::closing::decide_would_be(manager, self.collector, would_be, now);
        self.commit(batch, now)?;
        self.admit_pending(manager, now)?;
        Ok(())
    }

    /// Stored records after the last one read that have no decision yet, in stored order. After
    /// a restart that is every record the engine held, and none that was already decided.
    fn next_rows(&self) -> Result<Vec<Row>> {
        let mut statement = self.db.conn().prepare(
            "SELECT r.id,r.device,r.record,r.stored,r.digest FROM agent_records r WHERE r.id>?1 \
             AND NOT EXISTS(SELECT 1 FROM agent_decisions d WHERE d.record=r.id) ORDER BY r.id LIMIT ?2",
        )?;
        let rows = statement.query_map(params![self.read_through, DECIDE_PER_POLL as i64], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Hand this poll's rows to the engine and decide every record whose result comes back,
    /// whichever poll it was read in. The batch's position stays below every held record.
    fn decide(
        &mut self,
        rows: Vec<Row>,
        now: Timestamp,
    ) -> (Batch, Vec<crate::closing::WouldBe>, Vec<crate::actions::Login>) {
        let now_s = now.as_f64().max(0.0) as u64;
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut routine: BTreeMap<&'static str, u64> = BTreeMap::new();
        let mut decisions = Vec::with_capacity(rows.len());
        let mut would_be = Vec::new();
        for (record, device, bytes, stored, digest) in rows {
            self.read_through = self.read_through.max(record);
            let ready = self.submit(record, device, &bytes, stored, digest, now_s, &mut counts);
            decisions.extend(ready);
        }
        // Holds that have run out are released every poll, with or without new rows.
        let released = self.classifier.rules.release_due(now_s);
        decisions.extend(self.results(released, now_s, &mut counts));
        let mut finished = Vec::with_capacity(decisions.len());
        let mut logins = Vec::new();
        let mut made = Vec::new();
        let now_i = i64::try_from(now_s).unwrap_or(i64::MAX);
        for (decision, value, native, facts) in decisions {
            if let Some(folder) = &mut self.folder {
                folder.observe(&decision.asset, decision.observed_ms);
            }
            let mut login_failure = false;
            // A failed or accepted login, whatever the outcome, for the action step's counts.
            if let Some(value) = &value
                && let Some(login) = crate::actions::login_of(
                    decision.record,
                    &decision.asset,
                    decision.rule,
                    value,
                    decision.observed_ms,
                    &decision.digest,
                    &decision.source,
                )
            {
                login_failure = login.failure;
                logins.push(login);
            }
            let (mut decision, case) = self.judge(decision, value, native, facts, &mut routine);
            // Counted for the detection the owner turned on, whatever was decided of it.
            if let Some(opt_in) = &mut self.opt_in {
                let record = crate::opt_in::Counted {
                    device: &decision.device,
                    source: &decision.source,
                    event_id: decision.event_id.as_deref(),
                    digest: &decision.digest,
                    observed_ms: decision.observed_ms,
                    received_ms: (decision.stored_s * 1000.0) as i64,
                    rule: decision.rule,
                    native: decision.native,
                    code: decision.code,
                    trouble: facts.message_too_long || facts.sensor_problem == spud_cases::autoclose::Fact::Yes,
                };
                opt_in.count(&record, now_s);
            }
            if let Some(item) = case {
                match &mut self.folder {
                    // One event, one case: the record is offered to the folding step, which
                    // decides which case it belongs to; its decision row keeps its outcome.
                    Some(folder) => {
                        let placed = {
                            let offer = crate::fold::Offer {
                                record: decision.record,
                                asset: &decision.asset,
                                observed_ms: decision.observed_ms,
                                value: &item.record,
                                facts: item.facts,
                                native: decision.native,
                                hint: &decision.hint,
                                on: item.case,
                                login_failure,
                            };
                            folder.offer(&offer, now_i, &mut made)
                        };
                        if item.case {
                            decision.admission =
                                Some(if placed == crate::fold::Placed::Opened { "open" } else { "folded" });
                            decision.body = None;
                        }
                    }
                    None => would_be.push(item),
                }
            }
            self.tally(&decision, &mut counts);
            finished.push(decision);
        }
        if let Some(folder) = &mut self.folder {
            folder.expire(now_i, &mut made);
        }
        let conn = self.db.conn();
        would_be.extend(made.into_iter().map(|m| crate::closing::WouldBe {
            authenticated: record_authenticated(conn, m.named),
            record: m.record,
            facts: m.facts,
            case: m.on,
            record_id: Some(m.case),
            named: Some(m.named),
            shape: named_shape(conn, &finished, m.named),
        }));
        let fold = self.folder.as_mut().map(crate::fold::Folder::drain).unwrap_or_default();
        let position = match self.held.keys().next() {
            Some(first) => self.read_through.min(first.saturating_sub(1)),
            None => self.read_through,
        };
        let sessions = spud_proto::canonical::to_vec(&self.classifier.session_state());
        let batch = Batch {
            decisions: finished,
            admission_facts: BTreeMap::new(),
            position,
            clock: self.clock,
            sessions,
            counts,
            routine,
            decided: now.as_f64(),
            fold,
        };
        (batch, would_be, logins)
    }

    fn tally(&self, decision: &Decision, counts: &mut BTreeMap<String, u64>) {
        count(counts, "decide_records");
        count(counts, &format!("decide_{}", decision.outcome));
        if !decision.mapped {
            count(counts, "decide_unmapped_records");
        }
        if decision.late {
            count(counts, "decide_late_records");
        }
        if decision.ahead {
            count(counts, "decide_ahead_records");
        }
        if decision.forced {
            count(counts, "decide_forced_records");
        }
        if let Some((code, _)) = decision.native {
            if code == spud_detect::UNREADABLE_LINE_CODE {
                count(counts, "decide_unreadable_findings");
            } else {
                count(counts, "decide_native_findings");
            }
            if decision.named_by == Some("native") {
                count(counts, "decide_named_by_native");
            }
        }
        match &decision.announcement {
            Some(crate::announce::Marker::Announced(_)) => {
                count(counts, "decide_announced");
                if decision.announcement_completes.is_some() {
                    count(counts, "decide_announced_completes_removal");
                }
            }
            Some(crate::announce::Marker::Mismatch { code, .. }) => {
                count(counts, "decide_announcement_mismatch");
                count(counts, &format!("decide_announcement_mismatch_{code}"));
            }
            None => {}
        }
        if decision.code == Some(DEVICE_RENUMBERED) {
            count(counts, "decide_device_renumbered");
        }
        if decision.outcome == "evidence_only" {
            let code = decision.code.filter(|c| plain_code(c)).unwrap_or("other");
            let mut key = format!("decide_code_{code}");
            let known = self.code_keys.contains(&key) || counts.contains_key(&key);
            let named = self.code_keys.iter().chain(counts.keys()).filter(|k| k.starts_with("decide_code_")).count();
            if !known && named >= MAX_CODE_KEYS {
                key = "decide_code_other".to_owned();
            }
            *counts.entry(key).or_default() += 1;
        }
    }

    /// Pair an announced replacement with the removal it completes, or remember a removal that
    /// a later one may complete. Never changes a marker, a rule or a level.
    fn pair_removal(
        &mut self,
        decision: &mut Decision,
        candidate: &Map,
        replacement: &crate::announce::Replacement,
        observed_ms: i64,
    ) {
        let Some(syscheck) = candidate.get("syscheck") else { return };
        let Some(path) = syscheck.get("path").and_then(Value::as_str) else { return };
        match &decision.announcement {
            Some(crate::announce::Marker::Announced(_)) => {
                decision.announcement_completes =
                    self.removals.complete(&decision.asset, path, observed_ms, replacement);
            }
            Some(crate::announce::Marker::Mismatch { code: "removed", .. }) => {
                let before = syscheck.get("sha256_before").and_then(Value::as_str).map(str::to_owned);
                self.removals.note(&decision.asset, path, decision.record, observed_ms, before.clone());
                decision.removal = Some((path.to_owned(), before));
            }
            _ => {}
        }
    }

    /// Decode and project one stored record. A record that never reaches the engine is decided
    /// at once; a candidate is handed to the engine and decided when its result comes back
    /// (possibly at once, possibly in a later poll).
    #[allow(clippy::too_many_arguments)]
    fn submit(
        &mut self,
        record: i64,
        device: String,
        bytes: &[u8],
        stored_at: f64,
        digest: String,
        now_s: u64,
        counts: &mut BTreeMap<String, u64>,
    ) -> Vec<Ready> {
        let named = self.devices.get(&device);
        let mapped = named.is_some();
        let (asset_id, name, address) = match named {
            Some(n) => (n.agent_id.clone(), n.name.clone(), n.address.clone()),
            None => (unmapped_asset_id(&device), unmapped_name(&device), None),
        };
        let mut decision = Decision {
            record,
            device,
            asset: asset_id.clone(),
            mapped,
            event_id: None,
            observed_ms: 0,
            outcome: "evidence_only",
            code: None,
            rule: None,
            routine: false,
            late: false,
            ahead: false,
            forced: false,
            named_by: None,
            native: None,
            why: None,
            chain: None,
            stored_s: stored_at,
            admission: None,
            body: None,
            announcement: None,
            announcement_hash_status: None,
            announcement_completes: None,
            removal: None,
            binding: None,
            digest,
            source: String::new(),
            hint: crate::fold::Hint::default(),
            seen: None,
        };
        let none = crate::closing::RecordFacts::NOT_SUPPLIED;
        let stored = match agent_feed::decode_record(bytes) {
            Ok(stored) => stored,
            Err(error) => {
                decision.code = Some(error.code());
                return vec![(decision, None, None, none)];
            }
        };
        decision.observed_ms = stored.observed_ms;
        decision.source = stored.source.clone();
        decision.hint = crate::fold::Hint::from_body(&stored.body);
        decision.event_id = record_event_id(&stored.body);
        // A file whose device number alone changed: evidence only, before either opinion or a
        // rule sees it ([`device_renumbering`]). Every other record goes on exactly as before.
        if device_renumbering(&stored.source, &stored.body) {
            decision.code = Some(DEVICE_RENUMBERED);
            return vec![(decision, None, None, none)];
        }
        // The native second opinion and the finding for a line that could not be read, for
        // every record.
        let (native, native_error) = crate::agent_native::finding(&stored, &asset_id, mapped);
        let (unreadable, unreadable_error) =
            crate::agent_native::unreadable(&stored, &asset_id, mapped, now_s, &mut self.unreadable);
        if native_error.is_some() || unreadable_error.is_some() {
            count(counts, "decide_native_errors");
        }
        let mut facts = crate::closing::RecordFacts::from_record(&stored);
        let asset = Asset { id: &asset_id, name: &name, manager: &self.manager_name };
        // The machine as the old alert shape carried it, with its address when the site gives one.
        let agent = || {
            let mut agent = Map::new();
            agent.insert("id".into(), Value::from(asset_id.as_str()));
            agent.insert("name".into(), Value::from(name.as_str()));
            if let Some(address) = &address {
                agent.insert("ip".into(), Value::from(address.as_str()));
            }
            agent
        };
        let observed = u64::try_from(stored.observed_ms.div_euclid(1000)).unwrap_or(0).min(i64::MAX as u64);
        // A refused privilege request, for the detection the owner turned on.
        let denied = native.as_ref().is_some_and(|f| f.rule == spud_detect::Rule::PrivilegeDenied);
        let step = match &self.opt_in {
            Some(o) => o.step(&stored, native.as_ref().map(|f| f.rule), mapped),
            None => crate::opt_in::Step::default(),
        };
        let mut refusal_chain = || match &mut self.opt_in {
            Some(o) if denied => o.privilege_denied(&asset_id, observed, now_s),
            _ => None,
        };
        let candidate = match (self.projector)(&asset, &stored.body) {
            Ok(Projection::Candidate(candidate)) => candidate,
            Ok(Projection::EvidenceOnly(code)) => {
                decision.code = Some(code);
                // The same, when the record completed a finding of the detection the owner
                // turned on. (Every record is a step of a chain at most once: one with a shape
                // when the engine's result for it comes back.)
                let refusal = refusal_chain();
                let chain =
                    self.opt_in.as_mut().and_then(|o| o.chain(&asset_id, record, step, None, (observed, now_s)));
                if let Some(found) =
                    [refusal, chain].into_iter().flatten().reduce(|a, b| if b.level > a.level { b } else { a })
                {
                    let opinion = crate::agent_native::Opinion::OptIn(found);
                    decision.native = Some((opinion.code(), opinion.level()));
                    decision.outcome = "no_match";
                    let event_id = decision.event_id.clone().unwrap_or_else(|| format!("record-{record}"));
                    let value = crate::opt_in::bare_record(agent(), &self.manager_name, stored.observed_ms, &event_id);
                    return vec![(decision, Some(value), Some(opinion), facts)];
                }
                // A line that could not be read gets the smallest record shape and becomes a
                // would-be case or a case; otherwise there is no record shape to make a case
                // from, and a native finding is recorded beside it.
                if let Some(found) = unreadable {
                    let opinion = crate::agent_native::Opinion::Unreadable(found);
                    decision.native = Some((opinion.code(), opinion.level()));
                    decision.outcome = "no_match";
                    let event_id = decision.event_id.clone().unwrap_or_else(|| format!("record-{record}"));
                    let value = crate::agent_native::unreadable_record(
                        agent(),
                        &self.manager_name,
                        stored.observed_ms,
                        &event_id,
                    );
                    return vec![(decision, Some(value), Some(opinion), facts)];
                }
                let opinion = native.map(crate::agent_native::Opinion::Native);
                decision.native = opinion.as_ref().map(|o| (o.code(), o.level()));
                return vec![(decision, None, opinion, facts)];
            }
            Err(rejected) => {
                decision.code = Some(rejected.code());
                let opinion = native.map(crate::agent_native::Opinion::Native);
                decision.native = opinion.as_ref().map(|o| (o.code(), o.level()));
                return vec![(decision, None, opinion, facts)];
            }
        };
        // The manager's own finding for the sensor's typed facts, only when nothing else named
        // the record (every record of another kind has none, so nothing else changes).
        let opinion = native
            .map(crate::agent_native::Opinion::Native)
            .or(unreadable.map(crate::agent_native::Opinion::Unreadable))
            .or_else(|| crate::agent_native::sensor_finding(&candidate).map(crate::agent_native::Opinion::Sensor));
        decision.native = opinion.as_ref().map(|o| (o.code(), o.level()));
        decision.why = opinion.as_ref().map(|o| {
            crate::agent_native::raised_why(o.code(), Some(o.description()), &stored.source, stored.body.get("data"))
        });
        let mut native = opinion;
        if let Some(found) = refusal_chain() {
            native = add_opinion(&mut decision, native, found);
        }
        let mut candidate = candidate;
        if address.is_some() {
            candidate.insert("agent".into(), Value::Object(agent()));
        }
        // A file change against the owner's announcements.
        let observed_s = stored.observed_ms as f64 / 1000.0;
        // What the agent says about how the file settled and what it replaced; both are absent
        // in a record of an older agent (and then nothing below differs from before).
        let replacement = crate::announce::Replacement::from_data(stored.body.get("data"));
        // A new symbolic link is matched by its target (the agent sends no content hash for it).
        let link = crate::announce::link_key_from_data(stored.body.get("data"));
        decision.announcement = crate::announce::marker_for(
            &self.notes,
            &asset_id,
            &Value::Object(candidate.clone()),
            stored_at,
            observed_s,
            &replacement,
            link.as_deref(),
        );
        self.pair_removal(&mut decision, &candidate, &replacement, stored.observed_ms);
        facts.announced = matches!(decision.announcement, Some(crate::announce::Marker::Announced(_)));
        if decision.announcement.as_ref().and_then(crate::announce::Marker::mismatch) == Some("no_content_hash") {
            decision.announcement_hash_status = stored
                .body
                .get("data")
                .and_then(|d| d.get("new"))
                .and_then(|n| n.get("hash_status"))
                .and_then(Value::as_str)
                .filter(|c| plain_code(c))
                .map(str::to_owned);
            // Announced, and the sensor sends no content for that file (its own rule for the
            // folder, or it could not read it): nothing to compare, so treated as announced for the
            // closing step and the folding (review 2026-11-27, C2). The marker stays as written.
            if crate::announce::not_compared(Some("no_content_hash"), decision.announcement_hash_status.as_deref())
                .is_some()
            {
                facts.announced = true;
            }
        }
        let step = match &self.opt_in {
            Some(o) => o.with_projected_step(step, &candidate),
            None => step,
        };
        let value = Value::Object(candidate);
        // A planted canary was touched, for the detection the owner turned on.
        if let Some(found) = self.opt_in.as_mut().and_then(|o| o.canary(&asset_id, &value, observed, now_s)) {
            native = add_opinion(&mut decision, native, found);
        }
        // Structured shell pipeline inspection, when `[detection] enable_shell_ast = true`.
        if let Some(found) = self.opt_in.as_mut().and_then(|o| o.shell_ast(&value)) {
            native = add_opinion(&mut decision, native, found);
        }
        let token = u64::try_from(record).unwrap_or(0);
        let submitted = {
            let event = spud_detect::RuleEvent {
                asset: value.get("agent").and_then(|v| v.get("id")).and_then(Value::as_str).unwrap_or("unresolved"),
                fields: pipeline::rule_fields(&value),
            };
            // The stream is the stored envelope's source (what the gateway authenticated), never
            // anything in the record's own text: each source of a machine is ordered, and judged
            // late, against itself.
            self.classifier.rules.submit_in(
                token,
                &event,
                spud_detect::EventStream::named(&stored.source),
                observed,
                now_s,
            )
        };
        match submitted {
            Ok(results) => {
                self.held.insert(record, Pending { decision, value, native, facts, step });
                self.results(Ok(results), now_s, counts)
            }
            // Refused before anything changed (the library's contract for an invalid event):
            // decided now with no match, counted as a coverage gap, as the evaluate path did.
            Err(spud_detect::Error::Boundary) => {
                self.classifier.rules.coverage_gaps = self.classifier.rules.coverage_gaps.saturating_add(1);
                decision.outcome = "no_match";
                decision.code = Some(spud_detect::Error::Boundary.code());
                vec![(decision, Some(value), native, facts)]
            }
            Err(error) => {
                self.held.insert(record, Pending { decision, value, native, facts, step });
                self.drain(error, now_s, counts)
            }
        }
    }

    /// Turn the engine's results into decisions. A result for a record that is not held (it
    /// already has a decision) is ignored and counted.
    fn results(
        &mut self,
        results: std::result::Result<Vec<spud_detect::TimedResult>, spud_detect::Error>,
        now_s: u64,
        counts: &mut BTreeMap<String, u64>,
    ) -> Vec<Ready> {
        let results = match results {
            Ok(results) => results,
            Err(error) => return self.drain(error, now_s, counts),
        };
        let mut out = Vec::with_capacity(results.len());
        for result in results {
            let Some(pending) = i64::try_from(result.token).ok().and_then(|t| self.held.remove(&t)) else {
                count(counts, "decide_ignored_results");
                continue;
            };
            self.detect.note_evaluated();
            self.clock = self.clock.max(result.event_seconds);
            let Pending { mut decision, value, mut native, mut facts, step } = pending;
            // Detection the owner turned on reads what the engine decided and changes none of it.
            if let Some(found) =
                self.opt_in.as_mut().and_then(|o| o.decided(&value, result.matched, result.event_seconds, now_s))
            {
                native = add_opinion(&mut decision, native, found);
            }
            let times = (result.event_seconds, now_s);
            if let Some(found) = self
                .opt_in
                .as_mut()
                .and_then(|o| o.chain(&decision.asset, decision.record, step, result.matched, times))
            {
                decision.chain = Some(found.description);
                // The owner announced this one change, not the steps before it.
                facts.announced = false;
                native = add_opinion(&mut decision, native, found);
            }
            decision.late = result.late;
            decision.ahead = result.ahead;
            decision.forced = result.forced;
            decision.outcome = "no_match";
            decision.rule = result.matched.map(|m| (m.id, m.level));
            if let Some(matched) = result.matched.filter(|m| m.log) {
                let mut value = value;
                if let Err(error) = write_rule(&mut value, &matched) {
                    decision.outcome = "unclassified";
                    decision.code = Some(error.code());
                    out.push((decision, None, native, facts));
                    continue;
                }
                decision.named_by = Some("typed");
                out.push((decision, Some(value), native, facts));
            } else {
                out.push((decision, Some(value), native, facts));
            }
        }
        out
    }

    /// The engine failed in a way its contract does not describe: release everything it holds,
    /// and decide every held record whose result did not come back as no match with the error's
    /// code (a coverage gap each). Results that arrive later for them are ignored.
    fn drain(&mut self, error: spud_detect::Error, now_s: u64, counts: &mut BTreeMap<String, u64>) -> Vec<Ready> {
        count(counts, "decide_engine_errors");
        let released = self.classifier.rules.release_all();
        let mut out = match released {
            Ok(results) => self.results(Ok(results), now_s, counts),
            Err(_) => Vec::new(),
        };
        for (_, pending) in std::mem::take(&mut self.held) {
            let Pending { mut decision, value, native, facts, step: _ } = pending;
            self.classifier.rules.coverage_gaps = self.classifier.rules.coverage_gaps.saturating_add(1);
            decision.outcome = "no_match";
            decision.code = Some(error.code());
            out.push((decision, Some(value), native, facts));
        }
        out
    }

    /// The outcome of a decided record: a typed alert names the case; with none, a native
    /// finding names it. Neither suppresses the other: the finding is kept beside the decision.
    fn judge(
        &mut self,
        mut decision: Decision,
        value: Option<Value>,
        native: Option<crate::agent_native::Opinion>,
        facts: crate::closing::RecordFacts,
        routine: &mut BTreeMap<&'static str, u64>,
    ) -> (Decision, Option<crate::closing::WouldBe>) {
        let Some(mut value) = value else { return (decision, None) };
        if decision.outcome != "no_match" {
            return (decision, None);
        }
        if decision.named_by.is_none() {
            let Some(found) = &native else { return (decision, None) };
            if let Err(error) = crate::agent_native::write_rule(&mut value, found) {
                decision.outcome = "unclassified";
                decision.code = Some(error.code());
                return (decision, None);
            }
            decision.named_by = Some("native");
        } else if let (Some(found), Some((_, typed)), Some(why)) = (&native, decision.rule, decision.why.as_deref()) {
            // The case's level is the higher of the two; the typed rule still names it.
            if let Err(error) = crate::agent_native::raise(&mut value, typed, found.level(), why) {
                decision.outcome = "unclassified";
                decision.code = Some(error.code());
                return (decision, None);
            }
        }
        // A chain that something as serious outranks is told in that case's words. Not in trial: a
        // would-be case keeps no record, and is made again from its row without them.
        if let (Some(words), CasesMode::On) = (decision.chain, self.mode) {
            crate::opt_in::add_words(&mut value, words);
        }
        let mut would_be = None;
        let keys = crate::baseline::keys(&decision.asset, &value, &decision.hint);
        let shape = Some(keys.shape);
        // A routine binding says one line is ordinary; a finding of the detection the owner turned
        // on is about more than that line, so the binding does not hide it.
        let opt_in = decision.chain.is_some()
            || native.as_ref().is_some_and(|o| matches!(o, crate::agent_native::Opinion::OptIn(_)));
        match self.classifier.classify(value, decision.mapped) {
            Ok(Classified::Done { routine: true, binding, .. }) if !opt_in => {
                decision.outcome = "routine";
                decision.routine = true;
                *routine.entry(binding.as_ref().map_or("unnamed", |b| b.kind.as_str())).or_default() += 1;
                decision.binding = binding;
            }
            Ok(Classified::Done { record, .. }) => match self.mode {
                CasesMode::On => {
                    let body = spud_proto::canonical::to_vec(&record);
                    if body.len() > MAX_CASE_BYTES {
                        decision.outcome = "unclassified";
                        decision.code = Some("event_size_limit");
                    } else {
                        decision.outcome = "case";
                        decision.admission = Some("pending");
                        decision.body = Some(body);
                        // Its record facts wait for the admission hook, which decides it.
                        would_be = Some(crate::closing::WouldBe {
                            record,
                            facts,
                            case: true,
                            record_id: Some(decision.record),
                            named: Some(decision.record),
                            shape,
                            authenticated: crate::actions::source_authenticated(&decision.source),
                        });
                    }
                }
                _ => {
                    decision.outcome = "would_be_case";
                    would_be = Some(crate::closing::WouldBe {
                        record,
                        facts,
                        case: false,
                        record_id: Some(decision.record),
                        named: Some(decision.record),
                        shape,
                        authenticated: crate::actions::source_authenticated(&decision.source),
                    });
                }
            },
            Ok(Classified::Rejected { code }) | Ok(Classified::Unclassified { code, .. }) => {
                decision.outcome = "unclassified";
                decision.code = Some(code);
            }
            Err(error) => {
                decision.outcome = "unclassified";
                decision.code = Some(error.code());
            }
        }
        if matches!(decision.outcome, "routine" | "case" | "would_be_case") {
            decision.seen = Some(crate::baseline::Seen {
                record: decision.record,
                at: crate::baseline::counted_at(decision.observed_ms, decision.stored_s),
                keys,
                routine: decision.routine,
                case: decision.outcome != "routine",
            });
        }
        (decision, would_be)
    }

    /// Write a batch's decisions and the position after it in one transaction. On failure the
    /// batch is kept and tried first by the next poll.
    fn commit(&mut self, batch: Batch, now: Timestamp) -> Result<()> {
        match self.write(&batch) {
            Ok(()) => {
                self.position = batch.position;
                self.code_keys.extend(batch.counts.keys().filter(|k| k.starts_with("decide_code_")).cloned());
                // Only now may the engine's snapshot catch up with what it has seen.
                self.detect.save_if_due(&self.classifier.rules, now.as_f64() as u64);
                Ok(())
            }
            Err(error) => {
                self.hold = Some("decisions_unsaved");
                self.unsaved = Some(batch);
                Err(error)
            }
        }
    }

    fn write(&mut self, batch: &Batch) -> Result<()> {
        let tx = self.db.immediate()?;
        crate::day_counts::decisions_begin(&tx, batch.decided)?;
        let mut admission_facts = batch.admission_facts.clone();
        for d in &batch.decisions {
            let snapshot = if d.admission == Some("pending") {
                Some(admission_facts.remove(&d.record).ok_or(Error::new("agent_admission_snapshot_missing"))?)
            } else {
                None
            };
            // A record that already has a decision keeps it (the engine's result for it is
            // ignored); the primary key would refuse a second one anyway.
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO agent_decisions(record,device,asset,mapped,event_id,observed_ms,decided,mode,outcome,\
                 code,rule_id,rule_level,routine,late,admission,body,ahead,forced,named_by,native_code,native_level,pending_named,pending_digest,\
                 pending_facts,pending_shape,pending_authenticated) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26)",
                params![
                    d.record,
                    d.device,
                    d.asset,
                    d.mapped,
                    d.event_id,
                    d.observed_ms,
                    batch.decided,
                    self.mode.code(),
                    d.outcome,
                    d.code,
                    d.rule.map(|r| i64::from(r.0)),
                    d.rule.map(|r| i64::from(r.1)),
                    d.routine,
                    d.late,
                    d.admission,
                    d.body,
                    d.ahead,
                    d.forced,
                    d.named_by,
                    d.native.map(|n| n.0),
                    d.native.map(|n| i64::from(n.1)),
                    d.body.as_ref().map(|_| d.record),
                    d.body.as_ref().map(|_| d.digest.as_str()),
                    snapshot.map(|s| s.facts.to_text()),
                    snapshot.and_then(|s| s.shape),
                    snapshot.map(|s| s.authenticated),
                ],
            )?;
            if snapshot.is_some()
                && inserted == 0
                && !tx.query_row("SELECT EXISTS(SELECT 1 FROM agent_decisions WHERE record=?1)", [d.record], |r| {
                    r.get::<_, bool>(0)
                })?
            {
                return Err(Error::new("agent_admission_snapshot_not_written"));
            }
            if inserted == 1 {
                let native = d.named_by == Some("native");
                let level = crate::agent_native::case_level(d.named_by, d.rule.map(|r| r.1), d.native.map(|n| n.1));
                crate::day_counts::decision_written(
                    &tx,
                    batch.decided,
                    &crate::day_counts::DecisionCount {
                        record: d.record,
                        device: &d.device,
                        outcome: d.outcome,
                        rule: if native { d.native.map(|n| n.0.to_owned()) } else { d.rule.map(|r| r.0.to_string()) },
                        level: level.map(i64::from),
                        expected: matches!(d.announcement, Some(crate::announce::Marker::Announced(_))),
                        unreadable: d.native.is_some_and(|n| n.0 == spud_detect::UNREADABLE_LINE_CODE),
                    },
                )?;
                if d.code == Some(DEVICE_RENUMBERED) {
                    crate::day_counts::decision_noted(&tx, batch.decided, &d.device, DEVICE_RENUMBERED)?;
                }
            }
        }
        tx.execute(
            "INSERT INTO agent_decide_state(id,position,clock,sessions,updated) VALUES(1,?1,?2,?3,?4) \
             ON CONFLICT(id) DO UPDATE SET position=excluded.position,clock=excluded.clock,\
             sessions=excluded.sessions,updated=excluded.updated",
            params![
                batch.position,
                i64::try_from(batch.clock).map_err(|_| Error::new("agent_store_range"))?,
                batch.sessions,
                batch.decided
            ],
        )?;
        for (name, n) in &batch.counts {
            add(&tx, name, *n)?;
        }
        let day = (batch.decided.max(0.0) as i64).div_euclid(86_400);
        for (binding, n) in &batch.routine {
            tx.execute(
                "INSERT INTO agent_routine_days(day,binding,count) VALUES(?1,?2,?3) \
                 ON CONFLICT(day,binding) DO UPDATE SET count=count+excluded.count",
                params![day, binding, i64::try_from(*n).map_err(|_| Error::new("agent_store_range"))?],
            )?;
        }
        tx.execute("DELETE FROM agent_routine_days WHERE day<?1", [day.saturating_sub(ROUTINE_KEEP_DAYS)])?;
        for d in &batch.decisions {
            if let Some(binding) = &d.binding {
                tx.execute(
                    "INSERT INTO agent_binding_days(day,binding,kind,count) VALUES(?1,?2,?3,1) \
                     ON CONFLICT(day,binding) DO UPDATE SET count=count+1",
                    params![day, binding.id, binding.kind.as_str()],
                )?;
            }
            if let Some(marker) = &d.announcement {
                let marked = tx.execute(
                    "INSERT OR IGNORE INTO agent_announced(record,marker,reason,day,mismatch,hash_status,completes) \
                     VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        d.record,
                        marker.code(),
                        marker.reason(),
                        day,
                        marker.mismatch(),
                        d.announcement_hash_status,
                        d.announcement_completes
                    ],
                )?;
                if let (1, crate::announce::Marker::Announced(_), Some(removal)) =
                    (marked, marker, d.announcement_completes)
                {
                    crate::day_counts::removal_completed(&tx, removal)?;
                }
            }
            if let Some((path, sha256)) = &d.removal {
                tx.execute(
                    "INSERT OR IGNORE INTO agent_announced_removals(record,asset,path,observed_ms,sha256,day) \
                     VALUES(?1,?2,?3,?4,?5,?6)",
                    params![d.record, d.asset, path, d.observed_ms, sha256, day],
                )?;
            }
        }
        batch.fold.apply(&tx, day, &mut admission_facts)?;
        if !admission_facts.is_empty() {
            return Err(Error::new("agent_admission_snapshot_orphan"));
        }
        let seen: Vec<crate::baseline::Seen> = batch.decisions.iter().filter_map(|d| d.seen.clone()).collect();
        crate::baseline::count(&tx, &seen, false)?;
        tx.execute("DELETE FROM agent_binding_days WHERE day<?1", [day.saturating_sub(ROUTINE_KEEP_DAYS)])?;
        tx.execute("DELETE FROM agent_announced WHERE day<?1", [day.saturating_sub(ROUTINE_KEEP_DAYS)])?;
        tx.execute("DELETE FROM agent_announced_removals WHERE day<?1", [day.saturating_sub(ROUTINE_KEEP_DAYS)])?;
        crate::day_counts::decisions_end(&tx, batch.counts.get("decide_records").copied().unwrap_or(0), batch.decided)?;
        agent_feed::crash_here(CrashPoint::DecideBeforeCommit)?;
        tx.commit()?;
        Ok(())
    }

    /// Load and scope one attempt, including before and after the hot commit on either lane.
    fn admit_case(&self, manager: &mut Manager, opener: i64, now: Timestamp) -> Result<PendingAttempt> {
        let clear = |manager: &Manager| -> Result<usize> {
            let conn = manager.queue.0.db().conn();
            conn.execute("DELETE FROM temp.agent_admitting", []).map_err(|_| Error::new(HANDOFF_STORE))
        };
        clear(manager)?;
        let conn = self.db.conn();
        let (body, named, raw, snapshot): (Option<Vec<u8>>, Option<i64>, Option<String>, PendingSnapshot) = conn
            .query_row(
                "SELECT body,pending_named,pending_digest,pending_facts,pending_shape,pending_authenticated
                 FROM agent_decisions WHERE record=?1 AND admission='pending'",
                [opener],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, PendingSnapshot::read(r, 3)?)),
            )?;
        let snapshot = match snapshot {
            PendingSnapshot::Stored(snapshot) => Some(snapshot),
            PendingSnapshot::Legacy => None,
            PendingSnapshot::Invalid => return Ok(PendingAttempt::Replay(Err(Error::new(SNAPSHOT_INTEGRITY)))),
        };
        let parsed = body.ok_or(Error::new("agent_case_body_missing")).and_then(|b| {
            spud_proto::strict::parse(&b, &spud_proto::strict::Limits::EVENT).map_err(|e| Error::new(e.code()))
        });
        let value = match parsed {
            Ok(value) => value,
            Err(error) => return Ok(PendingAttempt::InvalidBody(error)),
        };
        let (facts, shape, authenticated) = match snapshot {
            Some(snapshot) => (Some(snapshot.facts), snapshot.shape, snapshot.authenticated),
            None => {
                let record = verified_pending_record(conn, named, raw.as_deref())?;
                let facts = legacy_record_facts(conn, opener, named, &value, record.as_ref())?;
                let shape = match named {
                    Some(named) => crate::baseline::shape_of(conn, named)?,
                    None => None,
                };
                // Legacy rows, including rows with all three snapshot columns cleared,
                // have no decision-time authentication to preserve.
                (facts, shape, false)
            }
        };
        let digest = spud_proto::digest::digest_value(&value);
        let parts = crate::closing::record_parts(&value);
        let parts = crate::closing::NOVEL_PARTS.map(|kind| parts.iter().find(|(k, _)| *k == kind).map(|(_, n)| *n));
        let parts = serde_json::to_string(&parts).map_err(|_| Error::new(HANDOFF_STORE))?;
        let details = crate::closing::playbooks_on(manager.closing_slot())?
            .then(|| crate::playbook::Details::from_record(&value).to_text());
        agent_feed::crash_here(CrashPoint::DecideBeforeAdmit)?;
        manager.queue.0.db().conn().execute(
            "INSERT INTO temp.agent_admitting(singleton,case_digest,named,record_digest,facts,shape,authenticated,parts,details)
             VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8)",
            params![digest.as_str(), named, raw, facts.map(crate::closing::RecordFacts::to_text), shape, authenticated, parts, details],
        ).map_err(|_| Error::new(HANDOFF_STORE))?;
        // The admission hook only stages a would-block for the Stage A3 drill
        // (`[actions.block_drill]`); it is signed only once this admission has committed.
        crate::actions::discard_drill(manager.actions_slot());
        let result = pipeline::admit_from(manager, self.collector, Some(INPUT_NAME), value, now);
        if result.is_ok() {
            crate::actions::flush_drill(manager.actions_slot());
        } else {
            // Rolled back, or not acknowledged: nothing staged by it is signed (fail closed).
            crate::actions::discard_drill(manager.actions_slot());
        }
        if clear(manager)? != 1 {
            return Err(Error::new(HANDOFF_STORE));
        }
        if result.is_ok() {
            agent_feed::crash_here(CrashPoint::DecideAfterAdmit)?;
        }
        Ok(PendingAttempt::Replay(result))
    }

    /// Admit pending cases in decision order. False while one of them is still waiting, so the
    /// step holds its place.
    fn admit_pending(&mut self, manager: &mut Manager, now: Timestamp) -> Result<bool> {
        self.waiting_for_room = false;
        let pending: Vec<i64> = {
            let mut statement = self
                .db
                .conn()
                .prepare("SELECT record FROM agent_decisions WHERE admission='pending' ORDER BY record LIMIT ?1")?;
            let rows = statement.query_map([ADMIT_PER_POLL as i64], |r| r.get(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for record in pending {
            let code = match self.admit_case(manager, record, now)? {
                PendingAttempt::InvalidBody(error) => {
                    self.mark(record, "refused", Some(error.code()))?;
                    continue;
                }
                PendingAttempt::Replay(Ok(ack)) => {
                    self.unclear_since = None;
                    self.mark(record, if ack.accepted > 0 { "admitted" } else { "duplicate" }, None)?;
                    continue;
                }
                PendingAttempt::Replay(Err(error)) => error.code(),
            };
            let kind = match code {
                "feed_pending_limit" | "feed_window_limit" | "feed_urgent_window_limit" => Refusal::Full,
                SNAPSHOT_INTEGRITY | HANDOFF_STORE | "manager_store_failure" | "sqlite_error" => Refusal::Wait,
                other => refusal(other),
            };
            let since = *self.unclear_since.get_or_insert(now.as_f64());
            let kind = match kind {
                Refusal::Unclear if now.as_f64() - since >= UNCLEAR_HOLD_SECONDS => Refusal::Record,
                kind => kind,
            };
            if matches!(kind, Refusal::Record) {
                self.unclear_since = None;
                self.mark(record, "refused", Some(code))?;
                self.last_error = Some(code);
                continue;
            }
            if !matches!(kind, Refusal::Unclear) {
                self.unclear_since = None;
            }
            let rank = self.pending_rank(record);
            self.wait_rank = self.wait_rank.max(rank);
            // No room for an ordinary case: the high and critical cases behind it may still use
            // the share the queue holds back for them, as on every other input.
            if matches!(kind, Refusal::Full) && rank.is_none_or(|r| r < 2) {
                self.admit_urgent_ahead(manager, record, now)?;
            }
            self.waiting_for_room = matches!(kind, Refusal::Full);
            self.hold = Some(code);
            return Ok(false);
        }
        Ok(true)
    }

    /// Admit the pending high and critical cases after `waiting` (the ordinary case that has no
    /// room) into the room the queue holds back for them, in order, until one is refused. They are
    /// read from the store (at most [`ADMIT_PER_POLL`]), however many ordinary ones wait before
    /// them.
    fn admit_urgent_ahead(&mut self, manager: &mut Manager, waiting: i64, now: Timestamp) -> Result<()> {
        let pending: Vec<i64> = {
            let mut statement = self.db.conn().prepare(&format!(
                "SELECT record FROM agent_decisions WHERE admission='pending' AND record>?1 AND ({})>=?2
                 ORDER BY record LIMIT ?3",
                crate::agent_native::level_sql("")
            ))?;
            let rows = statement
                .query_map(params![waiting, crate::day_counts::HIGH_LEVEL, ADMIT_PER_POLL as i64], |r| r.get(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for record in pending {
            if self.pending_rank(record).is_none_or(|r| r < 2) {
                continue;
            }
            match self.admit_case(manager, record, now)? {
                PendingAttempt::Replay(Ok(ack)) => {
                    self.mark(record, if ack.accepted > 0 { "admitted" } else { "duplicate" }, None)?;
                    self.urgent_ahead = self.urgent_ahead.saturating_add(1);
                }
                PendingAttempt::Replay(Err(error)) => {
                    self.last_error = Some(error.code());
                    break;
                }
                PendingAttempt::InvalidBody(_) => {
                    self.last_error = Some("invalid_event");
                    break;
                }
            }
        }
        Ok(())
    }

    /// The rank of a decided case by its decision row's level (the native finding's when it named
    /// the case): 3 critical, 2 high, 1 medium, 0 low, as [`crate::live::record_rank`].
    fn pending_rank(&self, record: i64) -> Option<u8> {
        let conn = self.db.conn();
        let level: Option<i64> = conn
            .query_row(
                &format!("SELECT {} FROM agent_decisions WHERE record=?1", crate::agent_native::level_sql("")),
                [record],
                |r| r.get(0),
            )
            .or_else(|_| {
                conn.query_row("SELECT rule_level FROM agent_decisions WHERE record=?1", [record], |r| r.get(0))
            })
            .ok()
            .flatten();
        level.map(|l| match l {
            13.. => 3,
            10..=12 => 2,
            5..=9 => 1,
            _ => 0,
        })
    }

    /// Decided cases waiting to be admitted.
    fn pending_count(&self) -> Result<i64> {
        Ok(self
            .db
            .conn()
            .query_row("SELECT count(*) FROM agent_decisions WHERE admission='pending'", [], |r| r.get(0))?)
    }

    /// The `input_waiting` entry of this input, as every other input gives it.
    pub(crate) fn waiting(&self, now: f64) -> serde_json::Value {
        let mut waiting = serde_json::json!({
            "waiting": self.wait_since.is_some(),
            "since": self.wait_since,
            "seconds": self.wait_since.map(|s| (now - s).max(0.0).floor() as u64),
            "highest_level": self.wait_since.map(|_| crate::live::rank_words(self.wait_rank)),
            "urgent_ahead_admitted": self.urgent_ahead,
            // Deciding goes on while ordinary cases wait for room, below this threshold.
            "decides_while_waiting_up_to": self.waiting_cases_max,
            "polls_decided_while_waiting": self.decided_while_waiting,
        });
        if let (Some(room), Some(object)) = (&self.waiting_evidence_room, waiting.as_object_mut()) {
            object.insert("polls_stopped_for_evidence_room".into(), room.stopped_polls.into());
        }
        waiting
    }

    fn mark(&mut self, record: i64, admission: &'static str, code: Option<&'static str>) -> Result<()> {
        // (Also used for cases admitted ahead of a waiting one.)
        let tx = self.db.immediate()?;
        let changed = tx.execute(
            "UPDATE agent_decisions SET admission=?2, code=coalesce(code,?3), pending_named=NULL, pending_digest=NULL, \
             pending_facts=NULL, pending_shape=NULL, pending_authenticated=NULL, \
             body=CASE WHEN ?2='refused' THEN body ELSE NULL END WHERE record=?1 AND admission='pending'",
            params![record, admission, code],
        )?;
        if changed != 1 {
            return Err(Error::new("agent_decision_missing"));
        }
        let counter = match admission {
            "admitted" => "decide_admitted",
            "duplicate" => "decide_admission_duplicates",
            _ => "decide_admission_refused",
        };
        add(&tx, counter, 1)?;
        tx.commit()?;
        Ok(())
    }

    /// Upkeep between polls: save the engine's state if it is due and nothing is uncommitted.
    pub(crate) fn upkeep(&mut self, now: Timestamp) {
        if self.unsaved.is_none() {
            self.detect.save_if_due(&self.classifier.rules, now.as_f64() as u64);
        }
    }

    /// Clean shutdown: every open episode is made as it is (so an older build started next finds
    /// no case still gathering), then the engine's state is saved, unless decisions are uncommitted.
    pub(crate) fn close(&mut self, manager: &mut Manager, now: Timestamp) {
        if self.unsaved.is_none()
            && let Some(folder) = &mut self.folder
            && folder.open_len() > 0
        {
            let mut made = Vec::new();
            folder.close_all(&mut made);
            let fold = folder.drain();
            let conn = self.db.conn();
            let would_be: Vec<crate::closing::WouldBe> = made
                .into_iter()
                .map(|m| crate::closing::WouldBe {
                    authenticated: record_authenticated(conn, m.named),
                    record: m.record,
                    facts: m.facts,
                    case: m.on,
                    record_id: Some(m.case),
                    named: Some(m.named),
                    shape: named_shape(conn, &[], m.named),
                })
                .collect();
            let batch = Batch {
                decisions: Vec::new(),
                admission_facts: BTreeMap::new(),
                position: self.position,
                clock: self.clock,
                sessions: spud_proto::canonical::to_vec(&self.classifier.session_state()),
                counts: BTreeMap::new(),
                routine: BTreeMap::new(),
                decided: now.as_f64(),
                fold,
            };
            if let Err(error) = self.finish_batch(manager, batch, would_be, &[], now) {
                self.last_error = Some(error.code());
            }
        }
        if self.unsaved.is_none() {
            self.detect.flush(&self.classifier.rules, now.as_f64() as u64);
        }
    }

    /// Switch between `shadow` and `on` (Wave 30B: from the console, under an admin unlock, where
    /// `[console_changes] allow_mode_switches` is on). `off` is never taken here: this step exists
    /// only when the site file has it in shadow or on. The switch holds from the next poll on; a
    /// case decided under `on` and admitted after a switch to `shadow` queues no notification
    /// (item 5 above).
    pub(crate) fn set_mode(&mut self, mode: CasesMode) {
        if mode != CasesMode::Off {
            self.mode = mode;
        }
    }

    /// `shadow` or `on`, as in force now.
    pub(crate) fn mode(&self) -> CasesMode {
        self.mode
    }

    /// The `agent_cases` object of the health record. Never fails: a store that cannot be read
    /// now is said so in `health_error`.
    pub(crate) fn health(&self, now: Timestamp) -> serde_json::Value {
        match self.health_inner(now) {
            Ok(value) => value,
            Err(error) => serde_json::json!({"mode": self.mode.code(), "health_error": error.code(),
                "position": self.position, "last_error": self.last_error}),
        }
    }

    fn health_inner(&self, now: Timestamp) -> Result<serde_json::Value> {
        let conn = self.db.conn();
        let through: i64 = conn.query_row("SELECT coalesce(max(id),0) FROM agent_records", [], |r| r.get(0))?;
        let counters: BTreeMap<String, u64> = {
            let mut statement = conn
                .prepare("SELECT name,value FROM agent_counters WHERE name GLOB 'decide_*' ORDER BY name LIMIT 128")?;
            let rows = statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            rows.map(|row| row.map(|(k, v)| (k, u64::try_from(v).unwrap_or(0))))
                .collect::<std::result::Result<_, _>>()?
        };
        let get = |name: &str| counters.get(name).copied().unwrap_or(0);
        let mut snapshots = 0;
        let mut legacy = 0;
        let mut integrity_holds = 0;
        {
            let mut statement = conn.prepare(
                "SELECT pending_facts,pending_shape,pending_authenticated FROM agent_decisions WHERE admission='pending'",
            )?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                match PendingSnapshot::read(row, 0)? {
                    PendingSnapshot::Stored(_) => snapshots += 1,
                    PendingSnapshot::Legacy => legacy += 1,
                    PendingSnapshot::Invalid => integrity_holds += 1,
                }
            }
        }
        let pending = snapshots + legacy + integrity_holds;
        let devices: Vec<String> = {
            let mut statement = conn.prepare("SELECT device FROM agent_devices ORDER BY device LIMIT 65")?;
            let rows = statement.query_map([], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let unmapped = devices.iter().filter(|d| !self.devices.contains_key(*d)).count();
        // Records released ahead of a held one already have their decision.
        let beyond: i64 =
            conn.query_row("SELECT count(*) FROM agent_decisions WHERE record>?1", [self.position], |r| r.get(0))?;
        let today = now.as_secs_floor().div_euclid(86_400);
        let routine_today: serde_json::Map<String, serde_json::Value> = {
            let mut statement =
                conn.prepare("SELECT binding,count FROM agent_routine_days WHERE day=?1 ORDER BY binding LIMIT 16")?;
            let rows = statement.query_map([today], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            rows.map(|row| row.map(|(k, v)| (k, v.into()))).collect::<std::result::Result<_, _>>()?
        };
        let matched: BTreeSet<String> = {
            let mut statement = conn.prepare("SELECT DISTINCT binding FROM agent_binding_days WHERE day>?1")?;
            let rows = statement.query_map([today.saturating_sub(BINDING_QUIET_DAYS)], |r| r.get::<_, String>(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let unmatched = self.bindings.iter().filter(|b| !matched.contains(&b.binding.id)).count();
        let engine = self.classifier.rules.event_time_counters().unwrap_or_default();
        let outcomes: serde_json::Map<String, serde_json::Value> =
            OUTCOMES.iter().map(|o| ((*o).to_owned(), get(&format!("decide_{o}")).into())).collect();
        let codes: serde_json::Map<String, serde_json::Value> = counters
            .iter()
            .filter_map(|(k, v)| k.strip_prefix("decide_code_").map(|k| (k.to_owned(), (*v).into())))
            .collect();
        let mut baseline = crate::baseline::health(conn)?;
        if let Some(map) = baseline.as_object_mut() {
            map.insert("fill_error".into(), self.fill_error.into());
        }
        // The engine counts on event time, which trails the manager's clock by up to the reorder
        // window: a loss is said for that much longer rather than ending early.
        let engine_now = u64::try_from(now.as_secs_floor()).unwrap_or(0).saturating_sub(self.window);
        let key_losses = crate::detect_state::key_losses(&self.classifier.rules, engine_now);
        let mut out = serde_json::json!({
            "mode": self.mode.code(),
            "position": self.position,
            "stored_through": through,
            "undecided": through.saturating_sub(self.position).saturating_sub(beyond).max(0),
            "decided": get("decide_records"),
            "outcomes": outcomes,
            "evidence_only_codes": codes,
            // File-watch records whose device number alone changed, decided as evidence only
            // ([`DEVICE_RENUMBERED`]), since the store began.
            "device_renumbered": get("decide_device_renumbered"),
            "unmapped_devices": unmapped,
            "unmapped_records": get("decide_unmapped_records"),
            "late_records": get("decide_late_records"),
            "ahead_records": get("decide_ahead_records"),
            "forced_records": get("decide_forced_records"),
            "event_time": {
                "reorder_seconds": self.window,
                "held": self.held.len(),
                "read_through": self.read_through,
                "decided_beyond_position": beyond,
                "late_events": engine.late_events,
                "forced_releases": engine.forced_releases,
                // Since this process started (the engine does not save these two): released
                // early because a buffer was full, harmless by itself; and judged without its
                // place in the order because of such a release, the one to watch.
                "released_early": engine.released_early,
                "order_lost": engine.order_lost,
                "burst_hold_seconds": self.classifier.rules.burst_hold().unwrap_or(0),
                // Each source of a machine has its own clock. Since this process started: late
                // records by source; records let go after waiting one more window for an older
                // record of another source of their machine. Now: the source furthest behind
                // the newest source of its own machine (a reader catching up, or stuck), and
                // the longest counting window of the rule set, beyond which two sources of a
                // machine never wait for each other.
                "late_by_stream": spud_detect::STREAM_NAMES.iter().zip(engine.late_by_stream).map(|(n, c)| ((*n).to_owned(), serde_json::json!(c))).collect::<serde_json::Map<String, serde_json::Value>>(),
                "merge_expired": engine.merge_expired,
                "stream_lag": self.classifier.rules.stream_lag().map(|l| serde_json::json!({"asset": l.asset, "stream": l.stream, "behind_seconds": l.behind})),
                "counting_span_seconds": self.classifier.rules.counting_span_seconds(),
                "asset_evictions": engine.asset_evictions,
                "ahead_events": engine.ahead_events,
                "ignored_results": get("decide_ignored_results"),
                "engine_errors": get("decide_engine_errors"),
            },
            "native": {
                "findings": get("decide_native_findings"),
                "named": get("decide_named_by_native"),
                "errors": get("decide_native_errors"),
                "unreadable_lines": get("decide_unreadable_findings"),
            },
            "routine_bindings_today": routine_today,
            "routine_bindings": {"count": self.bindings.len(), "unmatched_7_days": unmatched},
            "announcements": {
                "live": self.notes.live(now.as_secs_floor()),
                "announced": get("decide_announced"),
                "mismatch": get("decide_announcement_mismatch"),
                // Announced replacements that complete an earlier removal. The removal stays a
                // `removed` mismatch (its decision is never rewritten) and is counted in
                // `mismatch`; `mismatch_not_completed` leaves those out.
                "removal_completed": get("decide_announced_completes_removal"),
                "mismatch_not_completed":
                    get("decide_announcement_mismatch").saturating_sub(get("decide_announced_completes_removal")),
                "mismatch_by_reason": crate::announce::MISMATCH_CODES
                    .iter()
                    .map(|c| ((*c).to_owned(), get(&format!("decide_announcement_mismatch_{c}")).into()))
                    .collect::<serde_json::Map<String, serde_json::Value>>(),
                "note_error": self.notes.last_error,
            },
            // What is normal on each machine (evidence version 2's `baseline_context`): the
            // count tables' sizes, rows past their bounds and the one-time fill.
            "baseline": baseline,
            "admission": {"pending": pending, "pending_snapshots": snapshots, "pending_legacy": legacy,
                          "integrity_holds": integrity_holds, "admitted": get("decide_admitted"),
                          "duplicates": get("decide_admission_duplicates"), "refused": get("decide_admission_refused")},
            "holding": self.hold.is_some() || self.unsaved.is_some(),
            "hold_reason": self.hold,
            "holds_since_start": self.holds,
            "last_error": self.last_error,
            "session_state": self.sessions_loaded,
            "clock": self.clock,
            "detection_state": self.detect.report(),
            "fold": match &self.folder {
                Some(folder) => folder.health(conn, today)?,
                None => serde_json::json!({"enabled": false}),
            },
        });
        if let Some(map) = out.as_object_mut() {
            map.insert("history_key_losses".into(), key_losses);
            // Detection the owner turned on (`[detection]`); absent with every flag off.
            if let Some(opt_in) = &self.opt_in {
                let mut opt_health = opt_in.health();
                if (opt_in.chains_enabled()
                    || self.flow_chains_admitted > 0
                    || self.flow_chains_refused > 0
                    || !self.pending_flow_chains.is_empty()
                    || self.flow_chains_dropped > 0)
                    && let Some(obj) = opt_health.as_object_mut()
                {
                    obj.insert("flow_chains_admitted".into(), self.flow_chains_admitted.into());
                    obj.insert("flow_chains_duplicates".into(), self.flow_chains_duplicates.into());
                    obj.insert("flow_chains_refused".into(), self.flow_chains_refused.into());
                    obj.insert("flow_chains_pending".into(), (self.pending_flow_chains.len() as u64).into());
                    obj.insert("flow_chains_dropped".into(), self.flow_chains_dropped.into());
                    obj.insert("last_flow_chain_error".into(), self.last_flow_chain_error.into());
                }
                map.insert("opt_in_detection".into(), opt_health);
            }
        }
        // High and critical would-be cases of today by machine and rule (added 2026-11-28): the
        // working store lists each real case, never a would-be case.
        let mut high = crate::day_counts::high_today(conn, today, |device| machine_label(&self.devices, device))?;
        // Beside the groups (decisions R6 and Z2 of 2026-11-28; the groups' own shape is unchanged):
        // each group's machine, rule and mark (the members ever added to it today, and the epoch);
        // the look about it is added from the hot queue ([`crate::row_looks::annotate`]).
        let marks = crate::row_looks::group_marks(conn, today, |device| machine_label(&self.devices, device))?;
        crate::row_looks::add_group_looks(&mut high, &marks);
        if let Some(map) = out.as_object_mut() {
            map.insert("high_today".into(), high);
        }
        // Today's marks apart (added 2026-11-28; `announced`, `mismatch` and `mismatch_by_reason`
        // above are since the store began): nothing explains it (`unresolved`), the sensor sent
        // no content to compare (`not_comparable`), a removal the announced change explains
        // (`removals_completed`: completed by an announced replacement, or a temporary file of
        // one). The three add up to today's mismatch marks. Counted as the daily brief counts.
        let key = (today, get("decide_announced"), get("decide_announcement_mismatch"));
        if let Some(object) = out.get_mut("announcements").and_then(serde_json::Value::as_object_mut) {
            let mut cache = self.announcement_day.lock().map_err(|_| Error::new("agent_health_lock"))?;
            if cache.as_ref().is_none_or(|c| c.key != key) {
                let day = crate::daily_brief::announcement_day(conn, today)?;
                let mut listed = Vec::new();
                for mark in crate::daily_brief::unresolved_marks(conn, today, MAX_UNRESOLVED_LISTED)? {
                    let machine = machine_label(&self.devices, &mark.device);
                    listed.push((machine, listed_path(conn, mark.record)?, mark.code, mark.decided, mark.record));
                }
                *cache = Some(AnnouncementCache { key, day, listed });
            }
            if let Some(c) = cache.as_ref() {
                let ago = |at: f64| if at.is_finite() { (now.as_f64() - at).max(0.0) as u64 } else { 0 };
                object.insert("unresolved".into(), c.day.unresolved().into());
                object.insert("not_comparable".into(), c.day.not_comparable().into());
                object.insert("removals_completed".into(), c.day.completed.saturating_add(c.day.temporary).into());
                object.insert(
                    "unresolved_list".into(),
                    c.listed.iter().map(|(m, p, code, at, _)| serde_json::json!([m, p, code, ago(*at)])).collect(),
                );
                // Beside the list (decisions R6 and Z2; the list's own shape is unchanged): each
                // change's machine, path, record and mark (its record); its look added from the hot
                // queue ([`crate::row_looks::annotate`]).
                object.insert(
                    "unresolved_looks".into(),
                    c.listed
                        .iter()
                        .map(|(m, p, _, _, record)| crate::row_looks::change_entry(m, p.as_deref(), *record))
                        .collect(),
                );
            }
        }
        Ok(out)
    }
}

/// Checks the decisions in a copy of the evidence store (backup verify): one decision for every
/// stored record up to the position (records beyond it may already be decided when the engine
/// released them before an older held one), each naming its record's device, the decision
/// counter matching, and every pending case still holding its record.
pub(crate) fn check_copy(conn: &Connection) -> Result<()> {
    let present: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('agent_decisions','agent_decide_state')",
        [],
        |r| r.get(0),
    )?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if present == 0 && version < agent_feed::DECISIONS_VERSION {
        return Ok(());
    }
    if present != 2 {
        return Err(Error::new("backup_inconsistent"));
    }
    let states: i64 = conn.query_row("SELECT count(*) FROM agent_decide_state", [], |r| r.get(0))?;
    let position: i64 =
        conn.query_row("SELECT coalesce((SELECT position FROM agent_decide_state WHERE id=1),0)", [], |r| r.get(0))?;
    let covered: i64 = conn.query_row("SELECT count(*) FROM agent_records WHERE id<=?1", [position], |r| r.get(0))?;
    let below: i64 =
        conn.query_row("SELECT count(*) FROM agent_decisions WHERE record<=?1", [position], |r| r.get(0))?;
    let decided: i64 = conn.query_row("SELECT count(*) FROM agent_decisions", [], |r| r.get(0))?;
    // A decision beyond the position is a record the engine released before an older one it
    // still held; it must still be a stored record of the same device.
    let matched: i64 = conn.query_row(
        "SELECT count(*) FROM agent_decisions d JOIN agent_records r ON r.id=d.record AND r.device=d.device",
        [],
        |r| r.get(0),
    )?;
    // Decisions leave with their records when those are sealed into parts.
    let counted: i64 = conn.query_row(
        "SELECT coalesce((SELECT value FROM agent_counters WHERE name='decide_records'),0) \
         - coalesce((SELECT value FROM agent_counters WHERE name='aged_decisions_removed'),0)",
        [],
        |r| r.get(0),
    )?;
    let hollow: i64 =
        conn.query_row("SELECT count(*) FROM agent_decisions WHERE admission='pending' AND body IS NULL", [], |r| {
            r.get(0)
        })?;
    if states > 1 || covered != below || matched != decided || counted != decided || hollow != 0 {
        return Err(Error::new("backup_inconsistent"));
    }
    Ok(())
}

/// One exported decision. Member names are stable; a new member is a new schema.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionLine {
    pub schema: String,
    /// The stored record's position in the evidence store.
    pub record: i64,
    pub device: String,
    pub asset: String,
    /// The site names this device.
    pub mapped: bool,
    pub event_id: Option<String>,
    /// The agent's observation time (ms since the epoch).
    pub observed_ms: i64,
    /// When the decision was made (seconds since the epoch).
    pub decided_at: f64,
    /// `shadow` or `on` at the time of the decision.
    pub mode: String,
    /// One of [`OUTCOMES`].
    pub outcome: String,
    /// The evidence-only code, the reason a match could not be classified, or an admission refusal.
    pub code: Option<String>,
    pub rule_id: Option<u32>,
    pub rule_level: Option<u8>,
    pub routine: bool,
    /// Too far out of order to be counted: judged for its direct match only.
    pub late: bool,
    /// For cases: `pending`, `admitted`, `duplicate` or `refused`.
    pub admission: Option<String>,
    /// Observed after the manager's clock (judged at the manager's clock). Version 2.
    #[serde(default)]
    pub ahead: bool,
    /// Released early by a reorder-buffer bound. Version 2.
    #[serde(default)]
    pub forced: bool,
    /// `typed` or `native`: which opinion named the outcome. Version 2.
    #[serde(default)]
    pub named_by: Option<String>,
    /// The native rule pack's finding beside the decision (its stable code). Version 2.
    #[serde(default)]
    pub native_code: Option<String>,
    /// That finding's level on the 0 to 15 scale (low 3, medium 5, high 10, critical 13).
    #[serde(default)]
    pub native_level: Option<u8>,
    /// A file change against the owner's announcements: `announced` or
    /// `announcement_mismatch`. Version 3.
    #[serde(default)]
    pub announcement: Option<String>,
    /// Why a mismatch is one (`outside_window`, `removed`, `no_content_hash`,
    /// `content_unchanged`, `other_content`; `still_being_written` from version 4). Version 3.
    #[serde(default)]
    pub announcement_mismatch: Option<String>,
    /// The announcement's reason text (for a mismatch, the entry it was held against; empty
    /// for a mismatch an older build recorded). Version 3.
    #[serde(default)]
    pub announcement_reason: Option<String>,
    /// For `no_content_hash`: the agent's own `hash_status` of the new file (for example
    /// `oversize`). Version 3.
    #[serde(default)]
    pub announcement_hash_status: Option<String>,
    /// For an `announced` replacement that completes an earlier removal of the same path: the
    /// removal's record (that decision stays a `removed` mismatch). Version 4; a line without
    /// it is written as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announcement_completes: Option<i64>,
    /// A model's verdict on this record's case or would-be case: disposition, confidence band
    /// and abstention, no text. Version 5; a line without it is written as before. From version
    /// 6 also a version 2 verdict's two answers, as codes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed: Option<crate::review_store::Reviewed>,
    /// The case this record belongs to, named by its first record (`fold = true`). Version 7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fold_case: Option<i64>,
    /// The record's role in that case: `alone`, `opened`, `member`, `repeat`, `late` or
    /// `late_own`. Version 7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fold_role: Option<String>,
    /// The kind of episode: `login`, `sudo`, `files`, `single` or `alone`. Version 7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fold_kind: Option<String>,
    /// For `late_own`: the earlier case it arrived too late for. Version 7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fold_late_of: Option<i64>,
    /// For a sensor's summary record (`record` = `coalesced_summary` in an `audit` record): how
    /// many repeats of one audit event it stands for, besides the full event sent first, as the
    /// sensor counted them. Version 8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_count: Option<u64>,
    /// For a summary record whose full event (its `repeats_event_id`, the same device) is still in
    /// the evidence store and was decided with a rule: that event's record. Version 8, only
    /// beside `repeat_count`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_of_record: Option<i64>,
    /// That event's decision's rule id. Present exactly when `repeat_of_record` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_of_rule: Option<u32>,
    /// That event's decision's rule level, when it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_of_level: Option<u8>,
}

/// The `repeat_count` of a stored record when it is a sensor's summary record of repeated audit
/// events, read strictly: the stored `EventRecord` and its body both say `audit`, `data.record` is
/// `coalesced_summary`, and the count is a whole number no larger than [`MAX_REPEAT_COUNT`].
/// Anything else is `None`.
pub fn summary_repeat_count(bytes: &[u8]) -> Option<u64> {
    summary_facts(bytes).map(|(count, _)| count)
}

/// [`summary_repeat_count`] and the summary's `repeats_event_id` (the event id of the full event
/// sent first), when it is a non-empty string of at most 256 bytes.
pub fn summary_facts(bytes: &[u8]) -> Option<(u64, Option<String>)> {
    let record = agent_feed::decode_record(bytes).ok()?;
    if record.source != "audit" {
        return None;
    }
    let body = record.body.as_object()?;
    if body.get("source").and_then(spud_proto::Value::as_str) != Some("audit") {
        return None;
    }
    let data = body.get("data")?.as_object()?;
    if data.get("record").and_then(spud_proto::Value::as_str) != Some("coalesced_summary") {
        return None;
    }
    let count = data.get("repeat_count")?.as_u64().filter(|n| *n <= MAX_REPEAT_COUNT)?;
    let repeats = data
        .get("repeats_event_id")
        .and_then(spud_proto::Value::as_str)
        .filter(|id| !id.is_empty() && id.len() <= MAX_REPEAT_EVENT_ID)
        .map(str::to_owned);
    Some((count, repeats))
}

/// Read one line [`export_decisions`] wrote.
pub fn parse_decision_line(line: &[u8]) -> Result<DecisionLine> {
    let parsed: DecisionLine = serde_json::from_slice(line).map_err(|_| Error::new("agent_decision_line_invalid"))?;
    validate_decision_line(parsed)
}

/// Apply the export version's field invariants after decoding the line.
pub(crate) fn validate_decision_line(parsed: DecisionLine) -> Result<DecisionLine> {
    let v1 = parsed.schema == DECISION_SCHEMA_V1;
    let v2 = parsed.schema == DECISION_SCHEMA_V2;
    let v2_clean = parsed.announcement.is_none()
        && parsed.announcement_mismatch.is_none()
        && parsed.announcement_reason.is_none()
        && parsed.announcement_hash_status.is_none();
    let v1_clean = v2_clean
        && !parsed.ahead
        && !parsed.forced
        && parsed.named_by.is_none()
        && parsed.native_code.is_none()
        && parsed.native_level.is_none();
    let v8 = parsed.schema == DECISION_SCHEMA_V8;
    let v7 = parsed.schema == DECISION_SCHEMA_V7;
    let v6 = parsed.schema == DECISION_SCHEMA_V6;
    let v5 = parsed.schema == DECISION_SCHEMA_V5 || v6 || v7 || v8;
    let v4 = parsed.schema == DECISION_SCHEMA_V4 || v5;
    let codes: &[&str] = if v4 { &crate::announce::MISMATCH_CODES } else { &crate::announce::MISMATCH_CODES_V3 };
    let v3_ok = match parsed.announcement.as_deref() {
        None => v2_clean && parsed.announcement_completes.is_none(),
        Some("announced") => parsed.announcement_mismatch.is_none() && parsed.announcement_hash_status.is_none(),
        Some("announcement_mismatch") => {
            parsed.announcement_completes.is_none()
                && parsed.announcement_mismatch.as_deref().is_none_or(|c| codes.contains(&c))
        }
        Some(_) => false,
    } && (v4 || parsed.announcement_completes.is_none());
    let schema_ok = ((parsed.schema == DECISION_SCHEMA || v4 || v7) && v3_ok)
        || (v2 && v2_clean && parsed.announcement_completes.is_none())
        || (v1 && v1_clean && parsed.announcement_completes.is_none());
    let reviewed_ok = match &parsed.reviewed {
        // A version 7 line need not carry a verdict; versions 5 and 6 exist only for one.
        None => !v5 || v7 || v8,
        Some(r) => {
            v5 && matches!(parsed.outcome.as_str(), "case" | "would_be_case")
                && crate::review_store::DISPOSITIONS.contains(&r.disposition.as_str())
                && matches!(r.confidence.as_str(), "low" | "medium" | "high")
                && r.answers_valid()
                && (v7 || v8 || r.has_answers() == v6)
        }
    };
    // Version 7 is exactly the line that says where the record was folded, and only a case or a
    // would-be case is folded.
    let fold_ok = match (parsed.fold_case, parsed.fold_role.as_deref(), parsed.fold_kind.as_deref()) {
        (None, None, None) => !v7 && parsed.fold_late_of.is_none(),
        (Some(case), Some(role), Some(kind)) => {
            (v7 || v8)
                && case > 0
                && matches!(parsed.outcome.as_str(), "case" | "would_be_case")
                && crate::fold::ROLES.contains(&role)
                && crate::fold::KINDS.contains(&kind)
                && (role == "late_own") == parsed.fold_late_of.is_some()
        }
        _ => false,
    };
    // Version 8 is exactly the line that carries a summary record's count.
    let repeat_ok = parsed.repeat_count.is_some() == v8 && parsed.repeat_count.is_none_or(|n| n <= MAX_REPEAT_COUNT);
    // The repeated event's rule only beside a count, and its record and rule together.
    let repeat_of_ok = match (parsed.repeat_of_record, parsed.repeat_of_rule) {
        (None, None) => parsed.repeat_of_level.is_none(),
        (Some(record), Some(_)) => v8 && parsed.repeat_count.is_some() && record > 0 && record < parsed.record,
        _ => false,
    };
    let repeat_ok = repeat_ok && repeat_of_ok;
    if !schema_ok || !reviewed_ok || !fold_ok || !repeat_ok || !OUTCOMES.contains(&parsed.outcome.as_str()) {
        return Err(Error::new("agent_decision_line_invalid"));
    }
    Ok(parsed)
}

/// A live-shadow state directory, named so and marked so, given as a plain absolute path.
pub(crate) fn check_state_path(state: &Path) -> Result<()> {
    if !state.is_absolute() || state.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(Error::new("agent_export_path"));
    }
    if !state.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("shadow-manager-"))
        || !state.join("SHADOW-LIVE").try_exists()?
    {
        return Err(Error::new("shadow_state_name_required"));
    }
    Ok(())
}

/// Open the evidence store of a state directory read-only, creating and locking nothing that the
/// manager did not create: through its side files if it is connected, otherwise immutable.
pub(crate) enum Reader {
    Connected(Db),
    Immutable(Connection),
}

impl std::ops::Deref for Reader {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            Self::Connected(db) => db.conn(),
            Self::Immutable(conn) => conn,
        }
    }
}

pub(crate) fn open_evidence_ro(state: &Path) -> Result<Reader> {
    let file = state.join(agent_feed::EVIDENCE_DB);
    let side = |suffix: &str| {
        let mut name = file.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    let meta = std::fs::symlink_metadata(&file).map_err(|_| Error::new("agent_evidence_missing"))?;
    if !meta.is_file() {
        return Err(Error::new("agent_evidence_missing"));
    }
    let connected = [side("-wal"), side("-shm")].iter().any(|p| std::fs::symlink_metadata(p).is_ok());
    if connected {
        let options = OpenOptions { busy_timeout: std::time::Duration::from_millis(500), ..OpenOptions::read_only() };
        return Ok(Reader::Connected(open_ro(&DbPath::new(&file)?, &options)?));
    }
    let text = file.to_str().ok_or(Error::new("agent_evidence_path"))?;
    let encoded: String = text
        .chars()
        .map(|c| match c {
            '%' => "%25".to_owned(),
            '?' => "%3f".to_owned(),
            '#' => "%23".to_owned(),
            other => other.to_string(),
        })
        .collect();
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
        | rusqlite::OpenFlags::SQLITE_OPEN_URI
        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(format!("file:{encoded}?immutable=1"), flags)?;
    conn.pragma_update(None, "query_only", true)?;
    conn.pragma_update(None, "trusted_schema", false)?;
    Ok(Reader::Immutable(conn))
}

/// How long `spudd agent-decisions` waits in all, for one read step, while the store is busy
/// before it reports `database_busy`: 30 seconds. One read step is opening the store and its
/// first look, one chunk of [`EXPORT_CHUNK`] records, or one verdict lookup in the queue. The
/// manager's own writers give up on each other after 3 seconds (the store's busy timeout) and
/// write in batches bounded per poll, so one write holds the store for well under that; 30
/// seconds outlasts ten of them back to back. Each try keeps the 500 ms busy timeout of
/// [`open_evidence_ro`]; between tries the export sleeps 50 ms, doubling to at most 1 s.
pub const EXPORT_BUSY_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Run `step` again while it fails with `database_busy`, until `wait` has passed since the
/// first try; then return what the last try returned. Any other result is returned at once.
fn while_busy<T>(wait: std::time::Duration, mut step: impl FnMut() -> Result<T>) -> Result<T> {
    let started = std::time::Instant::now();
    let mut pause = std::time::Duration::from_millis(50);
    loop {
        match step() {
            Err(e) if e.code() == "database_busy" && started.elapsed().saturating_add(pause) < wait => {
                std::thread::sleep(pause);
                pause = pause.saturating_mul(2).min(std::time::Duration::from_secs(1));
            }
            other => return other,
        }
    }
}

/// Write every decision about records observed in `[from, to)` (seconds since the epoch) to
/// `out` as JSON lines, in stored order. Read-only: the state is never changed, and anything
/// refused is refused before a line is written. Reads in short transactions of at most
/// [`EXPORT_CHUNK`] records so a running manager is never kept waiting. Returns the lines written.
///
/// A busy store is waited for ([`EXPORT_BUSY_WAIT`] per read step) and the step tried again whole:
/// a chunk is read again in a new transaction, so each chunk is still one consistent view, and its
/// lines are written only once the whole chunk, verdicts included, has been read.
///
/// Only the hot evidence store is read: decisions about records that were sealed into parts
/// ([`crate::agent_age`]) are not listed here; `spudd agent-evidence` prints those with their records.
pub fn export_decisions(state: &Path, from: i64, to: i64, out: &mut dyn Write) -> Result<u64> {
    export_decisions_waiting(state, from, to, out, EXPORT_BUSY_WAIT)
}

/// [`export_decisions`] with its wait for a busy store given (at most [`EXPORT_BUSY_WAIT`]).
pub fn export_decisions_waiting(
    state: &Path,
    from: i64,
    to: i64,
    out: &mut dyn Write,
    wait: std::time::Duration,
) -> Result<u64> {
    check_state_path(state)?;
    if from < 0 || to <= from || to > 253_402_300_799 {
        return Err(Error::new("agent_export_window"));
    }
    let wait = wait.min(EXPORT_BUSY_WAIT);
    let (conn, last, marker_table, marker_columns, completes_column, fold_table, reviews) =
        while_busy(wait, || export_open(state))?;
    let (from_ms, to_ms) = (from.saturating_mul(1000), to.saturating_mul(1000));
    let mut written = 0u64;
    let mut low = 0i64;
    while low < last {
        let high = low.saturating_add(EXPORT_CHUNK);
        let chunk = while_busy(wait, || {
            export_chunk(
                &conn,
                (low, high, from_ms, to_ms),
                (marker_table, marker_columns, completes_column, fold_table),
            )
        })?;
        let mut bytes = Vec::new();
        for (body, mut line) in chunk {
            // Only a line that carries something a version 3 reader cannot read is version 4.
            if line.announcement_completes.is_some()
                || line.announcement_mismatch.as_deref() == Some("still_being_written")
            {
                line.schema = DECISION_SCHEMA_V4.to_owned();
            }
            // Only a line with a model's verdict is version 5.
            if let Some(queue) = &reviews
                && matches!(line.outcome.as_str(), "case" | "would_be_case")
            {
                let digest = body.as_deref().map(|b| spud_proto::digest::sha256_hex(b).as_str().to_owned());
                let found = while_busy(wait, || crate::review_store::reviewed(queue, line.record, digest.as_deref()))?;
                if let Some(found) = found {
                    // Only a line with a version 2 verdict's answers is version 6.
                    line.schema = if found.has_answers() { DECISION_SCHEMA_V6 } else { DECISION_SCHEMA_V5 }.to_owned();
                    line.reviewed = Some(found);
                }
            }
            // Only a line that says where its record was folded is version 7.
            if line.fold_case.is_some() {
                line.schema = DECISION_SCHEMA_V7.to_owned();
            }
            // Only a line that carries a summary record's count is version 8.
            if line.repeat_count.is_some() {
                line.schema = DECISION_SCHEMA_V8.to_owned();
            }
            bytes.extend(serde_json::to_vec(&line).map_err(|_| Error::new("output_encoding"))?);
            bytes.push(b'\n');
            written += 1;
        }
        out.write_all(&bytes)?;
        low = high;
    }
    out.flush()?;
    Ok(written)
}

/// What [`export_open`] finds: the reader, the highest decided record, which optional tables and
/// columns the state has (markers, their newer columns, `completes`, folding), and the queue's
/// verdicts when there are any.
type ExportOpen = (Reader, i64, bool, bool, bool, bool, Option<spud_store::Db>);

/// Open the store for the export and take its first look. Read-only.
fn export_open(state: &Path) -> Result<ExportOpen> {
    let conn = open_evidence_ro(state)?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version < agent_feed::DECISIONS_VERSION {
        return Err(Error::new("agent_decisions_absent"));
    }
    let last: i64 = conn.query_row("SELECT coalesce(max(record),0) FROM agent_decisions", [], |r| r.get(0))?;
    // The marker table and its newer columns may be missing in a state an older build wrote and
    // this build has not opened yet (export is read-only).
    let marker_table: bool = conn.query_row(
        "SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='agent_announced'",
        [],
        |r| r.get(0),
    )?;
    let marker_columns: bool = marker_table
        && conn.query_row(
            "SELECT count(*)=2 FROM pragma_table_info('agent_announced') WHERE name IN ('mismatch','hash_status')",
            [],
            |r| r.get(0),
        )?;
    let completes_column: bool = marker_table
        && conn.query_row(
            "SELECT count(*)=1 FROM pragma_table_info('agent_announced') WHERE name='completes'",
            [],
            |r| r.get(0),
        )?;
    // Where each record was folded, when this build's folding step has run on the state.
    let fold_table: bool = conn.query_row(
        "SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='agent_fold_members'",
        [],
        |r| r.get(0),
    )?;
    // Verdicts a model reviewer kept in the hot queue, when there are any.
    let reviews = crate::review_store::open_reviews(state)?;
    Ok((conn, last, marker_table, marker_columns, completes_column, fold_table, reviews))
}

/// One chunk of decisions, `(low, high]` by record and `[from_ms, to_ms)` by observation, read in
/// one read transaction that is ended whatever happens; `tables` is what [`export_open`] found.
fn export_chunk(
    conn: &Connection,
    (low, high, from_ms, to_ms): (i64, i64, i64, i64),
    (marker_table, marker_columns, completes_column, fold_table): (bool, bool, bool, bool),
) -> Result<Vec<(Option<Vec<u8>>, DecisionLine)>> {
    conn.execute_batch("BEGIN")?;
    let chunk = (|| -> Result<Vec<(Option<Vec<u8>>, DecisionLine)>> {
        let mut statement = conn.prepare(&format!(
            "SELECT d.record,d.device,d.asset,d.mapped,d.event_id,d.observed_ms,d.decided,d.mode,d.outcome,d.code,\
                 d.rule_id,d.rule_level,d.routine,d.late,d.admission,d.ahead,d.forced,d.named_by,d.native_code,\
                 d.native_level,a.marker,{},a.reason,{},{},CASE WHEN d.outcome='case' THEN d.body END,\
                 {},CASE WHEN r.source='audit' AND instr(r.record,CAST('coalesced_summary' AS BLOB))>0 \
                 THEN r.record END FROM agent_decisions d {} {} \
                 LEFT JOIN agent_records r ON r.id=d.record \
                 WHERE d.record>?1 AND d.record<=?2 AND d.observed_ms>=?3 AND d.observed_ms<?4 ORDER BY d.record",
            if marker_columns { "a.mismatch" } else { "NULL" },
            if marker_columns { "a.hash_status" } else { "NULL" },
            if completes_column { "a.completes" } else { "NULL" },
            if fold_table { "f.case_record,f.role,f.kind,f.late_of" } else { "NULL,NULL,NULL,NULL" },
            if marker_table {
                "LEFT JOIN agent_announced a ON a.record=d.record"
            } else {
                "LEFT JOIN (SELECT NULL AS record, NULL AS marker, NULL AS reason) a ON 0"
            },
            if fold_table { "LEFT JOIN agent_fold_members f ON f.record=d.record" } else { "" },
        ))?;
        let rows = statement.query_map(params![low, high, from_ms, to_ms], |r| {
            let body: Option<Vec<u8>> = r.get(25)?;
            let summary: Option<Vec<u8>> = r.get(30)?;
            Ok((
                body,
                DecisionLine {
                    schema: DECISION_SCHEMA.to_owned(),
                    record: r.get(0)?,
                    device: r.get(1)?,
                    asset: r.get(2)?,
                    mapped: r.get(3)?,
                    event_id: r.get(4)?,
                    observed_ms: r.get(5)?,
                    decided_at: r.get(6)?,
                    mode: r.get(7)?,
                    outcome: r.get(8)?,
                    code: r.get(9)?,
                    rule_id: r.get(10)?,
                    rule_level: r.get(11)?,
                    routine: r.get(12)?,
                    late: r.get(13)?,
                    admission: r.get(14)?,
                    ahead: r.get(15)?,
                    forced: r.get(16)?,
                    named_by: r.get(17)?,
                    native_code: r.get(18)?,
                    native_level: r.get(19)?,
                    announcement: r.get(20)?,
                    announcement_mismatch: r.get(21)?,
                    announcement_reason: r.get(22)?,
                    announcement_hash_status: r.get(23)?,
                    announcement_completes: r.get(24)?,
                    reviewed: None,
                    fold_case: r.get(26)?,
                    fold_role: r.get(27)?,
                    fold_kind: r.get(28)?,
                    fold_late_of: r.get(29)?,
                    repeat_count: None,
                    repeat_of_record: None,
                    repeat_of_rule: None,
                    repeat_of_level: None,
                },
                summary.as_deref().and_then(summary_facts),
            ))
        })?;
        let rows = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        // The full event each summary repeats, in the same read transaction: the latest earlier
        // record of the same device with that event id, at most REPEAT_LOOKBACK_RECORDS back.
        let mut repeated = conn.prepare(
            "SELECT record,rule_id,rule_level FROM agent_decisions WHERE record<?1 AND record>=?2 \
             AND device=?3 AND event_id=?4 ORDER BY record DESC LIMIT 1",
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for (body, mut line, summary) in rows {
            if let Some((count, repeats)) = summary {
                line.repeat_count = Some(count);
                if let Some(event_id) = repeats {
                    let found: Option<(i64, Option<u32>, Option<u8>)> = repeated
                        .query_row(
                            params![
                                line.record,
                                line.record.saturating_sub(REPEAT_LOOKBACK_RECORDS),
                                line.device,
                                event_id
                            ],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    // Only an event that was decided with a rule names one.
                    if let Some((record, Some(rule), level)) = found {
                        line.repeat_of_record = Some(record);
                        line.repeat_of_rule = Some(rule);
                        line.repeat_of_level = level;
                    }
                }
            }
            out.push((body, line));
        }
        Ok(out)
    })();
    // End the read now, whatever happened.
    let _ = conn.execute_batch("ROLLBACK");
    chunk
}

/// Schema of one line of `spudd routine-bindings`.
pub const BINDING_LINE_SCHEMA: &str = "spudguard.routine-binding.v1";
/// Longest look-back of `spudd routine-bindings --days`.
pub const MAX_BINDING_DAYS: i64 = ROUTINE_KEEP_DAYS;

/// One line of `spudd routine-bindings`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingLine {
    pub schema: String,
    /// The kind of binding (`session`, `admin_ssh`, `admin_sudo`, `integration`, `audit_host`,
    /// `package`, `service_sudo`).
    pub kind: String,
    /// The binding's identifier (16 hexadecimal characters from its content; no account or address).
    pub binding: String,
    /// The machine it names, when it names one.
    pub agent_id: Option<String>,
    pub host: Option<String>,
    /// False for an identifier that matched in the window but is no longer in the site file
    /// (the binding was changed or removed).
    pub in_site: bool,
    /// Routine matches today (UTC, manager clock).
    pub today: u64,
    /// Routine matches in the last `days` days, today included.
    pub last_days: u64,
    pub days: i64,
}

/// Write every routine binding of `site` with its match counts for today and the last `days`
/// days (1 to [`MAX_BINDING_DAYS`]) as JSON lines, bindings that never matched included, then
/// identifiers that matched but are no longer in the site. Read-only. A state whose agents input
/// never decided anything has no counts: every binding is listed with zeros.
pub fn report_bindings(state: &Path, site: &SiteConfig, days: i64, now: i64, out: &mut dyn Write) -> Result<u64> {
    check_state_path(state)?;
    if !(1..=MAX_BINDING_DAYS).contains(&days) {
        return Err(Error::new("routine_bindings_days"));
    }
    let today = now.max(0).div_euclid(86_400);
    let mut counts: BTreeMap<String, (String, u64, u64)> = BTreeMap::new();
    if state.join(agent_feed::EVIDENCE_DB).try_exists()? {
        let conn = open_evidence_ro(state)?;
        let present: i64 = conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='agent_binding_days'",
            [],
            |r| r.get(0),
        )?;
        if present == 1 {
            let mut statement = conn.prepare(
                "SELECT binding,kind,sum(CASE WHEN day=?1 THEN count ELSE 0 END),sum(count) FROM agent_binding_days \
                 WHERE day>?2 AND day<=?1 GROUP BY binding,kind ORDER BY binding LIMIT 4096",
            )?;
            let rows = statement.query_map(params![today, today - days], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
            })?;
            for row in rows {
                let (binding, kind, now_n, all) = row?;
                counts.insert(binding, (kind, u64::try_from(now_n).unwrap_or(0), u64::try_from(all).unwrap_or(0)));
            }
        }
    }
    let mut lines = Vec::new();
    for entry in spud_ingest::binding_id::list_bindings(site.routine()) {
        let (today_n, all) = counts.remove(&entry.binding.id).map_or((0, 0), |(_, a, b)| (a, b));
        lines.push(BindingLine {
            schema: BINDING_LINE_SCHEMA.to_owned(),
            kind: entry.binding.kind.as_str().to_owned(),
            binding: entry.binding.id,
            agent_id: entry.agent_id,
            host: entry.host,
            in_site: true,
            today: today_n,
            last_days: all,
            days,
        });
    }
    for (binding, (kind, today_n, all)) in counts {
        lines.push(BindingLine {
            schema: BINDING_LINE_SCHEMA.to_owned(),
            kind,
            binding,
            agent_id: None,
            host: None,
            in_site: false,
            today: today_n,
            last_days: all,
            days,
        });
    }
    for line in &lines {
        let mut bytes = serde_json::to_vec(line).map_err(|_| Error::new("output_encoding"))?;
        bytes.push(b'\n');
        out.write_all(&bytes)?;
    }
    out.flush()?;
    Ok(lines.len() as u64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[test]
    fn urgent_handoff_cannot_leak_into_another_case_or_feed() {
        let conn = Connection::open_in_memory().unwrap();
        crate::feeds::initialize(&conn).unwrap();
        let other_conn = Connection::open_in_memory().unwrap();
        crate::feeds::initialize(&other_conn).unwrap();
        let digest = "ab".repeat(32);
        conn.execute(
            "INSERT INTO temp.agent_admitting(singleton,case_digest,named,authenticated,parts)
             VALUES(1,?1,2,1,'[null,null,null,null,null]')",
            [&digest],
        )
        .unwrap();
        let mut event = spud_proto::map_of([
            (INPUT_MEMBER, Value::from(INPUT_NAME)),
            ("source_digest", Value::from(digest.as_str())),
            ("shadow_replay", Value::Bool(true)),
        ]);
        let matched = admitting(&conn, &event).unwrap().unwrap();
        assert_eq!(matched.named, Some(2));
        assert!(matched.authenticated);
        assert!(admitting(&other_conn, &event).unwrap().is_none());
        event.insert("source_digest".into(), "bc".repeat(32).into());
        assert!(admitting(&conn, &event).unwrap().is_none());
        event.insert("source_digest".into(), digest.into());
        event.insert("source_format".into(), "unifi-cef-v1".into());
        assert!(admitting(&conn, &event).unwrap().is_none());
        event.remove("source_format");
        event.remove(INPUT_MEMBER);
        assert!(admitting(&conn, &event).unwrap().is_none());
        event.insert(INPUT_MEMBER.into(), INPUT_NAME.into());
        event.remove("shadow_replay");
        assert!(admitting(&conn, &event).unwrap().is_none());
        event.insert("shadow_replay".into(), true.into());
        conn.execute("DELETE FROM temp.agent_admitting", []).unwrap();
        assert!(admitting(&conn, &event).unwrap().is_none());
    }

    use super::*;

    #[test]
    fn waiting_evidence_room_respects_the_backup_member_limit() {
        let backup_limit = crate::live_backup::MAX_DB_BYTES;
        let evidence_limit = backup_limit + WAITING_EVIDENCE_MARGIN;
        let used = backup_limit - WAITING_EVIDENCE_MARGIN;
        assert!(has_waiting_evidence_room(used, evidence_limit));
        assert!(!has_waiting_evidence_room(used + 1, evidence_limit));
    }

    #[test]
    fn waiting_write_room_requires_both_margins() {
        let evidence_limit = 2 * WAITING_EVIDENCE_MARGIN;
        let used = evidence_limit - WAITING_EVIDENCE_MARGIN;
        let available = WAITING_FILESYSTEM_MARGIN;
        assert!(has_waiting_write_room(used, evidence_limit, available));
        assert!(!has_waiting_write_room(used + 1, evidence_limit, available));
        assert!(!has_waiting_write_room(used, evidence_limit, available - 1));
    }

    #[test]
    fn a_full_disk_is_a_wait_for_room() {
        for code in
            ["store_disk_full", "queue_capacity_no_events_accepted", "feed_urgent_window_limit", "store_capacity"]
        {
            assert!(waits_for_room(code), "{code}");
        }
        for code in ["decisions_unsaved", "database_busy", "invalid_event"] {
            assert!(!waits_for_room(code), "{code}");
        }
    }

    #[test]
    fn stamps_of_a_clock_since_set_back_use_no_allowance() {
        let now = Timestamp::from_secs_f64(1_800_000_000.0).unwrap();
        let prepared = PreparedAdmission {
            facts: None,
            named: None,
            record_digest: None,
            shape: None,
            authenticated: false,
            parts: Vec::new(),
            details: None,
        };
        for (ahead, taken) in [(86_400.0, true), (100.0, false)] {
            for level in ["high", "low"] {
                let conn = Connection::open_in_memory().unwrap();
                crate::feeds::initialize(&conn).unwrap();
                conn.execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY, state TEXT, created REAL, body TEXT)")
                    .unwrap();
                let table = if level == "high" { "manager_feed_urgent" } else { "manager_feed_admissions" };
                for n in 0..40 {
                    conn.execute(
                        &format!("INSERT INTO {table}(id,format,admitted) VALUES(?1,?2,?3)"),
                        params![format!("future-{n}"), INPUT_NAME, now.as_f64() + ahead],
                    )
                    .unwrap();
                }
                let event = spud_proto::map_of([
                    ("event_id", Value::from("case")),
                    ("severity", Value::from(level)),
                    ("detector_severity", Value::from(level)),
                ]);
                let admitted = admission(&conn, &event, now, None, &prepared);
                assert_eq!(admitted.is_ok(), taken, "{level} {ahead}: {admitted:?}");
            }
        }
    }

    const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";

    fn named(agent_id: &str, name: &str) -> DeviceName {
        DeviceName {
            agent_id: agent_id.into(),
            name: name.into(),
            protected: false,
            address: None,
            role: None,
            held: None,
        }
    }

    fn addressed(address: &str) -> DeviceName {
        DeviceName { address: Some(address.into()), ..named("001", "host1") }
    }

    fn held(reason: &str) -> DeviceName {
        DeviceName { held: Some(reason.into()), ..named("001", "host1") }
    }

    #[test]
    fn devices_are_checked_strictly() {
        let ok = BTreeMap::from([(DEVICE.to_owned(), named("001", "host1"))]);
        validate_devices(&ok).unwrap();
        for good in ["192.0.2.10", "2001:db8::1"] {
            validate_devices(&BTreeMap::from([(DEVICE.to_owned(), addressed(good))])).unwrap();
        }
        for good in ["endpoint_resource_budget", "a", "x2", &"a".repeat(HELD_REASON_MAX)] {
            validate_devices(&BTreeMap::from([(DEVICE.to_owned(), held(good))])).unwrap();
        }
        let other = DEVICE.replace('1', "3");
        for (bad, code) in [
            (BTreeMap::from([(DEVICE.to_uppercase(), named("001", "host1"))]), "feed_agents_device_id"),
            (BTreeMap::from([("abc".to_owned(), named("001", "host1"))]), "feed_agents_device_id"),
            (BTreeMap::from([(DEVICE.to_owned(), named("01", "host1"))]), "feed_agents_agent_id"),
            (BTreeMap::from([(DEVICE.to_owned(), named("123456789", "host1"))]), "feed_agents_agent_id"),
            (BTreeMap::from([(DEVICE.to_owned(), named("00a", "host1"))]), "feed_agents_agent_id"),
            (BTreeMap::from([(DEVICE.to_owned(), named("91234567", "host1"))]), "feed_agents_agent_id"),
            (
                BTreeMap::from([(DEVICE.to_owned(), named("001", "host1")), (other, named("001", "host2"))]),
                "feed_agents_agent_id",
            ),
            (BTreeMap::from([(DEVICE.to_owned(), named("001", ""))]), "feed_agents_device_name"),
            (BTreeMap::from([(DEVICE.to_owned(), named("001", " host1"))]), "feed_agents_device_name"),
            (BTreeMap::from([(DEVICE.to_owned(), named("001", "host\n1"))]), "feed_agents_device_name"),
            (BTreeMap::from([(DEVICE.to_owned(), named("001", &"h".repeat(121)))]), "feed_agents_device_name"),
            (BTreeMap::from([(DEVICE.to_owned(), addressed("not-an-address"))]), "feed_agents_device_address"),
            (BTreeMap::from([(DEVICE.to_owned(), addressed("192.0.2.010"))]), "feed_agents_device_address"),
            (BTreeMap::from([(DEVICE.to_owned(), addressed("2001:DB8::1"))]), "feed_agents_device_address"),
            (BTreeMap::from([(DEVICE.to_owned(), addressed(" 192.0.2.10"))]), "feed_agents_device_address"),
            (BTreeMap::from([(DEVICE.to_owned(), held(""))]), "feed_agents_device_held"),
            (BTreeMap::from([(DEVICE.to_owned(), held("Endpoint_budget"))]), "feed_agents_device_held"),
            (BTreeMap::from([(DEVICE.to_owned(), held("_budget"))]), "feed_agents_device_held"),
            (BTreeMap::from([(DEVICE.to_owned(), held("9budget"))]), "feed_agents_device_held"),
            (BTreeMap::from([(DEVICE.to_owned(), held("over budget"))]), "feed_agents_device_held"),
            (BTreeMap::from([(DEVICE.to_owned(), held("budget\n"))]), "feed_agents_device_held"),
            (BTreeMap::from([(DEVICE.to_owned(), held(&"a".repeat(HELD_REASON_MAX + 1)))]), "feed_agents_device_held"),
        ] {
            assert_eq!(validate_devices(&bad).unwrap_err().code(), code, "{bad:?}");
        }
    }

    #[test]
    fn an_unmapped_asset_id_is_reserved_stable_and_never_a_named_one() {
        let id = unmapped_asset_id(DEVICE);
        assert_eq!(id, unmapped_asset_id(DEVICE));
        assert_eq!(id.len(), 8);
        assert!(id.starts_with('9') && id.bytes().all(|b| b.is_ascii_digit()));
        assert!(reserved(&id));
        assert_ne!(id, unmapped_asset_id(&DEVICE.replace('1', "3")));
    }

    #[test]
    fn the_rule_member_has_the_shape_normalisation_reads() {
        let mut record = Value::Object(Map::new());
        write_rule(&mut record, &spud_detect::RuleMatch { id: 5716, level: 5, log: true }).unwrap();
        let rule = record.get("rule").unwrap();
        assert_eq!(rule.get("id").and_then(Value::as_str), Some("5716"));
        assert_eq!(rule.get("level"), Some(&Value::from(5)));
        let description = rule.get("description").and_then(Value::as_str).unwrap();
        match spud_detect::rule_label(5716) {
            Some(label) => assert_eq!(description, label.description),
            None => assert_eq!(description, "Rule 5716 matched."),
        }
        assert!(matches!(rule.get("groups"), Some(Value::Array(_))));
        assert!(write_rule(&mut Value::from("text"), &spud_detect::RuleMatch { id: 1, level: 1, log: true }).is_err());
        // A rule id whose routine check compares the whole object gets exactly that object,
        // but only when it describes the match that was made.
        let fixed = spud_ingest::routine::fixed_rule("100743").unwrap();
        let level = u8::try_from(fixed.get("level").and_then(Value::as_i64).unwrap()).unwrap();
        let mut record = Value::Object(Map::new());
        write_rule(&mut record, &spud_detect::RuleMatch { id: 100743, level, log: true }).unwrap();
        assert_eq!(record.get("rule").and_then(Value::as_object), Some(fixed));
        let mut record = Value::Object(Map::new());
        write_rule(&mut record, &spud_detect::RuleMatch { id: 100743, level: level + 1, log: true }).unwrap();
        assert_ne!(record.get("rule").and_then(Value::as_object), Some(fixed));
    }

    #[test]
    fn a_decision_line_reads_back_through_its_parser_and_nothing_else_does() {
        let line = DecisionLine {
            schema: DECISION_SCHEMA.into(),
            record: 7,
            device: DEVICE.into(),
            asset: "001".into(),
            mapped: true,
            event_id: Some("evt-1".into()),
            observed_ms: 1_800_000_000_000,
            decided_at: 1_800_000_001.5,
            mode: "shadow".into(),
            outcome: "would_be_case".into(),
            code: None,
            rule_id: Some(5716),
            rule_level: Some(5),
            routine: false,
            late: false,
            admission: None,
            ahead: false,
            forced: false,
            named_by: Some("typed".into()),
            native_code: Some("sg-account-change-v1".into()),
            native_level: Some(5),
            announcement: Some("announcement_mismatch".into()),
            announcement_mismatch: Some("no_content_hash".into()),
            announcement_reason: Some("upgrade".into()),
            announcement_hash_status: Some("oversize".into()),
            announcement_completes: None,
            reviewed: None,
            fold_case: None,
            fold_role: None,
            fold_kind: None,
            fold_late_of: None,
            repeat_count: None,
            repeat_of_record: None,
            repeat_of_rule: None,
            repeat_of_level: None,
        };
        let bytes = serde_json::to_vec(&line).unwrap();
        assert_eq!(parse_decision_line(&bytes).unwrap(), line);
        // A version 2 line (no announcement members) still reads; with them it does not.
        let v2 = DecisionLine {
            schema: DECISION_SCHEMA_V2.into(),
            announcement: None,
            announcement_mismatch: None,
            announcement_reason: None,
            announcement_hash_status: None,
            ..line.clone()
        };
        let mut v2_text: serde_json::Value = serde_json::to_value(&v2).unwrap();
        for member in ["announcement", "announcement_mismatch", "announcement_reason", "announcement_hash_status"] {
            v2_text.as_object_mut().unwrap().remove(member);
        }
        assert_eq!(parse_decision_line(v2_text.to_string().as_bytes()).unwrap(), v2);
        let text = String::from_utf8(bytes).unwrap();
        for bad in [
            text.replace("would_be_case", "maybe"),
            text.replace(DECISION_SCHEMA, "other"),
            text.replace(DECISION_SCHEMA, DECISION_SCHEMA_V2),
            text.replace("no_content_hash", "guess"),
            text.replace(
                "announcement_mismatch\",\"announcement_mismatch\":\"no_content_hash",
                "announced\",\"announcement_mismatch\":\"no_content_hash",
            ),
            text.replace("\"late\":false", "\"late\":false,\"extra\":1"),
            "{}".to_owned(),
            // The version 3 text has no `still_being_written` and no `announcement_completes`.
            text.replace("no_content_hash", "still_being_written"),
            text.replace("\"late\":false", "\"late\":false,\"announcement_completes\":4"),
        ] {
            assert!(parse_decision_line(bad.as_bytes()).is_err(), "{bad}");
        }
        // Version 4 reads the new reason, and the record an announced replacement completes
        // (only on an `announced` line); a line without either is still written as version 3.
        let new_reason = DecisionLine {
            schema: DECISION_SCHEMA_V4.into(),
            announcement_mismatch: Some("still_being_written".into()),
            ..line.clone()
        };
        let bytes = serde_json::to_vec(&new_reason).unwrap();
        assert_eq!(parse_decision_line(&bytes).unwrap(), new_reason);
        let pair = DecisionLine {
            schema: DECISION_SCHEMA_V4.into(),
            announcement: Some("announced".into()),
            announcement_mismatch: None,
            announcement_hash_status: None,
            announcement_completes: Some(6),
            ..line.clone()
        };
        let bytes = serde_json::to_vec(&pair).unwrap();
        assert_eq!(parse_decision_line(&bytes).unwrap(), pair);
        let on_a_mismatch = DecisionLine { announcement_completes: Some(6), ..new_reason.clone() };
        assert!(parse_decision_line(&serde_json::to_vec(&on_a_mismatch).unwrap()).is_err());
        assert!(!String::from_utf8(serde_json::to_vec(&line).unwrap()).unwrap().contains("announcement_completes"));
        // A model's verdict is version 5 only, on a case or would-be case only, with known words.
        let verdict = crate::review_store::Reviewed {
            disposition: "expected_activity".into(),
            confidence: "high".into(),
            abstained: false,
            rule_assessment: None,
            proposed_action: None,
        };
        let reviewed = DecisionLine {
            schema: DECISION_SCHEMA_V5.into(),
            outcome: "would_be_case".into(),
            reviewed: Some(verdict.clone()),
            ..pair.clone()
        };
        assert_eq!(parse_decision_line(&serde_json::to_vec(&reviewed).unwrap()).unwrap(), reviewed);
        let plain_v5 = DecisionLine { reviewed: None, ..reviewed.clone() };
        assert!(parse_decision_line(&serde_json::to_vec(&plain_v5).unwrap()).is_err());
        let as_v4 = DecisionLine { schema: DECISION_SCHEMA_V4.into(), ..reviewed.clone() };
        assert!(parse_decision_line(&serde_json::to_vec(&as_v4).unwrap()).is_err());
        let on_no_case = DecisionLine { outcome: "routine".into(), ..reviewed.clone() };
        assert!(parse_decision_line(&serde_json::to_vec(&on_no_case).unwrap()).is_err());
        let odd = crate::review_store::Reviewed { disposition: "benign".into(), ..verdict.clone() };
        let odd = DecisionLine { reviewed: Some(odd), ..reviewed.clone() };
        assert!(parse_decision_line(&serde_json::to_vec(&odd).unwrap()).is_err());
        // A version 2 verdict's two answers are version 6 only, both or neither, known codes.
        let answers = crate::review_store::Reviewed {
            disposition: "suspicious".into(),
            rule_assessment: Some("inconsistent".into()),
            proposed_action: Some("block_address".into()),
            ..verdict.clone()
        };
        let v6 =
            DecisionLine { schema: DECISION_SCHEMA_V6.into(), reviewed: Some(answers.clone()), ..reviewed.clone() };
        assert_eq!(parse_decision_line(&serde_json::to_vec(&v6).unwrap()).unwrap(), v6);
        let as_v5 = DecisionLine { schema: DECISION_SCHEMA_V5.into(), ..v6.clone() };
        assert!(parse_decision_line(&serde_json::to_vec(&as_v5).unwrap()).is_err());
        let v6_without = DecisionLine { schema: DECISION_SCHEMA_V6.into(), ..reviewed.clone() };
        assert!(parse_decision_line(&serde_json::to_vec(&v6_without).unwrap()).is_err());
        for (rule, proposal) in
            [(Some("inconsistent"), None), (Some("maybe"), Some("none")), (Some("consistent"), Some("reboot"))]
        {
            let half = crate::review_store::Reviewed {
                rule_assessment: rule.map(str::to_owned),
                proposed_action: proposal.map(str::to_owned),
                ..answers.clone()
            };
            let half = DecisionLine { reviewed: Some(half), ..v6.clone() };
            assert!(parse_decision_line(&serde_json::to_vec(&half).unwrap()).is_err(), "{rule:?} {proposal:?}");
        }
        // A line that says where its record was folded is version 7 only, on a case or would-be
        // case only, with known words; a version 7 line may carry a verdict of either version.
        let folded = DecisionLine {
            schema: DECISION_SCHEMA_V7.into(),
            fold_case: Some(7),
            fold_role: Some("member".into()),
            fold_kind: Some("login".into()),
            ..line.clone()
        };
        assert_eq!(parse_decision_line(&serde_json::to_vec(&folded).unwrap()).unwrap(), folded);
        let late = DecisionLine { fold_role: Some("late_own".into()), fold_late_of: Some(3), ..folded.clone() };
        assert_eq!(parse_decision_line(&serde_json::to_vec(&late).unwrap()).unwrap(), late);
        for verdict in [Some(verdict.clone()), Some(answers.clone())] {
            let with = DecisionLine { reviewed: verdict, ..folded.clone() };
            assert_eq!(parse_decision_line(&serde_json::to_vec(&with).unwrap()).unwrap(), with);
        }
        for bad in [
            DecisionLine { schema: DECISION_SCHEMA_V6.into(), ..folded.clone() },
            DecisionLine { fold_case: None, fold_role: None, fold_kind: None, ..folded.clone() },
            DecisionLine { fold_role: Some("guess".into()), ..folded.clone() },
            DecisionLine { fold_kind: Some("guess".into()), ..folded.clone() },
            DecisionLine { fold_role: None, ..folded.clone() },
            DecisionLine { fold_role: Some("late_own".into()), ..folded.clone() },
            DecisionLine { fold_late_of: Some(3), ..folded.clone() },
            DecisionLine { outcome: "routine".into(), ..folded.clone() },
            DecisionLine { fold_case: Some(0), ..folded.clone() },
        ] {
            assert!(parse_decision_line(&serde_json::to_vec(&bad).unwrap()).is_err(), "{bad:?}");
        }
        assert!(!String::from_utf8(serde_json::to_vec(&line).unwrap()).unwrap().contains("fold_"));
        // Version 8 is exactly the line with a summary record's count; it may carry what a
        // version 7 line may, and needs no fold.
        let counted = DecisionLine { schema: DECISION_SCHEMA_V8.into(), repeat_count: Some(41), ..line.clone() };
        assert_eq!(parse_decision_line(&serde_json::to_vec(&counted).unwrap()).unwrap(), counted);
        let both = DecisionLine { schema: DECISION_SCHEMA_V8.into(), repeat_count: Some(2), ..late.clone() };
        assert_eq!(parse_decision_line(&serde_json::to_vec(&both).unwrap()).unwrap(), both);
        for bad in [
            DecisionLine { repeat_count: None, ..counted.clone() },
            DecisionLine { schema: DECISION_SCHEMA_V7.into(), ..both.clone() },
            DecisionLine { schema: DECISION_SCHEMA.into(), ..counted.clone() },
            DecisionLine { repeat_count: Some(MAX_REPEAT_COUNT + 1), ..counted.clone() },
        ] {
            assert!(parse_decision_line(&serde_json::to_vec(&bad).unwrap()).is_err(), "{bad:?}");
        }
        // The repeated event's rule: only beside a count, record and rule together, an earlier record.
        let named = DecisionLine {
            repeat_of_record: Some(line.record - 1),
            repeat_of_rule: Some(5710),
            repeat_of_level: Some(5),
            ..counted.clone()
        };
        assert_eq!(parse_decision_line(&serde_json::to_vec(&named).unwrap()).unwrap(), named);
        let no_level = DecisionLine { repeat_of_level: None, ..named.clone() };
        assert_eq!(parse_decision_line(&serde_json::to_vec(&no_level).unwrap()).unwrap(), no_level);
        for bad in [
            DecisionLine { repeat_count: None, schema: DECISION_SCHEMA.into(), ..named.clone() },
            DecisionLine { repeat_of_rule: None, ..named.clone() },
            DecisionLine { repeat_of_record: None, ..named.clone() },
            DecisionLine { repeat_of_record: None, repeat_of_rule: None, ..named.clone() },
            DecisionLine { repeat_of_record: Some(line.record), ..named.clone() },
        ] {
            assert!(parse_decision_line(&serde_json::to_vec(&bad).unwrap()).is_err(), "{bad:?}");
        }
        assert!(!String::from_utf8(serde_json::to_vec(&line).unwrap()).unwrap().contains("repeat_count"));
        // A version 5 line is written exactly as before: no answer members at all.
        assert!(!String::from_utf8(serde_json::to_vec(&reviewed).unwrap()).unwrap().contains("rule_assessment"));
        assert!(!String::from_utf8(serde_json::to_vec(&pair).unwrap()).unwrap().contains("reviewed"));
    }

    #[test]
    fn flow_events_correlate_under_agent_id_and_admit_completed_chain_case() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path().join("shadow-manager-chain-flow");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut manager = crate::runtime::Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
        let dev_hex = "c".repeat(64);
        let site = SiteConfig::from_toml_str(&format!(
            "schema = 1\n[detection]\nenable_cross_source_chains = true\n\
             [feeds.agents]\npath = \"{}\"\nack = \"{}\"\ncases = \"on\"\n\
             [feeds.agents.devices.{dev_hex}]\nagent_id = \"018\"\nname = \"sensor-box\"\naddress = \"192.0.2.18\"\n",
            dir.path().join("agents.jsonl").display(),
            dir.path().join("agents.ack").display(),
        ))
        .unwrap();
        let now = Timestamp::from_secs_f64(1_700_000_500.0).unwrap();
        let mut decider = Decider::open(&site, &state, "spudd", now).unwrap().expect("decider");

        // Feed agent-side steps (AuthAnomaly + Persistence) keyed under agent_id = "018" (NOT dev_hex!).
        let opt = decider.opt_in.as_deref_mut().expect("opt_in");
        let s_auth1 = crate::opt_in::Step::for_test(spud_detect::chain::ChainSignal::AuthAnomaly, true);
        let s_pers1 = crate::opt_in::Step::for_test(
            spud_detect::chain::ChainSignal::Persistence(spud_detect::chain::PersistencePath::AuthorizedKeys),
            true,
        );
        assert!(opt.chain("018", 10, s_auth1, None, (1_700_000_400, 1_700_000_500)).is_none());
        assert!(opt.chain("018", 11, s_pers1, None, (1_700_000_420, 1_700_000_500)).is_none());

        // Arrival order 1: flow alert (`c2_beaconing` -> SuspiciousExec, unverified flow identity)
        // arrives last -> correlates against "018" AND admits a real durable chain case via
        // `temp.agent_admitting` with `authenticated = false`!
        let mut flow_ev = Map::new();
        flow_ev.insert("event_id".into(), Value::from("flow-ev-1"));
        flow_ev.insert("source_format".into(), Value::from(crate::flow_alerts::FORMAT));
        flow_ev.insert("signature_id".into(), Value::from("c2_beaconing"));
        flow_ev.insert("src_ip".into(), Value::from("192.0.2.18"));
        flow_ev.insert("observed_at".into(), Value::from(1_700_000_410i64));
        decider.observe_flow_events(&mut manager, std::slice::from_ref(&flow_ev), now);

        assert_eq!(
            decider.flow_chains_admitted, 1,
            "flow-completed chain must admit (last_err={:?})",
            decider.last_flow_chain_error
        );
        assert_eq!(decider.flow_chains_refused, 0);
        assert!(decider.pending_flow_chains.is_empty());
        let queued: i64 = manager
            .queue
            .0
            .db()
            .conn()
            .query_row("SELECT count(*) FROM events WHERE body LIKE '%sg-chain-auth-exec-persist-v1%'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(queued, 1, "flow alert completing cross-source chain must commit one durable case");

        // Replaying the exact same flow event must not create a duplicate case.
        decider.observe_flow_events(&mut manager, std::slice::from_ref(&flow_ev), now);
        let queued_after_replay: i64 = manager
            .queue
            .0
            .db()
            .conn()
            .query_row("SELECT count(*) FROM events WHERE body LIKE '%sg-chain-auth-exec-persist-v1%'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(queued_after_replay, 1, "replaying the same flow event must not duplicate the chain case");

        // Arrival order 2: flow alert arrives FIRST (later poll, distinct event_id) -> agent steps
        // complete the chain on a distinct persistence path and admit cleanly through the prepared handoff!
        let mut flow_ev2 = Map::new();
        flow_ev2.insert("event_id".into(), Value::from("flow-ev-2"));
        flow_ev2.insert("source_format".into(), Value::from(crate::flow_alerts::FORMAT));
        flow_ev2.insert("signature_id".into(), Value::from("vertical_scan"));
        flow_ev2.insert("src_ip".into(), Value::from("192.0.2.18"));
        flow_ev2.insert("observed_at".into(), Value::from(1_700_000_460i64));
        decider.observe_flow_events(&mut manager, &[flow_ev2], now);
        let opt2 = decider.opt_in.as_deref_mut().expect("opt_in");
        let s_auth = crate::opt_in::Step::for_test(spud_detect::chain::ChainSignal::AuthAnomaly, true);
        let s_unit = crate::opt_in::Step::for_test(
            spud_detect::chain::ChainSignal::Persistence(spud_detect::chain::PersistencePath::SystemdUnit),
            true,
        );
        assert!(opt2.chain("018", 20, s_auth, None, (1_700_000_470, 1_700_000_500)).is_none());
        let found2 = opt2.chain("018", 21, s_unit, None, (1_700_000_480, 1_700_000_500)).expect("chain2 completed");
        assert_eq!(found2.code, "sg-chain-auth-exec-persist-v1");
        let mut agent2 = Map::new();
        agent2.insert("id".into(), Value::from("018"));
        agent2.insert("name".into(), Value::from("sensor-box"));
        let mut rec2 = crate::opt_in::bare_record(agent2, "spudd", 1_700_000_480_000, "fc-order2-test");
        crate::agent_native::write_rule(&mut rec2, &crate::agent_native::Opinion::OptIn(found2)).unwrap();
        let ack2 = decider.admit_flow_chain_record(&mut manager, rec2.clone(), now).unwrap();
        assert_eq!(ack2.accepted, 1);
        let ack2_dup = decider.admit_flow_chain_record(&mut manager, rec2, now).unwrap();
        assert_eq!(ack2_dup.accepted, 0);
        assert_eq!(ack2_dup.duplicates, 1);

        // Verify offline manager explicitly refuses and records the failure rather than swallowing it.
        let offline_state = dir.path().join("offline-manager-chain-refusal");
        std::fs::create_dir(&offline_state).unwrap();
        std::fs::set_permissions(&offline_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut offline_mgr = crate::runtime::Manager::open(&offline_state).unwrap();
        let mut agent3 = Map::new();
        agent3.insert("id".into(), Value::from("018"));
        agent3.insert("name".into(), Value::from("sensor-box"));
        let rec3 = crate::opt_in::bare_record(agent3, "spudd", 1_700_000_495_000, "fc-offline-test");
        decider.pending_flow_chains.push_back(rec3);
        decider.drain_pending_flow_chains(&mut offline_mgr, now);
        assert_eq!(decider.last_flow_chain_error, Some(HANDOFF_STORE));
    }
}
