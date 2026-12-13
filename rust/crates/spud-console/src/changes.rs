//! The change inbox, `console-changes.sqlite`: the owner's requests to change a setting, written
//! by the console and read, read-only, by the manager, which checks each one before it takes it.
//!
//! - **A small fixed allow-list**: the daily message's hour and the hourly budgets of the three
//!   model lines ([`CHANGEABLE`], [`BIG_PER_HOUR`]), and the [`ADMIN_SETTINGS`], which name a
//!   model or switch a layer of the AI review and need an admin unlock ([`crate::admin`]) that the
//!   request carries, and the [`DESK_SETTINGS`], six owner requests that need the same unlock
//!   ([`crate::owner_requests`]), and the two [`MODE_SETTINGS`] (Wave 30B) that move monitoring
//!   from trial to live, under the same unlock: sensor cases (`shadow` or `on`) and alert
//!   notifications (`trial` or `live`). Nothing else can be asked for here, whatever a reader
//!   marks changeable: never a closing or action switch, another mode, an input, a list, a path,
//!   a secret, a permit file or a sign-in setting. A model's key is named by its digest, never
//!   given.
//! - The console is the only writer, and writes only from a signed-in POST that passed the
//!   session's CSRF token, the `Origin` check and the 14-day sign-in rule ([`crate::phone`]).
//!   It never writes the manager's files: the manager is this inbox's only consumer, checks each
//!   request (the allow-list, the range, that the old value is still the one in force, the whole
//!   candidate as at start), takes it and puts it back by itself if it does not settle.
//! - Each request is a row with its own place in a hash chain (the operator audit's rule,
//!   `sha256({"body":<canonical body>,"previous":"<hex>"})`), verified before each write.
//! - `request_id` is unique: the same request again returns the first one and writes nothing;
//!   the same id with other contents is refused (`request_conflict`).
//! - Bounded: at most [`MAX_CHANGES`] rows and [`MAX_STORE_BYTES`] bytes. Nothing here deletes
//!   a row.
//!
//! The layout and the codes are in `UI-DESIGN.md`, section 3, "Changing settings from the
//! console".

use std::path::Path;

use spud_proto::digest::{Sha256Hex, digest_value, operator_audit_hash};
use spud_proto::strict::Limits;
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use spud_store::{DbPath, OpenOptions, StoreError, open_ro, open_rw};

use crate::admin::AdminAuth;
use crate::error::{ConsoleError, Result};
use crate::validate::is_request_id;

/// What the `inbox` table's `format` row holds.
pub const FORMAT: &str = "spudguard.console-changes.v1";
/// Most requests the inbox holds; above it new requests are refused.
pub const MAX_CHANGES: u64 = 2_000;
/// Byte budget (`PRAGMA max_page_count=1024` at 4 KiB pages).
pub const MAX_STORE_BYTES: u64 = 1024 * 4096;
/// Longest stored body read back.
const MAX_BODY_BYTES: usize = 2 * 1024;
/// Longest value code.
pub const VALUE_CHARS: usize = 16;

/// The daily message's hour (`daily_digest_hour`, the stall checker's).
pub const DAILY_HOUR: &str = "messages.daily";
/// The second line's calls an hour (`[review] max_per_hour`).
pub const SECOND_PER_HOUR: &str = "models.second.max_per_hour";
/// The front line's calls an hour (`[review.front] max_per_hour`).
pub const FRONT_PER_HOUR: &str = "models.front.max_per_hour";

/// Every setting that can be changed from the console, and nothing else. The two display
/// choices are this browser's own and change without this inbox.
pub const CHANGEABLE: [&str; 3] = [DAILY_HOUR, SECOND_PER_HOUR, FRONT_PER_HOUR];

/// The big model's calls an hour. Changed as the three above are.
pub const BIG_PER_HOUR: &str = "models.big.max_per_hour";
/// Whether the models are asked at all.
pub const MODELS_PAUSED: &str = "models.paused";
/// `[ai_layers] enable_hybrid_line1_guard`.
pub const LINE1_GUARD: &str = "ai_layers.hybrid_line1_guard";
/// `[ai_layers] enable_scenario_playbooks_shadow`.
pub const PLAYBOOKS: &str = "ai_layers.scenario_playbooks_shadow";
/// Which model is the front line.
pub const FRONT_MODEL: &str = "models.front.selection";
/// Which model is the second line.
pub const SECOND_MODEL: &str = "models.second.selection";
/// Which model is the big one.
pub const BIG_MODEL: &str = "models.big.selection";

/// The settings that are on or off.
pub const SWITCHES: [&str; 3] = [MODELS_PAUSED, LINE1_GUARD, PLAYBOOKS];
/// The settings that name a model.
pub const SELECTIONS: [&str; 3] = [FRONT_MODEL, SECOND_MODEL, BIG_MODEL];
/// The settings that need an admin unlock, which their requests carry.
pub const ADMIN_SETTINGS: [&str; 6] = [MODELS_PAUSED, LINE1_GUARD, PLAYBOOKS, FRONT_MODEL, SECOND_MODEL, BIG_MODEL];

/// A custom playbook pack to put in force, named by its digest (the Playbooks page).
pub const PLAYBOOK_PACK: &str = "playbooks.custom_pack";
/// What line 3 asks: a second model, or an external agent for advice (the AI and models page).
pub const LINE3_AGENT: &str = "models.line3_agent";
/// Away mode: the owner is not looking for so many hours.
pub const AWAY_MODE: &str = "ops.away_mode";
/// A maintenance window on one machine or the whole site.
pub const MAINTENANCE: &str = "ops.maintenance_window";
/// A draft of a routine from one case. A draft changes nothing by itself.
pub const ROUTINE_DRAFT: &str = "routine.draft";
/// When the phone is not woken for less than a high alert.
pub const QUIET_HOURS: &str = "notifications.quiet_hours";
/// The owner requests that are a small object ([`crate::owner_requests`]). Each needs an admin
/// unlock, which its request carries, as the [`ADMIN_SETTINGS`] do.
pub const DESK_SETTINGS: [&str; 6] = [PLAYBOOK_PACK, LINE3_AGENT, AWAY_MODE, MAINTENANCE, ROUTINE_DRAFT, QUIET_HOURS];

/// Sensor cases (`[feeds.agents] cases`): `shadow` (decided and recorded, no case made) or `on`.
/// Only between those two: a site file that has them `off` keeps them off.
pub const AGENT_CASES_MODE: &str = "agents.cases";
/// Alert notifications (`[publication] role`): `trial` (test messages) or `live` (real alarms).
pub const PUBLICATION_ROLE: &str = "publication.role";
/// The two operating modes an admin may switch from the console (Wave 30B), each only where the
/// manager's `[console_changes] allow_mode_switches` is on. Closing rules and response actions
/// are never among them.
pub const MODE_SETTINGS: [&str; 2] = [AGENT_CASES_MODE, PUBLICATION_ROLE];

/// Whether a setting is one of the [`MODE_SETTINGS`].
pub fn is_mode_setting(setting: &str) -> bool {
    MODE_SETTINGS.contains(&setting)
}

/// Whether `value` is one of the two values of the mode `setting`.
pub fn is_mode_code(setting: &str, value: &str) -> bool {
    match setting {
        AGENT_CASES_MODE => matches!(value, "shadow" | "on"),
        PUBLICATION_ROLE => matches!(value, "trial" | "live"),
        _ => false,
    }
}

/// Whether a setting is one of the [`DESK_SETTINGS`].
pub fn is_desk_setting(setting: &str) -> bool {
    DESK_SETTINGS.contains(&setting)
}

/// Whether a setting is a number a signed-in person changes.
pub fn is_number_setting(setting: &str) -> bool {
    CHANGEABLE.contains(&setting) || setting == BIG_PER_HOUR
}

/// Whether a setting needs an admin unlock.
pub fn is_admin_setting(setting: &str) -> bool {
    ADMIN_SETTINGS.contains(&setting) || is_desk_setting(setting) || is_mode_setting(setting)
}

/// Whether `value` may be the old value of `setting`, by its shape. For a switch or a model it
/// is the rule for a new value too.
fn code_ok(setting: &str, value: &str) -> bool {
    if is_desk_setting(setting) {
        crate::owner_requests::is_code(setting, value)
    } else if is_mode_setting(setting) {
        is_mode_code(setting, value)
    } else if SWITCHES.contains(&setting) {
        is_switch_code(value)
    } else {
        SELECTIONS.contains(&setting) && crate::model_control::Selection::parse(value).is_some()
    }
}

/// Whether `value` may be asked for as the new value of `setting`, by its shape. Of a desk
/// setting only a value that reads: [`NOT_SET`] says that nothing was asked before, and a
/// request never asks for it. What takes a request back is a value of its own ("not away").
fn new_code_ok(setting: &str, value: &str) -> bool {
    if is_desk_setting(setting) {
        crate::owner_requests::OwnerRequest::parse(setting, value).is_some()
    } else {
        code_ok(setting, value)
    }
}

/// `on` or `off`.
pub fn is_switch_code(value: &str) -> bool {
    matches!(value, "on" | "off")
}

/// Most calls an hour a model line may be given from the console (Wave 34B: each line's
/// `MAX_PER_HOUR` in the manager). The site file's number is where a line starts, not a ceiling.
pub const MAX_LINE_PER_HOUR: u32 = 3_600;

/// The widest range the console takes for a setting, whatever a reader offers: the manager
/// checks it again (a budget only on a line its site file turns on).
pub fn bounds(setting: &str) -> Option<(u32, u32)> {
    match setting {
        DAILY_HOUR => Some((0, 23)),
        SECOND_PER_HOUR | FRONT_PER_HOUR => Some((1, MAX_LINE_PER_HOUR)),
        // None at all is the big model left unasked.
        BIG_PER_HOUR => Some((0, MAX_LINE_PER_HOUR)),
        _ => None,
    }
}

/// A value in words, as the page says it: "07:00 UTC", "20 calls an hour".
pub fn value_words(setting: &str, code: &str) -> String {
    if setting == MODELS_PAUSED && is_switch_code(code) {
        return if code == "on" { "paused" } else { "not paused" }.to_owned();
    }
    if is_desk_setting(setting) {
        return crate::owner_requests::words_of(setting, code);
    }
    if is_mode_setting(setting) || mode_of_settings_id(setting).is_some() {
        return mode_words(code).to_owned();
    }
    if is_admin_setting(setting) {
        return match crate::model_control::Selection::parse(code) {
            _ if is_switch_code(code) => code.to_owned(),
            Some(s) => s.words(),
            None => "not known here".to_owned(),
        };
    }
    match (setting, code.parse::<u32>()) {
        (DAILY_HOUR, Ok(h)) => format!("{h:02}:00 UTC"),
        (_, Ok(1)) => "1 call an hour".to_owned(),
        (_, Ok(n)) => format!("{n} calls an hour"),
        (_, Err(_)) if code == NOT_SET => "not set".to_owned(),
        _ => "not known here".to_owned(),
    }
}

/// The mode setting a row of the manager's settings file stands for: the site file's
/// `[feeds.agents] cases` row is the console's [`AGENT_CASES_MODE`], its `[publication] role` row
/// [`PUBLICATION_ROLE`].
pub fn mode_of_settings_id(id: &str) -> Option<&'static str> {
    match id {
        "cases.from_sensors" => Some(AGENT_CASES_MODE),
        "messages.role" => Some(PUBLICATION_ROLE),
        _ => None,
    }
}

/// A mode's value in words, as the Settings page says it.
pub fn mode_words(code: &str) -> &'static str {
    match code {
        "shadow" => "shadow (trial: decided and recorded, no case made)",
        "on" => "live cases on",
        "off" => "off in the site file",
        "trial" => "trial test messages",
        "live" => "live alarms",
        _ => "not known here",
    }
}

/// What the manager's health record says of the two operating modes and whether the console may
/// switch them: `agent_cases.mode`, `publication_role`, `publication` and
/// `console_changes.mode_switches`. Read from the record the pages read anyway; nothing more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModesNow {
    /// Sensor cases in force: `off`, `shadow` or `on`; `None` when the record does not say.
    pub cases: Option<String>,
    /// Alert notifications in force: `trial` or `live`; `None` when the record does not say.
    pub role: Option<String>,
    /// The manager sends messages at all (`publication` is not `none`): live alarms need it.
    pub publishing: bool,
    /// The manager takes a switch of either from the console (`allow_mode_switches`).
    pub switches_allowed: bool,
}

impl ModesNow {
    /// Read from a health record. What is not of its shape is not known.
    pub fn from_health(health: &serde_json::Value) -> Self {
        let text = |v: Option<&serde_json::Value>| v.and_then(serde_json::Value::as_str).map(str::to_owned);
        let cases = text(health.get("agent_cases").and_then(|a| a.get("mode"))).filter(|m| matches!(m.as_str(), "off" | "shadow" | "on"));
        let role = text(health.get("publication_role")).filter(|r| matches!(r.as_str(), "trial" | "live"));
        let publishing = text(health.get("publication")).is_some_and(|p| p != "none");
        let switches_allowed = health
            .get("console_changes")
            .and_then(|c| c.get("mode_switches"))
            .and_then(|m| m.get("allowed"))
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        ModesNow { cases, role, publishing, switches_allowed }
    }

    /// The value in force of a mode setting, as a request's old value names it: `None` when it is
    /// not known, or (sensor cases `off`) not one the console may switch from.
    pub fn code(&self, setting: &str) -> Option<&str> {
        let code = match setting {
            AGENT_CASES_MODE => self.cases.as_deref(),
            PUBLICATION_ROLE => self.role.as_deref(),
            _ => None,
        }?;
        is_mode_code(setting, code).then_some(code)
    }
}

/// The old value of a setting that is not set (the daily message off).
pub const NOT_SET: &str = "not_set";
/// The old value of a setting whose value the manager cannot see (kept in a file it does not
/// read).
pub const NOT_KNOWN: &str = "not_known";

/// A number with no sign, no leading zero (but "0"), at most four digits.
pub fn is_number_code(value: &str) -> bool {
    (1..=4).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()) && (value == "0" || !value.starts_with('0'))
}

/// An old value as a request may carry it: a number, [`NOT_SET`] or [`NOT_KNOWN`].
pub fn is_old_code(value: &str) -> bool {
    is_number_code(value) || value == NOT_SET || value == NOT_KNOWN
}

/// A new value for `setting`: a number within [`bounds`].
pub fn new_value_ok(setting: &str, value: &str) -> bool {
    let Some((lo, hi)) = bounds(setting) else { return false };
    is_number_code(value) && value.parse::<u32>().is_ok_and(|n| (lo..=hi).contains(&n))
}

/// A new request, as the confirm step's form gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewChange {
    /// The setting's id, one of [`CHANGEABLE`].
    pub setting: String,
    /// The value in force as the page showed it (a code).
    pub old_value: String,
    /// The value asked for (a code).
    pub new_value: String,
    /// The form's fresh request id.
    pub request_id: String,
}

impl NewChange {
    /// The allow-list, the codes and the range.
    pub fn check(&self) -> Result<()> {
        let shape = if is_number_setting(&self.setting) {
            is_old_code(&self.old_value) && new_value_ok(&self.setting, &self.new_value)
        } else if is_admin_setting(&self.setting) {
            code_ok(&self.setting, &self.old_value) && new_code_ok(&self.setting, &self.new_value)
        } else {
            return Err(ConsoleError::new(400, "setting_not_changeable"));
        };
        if !shape || !is_request_id(&self.request_id) {
            return Err(ConsoleError::new(400, "invalid_change"));
        }
        if self.old_value == self.new_value {
            return Err(ConsoleError::new(400, "no_change"));
        }
        Ok(())
    }

    fn request_sha256(&self) -> Sha256Hex {
        digest_value(&obj(vec![
            ("setting", Value::from(self.setting.as_str())),
            ("old_value", Value::from(self.old_value.as_str())),
            ("new_value", Value::from(self.new_value.as_str())),
        ]))
    }
}

/// The outcome of [`ChangeInbox::record`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recorded {
    /// The request's place in the inbox.
    pub seq: u64,
    /// The request had been recorded before; nothing new was written.
    pub replayed: bool,
}

/// The layout. `CREATE ... IF NOT EXISTS` only, nothing migrates.
pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS inbox(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS changes(seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,actor TEXT NOT NULL,
  setting TEXT NOT NULL,old_value TEXT NOT NULL,new_value TEXT NOT NULL,request_id TEXT NOT NULL UNIQUE,
  request_sha256 TEXT NOT NULL,body TEXT NOT NULL,previous TEXT NOT NULL,hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS changes_setting ON changes(setting);
CREATE TABLE IF NOT EXISTS admin_revocations(unlock_id TEXT PRIMARY KEY,revoked_at INTEGER NOT NULL);
";

/// How long a revoked unlock's id is kept, in seconds: past it, every request made under that
/// unlock has expired by its own time anyway ([`crate::admin::MAX_ADMIN_UNLOCK_SECONDS`]).
const REVOCATION_KEPT_SECONDS: i64 = 2 * crate::admin::MAX_ADMIN_UNLOCK_SECONDS;

/// Keep `unlock_id` as revoked at `now` (Wave 30B round 1): the manager refuses every request
/// made under that unlock that it has not taken yet. In the caller's write; a revoked id stays
/// revoked (the first time is kept).
pub fn record_admin_revocation(conn: &Connection, unlock_id: &str, now: i64) -> Result<()> {
    if !crate::admin::is_unlock_id(unlock_id) {
        return Err(ConsoleError::new(400, "invalid_unlock_id"));
    }
    conn.execute("INSERT INTO admin_revocations(unlock_id,revoked_at) VALUES(?,?) ON CONFLICT(unlock_id) DO NOTHING", params![unlock_id, now])?;
    Ok(())
}

/// Whether `unlock_id` was revoked. Read only: an inbox without the table (written by a build
/// before it) has revoked nothing.
pub fn is_admin_revoked(conn: &Connection, unlock_id: &str) -> Result<bool> {
    let table: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_revocations')", [], |r| r.get(0))?;
    if !table {
        return Ok(false);
    }
    Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM admin_revocations WHERE unlock_id=?)", [unlock_id], |r| r.get(0))?)
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Map>())
}

fn integrity() -> ConsoleError {
    ConsoleError::new(503, "change_inbox_integrity")
}

/// One row's columns.
struct Row {
    seq: i64,
    at: i64,
    actor: String,
    setting: String,
    old_value: String,
    new_value: String,
    request_id: String,
    /// The unlock behind a request for an admin setting: in the body, and so in the chain, only.
    admin_auth: Option<AdminAuth>,
}

impl Row {
    fn body(&self) -> Value {
        let mut pairs = vec![
            ("seq", Value::from(self.seq)),
            ("at", Value::from(self.at)),
            ("actor", Value::from(self.actor.as_str())),
            ("setting", Value::from(self.setting.as_str())),
            ("old_value", Value::from(self.old_value.as_str())),
            ("new_value", Value::from(self.new_value.as_str())),
            ("request_id", Value::from(self.request_id.as_str())),
        ];
        if let Some(auth) = &self.admin_auth {
            pairs.push(("admin_auth", auth.value()));
        }
        obj(pairs)
    }

    fn of(r: &spud_store::rusqlite::Row<'_>) -> spud_store::rusqlite::Result<(Row, String, String, String)> {
        let body: String = r.get(7)?;
        Ok((
            Row {
                seq: r.get(0)?,
                at: r.get(1)?,
                actor: r.get(2)?,
                setting: r.get(3)?,
                old_value: r.get(4)?,
                new_value: r.get(5)?,
                request_id: r.get(6)?,
                admin_auth: auth_of(&body),
            },
            body,
            r.get(8)?,
            r.get(9)?,
        ))
    }

    /// The stored body is the body of the columns, and parses as the same value.
    fn whole(&self, body: &str) -> bool {
        let built = self.body();
        body.len() <= MAX_BODY_BYTES
            && spud_proto::canonical::to_string(&built) == body
            && spud_proto::strict::parse(body.as_bytes(), &Limits::with_max_bytes(MAX_BODY_BYTES)).is_ok_and(|p| p == built)
    }
}

/// The unlock a stored body names. One that does not read as an unlock is left out, and the body
/// then is not the row's ([`Row::whole`]).
fn auth_of(body: &str) -> Option<AdminAuth> {
    if body.len() > MAX_BODY_BYTES {
        return None;
    }
    let body = spud_proto::strict::parse(body.as_bytes(), &Limits::with_max_bytes(MAX_BODY_BYTES)).ok()?;
    AdminAuth::from_value(body.as_object()?.get("admin_auth")?)
}

const SELECT: &str = "SELECT seq,at,actor,setting,old_value,new_value,request_id,body,previous,hash FROM changes";

fn format_ok(conn: &Connection) -> Result<()> {
    let format: Option<String> = conn.query_row("SELECT value FROM inbox WHERE key='format'", [], |r| r.get(0)).optional()?;
    if format.as_deref() != Some(FORMAT) {
        return Err(integrity());
    }
    Ok(())
}

/// Check every row in order: its place, its link, its body, its hash. Returns `(requests, head)`.
pub fn verify_conn(conn: &Connection) -> Result<(u64, Sha256Hex)> {
    format_ok(conn)?;
    let mut stmt = conn.prepare(&format!("{SELECT} ORDER BY seq"))?;
    let mut rows = stmt.query([])?;
    let mut previous = Sha256Hex::zero();
    let mut n = 0u64;
    while let Some(r) = rows.next()? {
        n += 1;
        let (row, body, prev, hash) = Row::of(r)?;
        if n > MAX_CHANGES || u64::try_from(row.seq).ok() != Some(n) || prev != previous.as_str() || !row.whole(&body) {
            return Err(integrity());
        }
        let expect = operator_audit_hash(&row.body(), &previous);
        if expect.as_str() != hash {
            return Err(integrity());
        }
        previous = expect;
    }
    Ok((n, previous))
}

/// One request as its consumer (the manager) reads it, checked by the chain's rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainedChange {
    /// Its place in the chain.
    pub seq: u64,
    /// When it was asked (Unix seconds, the console's clock).
    pub at: i64,
    /// Who, from the session's ticket.
    pub actor: String,
    /// The setting's id.
    pub setting: String,
    /// The value in force as the page showed it.
    pub old_value: String,
    /// The value asked for.
    pub new_value: String,
    /// The admin unlock it was asked under, if any.
    pub admin_auth: Option<AdminAuth>,
    /// This row's hash: the next row's `previous`.
    pub hash: Sha256Hex,
}

/// What [`read_after`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadAfter {
    /// The requests after the given one, in order, each checked; at most the limit asked.
    pub changes: Vec<ChainedChange>,
    /// The first place where the chain does not hold, if one was met. Nothing at or after it is
    /// in `changes`.
    pub broken_at: Option<u64>,
}

/// The requests after request `after_seq` (0: from the first), whose hash the reader kept as
/// `after_hash`, at most `limit`, each checked by the rule of [`verify_conn`]; reading stops at
/// the first row that fails ([`ReadAfter::broken_at`]). The same contract as
/// [`crate::answers::read_after`].
pub fn read_after(conn: &Connection, after_seq: u64, after_hash: &Sha256Hex, limit: usize) -> Result<ReadAfter> {
    format_ok(conn)?;
    if after_seq == 0 && !after_hash.is_zero() {
        return Err(integrity());
    }
    let mut out = ReadAfter::default();
    let start = i64::try_from(after_seq).map_err(|_| integrity())?;
    let wanted = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(i64::from(after_seq > 0));
    let mut stmt = conn.prepare(&format!("{SELECT} WHERE seq>=? ORDER BY seq LIMIT ?"))?;
    let mut rows = stmt.query(params![start.max(1), wanted])?;
    let mut previous = after_hash.clone();
    let mut expected = after_seq;
    let mut anchored = after_seq == 0;
    while let Some(r) = rows.next()? {
        let (row, body, prev, hash) = Row::of(r)?;
        let whole = row.whole(&body);
        if !anchored {
            let own_previous = Sha256Hex::parse(&prev).ok();
            let holds = u64::try_from(row.seq).ok() == Some(after_seq)
                && whole
                && hash == after_hash.as_str()
                && own_previous.is_some_and(|p| operator_audit_hash(&row.body(), &p).as_str() == hash);
            if !holds {
                out.broken_at = Some(after_seq);
                return Ok(out);
            }
            anchored = true;
            continue;
        }
        expected += 1;
        let holds = expected <= MAX_CHANGES
            && u64::try_from(row.seq).ok() == Some(expected)
            && prev == previous.as_str()
            && whole
            && operator_audit_hash(&row.body(), &previous).as_str() == hash;
        if !holds {
            out.broken_at = Some(expected);
            break;
        }
        previous = operator_audit_hash(&row.body(), &previous);
        out.changes.push(ChainedChange {
            seq: expected,
            at: row.at,
            actor: row.actor,
            setting: row.setting,
            old_value: row.old_value,
            new_value: row.new_value,
            admin_auth: row.admin_auth,
            hash: previous.clone(),
        });
    }
    if !anchored {
        out.broken_at = Some(after_seq);
    }
    Ok(out)
}

/// The inbox, opened for writing. Opened per request and dropped after.
pub struct ChangeInbox {
    db: spud_store::Db,
}

impl ChangeInbox {
    /// Open (creating it owner-only if missing; its folder must be private) the inbox.
    pub fn open(path: &Path) -> Result<Self> {
        let db_path = DbPath::new(path)?;
        // A rollback journal, not a write-ahead log: the manager opens it read-only.
        let opts = OpenOptions { max_bytes: Some(MAX_STORE_BYTES), ..OpenOptions::python_shared() };
        let db = open_rw(&db_path, &opts)?;
        db.execute_batch(SCHEMA)?;
        db.execute("INSERT INTO inbox VALUES('format',?) ON CONFLICT(key) DO NOTHING", [FORMAT])?;
        Ok(ChangeInbox { db })
    }

    /// The raw connection (tests).
    pub fn conn(&self) -> &Connection {
        self.db.conn()
    }

    /// Check the whole chain.
    pub fn verify(&self) -> Result<(u64, Sha256Hex)> {
        verify_conn(self.db.conn())
    }

    /// Whether a request id is recorded already.
    pub fn has_request(&self, request_id: &str) -> Result<bool> {
        let n: i64 = self.db.query_row("SELECT count(*) FROM changes WHERE request_id=?", [request_id], |r| r.get(0))?;
        Ok(n > 0)
    }

    /// The setting and the old value of the request recorded under an id.
    pub fn request(&self, request_id: &str) -> Result<Option<(String, String)>> {
        Ok(self.db.query_row("SELECT setting,old_value FROM changes WHERE request_id=?", [request_id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?)
    }

    /// Record one request by `actor` at `now`. A request id seen before returns the first
    /// request and writes nothing; the same id with other contents is refused.
    pub fn record(&mut self, change: &NewChange, actor: &str, now: f64) -> Result<Recorded> {
        self.record_capped(change, actor, now, MAX_CHANGES)
    }

    /// [`Self::record`], for a request made under an admin unlock, which it then carries. A
    /// legacy unlock ([`AdminAuth::is_legacy`]) is refused: every new request carries all five
    /// fields.
    pub fn record_unlocked(&mut self, change: &NewChange, actor: &str, now: f64, auth: &AdminAuth) -> Result<Recorded> {
        if auth.is_legacy() {
            return Err(ConsoleError::new(403, "admin_unlock_required"));
        }
        self.record_row(change, actor, now, MAX_CHANGES, Some(auth.clone()))
    }

    /// Keep each of `ids` as a revoked unlock at `now`, in one write ([`record_admin_revocation`]),
    /// and let go of those revoked so long ago that nothing made under them could still be taken.
    pub fn revoke_unlocks(&mut self, ids: &[String], now: i64) -> Result<()> {
        let tx = self.db.immediate()?;
        for id in ids {
            record_admin_revocation(&tx, id, now)?;
        }
        tx.execute("DELETE FROM admin_revocations WHERE revoked_at<?", [now.saturating_sub(REVOCATION_KEPT_SECONDS)])?;
        tx.commit()?;
        Ok(())
    }

    fn record_capped(&mut self, change: &NewChange, actor: &str, now: f64, cap: u64) -> Result<Recorded> {
        self.record_row(change, actor, now, cap, None)
    }

    fn record_row(&mut self, change: &NewChange, actor: &str, now: f64, cap: u64, auth: Option<AdminAuth>) -> Result<Recorded> {
        if !(1..=64).contains(&actor.len()) || actor.chars().any(char::is_control) {
            return Err(ConsoleError::new(400, "invalid_change"));
        }
        let request_sha = change.request_sha256();
        let tx = self.db.immediate()?;
        let (count, previous) = verify_conn(&tx)?;
        let prior: Option<(i64, String, String)> = tx
            .query_row("SELECT seq,actor,request_sha256 FROM changes WHERE request_id=?", [&change.request_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        if let Some((seq, prior_actor, prior_sha)) = prior {
            if prior_actor != actor || prior_sha != request_sha.as_str() {
                return Err(ConsoleError::new(409, "request_conflict"));
            }
            tx.commit()?;
            return Ok(Recorded { seq: u64::try_from(seq).map_err(|_| integrity())?, replayed: true });
        }
        // Checked after the replay, so a request recorded before still answers the same.
        change.check()?;
        let auth = auth.filter(|_| is_admin_setting(&change.setting));
        let at = now.floor() as i64;
        let live = match auth.as_ref() {
            Some(a) => !a.is_legacy() && a.held_at(at) && a.signed_in_fresh_at(at) && !is_admin_revoked(&tx, &a.unlock_id)?,
            None => false,
        };
        if is_admin_setting(&change.setting) && !live {
            return Err(ConsoleError::new(403, "admin_unlock_required"));
        }
        if count >= cap.min(MAX_CHANGES) {
            return Err(ConsoleError::new(507, "change_inbox_full"));
        }
        let row = Row {
            seq: i64::try_from(count + 1).map_err(|_| integrity())?,
            at: now.floor() as i64,
            actor: actor.to_owned(),
            setting: change.setting.clone(),
            old_value: change.old_value.clone(),
            new_value: change.new_value.clone(),
            request_id: change.request_id.clone(),
            admin_auth: auth,
        };
        let body = row.body();
        let hash = operator_audit_hash(&body, &previous);
        let inserted = tx.execute(
            "INSERT INTO changes VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            params![
                row.seq,
                row.at,
                row.actor,
                row.setting,
                row.old_value,
                row.new_value,
                row.request_id,
                request_sha.as_str(),
                spud_proto::canonical::to_string(&body),
                previous.as_str(),
                hash.as_str(),
            ],
        );
        match inserted {
            Ok(_) => {}
            Err(spud_store::rusqlite::Error::SqliteFailure(e, _)) if e.code == spud_store::rusqlite::ErrorCode::DiskFull => {
                return Err(ConsoleError::new(507, "change_inbox_full"));
            }
            Err(e) => return Err(e.into()),
        }
        tx.commit()?;
        Ok(Recorded { seq: count + 1, replayed: false })
    }
}

/// The newest request for each setting, read-only, never creating the file (a missing inbox has
/// none): for the page to say a request waits for the manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// Its place in the inbox.
    pub seq: u64,
    /// When it was asked.
    pub at: i64,
    /// The setting.
    pub setting: String,
    /// The value asked for.
    pub new_value: String,
}

/// [`Asked`] for each setting of the allow-list that has a request.
pub fn newest_asked(path: &Path) -> Result<Vec<Asked>> {
    let db_path = DbPath::new(path)?;
    let db = match open_ro(&db_path, &OpenOptions::read_only()) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for setting in CHANGEABLE.into_iter().chain([BIG_PER_HOUR]).chain(ADMIN_SETTINGS).chain(DESK_SETTINGS).chain(MODE_SETTINGS) {
        let row: Option<(i64, i64, String)> = db
            .query_row(
                "SELECT seq,at,new_value FROM changes WHERE setting=? ORDER BY seq DESC LIMIT 1",
                [setting],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((seq, at, new_value)) = row {
            out.push(Asked { seq: u64::try_from(seq).map_err(|_| integrity())?, at, setting: setting.to_owned(), new_value });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    fn change(rid: &str) -> NewChange {
        NewChange { setting: DAILY_HOUR.into(), old_value: "14".into(), new_value: "7".into(), request_id: rid.into() }
    }

    const RID1: &str = "00000000-0000-4000-8000-000000000001";

    #[test]
    fn the_allow_list_is_exactly_the_hour_and_the_two_budgets() {
        assert_eq!(CHANGEABLE, ["messages.daily", "models.second.max_per_hour", "models.front.max_per_hour"]);
        for id in CHANGEABLE {
            assert!(bounds(id).is_some(), "{id}");
        }
        // Never: a switch, a mode, an input, a path, a secret, a model, a permit, sign-in.
        for never in [
            "closing.site_binding",
            "actions.block_address",
            "models.review",
            "models.second.mode",
            "models.front.mode",
            "cases.mode",
            "inputs.source",
            "models.second.permit_file",
            "models.second.profile",
            "access.sign_in",
            "access.answer_inbox",
            "messages.phone",
            "display.finish",
            "display.accent",
            "display.motion",
        ] {
            assert!(bounds(never).is_none(), "{never}");
            let c = NewChange { setting: never.into(), ..change(RID1) };
            assert_eq!(c.check().unwrap_err().code(), "setting_not_changeable", "{never}");
        }
    }

    #[test]
    fn values_out_of_range_or_malformed_are_refused() {
        assert!(change(RID1).check().is_ok());
        for (setting, value) in [(DAILY_HOUR, "24"), (DAILY_HOUR, "07"), (DAILY_HOUR, "-1"), (DAILY_HOUR, "x"), (SECOND_PER_HOUR, "0"),
            (SECOND_PER_HOUR, "3601"), (FRONT_PER_HOUR, "3601"), (BIG_PER_HOUR, "3601"), (FRONT_PER_HOUR, "")]
        {
            let c = NewChange { setting: setting.into(), new_value: value.into(), ..change(RID1) };
            assert_eq!(c.check().unwrap_err().code(), "invalid_change", "{setting} {value}");
        }
        assert_eq!(NewChange { new_value: "14".into(), ..change(RID1) }.check().unwrap_err().code(), "no_change");
        // Wave 34B: every line up to 3,600 an hour, the big model from 0.
        for (setting, value) in [(SECOND_PER_HOUR, "121"), (SECOND_PER_HOUR, "3600"), (FRONT_PER_HOUR, "3600"), (BIG_PER_HOUR, "0"), (BIG_PER_HOUR, "3600")] {
            assert!(NewChange { setting: setting.into(), old_value: "20".into(), new_value: value.into(), ..change(RID1) }.check().is_ok(), "{setting} {value}");
        }
        assert!(NewChange { old_value: NOT_SET.into(), ..change(RID1) }.check().is_ok());
        assert!(NewChange { old_value: "seven".into(), ..change(RID1) }.check().is_err());
        assert_eq!(value_words(DAILY_HOUR, "7"), "07:00 UTC");
        assert_eq!(value_words(FRONT_PER_HOUR, "1"), "1 call an hour");
        assert_eq!(value_words(DAILY_HOUR, NOT_SET), "not set");
    }

    #[test]
    fn not_set_is_where_a_desk_setting_starts_and_never_what_is_asked_for() {
        use crate::owner_requests::{Line3Target, OwnerRequest};
        // A value of each that reads.
        let values = [
            OwnerRequest::PlaybookPack(None),
            OwnerRequest::Line3(Line3Target::SecondModel),
            OwnerRequest::Away(Some((24, String::new()))),
            OwnerRequest::Maintenance(Some((30, String::new(), String::new()))),
            OwnerRequest::RoutineDraft { case: format!("evt-{}", "0123456789abcdef".repeat(4)), note: "The nightly backup".into() },
            OwnerRequest::Quiet(None),
        ];
        assert_eq!(values.iter().map(OwnerRequest::setting).collect::<Vec<_>>(), DESK_SETTINGS);
        let d = dir();
        let mut inbox = ChangeInbox::open(&d.path().join("console-changes.sqlite")).unwrap();
        let auth = AdminAuth { method: crate::admin::Method::Totp, unlocked_at: 1_000, expires: 1_900, unlock_id: crate::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: 1_000 };
        for (n, value) in values.iter().enumerate() {
            let setting = value.setting();
            let code = value.code().unwrap_or_else(|| panic!("{setting}"));
            let ask = |old: &str, new: &str, id: u32| NewChange { setting: setting.into(), old_value: old.into(), new_value: new.into(), request_id: format!("00000000-0000-4000-8000-00000000{id:02}{n:02}") };
            // From nothing asked before to a value: a request, and under the unlock it is taken.
            assert!(ask(NOT_SET, &code, 3).check().is_ok(), "{setting}");
            assert!(!inbox.record_unlocked(&ask(NOT_SET, &code, 3), "operator", 1_500.0, &auth).unwrap().replayed, "{setting}");
            // Back to "not set" is no request, whatever was there, and neither is anything else that does not read.
            for new in [NOT_SET, NOT_KNOWN, "", "{}", "on"] {
                assert_eq!(ask(&code, new, 4).check().unwrap_err().code(), "invalid_change", "{setting} {new}");
            }
            assert_eq!(inbox.record_unlocked(&ask(&code, NOT_SET, 4), "operator", 1_500.0, &auth).unwrap_err().code(), "invalid_change", "{setting}");
        }
        // Only the six that read were written.
        assert_eq!(inbox.verify().unwrap().0, 6);
        // The numbers, the switches and the models are as they were: none takes "not set" for a new value either.
        for setting in CHANGEABLE.into_iter().chain([BIG_PER_HOUR]).chain(ADMIN_SETTINGS) {
            let c = NewChange { setting: setting.into(), old_value: if is_number_setting(setting) { "1".into() } else { "on".into() }, new_value: NOT_SET.into(), request_id: RID1.into() };
            assert_eq!(c.check().unwrap_err().code(), "invalid_change", "{setting}");
        }
    }

    #[test]
    fn a_replayed_request_returns_the_first_and_writes_nothing() {
        let d = dir();
        let mut inbox = ChangeInbox::open(&d.path().join("console-changes.sqlite")).unwrap();
        assert_eq!(inbox.record(&change(RID1), "operator", 1000.0).unwrap(), Recorded { seq: 1, replayed: false });
        let before = inbox.verify().unwrap();
        assert_eq!(inbox.record(&change(RID1), "operator", 2000.0).unwrap(), Recorded { seq: 1, replayed: true });
        assert_eq!(inbox.verify().unwrap(), before);
        let other = NewChange { new_value: "8".into(), ..change(RID1) };
        assert_eq!(inbox.record(&other, "operator", 2000.0).unwrap_err().code(), "request_conflict");
        assert_eq!(inbox.record(&change(RID1), "someone", 2000.0).unwrap_err().code(), "request_conflict");
        assert_eq!(inbox.verify().unwrap().0, 1);
    }

    #[test]
    fn the_chain_holds_and_read_after_stops_at_a_break() {
        let d = dir();
        let path = d.path().join("console-changes.sqlite");
        let mut inbox = ChangeInbox::open(&path).unwrap();
        for n in 1..=3u64 {
            let c = NewChange { new_value: (n + 1).to_string(), ..change(&format!("00000000-0000-4000-8000-00000000010{n}")) };
            inbox.record(&c, "operator", 1000.0 + n as f64).unwrap();
        }
        let all = read_after(inbox.conn(), 0, &Sha256Hex::zero(), 10).unwrap();
        assert_eq!((all.changes.len(), all.broken_at), (3, None));
        assert_eq!(all.changes[2].hash, inbox.verify().unwrap().1);
        let rest = read_after(inbox.conn(), 1, &all.changes[0].hash, 10).unwrap();
        assert_eq!(rest.changes.iter().map(|c| c.seq).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(read_after(inbox.conn(), 1, &all.changes[1].hash, 10).unwrap().broken_at, Some(1));
        inbox.conn().execute("UPDATE changes SET new_value='23' WHERE seq=2", []).unwrap();
        assert_eq!(inbox.verify().unwrap_err().code(), "change_inbox_integrity");
        let broken = read_after(inbox.conn(), 0, &Sha256Hex::zero(), 10).unwrap();
        assert_eq!((broken.changes.len(), broken.broken_at), (1, Some(2)));
        // A tampered inbox takes no new request.
        assert!(inbox.record(&change("00000000-0000-4000-8000-000000000109"), "operator", 1.0).is_err());
        let asked = newest_asked(&path).unwrap();
        assert_eq!(asked.len(), 1);
        assert_eq!((asked[0].seq, asked[0].new_value.as_str()), (3, "4"));
    }

    #[test]
    fn a_full_inbox_refuses_and_a_missing_one_is_never_created_by_reading() {
        let d = dir();
        let path = d.path().join("console-changes.sqlite");
        assert!(newest_asked(&path).unwrap().is_empty());
        assert!(!path.exists());
        let mut inbox = ChangeInbox::open(&path).unwrap();
        for n in 1..=2u64 {
            let rid = format!("00000000-0000-4000-8000-00000000020{n}");
            assert_eq!(inbox.record_capped(&change(&rid), "operator", 1.0, 2).unwrap().seq, n);
        }
        let more = change("00000000-0000-4000-8000-000000000209");
        assert_eq!(inbox.record_capped(&more, "operator", 1.0, 2).unwrap_err().code(), "change_inbox_full");
        assert!(inbox.record_capped(&change("00000000-0000-4000-8000-000000000201"), "operator", 1.0, 2).unwrap().replayed);
    }
}
