//! Caps on closings and the daily sample, in trial (review 2026-11-27, decisions: "caps on
//! closings exist on paper only").
//!
//! **Caps.** `[closing]` of the site file sets two daily caps on what the closing step would
//! close: per machine (`max_per_machine_per_day`, default [`DEFAULT_PER_MACHINE`]) and per
//! pattern, one rule on any machine (`max_per_pattern_per_day`, default [`DEFAULT_PER_PATTERN`]).
//! Each time the closing step records a would-close ([`count_would_close`]) it counts, in the
//! closing ledger, that day's would-close rows of the same machine and of the same rule, this one
//! included; a row past either cap is counted in the closing step's day counts (`cap_machine_over`,
//! `cap_pattern_over`, `cap_any_over`). **In trial a cap changes nothing**: every class is held in
//! shadow, so nothing closes, and the count says only what a cap would have held back once a class
//! is live. Health (`closing.caps`) and the daily brief show the counts and the machines and rules
//! past a cap.
//!
//! **The daily sample.** Once a UTC day has ended, upkeep draws a bounded random sample of what
//! would have been closed that day for a person to check ([`draw_due`]), with the closing
//! library's own weighted draw (`spud_cases::autoclose::sampling::sample_day`, at most the policy's
//! `samples_per_day`, the riskiest class weighted up, a case never sampled twice): the chosen
//! ledger rows are marked `sampled_day`. Every draw is recorded in `manager_closing_samples` (the
//! day, when, the seed, how many rows there were and how many were set aside, and a note), and a
//! day with nothing to draw is recorded as such (`nothing_to_draw`). The seed is eight bytes from
//! the system's random source, recorded after the draw so the draw can be checked; without a
//! random source nothing is drawn and the day says `not_drawn:no_random` (never a guessable
//! seed). Days missed while the manager was down are drawn when it comes back, at most
//! [`CATCH_UP_DAYS`] back and never before this build first ran (`manager_closing_sample_start`).
//! The sample closes nothing and changes no class: it only marks rows for a person. Health
//! (`closing.samples`) lists the newest rows still waiting for a check, for the console: a row
//! whose case a person answered about (the owner or the coordinator, any answer) is no longer
//! waiting, and is counted in `answered_without_mark` when its ledger row has no review.
use crate::Result;
use serde::Deserialize;
use spud_cases::autoclose::{Policy, ledger, sampling};
use spud_store::rusqlite::{Connection, OptionalExtension, params};

/// Default cap of would-close decisions on one machine in one UTC day.
pub const DEFAULT_PER_MACHINE: u32 = 20;
/// Default cap of would-close decisions of one rule (on any machine) in one UTC day.
pub const DEFAULT_PER_PATTERN: u32 = 10;
/// Highest cap a site may set.
pub const MAX_CAP: u32 = 1000;
/// Missed days drawn after the manager comes back.
pub const CATCH_UP_DAYS: i64 = 7;
/// Rows waiting for a check listed in health.
pub const MAX_SHOWN: usize = 10;
/// Machines and rules past a cap listed in health and the brief.
pub const MAX_OVER_SHOWN: usize = 3;
/// Draw records kept, days.
pub const KEEP_DAYS: i64 = 35;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_closing_samples(day INTEGER PRIMARY KEY, \
     drawn_at REAL NOT NULL, seed TEXT NOT NULL, candidates INTEGER NOT NULL, chosen INTEGER NOT NULL, note TEXT NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_closing_sample_start(id INTEGER PRIMARY KEY CHECK(id=1), day INTEGER NOT NULL);";

/// `[closing]` of the site file.
///
/// ```toml
/// [closing]
/// max_per_machine_per_day = 20   # 1 to 1000; absent: 20
/// max_per_pattern_per_day = 10   # 1 to 1000; absent: 10
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingSection {
    /// Would-close decisions on one machine in one UTC day past which a cap would hold the rest.
    #[serde(default = "per_machine")]
    pub max_per_machine_per_day: u32,
    /// Would-close decisions of one rule, on any machine, in one UTC day past which a cap would
    /// hold the rest.
    #[serde(default = "per_pattern")]
    pub max_per_pattern_per_day: u32,
}

fn per_machine() -> u32 {
    DEFAULT_PER_MACHINE
}
fn per_pattern() -> u32 {
    DEFAULT_PER_PATTERN
}

impl Default for ClosingSection {
    fn default() -> Self {
        Self { max_per_machine_per_day: DEFAULT_PER_MACHINE, max_per_pattern_per_day: DEFAULT_PER_PATTERN }
    }
}

impl ClosingSection {
    /// Both caps 1 to [`MAX_CAP`].
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !(1..=MAX_CAP).contains(&self.max_per_machine_per_day) {
            return Err("closing.max_per_machine_per_day: out_of_range".into());
        }
        if !(1..=MAX_CAP).contains(&self.max_per_pattern_per_day) {
            return Err("closing.max_per_pattern_per_day: out_of_range".into());
        }
        Ok(())
    }
}

fn attached(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name=?1", [ledger::LEDGER_ALIAS], |r| r.get(0))?)
}

fn has_rule_code(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT count(*)>0 FROM pragma_table_info('auto_outcomes', ?1) WHERE name='rule_code'",
        [ledger::LEDGER_ALIAS],
        |r| r.get(0),
    )?)
}

/// Which caps a would-close is past.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Over {
    pub machine: bool,
    pub pattern: bool,
}

/// A would-close of the rule `(rule_id, rule_code)` on `asset` was just recorded on day `day`:
/// whether that day's would-close rows of the machine, or of the rule, are now past their caps.
/// Read-only; the caller counts the answer. Nothing when the ledger is not attached.
pub(crate) fn count_would_close(
    conn: &Connection,
    caps: &ClosingSection,
    day: i64,
    asset: &str,
    rule_id: u32,
    rule_code: Option<&str>,
) -> Result<Over> {
    if !attached(conn)? {
        return Ok(Over::default());
    }
    let machine: i64 = conn
        .prepare_cached(
            "SELECT count(*) FROM closings.auto_outcomes WHERE day=?1 AND outcome='would_close' AND asset_id=?2",
        )?
        .query_row(params![day, asset], |r| r.get(0))?;
    let pattern: i64 = if has_rule_code(conn)? {
        conn.prepare_cached(
            "SELECT count(*) FROM closings.auto_outcomes WHERE day=?1 AND outcome='would_close' AND rule_id=?2 \
             AND coalesce(rule_code,'')=?3",
        )?
        .query_row(params![day, rule_id, rule_code.unwrap_or("")], |r| r.get(0))?
    } else {
        conn.prepare_cached("SELECT count(*) FROM closings.auto_outcomes WHERE day=?1 AND outcome='would_close' AND rule_id=?2")?
            .query_row(params![day, rule_id], |r| r.get(0))?
    };
    Ok(Over {
        machine: machine > i64::from(caps.max_per_machine_per_day),
        pattern: pattern > i64::from(caps.max_per_pattern_per_day),
    })
}

/// Names with their would-close rows.
pub(crate) type Counted = Vec<(String, i64)>;

/// The machines and the rules past a cap on `day`, most first, at most [`MAX_OVER_SHOWN`] each:
/// `(machines, rules)` as `(name, would-close rows)`. Read-only.
pub(crate) fn over_on(conn: &Connection, caps: &ClosingSection, day: i64) -> Result<(Counted, Counted)> {
    if !attached(conn)? {
        return Ok((Vec::new(), Vec::new()));
    }
    let limit = MAX_OVER_SHOWN as i64;
    let machines = {
        let mut s = conn.prepare(
            "SELECT asset_id,count(*) AS n FROM closings.auto_outcomes WHERE day=?1 AND outcome='would_close' \
             GROUP BY asset_id HAVING n>?2 ORDER BY n DESC,asset_id LIMIT ?3",
        )?;
        let rows = s.query_map(params![day, caps.max_per_machine_per_day, limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<std::result::Result<Vec<(String, i64)>, _>>()?
    };
    let code = if has_rule_code(conn)? { "rule_code" } else { "NULL" };
    let rules = {
        let mut s = conn.prepare(&format!(
            "SELECT rule_id,{code},count(*) AS n FROM closings.auto_outcomes WHERE day=?1 AND outcome='would_close' \
             GROUP BY rule_id,{code} HAVING n>?2 ORDER BY n DESC,rule_id LIMIT ?3"
        ))?;
        let rows = s.query_map(params![day, caps.max_per_pattern_per_day, limit], |r| {
            let id: i64 = r.get(0)?;
            let code: Option<String> = r.get(1)?;
            Ok((code.unwrap_or_else(|| id.to_string()), r.get(2)?))
        })?;
        rows.collect::<std::result::Result<Vec<(String, i64)>, _>>()?
    };
    Ok((machines, rules))
}

/// Eight bytes from the system's random source, or `None`.
fn random_seed() -> Option<u64> {
    use std::io::Read;
    let mut bytes = [0_u8; 8];
    let mut file = std::fs::File::open("/dev/urandom").ok()?;
    file.read_exact(&mut bytes).ok()?;
    Some(u64::from_be_bytes(bytes))
}

/// One day's draw as recorded.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Draw {
    pub day: i64,
    pub drawn_at: f64,
    pub candidates: i64,
    pub chosen: i64,
    pub note: String,
}

/// Note the first day this build ran (once; the daily sample is never drawn for an earlier day).
pub(crate) fn mark_start(tx: &Connection, today: i64) -> Result<()> {
    tx.execute("INSERT OR IGNORE INTO manager_closing_sample_start(id,day) VALUES(1,?1)", [today])?;
    Ok(())
}

/// Draw each complete day not drawn yet, from the later of the day this build first ran and
/// [`CATCH_UP_DAYS`] ago, up to yesterday, in the caller's transaction on the queue (ledger
/// attached). `seed` gives the seed of each draw (the system's random source in the live
/// manager). Returns how many days were drawn. Prunes draw records past [`KEEP_DAYS`].
pub(crate) fn draw_due(
    tx: &Connection,
    policy: &Policy,
    today: i64,
    now: f64,
    seed: &mut dyn FnMut() -> Option<u64>,
) -> Result<u32> {
    if !attached(tx)? {
        return Ok(0);
    }
    tx.execute_batch(SCHEMA)?;
    mark_start(tx, today)?;
    let start: i64 = tx.query_row("SELECT day FROM manager_closing_sample_start WHERE id=1", [], |r| r.get(0))?;
    tx.execute("DELETE FROM manager_closing_samples WHERE day<?1", [today.saturating_sub(KEEP_DAYS)])?;
    let mut drawn = 0;
    for day in start.max(today.saturating_sub(CATCH_UP_DAYS))..today {
        let done: bool = tx.query_row("SELECT count(*)>0 FROM manager_closing_samples WHERE day=?1", [day], |r| r.get(0))?;
        if done {
            continue;
        }
        let candidates: i64 = tx.query_row(
            "SELECT count(*) FROM closings.auto_outcomes WHERE day=?1 AND reopened_at IS NULL AND review IS NULL",
            [day],
            |r| r.get(0),
        )?;
        let late = day < today.saturating_sub(1);
        let (seed_text, chosen, note) = if candidates == 0 {
            (String::new(), 0, "nothing_to_draw".to_owned())
        } else {
            match seed() {
                None => (String::new(), 0, "not_drawn:no_random".to_owned()),
                Some(s) => {
                    tx.execute_batch("SAVEPOINT closing_sample")?;
                    match sampling::sample_day(tx, ledger::Loc::Attached, day, s, policy) {
                        Ok(rows) => {
                            tx.execute_batch("RELEASE closing_sample")?;
                            let note = if late { "drawn_late" } else { "drawn" };
                            (format!("{s:016x}"), rows.len() as i64, note.to_owned())
                        }
                        Err(e) => {
                            tx.execute_batch("ROLLBACK TO closing_sample; RELEASE closing_sample")?;
                            (format!("{s:016x}"), 0, format!("not_drawn:{}", e.code()))
                        }
                    }
                }
            }
        };
        tx.execute(
            "INSERT INTO manager_closing_samples(day,drawn_at,seed,candidates,chosen,note) VALUES(?1,?2,?3,?4,?5,?6)",
            params![day, now, seed_text, candidates, chosen, note],
        )?;
        drawn += 1;
    }
    Ok(drawn)
}

/// [`draw_due`] with the system's random source.
pub(crate) fn draw_due_now(tx: &Connection, policy: &Policy, today: i64, now: f64) -> Result<u32> {
    draw_due(tx, policy, today, now, &mut random_seed)
}

fn table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))?)
}

/// The draw recorded for `day`, if any. Read-only.
pub(crate) fn draw_of(conn: &Connection, day: i64) -> Result<Option<Draw>> {
    if !table(conn, "manager_closing_samples")? {
        return Ok(None);
    }
    Ok(conn
        .query_row("SELECT day,drawn_at,candidates,chosen,note FROM manager_closing_samples WHERE day=?1", [day], |r| {
            Ok(Draw { day: r.get(0)?, drawn_at: r.get(1)?, candidates: r.get(2)?, chosen: r.get(3)?, note: r.get(4)? })
        })
        .optional()?)
}

/// The first day draws were made for, if this build ever drew.
pub(crate) fn start_day(conn: &Connection) -> Result<Option<i64>> {
    if !table(conn, "manager_closing_sample_start")? {
        return Ok(None);
    }
    Ok(conn.query_row("SELECT day FROM manager_closing_sample_start WHERE id=1", [], |r| r.get(0)).optional()?)
}

/// The `samples` object of the closing step's health: the newest draws, and the newest rows set
/// aside and still waiting for a check (for the console's cards). Small and bounded.
pub(crate) fn health(conn: &Connection) -> Result<serde_json::Value> {
    if !table(conn, "manager_closing_samples")? || !attached(conn)? {
        return Ok(serde_json::json!({"state": "not_drawn_yet", "closes_nothing": true}));
    }
    let mut draws = Vec::new();
    {
        let mut s = conn.prepare("SELECT day,drawn_at,candidates,chosen,note FROM manager_closing_samples ORDER BY day DESC LIMIT 3")?;
        let rows = s.query_map([], |r| {
            Ok(serde_json::json!({"day": r.get::<_, i64>(0)?, "drawn_at": r.get::<_, f64>(1)?,
                "candidates": r.get::<_, i64>(2)?, "chosen": r.get::<_, i64>(3)?, "note": r.get::<_, String>(4)?}))
        })?;
        for row in rows {
            draws.push(row?);
        }
    }
    // A sampled row leaves the list once a person answered about its case, whoever and whatever
    // the answer (a "right" or an "action would have been wrong" leaves no mark on the ledger row,
    // only a disagreement does). What counts is unchanged ([`crate::checks`]).
    let answered = answered_sql(conn)?;
    let waiting: i64 = conn.query_row(
        &format!(
            "SELECT count(*) FROM closings.auto_outcomes o WHERE o.sampled_day IS NOT NULL AND o.review IS NULL \
             AND o.reopened_at IS NULL AND NOT {answered}"
        ),
        [],
        |r| r.get(0),
    )?;
    let answered_count: i64 = conn.query_row(
        &format!(
            "SELECT count(*) FROM closings.auto_outcomes o WHERE o.sampled_day IS NOT NULL AND o.review IS NULL \
             AND o.reopened_at IS NULL AND {answered}"
        ),
        [],
        |r| r.get(0),
    )?;
    let mut rows = Vec::new();
    {
        let mut s = conn.prepare(&format!(
            "SELECT o.case_id,o.class,o.day,o.sampled_day FROM closings.auto_outcomes o WHERE o.sampled_day IS NOT NULL \
             AND o.review IS NULL AND o.reopened_at IS NULL AND NOT {answered} ORDER BY o.sampled_day DESC,o.seq DESC LIMIT ?1"
        ))?;
        let found = s.query_map([MAX_SHOWN as i64], |r| {
            Ok(serde_json::json!({"case_id": r.get::<_, String>(0)?, "class": r.get::<_, String>(1)?,
                "day": r.get::<_, i64>(2)?, "sampled_day": r.get::<_, i64>(3)?}))
        })?;
        for row in found {
            rows.push(row?);
        }
    }
    Ok(serde_json::json!({
        "closes_nothing": true,
        "start_day": start_day(conn)?,
        "draws": draws,
        "waiting_for_check": waiting,
        "waiting": rows,
        // Sampled rows a person answered about without a disagreement (no mark on the ledger).
        "answered_without_mark": answered_count,
    }))
}

/// An SQL condition over a ledger row `o`: a person (the owner in the console, or the
/// coordinator) answered about its case. Only the tables that exist are asked.
fn answered_sql(conn: &Connection) -> Result<String> {
    let mut parts = Vec::new();
    for source in ["manager_owner_checks", "manager_coordinator_checks"] {
        if table(conn, source)? {
            // Not correlated: the answered cases are read once per statement (no index needed).
            // Line 3's advice is no person's answer (Astra R1 of Wave 33, P1 #1).
            let people = if source == "manager_owner_checks" { format!(" WHERE {}", crate::owner_checks::HUMAN_ONLY) } else { String::new() };
            parts.push(format!("o.case_id IN (SELECT case_id FROM {source}{people})"));
        }
    }
    Ok(if parts.is_empty() { "0".to_owned() } else { format!("({})", parts.join(" OR ")) })
}

/// The daily brief's `closing_caps` for one UTC day: the would-closes past a cap (the closing
/// step's day counts) with the machines and rules past one, and the sample drawn for the day.
/// `None` when the closing step never ran with this build (no draw table and no ledger), so a
/// brief of such a state is exactly as before. Read-only.
pub(crate) fn brief_counts(conn: &Connection, caps: &ClosingSection, day: i64) -> Result<Option<serde_json::Value>> {
    if !table(conn, "manager_closing_sample_start")? || !table(conn, "manager_closing_days")? {
        return Ok(None);
    }
    let named = |name: &str| -> Result<i64> {
        Ok(conn
            .query_row("SELECT value FROM manager_closing_days WHERE day=?1 AND name=?2", params![day, name], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    };
    let (machines, rules) = over_on(conn, caps, day)?;
    let listed = |list: Vec<(String, i64)>, key: &str| -> Vec<serde_json::Value> {
        list.into_iter().map(|(name, n)| serde_json::json!({key: name, "would_close": n})).collect()
    };
    let start = start_day(conn)?;
    let sample = match draw_of(conn, day)? {
        Some(d) => serde_json::json!({"state": d.note, "drawn_at": d.drawn_at, "candidates": d.candidates, "chosen": d.chosen}),
        None if start.is_some_and(|s| day < s) => serde_json::json!({"state": "before_draws_began"}),
        None => serde_json::json!({"state": "not_drawn"}),
    };
    Ok(Some(serde_json::json!({
        "mode": "trial",
        "closes_nothing": true,
        "max_per_machine_per_day": caps.max_per_machine_per_day,
        "max_per_pattern_per_day": caps.max_per_pattern_per_day,
        "over": {"machine": named("cap_machine_over")?, "pattern": named("cap_pattern_over")?, "any": named("cap_any_over")?},
        "machines_over": listed(machines, "machine"),
        "rules_over": listed(rules, "rule"),
        "sample": sample,
    })))
}

/// The brief's text lines for `closing_caps` (each machine already named by the brief's builder,
/// under `name`).
pub(crate) fn brief_lines(section: &serde_json::Value) -> Vec<String> {
    let n = |v: &serde_json::Value| v.as_i64().map_or("not available".to_owned(), |n| n.to_string());
    let mut lines = Vec::new();
    let over = &section["over"];
    let mut caps = format!(
        "- Caps on closing (trial, they close nothing): {} would-closes were past a cap ({} past the {} a machine, {} past the {} a rule).",
        n(&over["any"]),
        n(&over["machine"]),
        n(&section["max_per_machine_per_day"]),
        n(&over["pattern"]),
        n(&section["max_per_pattern_per_day"]),
    );
    let machines: Vec<String> = section["machines_over"]
        .as_array()
        .into_iter()
        .flatten()
        .take(MAX_OVER_SHOWN)
        .filter_map(|m| Some(format!("{} ({})", m["name"].as_str()?, m["would_close"].as_i64()?)))
        .collect();
    if !machines.is_empty() {
        caps.push_str(&format!(" Machines past it: {}.", machines.join(", ")));
    }
    let rules: Vec<String> = section["rules_over"]
        .as_array()
        .into_iter()
        .flatten()
        .take(MAX_OVER_SHOWN)
        .filter_map(|r| {
            let rule = r["rule"].as_str().filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))?;
            Some(format!("rule {rule} ({})", r["would_close"].as_i64()?))
        })
        .collect();
    if !rules.is_empty() {
        caps.push_str(&format!(" Rules past it: {}.", rules.join(", ")));
    }
    lines.push(caps);
    let sample = &section["sample"];
    lines.push(match sample["state"].as_str() {
        Some("drawn" | "drawn_late") => format!(
            "- Daily sample: {} of {} would-close decisions set aside for a person to check{}.",
            n(&sample["chosen"]),
            n(&sample["candidates"]),
            if sample["state"] == "drawn_late" { " (drawn late: the manager was not running)" } else { "" },
        ),
        Some("nothing_to_draw") => "- Daily sample: none drawn, nothing would have been closed.".to_owned(),
        Some("before_draws_began") => "- Daily sample: none, the manager did not draw samples yet on this day.".to_owned(),
        Some("not_drawn") => "- Daily sample: not drawn for this day (the manager did not draw it in time).".to_owned(),
        Some(other) if other.starts_with("not_drawn:") => {
            format!("- Daily sample: not drawn for this day ({}).", other.trim_start_matches("not_drawn:"))
        }
        _ => "- Daily sample: not available.".to_owned(),
    });
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn the_section_has_defaults_and_bounds() {
        let parse = |t: &str| toml::from_str::<ClosingSection>(t).map_err(|_| "parse".to_owned()).and_then(|s| s.validate().map(|()| s));
        assert_eq!(parse("").unwrap(), ClosingSection::default());
        assert_eq!(parse("").unwrap().max_per_machine_per_day, 20);
        assert_eq!(parse("max_per_pattern_per_day = 3\n").unwrap().max_per_pattern_per_day, 3);
        assert!(parse("max_per_machine_per_day = 0\n").is_err());
        assert!(parse("max_per_pattern_per_day = 1001\n").is_err());
        assert!(parse("closes = true\n").is_err());
    }
}
