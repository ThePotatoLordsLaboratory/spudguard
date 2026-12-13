//! What explains a changed file, when something does: the package manager's actions on the same
//! machine around the change, and the file's own answer from the package database (the sensor's
//! `package_activity` records and the `owner_package` fields of a file-watch record, spud-agent
//! `docs/PACKAGE-ACTIVITY.md`). **Shown only.** Nothing here is read by the deciding step, the
//! folding step, the closing step, the case level, the reserved lane or any playbook: it is
//! called from the console's case page and from the daily brief's listed lines, both read-only.
//! `matches_package: true` never closes a case and never lowers anything; a log whose `origin` is
//! `unverified` is shown as "could be written by others" and never as an explanation.
//!
//! **The window** ([`BEFORE_MS`], [`AFTER_MS`]): from two minutes before the change to ten seconds
//! after it, by the times the sensor read each record (`observed_ms`). The file watch sends a
//! change after one second of quiet (at most five; a writer that never closes, thirty), while the
//! package log is read every second, so the log's lines of the same moment come before the change
//! or within a few seconds after it. A package's settings script (for example the one that rewrites
//! the PAM files) runs after dpkg logs that package's `configure`, and in a large upgrade the
//! unpack lines can come a minute or more before: hence two minutes before, and only ten seconds
//! after. dpkg's own times are local with no zone (`log_ms` null), so they are never compared.
//!
//! **What is looked at**: the evidence store's records of the same device stored at most
//! [`SCAN_BEFORE`] rows before the file-watch record and [`SCAN_AFTER`] after it, of source `tail`,
//! whose bytes hold the word `package_activity`; at most [`RUNS_READ`] of them are decoded. Each
//! is checked again (fixed manager, origin, action and state words; package names, versions and
//! architectures in the sensor's own character sets and lengths) or left out and counted.
//! What a record holds is data from a watched machine: it is never followed.
use crate::Result;
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};

/// The window: this many milliseconds before the change, and after it.
pub const BEFORE_MS: i64 = 120_000;
pub const AFTER_MS: i64 = 10_000;
/// Evidence rows looked at, stored before and after the file-watch record.
pub const SCAN_BEFORE: i64 = 4_096;
pub const SCAN_AFTER: i64 = 1_024;
/// Package records decoded at most.
pub const RUNS_READ: usize = 64;
/// Actions put into words; the rest are counted.
pub const ACTIONS_SHOWN: usize = 4;
/// The sentence said with every package answer.
pub const WEAK_DATABASE: &str = "A match with the package database is weak evidence: whoever can write as root can rewrite the database too.";
/// The sentence said with every package log line.
pub const WEAK_LOG: &str = "A package log line is weak evidence too: root can write any line in it.";
/// The words for a log that others could write.
pub const OTHERS_COULD_WRITE: &str = "the log could be written by others, so this does not explain the change";

const DPKG_ACTIONS: [&str; 7] = ["install", "upgrade", "remove", "purge", "configure", "trigproc", "status"];
const PACMAN_ACTIONS: [&str; 5] = ["installed", "removed", "reinstalled", "upgraded", "downgraded"];
const DPKG_STATES: [&str; 8] =
    ["not-installed", "config-files", "half-installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending", "installed"];
const CHECKS: [&str; 13] = [
    "compared",
    "not_listed",
    "no_checksum",
    "obsolete_conffile",
    "not_hashed",
    "too_large",
    "budget",
    "changed",
    "index_stale",
    "index_partial",
    "index_building",
    "index_refused",
    "removed",
];

/// One action of the package manager, as the sensor sent it and checked again here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    pub action: &'static str,
    pub package: String,
    pub state: Option<&'static str>,
    pub old: Option<String>,
    pub new: Option<String>,
}

/// One `package_activity` record: when the sensor read it, which manager, what the log's origin
/// is worth, and its actions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub at_ms: i64,
    pub manager: &'static str,
    /// `root`, `root_file` or `unverified`.
    pub origin: &'static str,
    pub actions: Vec<Action>,
}

/// The file's own answer from the package database (the file-watch record's fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub package: Option<String>,
    /// More than one package lists the path: how many.
    pub packages: Option<u64>,
    /// `true`, `false`, or `None` for "unknown" (or absent).
    pub matches: Option<bool>,
    /// Why (one of the sensor's fixed words), when it said.
    pub check: Option<&'static str>,
}

/// What is shown beside a file change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageContext {
    /// When the change was seen (the file-watch record's `observed_ms`).
    pub change_ms: i64,
    /// The package records in the window, oldest first.
    pub runs: Vec<Run>,
    /// Package records left out: not of the checked shape, a repeat, or past [`RUNS_READ`].
    pub left_out: u64,
    /// The file's answer, when the record carries one (only on a dpkg machine).
    pub owner: Option<Owner>,
}

fn text<'a>(m: &'a Map, key: &str) -> Option<&'a str> {
    m.get(key).and_then(Value::as_str)
}

fn package_ok(p: &str) -> bool {
    (1..=128).contains(&p.len())
        && !p.starts_with(['-', '.'])
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.' | b'_' | b'@'))
}

fn version_ok(v: &str) -> bool {
    (1..=128).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b':' | b'_' | b'-'))
}

/// `null` is no version; anything else must be a version. `None`: not of that shape.
fn version(v: Option<&Value>) -> Option<Option<String>> {
    match v {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(s)) if version_ok(s) => Some(Some(s.clone())),
        _ => None,
    }
}

fn action_of(manager: &str, v: &Value) -> Option<Action> {
    let m = v.as_object()?;
    let words: &[&'static str] = if manager == "dpkg" { &DPKG_ACTIONS } else { &PACMAN_ACTIONS };
    let action = words.iter().copied().find(|w| Some(*w) == text(m, "action"))?;
    let package = text(m, "package").filter(|p| package_ok(p))?.to_owned();
    let state = match m.get("state") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(DPKG_STATES.iter().copied().find(|w| *w == s.as_str())?),
        Some(_) => return None,
    };
    Some(Action { action, package, state, old: version(m.get("old"))?, new: version(m.get("new"))? })
}

/// What a stored record is to this module.
enum Seen {
    /// Not a package record (a line that only holds the word).
    Other,
    /// A package record not of the checked shape.
    Bad,
    Run(String, Run),
}

/// A stored record: a `package_activity` record of the sensor, checked again, or what else.
fn seen(bytes: &[u8]) -> Seen {
    let Ok(stored) = crate::agent_feed::decode_record(bytes) else { return Seen::Bad };
    let kind = stored.body.get("data").and_then(|d| d.get("kind")).and_then(Value::as_str);
    if kind != Some("package_activity") {
        return Seen::Other;
    }
    match run_of(&stored) {
        Some((id, run)) => Seen::Run(id, run),
        None => Seen::Bad,
    }
}

fn run_of(stored: &spud_wire::msg::EventRecord) -> Option<(String, Run)> {
    let body = stored.body.as_object()?;
    if stored.source != "tail" || text(body, "source") != Some("tail") || text(body, "route") != Some("retain_only") {
        return None;
    }
    let data = body.get("data")?.as_object()?;
    let manager = ["dpkg", "pacman"].into_iter().find(|w| Some(*w) == text(data, "manager"))?;
    let origin = ["root", "root_file", "unverified"].into_iter().find(|w| Some(*w) == text(data, "origin"))?;
    let list = data.get("actions")?.as_array()?;
    if list.is_empty() || list.len() > 16 {
        return None;
    }
    let actions = list.iter().map(|a| action_of(manager, a)).collect::<Option<Vec<_>>>()?;
    let id = text(body, "event_id")?.to_owned();
    Some((id, Run { at_ms: stored.observed_ms, manager, origin, actions }))
}

/// The file's answer from a file-watch record's `data`; `None` when it carries none (a machine
/// without dpkg's database, a folder, an older sensor).
fn owner_of(data: &Map) -> Option<Owner> {
    if !data.contains_key("owner_package") && !data.contains_key("package_check") {
        return None;
    }
    let package = text(data, "owner_package").filter(|p| package_ok(p)).map(str::to_owned);
    let packages = data.get("owner_package_count").and_then(Value::as_u64).filter(|n| (2..=1_000).contains(n));
    let matches = match data.get("matches_package") {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    };
    let check = text(data, "package_check").and_then(|c| CHECKS.iter().copied().find(|w| *w == c));
    Some(Owner { package, packages, matches, check })
}

/// The package context of stored record `named`, when it is a file-watch record: `None` when the
/// store has no such record any more, or it is not a file change.
pub fn read(evidence: &Connection, named: i64) -> Result<Option<PackageContext>> {
    let row: Option<(String, String, Vec<u8>)> = evidence
        .query_row("SELECT device,source,record FROM agent_records WHERE id=?1", [named], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((device, source, bytes)) = row else { return Ok(None) };
    if source != "fim" {
        return Ok(None);
    }
    let Ok(stored) = crate::agent_feed::decode_record(&bytes) else { return Ok(None) };
    let owner = stored.body.get("data").and_then(Value::as_object).and_then(owner_of);
    let change_ms = stored.observed_ms;
    let mut statement = evidence.prepare(
        "SELECT record FROM agent_records WHERE id>=?1 AND id<=?2 AND id<>?3 AND device=?4 AND source='tail' \
         AND instr(record, CAST('package_activity' AS BLOB))>0 ORDER BY abs(id-?3),id LIMIT ?5",
    )?;
    let limit = i64::try_from(RUNS_READ).unwrap_or(64).saturating_add(1);
    let rows = statement.query_map(
        params![named.saturating_sub(SCAN_BEFORE), named.saturating_add(SCAN_AFTER), named, device, limit],
        |r| r.get::<_, Vec<u8>>(0),
    )?;
    let (mut runs, mut seen, mut left_out) = (Vec::new(), std::collections::BTreeSet::new(), 0u64);
    for (i, row) in rows.enumerate() {
        let bytes = row?;
        if i >= RUNS_READ {
            left_out = left_out.saturating_add(1);
            continue;
        }
        match self::seen(&bytes) {
            Seen::Run(id, run) if (change_ms.saturating_sub(BEFORE_MS)..=change_ms.saturating_add(AFTER_MS)).contains(&run.at_ms) => {
                if seen.insert(id) {
                    runs.push(run);
                } else {
                    left_out = left_out.saturating_add(1);
                }
            }
            // Outside the window: not about this change. A line that only holds the word: not ours.
            Seen::Run(..) | Seen::Other => {}
            Seen::Bad => left_out = left_out.saturating_add(1),
        }
    }
    runs.sort_by_key(|r| r.at_ms);
    Ok(Some(PackageContext { change_ms, runs, left_out, owner }))
}

// ---------------------------------------------------------------------------------- words

/// "2 s before", "in the same second", "1 min 5 s before", "3 s after".
pub fn relative(delta_ms: i64) -> String {
    let secs = (delta_ms.abs() + 500) / 1000;
    if secs == 0 {
        return "in the same second".to_owned();
    }
    let side = if delta_ms < 0 { "before" } else { "after" };
    if secs < 60 { format!("{secs} s {side}") } else { format!("{} min {} s {side}", secs / 60, secs % 60) }
}

fn verb(action: &str) -> &'static str {
    match action {
        "install" | "installed" => "installed",
        "upgrade" | "upgraded" => "upgraded",
        "downgraded" => "downgraded",
        "remove" | "removed" => "removed",
        "purge" => "purged",
        "configure" => "configured",
        "trigproc" => "ran the triggers of",
        "reinstalled" => "reinstalled",
        _ => "logged",
    }
}

/// One action in words: "upgraded libpam-modules 1.5.2-6+deb12u2 to 1.5.2-6+deb12u3".
pub fn action_words(a: &Action) -> String {
    let v = verb(a.action);
    match (a.old.as_deref(), a.new.as_deref()) {
        (Some(old), Some(new)) if matches!(a.action, "upgrade" | "upgraded" | "downgraded") => {
            format!("{v} {} {old} to {new}", a.package)
        }
        (Some(old), _) if matches!(a.action, "remove" | "removed" | "purge") => format!("{v} {} {old}", a.package),
        (_, Some(new)) => format!("{v} {} {new}", a.package),
        (Some(old), None) => format!("{v} {} {old}", a.package),
        (None, None) => format!("{v} {}", a.package),
    }
}

/// The actions worth saying: every action but dpkg's `status` lines (they repeat the others).
fn said(run: &Run) -> impl Iterator<Item = &Action> {
    run.actions.iter().filter(|a| a.action != "status")
}

impl PackageContext {
    /// Any package action in the window.
    pub fn any(&self) -> bool {
        !self.runs.is_empty()
    }

    /// Every package record in the window came from a log others could write.
    pub fn only_unverified(&self) -> bool {
        self.any() && self.runs.iter().all(|r| r.origin == "unverified")
    }

    /// The brief's clause for a high file change with package activity in the window; `None`
    /// without any.
    pub fn brief_clause(&self) -> Option<&'static str> {
        if !self.any() {
            None
        } else if self.only_unverified() {
            Some("a package log that others could write shows an update at the same time")
        } else {
            Some("a package update ran at the same time")
        }
    }

    /// The package manager's actions in words, nearest the change first, at most
    /// [`ACTIONS_SHOWN`], then how many more; with the weak-evidence sentence, and for a log
    /// others could write, [`OTHERS_COULD_WRITE`].
    pub fn activity_words(&self) -> String {
        if !self.any() {
            return format!(
                "No package manager action reached the manager from {} before to {} s after the change (a sensor without a package log source sends none).",
                if BEFORE_MS % 60_000 == 0 { format!("{} min", BEFORE_MS / 60_000) } else { format!("{} s", BEFORE_MS / 1000) },
                AFTER_MS / 1000
            );
        }
        let mut by_nearness: Vec<(&Run, &Action)> = self.runs.iter().flat_map(|r| said(r).map(move |a| (r, a))).collect();
        by_nearness.sort_by_key(|(r, _)| (r.at_ms - self.change_ms).abs());
        let total = by_nearness.len();
        let mut parts: Vec<String> = Vec::new();
        for (run, a) in by_nearness.iter().take(ACTIONS_SHOWN) {
            let mut part = format!("{} {}, {}", run.manager, action_words(a), relative(run.at_ms - self.change_ms));
            if run.origin == "unverified" {
                part.push_str(&format!(" ({OTHERS_COULD_WRITE})"));
            }
            parts.push(part);
        }
        let mut out = if parts.is_empty() {
            // Only `status` lines: say the nearest.
            let run = self.runs.iter().min_by_key(|r| (r.at_ms - self.change_ms).abs());
            run.map_or_else(String::new, |r| {
                format!("{} recorded package states, {}", r.manager, relative(r.at_ms - self.change_ms))
            })
        } else {
            format!("The package manager: {}", parts.join("; "))
        };
        if total > ACTIONS_SHOWN {
            out.push_str(&format!(" (and {} more action(s))", total - ACTIONS_SHOWN));
        }
        out.push('.');
        if self.runs.iter().any(|r| r.origin == "root_file") {
            out.push_str(" The log is root's file, in a folder others than root may write.");
        }
        if self.only_unverified() {
            out.push_str(" Every such line came from a log others could write: it does not explain the change.");
        }
        out.push(' ');
        out.push_str(WEAK_LOG);
        out
    }

    /// The file's own answer in words, with [`WEAK_DATABASE`] every time; `None` when the record
    /// carries none.
    pub fn owner_words(&self) -> Option<String> {
        let o = self.owner.as_ref()?;
        let listed = match (&o.package, o.packages) {
            (Some(p), Some(n)) => format!("Listed by package {p} (one of {n} packages that list it)"),
            (Some(p), None) => format!("Listed by package {p}"),
            (None, _) => "No package lists it".to_owned(),
        };
        let answer = match (o.matches, o.check) {
            (Some(true), _) => "its content equals what the package database records".to_owned(),
            (Some(false), _) => "its content differs from what the package database records".to_owned(),
            (None, Some("not_listed")) => "a file a maintainer script or an administrator made; nothing to compare it with".to_owned(),
            (None, Some("no_checksum")) => "the database has no checksum for it".to_owned(),
            (None, Some("obsolete_conffile")) => "a settings file the package no longer ships; not compared".to_owned(),
            (None, Some("not_hashed")) => "the sensor does not hash this file, so it was not compared".to_owned(),
            (None, Some("too_large")) => "too large to compare (over 1 MiB)".to_owned(),
            (None, Some("budget")) => "not compared this time (the sensor's comparison budget was spent)".to_owned(),
            (None, Some("changed")) => "it changed again while it was being compared".to_owned(),
            (None, Some("index_stale")) => {
                "it differs from the database as it was before its last change; it may be a newer packaged version".to_owned()
            }
            (None, Some("index_partial")) => "the sensor's package index does not hold this path".to_owned(),
            (None, Some("index_building")) => "the sensor's package index was still being built".to_owned(),
            (None, Some("index_refused")) => "the sensor refused the package database (it is not root's alone)".to_owned(),
            (None, Some("removed")) => "the file was removed; only its owner is said".to_owned(),
            (None, _) => "not compared".to_owned(),
        };
        Some(format!("{listed}; {answer}. {WEAK_DATABASE}"))
    }

    /// The labelled lines the console's case page shows.
    pub fn lines(&self) -> Vec<(&'static str, String)> {
        let mut out = vec![("Package activity", self.activity_words())];
        if self.left_out > 0 {
            out.push(("Package records left out", format!("{} (not of the checked shape, repeated, or past the bound)", self.left_out)));
        }
        if let Some(words) = self.owner_words() {
            out.push(("Package database", words));
        }
        out
    }
}

/// The console's lines for the case whose naming record is `named`: empty when the record is
/// not a kept file change.
pub fn summary(evidence: &Connection, named: i64) -> Result<Vec<(&'static str, String)>> {
    Ok(read(evidence, named)?.map(|c| c.lines()).unwrap_or_default())
}

#[cfg(test)]
mod tests;
