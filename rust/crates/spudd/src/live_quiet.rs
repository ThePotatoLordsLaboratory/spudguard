//! Quiet hours on the live notification path ([`spud_notify::quiet_hours`]).
//!
//! **Off unless asked for.** The window comes from the notify file's `[quiet_hours]` (only with
//! publication on), or, in its place, from the console when `[console_changes]
//! allow_quiet_hours` lets it ([`crate::console_changes::extensions`]). With neither, nothing here
//! reads or writes anything, and every notification is published exactly as before.
//!
//! **What is held, and how.** Before each upkeep's publication the notifications due now that
//! could be held are looked at, [`MAX_PER_PASS`] at a time, until none is left (at most
//! [`MAX_PASSES`] times): one that [`evaluate_quiet_hours`] holds keeps its row,
//! state and attempts, and only its next attempt moves to the end of the window
//! (`next_attempt`, the outbox's own retry time), so it goes out with the first publication
//! after the window, the morning brief's time. Nothing is dropped, and no case changes. Each hold
//! is counted (`quiet_hours.held`), and the health record says when the next release is.
//!
//! **Never held.** A critical alert, an urgent alert about SpudGuard itself ([`AlertClass`]:
//! a blinded sensor, a degraded manager, a health fault, a defense tool failing, a source lost, a
//! black box cleared or lost, an IPS changing mode) and a test notification are always delivered
//! at once, whatever the window says; that is checked here before the window is asked. Which kind
//! a notification is comes from its event's rule (`signature_id`, [`URGENT_SIGNATURE_IDS`]); an
//! event whose body cannot be read is delivered (in doubt, deliver). The stall checker's messages
//! are all of the second kind and do not pass through here.
use crate::Result;
use serde_json::{Value as Json, json};
use spud_notify::quiet_hours::{QuietDecision, QuietHoursConfig, evaluate_quiet_hours};
use spud_proto::types::Severity;
use spud_store::rusqlite::{Connection, TransactionBehavior, params};

/// Most due notifications looked at in one pass.
pub const MAX_PER_PASS: usize = 256;
/// Most passes in one upkeep: [`MAX_PASSES`] × [`MAX_PER_PASS`] notifications at most.
pub const MAX_PASSES: usize = 64;

/// What a notification is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertClass {
    /// A case.
    Case,
    /// SpudGuard itself is in trouble: never held.
    UrgentSystem,
}

/// The kinds of message about SpudGuard itself that are urgent ([`AlertClass::UrgentSystem`]):
/// the stall checker's and the sensors' own (a blinded or silent sensor, a manager that stopped
/// or is degraded, a fault in its health).
pub const URGENT_SYSTEM_CODES: [&str; 8] = [
    "agent_silent",
    "sensor_blinded",
    "journal_source_silent",
    "manager_degraded",
    "manager_stalled",
    "health_fault",
    "monitoring_emergency",
    "input_not_following",
];

/// The rules (`signature_id`) whose alerts are about the defense itself, and so urgent: a
/// defense tool's own alert that it failed or was tampered with, a sensor's health, a source that
/// went silent, a black box cleared or lost, an IPS whose mode changed, a sensor that can no
/// longer read its own log lines (`sg-unreadable-line-v1`: blinded, or its tool tampered with).
/// The same ten as `spud-ai`'s `NeverExcuseSignal::DefenseToolTamper` and `spud-response`'s
/// `DefenseToolTamperingOrSensorBlinded`.
pub const URGENT_SIGNATURE_IDS: [&str; 10] = [
    "80702",
    "80704",
    "80705",
    "506",
    "sg-defender-failure-v1",
    "sg-source-loss-v1",
    "sg-blackbox-local-clear-v1",
    "sg-blackbox-loss-v1",
    "gw-ips-mode-change",
    "sg-unreadable-line-v1",
];

impl AlertClass {
    /// The class of a message by its kind's code, or of an alert by its rule: urgent for
    /// [`URGENT_SYSTEM_CODES`] and [`URGENT_SIGNATURE_IDS`].
    pub fn of_code(code: &str) -> Self {
        if URGENT_SYSTEM_CODES.contains(&code) || URGENT_SIGNATURE_IDS.contains(&code) {
            AlertClass::UrgentSystem
        } else {
            AlertClass::Case
        }
    }
}

/// Deliver now or hold: a critical alert and an urgent system alert are delivered now before the
/// window is even asked.
pub fn decide(cfg: Option<&QuietHoursConfig>, now_utc_secs: i64, severity: Severity, class: AlertClass) -> QuietDecision {
    let urgent = class == AlertClass::UrgentSystem;
    if severity == Severity::Critical || urgent {
        return QuietDecision::DeliverNow;
    }
    evaluate_quiet_hours(cfg, now_utc_secs, severity, urgent)
}

/// Where the window in force came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    NotifyFile,
    Console,
}

/// The live loop's quiet hours.
#[derive(Debug, Default)]
pub struct QuietGate {
    /// The notify file's, when publication is on.
    file: Option<QuietHoursConfig>,
    /// The console's, in place of the file's.
    console: Option<QuietHoursConfig>,
    held: u64,
    passes_failed: u64,
    last_error: Option<&'static str>,
    /// The latest release a hold named.
    release_at: Option<i64>,
}

impl QuietGate {
    /// With the notify file's window, if any. One that does not validate holds nothing.
    pub fn new(file: Option<QuietHoursConfig>) -> Self {
        QuietGate { file: file.filter(|c| c.validate().is_ok()), ..Default::default() }
    }

    /// The console's window, in place of the file's; `None` puts the file's back. One that does
    /// not validate is not taken.
    pub fn set_console(&mut self, cfg: Option<QuietHoursConfig>) {
        self.console = cfg.filter(|c| c.validate().is_ok());
    }

    fn in_force(&self) -> Option<(&QuietHoursConfig, Source)> {
        match (&self.console, &self.file) {
            (Some(c), _) => Some((c, Source::Console)),
            (None, Some(f)) => Some((f, Source::NotifyFile)),
            (None, None) => None,
        }
    }

    /// The window in force, if any.
    pub fn effective(&self) -> Option<&QuietHoursConfig> {
        self.in_force().map(|(c, _)| c)
    }

    /// Holds counted so far.
    pub fn held(&self) -> u64 {
        self.held
    }

    /// Move the next attempt of every due notification the window holds to the window's end.
    /// Returns how many were held. Nothing at all without a window that is on.
    pub fn hold_due(&mut self, conn: &mut Connection, now: f64) -> Result<u64> {
        let Some(cfg) = self.effective().filter(|c| c.enabled).copied() else { return Ok(0) };
        match hold(conn, &cfg, now) {
            Ok((held, release)) => {
                self.held = self.held.saturating_add(held);
                if release.is_some() {
                    self.release_at = release;
                }
                self.last_error = None;
                Ok(held)
            }
            Err(e) => {
                self.passes_failed = self.passes_failed.saturating_add(1);
                self.last_error = Some(e.code());
                Err(e)
            }
        }
    }

    /// For the health record: `None` when no window was ever in force and nothing was held, so a
    /// record without quiet hours is exactly as before.
    pub fn health(&self, now: f64) -> Option<Json> {
        let in_force = self.in_force();
        if in_force.is_none() && self.held == 0 && self.passes_failed == 0 {
            return None;
        }
        let (cfg, source) = match in_force {
            Some((c, Source::Console)) => (Some(c), "console"),
            Some((c, Source::NotifyFile)) => (Some(c), "notify_file"),
            None => (None, "none"),
        };
        Some(json!({
            "source": source,
            "enabled": cfg.is_some_and(|c| c.enabled),
            "start_utc_minute": cfg.map(|c| c.start_utc_minute),
            "end_utc_minute": cfg.map(|c| c.end_utc_minute),
            "wake_on_high": cfg.map(|c| c.wake_on_high),
            "held": self.held,
            "release_at": self.release_at.filter(|at| *at as f64 > now),
            "critical_never_held": true,
            "passes_failed": self.passes_failed,
            "last_error": self.last_error,
        }))
    }
}

/// What a notification's event says of it.
const EVENT_UNKNOWN: i64 = 0;
const EVENT_READ: i64 = 1;
const EVENT_UNREADABLE: i64 = 2;

/// An event body that can be read: JSON, and an object. `[]`, `null`, `123` or `"text"` are JSON
/// but no event: such a body is unreadable, and its notification is delivered (in doubt,
/// deliver). `json_type` is asked only of valid JSON (`CASE` evaluates in order).
const OBJECT: &str = "(CASE WHEN json_valid(e.body) THEN json_type(e.body)='object' ELSE 0 END)";

/// A due notification: its event id, when it was made, its level, what its event says
/// (`EVENT_*`) and its event's rule.
type Due = (String, f64, String, i64, Option<String>);

/// The due notifications that could be held, after `(created, event_id)`, with what their event
/// says (`EVENT_*`, and its rule as text). With no `events` table, none is known.
fn due_after(
    tx: &spud_store::rusqlite::Transaction<'_>,
    events: bool,
    wake_on_high: bool,
    now: f64,
    after: Option<&(f64, String)>,
) -> Result<Vec<Due>> {
    // Only what could be held is read: never a critical one or a test, and not a high one when
    // the window wakes for it. An unknown level is not read either: it is delivered.
    let levels = if wake_on_high { "('low','medium')" } else { "('low','medium','high')" };
    let event = if events {
        format!(
            "CASE WHEN e.id IS NULL THEN {EVENT_UNKNOWN} WHEN {OBJECT} THEN {EVENT_READ} ELSE {EVENT_UNREADABLE} END, \
             CASE WHEN e.id IS NOT NULL AND {OBJECT} THEN CAST(json_extract(e.body,'$.signature_id') AS TEXT) END \
             FROM notifications n LEFT JOIN events e ON e.id=n.event_id"
        )
    } else {
        format!("{EVENT_UNKNOWN}, NULL FROM notifications n")
    };
    let sql = format!(
        "SELECT n.event_id,n.created,n.severity,{event} WHERE n.state='pending' AND n.attempts<3 AND n.next_attempt<=?1 \
         AND n.severity IN {levels} AND coalesce(n.test_event,0)=0 \
         AND (?2 IS NULL OR n.created>?2 OR (n.created=?2 AND n.event_id>?3)) \
         ORDER BY n.created,n.event_id LIMIT ?4"
    );
    let mut stmt = tx.prepare(&sql)?;
    let (created, id) = after.map_or((None, None), |(c, i)| (Some(*c), Some(i.as_str())));
    let rows = stmt.query_map(params![now, created, id, MAX_PER_PASS as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The class of a notification by what its event says: an event that is there but cannot be read
/// is taken as urgent (in doubt, deliver); one that is gone (archived) as a case.
fn class_of(event: i64, signature_id: Option<&str>) -> AlertClass {
    match (event, signature_id) {
        (EVENT_READ, Some(rule)) => AlertClass::of_code(rule),
        (EVENT_READ | EVENT_UNKNOWN, _) => AlertClass::Case,
        _ => AlertClass::UrgentSystem,
    }
}

/// The due notifications, [`MAX_PER_PASS`] at a time until none is left or [`MAX_PASSES`] were
/// made, in one transaction. Each pass starts after the last one read, so one that is not held
/// (an urgent one) is never read twice.
fn hold(conn: &mut Connection, cfg: &QuietHoursConfig, now: f64) -> Result<(u64, Option<i64>)> {
    if !now.is_finite() || now < 0.0 {
        return Err(crate::Error::new("invalid_notification_time"));
    }
    // Outside the window nothing is held: nothing to read.
    if decide(Some(cfg), now as i64, Severity::Low, AlertClass::Case) == QuietDecision::DeliverNow {
        return Ok((0, None));
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let events: bool = tx.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='events'", [], |r| r.get(0))?;
    let mut held = 0u64;
    let mut latest = None;
    let mut after: Option<(f64, String)> = None;
    for _ in 0..MAX_PASSES {
        let due = due_after(&tx, events, cfg.wake_on_high, now, after.as_ref())?;
        let full = due.len() >= MAX_PER_PASS;
        for (event_id, created, severity, event, signature_id) in due {
            after = Some((created, event_id.clone()));
            // One whose severity cannot be read is delivered: in doubt, deliver.
            let Some(severity) = Severity::parse(&severity) else { continue };
            let class = class_of(event, signature_id.as_deref());
            if let QuietDecision::HoldForBrief { release_at_utc_secs } = decide(Some(cfg), now as i64, severity, class) {
                let changed = tx.execute(
                    "UPDATE notifications SET next_attempt=?2 WHERE event_id=?1 AND state='pending' AND next_attempt<=?3",
                    params![event_id, release_at_utc_secs as f64, now],
                )?;
                if changed == 1 {
                    held += 1;
                    latest = latest.max(Some(release_at_utc_secs));
                }
            }
        }
        if !full {
            break;
        }
    }
    tx.commit()?;
    Ok((held, latest))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "live_quiet_tests.rs"]
mod tests;
