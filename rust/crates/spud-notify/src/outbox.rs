//! Durable, rate-limited notification outbox, independent of model availability.
//!
//! Port of `notifications.py` (sha256 `8c871c7209c7a8f35521c7eab3896a6161ebc9cf8d82f167358e17e17a68815c`)
//! and `notification_batches.py` (sha256 `1f0466917eba31cc4ca007e56754ffa9fd4397f098c83666c30b84e9004f0c73`).
//!
//! - Only fresh (`-60 s ≤ age ≤ 300 s`), high/critical signals with provenance
//!   `verified_local_manager_file` are admitted, **inside the case admission
//!   transaction** ([`admit`]), so an alert and its outbox row commit together.
//!   Stale or future events are kept as `held_stale` and never sent.
//! - Messages carry an opaque case reference and severity only.
//! - Budget (persisted, so it survives restarts): at most 5 HTTP requests per
//!   300 s, at least 30 s apart, up to 24 members per batch, 3 attempts per
//!   record, retry after `60 s × attempts`. With 4 requests used in the window,
//!   the last admission is reserved for critical signals.
//! - A claim takes a 30 s lease. Expired leases recover to `pending` (or
//!   `failed` after 3 attempts) with `delivery_uncertain_after_restart`;
//!   completion with a stale lease is refused (`stale_notification_attempt`).
//! - A clock that went back is refused (`notification_clock_reversed`) until it catches up, for at
//!   most [`MAX_CLOCK_WAIT_SECONDS`]. Set back further, it is taken as right: what was recorded
//!   ahead of it counts as recorded now, so that one wrong reading cannot stop every notification
//!   for as long as the clock was wrong.
//! - HTTP publication is **not** phone delivery: every report carries
//!   `phone_delivery_verified: false`. Delivery is at-least-once after crashes.
//! - A record says `published` for a dry run too: with publication off the manager finishes its
//!   batches as accepted and sends nothing. Only a batch a provider is known to have taken ends in
//!   the state [`PROVIDER_ACCEPTED`].
//! - All counters stay in SQLite; [`health`] projects only the documented
//!   `published`/`failed` counters (the Nov 2 batch-counter regression).

use crate::error::{NotifyError, Result};
use crate::message::{self, MAX_MEMBERS, OutgoingMessage};
use crate::schema;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use spud_proto::types::{Alert, EventId, Severity};

/// The only provenance that may notify.
pub const NOTIFY_PROVENANCE: &str = "verified_local_manager_file";
/// Attempts per record before `failed`.
pub const MAX_ATTEMPTS: i64 = 3;
/// Lease length for one publication attempt.
pub const LEASE_SECONDS: f64 = 30.0;
/// Minimum spacing between HTTP requests.
pub const MIN_SPACING_SECONDS: f64 = 30.0;
/// Rate window.
pub const RATE_WINDOW_SECONDS: f64 = 300.0;
/// Requests allowed per rate window.
pub const RATE_WINDOW_REQUESTS: i64 = 5;
/// From this many used requests in the window, only critical signals may be sent.
pub const CRITICAL_RESERVE_FROM: i64 = 4;
/// How long a clock that went back is waited for.
pub const MAX_CLOCK_WAIT_SECONDS: f64 = RATE_WINDOW_SECONDS;
/// Oldest accepted event age at admission.
pub const FRESH_MAX_AGE_SECONDS: f64 = 300.0;
/// Largest accepted clock skew into the future at admission.
pub const FRESH_MAX_FUTURE_SECONDS: f64 = 60.0;
/// Linear retry step (`next_attempt = now + 60 × attempts`).
pub const RETRY_STEP_SECONDS: f64 = 60.0;
/// Upper bound on a provider `Retry-After` deferral.
pub const MAX_PROVIDER_BACKOFF_SECONDS: u32 = 3600;
/// Deferral when a provider rate-limits without a usable `Retry-After`.
pub const DEFAULT_PROVIDER_BACKOFF_SECONDS: u32 = 60;

/// `notification_batches.state` of a batch a provider took: [`Notifier::publish_one`] was told so by
/// its transport, or [`finish_batch`] was given the provider's message ID. A batch that ends as plain
/// `published` was a dry run, or is older than this state.
pub const PROVIDER_ACCEPTED: &str = "provider_accepted";

/// Counter names (all retained in `notification_counters`).
pub mod counters {
    /// Per-record successful publications (projected to metrics).
    pub const PUBLISHED: &str = "published";
    /// Per-record failed publications (projected to metrics).
    pub const FAILED: &str = "failed";
    /// Per-request successful batch publications (SQLite only, never a metric).
    pub const BATCH_PUBLISHED: &str = "batch_requests_published";
    /// Per-request failed batch publications (SQLite only, never a metric).
    pub const BATCH_FAILED: &str = "batch_requests_failed";
    /// Per-request provider rate limits (Rust addition; SQLite only, never a metric).
    pub const BATCH_RATE_LIMITED: &str = "batch_requests_rate_limited";
}

const RECOVER_EXPIRED: &str = "UPDATE notifications SET state=CASE WHEN attempts>=3 THEN 'failed' ELSE 'pending' END,\
lease_token=NULL,lease_until=NULL,last_error='delivery_uncertain_after_restart' WHERE state='publishing' AND lease_until<=?1";

fn check_time(now: f64) -> Result<()> {
    if now.is_finite() && now >= 0.0 { Ok(()) } else { Err(NotifyError::rejected("invalid_notification_time")) }
}

fn count(conn: &Connection, name: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO notification_counters VALUES(?1,1) ON CONFLICT(name) DO UPDATE SET value=value+1",
        [name],
    )?;
    Ok(())
}

fn new_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

// ---------------------------------------------------------------- admission

/// The fields of an admitted event the outbox looks at.
#[derive(Clone, Copy, Debug)]
pub struct Admission<'a> {
    /// The event (case seed) ID.
    pub event_id: &'a EventId,
    /// Event provenance.
    pub provenance: &'a str,
    /// Detector severity.
    pub severity: Severity,
    /// Event time, seconds.
    pub observed_at: f64,
    /// `event.get('test_event') is True`.
    pub test_event: bool,
}

impl<'a> From<&'a Alert> for Admission<'a> {
    fn from(a: &'a Alert) -> Self {
        Admission {
            event_id: &a.event_id,
            provenance: &a.provenance,
            severity: a.detector_severity,
            observed_at: a.observed_at.as_f64(),
            test_event: a.test_event == Some(true),
        }
    }
}

/// What [`admit`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitOutcome {
    /// Not a verified-local high/critical signal: no row.
    NotEligible,
    /// Queued for publication.
    Pending,
    /// Too old or too far in the future: retained, never sent.
    HeldStale,
    /// A row already existed for this event (replay): unchanged.
    AlreadyPresent,
}

/// Python `notifications.admit`. Call **inside** the event admission
/// transaction (pass the transaction; it derefs to `Connection`); it does not
/// commit. Requires the outbox schema ([`schema::initialize`]).
pub fn admit(conn: &Connection, event: &Admission<'_>, now: f64) -> Result<AdmitOutcome> {
    check_time(now)?;
    if event.provenance != NOTIFY_PROVENANCE || !event.severity.is_urgent() {
        return Ok(AdmitOutcome::NotEligible);
    }
    let age = now - event.observed_at;
    let fresh = (-FRESH_MAX_FUTURE_SECONDS..=FRESH_MAX_AGE_SECONDS).contains(&age);
    let state = if fresh { "pending" } else { "held_stale" };
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO notifications(event_id,severity,state,created,next_attempt,test_event) VALUES(?1,?2,?3,?4,?5,?6)",
        params![event.event_id.as_str(), event.severity.as_str(), state, now, now, i64::from(event.test_event)],
    )?;
    Ok(match (inserted, fresh) {
        (0, _) => AdmitOutcome::AlreadyPresent,
        (_, true) => AdmitOutcome::Pending,
        (_, false) => AdmitOutcome::HeldStale,
    })
}

// ------------------------------------------------------------------- claims

/// One batch member (serialized canonically into `notification_batches.members`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Member {
    /// Attempts including this one.
    pub attempts: i64,
    /// Event ID text as stored.
    pub event_id: String,
    /// Severity text as stored.
    pub severity: String,
    /// Canary flag.
    pub test_event: bool,
}

/// A claimed batch (Python `{**members[0], 'token', 'batch_id', 'members'}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchClaim {
    /// Lease token (32 lowercase hex).
    pub token: String,
    /// `batch-<token>`.
    pub batch_id: String,
    /// 1..=24 members; the first is the batch's lead.
    pub members: Vec<Member>,
}

/// A legacy single-record claim (`notifications.claim`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SingleClaim {
    /// Event ID text.
    pub event_id: String,
    /// Severity text.
    pub severity: String,
    /// Attempts including this one.
    pub attempts: i64,
    /// Lease token (32 lowercase hex).
    pub token: String,
    /// Canary flag.
    pub test_event: bool,
}

type Row = (String, String, i64, i64);

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

/// Take a clock set back by more than [`MAX_CLOCK_WAIT_SECONDS`] as right. Every request logged
/// ahead of it then counts as made now, which spends the budget no faster than the log did; a
/// retry or lease dated by the wrong clock is due now. The records' own times are left alone: that
/// lets the outbox publish again, while the backlog's age (`ClockBehindRecords`) and handset
/// acknowledgements (`ClockUnusable`) stay refused until the clock has caught up with the records.
///
/// True if the log was ahead: the caller commits and reports `notification_clock_reversed` once.
fn accept_set_back_clock(tx: &Connection, now: f64, recover_batches: bool) -> Result<bool> {
    let limit = now + MAX_CLOCK_WAIT_SECONDS;
    let reversed = tx.execute(
        "UPDATE notification_attempts SET attempted=?1 WHERE attempted>?1 \
         AND EXISTS(SELECT 1 FROM notification_attempts WHERE attempted>?2)",
        [now, limit],
    )? > 0;
    // A provider may defer a record by more than the limit, so its own times must be ahead too.
    tx.execute(
        "UPDATE notifications SET next_attempt=?1 WHERE state='pending' AND next_attempt>?2 \
         AND max(created,coalesce(attempted,0))>?2",
        [now, limit],
    )?;
    tx.execute(
        "UPDATE notifications SET lease_until=?1,next_attempt=?1 WHERE state='publishing' AND lease_until>?2",
        [now, limit],
    )?;
    if recover_batches {
        tx.execute(
            "UPDATE notification_batches SET lease_until=?1 WHERE state='publishing' AND lease_until>?2",
            [now, limit],
        )?;
    }
    Ok(reversed)
}

/// Shared claim prelude: clock check, lease recovery, spacing and window budget.
/// Returns `None` (after committing recovery) when no request may be made now.
fn budget(tx: &Connection, now: f64, recover_batches: bool) -> Result<Option<i64>> {
    let previous: Option<f64> = tx.query_row("SELECT max(attempted) FROM notification_attempts", [], |r| r.get(0))?;
    if previous.is_some_and(|p| now < p) {
        return Err(NotifyError::rejected("notification_clock_reversed"));
    }
    if recover_batches {
        tx.execute(
            "UPDATE notification_batches SET state='uncertain' WHERE state='publishing' AND lease_until<=?1",
            [now],
        )?;
    }
    tx.execute(RECOVER_EXPIRED, [now])?;
    if previous.is_some_and(|p| now - p < MIN_SPACING_SECONDS) {
        return Ok(None);
    }
    let used: i64 = tx.query_row(
        "SELECT count(*) FROM notification_attempts WHERE attempted>?1",
        [now - RATE_WINDOW_SECONDS],
        |r| r.get(0),
    )?;
    if used >= RATE_WINDOW_REQUESTS { Ok(None) } else { Ok(Some(used)) }
}

/// Python `notification_batches.claim`: lease up to 24 due records (critical
/// first, then oldest) as one HTTP request. `Ok(None)` when idle or over budget.
/// Errors: `invalid_notification_time`, `notification_clock_reversed`.
pub fn claim_batch(conn: &mut Connection, now: f64) -> Result<Option<BatchClaim>> {
    check_time(now)?;
    schema::initialize(conn)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if accept_set_back_clock(&tx, now, true)? {
        tx.commit()?;
        return Err(NotifyError::rejected("notification_clock_reversed"));
    }
    let Some(used) = budget(&tx, now, true)? else {
        tx.commit()?;
        return Ok(None);
    };
    let first: Option<Row> = tx
        .query_row(
            "SELECT event_id,severity,attempts,test_event FROM notifications WHERE state='pending' AND attempts<3 \
             AND next_attempt<=?1 ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,created,event_id LIMIT 1",
            [now],
            read_row,
        )
        .optional()?;
    let Some(first) = first else {
        tx.commit()?;
        return Ok(None);
    };
    // Keep one admission available for critical signals within the same
    // five-request budget. No provider quota is increased.
    if used >= CRITICAL_RESERVE_FROM && first.1 != "critical" {
        tx.commit()?;
        return Ok(None);
    }
    let mut rows: Vec<Row> = {
        let mut stmt = tx.prepare(
            "SELECT event_id,severity,attempts,test_event FROM notifications WHERE state='pending' AND attempts<3 \
             AND next_attempt<=?1 AND test_event=?2 ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,\
             created,event_id LIMIT ?3",
        )?;
        let it = stmt.query_map(params![now, first.3, MAX_MEMBERS as i64], read_row)?;
        it.collect::<rusqlite::Result<Vec<Row>>>()?
    };
    if first.1 == "critical" && rows.len() == MAX_MEMBERS && !rows.iter().any(|r| r.1 == "high") {
        // A full all-critical batch still carries the oldest due high signal.
        let older_high: Option<Row> = tx
            .query_row(
                "SELECT event_id,severity,attempts,test_event FROM notifications WHERE state='pending' \
                 AND severity='high' AND attempts<3 AND next_attempt<=?1 AND test_event=?2 \
                 ORDER BY created,event_id LIMIT 1",
                params![now, first.3],
                read_row,
            )
            .optional()?;
        if let (Some(high), Some(last)) = (older_high, rows.last_mut()) {
            *last = high;
        }
    }
    if rows.is_empty() {
        // Unreachable with a consistent database (`first` matches the same filter).
        tx.commit()?;
        return Ok(None);
    }
    let token = new_token();
    let batch_id = format!("batch-{token}");
    let mut members = Vec::with_capacity(rows.len());
    for (event_id, severity, attempts, test_event) in rows {
        let attempts = attempts.checked_add(1).ok_or(NotifyError::rejected("notification_attempt_overflow"))?;
        members.push(Member { attempts, event_id, severity, test_event: test_event != 0 });
    }
    for m in &members {
        tx.execute(
            "UPDATE notifications SET state='publishing',attempts=attempts+1,attempted=?1,lease_token=?2,\
             lease_until=?3,batch_id=?4 WHERE event_id=?5",
            params![now, token, now + LEASE_SECONDS, batch_id, m.event_id],
        )?;
    }
    let stored = spud_proto::canonical(&members).map_err(|_| NotifyError::rejected("notification_batch_encoding"))?;
    tx.execute(
        "INSERT INTO notification_batches VALUES(?1,?2,?3,?4,?5,NULL)",
        params![batch_id, now, now + LEASE_SECONDS, "publishing", stored],
    )?;
    // One durable admission for one HTTP request, including failed requests.
    let lead = members.first().map(|m| m.event_id.clone()).unwrap_or_default();
    tx.execute("INSERT INTO notification_attempts(event_id,attempted) VALUES(?1,?2)", params![lead, now])?;
    tx.commit()?;
    Ok(Some(BatchClaim { token, batch_id, members }))
}

/// How a publication attempt ended (what the transport observed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    /// HTTP 200 with a bounded body: the provider **accepted** the message.
    /// This is publication, not phone delivery.
    Accepted {
        /// The provider's message ID, if the response carried a valid one.
        message_id: Option<String>,
    },
    /// HTTP 429: not published; retry no sooner than `retry_after_secs`.
    RateLimited {
        /// Provider-requested delay (bounded by the transport).
        retry_after_secs: u32,
    },
    /// Not published (transport error, other status, oversize response,
    /// credential problem, invalid message). `code` is static and log-safe.
    Failed {
        /// Stable code.
        code: &'static str,
    },
}

impl PublishOutcome {
    /// True only for [`PublishOutcome::Accepted`].
    pub fn is_accepted(&self) -> bool {
        matches!(self, PublishOutcome::Accepted { .. })
    }

    fn retry_floor(&self) -> f64 {
        match self {
            PublishOutcome::RateLimited { retry_after_secs } => {
                f64::from((*retry_after_secs).clamp(1, MAX_PROVIDER_BACKOFF_SECONDS))
            }
            _ => 0.0,
        }
    }
}

fn next_state(published: bool, attempts: i64) -> &'static str {
    if published {
        "published"
    } else if attempts >= MAX_ATTEMPTS {
        "failed"
    } else {
        "pending"
    }
}

fn stale() -> NotifyError {
    NotifyError::rejected("stale_notification_attempt")
}

/// Python `notification_batches.finish`: record the outcome for every member,
/// only while the batch and every member still hold this lease.
/// A rate-limited attempt is a failed attempt whose retry is deferred by at
/// least the provider's `Retry-After` (bounded to 1 h).
///
/// Nothing here shows that a message was sent, so [`PublishOutcome::Accepted`] counts as a
/// provider's acceptance ([`PROVIDER_ACCEPTED`]) only with the provider's message ID. Without one,
/// or with an empty one, the records are published all the same: that is the manager's dry run.
pub fn finish_batch(conn: &mut Connection, claim: &BatchClaim, outcome: &PublishOutcome, now: f64) -> Result<()> {
    let sent = matches!(outcome, PublishOutcome::Accepted { message_id: Some(id) } if !id.is_empty());
    finish(conn, claim, outcome, now, sent)
}

/// [`finish_batch`]; `sent`: a provider is known to have taken the message.
fn finish(conn: &mut Connection, claim: &BatchClaim, outcome: &PublishOutcome, now: f64, sent: bool) -> Result<()> {
    check_time(now)?;
    let expected = spud_proto::canonical(&claim.members).map_err(|_| stale())?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let stored: Option<(String, String, f64)> = tx
        .query_row("SELECT members,state,lease_until FROM notification_batches WHERE id=?1", [&claim.batch_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    match stored {
        Some((members, state, lease_until)) if state == "publishing" && lease_until > now && members == expected => {}
        _ => return Err(stale()),
    }
    for m in &claim.members {
        type LeaseRow = (String, Option<String>, Option<f64>, Option<String>);
        let row: Option<LeaseRow> = tx
            .query_row(
                "SELECT state,lease_token,lease_until,batch_id FROM notifications WHERE event_id=?1",
                [&m.event_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let held = row.is_some_and(|(state, token, until, batch)| {
            state == "publishing"
                && token.as_deref() == Some(claim.token.as_str())
                && until.is_some_and(|u| u > now)
                && batch.as_deref() == Some(claim.batch_id.as_str())
        });
        if !held {
            return Err(stale());
        }
    }
    let published = outcome.is_accepted();
    for m in &claim.members {
        let retry = (RETRY_STEP_SECONDS * m.attempts as f64).max(outcome.retry_floor());
        tx.execute(
            "UPDATE notifications SET state=?1,published=?2,last_error=?3,next_attempt=?4,lease_token=NULL,\
             lease_until=NULL WHERE event_id=?5",
            params![
                next_state(published, m.attempts),
                published.then_some(now),
                (!published).then_some("publication_failed"),
                now + retry,
                m.event_id
            ],
        )?;
        count(&tx, if published { counters::PUBLISHED } else { counters::FAILED })?;
    }
    tx.execute(
        "UPDATE notification_batches SET state=?1,published=?2 WHERE id=?3",
        params![
            match (published, sent) {
                (true, true) => PROVIDER_ACCEPTED,
                (true, false) => "published",
                (false, _) => "failed",
            },
            published.then_some(now),
            claim.batch_id
        ],
    )?;
    count(&tx, if published { counters::BATCH_PUBLISHED } else { counters::BATCH_FAILED })?;
    if matches!(outcome, PublishOutcome::RateLimited { .. }) {
        count(&tx, counters::BATCH_RATE_LIMITED)?;
    }
    tx.commit()?;
    Ok(())
}

/// Python `notifications.claim` (legacy single-record path; the worker uses
/// [`claim_batch`]). Requires [`schema::initialize_notifications`].
pub fn claim_single(conn: &mut Connection, now: f64) -> Result<Option<SingleClaim>> {
    check_time(now)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if accept_set_back_clock(&tx, now, false)? {
        tx.commit()?;
        return Err(NotifyError::rejected("notification_clock_reversed"));
    }
    if budget(&tx, now, false)?.is_none() {
        tx.commit()?;
        return Ok(None);
    }
    let row: Option<Row> = tx
        .query_row(
            "SELECT event_id,severity,attempts,test_event FROM notifications WHERE state='pending' AND attempts<3 \
             AND next_attempt<=?1 ORDER BY created,event_id LIMIT 1",
            [now],
            read_row,
        )
        .optional()?;
    let Some((event_id, severity, attempts, test_event)) = row else {
        tx.commit()?;
        return Ok(None);
    };
    let token = new_token();
    tx.execute(
        "UPDATE notifications SET state='publishing',attempts=attempts+1,attempted=?1,lease_token=?2,lease_until=?3 \
         WHERE event_id=?4",
        params![now, token, now + LEASE_SECONDS, event_id],
    )?;
    tx.execute("INSERT INTO notification_attempts(event_id,attempted) VALUES(?1,?2)", params![event_id, now])?;
    tx.commit()?;
    let attempts = attempts.checked_add(1).ok_or(NotifyError::rejected("notification_attempt_overflow"))?;
    Ok(Some(SingleClaim { event_id, severity, attempts, token, test_event: test_event != 0 }))
}

/// Python `notifications.finish` (legacy single-record path).
pub fn finish_single(conn: &mut Connection, claim: &SingleClaim, outcome: &PublishOutcome, now: f64) -> Result<()> {
    check_time(now)?;
    let published = outcome.is_accepted();
    let retry = (RETRY_STEP_SECONDS * claim.attempts as f64).max(outcome.retry_floor());
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let changed = tx.execute(
        "UPDATE notifications SET state=?1,published=?2,last_error=?3,next_attempt=?4,lease_token=NULL,lease_until=NULL \
         WHERE event_id=?5 AND state='publishing' AND lease_token=?6 AND lease_until>?7",
        params![
            next_state(published, claim.attempts),
            published.then_some(now),
            (!published).then_some("publication_failed"),
            now + retry,
            claim.event_id,
            claim.token,
            now
        ],
    )?;
    if changed != 1 {
        return Err(stale());
    }
    count(&tx, if published { counters::PUBLISHED } else { counters::FAILED })?;
    tx.commit()?;
    Ok(())
}

// ------------------------------------------------------------------- health

/// Python `notifications.health`: the documented counters only. Batch and
/// rate-limit counters stay in SQLite and are **never** projected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotificationHealth {
    /// Records published (absent until the first one).
    pub published: Option<i64>,
    /// Failed record attempts (absent until the first one).
    pub failed: Option<i64>,
}

impl NotificationHealth {
    /// HTTP publication is never phone delivery.
    pub const PHONE_DELIVERY_VERIFIED: bool = false;

    /// The metrics-snapshot `notification` section
    /// (`published`, `failed`, `phone_delivery_verified`).
    pub fn to_value(&self) -> spud_proto::Value {
        let mut map = spud_proto::Map::new();
        if let Some(v) = self.published {
            map.insert("published".into(), spud_proto::Value::Number(spud_proto::Number::from_i64(v)));
        }
        if let Some(v) = self.failed {
            map.insert("failed".into(), spud_proto::Value::Number(spud_proto::Number::from_i64(v)));
        }
        map.insert("phone_delivery_verified".into(), spud_proto::Value::Bool(Self::PHONE_DELIVERY_VERIFIED));
        spud_proto::Value::Object(map)
    }
}

/// Read the documented counters (works on a read-only connection).
pub fn health(conn: &Connection) -> Result<NotificationHealth> {
    let mut out = NotificationHealth::default();
    let mut stmt = conn.prepare("SELECT name,value FROM notification_counters WHERE name IN ('published','failed')")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let value: i64 = row.get(1)?;
        match name.as_str() {
            "published" => out.published = Some(value),
            "failed" => out.failed = Some(value),
            _ => {}
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ orchestration

/// A publication transport (ntfy over HTTPS in production, a fake in tests).
/// Exactly **one** HTTP request per call: the persisted budget counts requests.
pub trait Transport {
    /// Publish one message.
    fn publish(&self, message: &OutgoingMessage) -> PublishOutcome;
}

impl<F: Fn(&OutgoingMessage) -> PublishOutcome> Transport for F {
    fn publish(&self, message: &OutgoingMessage) -> PublishOutcome {
        self(message)
    }
}

/// What one [`Notifier::publish_one`] call did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStatus {
    /// Nothing due, or the persisted budget is spent.
    Idle,
    /// A provider rate limit is still in effect; nothing was claimed.
    ProviderBackoff,
    /// The provider accepted the message (not phone delivery).
    Published,
    /// The provider rate-limited the request; members are deferred.
    RateLimited,
    /// Not published; members retry or fail per the budget.
    PublicationFailed,
}

impl PublishStatus {
    /// Python-compatible status text (`idle`, `published`, `publication_failed`).
    pub fn as_str(&self) -> &'static str {
        match self {
            PublishStatus::Idle => "idle",
            PublishStatus::ProviderBackoff => "provider_backoff",
            PublishStatus::Published => "published",
            PublishStatus::RateLimited => "publication_rate_limited",
            PublishStatus::PublicationFailed => "publication_failed",
        }
    }
}

/// Python `publish_one` result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishReport {
    /// Outcome.
    pub status: PublishStatus,
    /// Batch size, when a batch was claimed.
    pub member_count: Option<usize>,
    /// Failure code, when not published.
    pub code: Option<&'static str>,
    /// Provider message ID, when accepted.
    pub message_id: Option<String>,
    /// Always false: publication is not phone delivery.
    pub phone_delivery_verified: bool,
}

impl PublishReport {
    fn idle(status: PublishStatus) -> Self {
        PublishReport { status, member_count: None, code: None, message_id: None, phone_delivery_verified: false }
    }
}

/// The notify worker's publication step: claim a batch, publish it once,
/// record the outcome. Remembers a provider rate limit in memory (the
/// per-record deferral is persisted, so it also survives restarts).
#[derive(Debug)]
pub struct Notifier<T> {
    transport: T,
    /// When a provider 429 came, and until when it lasts.
    backoff: Option<(f64, f64)>,
}

impl<T: Transport> Notifier<T> {
    /// Wrap a transport.
    pub fn new(transport: T) -> Self {
        Notifier { transport, backoff: None }
    }

    /// The transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Wall-clock time before which no claim is attempted (provider 429).
    pub fn backoff_until(&self) -> Option<f64> {
        self.backoff.map(|(_, until)| until)
    }

    /// Python `notification_batches.publish_one`. `clock` is read before the
    /// claim and again after the request (Python `current()`).
    pub fn publish_one(&mut self, conn: &mut Connection, clock: &mut dyn FnMut() -> f64) -> Result<PublishReport> {
        let now = clock();
        check_time(now)?;
        if let Some((set_at, until)) = self.backoff {
            // Further back than a clock is waited for, the clock was set back meanwhile.
            if now < until && set_at - now <= MAX_CLOCK_WAIT_SECONDS {
                return Ok(PublishReport::idle(PublishStatus::ProviderBackoff));
            }
            self.backoff = None;
        }
        let Some(claim) = claim_batch(conn, now)? else {
            return Ok(PublishReport::idle(PublishStatus::Idle));
        };
        let outcome = match message::for_batch(&claim) {
            Ok(msg) => self.transport.publish(&msg),
            Err(rejected) => PublishOutcome::Failed { code: rejected.code() },
        };
        let done = clock();
        // An acceptance here is the transport's own, with or without a message ID.
        finish(conn, &claim, &outcome, done, outcome.is_accepted())?;
        let member_count = Some(claim.members.len());
        let report = match outcome {
            PublishOutcome::Accepted { message_id } => PublishReport {
                status: PublishStatus::Published,
                member_count,
                code: None,
                message_id,
                phone_delivery_verified: false,
            },
            PublishOutcome::RateLimited { .. } => {
                self.backoff = Some((done, done + outcome.retry_floor()));
                PublishReport {
                    status: PublishStatus::RateLimited,
                    member_count,
                    code: Some("notification_rate_limited"),
                    message_id: None,
                    phone_delivery_verified: false,
                }
            }
            PublishOutcome::Failed { code } => PublishReport {
                status: PublishStatus::PublicationFailed,
                member_count,
                code: Some(code),
                message_id: None,
                phone_delivery_verified: false,
            },
        };
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seed(conn: &Connection, n: u8, now: f64, provenance: &str, severity: Severity) -> EventId {
        let id = EventId::parse(&format!("evt-{:064x}", n)).unwrap();
        admit(conn, &Admission { event_id: &id, provenance, severity, observed_at: now, test_event: false }, now)
            .unwrap();
        id
    }
    #[test]
    fn publication_is_not_phone_delivery_and_survives_model_absence() {
        let mut db = Connection::open_in_memory().unwrap();
        schema::initialize(&db).unwrap();
        seed(&db, 1, 1000.0, NOTIFY_PROVENANCE, Severity::High);
        let mut worker = Notifier::new(|message: &OutgoingMessage| {
            assert!(String::from_utf8_lossy(&message.body).contains("AI review may"));
            PublishOutcome::Accepted { message_id: Some("fixture".into()) }
        });
        let report = worker.publish_one(&mut db, &mut || 1000.0).unwrap();
        assert_eq!(report.status, PublishStatus::Published);
        assert!(!report.phone_delivery_verified);
        assert_eq!(health(&db).unwrap().published, Some(1));
    }
    #[test]
    fn only_a_message_id_that_says_something_is_a_provider_acceptance() {
        for (id, expected) in [(None, "published"), (Some(""), "published"), (Some("msg-1"), PROVIDER_ACCEPTED)] {
            let mut db = Connection::open_in_memory().unwrap();
            schema::initialize(&db).unwrap();
            seed(&db, 1, 1000.0, NOTIFY_PROVENANCE, Severity::High);
            let claim = claim_batch(&mut db, 1000.0).unwrap().unwrap();
            let outcome = PublishOutcome::Accepted { message_id: id.map(str::to_owned) };
            finish_batch(&mut db, &claim, &outcome, 1001.0).unwrap();
            let state = |table: &str| -> String {
                db.query_row(&format!("SELECT state FROM {table}"), [], |r| r.get(0)).unwrap()
            };
            assert_eq!(
                (state("notification_batches").as_str(), state("notifications").as_str()),
                (expected, "published")
            );
        }
    }
    #[test]
    fn provenance_rate_spacing_and_stale_leases_are_fail_closed() {
        let mut db = Connection::open_in_memory().unwrap();
        schema::initialize(&db).unwrap();
        seed(&db, 1, 1000.0, "operator_import", Severity::Critical);
        assert!(claim_batch(&mut db, 1000.0).unwrap().is_none());
        seed(&db, 2, 1000.0, NOTIFY_PROVENANCE, Severity::High);
        let claim = claim_batch(&mut db, 1000.0).unwrap().unwrap();
        seed(&db, 3, 1001.0, NOTIFY_PROVENANCE, Severity::Critical);
        assert!(claim_batch(&mut db, 1001.0).unwrap().is_none());
        assert_eq!(
            finish_batch(&mut db, &claim, &PublishOutcome::Accepted { message_id: None }, 1031.0).unwrap_err().code(),
            "stale_notification_attempt"
        );
        assert!(claim_batch(&mut db, 1031.0).unwrap().is_some());
    }
    #[test]
    fn provider_backoff_and_body_redaction_use_only_fixture_transport() {
        let mut db = Connection::open_in_memory().unwrap();
        schema::initialize(&db).unwrap();
        seed(&db, 1, 1000.0, NOTIFY_PROVENANCE, Severity::Critical);
        let mut worker = Notifier::new(|_: &OutgoingMessage| PublishOutcome::RateLimited { retry_after_secs: 120 });
        let report = worker.publish_one(&mut db, &mut || 1000.0).unwrap();
        assert_eq!(report.status, PublishStatus::RateLimited);
        assert_eq!(worker.publish_one(&mut db, &mut || 1030.0).unwrap().status, PublishStatus::ProviderBackoff);
        assert!(!report.phone_delivery_verified);
    }

    /// The event IDs [`claim_batch`] takes, or its error's code.
    fn claimed(db: &mut Connection, now: f64) -> std::result::Result<Vec<String>, &'static str> {
        match claim_batch(db, now) {
            Ok(claim) => Ok(claim.map_or(Vec::new(), |c| c.members.into_iter().map(|m| m.event_id).collect())),
            Err(e) => Err(e.code()),
        }
    }

    /// Audit 15H: one attempt under a clock that ran ahead stopped every notification until the
    /// clock got there again.
    #[test]
    fn a_clock_set_back_does_not_stop_notifications_for_good() {
        const AHEAD: f64 = 1_000_000.0;
        let mut db = Connection::open_in_memory().unwrap();
        schema::initialize(&db).unwrap();
        // 1: refused, to be tried again at AHEAD+60; 2: leased when the clock is put right.
        let first = seed(&db, 1, AHEAD, NOTIFY_PROVENANCE, Severity::High);
        let claim = claim_batch(&mut db, AHEAD).unwrap().unwrap();
        finish_batch(&mut db, &claim, &PublishOutcome::Failed { code: "fixture" }, AHEAD + 1.0).unwrap();
        let second = seed(&db, 2, AHEAD + 30.0, NOTIFY_PROVENANCE, Severity::High);
        assert_eq!(claimed(&mut db, AHEAD + 30.0).unwrap(), [second.as_str()]);
        // 3: queued and not tried before that. 4: queued after it.
        let third = seed(&db, 3, AHEAD + 31.0, NOTIFY_PROVENANCE, Severity::High);
        let fourth = seed(&db, 4, 1000.0, NOTIFY_PROVENANCE, Severity::Critical);

        // Reported once, and both requests count as made now.
        assert_eq!(claimed(&mut db, 1000.0), Err("notification_clock_reversed"));
        assert_eq!(claimed(&mut db, 1000.0).unwrap(), [""; 0]);
        assert_eq!(claimed(&mut db, 1029.0).unwrap(), [""; 0]);
        let used: i64 = db
            .query_row("SELECT count(*) FROM notification_attempts WHERE attempted=1000.0", [], |r| r.get(0))
            .unwrap();
        assert_eq!(used, 2);
        assert_eq!(
            claimed(&mut db, 1030.0).unwrap(),
            [&fourth, &first, &second, &third].map(|id| id.as_str().to_owned())
        );
        let attempts: Vec<i64> = db
            .prepare("SELECT attempts FROM notifications ORDER BY event_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(attempts, [2, 2, 1, 1], "what was tried stays counted");
        let batches: Vec<String> = db
            .prepare("SELECT state FROM notification_batches ORDER BY created DESC")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(batches, ["uncertain", "failed", "publishing"]);
    }

    #[test]
    fn a_clock_set_back_keeps_the_request_budget() {
        let mut db = Connection::open_in_memory().unwrap();
        schema::initialize(&db).unwrap();
        for n in 0..RATE_WINDOW_REQUESTS {
            db.execute(
                "INSERT INTO notification_attempts(event_id,attempted) VALUES('x',?1)",
                [50_000.0 + 1000.0 * n as f64],
            )
            .unwrap();
        }
        seed(&db, 1, 1000.0, NOTIFY_PROVENANCE, Severity::Critical);
        assert_eq!(claimed(&mut db, 1000.0), Err("notification_clock_reversed"));
        assert_eq!(claimed(&mut db, 1299.0).unwrap().len(), 0, "five requests in this window");
        assert_eq!(claimed(&mut db, 1300.0).unwrap().len(), 1);
    }

    #[test]
    fn a_clock_a_little_behind_is_waited_for() {
        let mut db = Connection::open_in_memory().unwrap();
        schema::initialize(&db).unwrap();
        seed(&db, 1, 1000.0, NOTIFY_PROVENANCE, Severity::High);
        claim_batch(&mut db, 1000.0).unwrap().unwrap();
        for now in [999.0, 700.0, 999.0] {
            assert_eq!(claimed(&mut db, now), Err("notification_clock_reversed"), "{now}");
        }
        let logged: f64 = db.query_row("SELECT attempted FROM notification_attempts", [], |r| r.get(0)).unwrap();
        assert_eq!(logged, 1000.0);
        assert_eq!(claimed(&mut db, 1030.0).unwrap().len(), 1, "recovered, and due since 1000");
    }

    #[test]
    fn the_single_path_takes_a_clock_set_back_too() {
        let mut db = Connection::open_in_memory().unwrap();
        schema::initialize_notifications(&db).unwrap();
        seed(&db, 1, 50_000.0, NOTIFY_PROVENANCE, Severity::High);
        claim_single(&mut db, 50_000.0).unwrap().unwrap();
        assert_eq!(claim_single(&mut db, 1000.0).unwrap_err().code(), "notification_clock_reversed");
        assert!(claim_single(&mut db, 1030.0).unwrap().is_some());
    }

    /// Audit 15H: a provider's rate limit was waited out by the wall clock alone, so a clock set
    /// back in the meantime stopped the worker, quietly, until the clock got there again.
    #[test]
    fn a_clock_set_back_does_not_prolong_a_provider_backoff() {
        let mut db = Connection::open_in_memory().unwrap();
        schema::initialize(&db).unwrap();
        seed(&db, 1, 1_000_000.0, NOTIFY_PROVENANCE, Severity::Critical);
        let mut worker = Notifier::new(|_: &OutgoingMessage| PublishOutcome::RateLimited { retry_after_secs: 7200 });
        worker.publish_one(&mut db, &mut || 1_000_000.0).unwrap();
        for now in [1_000_001.0, 1_003_599.0, 1_000_000.0] {
            let report = worker.publish_one(&mut db, &mut || now).unwrap();
            assert_eq!(report.status, PublishStatus::ProviderBackoff, "{now}");
        }
        let error = worker.publish_one(&mut db, &mut || 1000.0).unwrap_err();
        assert_eq!((error.code(), worker.backoff_until()), ("notification_clock_reversed", None));
        assert_eq!(worker.publish_one(&mut db, &mut || 1030.0).unwrap().status, PublishStatus::RateLimited);
    }

    /// Audit 15H, M1: the wait was measured against the longest one a provider is given, so a short
    /// one stalled for an hour more when the clock went back an hour.
    #[test]
    fn a_short_provider_backoff_ends_with_the_clock_set_back() {
        const START: f64 = 1_000_000.0;
        let limited = |retry_after_secs: u32| {
            let mut db = Connection::open_in_memory().unwrap();
            schema::initialize(&db).unwrap();
            seed(&db, 1, START, NOTIFY_PROVENANCE, Severity::Critical);
            let mut worker = Notifier::new(move |_: &OutgoingMessage| PublishOutcome::RateLimited { retry_after_secs });
            worker.publish_one(&mut db, &mut || START).unwrap();
            assert_eq!(worker.backoff_until(), Some(START + f64::from(retry_after_secs)));
            (db, worker)
        };
        // An hour back, and just more than a clock is waited for: cleared, and sent 30 s later.
        for (retry, back) in [(60, 3600.0), (60, 301.0), (3600, 3600.0), (3600, 301.0)] {
            let (mut db, mut worker) = limited(retry);
            let error = worker.publish_one(&mut db, &mut || START - back).unwrap_err();
            assert_eq!((error.code(), worker.backoff_until()), ("notification_clock_reversed", None), "{retry} {back}");
            let sent = worker.publish_one(&mut db, &mut || START - back + 30.0).unwrap();
            assert_eq!(sent.status, PublishStatus::RateLimited, "{retry} {back}");
        }
        // Waited out: the provider's time itself, and a clock a little behind.
        for (retry, offset) in [(60, 59.0), (60, -300.0), (3600, 3599.0), (3600, -1.0), (3600, -300.0)] {
            let (mut db, mut worker) = limited(retry);
            let report = worker.publish_one(&mut db, &mut || START + offset).unwrap();
            assert_eq!(report.status, PublishStatus::ProviderBackoff, "{retry} {offset}");
            assert_eq!(worker.backoff_until(), Some(START + f64::from(retry)));
        }
    }
}
