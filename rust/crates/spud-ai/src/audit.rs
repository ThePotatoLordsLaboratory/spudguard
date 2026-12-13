//! Audit and queue boundaries (traits; `spudd` wires the real ledger and queue).

use crate::error::{AiError, AiResult};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, Transaction, TransactionBehavior};

/// Append-only audit sink (the Python `Ledger.add(kind, body)` interface).
pub trait AuditSink {
    /// Append one entry. Failure must abort the caller's attempt.
    fn add(&mut self, kind: &str, body: Value) -> AiResult<()>;
}

/// In-memory audit sink for tests and dry runs.
#[derive(Clone, Debug, Default)]
pub struct MemoryAudit {
    /// Entries in order.
    pub entries: Vec<(String, Value)>,
}

impl MemoryAudit {
    /// Kinds in order.
    pub fn kinds(&self) -> Vec<&str> {
        self.entries.iter().map(|(k, _)| k.as_str()).collect()
    }
    /// Count of entries with `kind`.
    pub fn count(&self, kind: &str) -> usize {
        self.entries.iter().filter(|(k, _)| k == kind).count()
    }
}

impl AuditSink for MemoryAudit {
    fn add(&mut self, kind: &str, body: Value) -> AiResult<()> {
        self.entries.push((kind.to_owned(), body));
        Ok(())
    }
}

/// A leased queue claim (Python `{"event", "token", "lease_until"}`).
#[derive(Clone, Debug, PartialEq)]
pub struct Claim {
    /// The verified event body.
    pub event: Map,
    /// `event["event_id"]`.
    pub event_id: String,
    /// Lease token (uuid4 hex).
    pub token: String,
    /// Lease expiry (seconds).
    pub lease_until: f64,
}

/// The queue operations the AI lanes need. `spud-core::queue` implements it
/// over the Python-shared `queue.sqlite` (`OpenOptions::python_shared`).
///
/// The d1 lane's own tables (`pattern_verdicts`, `d1_screened`, `d1_escalated`)
/// and the router/history tables live in the same database, exactly as in
/// Python, so the lanes run SQL on [`LaneQueue::conn`].
pub trait LaneQueue {
    /// The queue database connection.
    fn conn(&self) -> &Connection;
    /// `WorkQueue.max_attempts`.
    fn max_attempts(&self) -> i64;
    /// `WorkQueue.finish(claim, result, now)`.
    fn finish(&self, claim: &Claim, result: &Map, now: f64) -> AiResult<()>;
    /// `WorkQueue.assert_current(claim, now)`; `stale_worker_result` when the lease is lost.
    fn assert_current(&self, claim: &Claim, now: f64) -> AiResult<()>;
}

/// Run `f` inside a transaction on a shared connection (`with db:` plus
/// `BEGIN IMMEDIATE` when `immediate`). Commits on `Ok`, rolls back on `Err`.
pub fn with_tx<T>(conn: &Connection, immediate: bool, f: impl FnOnce(&Transaction<'_>) -> AiResult<T>) -> AiResult<T> {
    let behavior = if immediate { TransactionBehavior::Immediate } else { TransactionBehavior::Deferred };
    let tx = Transaction::new_unchecked(conn, behavior)?;
    let value = f(&tx)?;
    tx.commit()?;
    Ok(value)
}

/// `WorkQueue.count(name, amount)` on the shared `counters` table.
pub fn count(conn: &Connection, name: &str, amount: i64) -> AiResult<()> {
    conn.execute(
        "INSERT INTO counters VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
        (name, amount),
    )?;
    Ok(())
}

/// Python `AttemptLedger`: audit observations are attempt-scoped; every add
/// first re-checks that this worker still owns the lease.
pub struct AttemptLedger<'a, Q: LaneQueue + ?Sized, L: AuditSink + ?Sized> {
    ledger: &'a mut L,
    queue: &'a Q,
    claim: &'a Claim,
    now: f64,
}

impl<'a, Q: LaneQueue + ?Sized, L: AuditSink + ?Sized> AttemptLedger<'a, Q, L> {
    /// Wrap a ledger for one claim.
    pub fn new(ledger: &'a mut L, queue: &'a Q, claim: &'a Claim, now: f64) -> Self {
        AttemptLedger { ledger, queue, claim, now }
    }
}

impl<Q: LaneQueue + ?Sized, L: AuditSink + ?Sized> AuditSink for AttemptLedger<'_, Q, L> {
    fn add(&mut self, kind: &str, body: Value) -> AiResult<()> {
        self.queue.assert_current(self.claim, self.now)?;
        let kind = format!("attempt_{kind}");
        let wrapped = crate::util::obj([
            ("event_id", Value::from(self.claim.event_id.as_str())),
            ("attempt_id", Value::from(self.claim.token.as_str())),
            ("authoritative_result", Value::Bool(false)),
            ("observation", body),
        ]);
        self.ledger.add(&kind, wrapped)
    }
}

/// A failing sink, for tests of audit-failure paths.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailingAudit;

impl AuditSink for FailingAudit {
    fn add(&mut self, _kind: &str, _body: Value) -> AiResult<()> {
        Err(AiError::rejected("audit_unavailable"))
    }
}
