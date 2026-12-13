//! Durable Python-shared queue. All admission, leases and counters are transactional.
pub mod hooks;
pub mod priority;
use crate::{CoreResult, error::reject};
use hooks::QueueHooks;
use rusqlite::{Connection, OptionalExtension, params};
use spud_proto::{
    Map, Value,
    strict::{Limits, parse},
    types::Timestamp,
};
use spud_store::{Db, DbPath, OpenOptions};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
/// The queue's default byte capacity (the offline replay queue and the gateway's admission
/// count). A queue opened with [`WorkQueue::open_with_hooks_and_limits`] may be given a larger one.
pub const QUEUE_BYTES: u64 = 32 * 1024 * 1024;
/// The bytes of a queue of `capacity` bytes kept for high and critical alerts: an eighth of it
/// (4 MiB of the default [`QUEUE_BYTES`], as before capacities could differ). Ordinary alerts are
/// refused once the queue's used bytes pass `capacity` less this.
pub const fn ordinary_reserve_bytes(capacity: u64) -> u64 {
    capacity / 8
}
/// The longest lease [`WorkQueue::claim`] grants, in seconds.
pub const MAX_LEASE_SECONDS: u32 = 1200;
/// A lease that ends later than this from now, in seconds, was taken while the clock was ahead. Twice
/// the longest lease, so that a small correction of the clock does not end a live one.
const MAX_LEASE_AHEAD_SECONDS: u32 = 2 * MAX_LEASE_SECONDS;
/// The largest stored result, in bytes of canonical JSON.
const MAX_RESULT_BYTES: usize = 48_000;
pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS events(
 id TEXT PRIMARY KEY, body TEXT NOT NULL, body_digest TEXT NOT NULL,
 priority INTEGER NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
 state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
 lease_token TEXT, lease_until REAL, result TEXT);
 CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS archived_events(id TEXT PRIMARY KEY,body_digest TEXT NOT NULL,archived REAL NOT NULL);
 CREATE INDEX IF NOT EXISTS queue_state ON events(state,priority DESC,created);";
#[derive(Debug, Clone)]
pub struct Claim {
    pub event: Map,
    pub token: String,
    pub lease_until: f64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    pub accepted: usize,
    pub duplicates: usize,
}
pub struct WorkQueue {
    db: Db,
    pub max_events: u32,
    pub max_attempts: u32,
    hooks: QueueHooks,
    network_first: bool,
    segments: PathBuf,
    /// The byte capacity admission counts against ([`QUEUE_BYTES`] unless opened with a larger
    /// one).
    capacity_bytes: u64,
}
fn checked<T>(r: Result<T, spud_proto::strict::ParseError>) -> CoreResult<T> {
    r.map_err(|e| spud_proto::Rejected::new(e.code()).into())
}
fn body(text: &str, sha: &str) -> CoreResult<Map> {
    let v = checked(parse(text.as_bytes(), &Limits::EVENT))?;
    if spud_proto::digest::digest_value(&v).as_str() != sha {
        return reject("queue_evidence_integrity");
    }
    match v {
        Value::Object(m) => Ok(m),
        _ => reject("invalid_queue_event"),
    }
}
fn count(db: &Connection, name: &str, amount: i64) -> CoreResult<()> {
    db.execute(
        "INSERT INTO counters VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
        (name, amount),
    )?;
    Ok(())
}
fn encoded(v: &Value) -> String {
    spud_proto::canonical::to_string(v)
}

/// Whether an event may enter the queue's urgent reserve when ordinary slots
/// are saturated by routine endpoint alerts: all `high`/`critical` events,
/// plus UniFi class-200 IPS detections and medium flow alerts when network-first is enabled.
pub fn is_urgent_event(event: &Map, network_first: bool) -> bool {
    if matches!(event.get("detector_severity").and_then(Value::as_str), Some("high" | "critical")) {
        return true;
    }
    if !network_first {
        return false;
    }
    let format = event.get("source_format").and_then(Value::as_str);
    (format == Some("unifi-cef-v1") && event.get("signature_id").and_then(Value::as_str) == Some("200"))
        || (format == Some("spud-flow-alert-v1")
            && event.get("detector_severity").and_then(Value::as_str) == Some("medium"))
}
impl WorkQueue {
    pub fn open(path: &Path, max_events: u32, max_attempts: u32) -> CoreResult<Self> {
        Self::open_with_hooks(path, max_events, max_attempts, QueueHooks::default())
    }
    pub fn open_with_hooks(path: &Path, max_events: u32, max_attempts: u32, hooks: QueueHooks) -> CoreResult<Self> {
        Self::open_with_hooks_and_bytes(path, max_events, max_attempts, hooks, QUEUE_BYTES)
    }
    /// [`WorkQueue::open_with_hooks`] for a database that carries more than a queue and may
    /// therefore be larger than [`QUEUE_BYTES`] (the gateway's store): `max_bytes` is the page
    /// limit given to SQLite, and a database already larger than it is refused. The queue's own
    /// admission rules still count against [`QUEUE_BYTES`].
    pub fn open_with_hooks_and_bytes(
        path: &Path,
        max_events: u32,
        max_attempts: u32,
        hooks: QueueHooks,
        max_bytes: u64,
    ) -> CoreResult<Self> {
        Self::open_with_hooks_and_limits(path, max_events, max_attempts, hooks, max_bytes, QUEUE_BYTES)
    }
    /// [`WorkQueue::open_with_hooks_and_bytes`] with the byte capacity admission counts against:
    /// `capacity_bytes`, at least [`QUEUE_BYTES`] and at most `max_bytes` (the page limit given to
    /// SQLite). Ordinary alerts are refused once the used bytes pass `capacity_bytes` less
    /// [`ordinary_reserve_bytes`]. SQLite's page limit is set on every open and is not kept in the
    /// file, so a file written under a smaller limit opens as it is and grows to the new one.
    pub fn open_with_hooks_and_limits(
        path: &Path,
        max_events: u32,
        max_attempts: u32,
        hooks: QueueHooks,
        max_bytes: u64,
        capacity_bytes: u64,
    ) -> CoreResult<Self> {
        Self::open_with_cache(path, max_events, max_attempts, hooks, max_bytes, capacity_bytes, None)
    }

    /// The same queue limits with a per-connection SQLite cache allowance. All
    /// durability, journal and admission options stay on the shared profile.
    pub fn open_with_cache(
        path: &Path,
        max_events: u32,
        max_attempts: u32,
        hooks: QueueHooks,
        max_bytes: u64,
        capacity_bytes: u64,
        cache_size_kib: Option<u32>,
    ) -> CoreResult<Self> {
        if max_bytes < QUEUE_BYTES || !(QUEUE_BYTES..=max_bytes).contains(&capacity_bytes) {
            return reject("invalid_queue_limit");
        }
        if !(1..=10000).contains(&max_events) {
            return reject("invalid_queue_limit");
        }
        if !(1..=3).contains(&max_attempts) {
            return reject("invalid_attempt_limit");
        }
        let path = DbPath::new(path)?;
        let db = spud_store::open_rw(
            &path,
            &OpenOptions { max_bytes: Some(max_bytes), cache_size_kib, create_parent_dirs: true, ..OpenOptions::python_shared() },
        )?;
        db.execute_batch(SCHEMA)?;
        hooks.admission.initialize(&db)?;
        let segments = path.parent().join("archive-segments");
        Ok(Self { db, max_events, max_attempts, hooks, network_first: false, segments, capacity_bytes })
    }
    /// Enable network alerts to compete for the urgent reserve.
    pub fn with_network_first(mut self, enabled: bool) -> Self {
        self.network_first = enabled;
        self
    }
    pub fn db(&self) -> &Db {
        &self.db
    }
    pub fn db_mut(&mut self) -> &mut Db {
        &mut self.db
    }
    pub fn urgent_reserve_events(&self) -> u32 {
        // `max_events` is a public field (callers set it after `open`), so the product is taken
        // in u64: `u32 * 256` overflows (a panic under `overflow-checks`) above 16,777,215. The
        // quotient is at most 2.56 % of a u32, so it always fits back.
        u32::try_from(u64::from(self.max_events) * 256 / 10000).unwrap_or(u32::MAX)
    }
    pub fn ordinary_capacity_events(&self) -> u32 {
        self.max_events - self.urgent_reserve_events()
    }
    pub fn used_bytes(&self) -> CoreResult<u64> {
        used(&self.db)
    }
    /// The byte capacity admission counts against.
    pub fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }
    /// Used bytes past which ordinary alerts are refused: the capacity less
    /// [`ordinary_reserve_bytes`], or the whole capacity when no events are reserved for urgent
    /// alerts (a queue of fewer than 40 events), as admission applies it.
    pub fn ordinary_byte_limit(&self) -> u64 {
        if self.urgent_reserve_events() > 0 {
            self.capacity_bytes - ordinary_reserve_bytes(self.capacity_bytes)
        } else {
            self.capacity_bytes
        }
    }
    pub fn enqueue_many(&mut self, events: &[Map], now: Timestamp) -> CoreResult<Admission> {
        self.enqueue(events, now, false)
    }

    /// Like ordinary admission, with a distinct refusal for a candidate that
    /// crosses the ordinary byte ceiling after insertion.
    pub fn enqueue_for_look_ahead(&mut self, event: &Map, now: Timestamp) -> CoreResult<Admission> {
        self.enqueue(std::slice::from_ref(event), now, true)
    }

    fn enqueue(&mut self, events: &[Map], now: Timestamp, distinguish_bytes: bool) -> CoreResult<Admission> {
        if !(1..=1000).contains(&events.len()) {
            return reject("import_count_limit");
        }
        let mut unique = BTreeMap::new();
        for e in events {
            let Some(id) = e.get("event_id").and_then(Value::as_str) else {
                return reject("normalized_event_integrity");
            };
            let mut without = e.clone();
            without.remove("event_id");
            let text = encoded(&Value::Object(e.clone()));
            if id != format!("evt-{}", spud_proto::digest::digest_map(&without)) || text.len() > 65536 {
                return reject("normalized_event_integrity");
            }
            let sha = spud_proto::digest::digest_map(e).as_str().to_owned();
            // Admit only what `claim` and `get` can read back: the stored text must pass the
            // same reader (`Limits::EVENT`, depth 64) to the same digest. An unreadable row at
            // the head of the queue would refuse every later claim (the claim rolls back).
            if body(&text, &sha).is_err() {
                return reject("normalized_event_integrity");
            }
            priority::priority(e, now)?;
            self.hooks.formats.validate(e.get("source_format").and_then(Value::as_str).unwrap_or(""), e)?;
            unique.insert(id, (e, text, sha));
        }
        let ids = unique.keys().copied().collect::<Vec<_>>();
        let sealed = self.hooks.sealed.find_digests(&self.segments, &ids)?;
        let capacity = self.ordinary_capacity_events();
        let reserve = self.urgent_reserve_events();
        let byte_limit = self.ordinary_byte_limit();
        let tx = self.db.immediate()?;
        let mut new = Vec::new();
        for (id, (e, text, sha)) in unique {
            let cold: Option<String> =
                tx.query_row("SELECT body_digest FROM archived_events WHERE id=?1", [id], |r| r.get(0)).optional()?;
            for digest in [cold.as_ref(), sealed.get(id)].into_iter().flatten() {
                if digest != &sha {
                    return reject("archived_evidence_integrity");
                }
            }
            let hot: Option<String> =
                tx.query_row("SELECT body_digest FROM events WHERE id=?1", [id], |r| r.get(0)).optional()?;
            if let Some(hot) = &hot
                && hot != &sha
            {
                return reject("queue_evidence_integrity");
            }
            if hot.is_none() && cold.is_none() && !sealed.contains_key(id) {
                new.push((id, e, text, sha));
            }
        }
        let n: i64 = tx.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        let ordinary = new.iter().any(|(_, e, _, _)| !is_urgent_event(e, self.network_first));
        if !new.is_empty()
            && (n + new.len() as i64 > i64::from(self.max_events)
                || (ordinary && n + new.len() as i64 > i64::from(capacity)))
        {
            count(&tx, "overflow_batches", 1)?;
            count(&tx, "unaccepted_events", events.len() as i64)?;
            tx.commit()?;
            return reject("queue_capacity_no_events_accepted");
        }
        for (id, e, text, sha) in &new {
            tx.execute("INSERT INTO events(id,body,body_digest,priority,created,updated,state) VALUES(?1,?2,?3,?4,?5,?5,'pending')",params![id,text,sha,priority::priority(e,now)?.score,now.as_f64()])?;
            self.hooks.admission.admit(&tx, e, now)?;
        }
        if !new.is_empty() && ordinary && reserve > 0 && used(&tx)? > byte_limit {
            tx.rollback()?;
            let tx = self.db.immediate()?;
            count(&tx, "overflow_batches", 1)?;
            count(&tx, "unaccepted_events", events.len() as i64)?;
            count(&tx, "ordinary_byte_reserve_refusals", 1)?;
            tx.commit()?;
            return reject(if distinguish_bytes { "queue_ordinary_candidate_bytes" } else { "queue_capacity_no_events_accepted" });
        }
        let out = Admission { accepted: new.len(), duplicates: events.len() - new.len() };
        count(&tx, "accepted_events", out.accepted as i64)?;
        count(&tx, "duplicates", out.duplicates as i64)?;
        tx.commit()?;
        Ok(out)
    }
    pub fn present_event_ids(&self, ids: &[&str]) -> CoreResult<BTreeSet<String>> {
        if !(1..=1000).contains(&ids.len()) {
            return reject("import_count_limit");
        }
        let mut out = self.hooks.sealed.find_digests(&self.segments, ids)?.into_keys().collect::<BTreeSet<_>>();
        for id in ids {
            if self
                .db
                .query_row(
                    "SELECT 1 FROM events WHERE id=?1 UNION SELECT 1 FROM archived_events WHERE id=?1",
                    [id],
                    |_| Ok(()),
                )
                .optional()?
                .is_some()
            {
                out.insert((*id).to_owned());
            }
        }
        Ok(out)
    }
    pub fn claim(&mut self, now: Timestamp, lease_seconds: u32) -> CoreResult<Option<Claim>> {
        if !(1..=MAX_LEASE_SECONDS).contains(&lease_seconds) {
            return reject("invalid_lease");
        }
        let tx = self.db.immediate()?;
        let expired: Vec<(String, u32)> = {
            // The worker of a lease from a clock that was ahead may be gone; waiting for the clock
            // to reach its end would hold the event in `processing` for as long as that was.
            let mut st = tx.prepare(
                "SELECT id,attempts FROM events WHERE state='processing' AND (lease_until<=?1 OR lease_until>?2)",
            )?;
            let ahead = now.as_f64() + f64::from(MAX_LEASE_AHEAD_SECONDS);
            st.query_map([now.as_f64(), ahead], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
        };
        for (id, attempts) in expired {
            let exhausted = attempts >= self.max_attempts;
            tx.execute(
                "UPDATE events SET state=?1,lease_token=NULL,lease_until=NULL,updated=?2,result=?3 WHERE id=?4",
                params![
                    if exhausted { "incomplete" } else { "pending" },
                    now.as_f64(),
                    if exhausted {
                        Some("{\"execution\":\"none\",\"reason\":\"lease_expired\",\"status\":\"incomplete\"}")
                    } else {
                        None
                    },
                    id
                ],
            )?;
            count(&tx, "lease_recoveries", 1)?;
        }
        let claims: i64 =
            tx.query_row("SELECT value FROM counters WHERE name='claims'", [], |r| r.get(0)).optional()?.unwrap_or(0);
        let critical = tx
            .query_row(
                "SELECT 1 FROM events WHERE state='pending' AND attempts<?1 AND priority>=95 LIMIT 1",
                [self.max_attempts],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        let fifo = claims % 5 == 4 && !critical;
        let sql = if fifo {
            "SELECT body,body_digest,priority FROM events WHERE state='pending' AND attempts<?1 ORDER BY created,id LIMIT 1"
        } else {
            "SELECT body,body_digest,priority FROM events WHERE state='pending' AND attempts<?1 ORDER BY CASE WHEN priority>=95 THEN 0 WHEN priority>=75 AND created>=?2 THEN 1 ELSE 2 END,priority DESC,created,id LIMIT 1"
        };
        let mut st = tx.prepare(sql)?;
        let mut rows = if fifo {
            st.query(params![self.max_attempts])?
        } else {
            st.query(params![self.max_attempts, now.as_f64() - 300.0])?
        };
        let selected = rows
            .next()?
            .map(|r| Ok::<_, rusqlite::Error>((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))
            .transpose()?;
        drop(rows);
        drop(st);
        let Some((mut text, mut sha, p)) = selected else {
            tx.commit()?;
            return Ok(None);
        };
        let mut dense = false;
        if !fifo
            && p == 25
            && let Some(id) = self.hooks.seed.preferred_seed(&tx, self.max_attempts, now)?
        {
            let choice=tx.query_row("SELECT body,body_digest FROM events WHERE id=?1 AND state='pending' AND attempts<?2 AND priority=25",params![id,self.max_attempts],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
            if let Some((t, s)) = choice {
                text = t;
                sha = s;
                dense = true;
            } else {
                return reject("invalid_seed_selection");
            }
        }
        let event = body(&text, &sha)?;
        let Some(id) = event.get("event_id").and_then(Value::as_str) else { return reject("queue_evidence_integrity") };
        let token = crate::fsutil::uuid4_hex();
        let until = now.as_f64() + f64::from(lease_seconds);
        let changed=tx.execute("UPDATE events SET state='processing',attempts=attempts+1,lease_token=?1,lease_until=?2,updated=?3 WHERE id=?4 AND state='pending'",params![token,until,now.as_f64(),id])?;
        if changed != 1 {
            return reject("queue_evidence_integrity");
        }
        count(&tx, "claims", 1)?;
        if fifo {
            count(&tx, "fairness_claims", 1)?;
        }
        if dense {
            count(&tx, "dense_group_seed_claims", 1)?;
        }
        tx.commit()?;
        Ok(Some(Claim { event, token, lease_until: until }))
    }
    pub fn assert_current(&self, claim: &Claim, now: Timestamp) -> CoreResult<()> {
        if self
            .db
            .query_row(
                "SELECT 1 FROM events WHERE id=?1 AND state='processing' AND lease_token=?2 AND lease_until>?3",
                params![claim.event.get("event_id").and_then(Value::as_str), claim.token, now.as_f64()],
                |_| Ok(()),
            )
            .optional()?
            .is_none()
        {
            return reject("stale_worker_result");
        }
        Ok(())
    }
    pub fn finish(&mut self, claim: &Claim, result: &Map, now: Timestamp) -> CoreResult<()> {
        // The result is checked before the write lock is taken, as before `finish_in` existed.
        finish_checks(result)?;
        let tx = self.db.immediate()?;
        finish_in(&tx, claim, result, now)?;
        tx.commit()?;
        Ok(())
    }
    pub fn retry(&mut self, id: &str) -> CoreResult<()> {
        let tx = self.db.immediate()?;
        let n = tx.execute(
            "UPDATE events SET state='pending' WHERE id=?1 AND state='incomplete' AND attempts<?2",
            params![id, self.max_attempts],
        )?;
        if n != 1 {
            return reject("retry_not_available");
        }
        count(&tx, "operator_retries", 1)?;
        tx.commit()?;
        Ok(())
    }
    /// Stored operational counts, not measured inference/delivery health.
    pub fn health(&self) -> CoreResult<Value> {
        let mut states = Map::new();
        let mut total = 0_u64;
        let mut st = self.db.prepare("SELECT state,count(*) FROM events GROUP BY state")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let s: String = r.get(0)?;
            let n: i64 = r.get(1)?;
            total = total.saturating_add(n.max(0) as u64);
            states.insert(s, n.into());
        }
        let mut counters = Map::new();
        let mut st = self.db.prepare("SELECT name,value FROM counters LIMIT 10001")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            if counters.len() >= 10000 {
                return reject("queue_counter_limit");
            }
            let name: String = r.get(0)?;
            let value: i64 = r.get(1)?;
            counters.insert(name, value.into());
        }
        let reserve_used = total.saturating_sub(u64::from(self.ordinary_capacity_events()));
        Ok(Value::Object(spud_proto::map_of([
            ("states", Value::Object(states)),
            ("counters", Value::Object(counters)),
            ("capacity_events", self.max_events.into()),
            ("ordinary_capacity_events", self.ordinary_capacity_events().into()),
            ("urgent_reserve_events", self.urgent_reserve_events().into()),
            ("urgent_reserve_used", reserve_used.into()),
            ("urgent_reserve_available", u64::from(self.urgent_reserve_events()).saturating_sub(reserve_used).into()),
            // The key set stays fixed: strict readers (spud-notify's metrics) refuse unknown keys.
            ("ordinary_byte_limit", self.ordinary_byte_limit().into()),
            ("queue_used_bytes", self.used_bytes()?.into()),
            ("continuous_collector", false.into()),
            ("inference_health", "not_measured".into()),
            ("notifications_delivered", false.into()),
            ("execution", "none".into()),
        ])))
    }
    pub fn get(&self, id: &str) -> CoreResult<Value> {
        let row: Option<(String, String, String, u32, Option<String>)> = self
            .db
            .query_row("SELECT body,body_digest,state,attempts,result FROM events WHERE id=?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?;
        let Some((text, sha, state, attempts, result)) = row else { return reject("unknown_event") };
        let e = body(&text, &sha)?;
        let result = match result {
            Some(s) => checked(parse(s.as_bytes(), &Limits::with_max_bytes(MAX_RESULT_BYTES)))?,
            None => Value::Null,
        };
        Ok(Value::Object(spud_proto::map_of([
            ("event", Value::Object(e)),
            ("state", state.into()),
            ("attempts", Value::from(attempts)),
            ("result", result),
        ])))
    }
}
/// The result checks of a finish: the state it is stored as, and its canonical text.
fn finish_checks(result: &Map) -> CoreResult<(&'static str, String)> {
    let text = encoded(&Value::Object(result.clone()));
    let state = match result.get("status").and_then(Value::as_str) {
        Some("investigated") => "needs_review",
        Some("incomplete") => "incomplete",
        _ => return reject("invalid_work_result"),
    };
    // Store only what `get` can read back: a result nested past the reader's depth would leave the
    // finished case unreadable for good.
    if result.get("execution").and_then(Value::as_str) != Some("none")
        || parse(text.as_bytes(), &Limits::with_max_bytes(MAX_RESULT_BYTES)).is_err()
    {
        return reject("invalid_work_result");
    }
    Ok((state, text))
}
/// Finish a claimed case inside a transaction the caller already holds, with exactly the
/// checks and statements [`WorkQueue::finish`] uses (`finish` calls this): the result must say
/// `status` `investigated` (stored as `needs_review`) or `incomplete`, and `execution` `none`,
/// and be at most 48,000 bytes as canonical JSON that [`WorkQueue::get`] can read back; the case
/// must still be `processing` under the claim's lease token with the lease not yet ended at `now`;
/// then the `completed_attempts`
/// counter goes up by one. `tx` is the work queue's connection (its `events` and `counters`
/// tables are named without a schema, so they resolve to the queue's main database). A
/// connection in autocommit mode is refused (`queue_needs_transaction`) so the case change and
/// the counter can never be committed apart. Nothing here commits; on an error the caller
/// rolls back (nothing has been written when the result is refused, and nothing when the lease
/// is stale).
pub fn finish_in(tx: &Connection, claim: &Claim, result: &Map, now: Timestamp) -> CoreResult<()> {
    if tx.is_autocommit() {
        return reject("queue_needs_transaction");
    }
    let (state, text) = finish_checks(result)?;
    let n=tx.execute("UPDATE events SET state=?1,result=?2,updated=?3,lease_token=NULL,lease_until=NULL WHERE id=?4 AND state='processing' AND lease_token=?5 AND lease_until>?3",params![state,text,now.as_f64(),claim.event.get("event_id").and_then(Value::as_str),claim.token])?;
    if n != 1 {
        return reject("stale_worker_result");
    }
    count(tx, "completed_attempts", 1)?;
    Ok(())
}
fn used(db: &Connection) -> CoreResult<u64> {
    let pages: i64 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let free: i64 = db.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    let size: i64 = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    Ok(pages.saturating_sub(free).saturating_mul(size) as u64)
}
#[cfg(test)]
mod tests;
