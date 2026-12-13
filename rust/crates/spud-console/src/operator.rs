//! Authenticated operator metadata, separate from original evidence
//! (port of `operator_store.py`).
//!
//! - One-use sign-in tickets are minted only by the SSH-authenticated local
//!   CLI ([`OperatorStore::mint`]); HTTP cannot mint them. Tickets and session
//!   tokens are stored only as SHA-256 hashes.
//! - Sessions expire after one hour; mutating calls need the session's CSRF
//!   token (compared in constant time).
//! - Every mutation is idempotent by `request_id` (the `operations` replay
//!   table): the same actor and body returns the stored result; anything else
//!   is `409 request_conflict`.
//! - Every change is appended to a hash-chained audit (`digest({'body',
//!   'previous'})`), verified before each write, capped at 4000 records.
//! - Notes and dispositions never change detector results. A retry request
//!   saves the previous result and is consumed by a separate worker
//!   ([`OperatorStore::consume_retry`]).
//!
//! `operator.sqlite` is shared with the Python console during the
//! transition: it is opened with the `python_shared` profile and the Python
//! DDL is applied byte-for-byte (`CREATE TABLE IF NOT EXISTS`, no migration
//! table).

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use serde_json::Value as Json;
use spud_proto::digest::{Sha256Hex, ZERO_HASH, digest_value, operator_audit_hash, sha256_hex};
use spud_proto::strict::Limits;
use spud_proto::{Map, Value};
use spud_store::rusqlite::{self, Connection, OptionalExtension, params};
use spud_store::{DbPath, JournalMode, OpenOptions, open_rw};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::api::Clock;
use crate::cases::{CaseError, CaseStore, Source, SourceCase};
use crate::error::{ConsoleError, Result};
use crate::validate::{is_event_id, is_operator_value, is_request_id, is_token};

/// `operator_store.MAX_AUDIT`.
pub const MAX_AUDIT: u64 = 4000;
/// Ticket lifetime (three minutes).
pub const TICKET_SECONDS: f64 = 180.0;
/// The longest ticket [`OperatorStore::mint_lasting`] mints (15 minutes).
pub const MAX_TICKET_SECONDS: f64 = 900.0;
/// Session lifetime (one hour).
pub const SESSION_SECONDS: f64 = 3600.0;
/// Outstanding ticket cap.
pub const MAX_TICKETS: i64 = 8;
/// Concurrent session cap.
pub const MAX_SESSIONS: i64 = 16;
/// Notes per case.
pub const MAX_NOTES: usize = 100;
/// Pending retry cap across cases.
pub const MAX_PENDING_RETRIES: i64 = 10;
/// The single operator identity tickets are minted for.
pub const TICKET_ACTOR: &str = "operator";
/// Byte budget (`PRAGMA max_page_count=2048` at 4 KiB pages).
pub const MAX_STORE_BYTES: u64 = 2048 * 4096;
/// Bound for stored JSON bodies read back (audit, metadata, results).
pub const MAX_RECORD_BYTES: usize = 256 * 1024;

/// The Python DDL, byte-for-byte (`OperatorStore.__init__`).
pub const SCHEMA: &str = "
          CREATE TABLE IF NOT EXISTS tickets(hash TEXT PRIMARY KEY,actor TEXT NOT NULL,expires REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY,actor TEXT NOT NULL,csrf TEXT NOT NULL,expires REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS cases(key TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,previous TEXT NOT NULL,hash TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,actor TEXT NOT NULL,body_hash TEXT NOT NULL,result TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS retry_requests(id TEXT PRIMARY KEY,event_id TEXT NOT NULL,state TEXT NOT NULL,
            body_digest TEXT NOT NULL,attempts INTEGER NOT NULL,previous_result TEXT,created REAL NOT NULL,
            finished REAL,reason TEXT);
        ";

/// The tables the phone console adds beside the Python layout: when each of its sessions began
/// (`login_lasting`), the route it came by, and the name of the device it is on (with the name a
/// ticket was minted for, until it is used). Created only by the phone console's own calls; a
/// store without them is read as one whose sessions have no start, route or name.
pub const PHONE_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS session_starts(hash TEXT PRIMARY KEY,started REAL NOT NULL);\
CREATE TABLE IF NOT EXISTS session_routes(hash TEXT PRIMARY KEY,route TEXT NOT NULL);\
CREATE TABLE IF NOT EXISTS ticket_labels(hash TEXT PRIMARY KEY,label TEXT NOT NULL);\
CREATE TABLE IF NOT EXISTS session_labels(hash TEXT PRIMARY KEY,id TEXT NOT NULL UNIQUE,label TEXT NOT NULL);";
/// The name of a device whose ticket was minted without one, and of a session that has none kept.
pub const DEVICE_LABEL: &str = "device";
/// The longest device name, in characters.
pub const MAX_DEVICE_LABEL: usize = 40;
/// A session's public id: this many lowercase hex characters, drawn at random when it begins. It
/// is never made from the session's token or the token's hash.
pub const SESSION_ID_CHARS: usize = 16;

fn limits() -> Limits {
    Limits::with_max_bytes(MAX_RECORD_BYTES)
}

/// An authenticated session.
#[derive(Clone, PartialEq)]
pub struct Session {
    /// Operator identity (from the ticket, never from the request).
    pub actor: String,
    /// CSRF token for mutating requests.
    pub csrf: String,
    /// Absolute expiry (Unix seconds).
    pub expires_at: f64,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("actor", &self.actor).field("csrf", &"<redacted>").finish()
    }
}

impl Session {
    /// Python `session()` result.
    pub fn view(&self) -> Json {
        serde_json::json!({"enabled": true, "authenticated": true, "actor": self.actor,
                           "csrf": self.csrf, "expires_at": self.expires_at})
    }
}

/// Python `token_hash`: SHA-256 hex of a syntactically valid token.
pub fn token_hash(token: &str) -> Result<String> {
    if !is_token(token) {
        return Err(ConsoleError::unauthenticated());
    }
    Ok(sha256_hex(token.as_bytes()).as_str().to_owned())
}

/// Python `secrets.token_urlsafe(32)`.
pub fn new_token() -> Result<String> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|_| ConsoleError::operator_unavailable())?;
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    raw.zeroize();
    Ok(token)
}

/// A device name as given (`--label`): its ends trimmed, then 1 to [`MAX_DEVICE_LABEL`]
/// characters, none of them a control or one that can hide or reorder text
/// ([`crate::views::is_hidden_char`]).
pub fn device_label(raw: &str) -> Result<String> {
    let label = raw.trim();
    if !(1..=MAX_DEVICE_LABEL).contains(&label.chars().count()) || label.chars().any(crate::views::is_hidden_char) {
        return Err(ConsoleError::new(400, "invalid_device_label"));
    }
    Ok(label.to_owned())
}

/// Whether `id` has the shape of a session's public id.
pub fn is_session_id(id: &str) -> bool {
    id.len() == SESSION_ID_CHARS && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A fresh public id for a session.
fn new_session_id() -> Result<String> {
    let mut raw = [0u8; SESSION_ID_CHARS / 2];
    getrandom::getrandom(&mut raw).map_err(|_| ConsoleError::operator_unavailable())?;
    Ok(hex::encode(raw))
}

/// Python `key(source, event_id)`.
pub fn case_key(source: &str, event_id: &str) -> Result<String> {
    if !matches!(source, "hot" | "archive") || !is_event_id(event_id) {
        return Err(ConsoleError::new(400, "invalid_case"));
    }
    Ok(format!("{source}:{event_id}"))
}

fn fv(x: f64) -> Value {
    Value::from_f64(x).unwrap_or(Value::Null)
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn csrf_matches(given: &str, stored: &str) -> bool {
    given.as_bytes().ct_eq(stored.as_bytes()).into()
}

/// Proto value to HTTP JSON.
pub fn to_json(value: Value) -> Result<Json> {
    Json::try_from(value).map_err(|_| ConsoleError::operator_unavailable())
}

pub(crate) fn read_session(conn: &Connection, token: &str, csrf: Option<&str>, now: f64) -> Result<Session> {
    let hash = token_hash(token)?;
    let row: Option<(String, String, f64)> = conn
        .query_row("SELECT actor,csrf,expires FROM sessions WHERE hash=? AND expires>?", params![hash, now], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((actor, stored, expires_at)) = row else { return Err(ConsoleError::unauthenticated()) };
    if let Some(given) = csrf
        && !csrf_matches(given, &stored)
    {
        return Err(ConsoleError::csrf());
    }
    Ok(Session { actor, csrf: stored, expires_at })
}

/// Python `verify_audit`: `(records, head)`.
fn verify_audit_conn(conn: &Connection, deadline: Option<Instant>) -> Result<(u64, Sha256Hex)> {
    let integrity = ConsoleError::new(503, "operator_audit_integrity");
    let late = || deadline.is_some_and(|d| Instant::now() >= d);
    let mut previous = Sha256Hex::zero();
    let mut seq = 0u64;
    let mut stmt = conn.prepare("SELECT seq,body,previous,hash FROM audit ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        if late() {
            return Err(ConsoleError::new(503, "operator_audit_deadline"));
        }
        seq += 1;
        let row_seq: i64 = row.get(0)?;
        let body: String = row.get(1)?;
        let prev: String = row.get(2)?;
        let hash: String = row.get(3)?;
        if seq > MAX_AUDIT || u64::try_from(row_seq).ok() != Some(seq) || prev != previous.as_str() {
            return Err(integrity);
        }
        let parsed = spud_proto::strict::parse(body.as_bytes(), &limits()).map_err(|_| integrity)?;
        let expect = operator_audit_hash(&parsed, &previous);
        if expect.as_str() != hash {
            return Err(integrity);
        }
        previous = expect;
    }
    if late() {
        return Err(ConsoleError::new(503, "operator_audit_deadline"));
    }
    Ok((seq, previous))
}

/// Python `_audit`: verify, then append `{actor, kind, at, data}`.
pub(crate) fn audit_conn(conn: &Connection, now: f64, actor: &str, kind: &str, data: Value) -> Result<()> {
    let (seq, previous) = verify_audit_conn(conn, None)?;
    if seq >= MAX_AUDIT {
        return Err(ConsoleError::new(503, "operator_audit_capacity"));
    }
    let body = obj(vec![("actor", Value::from(actor)), ("kind", Value::from(kind)), ("at", fv(now)), ("data", data)]);
    let hash = operator_audit_hash(&body, &previous);
    let next = i64::try_from(seq + 1).map_err(|_| ConsoleError::new(503, "operator_audit_capacity"))?;
    conn.execute(
        "INSERT INTO audit VALUES(?,?,?,?)",
        params![next, spud_proto::canonical::to_string(&body), previous.as_str(), hash.as_str()],
    )?;
    Ok(())
}

fn read_metadata(conn: &Connection, key: &str) -> Result<Map> {
    let row: Option<(String, String)> = conn
        .query_row("SELECT body,digest FROM cases WHERE key=?", [key], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let integrity = ConsoleError::new(503, "operator_case_integrity");
    let Some((body, stored)) = row else {
        let mut m = Map::new();
        m.insert("version".into(), Value::from(0i64));
        m.insert("status".into(), Value::from("unreviewed"));
        m.insert("assignee".into(), Value::from(""));
        m.insert("notes".into(), Value::Array(Vec::new()));
        return Ok(m);
    };
    let value = spud_proto::strict::parse(body.as_bytes(), &limits()).map_err(|_| integrity)?;
    if digest_value(&value).as_str() != stored {
        return Err(integrity);
    }
    match value {
        Value::Object(m)
            if m.get("version").and_then(Value::as_u64).is_some()
                && m.get("notes").and_then(Value::as_array).is_some()
                && m.get("status").and_then(Value::as_str).is_some()
                && m.get("assignee").and_then(Value::as_str).is_some() =>
        {
            Ok(m)
        }
        _ => Err(integrity),
    }
}

fn retry_info(conn: &Connection, source: &str, event_id: &str, case: &SourceCase) -> Result<Value> {
    let mut stmt =
        conn.prepare("SELECT id,state,created,finished,reason FROM retry_requests WHERE event_id=? ORDER BY created")?;
    let rows = stmt
        .query_map([event_id], |r| {
            let id: String = r.get(0)?;
            let state: String = r.get(1)?;
            let created: f64 = r.get(2)?;
            let finished: Option<f64> = r.get(3)?;
            let reason: Option<String> = r.get(4)?;
            Ok((id, state, created, finished, reason))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let pending = rows.iter().any(|r| r.1 == "pending");
    let eligible = source == "hot" && case.state == "incomplete" && case.attempts < 3 && rows.len() < 2 && !pending;
    let requests = rows
        .into_iter()
        .map(|(id, state, created, finished, reason)| {
            obj(vec![
                ("id", Value::from(id)),
                ("state", Value::from(state)),
                ("created", fv(created)),
                ("finished", finished.map_or(Value::Null, fv)),
                ("reason", reason.map_or(Value::Null, Value::from)),
            ])
        })
        .collect();
    Ok(obj(vec![
        ("eligible", Value::Bool(eligible)),
        ("reason", Value::from(if eligible { "eligible_incomplete_case" } else { "not_eligible_or_retry_pending" })),
        ("requests", Value::Array(requests)),
    ]))
}

/// Python `_source_case` error mapping (the Python handler turned queue
/// rejections into 400 and absent stores into 503).
fn source_error(e: CaseError) -> ConsoleError {
    match e {
        CaseError::NotConfigured | CaseError::Missing | CaseError::Unavailable => {
            ConsoleError::new(503, "case_store_unavailable")
        }
        _ => ConsoleError::new(400, "invalid_operator_request"),
    }
}

/// The operator store. Opened per request (as in Python) and dropped after.
pub struct OperatorStore {
    pub(crate) db: spud_store::Db,
    clock: Clock,
    cases: Arc<dyn CaseStore>,
    queue: Option<PathBuf>,
}

impl OperatorStore {
    /// Open (creating if missing, owner-only) the operator database.
    pub fn open(path: &Path, cases: Arc<dyn CaseStore>, queue: Option<PathBuf>, clock: Clock) -> Result<Self> {
        let db_path = DbPath::new(path)?;
        let opts = OpenOptions { max_bytes: Some(MAX_STORE_BYTES), ..OpenOptions::python_shared() };
        let db = open_rw(&db_path, &opts)?;
        db.execute_batch(SCHEMA)?;
        Ok(OperatorStore { db, clock, cases, queue })
    }

    pub(crate) fn now(&self) -> f64 {
        (self.clock)()
    }

    /// The store's clock, to read again inside a transaction that holds the store.
    pub(crate) fn clock(&self) -> Clock {
        self.clock.clone()
    }

    /// The raw connection (tests and the audit exporter).
    pub fn conn(&self) -> &Connection {
        self.db.conn()
    }

    /// Python `verify_audit`.
    pub fn verify_audit(&self, deadline: Option<Instant>) -> Result<(u64, Sha256Hex)> {
        verify_audit_conn(self.db.conn(), deadline)
    }

    /// Python `mint()`: a one-use, three-minute ticket. Only for the local,
    /// SSH-authenticated CLI; there is no HTTP route to this.
    pub fn mint(&mut self) -> Result<String> {
        let token = new_token()?;
        let hash = token_hash(&token)?;
        let now = self.now();
        let tx = self.db.immediate()?;
        tx.execute("DELETE FROM tickets WHERE expires<=?", [now])?;
        let count: i64 = tx.query_row("SELECT count(*) FROM tickets", [], |r| r.get(0))?;
        if count >= MAX_TICKETS {
            return Err(ConsoleError::new(429, "ticket_capacity"));
        }
        tx.execute("INSERT INTO tickets VALUES(?,?,?)", params![hash, TICKET_ACTOR, now + TICKET_SECONDS])?;
        audit_conn(&tx, now, TICKET_ACTOR, "ticket_minted_via_ssh", Value::Object(Map::new()))?;
        tx.commit()?;
        Ok(token)
    }

    /// [`Self::mint`], with a ticket that lasts `seconds` (60 to [`MAX_TICKET_SECONDS`]) instead
    /// of three minutes: for a ticket typed by hand on a phone. The same capacity and audit row.
    /// Only for the local, SSH-authenticated command; there is no HTTP route to this.
    pub fn mint_lasting(&mut self, seconds: f64) -> Result<String> {
        self.mint_labelled(seconds, None)
    }

    /// [`Self::mint_lasting`], for the device named `label` ([`device_label`]): the name is kept
    /// beside the ticket and goes to the session the ticket starts. `None` keeps no name, and the
    /// session is then called [`DEVICE_LABEL`].
    pub fn mint_labelled(&mut self, seconds: f64, label: Option<&str>) -> Result<String> {
        let label = label.map(device_label).transpose()?;
        if !(60.0..=MAX_TICKET_SECONDS).contains(&seconds) {
            return Err(ConsoleError::new(400, "invalid_ticket_length"));
        }
        let token = new_token()?;
        let hash = token_hash(&token)?;
        let now = self.now();
        if label.is_some() {
            self.db.execute_batch(PHONE_SCHEMA)?;
        }
        let tx = self.db.immediate()?;
        tx.execute("DELETE FROM tickets WHERE expires<=?", [now])?;
        let count: i64 = tx.query_row("SELECT count(*) FROM tickets", [], |r| r.get(0))?;
        if count >= MAX_TICKETS {
            return Err(ConsoleError::new(429, "ticket_capacity"));
        }
        tx.execute("INSERT INTO tickets VALUES(?,?,?)", params![hash, TICKET_ACTOR, now + seconds])?;
        if let Some(label) = &label {
            tx.execute("DELETE FROM ticket_labels WHERE hash NOT IN (SELECT hash FROM tickets)", [])?;
            tx.execute("INSERT INTO ticket_labels VALUES(?,?)", params![hash, label])?;
        }
        audit_conn(&tx, now, TICKET_ACTOR, "ticket_minted_via_ssh", obj(vec![("seconds", fv(seconds))]))?;
        tx.commit()?;
        Ok(token)
    }

    /// Python `login(ticket)`: consumes the ticket, returns `(token, session)`.
    pub fn login(&mut self, ticket: &str) -> Result<(String, Session)> {
        let hashed = token_hash(ticket)?;
        let now = self.now();
        let token = new_token()?;
        let csrf = new_token()?;
        let tx = self.db.immediate()?;
        let actor: Option<String> = tx
            .query_row("SELECT actor FROM tickets WHERE hash=? AND expires>?", params![hashed, now], |r| r.get(0))
            .optional()?;
        let Some(actor) = actor else { return Err(ConsoleError::new(401, "invalid_or_expired_ticket")) };
        tx.execute("DELETE FROM sessions WHERE expires<=?", [now])?;
        let count: i64 = tx.query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))?;
        if count >= MAX_SESSIONS {
            return Err(ConsoleError::new(429, "session_capacity"));
        }
        tx.execute("DELETE FROM tickets WHERE hash=?", [&hashed])?;
        tx.execute(
            "INSERT INTO sessions VALUES(?,?,?,?)",
            params![token_hash(&token)?, actor, csrf, now + SESSION_SECONDS],
        )?;
        audit_conn(&tx, now, &actor, "session_started", Value::Object(Map::new()))?;
        tx.commit()?;
        let session = self.session(&token, None)?;
        Ok((token, session))
    }

    /// Python `session(token, csrf=None)`: 401 without a live session, 403
    /// when a CSRF value is given and does not match.
    pub fn session(&self, token: &str, csrf: Option<&str>) -> Result<Session> {
        read_session(self.db.conn(), token, csrf, self.now())
    }

    /// Python `logout(token, csrf)`.
    pub fn logout(&mut self, token: &str, csrf: Option<&str>) -> Result<Json> {
        let csrf = csrf.filter(|c| is_token(c)).ok_or(ConsoleError::csrf())?;
        let hash = token_hash(token)?;
        self.end_sessions(
            "session_ended",
            |conn, now| Ok(read_session(conn, token, Some(csrf), now)?.actor),
            |conn| {
                crate::admin::forget(conn, Some(&hash))?;
                Ok(conn.execute("DELETE FROM sessions WHERE hash=?", [&hash])?)
            },
            |_| Value::Object(Map::new()),
        )?;
        Ok(serde_json::json!({"enabled": true, "authenticated": false}))
    }

    /// The phone console's sign-in ([`crate::phone`]): consumes the ticket like [`Self::login`],
    /// but the session lasts `seconds` and its start is kept in `session_starts`, an extra table
    /// the Python layout does not have (`CREATE TABLE IF NOT EXISTS`, nothing else changes), so
    /// that answering can ask for a recent sign-in. Returns `(token, session, started)`.
    pub fn login_lasting(&mut self, ticket: &str, seconds: f64) -> Result<(String, Session, f64)> {
        self.login_on_route(ticket, seconds, None)
    }

    /// [`Self::login_lasting`], with the route the sign-in came by (`loopback` or `public`) kept
    /// in `session_routes`, another extra table: the session then works on that route only
    /// ([`crate::phone::lookup_on`]). `None` keeps no route (the session works on either).
    pub fn login_on_route(&mut self, ticket: &str, seconds: f64, route: Option<&str>) -> Result<(String, Session, f64)> {
        if !(60.0..=crate::phone::VIEW_SECONDS).contains(&seconds) {
            return Err(ConsoleError::new(400, "invalid_session_length"));
        }
        let hashed = token_hash(ticket)?;
        let now = self.now();
        let token = new_token()?;
        let csrf = new_token()?;
        self.db.execute_batch(PHONE_SCHEMA)?;
        let tx = self.db.immediate()?;
        let actor: Option<String> = tx
            .query_row("SELECT actor FROM tickets WHERE hash=? AND expires>?", params![hashed, now], |r| r.get(0))
            .optional()?;
        let Some(actor) = actor else { return Err(ConsoleError::new(401, "invalid_or_expired_ticket")) };
        tx.execute("DELETE FROM sessions WHERE expires<=?", [now])?;
        tx.execute("DELETE FROM session_starts WHERE hash NOT IN (SELECT hash FROM sessions)", [])?;
        tx.execute("DELETE FROM session_routes WHERE hash NOT IN (SELECT hash FROM sessions)", [])?;
        tx.execute("DELETE FROM session_labels WHERE hash NOT IN (SELECT hash FROM sessions)", [])?;
        let count: i64 = tx.query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))?;
        if count >= MAX_SESSIONS {
            return Err(ConsoleError::new(429, "session_capacity"));
        }
        tx.execute("DELETE FROM tickets WHERE hash=?", [&hashed])?;
        // The device's name moves from the ticket to the session, in the same write that uses the
        // ticket up. A name that is not one (changed by hand) is not carried over.
        let label: Option<String> =
            tx.query_row("SELECT label FROM ticket_labels WHERE hash=?", [&hashed], |r| r.get(0)).optional()?;
        let label = label.and_then(|l| device_label(&l).ok()).unwrap_or_else(|| DEVICE_LABEL.to_owned());
        tx.execute("DELETE FROM ticket_labels WHERE hash NOT IN (SELECT hash FROM tickets)", [])?;
        let session_hash = token_hash(&token)?;
        tx.execute("INSERT INTO sessions VALUES(?,?,?,?)", params![session_hash, actor, csrf, now + seconds])?;
        tx.execute("INSERT INTO session_starts VALUES(?,?)", params![session_hash, now])?;
        if let Some(route) = route {
            tx.execute("INSERT INTO session_routes VALUES(?,?)", params![session_hash, route])?;
        }
        tx.execute("INSERT INTO session_labels VALUES(?,?,?)", params![session_hash, new_session_id()?, label])?;
        audit_conn(&tx, now, &actor, "session_started", obj(vec![("seconds", fv(seconds))]))?;
        tx.commit()?;
        let session = self.session(&token, None)?;
        Ok((token, session, now))
    }

    /// "Sign out everywhere" from a signed-in page: the session and its CSRF token must be
    /// valid; then every session ends. Returns how many ended.
    pub fn logout_everywhere(&mut self, token: &str, csrf: Option<&str>) -> Result<u64> {
        let csrf = csrf.filter(|c| is_token(c)).ok_or(ConsoleError::csrf())?;
        self.db.execute_batch(PHONE_SCHEMA)?;
        self.end_sessions(
            "sessions_revoked",
            |conn, now| Ok(read_session(conn, token, Some(csrf), now)?.actor),
            |conn| {
                let removed = conn.execute("DELETE FROM sessions", [])?;
                conn.execute("DELETE FROM session_starts", [])?;
                conn.execute("DELETE FROM session_routes", [])?;
                conn.execute("DELETE FROM session_labels", [])?;
                crate::admin::forget(conn, None)?;
                Ok(removed)
            },
            |count| obj(vec![("count", Value::from(count))]),
        )
    }

    /// "Sign out this device" from a signed-in page: the session and its CSRF token must be valid
    /// and the sign-in no older than [`crate::phone::ANSWER_SECONDS`]; then the one session whose
    /// public id is `id` ends, and nothing else does. Returns whether it was the caller's own.
    /// No live session with that id is `404 device_not_found`.
    pub fn logout_device(&mut self, token: &str, csrf: Option<&str>, id: &str) -> Result<bool> {
        let csrf = csrf.filter(|c| is_token(c)).ok_or(ConsoleError::csrf())?;
        let missing = ConsoleError::new(404, "device_not_found");
        if !is_session_id(id) {
            return Err(missing);
        }
        let own = token_hash(token)?;
        self.db.execute_batch(PHONE_SCHEMA)?;
        // Found in the transaction that ends it, at that transaction's one time.
        let target = std::cell::RefCell::new(None::<String>);
        self.end_sessions(
            "device_session_revoked",
            |conn, now| {
                let actor = read_session(conn, token, Some(csrf), now)?.actor;
                let started: Option<f64> =
                    conn.query_row("SELECT started FROM session_starts WHERE hash=?", [&own], |r| r.get(0)).optional()?;
                if !started.is_some_and(|s| crate::phone::recent(s, now)) {
                    return Err(ConsoleError::new(403, "recent_sign_in_required"));
                }
                let found: Option<String> = conn
                    .query_row(
                        "SELECT s.hash FROM sessions s JOIN session_labels l ON l.hash=s.hash WHERE l.id=? AND s.expires>?",
                        params![id, now],
                        |r| r.get(0),
                    )
                    .optional()?;
                target.replace(Some(found.ok_or(missing)?));
                Ok(actor)
            },
            |conn| {
                let target = target.borrow();
                let target = target.as_ref().ok_or(missing)?;
                let removed = conn.execute("DELETE FROM sessions WHERE hash=?", [target])?;
                if removed == 0 {
                    return Err(missing);
                }
                conn.execute("DELETE FROM session_starts WHERE hash=?", [target])?;
                conn.execute("DELETE FROM session_routes WHERE hash=?", [target])?;
                conn.execute("DELETE FROM session_labels WHERE hash=?", [target])?;
                crate::admin::forget(conn, Some(target))?;
                Ok(removed)
            },
            |count| obj(vec![("count", Value::from(count)), ("id", Value::from(id))]),
        )?;
        Ok(target.into_inner().is_some_and(|hash| hash == own))
    }

    /// Revoke every session (CS item "revoke-all"; local CLI only).
    pub fn revoke_all(&mut self, actor: &str) -> Result<u64> {
        self.end_sessions(
            "sessions_revoked",
            |_, _| Ok(actor.to_owned()),
            |conn| {
                crate::admin::forget(conn, None)?;
                Ok(conn.execute("DELETE FROM sessions", [])?)
            },
            |count| obj(vec![("count", Value::from(count))]),
        )
    }

    /// End sessions with an audit row. `who` names the actor, or refuses; `end` deletes the
    /// sessions and says how many; `data` is the audit row's. Taking access away never waits on
    /// the audit: when its row cannot be written (the chain is at its capacity, does not verify,
    /// or the store is at its size limit), the sessions still end, without a row, and the log
    /// says so. Giving access (a ticket, a sign-in) still fails closed on the same errors.
    fn end_sessions(
        &mut self,
        kind: &str,
        who: impl Fn(&Connection, f64) -> Result<String>,
        end: impl Fn(&Connection) -> Result<usize>,
        data: impl Fn(u64) -> Value,
    ) -> Result<u64> {
        let now = self.now();
        let tx = self.db.immediate()?;
        let actor = who(&tx, now)?;
        let count = u64::try_from(end(&tx)?).unwrap_or(u64::MAX);
        let audit_code = match audit_conn(&tx, now, &actor, kind, data(count)) {
            Ok(()) => {
                tx.commit()?;
                return Ok(count);
            }
            // A full store may have ended the transaction already, so the change starts again.
            Err(e) => {
                drop(tx);
                e.code()
            }
        };
        let tx = self.db.immediate()?;
        who(&tx, now)?;
        let count = u64::try_from(end(&tx)?).unwrap_or(u64::MAX);
        tx.commit()?;
        // Only now is it true: the log never says that sessions ended which did not.
        tracing::warn!(code = audit_code, kind, "sessions_ended_without_audit");
        Ok(count)
    }

    fn source_case(&self, source: &str, event_id: &str) -> Result<SourceCase> {
        case_key(source, event_id)?;
        let src = Source::from_operator(source).ok_or(ConsoleError::new(400, "invalid_case"))?;
        self.cases.source_case(src, event_id).map_err(source_error)
    }

    /// Python `case(token, source, event_id)`: metadata plus retry status.
    pub fn case(&self, token: &str, source: &str, event_id: &str) -> Result<Json> {
        self.session(token, None)?;
        let key = case_key(source, event_id)?;
        let case = self.source_case(source, event_id)?;
        self.verify_audit(None)?;
        let mut meta = read_metadata(self.db.conn(), &key)?;
        meta.insert("retry".into(), retry_info(self.db.conn(), source, event_id, &case)?);
        to_json(Value::Object(meta))
    }

    /// Python `update(token, csrf, request)`: one versioned, idempotent,
    /// audited metadata change (`note`, `assign`, `status` or `retry`).
    pub fn update(&mut self, token: &str, csrf: Option<&str>, request: &Value) -> Result<Json> {
        let csrf = csrf.filter(|c| is_token(c)).ok_or(ConsoleError::csrf())?;
        let invalid = ConsoleError::new(400, "invalid_update");
        let fields = request.as_object().ok_or(invalid)?;
        const KEYS: [&str; 6] = ["change", "event_id", "request_id", "source", "value", "version"];
        if fields.len() != KEYS.len() || KEYS.iter().any(|k| !fields.contains_key(*k)) {
            return Err(invalid);
        }
        let get = |k: &str| fields.get(k).unwrap_or(&Value::Null);
        let (Some(source), Some(event_id)) = (get("source").as_str(), get("event_id").as_str()) else {
            return Err(ConsoleError::new(400, "invalid_case"));
        };
        let key = case_key(source, event_id)?;
        let version = get("version").as_u64().filter(|_| get("version").as_number().is_some_and(|n| n.is_integer()));
        let rid = get("request_id").as_str().filter(|r| is_request_id(r));
        let (Some(version), Some(rid)) = (version, rid) else { return Err(invalid) };
        let value =
            get("value").as_str().filter(|v| is_operator_value(v)).ok_or(ConsoleError::new(400, "invalid_value"))?;
        let change = get("change").as_str().unwrap_or("");
        let change_ok = match change {
            "note" => (1..=2000).contains(&value.trim().chars().count()),
            "assign" => value.chars().count() <= 80,
            "status" => matches!(value, "unreviewed" | "reviewed" | "dismissed"),
            "retry" => value.is_empty(),
            _ => false,
        };
        if !change_ok {
            return Err(ConsoleError::new(400, "invalid_change"));
        }
        let request_hash = digest_value(request);
        let now = self.now();
        let cases = Arc::clone(&self.cases);
        let tx = self.db.immediate()?;
        let actor = read_session(&tx, token, Some(csrf), now)?.actor;
        verify_audit_conn(&tx, None)?;
        let prior: Option<(String, String, String)> = tx
            .query_row("SELECT actor,body_hash,result FROM operations WHERE id=?", [rid], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        if let Some((prior_actor, body_hash, result)) = prior {
            if prior_actor != actor || body_hash != request_hash.as_str() {
                return Err(ConsoleError::new(409, "request_conflict"));
            }
            let stored = spud_proto::strict::parse(result.as_bytes(), &limits())
                .map_err(|_| ConsoleError::operator_unavailable())?;
            tx.commit()?;
            return to_json(stored);
        }
        let src = Source::from_operator(source).ok_or(ConsoleError::new(400, "invalid_case"))?;
        let case = cases.source_case(src, event_id).map_err(source_error)?;
        let mut meta = read_metadata(&tx, &key)?;
        let current = meta.get("version").and_then(Value::as_u64).unwrap_or(u64::MAX);
        if current != version {
            return Err(ConsoleError::new(409, "case_version_conflict"));
        }
        match change {
            "note" => {
                let notes = meta.get_mut("notes").and_then(|n| match n {
                    Value::Array(a) => Some(a),
                    _ => None,
                });
                let notes = notes.ok_or(ConsoleError::new(503, "operator_case_integrity"))?;
                if notes.len() >= MAX_NOTES {
                    return Err(ConsoleError::new(409, "note_capacity"));
                }
                notes.push(obj(vec![
                    ("actor", Value::from(actor.as_str())),
                    ("at", fv(now)),
                    ("text", Value::from(value)),
                ]));
            }
            "assign" => {
                meta.insert("assignee".into(), Value::from(value));
            }
            "status" => {
                meta.insert("status".into(), Value::from(value));
            }
            _ => {
                let info = retry_info(&tx, source, event_id, &case)?;
                if info.get("eligible") != Some(&Value::Bool(true)) {
                    return Err(ConsoleError::new(409, "retry_not_eligible"));
                }
                let pending: i64 =
                    tx.query_row("SELECT count(*) FROM retry_requests WHERE state='pending'", [], |r| r.get(0))?;
                if pending >= MAX_PENDING_RETRIES {
                    return Err(ConsoleError::new(429, "retry_capacity"));
                }
                tx.execute(
                    "INSERT INTO retry_requests VALUES(?,?,?,?,?,?,?,?,?)",
                    params![
                        rid,
                        event_id,
                        "pending",
                        case.body_digest,
                        case.attempts,
                        case.result,
                        now,
                        None::<f64>,
                        None::<String>
                    ],
                )?;
            }
        }
        let next = version + 1;
        meta.insert("version".into(), Value::from(next));
        let meta_value = Value::Object(meta.clone());
        tx.execute(
            "INSERT INTO cases VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET body=excluded.body,digest=excluded.digest",
            params![key, spud_proto::canonical::to_string(&meta_value), digest_value(&meta_value).as_str()],
        )?;
        audit_conn(
            &tx,
            now,
            &actor,
            &format!("case_{change}"),
            obj(vec![
                ("source", Value::from(source)),
                ("event_id", Value::from(event_id)),
                ("version", Value::from(next)),
                ("request_id", Value::from(rid)),
                ("value", Value::from(value)),
            ]),
        )?;
        meta.insert("retry".into(), retry_info(&tx, source, event_id, &case)?);
        let result = Value::Object(meta);
        tx.execute(
            "INSERT INTO operations VALUES(?,?,?,?)",
            params![rid, actor, request_hash.as_str(), spud_proto::canonical::to_string(&result)],
        )?;
        tx.commit()?;
        to_json(result)
    }

    /// Python `consume_retry()`: one atomic retry transition that retains the
    /// previous result. No inference and no actions. Attaches the active
    /// queue through `spud-store` (never opens a raw descriptor on it).
    pub fn consume_retry(&mut self) -> Result<Json> {
        let queue = self.queue.clone().ok_or(ConsoleError::new(503, "case_store_unavailable"))?;
        let queue_path = DbPath::new(&queue)?;
        let same_fs = std::fs::metadata(&queue).ok().map(|m| m.dev())
            == std::fs::metadata(self.db.path().as_path()).ok().map(|m| m.dev());
        if !same_fs {
            return Err(ConsoleError::new(503, "retry_filesystem"));
        }
        let opts = OpenOptions {
            journal_mode: JournalMode::Preserve,
            create: spud_store::Create::Never,
            ..OpenOptions::python_shared()
        };
        self.db.attach(&queue_path, "hot", &opts)?;
        let result = self.consume_attached();
        let detached = self.db.detach("hot");
        let value = result?;
        detached?;
        Ok(value)
    }

    fn consume_attached(&mut self) -> Result<Json> {
        let mode: String = self.db.query_row("PRAGMA hot.journal_mode", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(ConsoleError::new(503, "retry_journal"));
        }
        self.db.execute_batch("PRAGMA hot.synchronous=FULL")?;
        let now = self.now();
        let tx = self.db.immediate()?;
        verify_audit_conn(&tx, None)?;
        type Row = (String, String, i64, String, Option<String>);
        let row: Option<Row> = tx
            .query_row(
                "SELECT id,event_id,attempts,body_digest,previous_result FROM retry_requests WHERE state='pending' ORDER BY created,id LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((id, event_id, attempts, body_digest, previous)) = row else {
            tx.commit()?;
            return Ok(serde_json::json!({"status": "idle"}));
        };
        type Event = (String, i64, String, String, Option<String>);
        let event: Option<Event> = tx
            .query_row("SELECT state,attempts,body_digest,body,result FROM hot.events WHERE id=?", [&event_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?;
        let valid = event.is_some_and(|(state, ev_attempts, ev_digest, body, result)| {
            state == "incomplete"
                && ev_attempts == attempts
                && ev_attempts < 3
                && ev_digest == body_digest
                && result == previous
                && spud_proto::strict::parse(body.as_bytes(), &Limits::EVENT)
                    .is_ok_and(|b| digest_value(&b).as_str() == body_digest)
        });
        let state = if valid { "applied" } else { "rejected" };
        if valid {
            tx.execute("UPDATE hot.events SET state='pending',updated=? WHERE id=?", params![now, event_id])?;
            tx.execute(
                "INSERT INTO hot.counters VALUES('operator_retries',1) ON CONFLICT(name) DO UPDATE SET value=value+1",
                [],
            )?;
        }
        tx.execute(
            "UPDATE retry_requests SET state=?,finished=?,reason=? WHERE id=?",
            params![state, now, if valid { "explicit_operator_retry" } else { "source_changed" }, id],
        )?;
        let previous_sha = sha256_hex(previous.as_deref().unwrap_or("").as_bytes());
        audit_conn(
            &tx,
            now,
            "retry-worker",
            &format!("retry_{state}"),
            obj(vec![
                ("event_id", Value::from(event_id.as_str())),
                ("request_id", Value::from(id.as_str())),
                ("previous_result_sha256", Value::from(previous_sha.as_str())),
            ]),
        )?;
        tx.commit()?;
        Ok(
            serde_json::json!({"status": state, "event_id": event_id, "original_result_retained": true, "execution": "none"}),
        )
    }
}

/// The zero hash, re-exported for audit consumers.
pub const AUDIT_GENESIS: &str = ZERO_HASH;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    #[test]
    fn one_use_ticket_csrf_expiry_and_audit_tamper_fail_closed() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let time = Arc::new(AtomicU64::new(1000));
        let t = time.clone();
        let mut store = OperatorStore::open(
            &dir.path().join("operator.db"),
            Arc::new(crate::cases::Unconfigured),
            None,
            Arc::new(move || t.load(Ordering::SeqCst) as f64),
        )
        .unwrap();
        let ticket = store.mint().unwrap();
        let (token, session) = store.login(&ticket).unwrap();
        assert!(store.login(&ticket).is_err());
        assert_eq!(store.session(&token, Some(&"x".repeat(43))).unwrap_err().code(), "csrf_required");
        assert!(store.logout(&token, None).is_err());
        assert!(store.session(&token, Some(&session.csrf)).is_ok());
        let count = store.verify_audit(None).unwrap().0;
        assert_eq!(count, 2);
        time.store(5000, Ordering::SeqCst);
        assert!(store.session(&token, None).is_err());
        store.conn().execute("UPDATE audit SET hash=?1 WHERE seq=1", ["0".repeat(64)]).unwrap();
        assert_eq!(store.verify_audit(None).unwrap_err().code(), "operator_audit_integrity");
        assert!(store.mint().is_err());
    }

    /// Wave 18D: an audit that is full or does not verify must not keep a lost phone signed in.
    #[test]
    fn sessions_end_even_when_the_audit_cannot_take_a_row() {
        let sign_in = |broken: bool| {
            let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let path = dir.path().join("operator.db");
            let mut store = OperatorStore::open(&path, Arc::new(crate::cases::Unconfigured), None, Arc::new(|| 1000.0)).unwrap();
            let ticket = store.mint().unwrap();
            let (token, session, _) = store.login_lasting(&ticket, 3600.0).unwrap();
            let code = if broken {
                store.conn().execute("UPDATE audit SET hash=?1 WHERE seq=1", ["0".repeat(64)]).unwrap();
                "operator_audit_integrity"
            } else {
                let (count, _) = store.verify_audit(None).unwrap();
                let tx = store.db.immediate().unwrap();
                let mut previous: String = tx.query_row("SELECT hash FROM audit WHERE seq=?", [i64::try_from(count).unwrap()], |r| r.get(0)).unwrap();
                for seq in count + 1..=MAX_AUDIT {
                    let body = obj(vec![("actor", Value::from("operator")), ("kind", Value::from("filler"))]);
                    let hash = operator_audit_hash(&body, &Sha256Hex::parse(&previous).unwrap());
                    let row = params![i64::try_from(seq).unwrap(), spud_proto::canonical::to_string(&body), previous, hash.as_str()];
                    tx.execute("INSERT INTO audit VALUES(?,?,?,?)", row).unwrap();
                    previous = hash.as_str().to_owned();
                }
                tx.commit().unwrap();
                "operator_audit_capacity"
            };
            (dir, store, token, session.csrf, code)
        };
        for broken in [false, true] {
            let left = |store: &OperatorStore| -> (i64, i64) {
                let count = |table: &str| store.conn().query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap();
                (count("sessions"), count("audit"))
            };
            // Giving access still fails closed, with the audit's own reason.
            let (_dir, mut store, token, csrf, code) = sign_in(broken);
            let rows = left(&store).1;
            assert_eq!(store.mint().unwrap_err().code(), code);
            // A sign-out still needs the session and its CSRF token.
            assert_eq!(store.logout(&token, Some(&"x".repeat(43))).unwrap_err().code(), "csrf_required");
            assert_eq!(store.logout_everywhere(&token, Some(&"x".repeat(43))).unwrap_err().code(), "csrf_required");
            assert!(store.logout_everywhere(&"x".repeat(43), Some(&csrf)).is_err());
            assert_eq!(left(&store), (1, rows));
            store.logout(&token, Some(&csrf)).unwrap();
            assert!(store.session(&token, None).is_err());
            assert_eq!(left(&store), (0, rows), "no audit row is added to an audit that cannot take one");

            // One way of signing out is enough for the full audit: its 4,000 rows are slow to check.
            if !broken {
                continue;
            }
            let (_dir, mut store, token, csrf, _) = sign_in(broken);
            assert_eq!(store.logout_everywhere(&token, Some(&csrf)).unwrap(), 1);
            assert_eq!(left(&store), (0, rows));

            let (_dir, mut store, token, _, _) = sign_in(broken);
            assert_eq!(store.revoke_all(TICKET_ACTOR).unwrap(), 1);
            assert!(store.session(&token, None).is_err());
            assert_eq!(left(&store), (0, rows));
        }
    }

    /// Wave 18D: the log says sessions ended without an audit row only once they have.
    #[test]
    fn the_log_says_sessions_ended_without_audit_only_after_they_have() {
        use std::sync::Mutex;
        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let signed_in = || {
            let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let mut store =
                OperatorStore::open(&dir.path().join("operator.db"), Arc::new(crate::cases::Unconfigured), None, Arc::new(|| 1000.0)).unwrap();
            let ticket = store.mint().unwrap();
            store.login(&ticket).unwrap();
            store.conn().execute("UPDATE audit SET hash=?1 WHERE seq=1", ["0".repeat(64)]).unwrap();
            (dir, store)
        };
        let sessions = |store: &OperatorStore| -> i64 { store.conn().query_row("SELECT count(*) FROM sessions", [], |r| r.get(0)).unwrap() };
        let log = Log::default();
        let writer = log.clone();
        // While one subscriber lives, the thread that first uses a log line decides for all whether
        // it is heard; with two, every one is asked. So a test beside this one cannot silence it.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
        tracing::subscriber::with_default(subscriber, || {
            // The first use, on a thread that has no subscriber.
            std::thread::scope(|s| {
                s.spawn(|| assert_eq!(signed_in().1.revoke_all(TICKET_ACTOR).unwrap(), 1));
            });
            let said = || String::from_utf8(std::mem::take(&mut *log.0.lock().unwrap())).unwrap();
            let refused = || ConsoleError::new(503, "made_up_refusal");
            let delete = |conn: &Connection| Ok(conn.execute("DELETE FROM sessions", [])?);

            // The second try cannot end the sessions, or the actor is refused in it: they stay, and
            // nothing says that they ended.
            let (_dir, mut store) = signed_in();
            let tries = std::cell::Cell::new(0);
            let second = || {
                tries.set(tries.get() + 1);
                tries.get() == 2
            };
            let end = |conn: &Connection| if second() { Err(refused()) } else { delete(conn) };
            let e = store.end_sessions("sessions_revoked", |_, _| Ok(TICKET_ACTOR.to_owned()), end, |_| Value::Null).unwrap_err();
            assert_eq!((e.code(), tries.get(), sessions(&store)), ("made_up_refusal", 2, 1));
            assert_eq!(said(), "");
            tries.set(0);
            let who = |_: &Connection, _: f64| if second() { Err(refused()) } else { Ok(TICKET_ACTOR.to_owned()) };
            let e = store.end_sessions("sessions_revoked", who, delete, |_| Value::Null).unwrap_err();
            assert_eq!((e.code(), tries.get(), sessions(&store)), ("made_up_refusal", 2, 1));
            assert_eq!(said(), "");

            // They end: said once, with the audit's own reason.
            assert_eq!(store.revoke_all(TICKET_ACTOR).unwrap(), 1);
            assert_eq!(sessions(&store), 0);
            let said = said();
            assert_eq!(said.matches("sessions_ended_without_audit").count(), 1, "{said}");
            assert!(said.contains("WARN") && said.contains("operator_audit_integrity") && said.contains("sessions_revoked"), "{said}");
        });
    }

    /// Two devices signed in at 1000: the caller's for an hour, the other's for a minute.
    struct TwoDevices {
        dir: tempfile::TempDir,
        store: OperatorStore,
        time: Arc<AtomicU64>,
        token: String,
        csrf: String,
        id: String,
        other: String,
    }

    const FOUR: [&str; 4] = ["sessions", "session_starts", "session_routes", "session_labels"];

    impl TwoDevices {
        fn new() -> Self {
            let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let time = Arc::new(AtomicU64::new(1000));
            let t = time.clone();
            let mut store = Self::open(dir.path(), Arc::new(move || t.load(Ordering::SeqCst) as f64));
            let ticket = store.mint().unwrap();
            let (token, session, _) = store.login_on_route(&ticket, 3600.0, Some("loopback")).unwrap();
            let ticket = store.mint().unwrap();
            let (other, _, _) = store.login_on_route(&ticket, 60.0, Some("loopback")).unwrap();
            let id = store
                .conn()
                .query_row("SELECT id FROM session_labels WHERE hash=?", [token_hash(&other).unwrap()], |r| r.get(0))
                .unwrap();
            TwoDevices { dir, store, time, token, csrf: session.csrf, id, other }
        }

        fn open(dir: &Path, clock: Clock) -> OperatorStore {
            OperatorStore::open(&dir.join("operator.db"), Arc::new(crate::cases::Unconfigured), None, clock).unwrap()
        }

        fn end_other(&mut self) -> Result<bool> {
            self.store.logout_device(&self.token, Some(&self.csrf), &self.id)
        }

        /// The rows of the four session tables, and of the audit.
        fn rows(&self) -> [i64; 5] {
            let count = |table: &str| self.store.conn().query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            let [a, b, c, d] = FOUR.map(count);
            [a, b, c, d, count("audit")]
        }

        /// The kind and the time of the audit's last row; its chain must hold.
        fn last_audit(&self) -> (String, f64) {
            self.store.verify_audit(None).unwrap();
            let body: String = self.store.conn().query_row("SELECT body FROM audit ORDER BY seq DESC LIMIT 1", [], |r| r.get(0)).unwrap();
            let body: Json = serde_json::from_str(&body).unwrap();
            (body["kind"].as_str().unwrap().to_owned(), body["at"].as_f64().unwrap())
        }
    }

    #[test]
    fn a_device_can_be_signed_out_until_its_sign_in_ends_and_not_after() {
        // Its last second, then the second it ends in.
        let mut two = TwoDevices::new();
        assert_eq!(two.rows(), [2, 2, 2, 2, 4]);
        two.time.store(1059, Ordering::SeqCst);
        assert!(!two.end_other().unwrap(), "not the caller's own");
        assert_eq!(two.rows(), [1, 1, 1, 1, 5]);
        assert_eq!(two.last_audit(), ("device_session_revoked".to_owned(), 1059.0));
        assert_eq!(two.end_other().unwrap_err().code(), "device_not_found");
        assert!(two.store.session(&two.token, None).is_ok() && two.store.session(&two.other, None).is_err());

        let mut two = TwoDevices::new();
        two.time.store(1060, Ordering::SeqCst);
        assert_eq!(two.end_other().unwrap_err().code(), "device_not_found");
        assert_eq!(two.rows(), [2, 2, 2, 2, 4]);

        // The caller's own sign-in ends like any other, and is said first.
        two.time.store(4600, Ordering::SeqCst);
        assert_eq!(two.end_other().unwrap_err().code(), "authentication_required");
        assert_eq!(two.rows(), [2, 2, 2, 2, 4]);
    }

    #[test]
    fn a_device_is_signed_out_at_one_reading_of_the_clock() {
        let mut two = TwoDevices::new();
        // Each reading is a second later than the one before: the first is its last second.
        let t = Arc::new(AtomicU64::new(1059));
        let clock = t.clone();
        two.store = TwoDevices::open(two.dir.path(), Arc::new(move || clock.fetch_add(1, Ordering::SeqCst) as f64));
        assert!(!two.end_other().unwrap());
        assert_eq!(two.last_audit(), ("device_session_revoked".to_owned(), 1059.0));
        assert_eq!(t.load(Ordering::SeqCst), 1060, "read once");
    }

    #[test]
    fn a_device_is_looked_up_once_the_store_is_held_not_before() {
        let mut two = TwoDevices::new();
        let (asked, asking) = std::sync::mpsc::channel();
        two.store = TwoDevices::open(
            two.dir.path(),
            Arc::new(move || {
                let _ = asked.send(());
                1030.0
            }),
        );
        // Another writer holds the store, and ends the device's sign-in before it lets go.
        let mut holder = TwoDevices::open(two.dir.path(), Arc::new(|| 1030.0));
        let hash = token_hash(&two.other).unwrap();
        let tx = holder.db.immediate().unwrap();
        tx.execute("UPDATE sessions SET expires=1030 WHERE hash=?", [&hash]).unwrap();
        let ended = std::thread::scope(|s| {
            let two = &mut two;
            let ending = s.spawn(move || two.end_other());
            asking.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
            // Long enough to have looked, if it looks without the store.
            std::thread::sleep(std::time::Duration::from_millis(200));
            tx.commit().unwrap();
            ending.join().unwrap()
        });
        assert_eq!(ended.unwrap_err().code(), "device_not_found");
        assert_eq!(two.rows(), [2, 2, 2, 2, 4], "nothing is ended and no row says so");
    }

    #[test]
    fn a_device_is_signed_out_whole_or_not_at_all() {
        for table in FOUR {
            let mut two = TwoDevices::new();
            two.store
                .conn()
                .execute_batch(&format!("CREATE TRIGGER stop BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT,'stop'); END;"))
                .unwrap();
            assert!(two.end_other().is_err(), "{table}");
            assert_eq!(two.rows(), [2, 2, 2, 2, 4], "{table}");
            assert!(two.store.session(&two.other, None).is_ok(), "{table}");
            two.store.conn().execute_batch("DROP TRIGGER stop;").unwrap();
            assert!(!two.end_other().unwrap(), "{table}");
            assert_eq!(two.rows(), [1, 1, 1, 1, 5], "{table}");
        }
        // With an audit that takes no row it ends all the same, and only it.
        let mut two = TwoDevices::new();
        two.store.conn().execute("UPDATE audit SET hash=?1 WHERE seq=1", ["0".repeat(64)]).unwrap();
        assert!(!two.end_other().unwrap());
        assert_eq!(two.rows(), [1, 1, 1, 1, 4]);
        assert!(two.store.session(&two.token, None).is_ok());
    }
}
