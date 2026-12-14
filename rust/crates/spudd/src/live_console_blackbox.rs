//! Wave 30A: what the console's Black-box pulls page reads of the manager's evidence store, read
//! only: the sensors that report a black box, the newest pulls and one page of the search of what
//! they brought back.
//!
//! **Read only.** The store is opened as `spudd blackbox-storage` opens it
//! ([`crate::agent_decide::open_evidence_ro`]: through its side files while the manager has it
//! open, otherwise immutable, never following a link) and read in one read transaction that is
//! rolled back. A store or table that is not there yet is an empty page, never an error and never
//! created.
//!
//! **Bounded.** At most [`MAX_SEARCH_SCAN`] of the newest pulled copies are looked at, one at a
//! time; at most [`MAX_RECENT_PULLS`] pulls and [`MAX_BLACKBOX_MACHINES`] sensors are listed; one
//! page holds at most [`spud_console::bridges::MAX_SEARCH_PAGE`] records.
//!
//! **Nothing raw.** A record is never returned. What is returned of it is its source, its kind
//! and a summary of at most [`MAX_RECORD_SUMMARY`] characters made of known, harmless fields
//! only ([`SUMMARY_KEYS`]), without control characters, any value that looks like a credential
//! (a PEM block, a JWT, a bearer or basic header, a known token prefix, `password=` and the like)
//! replaced by `[redacted]`. The keyword is matched in this process against what is returned, so
//! a search can never find what was redacted, and no keyword reaches SQL.
use crate::agent_decide::DeviceName;
use crate::{Error, Result};
use spud_console::bridges::{
    BLACKBOX_SOURCES, BlackboxMachine, BlackboxPullSummary, BlackboxRecordRow, BlackboxSearchPage, BlackboxSearchQuery, MAX_BLACKBOX_MACHINES,
    MAX_RECENT_PULLS, MAX_RECORD_SUMMARY, MAX_SEARCH_SCAN,
};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, params};
use std::collections::BTreeMap;
use std::path::Path;

/// The fields of a pulled record that a summary may name, in the order it names them. Nothing
/// else of a record is ever returned.
pub(crate) const SUMMARY_KEYS: [&str; 28] = [
    "collector_id",
    "kind",
    "event_type",
    "action",
    "unit",
    "_SYSTEMD_UNIT",
    "program",
    "SYSLOG_IDENTIFIER",
    "comm",
    "_COMM",
    "user",
    "path",
    "proto",
    "direction",
    "addr",
    "remote_addr",
    "remote_ip",
    "port",
    "remote_port",
    "local_port",
    "severity",
    "bytes",
    "offset",
    "line",
    "message",
    "MESSAGE",
    "result",
    "status",
];

/// The longest value of one field in a summary, in characters.
const MAX_FIELD_CHARS: usize = 96;
/// What stands in for a value that looks like a credential.
pub(crate) const REDACTED: &str = "[redacted]";

/// The site's name for a device, as the health record and the storage view show it.
fn label_of(devices: &BTreeMap<String, DeviceName>, device: &str) -> Option<String> {
    devices.get(device).map(|d| crate::agent_watch::display_name(&d.name, 64))
}

/// A token of the store drawn safely: at most `max` characters of `[A-Za-z0-9_.:-]`.
fn token(text: &str, max: usize) -> String {
    crate::agent_watch::display_token(text, max)
}

/// Whether `text` holds `prefix` at the start of a word, followed by at least `min` characters
/// that a token is made of.
fn word_token(text: &str, prefix: &str, min: usize) -> bool {
    let tokenish = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '/' | '=' | '.');
    text.match_indices(prefix).any(|(at, _)| {
        let starts = text.get(..at).and_then(|before| before.chars().next_back()).is_none_or(|c| !c.is_ascii_alphanumeric());
        let after = text.get(at + prefix.len()..).unwrap_or("");
        starts && after.chars().take_while(|c| tokenish(*c)).count() >= min
    })
}

/// Whether `text` holds a JSON Web Token: `eyJ`, then three dot-separated base64url parts.
fn holds_jwt(text: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    text.match_indices("eyJ").any(|(at, _)| {
        let rest = text.get(at..).unwrap_or("");
        let run: String = rest.chars().take_while(|c| part(*c) || *c == '.').collect();
        let parts: Vec<&str> = run.split('.').collect();
        parts.len() >= 3 && parts.iter().take(2).all(|p| p.len() >= 4)
    })
}

/// The names a credential is given in a `key=value`, `key: value` or JSON `"key": "value"` pair,
/// lower case. Matched anywhere in a word (`API_TOKEN=`, `x-auth-token:`), as before.
const SECRET_KEYS: [&str; 27] = [
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "secret",
    "client_secret",
    "api_key",
    "api-key",
    "apikey",
    "access_key",
    "secret_key",
    "private_key",
    "authorization",
    "cookie",
    "set-cookie",
    "session_id",
    "sessionid",
    "session",
    "credential",
    "credentials",
    "x-api-key",
    "auth",
];

/// What may stand around the separator of a pair: blanks and quotes.
fn pair_filler(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '`')
}

/// Whether lower-case `lower` names `key` as a pair: the key, then (past any quotes or blanks)
/// `=` or `:`. `auth` alone counts only as a whole word, so `author:` and `oauth2:` are plain.
fn holds_pair(lower: &str, key: &str) -> bool {
    lower.match_indices(key).any(|(at, _)| {
        if key == "auth" {
            let before = lower.get(..at).and_then(|b| b.chars().next_back());
            if before.is_some_and(|c| c.is_ascii_alphanumeric()) {
                return false;
            }
        }
        let rest = lower.get(at + key.len()..).unwrap_or("").trim_start_matches(pair_filler);
        // `key:=`, `key: "`, `key = `: a separator, never a further letter of a longer word.
        rest.starts_with('=') || (rest.starts_with(':') && !rest.starts_with("://"))
    })
}

/// Whether `text` holds a URL with a password in it: `scheme://user:password@host`.
fn holds_url_credential(text: &str) -> bool {
    text.match_indices("://").any(|(at, _)| {
        let authority: String = text.get(at + 3..).unwrap_or("").chars().take_while(|c| !c.is_whitespace() && !matches!(c, '/' | '?' | '#')).collect();
        authority.rfind('@').and_then(|end| authority.get(..end)).is_some_and(|user| user.contains(':'))
    })
}

/// Whether one form of a value looks like it carries a credential.
fn form_looks_secret(value: &str) -> bool {
    const PLAIN_MARKERS: [&str; 10] = [
        "-----begin",
        "private key",
        "privatekey",
        "bearer ",
        "client_secret",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
    ];
    const PAIR_MARKERS: [&str; 10] = [
        "authorization:",
        "password=",
        "password:",
        "passwd=",
        "pwd=",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "access_key=",
    ];
    let lower_owned;
    let lower = if value.bytes().any(|b| b.is_ascii_uppercase()) {
        lower_owned = value.to_ascii_lowercase();
        lower_owned.as_str()
    } else {
        value
    };
    let has_pair_sep = lower.contains(['=', ':']);
    PLAIN_MARKERS.iter().any(|m| lower.contains(m))
        || (has_pair_sep
            && (PAIR_MARKERS.iter().any(|m| lower.contains(m))
                || SECRET_KEYS.iter().any(|k| holds_pair(lower, k))
                || holds_url_credential(value)))
        || word_token(value, "Basic ", 8)
        || word_token(lower, "basic ", 16)
        || word_token(lower, "bearer", 8)
        || word_token(value, "sk-", 8)
        || word_token(value, "ghp_", 8)
        || word_token(value, "gho_", 8)
        || word_token(value, "ghu_", 8)
        || word_token(value, "ghs_", 8)
        || word_token(value, "ghr_", 8)
        || word_token(value, "github_pat_", 8)
        || word_token(value, "glpat-", 8)
        || word_token(value, "AKIA", 12)
        || word_token(value, "ASIA", 12)
        || word_token(value, "AIza", 16)
        || holds_jwt(value)
}

/// Whether a value looks like it carries a credential: a PEM block, a JWT, an authorization
/// header, a known token prefix, a URL with a password, or a `password=`, `"token": "..."`,
/// `secret: ...` pair and the like. The whole value is judged, never a cut of it, as it is and
/// with its control characters and blanks made plain (avoiding duplicate allocations when the
/// normalized or compact form equals the input).
pub(crate) fn looks_secret(value: &str) -> bool {
    if form_looks_secret(value) {
        return true;
    }
    let needs_normal = value.chars().any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
        || value.starts_with(' ')
        || value.ends_with(' ')
        || value.contains("  ");
    if needs_normal {
        let spaced: String = value.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        let normal = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
        if normal != value && form_looks_secret(&normal) {
            return true;
        }
    }
    let needs_compact = value.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '`'));
    if needs_compact {
        let compact: String = value.chars().filter(|c| !c.is_whitespace() && !c.is_control() && !matches!(c, '"' | '\'' | '`')).collect();
        if compact != value && form_looks_secret(&compact) {
            return true;
        }
    }
    false
}

/// A token of a record shown as a token: [`REDACTED`] when the whole of it (or what a token
/// keeps of it) [`looks_secret`], else at most `max` characters of `[A-Za-z0-9_.:-]`.
fn shown_token(text: &str, max: usize) -> String {
    if looks_secret(text) {
        return REDACTED.to_owned();
    }
    let kept = token(text, max);
    if kept != text && looks_secret(&kept) { REDACTED.to_owned() } else { kept }
}

/// One field's value as a summary shows it: a scalar only, no control characters, at most
/// [`MAX_FIELD_CHARS`], and [`REDACTED`] for what [`looks_secret`].
fn field_value(value: &Value) -> Option<String> {
    let text = match value {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        other => other.as_i64().map(|n| n.to_string()).or_else(|| other.as_u64().map(|n| n.to_string()))?,
    };
    // A secret cut in two is still a secret: judged whole, before it is cut.
    if looks_secret(&text) {
        return Some(REDACTED.to_owned());
    }
    let clean: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut: String = clean.chars().take(MAX_FIELD_CHARS).collect();
    (!cut.is_empty()).then_some(cut)
}

/// The summary of a pulled record's original: `key=value` of [`SUMMARY_KEYS`] only, at most
/// [`MAX_RECORD_SUMMARY`] characters.
pub(crate) fn summary_of(original: &Map) -> String {
    let mut out = String::new();
    for key in SUMMARY_KEYS {
        let Some(value) = original.get(key).and_then(field_value) else { continue };
        let part = format!("{}={value}", key.trim_start_matches('_').to_ascii_lowercase());
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&part);
        if out.chars().count() >= MAX_RECORD_SUMMARY {
            break;
        }
    }
    // Fields side by side could still read as one credential: the whole is judged too.
    if looks_secret(&out) {
        return REDACTED.to_owned();
    }
    let mut cut: String = out.chars().filter(|c| !c.is_control()).take(MAX_RECORD_SUMMARY).collect();
    if out.chars().count() > MAX_RECORD_SUMMARY {
        cut = cut.chars().take(MAX_RECORD_SUMMARY - 1).collect();
        cut.push('\u{2026}');
    }
    cut
}

fn decode_copy(blob: &[u8]) -> Option<(spud_wire::msg::EventRecord, &'static str)> {
    let record = crate::agent_feed::decode_record(blob).ok()?;
    let data = record.body.get("data")?.as_object()?;
    if data.get("kind").and_then(Value::as_str) != Some("blackbox_pull_copy") {
        return None;
    }
    let original = data.get("original").and_then(Value::as_object);
    let source_str = data
        .get("original_source")
        .and_then(Value::as_str)
        .and_then(|s| BLACKBOX_SOURCES.iter().copied().find(|a| *a == s))
        .or_else(|| {
            original
                .and_then(|o| o.get("source"))
                .and_then(Value::as_str)
                .and_then(|s| BLACKBOX_SOURCES.iter().copied().find(|a| *a == s))
        })
        .unwrap_or("unknown");
    Some((record, source_str))
}

fn summarize_copy(record: &spud_wire::msg::EventRecord, source: &str) -> (String, String, Option<i64>) {
    let original = record
        .body
        .get("data")
        .and_then(Value::as_object)
        .and_then(|d| d.get("original"))
        .and_then(Value::as_object);
    // The kind is judged whole before it is cut or matched, as every summary field is.
    let kind = original.and_then(|o| o.get("kind")).and_then(Value::as_str).map_or_else(|| source.to_owned(), |k| shown_token(k, 48));
    let summary = original.map(summary_of).unwrap_or_default();
    (kind, summary, Some(record.received_ms))
}

fn has_table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)", [name], |r| r.get(0))?)
}

/// The sensors of a storage view, named by the site, sorted by name then id, at most
/// [`MAX_BLACKBOX_MACHINES`].
pub(crate) fn machines_of(rows: Vec<crate::blackbox_pull::audit::BlackboxStorageRow>) -> Vec<BlackboxMachine> {
    let mut out: Vec<BlackboxMachine> = rows
        .into_iter()
        .filter(|r| crate::blackbox_pull::audit::Target::Device(r.device.clone()).validate().is_ok())
        .map(|r| BlackboxMachine {
            label: r.label,
            used_mib: Some(r.used_mib),
            cap_mib: Some(r.cap_mib).filter(|c| *c > 0),
            state: Some(r.state),
            pending_pull: r.pending_pull,
            device: r.device,
        })
        .collect();
    out.sort_by(|a, b| {
        a.label.is_none().cmp(&b.label.is_none()).then_with(|| a.label.as_deref().map(str::to_lowercase).cmp(&b.label.as_deref().map(str::to_lowercase))).then_with(|| a.device.cmp(&b.device))
    });
    out.truncate(MAX_BLACKBOX_MACHINES);
    out
}

/// The newest pulls, with their inspection when they are an inspection's.
fn recent_pulls(conn: &Connection, devices: &BTreeMap<String, DeviceName>) -> Result<Vec<BlackboxPullSummary>> {
    if !has_table(conn, "agent_blackbox_pulls")? {
        return Ok(Vec::new());
    }
    let sql = if has_table(conn, "agent_blackbox_audits")? {
        "SELECT p.pull_id, p.device, p.state, p.reason, p.shipped_records, p.shipped_bytes, p.created_ms, p.updated_ms, \
         a.status, a.chain_ok, a.findings_count FROM agent_blackbox_pulls p LEFT JOIN agent_blackbox_audits a ON a.pull_id = p.pull_id \
         ORDER BY p.created_ms DESC LIMIT ?1"
    } else {
        "SELECT pull_id, device, state, reason, shipped_records, shipped_bytes, created_ms, updated_ms, NULL, NULL, NULL \
         FROM agent_blackbox_pulls ORDER BY created_ms DESC LIMIT ?1"
    };
    let limit = i64::try_from(MAX_RECENT_PULLS).unwrap_or(20);
    let mut st = conn.prepare(sql)?;
    let rows = st.query_map([limit], |r| {
        let n = |i: usize| -> std::result::Result<u64, spud_store::rusqlite::Error> { Ok(u64::try_from(r.get::<_, i64>(i)?).unwrap_or(0)) };
        Ok(BlackboxPullSummary {
            pull_id: r.get(0)?,
            device: r.get(1)?,
            label: None,
            state: r.get(2)?,
            reason: r.get(3)?,
            shipped_records: n(4)?,
            shipped_bytes: n(5)?,
            created_ms: n(6)?,
            updated_ms: n(7)?,
            audit_status: r.get(8)?,
            chain_ok: r.get::<_, Option<i64>>(9)?.map(|c| c != 0),
            findings_count: r.get::<_, Option<i64>>(10)?.map(|f| u64::try_from(f).unwrap_or(0)),
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        let mut p = row?;
        p.label = label_of(devices, &p.device);
        p.pull_id = token(&p.pull_id, 72);
        p.state = token(&p.state, 16);
        p.reason = p.reason.as_deref().map(|r| token(r, 48));
        p.audit_status = p.audit_status.as_deref().map(|s| token(s, 24));
        out.push(p);
    }
    Ok(out)
}

/// One page of the newest pulled copies that match `query` (already checked), looking at no more
/// than [`MAX_SEARCH_SCAN`] of them. The window of the newest copies is cut first, before any
/// filter: a search by sensor or by pull never walks further back into the store than one
/// without.
fn search_copies(conn: &Connection, devices: &BTreeMap<String, DeviceName>, query: &BlackboxSearchQuery, page: &mut BlackboxSearchPage) -> Result<()> {
    if !has_table(conn, "agent_blackbox_copies")? || !has_table(conn, "agent_records")? {
        return Ok(());
    }
    let window = i64::try_from(MAX_SEARCH_SCAN).unwrap_or(2_000);
    // Whether copies older than the window are left out: counted to one past it, no further.
    let held: i64 = conn.query_row("SELECT count(*) FROM (SELECT 1 FROM agent_blackbox_copies ORDER BY rowid DESC LIMIT ?1)", [window.saturating_add(1)], |r| r.get(0))?;
    if held > window {
        page.scan_capped = true;
    }
    let mut st = conn.prepare(
        "SELECT r.id, c.device, c.pull_id, c.original_event_id, r.record, r.stored \
         FROM (SELECT rowid, device, pull_id, original_event_id, record_id FROM agent_blackbox_copies ORDER BY rowid DESC LIMIT ?1) c \
         JOIN agent_records r ON r.id = c.record_id \
         WHERE (?2 IS NULL OR c.device = ?2) AND (?3 IS NULL OR c.pull_id = ?3) AND r.device = c.device \
         ORDER BY c.rowid DESC",
    )?;
    let mut rows = st.query(params![window, query.device, query.pull_id])?;
    let needle = query.q.as_deref().map(str::to_lowercase);
    let mut scanned = 0usize;
    let mut matched = 0usize;
    // One row at a time: one record held at once, whatever the store holds.
    while let Some(row) = rows.next()? {
        if scanned >= MAX_SEARCH_SCAN {
            page.scan_capped = true;
            break;
        }
        scanned += 1;
        let blob: Vec<u8> = row.get(4)?;
        let Some((record, source)) = decode_copy(&blob) else { continue };
        if query.source.as_deref().is_some_and(|s| s != source) {
            continue;
        }
        // Without a keyword filter, rows outside the requested page still count toward
        // `total_matched` and `has_more`, without spending time building redacted summaries.
        if needle.is_none() {
            matched += 1;
            if matched <= query.offset || page.rows.len() >= query.limit {
                continue;
            }
        }
        let (kind, summary, received) = summarize_copy(&record, source);
        let device: String = row.get(1)?;
        let stored: f64 = row.get(5)?;
        let found = BlackboxRecordRow {
            id: row.get(0)?,
            // The manager's own receipt time; the sensor's only when that is not readable.
            received_ms: Some((stored * 1000.0).round()).filter(|ms| ms.is_finite() && *ms >= 0.0).map(|ms| ms as u64).or_else(|| received.and_then(|r| u64::try_from(r).ok())).unwrap_or(0),
            label: label_of(devices, &device),
            device: token(&device, 64),
            pull_id: token(&row.get::<_, String>(2)?, 72),
            // Named by the sensor: judged whole before it is cut, shown or matched.
            original_event_id: shown_token(&row.get::<_, String>(3)?, 96),
            source: source.to_owned(),
            kind,
            summary,
        };
        // Matched against what is shown only, every record-drawn part of it already redacted.
        if let Some(needle) = &needle {
            let fields = [found.label.as_deref().unwrap_or(""), &found.device, &found.pull_id, &found.original_event_id, &found.source, &found.kind, &found.summary];
            if !fields.iter().any(|f| f.to_lowercase().contains(needle.as_str())) {
                continue;
            }
            matched += 1;
        }
        if matched > query.offset && page.rows.len() < query.limit {
            page.rows.push(found);
        }
    }
    page.total_scanned = scanned;
    page.total_matched = matched;
    page.has_more = matched > query.offset.saturating_add(page.rows.len());
    Ok(())
}

/// How long one search may keep its read transaction open, in all.
const SEARCH_DEADLINE: std::time::Duration = std::time::Duration::from_millis(1_500);
/// How many SQLite steps pass between two looks at the clock.
const DEADLINE_STEPS: std::os::raw::c_int = 1_000;

/// Run `read` on `conn` with a hard deadline: SQLite is interrupted once `deadline` has passed,
/// and the interruption is `blackbox_search_timeout`. The handler is taken off again whatever
/// `read` returned, so the connection is left as it was found.
fn with_deadline<T>(conn: &mut Connection, deadline: std::time::Instant, read: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    conn.progress_handler(DEADLINE_STEPS, Some(move || std::time::Instant::now() >= deadline))?;
    let out = read(conn);
    let cleared = conn.progress_handler(0, None::<fn() -> bool>);
    let out = out.map_err(|e| if std::time::Instant::now() >= deadline { Error::new("blackbox_search_timeout") } else { e });
    cleared?;
    out
}

/// The Black-box pulls page's reading of the manager's state `state`: the sensors that report a
/// black box, the newest pulls and one page of the search, in one read transaction. An evidence
/// store that is not there yet is an empty page.
pub(crate) fn search(state: &Path, devices: &BTreeMap<String, DeviceName>, query: &BlackboxSearchQuery) -> Result<BlackboxSearchPage> {
    let query = query.checked().map_err(|e| Error::new(e.code()))?;
    spud_store::fs::check_private_dir(state).map_err(|e| Error::new(e.code()))?;
    let db = state.join(crate::agent_feed::EVIDENCE_DB);
    if std::fs::symlink_metadata(&db).is_err() {
        return Ok(BlackboxSearchPage::default());
    }
    let mut reader = crate::agent_decide::open_evidence_ro(state)?;
    let conn: &mut Connection = match &mut reader {
        crate::agent_decide::Reader::Connected(db) => db.conn_mut(),
        crate::agent_decide::Reader::Immutable(conn) => conn,
    };
    // The reads of the transaction, and so the WAL it holds back, last at most SEARCH_DEADLINE;
    // the roll back runs after the deadline's handler is off, so it is never itself cut short.
    let deadline = std::time::Instant::now() + SEARCH_DEADLINE;
    conn.execute_batch("BEGIN DEFERRED")?;
    let read = with_deadline(conn, deadline, |conn| {
        let mut page = BlackboxSearchPage {
            machines: machines_of(crate::blackbox_pull::audit::blackbox_storage_snapshot(conn, devices)?),
            recent_pulls: recent_pulls(conn, devices)?,
            ..Default::default()
        };
        search_copies(conn, devices, &query, &mut page)?;
        Ok(page)
    });
    let ended = conn.execute_batch("ROLLBACK");
    let page = read?;
    ended?;
    Ok(page)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A made-up credential, put together from its parts at run time, so that no line of this
    /// source is itself shaped like one (the public tree's privacy check): the same bytes.
    fn join(parts: &[&str]) -> String {
        parts.concat()
    }

    fn map(text: &str) -> Map {
        spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap().as_object().unwrap().clone()
    }

    #[test]
    fn a_value_that_looks_like_a_credential_is_redacted_and_an_ordinary_one_is_not() {
        let jwt = format!("eyJ{}.eyJ{}.{}", "a".repeat(10), "b".repeat(10), "c".repeat(10));
        for secret in [
            join(&["-----BEGIN OPENSSH PRIV", "ATE KEY----- b3BlbnNzaC1rZXk"]),
            join(&["Authorization: Bear", "er abcdef0123456789"]),
            join(&["curl -H 'Bear", "er abcdef0123456789'"]),
            join(&["Bas", "ic dXNlcjpwYXNzd29yZA=="]),
            join(&["export OPENAI=sk", "-proj0123456789abcdef"]),
            join(&["gh", "p_0123456789abcdefABCDEF"]),
            join(&["github", "_pat_0123456789abcdef"]),
            join(&["key AK", "IAABCDEFGHIJKLMNOP"]),
            "mysql -u root password=hunter2".to_owned(),
            "https://example.test/cb?token=abc".to_owned(),
            "SECRET=xyz".to_owned(),
            jwt.clone(),
        ] {
            let secret = secret.as_str();
            assert!(looks_secret(secret), "{secret}");
            let original = map(&format!(r#"{{"message":{}}}"#, serde_json::to_string(secret).unwrap()));
            assert_eq!(summary_of(&original), "message=[redacted]", "{secret}");
        }
        for plain in ["disk-usage at 91%", "task-runner started", "a basic check passed", "Accepted publickey for deploy", "eyJust kidding", "AKIA"] {
            assert!(!looks_secret(plain), "{plain}");
        }
    }

    /// 30A High #2: a marker split by blanks or control characters, a JSON pair, a URL with a
    /// password and the other separators are all still found, whole, before anything is cut.
    #[test]
    fn a_credential_split_quoted_or_in_a_url_is_still_redacted() {
        let long = format!("{}password=hunter2", "x ".repeat(200));
        for secret in [
            "pass\nword=secret",
            "pass\u{0}word = secret",
            "Bearer\tabcdef0123456789",
            "Bearer\n\nabcdef0123456789",
            r#"{"token": "abc123"}"#,
            r#"{"password" : "hunter2"}"#,
            r#""passwd":"x""#,
            r#""pwd": "x""#,
            r#""access_token": "x""#,
            r#""refresh_token": "x""#,
            r#""client_secret": "x""#,
            r#""api_key": "x""#,
            r#""apikey": "x""#,
            r#""access_key": "x""#,
            r#""private_key": "x""#,
            r#""authorization": "x""#,
            r#""cookie": "a=b""#,
            r#""set-cookie": "a=b""#,
            r#""session_id": "x""#,
            r#""session": "x""#,
            "secret : x",
            "token = x",
            join(&["https://u:p", "@host.example/path"]).as_str(),
            join(&["postgres://admin:hunter2", "@db.example:5432/x"]).as_str(),
            join(&["Bas", "ic\tdXNlcjpwYXNzd29yZA=="]).as_str(),
            join(&["gl", "pat-0123456789abcdef"]).as_str(),
            join(&["xo", "xa-0123456789"]).as_str(),
            join(&["AS", "IAABCDEFGHIJKLMNOP"]).as_str(),
            join(&["AI", "zaSyA0123456789abcdefghijklmnop"]).as_str(),
            join(&["gh", "o_0123456789abcdef"]).as_str(),
            join(&["-----BEGIN\nRSA PRIV", "ATE KEY-----"]).as_str(),
            long.as_str(),
        ] {
            assert!(looks_secret(secret), "{secret:?}");
            let original = map(&format!(r#"{{"message":{}}}"#, serde_json::to_string(secret).unwrap()));
            assert_eq!(summary_of(&original), "message=[redacted]", "{secret:?}");
        }
        let jwt = format!("eyJ{}.\neyJ{}.{}", "a".repeat(10), "b".repeat(10), "c".repeat(10));
        assert!(looks_secret(&jwt));
        for plain in [
            "ssh://git@host.example/repo",
            "https://host.example:8443/path",
            "pam_unix(sshd:session): session opened for user root",
            "author: example",
            "oauth2 flow started",
            "/etc/example.conf",
        ] {
            assert!(!looks_secret(plain), "{plain}");
        }
    }

    /// 30A High #1: a credential in a copy's kind is shown as `[redacted]`, whole, never cut to
    /// a token that no longer looks like one.
    #[test]
    fn a_kind_or_event_id_that_looks_like_a_credential_is_shown_redacted() {
        assert_eq!(shown_token(&join(&["sk", "-proj0123456789abcdef"]), 48), REDACTED);
        assert_eq!(shown_token("pass\nword=hunter2", 48), REDACTED);
        assert_eq!(shown_token(&format!("{}token=abc", "k".repeat(60)), 48), REDACTED);
        assert_eq!(shown_token("evt-0123", 96), "evt-0123");
        assert_eq!(shown_token("net_conn_new", 48), "net_conn_new");
    }

    /// 30A Medium #4: a read past its deadline is interrupted with its own code, and the handler
    /// is taken off again, so the same connection then reads to the end.
    #[test]
    fn a_read_past_its_deadline_is_interrupted_and_the_handler_is_cleared() {
        let mut conn = Connection::open_in_memory().unwrap();
        let long = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300000) SELECT count(*) FROM n";
        let past = std::time::Instant::now();
        let cut = with_deadline(&mut conn, past, |c| Ok(c.query_row(long, [], |r| r.get::<_, i64>(0))?)).unwrap_err();
        assert_eq!(cut.code(), "blackbox_search_timeout");
        // No handler left behind: the same read now runs to its end.
        assert_eq!(conn.query_row(long, [], |r| r.get::<_, i64>(0)).unwrap(), 300_000);
        // Within its deadline, a read is untouched.
        let later = std::time::Instant::now() + std::time::Duration::from_secs(30);
        assert_eq!(with_deadline(&mut conn, later, |c| Ok(c.query_row("SELECT 7", [], |r| r.get::<_, i64>(0))?)).unwrap(), 7);
    }

    #[test]
    fn a_summary_names_known_fields_only_without_controls_and_is_cut() {
        let original = map(r#"{"kind":"net_conn_new","proto":"tcp","remote_ip":"198.51.100.20","remote_port":443,"cmdline":"sudo secret-tool","env":{"A":"b"},
            "MESSAGE":"line one\nline\u0007two","unknown_secret":"x"}"#);
        let s = summary_of(&original);
        assert_eq!(s, "kind=net_conn_new proto=tcp remote_ip=198.51.100.20 remote_port=443 message=line one line two");
        assert!(!s.contains("cmdline") && !s.contains("secret-tool") && !s.contains("unknown_secret") && !s.contains('{'));
        let long = map(&format!(r#"{{"path":"/{}","message":"{}","line":"{}"}}"#, "p".repeat(400), "m".repeat(400), "l".repeat(400)));
        let s = summary_of(&long);
        assert!(s.chars().count() <= MAX_RECORD_SUMMARY && s.ends_with('\u{2026}') && s.starts_with("path=/ppp"), "{s}");
        assert_eq!(summary_of(&map("{}")), "");
    }
}
