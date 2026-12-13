//! The guided integration inventory: a read-only list of the integrations and sources the owner
//! explicitly selected (sensor streams, the DNS feed, flow slots, the backup target, a
//! notification channel, an advisory feed, the case bridge, ...), each with its owner, its
//! permissions and the custody they need, and what has actually been observed of it.
//!
//! Strictly optional: the offline overview carries an `integration_inventory` member only when the
//! inventory file is configured ([`crate::api::Config::integration_inventory`]); without it the
//! panel is not drawn and every page is as before.
//!
//! Rules:
//! - Declarative and read-only. Nothing here discovers, scans, probes, enrolls or connects to
//!   anything; the console only reads one owner-only file.
//! - Explicit selection only. An entry whose `selection_mode` is not `explicit` or `manual`
//!   (automatic discovery or enrollment, or anything unknown) is refused: only its id and the
//!   refusal are shown, nothing else from it is carried or drawn.
//! - Observed is never inferred from configuration: an entry declared `observed` without both an
//!   observation time and a receipt reference is shown as `unqualified`; an observation in the
//!   future is `unqualified`; one older than its limit is `stale`.
//! - Links are checked hard ([`check_reference`]): only `https://` to a public host name, or a
//!   local relative path. User information, secret-looking parameters, `javascript:`, `data:`,
//!   `file:` and every other scheme, raw IP addresses (private ones by name), internal host
//!   names, control characters and `..` are refused; a refused link is never drawn or carried.
//! - Free text is redacted ([`crate::redact`]) and bounded before it is carried; the panel shows
//!   the number of redactions. The overview member holds only that sanitized projection, never
//!   the raw file.
//! - Every size is bounded: the file by [`INVENTORY_JSON_LIMITS`], entries by [`MAX_ENTRIES`],
//!   text by character caps and the markup by [`MAX_INVENTORY_HTML_BYTES`] (refused, never cut).

use maud::{Markup, html};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spud_proto::strict::Limits;

use crate::ai_budget::{Envelope, Unavailable, envelope};
use crate::bounded_json;
use crate::logic::{Tone, format_time};
use crate::redact::{Tally, internal_host_name, redact, secret_key, sensitive_in_link, visibly_blank};
use crate::views::{badge, card, notice, safe_text};

/// The schema the file names.
pub const INVENTORY_SCHEMA: &str = "spudguard.integration_inventory/v1";
/// Largest file read, in bytes.
pub const MAX_INVENTORY_JSON_BYTES: usize = 64 * 1024;
/// Strict JSON limits for the file.
pub const INVENTORY_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_INVENTORY_JSON_BYTES,
    max_depth: 6,
    max_string_bytes: 1024,
    max_container_items: 64,
    max_total_values: 4096,
    allow_floats: false,
};
/// Strict JSON limits for the projection the overview carries (redaction markers may lengthen
/// text a little; the caps below still bind it).
const PROJECTION_JSON_LIMITS: Limits = Limits { max_bytes: 2 * MAX_INVENTORY_JSON_BYTES, max_string_bytes: 2048, ..INVENTORY_JSON_LIMITS };
/// Complete markup ceiling, checked after rendering.
pub const MAX_INVENTORY_HTML_BYTES: usize = 128 * 1024;
/// Most entries.
pub const MAX_ENTRIES: usize = 48;
/// Longest name, owner or label, in characters (after redaction).
pub const MAX_NAME_CHARS: usize = 80;
/// Longest sentence, in characters (after redaction).
pub const MAX_TEXT_CHARS: usize = 200;
/// Longest link, in bytes.
pub const MAX_URL_BYTES: usize = 512;
/// Longest id or receipt reference.
pub const MAX_CODE_CHARS: usize = 96;
/// An observation older than this is stale, unless the entry sets its own limit.
pub const DEFAULT_STALE_AFTER_SECONDS: u64 = 86_400;
/// The shortest and longest per-entry staleness limit.
pub const STALE_AFTER_RANGE: std::ops::RangeInclusive<u64> = 60..=30 * 86_400;
/// Clock skew allowed before an observation counts as in the future.
pub const FUTURE_SKEW_SECONDS: u64 = 300;

/// The fixed statement the panel always carries.
pub const DECLARATIVE: &str = "This list is what the owner selected and wrote down. The console does not discover, scan, enroll or connect to anything, and a listed permission is a record, not a grant.";

/// Fixed safe refusal of the whole file; no input text is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct InventoryError {
    code: &'static str,
}

impl InventoryError {
    /// Stable safe code only.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

const FORMAT: InventoryError = InventoryError { code: "integration_inventory_format" };
const BOUND: InventoryError = InventoryError { code: "integration_inventory_bound" };
const UNSUPPORTED: InventoryError = InventoryError { code: "integration_inventory_unsupported" };
const AUTHORITY: InventoryError = InventoryError { code: "integration_inventory_claims_authority" };
const DUPLICATE: InventoryError = InventoryError { code: "integration_inventory_duplicate_id" };
const HTML_BOUND: InventoryError = InventoryError { code: "integration_inventory_html_bound" };

type Result<T> = std::result::Result<T, InventoryError>;

// ------------------------------------------------------------------ the file

/// The file, as the owner wrote it. Unknown members are refused.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryFile {
    /// [`INVENTORY_SCHEMA`].
    pub schema: String,
    /// When it was written (Unix seconds).
    pub generated_at_unix: u64,
    /// Must be `"none"`.
    pub authority: String,
    /// Must be `true`.
    pub performs_nothing: bool,
    /// The selected integrations.
    pub entries: Vec<EntryIn>,
}

/// One selected integration.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryIn {
    /// 1 to 64 of lower-case letters, digits, `_` and `-`, unique.
    pub id: String,
    /// What it is called.
    pub name: String,
    /// One of [`KINDS`].
    pub kind: String,
    /// `explicit` or `manual`; anything else is refused.
    pub selection_mode: String,
    /// The operator or service that owns it.
    pub owner: String,
    /// What it may do.
    pub permissions: PermissionsIn,
    /// One of [`STATES`], as declared.
    pub observed_state: String,
    /// When it was last observed (required for `observed`).
    #[serde(default)]
    pub observed_at_unix: Option<u64>,
    /// The receipt or check reference of that observation (required for `observed`).
    #[serde(default)]
    pub receipt: Option<String>,
    /// This entry's staleness limit, in seconds ([`STALE_AFTER_RANGE`]).
    #[serde(default)]
    pub stale_after_seconds: Option<u64>,
    /// A documentation link ([`check_reference`]).
    #[serde(default)]
    pub reference_url: Option<String>,
    /// A sentence of note.
    #[serde(default)]
    pub note: Option<String>,
}

/// What an integration may do.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsIn {
    /// One of [`ACCESS`].
    pub access: String,
    /// What exactly, in a sentence.
    pub scope: String,
    /// The custody required (who holds the key or account, where it lives).
    pub custody: String,
}

/// Allowlisted kinds.
pub const KINDS: [(&str, &str); 9] = [
    ("sensor_stream", "Sensor stream"),
    ("dns_feed", "DNS feed"),
    ("flow_slots", "Flow slots"),
    ("backup_target", "Backup target"),
    ("notification_channel", "Notification channel"),
    ("advisory_feed", "Advisory feed"),
    ("case_bridge", "Case bridge"),
    ("model_line", "Model line"),
    ("log_source", "Log source"),
];
/// Accepted selection modes.
pub const SELECTION_MODES: [(&str, &str); 2] = [("explicit", "Explicitly selected by the owner"), ("manual", "Added by hand")];
/// Access levels.
pub const ACCESS: [(&str, &str); 3] =
    [("read_only", "Read only"), ("bounded_write", "Bounded write"), ("scoped_capability", "Scoped capability")];
/// Observed states.
pub const STATES: [(&str, &str, Tone); 6] = [
    ("observed", "Observed", Tone::Ok),
    ("stale", "Stale", Tone::Warn),
    ("missing", "Missing", Tone::Bad),
    ("unconfigured", "Unconfigured", Tone::Unknown),
    ("unqualified", "Unqualified", Tone::Unknown),
    ("disabled", "Disabled", Tone::Unknown),
];
/// Why an entry was refused, in words.
pub const REFUSALS: [(&str, &str); 19] = [
    ("automatic_selection_refused", "It claims automatic discovery or enrollment; only explicit selection is accepted."),
    ("unknown_selection_mode", "Its selection mode is not explicit or manual."),
    ("unknown_kind", "Its kind is not on the list."),
    ("unknown_access", "Its access level is not on the list."),
    ("unknown_state", "Its observed state is not on the list."),
    ("name_missing", "It has no name."),
    ("owner_missing", "It has no owner."),
    ("scope_missing", "Its permission scope is not described."),
    ("custody_missing", "Its required custody is not described."),
    ("stale_limit_out_of_range", "Its staleness limit is out of range."),
    ("url_unsafe_character", "Its link holds spaces, control, quote or non-ASCII characters."),
    ("url_too_long", "Its link is too long."),
    ("url_scheme_refused", "Its link is not https:// or a local path (javascript:, data:, file: and the rest are refused)."),
    ("url_userinfo", "Its link carries a user name or password."),
    ("url_secret_parameter", "Its link carries a token, key, password, signature or other secret."),
    ("url_private_host", "Its link names a private, loopback, link-local or internal host."),
    ("url_ip_literal", "Its link names a raw IP address."),
    ("url_bad_form", "Its link is malformed (protocol-relative, `..`, double encoding, or a bad, over-long or punycode host name)."),
    ("url_sensitive_content", "Its link holds an address, e-mail or secret."),
];
/// Notes on a shown state.
const STATE_NOTES: [(&str, &str); 4] = [
    ("observed_without_evidence", "Declared observed, but without both an observation time and a receipt: not qualified."),
    ("observed_in_future", "Declared observed at a time in the future: not qualified."),
    ("observation_older_than_limit", "The last observation is older than its limit."),
    ("receipt_invalid", "The receipt reference is not a plain reference: not qualified."),
];

fn word(table: &[(&'static str, &'static str)], code: &str) -> Option<&'static str> {
    table.iter().find(|(c, _)| *c == code).map(|(_, w)| *w)
}

fn state_word(code: &str) -> Option<(&'static str, Tone)> {
    STATES.iter().find(|(c, _, _)| *c == code).map(|(_, w, t)| (*w, *t))
}

fn is_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A plain reference: letters, digits and `._:/-`, at most [`MAX_CODE_CHARS`].
fn is_receipt(s: &str) -> bool {
    crate::ai_budget::is_code(s)
}

// ------------------------------------------------------------------ links

/// A checked link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    /// The link as written (it passed every check).
    pub href: String,
    /// A local relative path rather than `https://`.
    pub local: bool,
}

fn percent_decode_once(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = |k: usize| bytes.get(k).and_then(|c| (*c as char).to_digit(16));
            let (h, l) = (hex(i + 1)?, hex(i + 2)?);
            out.push(u8::try_from(h * 16 + l).ok()?);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn has_percent_escape(s: &str) -> bool {
    let b = s.as_bytes();
    b.windows(3).any(|w| matches!(w, [b'%', h, l] if h.is_ascii_hexdigit() && l.is_ascii_hexdigit()))
}

fn private_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_broadcast()
        || (a == 100 && (64..=127).contains(&b)) || a == 0
}

fn private_v6(ip: std::net::Ipv6Addr) -> bool {
    let first = ip.segments().first().copied().unwrap_or(0);
    ip.is_loopback() || ip.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        || ip.to_ipv4_mapped().is_some_and(private_v4)
}

fn check_host(authority: &str) -> std::result::Result<(), &'static str> {
    if authority.contains('@') {
        return Err("url_userinfo");
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let (inner, after) = rest.split_once(']').ok_or("url_bad_form")?;
        if !(after.is_empty() || after.strip_prefix(':').is_some_and(valid_port)) {
            return Err("url_bad_form");
        }
        let ip: std::net::Ipv6Addr = inner.split('%').next().unwrap_or("").parse().map_err(|_| "url_bad_form")?;
        return Err(if private_v6(ip) { "url_private_host" } else { "url_ip_literal" });
    } else {
        match authority.rsplit_once(':') {
            Some((h, port)) if valid_port(port) => h,
            Some(_) => return Err("url_bad_form"),
            None => authority,
        }
    };
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-') {
        return Err("url_bad_form");
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Err(if private_v4(ip) { "url_private_host" } else { "url_ip_literal" });
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return Err("url_bad_form");
    }
    // DNS limits (RFC 1035: a label is at most 63 bytes, a name at most 253; RFC 952/1123: no
    // label starts or ends with a hyphen). A punycode label (`xn--`) can spell a look-alike of a
    // familiar name in another script, so it is refused rather than shown as plain ASCII.
    if host.len() > MAX_HOST_BYTES
        || labels.iter().any(|l| l.len() > MAX_LABEL_BYTES || l.starts_with('-') || l.ends_with('-') || l.starts_with("xn--"))
    {
        return Err("url_bad_form");
    }
    // Numeric or hex labels only: an IP address in another spelling (`2130706433`, `0x7f.1`).
    if labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit()) || l.starts_with("0x")) {
        return Err("url_ip_literal");
    }
    if labels.len() < 2 || internal_host_name(&host) {
        return Err("url_private_host");
    }
    Ok(())
}

/// The longest host name accepted, in bytes (without a final dot).
const MAX_HOST_BYTES: usize = 253;
/// The longest label of a host name accepted, in bytes.
const MAX_LABEL_BYTES: usize = 63;

fn valid_port(p: &str) -> bool {
    (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0)
}

/// Check a documentation link. Accepted: `https://` to a public host name, or a local relative
/// path. Every refusal is a fixed code from [`REFUSALS`].
pub fn check_reference(url: &str) -> std::result::Result<Reference, &'static str> {
    if url.len() > MAX_URL_BYTES {
        return Err("url_too_long");
    }
    if url.is_empty() || !url.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'`' | b'\\')) {
        return Err("url_unsafe_character");
    }
    let decoded = percent_decode_once(url).ok_or("url_bad_form")?;
    if has_percent_escape(&decoded) {
        return Err("url_bad_form");
    }
    if !decoded.chars().all(|c| c.is_ascii_graphic()) {
        return Err("url_unsafe_character");
    }
    let lower = decoded.to_ascii_lowercase();
    if ["javascript:", "vbscript:", "data:", "file:"].iter().any(|s| lower.contains(s)) {
        return Err("url_scheme_refused");
    }
    let scheme_end = url.find([':', '/', '?', '#']);
    let (local, rest) = match scheme_end.and_then(|i| url.get(i..i + 1).map(|c| (i, c))) {
        Some((i, ":")) => {
            if url.get(..i) != Some("https") {
                return Err("url_scheme_refused");
            }
            let after = url.get(i + 1..).unwrap_or("");
            let after = after.strip_prefix("//").ok_or("url_bad_form")?;
            let end = after.find(['/', '?', '#']).unwrap_or(after.len());
            check_host(after.get(..end).unwrap_or(""))?;
            (false, after.get(end..).unwrap_or(""))
        }
        _ => {
            if url.starts_with("//") || url.starts_with('~') {
                return Err("url_bad_form");
            }
            (true, url)
        }
    };
    let rest = percent_decode_once(rest).ok_or("url_bad_form")?.to_ascii_lowercase();
    let path = rest.split(['?', '#']).next().unwrap_or("");
    if path.split('/').any(|seg| seg == "..") {
        return Err("url_bad_form");
    }
    const SECRET_MARKS: [&str; 10] =
        ["token=", "key=", "secret=", "password=", "passwd=", "auth=", "sig=", "signature=", "session=", "credential="];
    let mut params = rest.split(['?', '&', '#', ';']).filter_map(|p| p.split_once('=').map(|(k, _)| k));
    if SECRET_MARKS.iter().any(|m| rest.contains(m)) || params.any(secret_key) {
        return Err("url_secret_parameter");
    }
    if sensitive_in_link(&decoded) {
        return Err("url_sensitive_content");
    }
    Ok(Reference { href: url.to_owned(), local })
}

// ------------------------------------------------------------------ the projection

/// The sanitized projection the overview carries: never the raw file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    /// When the file says it was written.
    pub generated_at_unix: u64,
    /// When the console judged staleness (whole seconds).
    pub checked_at_unix: u64,
    /// Redactions applied to the file's text.
    pub redactions: Tally,
    /// Every entry, in the file's order.
    pub entries: Vec<ProjEntry>,
}

/// One entry: shown, or refused with only its id kept.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjEntry {
    /// The id (redacted for display like any text).
    pub id: String,
    /// Why it was refused (empty when shown).
    pub refusals: Vec<String>,
    /// What is shown (absent when refused).
    pub shown: Option<Shown>,
}

/// An accepted entry, sanitized.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shown {
    /// Name.
    pub name: String,
    /// Kind code.
    pub kind: String,
    /// Selection mode code.
    pub selection_mode: String,
    /// Owner.
    pub owner: String,
    /// Access code.
    pub access: String,
    /// Permission scope.
    pub scope: String,
    /// Required custody.
    pub custody: String,
    /// The state the file declared.
    pub declared_state: String,
    /// The state shown, after the evidence rules.
    pub shown_state: String,
    /// Why the shown state differs, if it does.
    pub state_note: Option<String>,
    /// When it was observed.
    pub observed_at_unix: Option<u64>,
    /// The receipt of that observation.
    pub receipt: Option<String>,
    /// The checked link.
    pub reference: Option<Reference>,
    /// Note.
    pub note: Option<String>,
}

fn clean(raw: &str, limit: usize, tally: &mut Tally) -> String {
    safe_text(redact(raw, tally).trim(), limit)
}

fn shown_state(e: &EntryIn, now: u64) -> std::result::Result<(String, Option<&'static str>), &'static str> {
    state_word(&e.observed_state).ok_or("unknown_state")?;
    if e.observed_state != "observed" {
        return Ok((e.observed_state.clone(), None));
    }
    let limit = e.stale_after_seconds.unwrap_or(DEFAULT_STALE_AFTER_SECONDS);
    Ok(match (e.observed_at_unix, e.receipt.as_deref()) {
        (Some(_), Some(r)) if !is_receipt(r) => ("unqualified".into(), Some("receipt_invalid")),
        (Some(at), Some(_)) if at > now.saturating_add(FUTURE_SKEW_SECONDS) => ("unqualified".into(), Some("observed_in_future")),
        (Some(at), Some(_)) if now.saturating_sub(at) > limit => ("stale".into(), Some("observation_older_than_limit")),
        (Some(_), Some(_)) => ("observed".into(), None),
        _ => ("unqualified".into(), Some("observed_without_evidence")),
    })
}

fn project_entry(e: &EntryIn, now: u64, tally: &mut Tally) -> ProjEntry {
    let mut refusals: Vec<&'static str> = Vec::new();
    if word(&SELECTION_MODES, &e.selection_mode).is_none() {
        let mode = e.selection_mode.to_ascii_lowercase();
        let automatic = ["auto", "discover", "enrol", "scan", "detect", "import"].iter().any(|w| mode.contains(w));
        refusals.push(if automatic { "automatic_selection_refused" } else { "unknown_selection_mode" });
    }
    if word(&KINDS, &e.kind).is_none() {
        refusals.push("unknown_kind");
    }
    if word(&ACCESS, &e.permissions.access).is_none() {
        refusals.push("unknown_access");
    }
    for (text, code) in [(&e.name, "name_missing"), (&e.owner, "owner_missing"), (&e.permissions.scope, "scope_missing"), (&e.permissions.custody, "custody_missing")] {
        if visibly_blank(text) {
            refusals.push(code);
        }
    }
    if e.stale_after_seconds.is_some_and(|s| !STALE_AFTER_RANGE.contains(&s)) {
        refusals.push("stale_limit_out_of_range");
    }
    let reference = match e.reference_url.as_deref().map(check_reference) {
        Some(Err(code)) => {
            refusals.push(code);
            None
        }
        Some(Ok(r)) => Some(r),
        None => None,
    };
    let state = match shown_state(e, now) {
        Ok(s) => Some(s),
        Err(code) => {
            refusals.push(code);
            None
        }
    };
    let id = clean(&e.id, MAX_CODE_CHARS, tally);
    let (Some((shown_state, note)), true) = (state, refusals.is_empty()) else {
        return ProjEntry { id, refusals: refusals.into_iter().map(str::to_owned).collect(), shown: None };
    };
    let receipt = e.receipt.as_deref().filter(|r| is_receipt(r)).map(|r| clean(r, MAX_CODE_CHARS, tally));
    let shown = Shown {
        name: clean(&e.name, MAX_NAME_CHARS, tally),
        kind: e.kind.clone(),
        selection_mode: e.selection_mode.clone(),
        owner: clean(&e.owner, MAX_NAME_CHARS, tally),
        access: e.permissions.access.clone(),
        scope: clean(&e.permissions.scope, MAX_TEXT_CHARS, tally),
        custody: clean(&e.permissions.custody, MAX_TEXT_CHARS, tally),
        declared_state: e.observed_state.clone(),
        shown_state,
        state_note: note.map(str::to_owned),
        observed_at_unix: e.observed_at_unix,
        receipt,
        reference,
        note: e.note.as_deref().filter(|n| !visibly_blank(n)).map(|n| clean(n, MAX_TEXT_CHARS, tally)),
    };
    ProjEntry { id, refusals: Vec::new(), shown: Some(shown) }
}

/// Check the whole file, then project every entry at `now` (Unix seconds).
pub fn project(file: &InventoryFile, now: u64) -> Result<Projection> {
    if file.schema != INVENTORY_SCHEMA {
        return Err(UNSUPPORTED);
    }
    if file.authority != "none" || !file.performs_nothing {
        return Err(AUTHORITY);
    }
    if file.entries.len() > MAX_ENTRIES {
        return Err(BOUND);
    }
    let mut ids: Vec<&str> = Vec::with_capacity(file.entries.len());
    for e in &file.entries {
        if !is_id(&e.id) {
            return Err(FORMAT);
        }
        if ids.contains(&e.id.as_str()) {
            return Err(DUPLICATE);
        }
        ids.push(&e.id);
    }
    let mut tally = Tally::default();
    let entries = file.entries.iter().map(|e| project_entry(e, now, &mut tally)).collect();
    Ok(Projection { generated_at_unix: file.generated_at_unix, checked_at_unix: now, redactions: tally, entries })
}

/// Strictly parse, check and project file bytes.
pub fn projection_from_bytes(bytes: &[u8], now: u64) -> Result<Projection> {
    let value = bounded_json::parse(bytes, &INVENTORY_JSON_LIMITS).ok_or(BOUND)?;
    let file = InventoryFile::deserialize(&value).map_err(|_| FORMAT)?;
    project(&file, now)
}

impl Projection {
    /// The projection's own rules, re-checked before drawing (the overview member is a value
    /// anyone holding the overview could hand back).
    pub fn check(&self) -> Result<()> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(BOUND);
        }
        for e in &self.entries {
            match (&e.shown, e.refusals.is_empty()) {
                (None, false) => {
                    if !e.refusals.iter().all(|r| word(&REFUSALS, r).is_some()) {
                        return Err(FORMAT);
                    }
                }
                (Some(s), true) => {
                    if word(&KINDS, &s.kind).is_none()
                        || word(&SELECTION_MODES, &s.selection_mode).is_none()
                        || word(&ACCESS, &s.access).is_none()
                        || state_word(&s.declared_state).is_none()
                        || state_word(&s.shown_state).is_none()
                        || s.state_note.as_deref().is_some_and(|n| word(&STATE_NOTES, n).is_none())
                        || (s.shown_state == "observed" && (s.observed_at_unix.is_none() || s.receipt.is_none()))
                        || s.reference.as_ref().is_some_and(|r| check_reference(&r.href).as_ref() != Ok(r))
                    {
                        return Err(FORMAT);
                    }
                }
                _ => return Err(FORMAT),
            }
        }
        Ok(())
    }
}

/// Re-bound and check a projection value already in memory.
pub fn projection_from_value(value: &Value) -> Result<Projection> {
    let value = bounded_json::rebound(value, &PROJECTION_JSON_LIMITS).ok_or(BOUND)?;
    let projection = Projection::deserialize(&value).map_err(|_| FORMAT)?;
    projection.check()?;
    Ok(projection)
}

/// The overview's `integration_inventory` member: the sanitized projection, or why it is not
/// available.
pub fn member(read: std::result::Result<Vec<u8>, Unavailable>, now: f64) -> Value {
    let now = if now.is_finite() && now >= 0.0 { now.floor() as u64 } else { 0 };
    match read.and_then(|bytes| projection_from_bytes(&bytes, now).map_err(|_| Unavailable::Invalid)) {
        Ok(p) => match serde_json::to_value(&p) {
            Ok(v) => json!({"status": "available", "inventory": v}),
            Err(_) => json!({"status": "unavailable", "reason": Unavailable::Invalid.code()}),
        },
        Err(why) => json!({"status": "unavailable", "reason": why.code()}),
    }
}

// ------------------------------------------------------------------ render

fn row(label: &str, value: Markup) -> Markup {
    html! { div.kv-row { dt { (label) } dd { (value) } } }
}

fn not_reported() -> Markup {
    html! { span.not-known { "not reported" } }
}

fn render_entry(e: &ProjEntry) -> Markup {
    let id = safe_text(&e.id, MAX_CODE_CHARS);
    match &e.shown {
        None => html! {
            li.integration {
                h3 { code { (id) } " " (badge(Tone::Bad, "Refused")) }
                ul { @for r in &e.refusals { li { (word(&REFUSALS, r).unwrap_or("Refused.")) " " code { (r) } } } }
                p.fine { "Nothing else from this entry is shown." }
            }
        },
        Some(s) => {
            let (state, tone) = state_word(&s.shown_state).unwrap_or(("Unknown", Tone::Unknown));
            html! {
                li.integration {
                    h3 { (safe_text(&s.name, MAX_NAME_CHARS)) " " code { (id) } " " (badge(tone, state)) }
                    dl.kv {
                        (row("Kind", html! { (word(&KINDS, &s.kind).unwrap_or("Unknown")) }))
                        (row("Selected", html! { (word(&SELECTION_MODES, &s.selection_mode).unwrap_or("Unknown")) }))
                        (row("Owner", html! { (safe_text(&s.owner, MAX_NAME_CHARS)) }))
                        (row("Access", html! { (word(&ACCESS, &s.access).unwrap_or("Unknown")) }))
                        (row("Scope", html! { (safe_text(&s.scope, MAX_TEXT_CHARS)) }))
                        (row("Custody required", html! { (safe_text(&s.custody, MAX_TEXT_CHARS)) }))
                        (row("Observed", match s.observed_at_unix {
                            Some(t) => html! { (format_time(Some(t as f64))) },
                            None => not_reported(),
                        }))
                        (row("Receipt", match &s.receipt {
                            Some(r) => html! { code { (safe_text(r, MAX_CODE_CHARS)) } },
                            None => not_reported(),
                        }))
                        (row("Reference", match &s.reference {
                            Some(r) => html! {
                                a href=(r.href) rel="noopener noreferrer nofollow" referrerpolicy="no-referrer" {
                                    @if r.local { "Local document" } @else { "External document" }
                                }
                                " " code { (safe_text(&r.href, MAX_URL_BYTES)) }
                            },
                            None => not_reported(),
                        }))
                    }
                    @if s.shown_state != s.declared_state {
                        p { "Declared " code { (s.declared_state) } "." }
                    }
                    @if let Some(n) = s.state_note.as_deref().and_then(|n| word(&STATE_NOTES, n)) { p { (n) } }
                    @if let Some(n) = &s.note { p { "Note: " (safe_text(n, MAX_TEXT_CHARS)) } }
                }
            }
        }
    }
}

/// The panel, from a checked projection.
pub fn render_projection(p: &Projection) -> Result<Markup> {
    p.check()?;
    let refused = p.entries.iter().filter(|e| e.shown.is_none()).count();
    let observed = p.entries.iter().filter(|e| e.shown.as_ref().is_some_and(|s| s.shown_state == "observed")).count();
    let markup = html! {
        section.card aria-label="Integration inventory" id="integration-inventory" {
            header.card-head { h2 { "Integration inventory" } p.card-sub { "Explicitly selected sources, owners and permissions" } }
            (notice(Tone::Info, "Declared, not discovered.", DECLARATIVE))
            p.fine {
                "List written " (format_time(Some(p.generated_at_unix as f64))) "; freshness judged "
                (format_time(Some(p.checked_at_unix as f64))) ". "
                (p.entries.len()) " listed, " (observed) " observed with a receipt, " (refused) " refused. "
                "Redactions applied: " span data-redactions-applied=(p.redactions.total()) { (p.redactions.total()) } "."
            }
            @if refused > 0 {
                (notice(Tone::Warn, "Some entries were refused.", "A refused entry is shown by its id only; fix the file to list it."))
            }
            @if p.entries.is_empty() {
                p { span.not-known { "No integrations listed." } }
            } @else {
                ul.integrations { @for e in &p.entries { (render_entry(e)) } }
            }
        }
    };
    if markup.0.len() > MAX_INVENTORY_HTML_BYTES {
        return Err(HTML_BOUND);
    }
    Ok(markup)
}

fn fallback(body: &str) -> Markup {
    card(
        "Integration inventory",
        Some("Explicitly selected sources, owners and permissions"),
        notice(Tone::Unknown, "The integration inventory is not shown.", body),
    )
}

/// The panel for the overview's `integration_inventory` member: `None` when the member is absent
/// (not drawn at all), else the panel or a fixed fail-closed notice.
pub fn render_member(member: Option<&Value>) -> Option<Markup> {
    const NOT_VALIDATED: &str = "The inventory could not be validated. Nothing about integrations is inferred from it.";
    Some(match envelope(member?, "inventory") {
        Envelope::Available(v) => match projection_from_value(v).and_then(|p| render_projection(&p)) {
            Ok(m) => m,
            Err(_) => fallback(NOT_VALIDATED),
        },
        Envelope::Unavailable(Unavailable::Missing) => fallback("The configured inventory file is missing."),
        Envelope::Unavailable(Unavailable::Unreadable) => fallback("The configured inventory file could not be read as a private file."),
        Envelope::Unavailable(Unavailable::Invalid) => {
            fallback("The configured inventory was refused (unknown members, wrong schema, a claimed authority, bad or repeated ids, or too large).")
        }
        Envelope::Malformed => fallback(NOT_VALIDATED),
    })
}

#[cfg(test)]
#[path = "integration_inventory_tests.rs"]
mod tests;
