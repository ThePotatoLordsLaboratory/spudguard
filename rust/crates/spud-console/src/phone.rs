//! Sign-in on a phone for the live console (`UI-DESIGN.md` section 6), switched on only by
//! [`SignInSettings`]; without them the console is exactly as before (bearer header only, no
//! form, no POST).
//!
//! - **Getting in**: a one-use ticket per device, minted on the manager's machine over SSH by
//!   [`mint_ticket`] (`spud-console --config FILE --mint-ticket`), typed once on `/sign-in`. It
//!   gives a session cookie: `HttpOnly`, `SameSite=Strict`, `Path=/`, and on the configured
//!   public host name (served over HTTPS by whatever carries the private route) also `Secure`
//!   with the `__Host-` name. On the loopback address the console answers plain HTTP, where a
//!   browser does not keep a `Secure` cookie, so there the cookie is `sg_session` without them.
//! - **One length** (owner direction, 2026-12-12): a sign-in lasts [`VIEW_SECONDS`] (14 days) on
//!   the public host name and on the loopback address ([`LOCAL_VIEW_SECONDS`]), and for all of it
//!   the device may answer, change settings and use Admin Mode ([`ANSWER_SECONDS`]), until it signs
//!   out. The loopback cookie still travels over plain HTTP and is sent to every service on that
//!   address whatever the port; it stays `HttpOnly` and `SameSite=Strict`, and every POST still
//!   needs the `Origin` and the session's CSRF token.
//! - **One route per sign-in**: the route a session was started by is kept, and the session is
//!   found only on that route ([`lookup_on`]).
//! - **No new listener, no network change**: the public host name is only one more accepted
//!   `Host` and `Origin` value; the console listens where it listened.
//! - **Loading a page writes nothing**: sessions are read with a read-only open
//!   ([`lookup`]); only the POSTs of sign-in, sign-out and answering write.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use spud_store::rusqlite::OptionalExtension;
use spud_store::{DbPath, OpenOptions, StoreError, open_ro};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{ConsoleError, Result};
use crate::operator::{OperatorStore, token_hash};
use crate::validate::is_token;

/// How long a signed-in device may look on the public host name (14 days).
pub const VIEW_SECONDS: f64 = 14.0 * 86_400.0;
/// How long a sign-in on the loopback address lasts: as long as on the public host name (14 days,
/// owner direction 2026-12-12; 12 hours before). Its cookie travels over plain HTTP and goes to
/// every service on that address, whatever the port.
pub const LOCAL_VIEW_SECONDS: f64 = VIEW_SECONDS;
/// How recent a sign-in must be to record an answer, change a setting or use Admin Mode: the whole
/// session (14 days, owner direction 2026-12-12; 12 hours before).
pub const ANSWER_SECONDS: f64 = VIEW_SECONDS;
/// The session cookie on the loopback address (plain HTTP).
pub const COOKIE_LOCAL: &str = "sg_session";
/// The session cookie on the public host name (HTTPS).
pub const COOKIE_PUBLIC: &str = "__Host-sg_session";
/// Largest form body read.
pub const MAX_FORM_BYTES: usize = 8 * 1024;
/// Most fields in one form.
pub const MAX_FORM_FIELDS: usize = 12;
/// Most fields in one form of [`WIDE_FORM_PATHS`] (Wave 36A, Astra P2 #1): a machine of the
/// allowlist carries its five permissions, its host, address, MAC, guest id, node, lease, reason,
/// release choice and CSRF token (15 today); a network host twelve. The body stays bounded by
/// [`MAX_FORM_BYTES`] whatever the count.
pub const MAX_WIDE_FORM_FIELDS: usize = 24;
/// The forms that may carry up to [`MAX_WIDE_FORM_FIELDS`] fields.
pub const WIDE_FORM_PATHS: [&str; 3] = ["/actions/allowlist/save", "/actions/network-host/save", "/models/studio/save-app"];

/// The most fields a form sent to `path` may carry.
pub fn max_form_fields(path: &str) -> usize {
    if WIDE_FORM_PATHS.contains(&path) { MAX_WIDE_FORM_FIELDS } else { MAX_FORM_FIELDS }
}

/// The paths a POST may go to, and only when sign-in is set up.
pub const POST_PATHS: [&str; 6] = ["/sign-in", "/sign-out", "/sign-out-everywhere", "/sign-out-device", "/answers", "/settings/change"];

/// The paths a POST may go to besides, and only when admin settings are set up too
/// ([`crate::admin::AdminSettings`]). `/settings/mode` (Wave 30B) switches sensor cases or alert
/// notifications between trial and live, under a live admin unlock.
pub const ADMIN_POST_PATHS: [&str; 5] = ["/settings/unlock", "/settings/lock", "/settings/models/test", "/settings/models/apply", "/settings/mode"];

/// The one path a POST may go to besides, when sign-in is set up, for a form that changes
/// nothing and reaches nowhere: the sheet for a new sensor, which is text.
pub const DESK_POST_PATHS: [&str; 1] = ["/machines/sensor-sheet"];

/// The paths a POST may go to besides, only when admin settings are set up too: every one of
/// them needs a live admin unlock. A test notification is among them: it changes nothing, but
/// it sends a message out of the console. A case's routine draft is one more
/// ([`routine_draft_case`]).
pub const DESK_ADMIN_POST_PATHS: [&str; 24] = [
    "/playbooks/preview",
    "/playbooks/apply",
    "/models/oauth/start",
    "/models/oauth/paste",
    "/models/oauth/poll",
    "/models/oauth/disconnect",
    "/models/line3/test",
    "/models/line3/apply",
    "/models/studio/start",
    "/models/studio/paste",
    "/models/studio/poll",
    "/models/studio/cancel",
    "/models/studio/verify",
    "/models/studio/refresh",
    "/models/studio/teams",
    "/models/studio/save-app",
    "/settings/resources",
    "/machines/blackbox-audit",
    "/machines/blackbox-pull",
    "/settings/away",
    "/settings/maintenance",
    "/settings/quiet-hours",
    "/settings/notify-test",
    "/backups/verify",
];

/// The two forms that carry a playbook pack, and so may be longer than any other
/// ([`MAX_PACK_FORM_BYTES`]).
pub const PACK_POST_PATHS: [&str; 2] = ["/playbooks/preview", "/playbooks/apply"];

/// Longest body of a form that carries a playbook pack: a pack of 64 KiB with every byte
/// escaped, and room for the other fields. The pack itself is checked against 64 KiB again
/// before anything reads it.
pub const MAX_PACK_FORM_BYTES: usize = 3 * 64 * 1024 + 1024;

/// The case of `/cases/<id>/routine-draft`, when `path` is that and the id is a case's.
pub fn routine_draft_case(path: &str) -> Option<&str> {
    path.strip_prefix("/cases/")?.strip_suffix("/routine-draft").filter(|id| crate::answers::is_case_id(id))
}

/// The case of `/cases/<id>/ask-line3` (Wave 33: Line 3's auto-decide), when `path` is that and
/// the id is a case's. Sign-in is enough to reach it; the handler checks the rest.
pub fn ask_line3_case(path: &str) -> Option<&str> {
    path.strip_prefix("/cases/")?.strip_suffix("/ask-line3").filter(|id| crate::answers::is_case_id(id))
}

/// The paths of Actions & Quarantine (Wave 35G), only when admin settings are set up too: every
/// one of them needs a live admin unlock as well as the signed-in session, its CSRF token and the
/// `Origin` check.
pub const QUARANTINE_POST_PATHS: [&str; 11] = [
    "/actions/mode",
    "/actions/emergency-stop",
    "/actions/network-host/save",
    "/actions/network-host/toggle",
    "/actions/network-host/test",
    "/actions/allowlist/save",
    "/actions/allowlist/toggle",
    "/actions/playbook/toggle",
    "/actions/quarantine/release",
    "/actions/quarantine/undo",
    "/actions/quarantine/repair",
];

/// The case of `/cases/<id>/community-export` (Wave 35G: the sanitized case to share), when
/// `path` is that and the id is a case's. Sign-in is enough to reach it: it reads only.
pub fn community_export_case(path: &str) -> Option<&str> {
    path.strip_prefix("/cases/")?.strip_suffix("/community-export").filter(|id| crate::answers::is_case_id(id))
}

/// The batch export of sanitized cases to share (Wave 38B, up to 5,000 cases). Sign-in is
/// enough to reach it: it reads only.
pub const COMMUNITY_BATCH_PATH: &str = "/cases/community-batch-export";

/// The page that follows a community batch still being built when its form was answered
/// (Wave 39N): `GET` with exactly `job=` and the job's token, for the session that asked only.
pub const COMMUNITY_BATCH_STATUS_PATH: &str = "/cases/community-batch-export/status";

/// Whether a POST may go to `path`: one of the fixed lists, a case's routine draft, a case's
/// Line 3 auto-decide, a case's community share or the community batch. `admin` says whether
/// admin settings are set up.
pub fn is_post_path(path: &str, admin: bool) -> bool {
    POST_PATHS.contains(&path)
        || DESK_POST_PATHS.contains(&path)
        || ask_line3_case(path).is_some()
        || community_export_case(path).is_some()
        || path == COMMUNITY_BATCH_PATH
        || (admin
            && (ADMIN_POST_PATHS.contains(&path) || DESK_ADMIN_POST_PATHS.contains(&path) || QUARANTINE_POST_PATHS.contains(&path) || routine_draft_case(path).is_some()))
}

/// Whether a sign-in begun at `started` is recent enough at `now` to answer, or to sign another
/// device out ([`ANSWER_SECONDS`]).
pub fn recent(started: f64, now: f64) -> bool {
    started <= now && now - started < ANSWER_SECONDS
}

/// The optional settings that switch sign-in and answers on (`Config::sign_in`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInSettings {
    /// The operator store (`operator.sqlite`): tickets, sessions, their audit. Required.
    pub operator_store: PathBuf,
    /// The answer inbox (`owner-answers.sqlite`). Absent: answers are not offered.
    pub answer_inbox: Option<PathBuf>,
    /// One more accepted `Host`, reached over HTTPS through a private route the owner chooses
    /// (`name` or `name:port`). Absent: the loopback bind only.
    pub public_host: Option<String>,
    /// The change inbox (`console-changes.sqlite`, [`crate::changes`]). Absent: no setting is
    /// changeable here and Settings is exactly as before.
    pub change_inbox: Option<PathBuf>,
}

/// A host name the console may accept: letters, digits, `-` and `.`, an optional port, at most
/// 253 characters, lowercase.
pub fn is_public_host(host: &str) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    (1..=253).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && !name.starts_with(['.', '-'])
        && !name.ends_with(['.', '-'])
        && !name.contains("..")
        && port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0))
}

impl SignInSettings {
    /// Absolute paths, a valid host name, the two stores apart.
    pub fn validate(&self) -> Result<()> {
        let bad = || ConsoleError::new(400, "console_config");
        if !self.operator_store.is_absolute()
            || self.answer_inbox.as_ref().is_some_and(|p| !p.is_absolute())
            || self.change_inbox.as_ref().is_some_and(|p| !p.is_absolute())
        {
            return Err(bad());
        }
        if self.answer_inbox.as_ref() == Some(&self.operator_store)
            || self.change_inbox.as_ref() == Some(&self.operator_store)
            || (self.change_inbox.is_some() && self.change_inbox == self.answer_inbox)
        {
            return Err(bad());
        }
        if self.public_host.as_deref().is_some_and(|h| !is_public_host(h)) {
            return Err(bad());
        }
        Ok(())
    }
}

/// How this request reached the console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// The loopback bind, plain HTTP (an SSH tunnel).
    Loopback,
    /// The configured public host name, HTTPS.
    Public,
}

impl Via {
    /// The cookie's name here.
    pub const fn cookie_name(self) -> &'static str {
        match self {
            Via::Loopback => COOKIE_LOCAL,
            Via::Public => COOKIE_PUBLIC,
        }
    }

    /// How long a sign-in made by this route lasts.
    pub const fn view_seconds(self) -> f64 {
        match self {
            Via::Loopback => LOCAL_VIEW_SECONDS,
            Via::Public => VIEW_SECONDS,
        }
    }

    /// The route as the operator store keeps it (`session_routes`).
    pub const fn route(self) -> &'static str {
        match self {
            Via::Loopback => "loopback",
            Via::Public => "public",
        }
    }

    /// The `Set-Cookie` value that starts a session.
    pub fn set_cookie(self, token: &str) -> Zeroizing<String> {
        let secure = if self == Via::Public { "; Secure" } else { "" };
        Zeroizing::new(format!("{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{secure}", self.cookie_name(), self.view_seconds() as u64))
    }

    /// The `Set-Cookie` value that ends one.
    pub fn clear_cookie(self) -> String {
        let secure = if self == Via::Public { "; Secure" } else { "" };
        format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}", self.cookie_name())
    }

    /// The one `Origin` a POST here may carry.
    pub fn origin(self, bind: &str, public: Option<&str>) -> Option<String> {
        match self {
            Via::Loopback => Some(format!("http://{bind}")),
            Via::Public => public.map(|h| format!("https://{h}")),
        }
    }
}

/// The session token from the request's cookies, if it holds one of the right shape.
pub fn cookie_token<'a>(cookies: impl Iterator<Item = &'a str>, via: Via) -> Option<Zeroizing<String>> {
    let name = via.cookie_name();
    for header in cookies {
        for pair in header.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k == name
                && is_token(v)
            {
                return Some(Zeroizing::new(v.to_owned()));
            }
        }
    }
    None
}

/// A signed-in session, as a page needs it.
#[derive(Clone)]
pub struct SignedIn {
    /// Who (from the ticket, never from the request).
    pub actor: String,
    /// The session's CSRF token, for its forms.
    pub csrf: Zeroizing<String>,
    /// When it began; `None` for a session made another way (it may look, never answer).
    pub started: Option<f64>,
    /// When it ends.
    pub expires: f64,
    /// The session token (for sign-out).
    pub token: Zeroizing<String>,
}

impl std::fmt::Debug for SignedIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedIn").field("actor", &self.actor).field("started", &self.started).finish_non_exhaustive()
    }
}

impl SignedIn {
    /// Signed in recently enough to answer.
    pub fn may_answer(&self, now: f64) -> bool {
        self.started.is_some_and(|s| recent(s, now))
    }

    /// Until when it may answer.
    pub fn answer_until(&self) -> Option<f64> {
        self.started.map(|s| s + ANSWER_SECONDS)
    }

    /// The given CSRF value is this session's (constant time).
    pub fn csrf_matches(&self, given: &str) -> bool {
        is_token(given) && bool::from(given.as_bytes().ct_eq(self.csrf.as_bytes()))
    }
}

/// [`lookup`] for a request that came by `via`: a session started on the other route is not
/// found (a cookie renamed from one route's name to the other's does not carry it across). A
/// session with no route kept (made before routes were kept) is found on either.
pub fn lookup_on(store: &Path, token: &str, now: f64, via: Via) -> Result<Option<SignedIn>> {
    let Some(found) = lookup(store, token, now)? else { return Ok(None) };
    let hash = token_hash(token)?;
    let db = open_ro(&DbPath::new(store)?, &OpenOptions::read_only())?;
    let has_routes: bool = db
        .query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='session_routes'", [], |r| r.get::<_, i64>(0))
        .map(|n| n == 1)?;
    if has_routes {
        let route: Option<String> = db.query_row("SELECT route FROM session_routes WHERE hash=?", [&hash], |r| r.get(0)).optional()?;
        if route.is_some_and(|r| r != via.route()) {
            return Ok(None);
        }
    }
    Ok(Some(found))
}

/// Look a session up, read-only: never creates or changes the store. A missing store has no
/// sessions. The guard uses [`lookup_on`].
pub fn lookup(store: &Path, token: &str, now: f64) -> Result<Option<SignedIn>> {
    let hash = match token_hash(token) {
        Ok(h) => h,
        Err(_) => return Ok(None),
    };
    let db_path = DbPath::new(store)?;
    let db = match open_ro(&db_path, &OpenOptions::read_only()) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let row: Option<(String, String, f64)> = db
        .query_row("SELECT actor,csrf,expires FROM sessions WHERE hash=? AND expires>?", spud_store::rusqlite::params![hash, now], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((actor, csrf, expires)) = row else { return Ok(None) };
    let has_starts: bool = db
        .query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='session_starts'", [], |r| r.get::<_, i64>(0))
        .map(|n| n == 1)?;
    let started = if has_starts {
        db.query_row("SELECT started FROM session_starts WHERE hash=?", [&hash], |r| r.get::<_, f64>(0)).optional()?
    } else {
        None
    };
    Ok(Some(SignedIn { actor, csrf: Zeroizing::new(csrf), started, expires, token: Zeroizing::new(token.to_owned()) }))
}

/// One signed-in device, as Settings lists it: what to call it and what it may do, never its token,
/// the hash of it or its CSRF value.
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    /// The session's public id, for signing it out; `None` for a session made before devices had
    /// one.
    pub id: Option<String>,
    /// What the device was called when its ticket was minted.
    pub label: String,
    /// The route it signed in by; `None` when none was kept.
    pub via: Option<Via>,
    /// When it signed in; `None` when that was not kept.
    pub started: Option<f64>,
    /// Until when it may look.
    pub expires: f64,
    /// It is the device asking.
    pub this: bool,
}

impl Device {
    /// Signed in recently enough to answer ([`SignedIn::may_answer`]).
    pub fn may_answer(&self, now: f64) -> bool {
        self.started.is_some_and(|s| recent(s, now))
    }
}

/// The devices signed in at `now`, the one holding `token` first and then the newest sign-in
/// first. Read-only: it creates nothing, and a store from before starts, routes or names were kept
/// is read as it is.
pub fn devices(store: &Path, token: &str, now: f64) -> Result<Vec<Device>> {
    let own = token_hash(token)?;
    let db = match open_ro(&DbPath::new(store)?, &OpenOptions::read_only()) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    // A column of one of the tables added later, when the store has that table. Fixed names only.
    let mut joins = String::new();
    let mut columns = Vec::new();
    for (table, column) in [("session_labels", "id"), ("session_labels", "label"), ("session_routes", "route"), ("session_starts", "started")] {
        let has: i64 = db.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", [table], |r| r.get(0))?;
        if has == 1 {
            let join = format!(" LEFT JOIN {table} ON {table}.hash=sessions.hash");
            if !joins.contains(&join) {
                joins.push_str(&join);
            }
            columns.push(format!("{table}.{column}"));
        } else {
            columns.push("NULL".to_owned());
        }
    }
    let sql = format!(
        "SELECT sessions.hash=?1,sessions.expires,{} FROM sessions{joins} WHERE sessions.expires>?2 LIMIT {}",
        columns.join(","),
        crate::operator::MAX_SESSIONS
    );
    let mut stmt = db.prepare(&sql)?;
    let mut list = stmt
        .query_map(spud_store::rusqlite::params![own, now], |r| {
            let label: Option<String> = r.get(3)?;
            let route: Option<String> = r.get(4)?;
            Ok(Device {
                id: r.get::<_, Option<String>>(2)?.filter(|id| crate::operator::is_session_id(id)),
                label: label
                    .and_then(|l| crate::operator::device_label(&l).ok())
                    .unwrap_or_else(|| crate::operator::DEVICE_LABEL.to_owned()),
                via: [Via::Loopback, Via::Public].into_iter().find(|v| route.as_deref() == Some(v.route())),
                started: r.get(5)?,
                expires: r.get(1)?,
                this: r.get(0)?,
            })
        })?
        .collect::<spud_store::rusqlite::Result<Vec<_>>>()?;
    let began = |d: &Device| d.started.unwrap_or(f64::NEG_INFINITY);
    list.sort_by(|a, b| b.this.cmp(&a.this).then(began(b).total_cmp(&began(a))));
    Ok(list)
}

/// Whether a sign-in ticket is waiting in the store, read-only: a wrong ticket opens nothing for
/// writing and creates nothing. A missing store has no tickets. [`OperatorStore::login_lasting`]
/// checks again inside its write, so this only saves the write for a ticket that cannot work.
pub fn ticket_known(store: &Path, ticket: &str, now: f64) -> Result<bool> {
    let hash = match token_hash(ticket) {
        Ok(h) => h,
        Err(_) => return Ok(false),
    };
    let db_path = DbPath::new(store)?;
    let db = match open_ro(&db_path, &OpenOptions::read_only()) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let has_tickets: bool = db
        .query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='tickets'", [], |r| r.get::<_, i64>(0))
        .map(|n| n == 1)?;
    if !has_tickets {
        return Ok(false);
    }
    let found: Option<i64> =
        db.query_row("SELECT 1 FROM tickets WHERE hash=? AND expires>?", spud_store::rusqlite::params![hash, now], |r| r.get(0)).optional()?;
    Ok(found.is_some())
}

/// Mint one sign-in ticket in the operator store (creating it owner-only if missing; its folder
/// must exist and be private). For the local, SSH-authenticated command only: there is no HTTP
/// route to this.
pub fn mint_ticket(store: &Path, clock: crate::api::Clock) -> Result<Zeroizing<String>> {
    let mut op = OperatorStore::open(store, Arc::new(crate::cases::Unconfigured), None, clock)?;
    Ok(Zeroizing::new(op.mint()?))
}

/// [`mint_ticket`], with a ticket that lasts `seconds` (60 to
/// [`crate::operator::MAX_TICKET_SECONDS`]): typing 43 characters on a phone takes longer than
/// three minutes. For the local, SSH-authenticated command only.
pub fn mint_ticket_lasting(store: &Path, clock: crate::api::Clock, seconds: f64) -> Result<Zeroizing<String>> {
    let mut op = OperatorStore::open(store, Arc::new(crate::cases::Unconfigured), None, clock)?;
    Ok(Zeroizing::new(op.mint_lasting(seconds)?))
}

/// [`mint_ticket_lasting`], for the device named `label` ([`crate::operator::device_label`]).
pub fn mint_ticket_for(store: &Path, clock: crate::api::Clock, seconds: f64, label: Option<&str>) -> Result<Zeroizing<String>> {
    let mut op = OperatorStore::open(store, Arc::new(crate::cases::Unconfigured), None, clock)?;
    Ok(Zeroizing::new(op.mint_labelled(seconds, label)?))
}

/// The address of the sign-in page: the public host name over HTTPS when there is one, else the
/// loopback bind. It never carries a ticket.
pub fn sign_in_url(bind: std::net::SocketAddr, public_host: Option<&str>) -> String {
    match public_host {
        Some(host) => format!("https://{host}/sign-in"),
        None => format!("http://{bind}/sign-in"),
    }
}

/// What `--qr` prints: the sign-in page's address as a code to scan and as text, the device's
/// name, how long the ticket lasts, and the ticket alone on the last line. The code holds `url`
/// and nothing else. An address too long for the code is printed without one.
pub fn ticket_sheet(url: &str, label: Option<&str>, seconds: f64, ticket: &str, colour: bool) -> Zeroizing<String> {
    use std::fmt::Write as _;
    let mut out = Zeroizing::new(String::new());
    match crate::qr::terminal(url, colour) {
        Some(code) => out.push_str(&code),
        None => out.push_str("The address is too long for a code here. Type it instead.\n"),
    }
    let _ = write!(out, "\nOpen:    {url}\n");
    if url.starts_with("http://") {
        out.push_str("         (this address works only on a computer with the SSH tunnel open, not on a phone)\n");
    }
    let _ = write!(
        out,
        "Device:  {}\nExpires: in {} minutes, and works once\nThe ticket is not in the code above. Type or paste it on that page:\n\n{ticket}\n",
        label.unwrap_or(crate::operator::DEVICE_LABEL),
        (seconds / 60.0).round() as u64,
    );
    out
}

/// End every session in the operator store (the local command, for a lost phone).
pub fn sign_out_everywhere(store: &Path, clock: crate::api::Clock) -> Result<u64> {
    let mut op = OperatorStore::open(store, Arc::new(crate::cases::Unconfigured), None, clock)?;
    op.revoke_all(crate::operator::TICKET_ACTOR)
}

/// [`sign_out_everywhere`], then the ids of the admin unlocks it ended handed to the manager
/// through the change inbox at `changes` (Wave 30B round 1). Sessions end even when the hand-over
/// fails; then the ids stay queued for the console's next one, and the error is returned.
pub fn sign_out_everywhere_relayed(store: &Path, changes: Option<&Path>, clock: crate::api::Clock) -> Result<u64> {
    let mut op = OperatorStore::open(store, Arc::new(crate::cases::Unconfigured), None, clock)?;
    let ended = op.revoke_all(crate::operator::TICKET_ACTOR)?;
    if let Some(changes) = changes {
        crate::admin::relay_revocations(&mut op, changes)?;
    }
    Ok(ended)
}

/// A form body (`application/x-www-form-urlencoded`), strictly: unique keys, at most twelve
/// fields, valid escapes and UTF-8 only. `None` for anything else.
pub fn parse_form(body: &[u8]) -> Option<Vec<(String, String)>> {
    parse_form_within(body, MAX_FORM_BYTES)
}

/// [`parse_form`], for a body of at most `max_bytes` (a form that carries a playbook pack).
pub fn parse_form_within(body: &[u8], max_bytes: usize) -> Option<Vec<(String, String)>> {
    parse_form_fields(body, max_bytes, MAX_FORM_FIELDS)
}

/// [`parse_form_within`], with at most `max_fields` fields ([`max_form_fields`]).
pub fn parse_form_fields(body: &[u8], max_bytes: usize, max_fields: usize) -> Option<Vec<(String, String)>> {
    if body.len() > max_bytes {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let mut out: Vec<(String, String)> = Vec::new();
    if text.is_empty() {
        return Some(out);
    }
    for field in text.split('&') {
        if out.len() >= max_fields {
            return None;
        }
        let (k, v) = field.split_once('=')?;
        let (k, v) = (decode(k)?, decode(v)?);
        if k.is_empty() || out.iter().any(|(have, _)| *have == k) {
            return None;
        }
        out.push((k, v));
    }
    Some(out)
}

fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
                if !hex.bytes().all(|h| h.is_ascii_hexdigit()) {
                    return None;
                }
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// One field of a parsed form.
pub fn field<'a>(form: &'a [(String, String)], key: &str) -> Option<&'a str> {
    form.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// A fresh request id: a version-4 UUID in lowercase hex.
pub fn new_request_id() -> Result<String> {
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw).map_err(|_| ConsoleError::operator_unavailable())?;
    Ok(uuid::Builder::from_random_bytes(raw).into_uuid().hyphenated().to_string())
}

/// Where to go after signing in: the console path the person came from, else Today. Never the
/// sign-in page itself, never another site.
pub fn back_target(back: Option<&str>) -> String {
    match back {
        Some(b)
            if crate::display::same_origin_path(b)
                && !b.starts_with("/sign-")
                && !b.starts_with("/answers")
                && !b.starts_with("/settings/change")
                && !b.starts_with("/models/studio/callback") =>
        {
            b.to_owned()
        }
        _ => "/".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_are_read_strictly() {
        assert_eq!(parse_form(b"a=1&b=x+y%21").unwrap(), vec![("a".into(), "1".into()), ("b".into(), "x y!".into())]);
        for bad in [&b"a=1&a=2"[..], b"a", b"a=%zz", b"a=%e2%82", b"=1", b"a=%"] {
            assert!(parse_form(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
        let many: Vec<String> = (0..13).map(|i| format!("k{i}=v")).collect();
        assert!(parse_form(many.join("&").as_bytes()).is_none());
        // The two wide forms take up to 24 fields, and no more; every other path keeps twelve.
        assert_eq!((max_form_fields("/actions/allowlist/save"), max_form_fields("/actions/network-host/save"), max_form_fields("/answers")), (24, 24, 12));
        assert_eq!(parse_form_fields(many.join("&").as_bytes(), MAX_FORM_BYTES, MAX_WIDE_FORM_FIELDS).map(|f| f.len()), Some(13));
        let wide: Vec<String> = (0..25).map(|i| format!("k{i}=v")).collect();
        assert!(parse_form_fields(wide.join("&").as_bytes(), MAX_FORM_BYTES, MAX_WIDE_FORM_FIELDS).is_none());
        assert!(parse_form(&vec![b'a'; MAX_FORM_BYTES + 1]).is_none());
    }

    #[test]
    fn cookies_and_hosts_follow_the_route() {
        let t = "A".repeat(43);
        assert_eq!(cookie_token([format!("x=1; sg_session={t}").as_str()].into_iter(), Via::Loopback).as_deref().map(String::as_str), Some(t.as_str()));
        assert!(cookie_token([format!("sg_session={t}").as_str()].into_iter(), Via::Public).is_none());
        assert!(cookie_token(["sg_session=short"].into_iter(), Via::Loopback).is_none());
        let local = Via::Loopback.set_cookie(&t);
        assert!(local.starts_with("sg_session=") && local.contains("HttpOnly") && local.contains("SameSite=Strict") && !local.contains("Secure"));
        let public = Via::Public.set_cookie(&t);
        assert!(public.starts_with("__Host-sg_session=") && public.ends_with("; Secure") && public.contains("Path=/;") && !public.contains("Domain"));
        for good in ["console.example.net", "console.example.net:8443", "a"] {
            assert!(is_public_host(good), "{good}");
        }
        for bad in ["", "Console.example.net", "a..b", "-a", "a.", "a:0", "a:99999", "a b", "a/b", "evil.example/@x"] {
            assert!(!is_public_host(bad), "{bad}");
        }
        assert_eq!(back_target(Some("/cases/x")), "/cases/x");
        for bad in ["//evil", "https://evil", "/sign-in", "/answers", "x"] {
            assert_eq!(back_target(Some(bad)), "/", "{bad}");
        }
        let rid = new_request_id().unwrap();
        assert!(crate::validate::is_request_id(&rid), "{rid}");
    }
}
