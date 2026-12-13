//! Audit event assembly with argv redaction.
//!
//! Reads the owner-managed auditd log through the existing tail machinery
//! (device/inode/offset/anchor cursor, rotation and copytruncate gaps) and
//! assembles SYSCALL / EXECVE / PATH / CWD / PROCTITLE / USER_* records that
//! share one `(boot, serial)` into a single retain-only event. Audit rules and
//! the platform daemon are never touched.
//!
//! * Commands are metadata, never instructions: every retained argument has
//!   passed [`redact_argv`] (default policy `spud-argv-strict-v2`); raw argument bytes live
//!   only in [`Sec`] buffers that are zeroized on drop and are never logged,
//!   hashed or serialized. `argv_sha256` covers the *redacted* argv only.
//! * Hex (`a0=2F62696E...`), quoted and split (`a1_len=`, `a1[0]=`) arguments are
//!   recognized; an argument count that is not fully present marks the group
//!   `args_complete=false`, which can never yield `assembly_complete=true`. An
//!   `execve`/`execveat` group without its `EXECVE` record is never complete,
//!   except one whose call failed (`success=no`): the kernel writes no `EXECVE`
//!   record for a call that never got as far as loading a program (most often a
//!   program looked up along `PATH` that is not in this directory), so such a group
//!   is complete when its `PATH` records and its `PROCTITLE` are there, and carries
//!   the failure and its exit code as any other.
//! * A `LOGIN` record's own members (`old-auid`, `auid`, `old-ses`, `ses`, `tty`,
//!   `res`) are in the event as `login_record`; a `USER_CMD` record's working
//!   directory (`cwd=` in its message) is the event's `cwd`.
//! * The log is read as the audit daemon writes it: there is no `EOE` record in
//!   the file, and `PROCTITLE` is the last record of every system call group. A
//!   group closes by its `PROCTITLE` (complete when the `PATH` records its
//!   `items=` declares and the arguments its `argc=` declares are all there), by
//!   an `EOE` when the feed carries one, as a record written alone, or by its
//!   timeout; [`AuditExecConsumer`] lists every rule and what a wrong guess does.
//! * Bounds: ≤ 1 MiB cached component bytes, ≤ 256 open serials, ≤ 32 records
//!   per serial, 2 s assembly timeout, by the log's own time stamps and, once a
//!   read has reached the end of the file, by receipt time (persisted, so restarts
//!   do not extend it). Eviction emits an explicit incomplete event; nothing is
//!   dropped silently. Late components of an already closed serial are linked
//!   as `late_component` evidence; history is never rewritten.
//! * Records written on their own close as `single`: the user-space messages
//!   ([`is_single`]) when read, and a leading kernel record (`LOGIN`, `BPF`) once
//!   it is clear its call's records are not following; a group that is really
//!   waiting for a record (a `SYSCALL` whose `PROCTITLE` has not come) keeps
//!   waiting up to the timeout and then closes incomplete.
//! * Counters (agent state): `audit_exec_closed_<rule>` for every group closed by
//!   each rule (sent or counted, not read again),
//!   `audit_exec_eoe_after_proctitle` for `EOE` records taken in after their group,
//!   and `audit_exec_carried_across_rotation` for groups with records on both
//!   sides of a followed rotation.
//! * Durability without a durable cache: while any serial is open the tail
//!   cursor is held at the earliest open record ([`Finish::hold_offset`]), so
//!   a restart reads that window again. A collection that committed leaves its
//!   consumer in memory, and the next one reads on from where it stopped instead
//!   ([`crate::tail::Resume`]): nothing is read twice while the agent runs, and
//!   the state saved is the same either way, so a restart (or a kept consumer the
//!   tail refuses because the file, the cursor or the bytes it holds changed)
//!   loads the state and reads the held window again, exactly as before.
//! * Rotation: the audit daemon renames its log and starts a new one (or a copy
//!   is made and the log truncated) while groups are open, and their remaining
//!   records begin the new file. The tail follows the rotation
//!   ([`crate::tail::LineConsumer::follows_rotation`]): it reads the rest of the
//!   rotated file, then the new one in the next epoch, and such a group simply
//!   goes on and closes as one group (counter `audit_exec_carried_across_rotation`).
//!   While it is open the cursor stays in the rotated file, at its first record,
//!   so a stop on either side of the rotation reads it again from there. Read
//!   positions are ordered by `(epoch, offset)`, so "before where the last
//!   collection stopped" holds across the two files. Only a rotation that cannot
//!   be followed (the rotated file is gone) is a gap: groups of the old epoch are
//!   then closed `rotation_interrupted` or by their timeout, as before, and a
//!   new file that begins with the end of a group the agent never saw gives one
//!   explicit `orphan_proctitle` event.
//! * A window read again (after a restart) sends nothing twice. Before, it relied on the spool
//!   knowing the event ids, which fails once the spool has delivered and dropped
//!   them (they were sent a second time). Now each committed collection saves,
//!   in the cursor's own transaction, where it stopped reading (`epoch`,
//!   offset: `endpoint_audit_exec_read`) next to the serials it left open
//!   (`endpoint_audit_exec`). Every record before that point belongs either to
//!   one of those open serials or to a group that was closed then, and closing a
//!   group is final (sent in full, counted, or reported incomplete). So when a
//!   later collection closes a group that starts before that point and is not
//!   one of the open serials, it was already handled, and nothing is sent or
//!   counted for it (counter `audit_exec_reread_suppressed`); the same holds for
//!   a late component read again. This keeps one position per source, not the
//!   ids: the state does not grow. If the process stops after the spool admitted
//!   a collection's events but before the cursor's transaction, nothing of that
//!   collection was saved, so its events are built again identically and the
//!   spool de-duplicates them while it still holds them (the one case where a
//!   delivered event can be sent again, as before). A group that the first read
//!   closed by its timeout and whose late records come after that point is, read
//!   again, one group with them and is not sent; its late records were not yet
//!   read the first time, so the late-component event for them is not sent
//!   either (the incomplete event sent first stays the record of it). The point is
//!   compared only with records of the same files: a file the tail reader starts
//!   after a gap, or after a skipped rotated file, gets an epoch after the point's
//!   ([`crate::tail::LineConsumer::read_epoch`]), so none of its records is taken
//!   for one read before.
//! * Audit lines carry no process start time or namespace data, so
//!   `process_start_identity`, `ancestry` and `namespace_confidence` are always
//!   `unknown`; PID reuse is not detectable from this source.

use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, Route, Source, bounded_text, int, uint},
    tail::{Finish, FinishContext, LineConsumer, LineContext},
};
use spud_proto::{Map, Rejected, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeroize::Zeroize;

/// Where each source last stopped reading (see the module comment).
/// `leads`: the serials, comma-separated, of the last leading records closed as
/// written alone (at most [`MAX_SAVED_LEADS`]), so that the rest of such a call read by
/// the next collection is still marked `after_lone_record`.
/// The serials each source left open, with their first-seen time and taint.
const OPEN_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS endpoint_audit_exec(source TEXT NOT NULL,serial TEXT NOT NULL,first_ms INTEGER NOT NULL,tainted INTEGER NOT NULL,PRIMARY KEY(source,serial)) WITHOUT ROWID;";
const READ_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS endpoint_audit_exec_read(source TEXT PRIMARY KEY,epoch INTEGER NOT NULL,read_end INTEGER NOT NULL,leads TEXT NOT NULL DEFAULT '') WITHOUT ROWID;";
/// The boot label the saved state of a source is in, for a source that learns its
/// boot from the kernel (`boot_id = "auto"`, see [`AuditExecConsumer::load_auto`]).
const BOOT_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS endpoint_audit_exec_boot(source TEXT PRIMARY KEY,boot TEXT NOT NULL) WITHOUT ROWID;";
/// Leading records closed alone that a collection remembers for the next one.
const MAX_SAVED_LEADS: usize = 8;

/// Redaction policy identifier carried in every event.
pub const REDACTION_POLICY: &str = "spud-argv-strict-v2";

/// Pattern mode is an explicit local privacy relaxation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgvMode {
    #[default]
    Strict,
    Pattern,
}
impl ArgvMode {
    fn policy(self) -> &'static str {
        match self {
            Self::Strict => REDACTION_POLICY,
            Self::Pattern => "spud-argv-v1",
        }
    }
}

fn path_argument(s: &str) -> bool {
    (s.starts_with('/') || s.starts_with("./") || s.starts_with("../"))
        && !s.contains(['?', '#', '=', ':'])
        && !s.chars().any(char::is_whitespace)
}

pub fn redact_argv(args: &[Vec<u8>]) -> Redacted {
    redact_argv_mode(args, ArgvMode::Strict)
}

pub fn redact_argv_mode(args: &[Vec<u8>], mode: ArgvMode) -> Redacted {
    let mut out = redact_argv_pattern(args);
    if mode == ArgvMode::Pattern {
        return out;
    }
    for (text, raw_arg) in out.args.iter_mut().zip(args).skip(1) {
        // Inspect original bytes: truncation must not turn a value into a flag/path.
        let raw = String::from_utf8_lossy(raw_arg);
        if text == REDACTED || text == REDACTED_CODE {
            continue;
        }
        let flag = raw
            .strip_prefix("--")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            || (raw.starts_with('-')
                && raw.len() <= 4
                && raw.len() > 1
                && raw.get(1..).unwrap_or_default().bytes().all(|b| b.is_ascii_alphabetic()));
        if flag || path_argument(&raw) {
            continue;
        }
        // Preserve a long option's name, but only path-like attached values.
        let replacement = raw
            .strip_prefix("--")
            .and_then(|s| s.split_once('='))
            .filter(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            .map(|(n, v)| if path_argument(v) { format!("--{n}={v}") } else { format!("--{n}={REDACTED}") });
        *text = bounded_text(&replacement.unwrap_or_else(|| REDACTED.to_owned()), KEPT_ARG_TEXT).0;
        out.redacted += 1;
    }
    out
}
pub const MAX_CACHE_BYTES: usize = 1024 * 1024;
pub const MAX_GROUPS: usize = 256;
pub const MAX_COMPONENTS: usize = 32;
pub const TIMEOUT_MS: i64 = 2000;
/// Events one poll may produce (the spool admits at most 64 per transaction).
pub const MAX_TURN_EVENTS: usize = 32;
const FINISH_RESERVE: usize = 8;
const MAX_ARGS: usize = 256;
const MAX_ARG_BYTES: usize = 8192;
const MAX_GROUP_BYTES: usize = 256 * 1024;
const KEPT_ARG_TEXT: usize = 128;
/// Longest unit name kept (systemd allows 255 bytes; real names are far shorter).
const MAX_UNIT_TEXT: usize = 128;
const REDACTED: &str = "[REDACTED]";
const REDACTED_CODE: &str = "[REDACTED:code]";

/// Raw, possibly secret bytes. Zeroized on drop; never formatted.
struct Sec(Vec<u8>);
impl Drop for Sec {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl std::fmt::Debug for Sec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sec(..)")
    }
}

// ---------------------------------------------------------------- redaction

/// Result of applying the argv policy.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Redacted {
    pub args: Vec<String>,
    /// Arguments (or parts of arguments) replaced by a marker.
    pub redacted: usize,
    /// Arguments cut to the per-argument text budget.
    pub truncated: usize,
    /// An interpreter was given inline code (kept only as a marker).
    pub inline_code: bool,
}

const SENSITIVE_WORDS: [&str; 17] = [
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api-key",
    "api_key",
    "credential",
    "bearer",
    "private",
    "cookie",
    "auth",
    "access-key",
    "access_key",
    "signature",
];
const SENSITIVE_HEADERS: [&str; 5] =
    ["authorization:", "proxy-authorization:", "cookie:", "x-api-key:", "x-auth-token:"];
const SHELLS: [&str; 7] = ["sh", "bash", "dash", "zsh", "ksh", "fish", "ash"];
const INTERPRETERS: [&str; 9] = ["python", "python3", "perl", "ruby", "node", "php", "lua", "nodejs", "pwsh"];
const TOKEN_PREFIXES: [&str; 14] = [
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "sk-",
    "sk_live_",
    "-----BEGIN",
];

fn is_sensitive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_WORDS.iter().any(|w| lower.contains(w))
}

/// Per-command short flags whose value is a secret. `attached` flags carry the
/// value in the same argument (`-pSECRET`), the others consume the next one.
fn short_secret_flags(exe_base: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match exe_base {
        "mysql" | "mysqldump" | "mysqladmin" | "mariadb" | "mariadb-dump" => (&[], &["-p"]),
        "sshpass" | "useradd" | "usermod" | "chpasswd" | "docker" | "podman" => (&["-p"], &[]),
        "redis-cli" => (&["-a"], &[]),
        "ldapsearch" | "ldapmodify" | "ldapadd" | "ldapdelete" => (&["-w"], &[]),
        "curl" => (&["-u", "--user", "--proxy-user"], &[]),
        "openssl" => (&["-passin", "-passout", "-pass"], &[]),
        "htpasswd" => (&["-b"], &[]),
        "ssh-keygen" => (&["-N", "-P"], &[]),
        _ => (&[], &[]),
    }
}

pub(crate) fn looks_like_token(s: &str) -> bool {
    if TOKEN_PREFIXES.iter().any(|p| s.starts_with(p) && s.len() >= p.len() + 8) {
        return true;
    }
    let b = s.as_bytes();
    // AWS access key ids and JWTs.
    if (s.starts_with("AKIA") || s.starts_with("ASIA")) && b.len() >= 20 {
        return b.iter().take(20).all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    }
    if s.starts_with("eyJ") && s.bytes().filter(|c| *c == b'.').count() == 2 && s.len() >= 20 {
        return true;
    }
    // Long opaque strings: not paths, one run of base64/hex/url-safe characters,
    // mixed letters and digits. Over-redaction is the safe failure.
    if b.len() >= 32 && !s.starts_with('/') && !s.starts_with("./") && !s.contains('.') {
        let charset = b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'_' | b'-'));
        let digits = b.iter().any(u8::is_ascii_digit);
        let letters = b.iter().any(u8::is_ascii_alphabetic);
        return charset && digits && letters;
    }
    false
}

fn redact_url_userinfo(arg: &str) -> Option<String> {
    let (scheme_end, rest) = arg.split_once("://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..authority_end)?;
    let (userinfo, host) = authority.rsplit_once('@')?;
    let (user, _password) = userinfo.split_once(':')?;
    Some(format!("{scheme_end}://{user}:{REDACTED}@{host}{}", rest.get(authority_end..).unwrap_or_default()))
}

/// Apply the `spud-argv-v1` policy to decoded arguments. `args[0]` is the
/// command; its basename selects command-specific rules.
fn redact_argv_pattern(args: &[Vec<u8>]) -> Redacted {
    let mut out = Redacted::default();
    let texts: Vec<String> = args.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    let exe_base = texts.first().map(|a| a.rsplit('/').next().unwrap_or_default().to_owned()).unwrap_or_default();
    let (next_flags, attached_flags) = short_secret_flags(&exe_base);
    let is_shell = SHELLS.contains(&exe_base.as_str());
    let is_interp = INTERPRETERS.iter().any(|i| exe_base == *i || exe_base.starts_with(&format!("{i}3.")));
    let mut consume_next: Option<&'static str> = None;
    for (i, arg) in texts.iter().enumerate() {
        let (mut text, mut changed) = (arg.clone(), false);
        if let Some(marker) = consume_next.take() {
            text = marker.to_owned();
            changed = true;
            if marker == REDACTED_CODE {
                out.inline_code = true;
            }
        } else if i > 0 {
            if (is_shell && arg.starts_with('-') && !arg.starts_with("--") && arg.ends_with('c') && arg.len() <= 4)
                || (is_shell && arg == "--command")
                || (is_interp && matches!(arg.as_str(), "-c" | "-e" | "-E" | "--eval" | "-r"))
            {
                consume_next = Some(REDACTED_CODE);
            } else if next_flags.contains(&arg.as_str()) {
                consume_next = Some(REDACTED);
            } else if let Some(flag) = attached_flags.iter().find(|f| arg.starts_with(**f) && arg.len() > f.len()) {
                text = format!("{flag}{REDACTED}");
                changed = true;
            } else if let Some(rest) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) {
                let (name, value) = rest.split_once('=').map_or((rest, None), |(n, v)| (n, Some(v)));
                if is_sensitive_name(name) {
                    if value.is_some() {
                        let dashes = arg.len() - rest.len();
                        text = format!("{}{name}={REDACTED}", arg.get(..dashes).unwrap_or("-"));
                        changed = true;
                    } else {
                        consume_next = Some(REDACTED);
                    }
                } else if value.is_some_and(looks_like_token) {
                    let dashes = arg.len() - rest.len();
                    text = format!("{}{name}={REDACTED}", arg.get(..dashes).unwrap_or("-"));
                    changed = true;
                }
            }
            if !changed {
                let lower = arg.to_ascii_lowercase();
                if let Some(h) = SENSITIVE_HEADERS.iter().find(|h| lower.starts_with(**h)) {
                    text = format!("{}{REDACTED}", arg.get(..h.len()).unwrap_or_default().to_owned() + " ");
                    changed = true;
                } else if let Some(url) = redact_url_userinfo(arg) {
                    text = url;
                    changed = true;
                } else if let Some((name, _)) = arg.split_once('=').filter(|(n, _)| {
                    !n.is_empty()
                        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                        && is_sensitive_name(n)
                }) {
                    text = format!("{name}={REDACTED}");
                    changed = true;
                } else if looks_like_token(arg) {
                    text = REDACTED.to_owned();
                    changed = true;
                } else if let Some((name, value)) = arg.split_once('=')
                    && !name.is_empty()
                    && looks_like_token(value)
                {
                    text = format!("{name}={REDACTED}");
                    changed = true;
                }
            }
        }
        if changed {
            out.redacted += 1;
        }
        let (kept, cut) = bounded_text(&text, KEPT_ARG_TEXT);
        out.truncated += usize::from(cut);
        out.args.push(kept);
    }
    out
}

/// Whole-string scrub for retained free text (cwd, paths, accounts): anything
/// token-shaped or carrying URL credentials becomes a marker.
fn scrub_text(raw: &[u8], max: usize) -> String {
    let text = String::from_utf8_lossy(raw);
    let text: String = if looks_like_token(&text) {
        REDACTED.into()
    } else {
        redact_url_userinfo(&text).unwrap_or_else(|| text.into_owned())
    };
    bounded_text(&text, max).0
}

// ------------------------------------------------------------------ parsing

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}
/// Decode an audit hex string (`2F62696E` → `/bin`). `None` when not hex.
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) || b.len() > 2 * 65536 {
        return None;
    }
    let (pairs, _) = b.as_chunks::<2>();
    pairs.iter().map(|[hi, lo]| Some((hex_val(*hi)? << 4) | hex_val(*lo)?)).collect::<Option<Vec<u8>>>()
}

/// One `key=value` pair; `quoted` values are literal, bare values in encoded
/// fields are hex.
struct Pair<'a> {
    key: &'a str,
    value: &'a str,
    quoted: bool,
}
fn pairs(text: &str, max: usize) -> (Vec<Pair<'_>>, bool) {
    let b = text.as_bytes();
    let (mut out, mut bad, mut i) = (Vec::new(), false, 0usize);
    while i < b.len() && out.len() < max {
        while b.get(i) == Some(&b' ') {
            i += 1;
        }
        let ks = i;
        while b.get(i).is_some_and(|c| *c != b'=' && *c != b' ') {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            continue;
        }
        let key = text.get(ks..i).unwrap_or_default();
        i += 1;
        let quote = b.get(i).copied().filter(|c| *c == b'"' || *c == b'\'');
        let (vs, ve, next, quoted) = if let Some(q) = quote {
            let start = i + 1;
            match b.get(start..).and_then(|rest| rest.iter().position(|c| *c == q)) {
                Some(p) => (start, start + p, start + p + 1, true),
                None => {
                    bad = true;
                    (start, b.len(), b.len(), true)
                }
            }
        } else {
            let start = i;
            let end = b.get(start..).and_then(|r| r.iter().position(|c| *c == b' ')).map_or(b.len(), |p| start + p);
            (start, end, end, false)
        };
        if !key.is_empty() {
            out.push(Pair { key, value: text.get(vs..ve).unwrap_or_default(), quoted });
        }
        i = next;
    }
    (out, bad)
}
/// Bytes of an auditd "encoded" field: quoted is literal, bare is hex (or the
/// literal `(null)`). The flag reports a decode failure.
fn encoded(p: &Pair<'_>) -> (Vec<u8>, bool) {
    if p.quoted {
        return (p.value.as_bytes().to_vec(), false);
    }
    if p.value == "(null)" {
        return (Vec::new(), false);
    }
    match decode_hex(p.value) {
        Some(mut v) => {
            v.truncate(MAX_ARG_BYTES);
            (v, false)
        }
        None => (p.value.as_bytes().to_vec(), true),
    }
}
fn num<T: std::str::FromStr>(p: &Pair<'_>) -> Option<T> {
    (p.value.len() <= 20).then(|| p.value.parse::<T>().ok()).flatten()
}
fn word(s: &str, max: usize) -> Option<String> {
    (!s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/')))
    .then(|| s.to_owned())
}

#[derive(Default, Debug)]
struct SyscallRec {
    arch: Option<String>,
    syscall: Option<u32>,
    success: Option<bool>,
    exit: Option<i64>,
    ids: BTreeMap<&'static str, u32>,
    tty: Option<String>,
    comm: Option<Sec>,
    exe: Option<Sec>,
    key: Option<String>,
    /// Every key of the record (several rules' keys are written hex-coded, separated by
    /// `\x01`), each a bounded word; at most 8.
    keys: Vec<String>,
    /// `items=`: how many `PATH` records the kernel wrote for the call.
    items: Option<usize>,
}
#[derive(Default, Debug)]
struct ArgAcc {
    whole: Option<Sec>,
    pieces: BTreeMap<usize, Sec>,
    declared: Option<usize>,
}
#[derive(Default, Debug)]
struct ExecveRec {
    argc: Option<usize>,
    args: BTreeMap<usize, ArgAcc>,
    overflow: bool,
}
#[derive(Debug)]
struct PathRec {
    item: usize,
    name: Option<Sec>,
    nametype: Option<String>,
    inode: Option<u64>,
    dev: Option<String>,
    mode: Option<u32>,
    ouid: Option<u32>,
    ogid: Option<u32>,
}
/// `ANOM_PROMISCUOUS`: an interface entered or left promiscuous mode. The
/// kernel writes it as its own record in the serial of the `setsockopt` call
/// (normally followed by that call's `SYSCALL` and an `EOE`).
#[derive(Default, Debug)]
struct PromiscRec {
    ids: BTreeMap<&'static str, u32>,
    dev: Option<Sec>,
    prom: Option<u32>,
    old_prom: Option<u32>,
}
/// `BPRM_FCAPS`: the kernel adds it to an exec when the program file carries
/// capabilities. Every member is a capability mask or version the kernel writes
/// as a bare hexadecimal word; they are kept as written (bounded), so a program
/// with other capabilities is another identity.
#[derive(Default, Debug)]
struct FcapsRec(BTreeMap<&'static str, String>);
const FCAPS_KEYS: [&str; 13] =
    ["fver", "fp", "fi", "fe", "old_pp", "old_pi", "old_pe", "old_pa", "pp", "pi", "pe", "pa", "frootid"];

/// The most hex characters of a `SOCKADDR` record's `saddr=` that are decoded: a
/// `struct sockaddr_storage` is 128 bytes. A longer value is not read (`other`).
const MAX_SADDR_HEX: usize = 256;
/// The longest `AF_UNIX` path kept, in characters (after cleaning).
const MAX_UNIX_PATH: usize = 160;

/// `SOCKADDR`: the socket address the kernel copied in or out of a call (`connect`,
/// `bind`, `accept`, `sendto`, `recvfrom`, ...), written as bare hexadecimal
/// `saddr=`. Decoded once when the record is read; only the family, the address
/// and port, or a bounded `AF_UNIX` path are kept. A value that cannot be decoded
/// is kept as `other` and never fails the group.
#[derive(Debug, Default)]
struct SockaddrRec {
    /// `ipv4`, `ipv6`, `unix` or `other`.
    family: &'static str,
    /// The raw `sa_family` of an `other` address, when at least two bytes were read.
    raw_family: Option<u16>,
    ip: Option<std::net::IpAddr>,
    port: Option<u16>,
    unix_path: Option<Sec>,
}

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Decode a `saddr=` value. `sa_family` is in host order: every architecture this
/// reader supports (x86-64, AArch64, i386) is little-endian. Ports are big-endian.
/// `sockaddr_in`: family(2) port(2) addr(4); `sockaddr_in6`: family(2) port(2)
/// flowinfo(4) addr(16) scope(4); `sockaddr_un`: family(2) path (NUL-terminated,
/// or abstract when its first byte is NUL).
fn decode_sockaddr(hex: &str) -> SockaddrRec {
    let other = |raw: Option<u16>| SockaddrRec { family: "other", raw_family: raw, ..SockaddrRec::default() };
    if hex.len() > MAX_SADDR_HEX {
        return other(None);
    }
    let Some(bytes) = decode_hex(hex) else { return other(None) };
    let Some(&[lo, hi]) = bytes.first_chunk::<2>() else { return other(None) };
    let fam = u16::from_le_bytes([lo, hi]);
    let port = || bytes.get(2..4).and_then(|p| p.first_chunk::<2>()).map(|p| u16::from_be_bytes(*p));
    match fam {
        AF_INET => match (port(), bytes.get(4..8).and_then(|a| a.first_chunk::<4>())) {
            (Some(port), Some(a)) => SockaddrRec {
                family: "ipv4",
                ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(*a))),
                port: Some(port),
                ..SockaddrRec::default()
            },
            _ => other(Some(fam)),
        },
        AF_INET6 => match (port(), bytes.get(8..24).and_then(|a| a.first_chunk::<16>())) {
            (Some(port), Some(a)) => {
                let v6 = std::net::Ipv6Addr::from(*a);
                let (family, ip) = match v6.to_ipv4_mapped() {
                    Some(v4) => ("ipv4", std::net::IpAddr::V4(v4)),
                    None => ("ipv6", std::net::IpAddr::V6(v6)),
                };
                SockaddrRec { family, ip: Some(ip), port: Some(port), ..SockaddrRec::default() }
            }
            _ => other(Some(fam)),
        },
        AF_UNIX => {
            let raw = bytes.get(2..).unwrap_or_default();
            let path = match raw.split_first() {
                // Unnamed (an unbound socket): no path at all.
                None => None,
                // Abstract: the name is every byte after the leading NUL (trailing NULs
                // dropped); NULs inside it are shown as `@`, as `ss` does.
                Some((&0, name)) => {
                    let end = name.iter().rposition(|b| *b != 0).map_or(0, |p| p + 1);
                    let name = name.get(..end).unwrap_or_default();
                    (!name.is_empty()).then(|| {
                        let mut v = Vec::with_capacity(name.len() + 1);
                        v.push(b'@');
                        v.extend(name.iter().map(|b| if *b == 0 { b'@' } else { *b }));
                        v
                    })
                }
                // A path name: up to its first NUL.
                Some(_) => {
                    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
                    raw.get(..end).filter(|p| !p.is_empty()).map(<[u8]>::to_vec)
                }
            };
            SockaddrRec { family: "unix", unix_path: path.map(Sec), ..SockaddrRec::default() }
        }
        f => other(Some(f)),
    }
}

#[derive(Default, Debug)]
struct UserRec {
    ids: BTreeMap<&'static str, u32>,
    op: Option<String>,
    acct: Option<Sec>,
    exe: Option<Sec>,
    res: Option<&'static str>,
    terminal: Option<String>,
    addr: Option<String>,
    hostname: Option<String>,
    cmd: Option<Sec>,
    /// `unit=` of a unit start or stop.
    unit: Option<Sec>,
    /// `cwd=` of a `USER_CMD` record (the working directory the command ran in).
    cwd: Option<Sec>,
    /// A `USER_CMD` record carried a member this parser does not read: it is then
    /// never counted (what it said cannot be part of its identity).
    unparsed: bool,
    /// The kernel's `LOGIN` record: what it changed.
    login: Option<LoginRec>,
}
/// The members of a `LOGIN` record (`old-auid=`, `auid=`, `old-ses=`, `ses=`, `tty=`,
/// `res=`); its process id and account ids are with the other ids.
#[derive(Default, Debug)]
struct LoginRec {
    old_auid: Option<u32>,
    auid: Option<u32>,
    old_ses: Option<u32>,
    ses: Option<u32>,
    tty: Option<String>,
    res: Option<&'static str>,
}

const ID_KEYS: [&str; 12] =
    ["auid", "uid", "euid", "gid", "egid", "pid", "ppid", "ses", "suid", "fsuid", "sgid", "fsgid"];
fn id_key(k: &str) -> Option<&'static str> {
    ID_KEYS.iter().copied().find(|c| *c == k)
}

/// Record types that are a whole event by themselves: closed at once as `single`.
///
/// These are the messages user-space programs send to the kernel's audit socket
/// (session accounting, unit starts and stops, account changes, system start
/// and stop, the audit daemon's own records, and the role, virtual machine and
/// cryptography messages of the tools that write them). The kernel logs each as
/// its own event with a serial of its own, never with a `SYSCALL` or an `EOE`
/// (and the `DAEMON_*` records are written by the daemon itself). `LOGIN` is not
/// one of them: see [`is_lead`].
///
/// Two kernel records are here as well, because the kernel gives them a serial of
/// their own outside any system call: `ANOM_ABEND` (a program dumped core: written
/// while the signal is delivered, after the call it was in has ended) and
/// `NETFILTER_PKT` (a packet matched an `AUDIT` firewall rule: written from the
/// packet path, with no task's call around it). Every other `ANOM_*` record that
/// is not a leading record ([`is_lead`]) is a user-space message (the login and
/// account anomaly reports of the tools that watch them) and alone as well.
fn is_single(kind: &str) -> bool {
    (kind.starts_with("ANOM_") && !is_lead(kind))
        || kernel_alone(kind)
        || kind.starts_with("USER_")
        || kind.starts_with("CRED_")
        || kind.starts_with("SERVICE_")
        || kind.starts_with("DAEMON_")
        || kind.starts_with("CRYPTO_")
        || kind.starts_with("ACCT_")
        || kind.starts_with("VIRT_")
        || matches!(
            kind,
            "ADD_USER"
                | "DEL_USER"
                | "ADD_GROUP"
                | "DEL_GROUP"
                | "GRP_MGMT"
                | "GRP_AUTH"
                | "GRP_CHAUTHTOK"
                | "CHGRP_ID"
                | "CHUSER_ID"
                | "SYSTEM_BOOT"
                | "SYSTEM_SHUTDOWN"
                | "SYSTEM_RUNLEVEL"
                | "SOFTWARE_UPDATE"
                | "TRUSTED_APP"
                | "ROLE_ASSIGN"
                | "ROLE_REMOVE"
                | "ROLE_MODIFY"
        )
}
/// Records the kernel writes at once, inside a system call, before that call's
/// own records (which it writes when the call ends). When the call is audited, its
/// `SYSCALL`, the other records and `PROCTITLE` follow under the same serial and
/// the whole is one group; when it is not (no rule covers it, system call
/// auditing is off for the task, or there was no call: a kernel thread, a packet
/// path), the record is alone. The kernel does mark a call as audited once such a
/// record is written in it, so with system call auditing on these usually come
/// with their `SYSCALL`, and without it they are alone; either is normal:
///
/// * `LOGIN` (the call that sets the login id), `BPF` (a program loaded or unloaded);
/// * `CONFIG_CHANGE` (an audit rule or setting changed, by the netlink message of
///   the program that changed it; alone when written at start);
/// * `NETFILTER_CFG` (a firewall table registered or replaced);
/// * `AVC` and `SELINUX_ERR` (an access decision of the security module; several
///   `AVC` records can lead one call);
/// * `ANOM_PROMISCUOUS` (an interface entered or left promiscuous mode),
///   `ANOM_LINK` and `ANOM_CREAT` (a link or file creation refused by the
///   protected-links rules, inside the call that tried it);
/// * `MAC_*` (security module policy, status and labelling changes, written by the
///   program that writes them; `MAC_TASK_CONTEXTS` and `MAC_OBJ_CONTEXTS` follow
///   the record they belong to, under its serial);
/// * `SECCOMP` (a system call filter acted: written as the call starts; if the
///   filter kills the task the call never ends and the record is alone);
/// * `TIME_*` (the clock was set or adjusted).
///
/// `KERN_MODULE` is not one: the kernel keeps it with the call and writes it after
/// the call's `SYSCALL` when the call ends, so it is always part of a group and
/// closes with it. See [`AuditExecConsumer`] for how alone and leading are told apart.
fn is_lead(kind: &str) -> bool {
    matches!(
        kind,
        "LOGIN"
            | "BPF"
            | "CONFIG_CHANGE"
            | "NETFILTER_CFG"
            | "AVC"
            | "SELINUX_ERR"
            | "ANOM_PROMISCUOUS"
            | "ANOM_LINK"
            | "ANOM_CREAT"
            | "SECCOMP"
    ) || kind.starts_with("MAC_")
        || kind.starts_with("TIME_")
}
/// The kernel records [`is_single`] takes as alone. They are not user-space
/// messages, so their members are not read as one (they are kept as the record type).
fn kernel_alone(kind: &str) -> bool {
    matches!(kind, "ANOM_ABEND" | "NETFILTER_PKT")
}
/// A unit start or stop: its `unit=` value is kept (bounded and cleaned).
fn is_unit_record(kind: &str) -> bool {
    matches!(kind, "SERVICE_START" | "SERVICE_STOP")
}
/// `execve`/`execveat` for the supported architectures.
pub(crate) fn is_exec_syscall(arch: Option<&str>, nr: Option<u32>) -> bool {
    matches!(
        (arch, nr),
        (Some("c000003e"), Some(59 | 322)) | (Some("c00000b7"), Some(221 | 281)) | (Some("40000003"), Some(11 | 358))
    )
}

#[derive(Debug)]
enum Comp {
    Syscall(Box<SyscallRec>),
    Execve(Box<ExecveRec>),
    Path(Box<PathRec>),
    Cwd(Sec),
    Proctitle(Sec),
    User(Box<UserRec>),
    Promisc(Box<PromiscRec>),
    /// A `BPF` record: the operation (`LOAD`, `UNLOAD`). `prog-id` is not read.
    Bpf(Option<String>),
    Fcaps(Box<FcapsRec>),
    Sockaddr(Box<SockaddrRec>),
    Other,
}

struct Group {
    serial: String,
    /// Audit time stamp of the group (milliseconds), from its first record.
    audit_ms: Option<i64>,
    epoch: i64,
    /// The epoch of its latest record (later than `epoch` once it was carried across
    /// a followed rotation).
    last_epoch: i64,
    first_ms: i64,
    start: u64,
    kinds: BTreeSet<String>,
    records: usize,
    syscall: Option<SyscallRec>,
    execve: Option<ExecveRec>,
    paths: Vec<PathRec>,
    cwd: Option<Sec>,
    proctitle: Option<Sec>,
    user: Option<UserRec>,
    promisc: Option<PromiscRec>,
    /// The operation of the group's `BPF` record, when it has one (`Some(None)`:
    /// a `BPF` record without a readable operation).
    bpf: Option<Option<String>>,
    fcaps: Option<FcapsRec>,
    /// The call's first `SOCKADDR` record, decoded.
    sockaddr: Option<SockaddrRec>,
    /// `PATH` records read (only the first 16 are kept in `paths`).
    path_count: usize,
    /// Its `PROCTITLE` has been read: the kernel writes it last, so the group is
    /// closed by the next record of another serial, by its `EOE`, or at the end of
    /// the read (see [`AuditExecConsumer`]).
    ended: bool,
    /// Opened for a serial whose leading record (`LOGIN`, `BPF`) was already
    /// closed as a record written alone: the rest of that call's records.
    after_lead: bool,
    /// Opened before the boot changed ([`AuditExecConsumer::load_auto`]): it belongs
    /// to the boot before and takes no record read after the change.
    old_boot: bool,
    bytes: usize,
    tainted: bool,
    decode_errors: u32,
    /// Every record taken into the group was read under verified root custody
    /// ([`LineContext::origin_verified`]); one that was not clears it for good.
    origin: bool,
}
impl Group {
    fn new(serial: &str, ctx_epoch: i64, first_ms: i64, start: u64, tainted: bool) -> Self {
        Self {
            serial: serial.to_owned(),
            audit_ms: None,
            epoch: ctx_epoch,
            last_epoch: ctx_epoch,
            first_ms,
            start,
            kinds: BTreeSet::new(),
            records: 0,
            syscall: None,
            execve: None,
            paths: Vec::new(),
            cwd: None,
            proctitle: None,
            user: None,
            promisc: None,
            bpf: None,
            fcaps: None,
            sockaddr: None,
            path_count: 0,
            ended: false,
            after_lead: false,
            old_boot: false,
            bytes: 128,
            tainted,
            decode_errors: 0,
            origin: true,
        }
    }
    /// Take one record read with `ctx` into the group's origin.
    fn take_origin(&mut self, ctx: &LineContext<'_>) {
        self.origin &= ctx.origin_verified;
    }
    /// Only root could have written every record of the group: written as
    /// `native_origin_verified` (a group with no record is never verified).
    fn origin_verified(&self) -> bool {
        self.origin && self.records > 0
    }
    fn primary(&self) -> bool {
        self.syscall.is_some()
            || self.user.is_some()
            || self.promisc.is_some()
            || self.bpf.as_ref().is_some_and(Option::is_some)
            || self.leads_only()
    }
    /// Only leading records ([`is_lead`]) or kernel records written alone
    /// ([`kernel_alone`]), besides an `EOE`: a whole event by itself.
    fn leads_only(&self) -> bool {
        self.syscall.is_none()
            && self.kinds.iter().any(|k| k != "EOE")
            && self.kinds.iter().all(|k| k == "EOE" || is_lead(k) || kernel_alone(k))
    }
    /// Leading records ([`is_lead`]) and nothing else yet: they are either alone or
    /// waiting for their call's `SYSCALL` (see [`AuditExecConsumer`]). One record,
    /// except for the kinds that can come several to a call (`AVC`, `MAC_*`).
    fn lead_alone(&self) -> bool {
        let several = |k: &String| k == "AVC" || k == "SELINUX_ERR" || k.starts_with("MAC_");
        self.syscall.is_none()
            && !self.kinds.is_empty()
            && self.kinds.iter().all(|k| is_lead(k))
            && (self.records == 1 || self.kinds.iter().all(several))
    }
}

fn sec_len(s: &Option<Sec>) -> usize {
    s.as_ref().map_or(0, |s| s.0.len() + 24)
}

/// Parse one record's body into a component and its cached byte estimate.
fn parse_component(kind: &str, rest: &str, errors: &mut u32) -> (Comp, usize, bool) {
    let rest = rest.split('\u{1d}').next().unwrap_or_default();
    let (kv, bad) = pairs(rest, 160);
    let mut note = |failed: bool| *errors = errors.saturating_add(u32::from(failed));
    match kind {
        "SYSCALL" => {
            let mut r = SyscallRec::default();
            for p in &kv {
                match p.key {
                    "arch" => r.arch = word(p.value, 8),
                    "syscall" => r.syscall = num(p),
                    "success" => r.success = Some(p.value == "yes"),
                    "exit" => r.exit = num(p),
                    "items" => r.items = num(p),
                    // The kernel writes `(none)` for a process with no terminal. That is a fact
                    // the manager's rules test, so it is kept as that literal and nothing else
                    // with brackets is.
                    "tty" => r.tty = if p.value == "(none)" { Some("(none)".to_owned()) } else { word(p.value, 16) },
                    "comm" => {
                        let (v, f) = encoded(p);
                        note(f);
                        r.comm = Some(Sec(v));
                    }
                    "exe" => {
                        let (v, f) = encoded(p);
                        note(f);
                        r.exe = Some(Sec(v));
                    }
                    "key" => {
                        let (v, _) = encoded(p);
                        r.key = word(&String::from_utf8_lossy(&v), 64);
                        r.keys = v
                            .split(|b| *b == 1)
                            .take(8)
                            .filter_map(|k| word(&String::from_utf8_lossy(k), 64))
                            .collect();
                    }
                    k => {
                        if let (Some(k), Some(n)) = (id_key(k), num::<u32>(p)) {
                            r.ids.insert(k, n);
                        }
                    }
                }
            }
            let size = 160 + sec_len(&r.comm) + sec_len(&r.exe);
            (Comp::Syscall(Box::new(r)), size, bad)
        }
        "EXECVE" => {
            let mut r = ExecveRec::default();
            let mut size = 64;
            for p in &kv {
                if p.key == "argc" {
                    r.argc = num(p);
                    continue;
                }
                let Some(tail) = p.key.strip_prefix('a') else { continue };
                let digits_end = tail.find(|c: char| !c.is_ascii_digit()).unwrap_or(tail.len());
                let Some(index) = tail.get(..digits_end).and_then(|d| d.parse::<usize>().ok()) else { continue };
                if index >= MAX_ARGS {
                    r.overflow = true;
                    continue;
                }
                let suffix = tail.get(digits_end..).unwrap_or_default();
                let acc = r.args.entry(index).or_default();
                if suffix.is_empty() {
                    let (v, f) = encoded(p);
                    note(f);
                    size += v.len() + 24;
                    acc.whole = Some(Sec(v));
                } else if suffix == "_len" {
                    acc.declared = num(p);
                } else if let Some(n) =
                    suffix.strip_prefix('[').and_then(|s| s.strip_suffix(']')).and_then(|n| n.parse::<usize>().ok())
                {
                    let (v, f) = encoded(p);
                    note(f);
                    size += v.len() + 24;
                    acc.pieces.insert(n, Sec(v));
                }
            }
            (Comp::Execve(Box::new(r)), size, bad)
        }
        "PATH" => {
            let mut r = PathRec {
                item: 0,
                name: None,
                nametype: None,
                inode: None,
                dev: None,
                mode: None,
                ouid: None,
                ogid: None,
            };
            for p in &kv {
                match p.key {
                    "item" => r.item = num(p).unwrap_or(0),
                    "name" => {
                        let (v, f) = encoded(p);
                        note(f);
                        r.name = Some(Sec(v));
                    }
                    "nametype" => r.nametype = word(p.value, 12),
                    "inode" => r.inode = num(p),
                    "dev" => r.dev = word(p.value, 16),
                    "mode" => r.mode = u32::from_str_radix(p.value, 8).ok(),
                    "ouid" => r.ouid = num(p),
                    "ogid" => r.ogid = num(p),
                    _ => {}
                }
            }
            let size = 128 + sec_len(&r.name);
            (Comp::Path(Box::new(r)), size, bad)
        }
        "CWD" => {
            let cwd = kv.iter().find(|p| p.key == "cwd").map(|p| {
                let (v, f) = encoded(p);
                note(f);
                Sec(v)
            });
            let size = 32 + cwd.as_ref().map_or(0, |s| s.0.len());
            (Comp::Cwd(cwd.unwrap_or(Sec(Vec::new()))), size, bad)
        }
        "PROCTITLE" => {
            let title = kv.iter().find(|p| p.key == "proctitle").map(|p| {
                let (v, f) = encoded(p);
                note(f);
                Sec(v)
            });
            let size = 32 + title.as_ref().map_or(0, |s| s.0.len());
            (Comp::Proctitle(title.unwrap_or(Sec(Vec::new()))), size, bad)
        }
        "BPF" => {
            // The kernel writes `prog-id=N op=LOAD` (or `op=UNLOAD`), both bare.
            let op = kv.iter().find(|p| p.key == "op").and_then(|p| word(p.value, 16));
            (Comp::Bpf(op), 64, bad)
        }
        "SOCKADDR" => {
            // The kernel writes `saddr=` bare (hexadecimal). Anything else is `other`.
            let r = kv
                .iter()
                .find(|p| p.key == "saddr" && !p.quoted)
                .map_or_else(|| decode_sockaddr(""), |p| decode_sockaddr(p.value));
            let size = 96 + sec_len(&r.unix_path);
            (Comp::Sockaddr(Box::new(r)), size, bad)
        }
        "BPRM_FCAPS" => {
            let mut r = FcapsRec::default();
            for p in &kv {
                if let Some(k) = FCAPS_KEYS.iter().copied().find(|k| *k == p.key) {
                    match word(p.value, 20) {
                        Some(v) => {
                            r.0.insert(k, v);
                        }
                        None => note(true),
                    }
                }
            }
            let size = 64 + 48 * r.0.len();
            (Comp::Fcaps(Box::new(r)), size, bad)
        }
        "ANOM_PROMISCUOUS" => {
            let mut r = PromiscRec::default();
            for p in &kv {
                match p.key {
                    // The kernel writes the interface name as it is (`dev=eth0`),
                    // not hex-coded, so the value is taken literally; it is
                    // bounded and scrubbed when it is put into the event.
                    "dev" => r.dev = Some(Sec(p.value.as_bytes().to_vec())),
                    "prom" => r.prom = num(p),
                    "old_prom" => r.old_prom = num(p),
                    k => {
                        if let (Some(k), Some(n)) = (id_key(k), num::<u32>(p)) {
                            r.ids.insert(k, n);
                        }
                    }
                }
            }
            let size = 160 + sec_len(&r.dev);
            (Comp::Promisc(Box::new(r)), size, bad)
        }
        k if (is_single(k) && !kernel_alone(k)) || k == "LOGIN" => {
            let mut r = UserRec::default();
            let mut inner = Vec::new();
            let mut login = (k == "LOGIN").then(LoginRec::default);
            for p in &kv {
                if let Some(id) = id_key(p.key) {
                    if let Some(n) = num::<u32>(p) {
                        r.ids.insert(id, n);
                    }
                } else if p.key == "msg" {
                    inner = pairs(p.value, 96).0;
                }
                if let Some(l) = login.as_mut() {
                    match p.key {
                        "old-auid" => l.old_auid = num(p),
                        "auid" => l.auid = num(p),
                        "old-ses" => l.old_ses = num(p),
                        "ses" => l.ses = num(p),
                        "tty" => l.tty = if p.value == "(none)" { Some("(none)".to_owned()) } else { word(p.value, 16) },
                        "res" => {
                            l.res = match p.value {
                                "1" => Some("success"),
                                "0" => Some("failed"),
                                _ => None,
                            }
                        }
                        _ => {}
                    }
                }
            }
            r.login = login;
            // `inner` borrows from `kv`, so decode it before moving on.
            let mut ok = true;
            for p in &inner {
                match p.key {
                    "op" => r.op = word(&p.value.replace(' ', "_"), 64),
                    "acct" => {
                        let (v, f) = encoded(p);
                        note(f);
                        r.acct = Some(Sec(v));
                    }
                    "exe" => {
                        let (v, f) = encoded(p);
                        note(f);
                        r.exe = Some(Sec(v));
                    }
                    "res" | "success" => {
                        r.res = match p.value {
                            "success" | "yes" => Some("success"),
                            "failed" | "no" => Some("failed"),
                            _ => None,
                        }
                    }
                    "terminal" => r.terminal = word(p.value, 32),
                    "addr" => r.addr = word(p.value, 64),
                    "hostname" => r.hostname = word(p.value, 64),
                    "cmd" => {
                        let (v, f) = encoded(p);
                        note(f);
                        r.cmd = Some(Sec(v));
                    }
                    // systemd writes the unit name as it is (`unit=sshd`), not
                    // hex-coded, so the value is taken literally, quoted or not.
                    "unit" if is_unit_record(kind) => r.unit = Some(Sec(p.value.as_bytes().to_vec())),
                    "cwd" if kind == "USER_CMD" => {
                        let (v, f) = encoded(p);
                        note(f);
                        r.cwd = Some(Sec(v));
                    }
                    _ => r.unparsed |= kind == "USER_CMD",
                }
                ok &= !p.key.is_empty();
            }
            let size = 256 + sec_len(&r.acct) + sec_len(&r.exe) + sec_len(&r.cmd) + sec_len(&r.unit) + sec_len(&r.cwd);
            (Comp::User(Box::new(r)), size, bad || !ok)
        }
        _ => (Comp::Other, 32, bad),
    }
}

// ----------------------------------------------------------------- assembly

/// What a record of a serial already closed in this read means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum After {
    /// Closed by its `EOE`, its timeout or a bound: any later record is late.
    Late,
    /// Closed by its `PROCTITLE`: an `EOE` that follows (a feed that writes it)
    /// is its own and is taken in silently; any other record is late.
    Eoe,
    /// A leading record (`LOGIN`, `BPF`) closed as written alone: records that
    /// follow are that call's own and make a group of their own.
    NewGroup,
}

/// The serials closed most recently in this read (at most [`MAX_GROUPS`]).
#[derive(Default)]
struct Closed {
    order: VecDeque<String>,
    map: BTreeMap<String, After>,
    /// How many of them are [`After::NewGroup`].
    new_groups: usize,
}
impl Closed {
    fn get(&self, serial: &str) -> Option<After> {
        self.map.get(serial).copied()
    }
    fn put(&mut self, serial: &str, after: After) {
        let lead = usize::from(after == After::NewGroup);
        if let Some(a) = self.map.get_mut(serial) {
            self.new_groups = self.new_groups - usize::from(*a == After::NewGroup) + lead;
            *a = after;
            return;
        }
        self.order.push_back(serial.to_owned());
        self.map.insert(serial.to_owned(), after);
        self.new_groups += lead;
        while self.order.len() > MAX_GROUPS {
            if let Some(old) = self.order.pop_front()
                && self.map.remove(&old) == Some(After::NewGroup)
            {
                self.new_groups -= 1;
            }
        }
    }
    fn remove(&mut self, serial: &str) {
        if let Some(a) = self.map.remove(serial) {
            self.new_groups -= usize::from(a == After::NewGroup);
            self.order.retain(|s| s != serial);
        }
    }
    /// The last `n` leading records closed alone whose call's records have not come
    /// (oldest first, comma-separated).
    fn leads(&self, n: usize) -> String {
        let want = n.min(self.new_groups);
        if want == 0 {
            return String::new();
        }
        let mut v: Vec<&str> = Vec::with_capacity(want);
        for s in self.order.iter().rev() {
            if self.get(s) == Some(After::NewGroup) {
                v.push(s);
                if v.len() == want {
                    break;
                }
            }
        }
        v.reverse();
        v.join(",")
    }
}

/// The assembling line consumer (kind `audit_exec`).
///
/// How a group closes (`completion`):
///
/// * `proctitle`: a group with a `SYSCALL` whose `PROCTITLE` has been read. The
///   kernel writes `PROCTITLE` as the last record of every system call event, and
///   the audit daemon writes no `EOE` to its log, so this is the normal end. The
///   group is closed by the next record of another serial (or at the end of the
///   read), so that an `EOE` written right after it still joins it. It is complete
///   when what it declares is there: as many `PATH` records as the `SYSCALL`'s
///   `items=` and every argument `argc=` announces (split ones in full); otherwise
///   it is closed incomplete all the same (the kernel writes nothing after it).
/// * `eoe`: a feed that does carry `EOE` (the kernel's own stream) closes the group
///   with it, complete on the same terms. An `EOE` read after its group was closed
///   by `PROCTITLE` is taken in silently, never a late component.
/// * `single`: a record written alone ([`is_single`]), at once; and a leading
///   record ([`is_lead`]: `LOGIN`, `BPF`, `CONFIG_CHANGE`, `NETFILTER_CFG`, `AVC`,
///   `ANOM_PROMISCUOUS`, `MAC_*`, `SECCOMP`, `TIME_*`, ...) still alone. The kernel writes the
///   leading record and then, within microseconds and under the same serial, the
///   call's `SYSCALL`. So it is taken as alone when a record of another serial at
///   least [`LEAD_WAIT_MS`] newer by the log's own clock has been read, or when a
///   read that reached the end of the file ends (and no earlier group is still
///   open), or by the timeout. A wrong guess (its `SYSCALL` came later still)
///   gives two whole events and never a late component: the leading record as
///   `single`, and the call's records as a group of their own marked
///   `after_lone_record`, which is never counted.
/// * `orphan_proctitle`: a `PROCTITLE` with no `SYSCALL` before it (the first file
///   read begins in the middle of a group, or a rotation could not be followed): one
///   explicit incomplete event. A group cut by a followed rotation is not one: its
///   records join it from the new file.
/// * `timeout`: a group without its `PROCTITLE` (the kernel can be told not to
///   write it, a file can be cut): closed incomplete when a record at least
///   [`TIMEOUT_MS`] newer than the group by the log's own clock has been read, or,
///   once a read has reached the end of the file, when [`TIMEOUT_MS`] of receipt
///   time has passed. Many lines read in a short time never close a group by
///   themselves (only the bounds below do).
/// * `rotation_interrupted`: a record of an open group in a new file after a
///   rotation that was a gap (not followed).
/// * `boot_ended`: a group still open from the boot before, once the first record of
///   this boot has been read (a source with `boot_id = "auto"`, see
///   [`AuditExecConsumer::load_auto`]): incomplete, under the old boot's label.
/// * `capacity`, `component_limit`, `orphan_eoe`,
///   `late_component`: the bounds and edge cases, as before.
pub struct AuditExecConsumer {
    argv_mode: ArgvMode,
    route: Route,
    id: String,
    boot: String,
    groups: BTreeMap<String, Group>,
    closed: Closed,
    cached: usize,
    first_seen: BTreeMap<String, (i64, bool)>,
    taint_new: bool,
    emitted: usize,
    epoch: Option<i64>,
    incomplete: u64,
    evicted: u64,
    now_ms: i64,
    /// `coalesce_seconds`: repeated record groups are counted, not sent (off: `None`).
    coalesce: Option<crate::audit_coalesce::Coalescer>,
    box_exec: Option<BoxExecBatch>,
    /// Where the last committed collection stopped reading (`epoch`, offset), and
    /// the serials it left open: every other group that starts before that point
    /// was closed then, so reading it again sends nothing (see the module comment).
    read_through: Option<(i64, u64)>,
    held_open: BTreeSet<String>,
    /// Where this collection stopped reading, saved by [`LineConsumer::checkpoint`].
    read_end: Option<(i64, u64)>,
    /// Groups read again behind a held cursor and not sent again (this collection).
    reread: u64,
    /// The group whose `PROCTITLE` was the last record read for it (at most one).
    pending: Option<String>,
    /// Open groups by the audit time of their first record.
    by_time: BTreeSet<(i64, String)>,
    /// Open groups that are a leading record alone, by audit time.
    leads: BTreeSet<(i64, String)>,
    /// The newest audit time read so far in this read.
    log_now: Option<i64>,
    /// Groups closed in this collection, by how (sent or counted, not read again).
    closed_by: BTreeMap<&'static str, u64>,
    /// `EOE` records taken in after their group was closed by `PROCTITLE`.
    absorbed: u64,
    /// The `leads` the last committed collection saved.
    saved_leads: String,
    /// The lowest epoch the current one continues without a gap (a followed
    /// rotation, [`LineConsumer::rotated`]): groups of these epochs stay open.
    linked: Option<i64>,
    /// Groups closed in this collection with records from both sides of a rotation.
    carried: u64,
    /// The tables exist (created by [`Self::load`]).
    tables: bool,
    /// Where the last committed poll stopped, when this consumer read it (it can
    /// then be kept in memory and read on from there, see [`Self::begin`]).
    resume: Option<crate::tail::Resume>,
    /// What it was built with: `(argv mode, detect, coalesce seconds)`.
    built: (ArgvMode, bool, u32),
    /// The current collection committed what this consumer read.
    committed_now: bool,
    /// The label it was asked for: the configured one, or the kernel's boot id.
    built_boot: String,
    /// `boot_id = "auto"`: the label the state is in is saved with it.
    follow_boot: bool,
    /// The kernel's boot id and its boot time (ms), while the state read is still in
    /// an earlier boot: the label changes at the first record of this boot.
    next_boot: Option<(String, i64)>,
    /// Secret-path read watches (`[sources.secret_watch]`): groups carrying its key are
    /// decided by it instead of being sent as assembled commands.
    secret: Option<crate::secret_watch::SecretWatch>,
    /// Honeyfiles (`[canary]`): groups carrying its key that name one are decided by it.
    canary: Option<crate::canary::AuditCanary>,
    /// The label of the groups still open from the boot before the change.
    old_label: Option<String>,
    /// The boot changed in this collection (counted at the checkpoint).
    crossed: bool,
}

/// How long a leading record alone waits for its call's `SYSCALL`, by the log's
/// own clock (the kernel writes the two microseconds apart; consecutive groups
/// were seen out of time order by at most 0.09 s).
pub const LEAD_WAIT_MS: i64 = 500;

impl AuditExecConsumer {
    pub fn new(id: &str, boot: &str) -> Result<Self, AgentError> {
        spud_proto::types::text::label(id, 48)?;
        spud_proto::types::text::label(boot, 64)?;
        Ok(Self {
            argv_mode: ArgvMode::Strict,
            route: Route::RetainOnly,
            id: id.to_owned(),
            boot: boot.to_owned(),
            groups: BTreeMap::new(),
            closed: Closed::default(),
            cached: 0,
            first_seen: BTreeMap::new(),
            taint_new: false,
            emitted: 0,
            epoch: None,
            incomplete: 0,
            evicted: 0,
            now_ms: 0,
            coalesce: None,
            box_exec: None,
            read_through: None,
            held_open: BTreeSet::new(),
            read_end: None,
            reread: 0,
            pending: None,
            by_time: BTreeSet::new(),
            leads: BTreeSet::new(),
            log_now: None,
            closed_by: BTreeMap::new(),
            absorbed: 0,
            saved_leads: String::new(),
            linked: None,
            carried: 0,
            tables: false,
            resume: None,
            built: (ArgvMode::Strict, false, 0),
            committed_now: false,
            built_boot: boot.to_owned(),
            follow_boot: false,
            next_boot: None,
            old_label: None,
            crossed: false,
            secret: None,
            canary: None,
        })
    }

    /// Decide record groups carrying the canary key and naming a honeyfile of `cfg` (none, or
    /// not switched on: as before).
    pub fn with_canary(mut self, cfg: Option<&crate::canary::CanaryConfig>, now: i64) -> Self {
        self.canary = crate::canary::AuditCanary::new(cfg);
        if let Some(c) = self.canary.as_mut() {
            c.refresh(now);
        }
        self
    }

    /// The group carries the canary key: what it says, for [`crate::canary`].
    fn canary_group(&self, g: &Group) -> Option<crate::canary::AuditGroup> {
        let key = self.canary.as_ref()?.key();
        let s = g.syscall.as_ref()?;
        if !s.keys.iter().any(|k| k == key) {
            return None;
        }
        let at = g.audit_ms.unwrap_or_default();
        Some(crate::canary::AuditGroup {
            occurrence: format!("{}:{}.{:03}:{}", self.label_of(g), at.div_euclid(1000), at.rem_euclid(1000), g.serial),
            audit_ms: g.audit_ms,
            paths: g
                .paths
                .iter()
                .filter_map(|p| {
                    p.name.as_ref().map(|n| crate::canary::AuditPath {
                        name: n.0.clone(),
                        dev: p.dev.clone(),
                        inode: p.inode,
                        deleted: p.nametype.as_deref() == Some("DELETE"),
                    })
                })
                .collect(),
            cwd: g.cwd.as_ref().map(|c| c.0.clone()),
            actor: crate::canary::Actor {
                exe: s.exe.as_ref().map(|e| e.0.clone()),
                comm: s.comm.as_ref().map(|c| c.0.clone()),
                ids: s.ids.clone(),
            },
            arch: s.arch.clone(),
            syscall: s.syscall,
            success: s.success,
        })
    }

    /// Decide record groups carrying the secret-watch key with `cfg` (none: as before).
    /// Its cumulative counts are read from the state.
    pub fn with_secret_watch(
        mut self,
        db: &Connection,
        cfg: Option<&crate::secret_watch::SecretWatchConfig>,
    ) -> Result<Self, AgentError> {
        self.secret = match cfg {
            Some(c) => {
                let mut w = crate::secret_watch::SecretWatch::load(db, &self.id, c.clone())?;
                w.refresh(self.now_ms);
                Some(w)
            }
            None => None,
        };
        Ok(self)
    }

    /// Whether the kept consumer's secret watch is the one configured now.
    pub fn secret_matches(&self, cfg: Option<&crate::secret_watch::SecretWatchConfig>) -> bool {
        match (&self.secret, cfg) {
            (None, None) => true,
            (Some(w), Some(c)) => w.same(&self.id, c),
            _ => false,
        }
    }

    /// The secret watch (tests).
    pub fn secret_watch_mut(&mut self) -> Option<&mut crate::secret_watch::SecretWatch> {
        self.secret.as_mut()
    }

    /// The group carries the secret-watch key: what it says, for [`crate::secret_watch`].
    fn secret_touch(&self, g: &Group) -> Option<crate::secret_watch::Touch> {
        let key = self.secret.as_ref()?.key();
        let s = g.syscall.as_ref()?;
        if !s.keys.iter().any(|k| k == key) {
            return None;
        }
        Some(crate::secret_watch::Touch {
            audit_time: g.audit_ms.map(|t| format!("{}.{:03}", t.div_euclid(1000), t.rem_euclid(1000))).unwrap_or_default(),
            serial: g.serial.clone(),
            paths: g
                .paths
                .iter()
                .filter_map(|p| p.name.as_ref().map(|n| (n.0.clone(), p.dev.clone(), p.inode)))
                .collect(),
            cwd: g.cwd.as_ref().map(|c| c.0.clone()),
            exe: s.exe.as_ref().map(|e| e.0.clone()),
            comm: s.comm.as_ref().map(|c| c.0.clone()),
            ids: s.ids.clone(),
            arch: s.arch.clone(),
            syscall: s.syscall,
            success: s.success,
            exit: s.exit,
            tty: s.tty.clone(),
        })
    }

    /// Count repeated record groups instead of sending them (`coalesce_seconds`,
    /// 60 to 3600; see [`crate::audit_coalesce`]). 0, the default, changes nothing,
    /// except that windows left from when the option was on are still summarized.
    /// `now` is the collection time the consumer will be used at.
    pub fn with_coalesce(self, db: &Connection, seconds: u32, now: i64) -> Result<Self, AgentError> {
        self.with_coalesce_kept(db, seconds, now, None)
    }

    /// [`Self::with_coalesce`], reusing the table `kept` from the collection before
    /// when it is still the committed one (see [`Self::take_coalescer`]): only the
    /// rows due a summary now are read from the state file.
    pub fn with_coalesce_kept(
        mut self,
        db: &Connection,
        seconds: u32,
        now: i64,
        kept: Option<crate::audit_coalesce::Coalescer>,
    ) -> Result<Self, AgentError> {
        self.set_coalesce(db, seconds, now, kept)?;
        Ok(self)
    }

    fn set_coalesce(
        &mut self,
        db: &Connection,
        seconds: u32,
        now: i64,
        kept: Option<crate::audit_coalesce::Coalescer>,
    ) -> Result<(), AgentError> {
        self.built.2 = seconds;
        self.coalesce = None;
        if let Some(mut c) = kept.filter(|c| c.reusable(&self.id, &self.boot, seconds)) {
            c.begin(db, now)?;
            self.coalesce = Some(c);
        } else if seconds > 0 || crate::audit_coalesce::has_rows(db, &self.id)? {
            self.coalesce = Some(crate::audit_coalesce::Coalescer::load(db, &self.id, &self.boot, seconds, now)?);
        }
        Ok(())
    }

    /// Whether the current collection committed what this consumer read (it may then
    /// be kept for the next one).
    pub fn just_committed(&self) -> bool {
        self.committed_now
    }

    pub(crate) fn stage_box_exec(&mut self, turn: &BoxExecBatch) {
        self.box_exec = Some(BoxExecBatch { remaining: turn.remaining, ..BoxExecBatch::default() });
    }

    pub(crate) fn take_box_exec(&mut self, turn: &mut BoxExecBatch) {
        // The caller has a successful poll result. A checkpoint can commit
        // without a reusable window when an open group holds an older file.
        if let Some(mut poll) = self.box_exec.take().filter(|batch| batch.checkpointed) {
            turn.remaining = poll.remaining;
            turn.starts.append(&mut poll.starts);
            turn.dropped = turn.dropped.saturating_add(poll.dropped);
        }
    }

    /// Whether this consumer, kept in memory since the collection before, can serve
    /// the source as configured now: built the same way, and that collection
    /// committed what it read ([`LineConsumer::committed`]).
    pub fn reusable(&self, id: &str, boot: &str, mode: ArgvMode, detect: bool, seconds: u32) -> bool {
        self.resume.is_some() && self.id == id && self.built_boot == boot && self.built == (mode, detect, seconds)
    }

    /// [`Self::load`] for a source that learns its boot from the kernel
    /// (`boot_id = "auto"`): `kernel` is this boot's id, `boot_ms` the time it started
    /// (milliseconds since the epoch).
    ///
    /// The state carries the label it was saved in (`endpoint_audit_exec_boot`). When
    /// that is this boot, or there is none (a new source), the label is `kernel`. When
    /// it is an earlier boot (the host restarted), the file still holds that boot's
    /// last records after the saved position: they are read under the old label, and
    /// the label changes at the first record of this boot, which is the audit daemon's
    /// `DAEMON_START` or the first record stamped at or after `boot_ms`, whichever comes
    /// first. At that point the groups still open (from the old boot: their records
    /// can never come now) are kept apart: they take no record read after it, and each
    /// closes with its own old label, as `boot_ended` (incomplete) when a record of the
    /// same serial arrives or at the end of the read, or as it would anyway (a leading
    /// record alone, a group whose `PROCTITLE` was read); the late-component memory and
    /// the log clock start afresh. The saved position and the window read again behave
    /// as for any collection, so nothing read is lost or sent twice. The label saved
    /// stays the old one while any old group is open (a restart then reads the same
    /// window again and finds the change at the same record), and is `kernel` after.
    pub fn load_auto(db: &Connection, id: &str, kernel: &str, boot_ms: i64) -> Result<Self, AgentError> {
        spud_proto::types::text::label(kernel, 64)?;
        db.execute_batch(BOOT_SCHEMA)?;
        let saved: Option<String> = db
            .query_row("SELECT substr(boot,1,65) FROM endpoint_audit_exec_boot WHERE source=?1", [id], |r| r.get(0))
            .optional()?;
        let label = saved.unwrap_or_else(|| kernel.to_owned());
        let mut c = Self::load(db, id, &label)?;
        c.built_boot = kernel.to_owned();
        c.follow_boot = true;
        if label != kernel {
            c.next_boot = Some((kernel.to_owned(), boot_ms));
        }
        Ok(c)
    }

    /// The first record of the new boot was read (see [`Self::load_auto`]).
    fn cross_boot(&mut self) {
        let Some((kernel, _)) = self.next_boot.take() else { return };
        let old = std::mem::replace(&mut self.boot, kernel);
        if !self.groups.is_empty() {
            self.old_label = Some(old);
        }
        for g in self.groups.values_mut() {
            g.old_boot = true;
        }
        self.closed = Closed::default();
        self.log_now = None;
        self.crossed = true;
    }

    /// The label a group's event carries.
    fn label_of(&self, g: &Group) -> &str {
        match (&self.old_label, g.old_boot) {
            (Some(old), true) => old,
            _ => &self.boot,
        }
    }

    /// Start a collection with this consumer kept in memory since the one before
    /// (which committed). Its open groups, the serials it closed last and where it
    /// stopped reading are what it was; the tail reads on from there, so nothing is
    /// read twice. If the file, the cursor or the bytes are not what it read, the
    /// tail refuses ([`crate::tail::RESUME_REFUSED`]) and a consumer loaded from the
    /// state is used instead: the state holds exactly what a restart would read.
    pub fn begin(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        self.committed_now = false;
        self.emitted = 0;
        self.taint_new = false;
        self.now_ms = now;
        if let Some(w) = self.secret.as_mut() {
            w.refresh(now);
        }
        if let Some(c) = self.canary.as_mut() {
            c.refresh(now);
        }
        let kept = self.coalesce.take().filter(crate::audit_coalesce::Coalescer::saved);
        self.set_coalesce(db, self.built.2, now, kept)
    }

    /// The coalescing table, when this collection committed it (the cursor's
    /// transaction wrote it): it is then exactly what the state file holds and can
    /// be kept in memory for the next collection. `None` otherwise (nothing to keep,
    /// or not committed: the next collection reads the table again).
    pub fn take_coalescer(&mut self) -> Option<crate::audit_coalesce::Coalescer> {
        self.coalesce.take().filter(crate::audit_coalesce::Coalescer::saved)
    }

    /// Summaries of ended windows, once per collection, before anything is read.
    fn flush_coalesced(&mut self, now: i64, out: &mut Vec<AgentEvent>) -> Result<(), AgentError> {
        if let Some(c) = self.coalesce.as_mut() {
            let events = c.flush(now)?;
            self.emitted = self.emitted.saturating_add(events.len());
            out.extend(events);
        }
        Ok(())
    }

    pub fn with_argv_mode(mut self, mode: ArgvMode) -> Self {
        self.argv_mode = mode;
        self.built.0 = mode;
        self
    }

    /// Mark assembled records alert-eligible (the source's `detect`). Without
    /// it every record is retain-only, as before.
    pub fn with_detect(mut self, detect: bool) -> Self {
        self.route = if detect { Route::Alert } else { Route::RetainOnly };
        self.built.1 = detect;
        self
    }

    /// Load the persisted first-seen times of groups still open at the last
    /// checkpoint (so a poll that re-reads the held window keeps its timers).
    pub fn load(db: &Connection, id: &str, boot: &str) -> Result<Self, AgentError> {
        let mut c = Self::new(id, boot)?;
        db.execute_batch(OPEN_SCHEMA)?;
        let mut st = db.prepare("SELECT substr(serial,1,21),first_ms,tainted FROM endpoint_audit_exec WHERE source=?1 ORDER BY serial LIMIT 257")?;
        let rows = st.query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, bool>(2)?)))?;
        for row in rows {
            let (serial, first, tainted) = row?;
            if serial.len() > 20 || serial.parse::<u64>().is_err() || first < 0 {
                return Err(reject("audit_exec_state_invalid"));
            }
            c.first_seen.insert(serial, (first, tainted));
        }
        if c.first_seen.len() > MAX_GROUPS {
            return Err(reject("audit_exec_state_invalid"));
        }
        c.held_open = c.first_seen.keys().cloned().collect();
        db.execute_batch(READ_SCHEMA)?;
        // A table written by the version before `leads` gains the column in place.
        let has_leads: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('endpoint_audit_exec_read') WHERE name='leads')",
            [],
            |r| r.get(0),
        )?;
        if !has_leads {
            db.execute_batch("ALTER TABLE endpoint_audit_exec_read ADD COLUMN leads TEXT NOT NULL DEFAULT '';")?;
        }
        let through: Option<(i64, i64, String)> = db
            .query_row("SELECT epoch,read_end,substr(leads,1,256) FROM endpoint_audit_exec_read WHERE source=?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        if let Some((epoch, end, leads)) = through {
            c.read_through = Some((epoch, u64::try_from(end).map_err(|_| reject("audit_exec_state_invalid"))?));
            for serial in leads.split(',').filter(|s| !s.is_empty()).take(MAX_SAVED_LEADS) {
                if serial.len() > 20 || serial.parse::<u64>().is_err() {
                    return Err(reject("audit_exec_state_invalid"));
                }
                c.closed.put(serial, After::NewGroup);
            }
            c.saved_leads = leads;
        }
        c.tables = true;
        Ok(c)
    }

    /// Whether the group `(epoch, start)` of `serial` was closed by an earlier
    /// committed collection (it starts before where that one stopped reading and
    /// was not left open by it).
    fn closed_before(&self, epoch: i64, start: u64, serial: &str) -> bool {
        self.read_through.is_some_and(|through| (epoch, start) < through) && !self.held_open.contains(serial)
    }

    /// Whether a group of epoch `e` belongs to the file being read, or to one it
    /// continues after a followed rotation.
    fn continuous(&self, e: i64) -> bool {
        self.epoch == Some(e) || (self.linked.is_some_and(|l| l <= e) && self.epoch.is_some_and(|now| e <= now))
    }

    /// Cached component bytes (for tests and health).
    pub fn cached_bytes(&self) -> usize {
        self.cached
    }
    pub fn open_groups(&self) -> usize {
        self.groups.len()
    }
    pub fn evicted(&self) -> u64 {
        self.evicted
    }
    /// Whether the last committed collection left groups open (the cursor is held
    /// at the first of them, so this read starts by reading that window again).
    pub fn holding(&self) -> bool {
        !self.held_open.is_empty()
    }

    /// Remove an open group and every index entry that points at it.
    fn take_group(&mut self, serial: &str) -> Option<Group> {
        let g = self.groups.remove(serial)?;
        if let Some(t) = g.audit_ms {
            let key = (t, g.serial.clone());
            self.by_time.remove(&key);
            self.leads.remove(&key);
        }
        if self.pending.as_deref() == Some(serial) {
            self.pending = None;
        }
        self.cached = self.cached.saturating_sub(g.bytes);
        self.first_seen.remove(&g.serial);
        Some(g)
    }

    /// The group's assembly (one event of this poll, counted or sent).
    fn assembled(&mut self, g: &Group, reason: &'static str, complete: bool) -> Assembly {
        self.emitted = self.emitted.saturating_add(1);
        let (assembly, _args_complete) = assemble(g, &self.id, self.label_of(g), reason, complete);
        if !matches!(assembly.base.get("assembly_complete"), Some(Value::Bool(true))) {
            self.incomplete = self.incomplete.saturating_add(1);
        }
        assembly
    }

    /// The event at the largest size that fits; `full` is its data already rendered
    /// at full size. Its envelope time is `audit_ms`, the group's own audit time stamp
    /// (never later than this collection), or the collection time when it has none.
    fn build(&self, assembly: &Assembly, full: Option<Map>, audit_ms: Option<i64>) -> Result<AgentEvent, AgentError> {
        let mut full = full;
        for (max_args, max_paths) in [(24, 8), (12, 4), (4, 2), (0, 0)] {
            let data = full.take().unwrap_or_else(|| assembly.render(max_args, max_paths, self.argv_mode));
            match AgentEvent::build_at(Source::Audit, self.route, audit_ms, self.now_ms, data) {
                Ok(e) => return Ok(e),
                Err(e) if e.code() == "v2_too_large" => continue,
                Err(e) => return Err(e),
            }
        }
        Err(reject("audit_exec_event_size"))
    }

    fn event(&mut self, g: &Group, reason: &'static str, complete: bool) -> Result<AgentEvent, AgentError> {
        let assembly = self.assembled(g, reason, complete);
        self.build(&assembly, None, g.audit_ms)
    }

    fn close(
        &mut self,
        serial: &str,
        reason: &'static str,
        complete: bool,
        out: &mut Vec<AgentEvent>,
    ) -> Result<(), AgentError> {
        let Some(g) = self.take_group(serial) else { return Ok(()) };
        // A group of the boot before a change: its serial means nothing in this boot,
        // so nothing of this boot is ever taken as a late part of it.
        let remember = !g.old_boot;
        let after = match reason {
            "proctitle" | "orphan_proctitle" => After::Eoe,
            // The call's own records may still follow (when an audit rule covers
            // it): they then make a group of their own, not a late component.
            "single" if g.lead_alone() => After::NewGroup,
            _ => After::Late,
        };
        if remember {
            self.closed.put(serial, after);
        }
        if self.closed_before(g.epoch, g.start, &g.serial) {
            // Already sent (or counted) by the collection that first read it.
            self.reread = self.reread.saturating_add(1);
            return Ok(());
        }
        *self.closed_by.entry(reason).or_default() += 1;
        if g.last_epoch > g.epoch {
            self.carried = self.carried.saturating_add(1);
        }
        if let Some(t) = self.secret_touch(&g) {
            let label = self.label_of(&g).to_owned();
            let (route, now, audit_ms) = (self.route, self.now_ms, g.audit_ms);
            drop(g);
            if let Some(w) = self.secret.as_mut()
                && let Some(e) = w.handle(&t, &label, route, audit_ms, now)?
            {
                self.emitted = self.emitted.saturating_add(1);
                out.push(e);
            }
            return Ok(());
        }
        if let Some(c) = self.canary_group(&g)
            && let Some(decided) = self.canary.as_mut().and_then(|w| w.handle(&c, self.now_ms))
        {
            if let Some(e) = decided? {
                self.emitted = self.emitted.saturating_add(1);
                out.push(e);
            }
            return Ok(());
        }
        let complete = complete && !g.tainted;
        let at = (g.epoch, g.start);
        let audit_ms = g.audit_ms;
        let exec = g.syscall.as_ref().is_some_and(|s| is_exec_syscall(s.arch.as_deref(), s.syscall));
        // A record with a member this parser does not read is never counted.
        let opaque = g.user.as_ref().is_some_and(|u| u.unparsed);
        let assembly = self.assembled(&g, reason, complete);
        drop(g);
        // Both capture sites follow the secret-watch return.
        if self.coalesce.is_none() || opaque {
            if let Some(batch) = &mut self.box_exec
                && batch.reserve_start(exec, &assembly)
            {
                let full = assembly.render(24, 8, self.argv_mode);
                batch.starts.push(BoxExecStart::capture(&full, audit_ms, self.now_ms));
                out.push(self.build(&assembly, Some(full), audit_ms)?);
                return Ok(());
            }
            out.push(self.build(&assembly, None, audit_ms)?);
            return Ok(());
        }
        let full = assembly.render(24, 8, self.argv_mode);
        if let Some(batch) = &mut self.box_exec
            && batch.reserve_start(exec, &assembly)
        {
            batch.starts.push(BoxExecStart::capture(&full, audit_ms, self.now_ms));
        }
        let Some(set) = crate::audit_coalesce::eligible(&full, reason, exec) else {
            out.push(self.build(&assembly, Some(full), audit_ms)?);
            return Ok(());
        };
        // Only a group whose event fits at full size may be counted. When the bound
        // cannot tell, the event is built to find out (and kept).
        let (route, now) = (self.route, self.now_ms);
        let mut built = None;
        if !fits_for_sure(&full) {
            match AgentEvent::build_at(Source::Audit, route, audit_ms, now, full.clone()) {
                Ok(e) => built = Some(e),
                Err(e) if e.code() == "v2_too_large" => {
                    out.push(self.build(&assembly, None, audit_ms)?);
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        let mut make = || match built.take() {
            Some(e) => Ok(e),
            None => AgentEvent::build_at(Source::Audit, route, audit_ms, now, full.clone()),
        };
        let mut closed = Vec::new();
        let decision = match self.coalesce.as_mut() {
            Some(c) => c.decide(at, &full, set, &mut make, audit_ms, now, &mut closed)?,
            None => (crate::audit_coalesce::Decision::Send, None),
        };
        self.emitted = self.emitted.saturating_add(closed.len());
        out.extend(closed);
        match decision {
            (crate::audit_coalesce::Decision::Counted, _) => {}
            (_, Some(e)) => out.push(e),
            (_, None) => out.push(make()?),
        }
        Ok(())
    }

    /// Close a group whose `PROCTITLE` was read: `proctitle` (complete when what it
    /// declares is there), or `orphan_proctitle` when it has no `SYSCALL`.
    fn close_ended(&mut self, serial: &str, out: &mut Vec<AgentEvent>) -> Result<(), AgentError> {
        match self.groups.get(serial).map(|g| g.syscall.is_some()) {
            Some(true) => self.close(serial, "proctitle", true, out),
            Some(false) => self.close(serial, "orphan_proctitle", false, out),
            None => Ok(()),
        }
    }

    fn evict_oldest(&mut self, out: &mut Vec<AgentEvent>) -> Result<(), AgentError> {
        let oldest = self.groups.values().min_by_key(|g| (g.first_ms, g.start)).map(|g| g.serial.clone());
        if let Some(serial) = oldest {
            self.end_group(&serial, "capacity", out)?;
        }
        Ok(())
    }

    /// Close a group that is not ending by its own records (`reason`: `capacity`,
    /// `timeout`, `rotation_interrupted`): incomplete, except a leading record
    /// alone, which is a whole event by itself, and a group whose `PROCTITLE` was
    /// read, which has ended.
    fn end_group(&mut self, serial: &str, reason: &'static str, out: &mut Vec<AgentEvent>) -> Result<(), AgentError> {
        let Some(g) = self.groups.get(serial) else { return Ok(()) };
        if g.lead_alone() {
            return self.close(serial, "single", true, out);
        }
        if g.ended {
            return self.close_ended(serial, out);
        }
        if reason == "capacity" {
            self.evicted = self.evicted.saturating_add(1);
        }
        // A group of the boot before a change can never get its records now.
        let reason = if g.old_boot && reason != "capacity" { "boot_ended" } else { reason };
        self.close(serial, reason, false, out)
    }

    /// Groups due by the log's own clock: a group [`TIMEOUT_MS`] older than the
    /// newest record read times out; a leading record alone [`LEAD_WAIT_MS`] older
    /// (and not of the record being read) is taken as written alone. At most as
    /// many as this read's event budget allows; the rest wait for the next line.
    fn expire_by_log_time(&mut self, current: &str, out: &mut Vec<AgentEvent>) -> Result<(), AgentError> {
        let Some(now) = self.log_now else { return Ok(()) };
        let limit = MAX_TURN_EVENTS.saturating_sub(FINISH_RESERVE);
        while self.emitted < limit {
            let due = self.by_time.first().filter(|(t, _)| t.saturating_add(TIMEOUT_MS) <= now).map(|(_, s)| s.clone());
            let Some(serial) = due else { break };
            self.end_group(&serial, "timeout", out)?;
        }
        while self.emitted < limit {
            let due = self
                .leads
                .iter()
                .take_while(|(t, _)| t.saturating_add(LEAD_WAIT_MS) <= now)
                .find(|(_, s)| s != current)
                .map(|(_, s)| s.clone());
            let Some(serial) = due else { break };
            self.close(&serial, "single", true, out)?;
        }
        Ok(())
    }

    fn late(
        &mut self,
        kind: &str,
        serial: &str,
        audit_ms: Option<i64>,
        ctx: &LineContext<'_>,
    ) -> Result<Option<AgentEvent>, AgentError> {
        if self.closed_before(ctx.epoch, ctx.start_offset, serial) {
            self.reread = self.reread.saturating_add(1);
            return Ok(None);
        }
        let mut g = Group::new(serial, ctx.epoch, ctx.now_ms, ctx.start_offset, true);
        g.audit_ms = audit_ms;
        g.records = 1;
        g.take_origin(ctx);
        g.kinds.insert(kind.to_owned());
        *self.closed_by.entry("late_component").or_default() += 1;
        Ok(Some(self.event(&g, "late_component", false)?))
    }
}

impl LineConsumer for AuditExecConsumer {
    fn ready_for_line(&self) -> bool {
        self.emitted + 2 <= MAX_TURN_EVENTS.saturating_sub(FINISH_RESERVE)
    }

    fn wants_line_digest(&self) -> bool {
        false
    }

    /// The audit daemon rotates its log while groups are open: their remaining
    /// records begin the new file and join them (see the module comment).
    fn follows_rotation(&self) -> bool {
        true
    }

    fn rotated(&mut self, from: i64, to: i64) {
        if self.epoch.is_none_or(|e| e == from) {
            self.linked = Some(self.linked.unwrap_or(from));
        } else {
            self.linked = None;
        }
        self.epoch = Some(to);
    }

    /// Where the last committed collection stopped reading can be in the file after
    /// the cursor's (an open group holds the cursor in the rotated file).
    fn read_epoch(&self) -> Option<i64> {
        self.read_through.map(|(epoch, _)| epoch)
    }

    /// The saved read-through point: an oversized line before it was already reported.
    fn read_through(&self) -> Option<(i64, u64)> {
        self.read_through
    }

    fn resume_at(&self) -> Option<crate::tail::Resume> {
        self.resume.clone()
    }

    fn keeps_window(&self) -> bool {
        true
    }

    /// The collection committed: what it saved is now what a consumer loaded from
    /// the state would start from, so this one may be kept and read on.
    fn committed(&mut self, at: crate::tail::Resume) {
        self.read_through = self.read_end.or(self.read_through);
        self.held_open = self.groups.keys().cloned().collect();
        self.saved_leads = self.closed.leads(MAX_SAVED_LEADS);
        self.resume = Some(at);
        self.committed_now = true;
    }

    fn consume(&mut self, ctx: &LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
        let enc = |_| Rejected::new("event_encoding");
        self.now_ms = ctx.now_ms;
        if self.epoch != Some(ctx.epoch) {
            // A new epoch not announced as a followed rotation: a gap.
            self.linked = None;
        }
        self.epoch = Some(ctx.epoch);
        let text = std::str::from_utf8(line).map_err(|_| Rejected::new("audit_encoding"))?;
        if line.len() > 65536 {
            return Err(Rejected::new("audit_line_limit"));
        }
        let (kind, time, serial, rest) = parse_header(text)?;
        let audit_ms = audit_time_ms(time);
        if self
            .next_boot
            .as_ref()
            .is_some_and(|(_, boot_ms)| kind == "DAEMON_START" || audit_ms.is_some_and(|t| t >= *boot_ms))
        {
            self.cross_boot();
        }
        let mut out = Vec::new();
        self.flush_coalesced(ctx.now_ms, &mut out).map_err(enc)?;
        // A group whose PROCTITLE was read has ended once another serial's record comes.
        if let Some(p) = self.pending.clone()
            && p != serial
        {
            self.close_ended(&p, &mut out).map_err(enc)?;
        }
        if let Some(t) = audit_ms {
            self.log_now = Some(self.log_now.map_or(t, |n| n.max(t)));
        }
        self.expire_by_log_time(serial, &mut out).map_err(enc)?;
        // A group from another gap epoch (rotation/copytruncate) or a clock-reversed
        // or expired group is closed before this record is applied.
        let stale = self.groups.get(serial).and_then(|g| {
            if g.old_boot {
                Some("boot_ended")
            } else if !self.continuous(g.epoch) {
                Some("rotation_interrupted")
            } else if ctx.now_ms < g.first_ms
                || g.audit_ms.zip(self.log_now).is_some_and(|(t, n)| t.saturating_add(TIMEOUT_MS) <= n)
            {
                Some("timeout")
            } else {
                None
            }
        });
        if let Some(reason) = stale {
            self.end_group(serial, reason, &mut out).map_err(enc)?;
        }
        let mut after_lead = false;
        if !self.groups.contains_key(serial) {
            match self.closed.get(serial) {
                Some(After::Eoe) if kind == "EOE" => {
                    // The EOE of a group already closed by its PROCTITLE.
                    self.closed.put(serial, After::Late);
                    self.absorbed = self.absorbed.saturating_add(1);
                    return Ok(out);
                }
                Some(After::NewGroup) => {
                    self.closed.remove(serial);
                    after_lead = true;
                }
                Some(_) => {
                    out.extend(self.late(kind, serial, audit_ms, ctx).map_err(enc)?);
                    return Ok(out);
                }
                None => {}
            }
        }
        if !self.groups.contains_key(serial) {
            while self.groups.len() >= MAX_GROUPS || self.cached >= MAX_CACHE_BYTES {
                if self.groups.is_empty() {
                    break;
                }
                self.evict_oldest(&mut out).map_err(enc)?;
            }
            let (first, tainted) = self.first_seen.get(serial).copied().unwrap_or((ctx.now_ms, false));
            let mut g = Group::new(serial, ctx.epoch, first, ctx.start_offset, tainted || self.taint_new);
            g.audit_ms = audit_ms;
            g.after_lead = after_lead;
            if let Some(t) = audit_ms {
                self.by_time.insert((t, serial.to_owned()));
            }
            self.cached = self.cached.saturating_add(g.bytes);
            self.first_seen.insert(serial.to_owned(), (first, g.tainted));
            self.groups.insert(serial.to_owned(), g);
        }
        if kind == "EOE" {
            let has = self.groups.get(serial).is_some_and(|g| g.records > 0);
            let reason = if has { "eoe" } else { "orphan_eoe" };
            if let Some(g) = self.groups.get_mut(serial) {
                g.records += 1;
                g.take_origin(ctx);
                g.kinds.insert("EOE".into());
            }
            let ok = has && self.groups.get(serial).is_some_and(Group::primary);
            self.close(serial, reason, ok, &mut out).map_err(enc)?;
            return Ok(out);
        }
        let mut errors = 0u32;
        let (comp, size, bad) = parse_component(kind, rest, &mut errors);
        let mut over_limit = false;
        let mut lead = None;
        if let Some(g) = self.groups.get_mut(serial) {
            g.records += 1;
            g.take_origin(ctx);
            g.last_epoch = g.last_epoch.max(ctx.epoch);
            g.kinds.insert(kind.chars().take(32).collect());
            g.decode_errors = g.decode_errors.saturating_add(errors);
            g.tainted |= bad;
            g.bytes = g.bytes.saturating_add(size);
            self.cached = self.cached.saturating_add(size);
            match comp {
                Comp::Syscall(r) => g.syscall = Some(*r),
                Comp::Execve(r) => match &mut g.execve {
                    None => g.execve = Some(*r),
                    Some(acc) => merge_execve(acc, *r),
                },
                Comp::Path(r) => {
                    g.path_count = g.path_count.saturating_add(1);
                    if g.paths.len() < 16 {
                        g.paths.push(*r);
                    }
                }
                Comp::Cwd(s) => g.cwd = Some(s),
                Comp::Proctitle(s) => {
                    g.proctitle = Some(s);
                    g.ended = true;
                }
                Comp::User(r) => g.user = Some(*r),
                Comp::Promisc(r) => g.promisc = Some(*r),
                Comp::Bpf(op) => g.bpf = Some(op),
                Comp::Fcaps(r) => g.fcaps = Some(*r),
                Comp::Sockaddr(r) => {
                    if g.sockaddr.is_none() {
                        g.sockaddr = Some(*r);
                    }
                }
                Comp::Other => {}
            }
            over_limit = g.records >= MAX_COMPONENTS || g.bytes >= MAX_GROUP_BYTES;
            lead = g.audit_ms.map(|t| ((t, g.serial.clone()), g.lead_alone()));
        }
        match lead {
            Some((key, true)) => {
                self.leads.insert(key);
            }
            Some((key, false)) => {
                self.leads.remove(&key);
            }
            None => {}
        }
        if is_single(kind) {
            let ok = self.groups.get(serial).is_some_and(|g| g.records == 1);
            self.close(serial, "single", ok, &mut out).map_err(enc)?;
        } else if over_limit {
            self.close(serial, "component_limit", false, &mut out).map_err(enc)?;
        } else if kind == "PROCTITLE" {
            self.pending = Some(serial.to_owned());
        }
        while self.cached > MAX_CACHE_BYTES && !self.groups.is_empty() {
            self.evict_oldest(&mut out).map_err(enc)?;
        }
        Ok(out)
    }

    fn rejected(&mut self) {
        // A line that could not be parsed may have been a component of any open
        // group (or of one that starts later in this window).
        self.taint_new = true;
        for g in self.groups.values_mut() {
            g.tainted = true;
        }
        for (_, t) in self.first_seen.values_mut() {
            *t = true;
        }
    }

    /// End of a read: summaries due; the group whose `PROCTITLE` was read last;
    /// groups past their timeout (or from an earlier file) closed incomplete; and
    /// every leading record still alone closed as a whole event; then the cursor
    /// held at the earliest group left open.
    ///
    /// A read that stopped on its budget (more lines are waiting) closes nothing
    /// by receipt time and leaves the last group and leading records open: the
    /// lines that would close them are read next, from the held cursor. Unless it
    /// got no further than the read before it (the held window is longer than one
    /// read): then nothing newer can be read until something closes, and receipt
    /// time applies as at the end of the file.
    fn finish(&mut self, ctx: &FinishContext) -> Result<Finish, AgentError> {
        self.now_ms = ctx.now_ms;
        let mut events = Vec::new();
        self.flush_coalesced(ctx.now_ms, &mut events)?;
        let stuck = self.epoch.zip(self.read_through).is_some_and(|(e, through)| (e, ctx.read_end) <= through);
        let caught_up = !ctx.budget_exhausted || stuck;
        if caught_up && let Some(p) = self.pending.clone() {
            self.close_ended(&p, &mut events)?;
        }
        let budget = MAX_TURN_EVENTS.saturating_sub(self.emitted);
        let keys: Vec<(String, &'static str)> = self
            .groups
            .values()
            .filter(|g| {
                !g.lead_alone()
                    && (g.old_boot
                        || !self.continuous(g.epoch)
                        || ctx.now_ms < g.first_ms
                        || (caught_up && ctx.now_ms - g.first_ms >= TIMEOUT_MS))
            })
            .take(budget)
            .map(|g| (g.serial.clone(), if g.old_boot { "boot_ended" } else { "timeout" }))
            .collect();
        for (k, reason) in keys {
            self.end_group(&k, reason, &mut events)?;
        }
        // A leading record still alone when a read that reached the end of the file
        // ends is a whole event (the kernel writes its call's records microseconds
        // later, so they are in the same read unless it ended between them). One
        // behind a group still open stays open: it is read again with what follows.
        let earliest_other = self.groups.values().filter(|g| !g.lead_alone()).map(|g| (g.epoch, g.start)).min();
        let budget = MAX_TURN_EVENTS.saturating_sub(self.emitted);
        let leads: Vec<String> = self
            .groups
            .values()
            .filter(|g| {
                g.lead_alone()
                    && (g.old_boot
                        || !self.continuous(g.epoch)
                        || ctx.now_ms < g.first_ms
                        || ctx.now_ms - g.first_ms >= TIMEOUT_MS
                        || (caught_up && earliest_other.is_none_or(|o| (g.epoch, g.start) < o)))
            })
            .take(budget)
            .map(|g| g.serial.clone())
            .collect();
        for k in leads {
            self.close(&k, "single", true, &mut events)?;
        }
        // Hold the cursor at the earliest record of any still-open group (in the
        // rotated file, when one was carried across a rotation).
        let hold = self.groups.values().map(|g| (g.epoch, g.start)).min();
        if self.emitted < MAX_TURN_EVENTS {
            let boot = self.boot.clone();
            if let Some(e) = self.secret.as_mut().map(|w| w.summary(&boot, ctx.now_ms)).transpose()?.flatten() {
                self.emitted = self.emitted.saturating_add(1);
                events.push(e);
            }
        }
        if let Some(epoch) = self.epoch {
            self.read_end = Some((epoch, ctx.read_end));
        }
        if let (Some(c), Some(epoch)) = (self.coalesce.as_mut(), self.epoch) {
            let (e, at) = hold.unwrap_or((epoch, ctx.read_end));
            c.set_commit(e, at);
        }
        Ok(Finish { events, hold_offset: hold.map(|h| h.1), hold_epoch: hold.map(|h| h.0) })
    }

    fn checkpoint(&mut self, db: &Connection) -> Result<(), AgentError> {
        if !self.tables {
            db.execute_batch(OPEN_SCHEMA)?;
            db.execute_batch(READ_SCHEMA)?;
            self.tables = true;
        }
        if !self.groups.is_empty() || !self.held_open.is_empty() {
            db.prepare_cached("DELETE FROM endpoint_audit_exec WHERE source=?1")?.execute([&self.id])?;
            let mut st = db.prepare_cached("INSERT INTO endpoint_audit_exec VALUES(?1,?2,?3,?4)")?;
            for g in self.groups.values() {
                st.execute(params![self.id, g.serial, g.first_ms, g.tainted])?;
            }
        }
        let leads = self.closed.leads(MAX_SAVED_LEADS);
        if let Some((epoch, end)) = self.read_end.filter(|r| Some(*r) != self.read_through || leads != self.saved_leads) {
            db.prepare_cached(
                "INSERT INTO endpoint_audit_exec_read(source,epoch,read_end,leads) VALUES(?1,?2,?3,?4) ON CONFLICT(source) DO UPDATE SET epoch=excluded.epoch,read_end=excluded.read_end,leads=excluded.leads",
            )?
            .execute(params![self.id, epoch, i64::try_from(end).unwrap_or(i64::MAX), leads])?;
        }
        if self.follow_boot {
            // The label the saved state is in: the old one while a group of the boot
            // before is still open (see `load_auto`).
            let old = self.groups.values().any(|g| g.old_boot);
            let label = match (&self.old_label, old) {
                (Some(l), true) => l.as_str(),
                _ => self.boot.as_str(),
            };
            // The table was created by `load_auto`, which every such consumer comes from.
            db.prepare_cached(
                "INSERT INTO endpoint_audit_exec_boot(source,boot) VALUES(?1,?2) ON CONFLICT(source) DO UPDATE SET boot=excluded.boot WHERE boot<>excluded.boot",
            )?
            .execute(params![self.id, label])?;
            if !old {
                self.old_label = None;
            }
        }
        crate::state::bump(db, "audit_exec_boot_changes", u64::from(std::mem::take(&mut self.crossed)))?;
        crate::state::bump(db, "audit_exec_carried_across_rotation", self.carried)?;
        self.carried = 0;
        crate::state::bump(db, "audit_exec_incomplete", self.incomplete)?;
        crate::state::bump(db, "audit_exec_evicted", self.evicted)?;
        crate::state::bump(db, "audit_exec_reread_suppressed", self.reread)?;
        crate::state::bump(db, "audit_exec_eoe_after_proctitle", self.absorbed)?;
        for (reason, n) in std::mem::take(&mut self.closed_by) {
            crate::state::bump(db, &format!("audit_exec_closed_{reason}"), n)?;
        }
        self.reread = 0;
        self.absorbed = 0;
        if self.incomplete > 0 {
            crate::state::latch(db, "audit_incomplete", self.now_ms)?;
        }
        self.incomplete = 0;
        self.evicted = 0;
        if let Some(c) = self.coalesce.as_mut() {
            c.checkpoint(db)?;
        }
        if let Some(w) = self.secret.as_mut() {
            w.checkpoint(db)?;
        }
        if let Some(c) = self.canary.as_mut() {
            c.checkpoint(db)?;
        }
        if let Some(batch) = &mut self.box_exec {
            batch.checkpointed = true;
        }
        Ok(())
    }
}

/// Projection capture, encoding, buffer and storage drops. Ordinary ring losses use the ring counters.
pub(crate) const BOX_EXEC_DROPPED: &str = "box_exec_dropped";

/// Never in the ordinary feed; leaves the sensor only inside a pull copy.
const BOX_EXEC_KIND: &str = "blackbox_exec_start";

/// Best-effort retention. A stop between checkpoint and ring write loses staged starts.
pub(crate) struct BoxExecBatch {
    remaining: usize,
    pub(crate) starts: Vec<BoxExecStart>,
    pub(crate) dropped: u64,
    checkpointed: bool,
}

impl Default for BoxExecBatch {
    fn default() -> Self {
        Self { remaining: 16, starts: Vec::new(), dropped: 0, checkpointed: false }
    }
}

impl BoxExecBatch {
    fn reserve_start(&mut self, exec: bool, assembly: &Assembly) -> bool {
        if !exec || assembly.base.get("process").and_then(|process| process.get("success")) != Some(&Value::Bool(true))
        {
            return false;
        }
        if self.remaining == 0 {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.remaining -= 1;
        true
    }
}

const START_FIELDS: [&str; 7] =
    ["collector_id", "boot_id", "serial", "epoch", "start_offset", "completion", "assembly_complete"];
const PROCESS_FIELDS: [&str; 5] = ["pid", "ppid", "uid", "euid", "auid"];

/// A fixed selection of already bounded scalars from the ordinary render.
pub(crate) struct BoxExecStart {
    audit_ms: Option<i64>,
    collected_ms: i64,
    executable: Value,
    argv_hash: Value,
    start: [Value; START_FIELDS.len()],
    process: Option<[Value; PROCESS_FIELDS.len()]>,
}

impl BoxExecStart {
    fn capture(full: &Map, audit_ms: Option<i64>, collected_ms: i64) -> Self {
        let executable = full.get("executable").and_then(|e| e.get("path").or_else(|| e.get("file")));
        let argv_hash = full.get("argv").or_else(|| full.get("proctitle_argv")).and_then(|a| a.get("redacted_sha256"));
        Self {
            audit_ms,
            collected_ms,
            executable: executable.cloned().unwrap_or(Value::Null),
            argv_hash: argv_hash.cloned().unwrap_or(Value::Null),
            start: START_FIELDS.map(|key| full.get(key).cloned().unwrap_or(Value::Null)),
            process: full.get("process").map(|p| PROCESS_FIELDS.map(|key| p.get(key).cloned().unwrap_or(Value::Null))),
        }
    }

    pub(crate) fn encode(self) -> Result<AgentEvent, AgentError> {
        let mut data = Map::from([
            ("kind".into(), Value::from(BOX_EXEC_KIND)),
            ("audit_ms".into(), self.audit_ms.map_or(Value::Null, Value::from)),
            ("collected_ms".into(), Value::from(self.collected_ms)),
            ("exe_path".into(), self.executable),
            ("argv_sha256".into(), self.argv_hash),
        ]);
        data.extend(START_FIELDS.into_iter().map(str::to_owned).zip(self.start));
        if let Some(process) = self.process {
            data.extend(PROCESS_FIELDS.into_iter().map(str::to_owned).zip(process));
        }
        let event = AgentEvent::build_at(Source::Audit, Route::RetainOnly, self.audit_ms, self.collected_ms, data)?;
        if event.encoded().len() > 1024 {
            return Err(reject("box_exec_size"));
        }
        Ok(event)
    }
}

/// `1700000000.123` (seconds and milliseconds) as milliseconds.
pub(crate) fn audit_time_ms(time: &str) -> Option<i64> {
    let (secs, frac) = time.split_once('.').unwrap_or((time, ""));
    let secs: i64 = secs.parse().ok()?;
    let ms: i64 = match frac.len() {
        0 => 0,
        n => frac.get(..n.min(3))?.parse::<i64>().ok()? * 10i64.pow(3 - n.min(3) as u32),
    };
    secs.checked_mul(1000)?.checked_add(ms)
}

fn parse_header(text: &str) -> Result<(&str, &str, &str, &str), Rejected> {
    let kind = text
        .strip_prefix("type=")
        .and_then(|s| s.split_once(' '))
        .map(|x| x.0)
        .filter(|s| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit()))
        .ok_or(Rejected::new("audit_type"))?;
    let (_, message) = text.split_once(" msg=audit(").ok_or(Rejected::new("audit_header"))?;
    let (stamp, rest) = message.split_once("):").ok_or(Rejected::new("audit_header"))?;
    let (time, serial) = stamp.split_once(':').ok_or(Rejected::new("audit_header"))?;
    if time.len() > 24
        || !time.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || serial.is_empty()
        || serial.len() > 20
        || !serial.bytes().all(|b| b.is_ascii_digit())
        || serial.parse::<u64>().is_err()
    {
        return Err(Rejected::new("audit_header"));
    }
    Ok((kind, time, serial, rest))
}

fn merge_execve(into: &mut ExecveRec, from: ExecveRec) {
    into.argc = into.argc.or(from.argc);
    into.overflow |= from.overflow;
    for (i, acc) in from.args {
        let slot = into.args.entry(i).or_default();
        // Replays of the same arg/piece are idempotent.
        if slot.whole.is_none() {
            slot.whole = acc.whole;
        }
        slot.declared = slot.declared.or(acc.declared);
        for (n, piece) in acc.pieces {
            slot.pieces.entry(n).or_insert(piece);
        }
    }
}

/// Whether the event of `data` certainly fits [`crate::event::MAX_EVENT_BYTES`]: an
/// upper bound of its encoded size (every byte of text at most 6 bytes encoded, a
/// number at most 24, plus the event's own members) is below it.
fn fits_for_sure(data: &Map) -> bool {
    fn text(s: &str) -> usize {
        s.bytes().map(|b| if (b' '..=b'~').contains(&b) { if b == b'"' || b == b'\\' { 2 } else { 1 } } else { 6 }).sum::<usize>() + 2
    }
    fn bound(v: &Value) -> usize {
        match v {
            Value::Null | Value::Bool(_) => 5,
            Value::Number(_) => 24,
            Value::String(s) => text(s),
            Value::Array(a) => 2 + a.iter().map(|x| bound(x) + 1).sum::<usize>(),
            Value::Object(m) => 2 + m.iter().map(|(k, x)| text(k) + 1 + bound(x) + 1).sum::<usize>(),
        }
    }
    let envelope = 512;
    2 + data.iter().map(|(k, x)| text(k) + 2 + bound(x)).sum::<usize>() + envelope <= crate::event::MAX_EVENT_BYTES
}

struct Assembly {
    base: Map,
    argv: Option<(Vec<Vec<u8>>, bool, bool)>,
    paths: Vec<Value>,
    user_cmd: Option<Vec<Vec<u8>>>,
    proctitle: Option<Vec<Vec<u8>>>,
}

fn flatten(acc: &ArgAcc) -> Option<(Vec<u8>, bool)> {
    if let Some(w) = &acc.whole {
        return Some((w.0.clone(), true));
    }
    if acc.pieces.is_empty() {
        return None;
    }
    let mut joined = Vec::new();
    let mut contiguous = true;
    for (expect, (n, piece)) in acc.pieces.iter().enumerate() {
        contiguous &= *n == expect;
        joined.extend_from_slice(&piece.0);
        if joined.len() > MAX_ARG_BYTES {
            joined.truncate(MAX_ARG_BYTES);
            return Some((joined, false));
        }
    }
    let complete = contiguous && acc.declared.is_none_or(|d| d == joined.len());
    Some((joined, complete))
}

/// Build the (not yet size-bounded) event content.
fn assemble(g: &Group, id: &str, boot: &str, reason: &'static str, complete: bool) -> (Assembly, bool) {
    let mut base = Map::new();
    base.insert("collector_id".into(), Value::from(id));
    base.insert("boot_id".into(), Value::from(boot));
    base.insert("serial".into(), Value::from(g.serial.as_str()));
    base.insert("epoch".into(), Value::from(g.epoch));
    base.insert("start_offset".into(), uint(g.start));
    base.insert("records".into(), Value::from(g.records));
    base.insert(
        "record_types".into(),
        Value::Array(g.kinds.iter().take(16).map(|k| Value::from(k.as_str())).collect()),
    );
    base.insert("completion".into(), Value::from(reason));
    base.insert("arguments_redacted".into(), Value::Bool(true));
    // True only for a group whose every record the tail read in root custody: a
    // root-owned audit log, not group- or world-writable, under root-owned directories
    // (`tail::Custody::Root`; `fsutil::Ancestry`). Every other source writes false.
    base.insert("native_origin_verified".into(), Value::Bool(g.origin_verified()));
    base.insert("namespace_confidence".into(), Value::from("unknown"));
    base.insert("process_start_identity".into(), Value::from("unknown"));
    base.insert("ancestry".into(), Value::from("unknown"));
    base.insert("decode_errors".into(), Value::from(g.decode_errors));

    let mut process = Map::new();
    let ids = g
        .syscall
        .as_ref()
        .map(|s| &s.ids)
        .or(g.user.as_ref().map(|u| &u.ids))
        .or(g.promisc.as_ref().map(|p| &p.ids));
    for (k, v) in ids.into_iter().flatten() {
        process.insert((*k).into(), Value::from(*v));
    }
    let mut executable = Map::new();
    let mut exec_syscall = false;
    if let Some(s) = &g.syscall {
        if let Some(c) = &s.comm {
            process.insert("comm".into(), Value::from(scrub_text(&c.0, 32)));
        }
        if let Some(v) = &s.tty {
            process.insert("tty".into(), Value::from(v.as_str()));
        }
        if let Some(v) = s.success {
            process.insert("success".into(), Value::Bool(v));
        }
        if let Some(v) = s.exit {
            process.insert("exit".into(), int(v));
        }
        if let Some(v) = s.syscall {
            process.insert("syscall".into(), Value::from(v));
        }
        if let Some(v) = &s.arch {
            process.insert("arch".into(), Value::from(v.as_str()));
        }
        if let Some(v) = &s.key {
            process.insert("key".into(), Value::from(v.as_str()));
        }
        exec_syscall = is_exec_syscall(s.arch.as_deref(), s.syscall);
        if let Some(exe) = &s.exe {
            executable.insert("path".into(), Value::from(scrub_text(&exe.0, 256)));
        }
        if let Some(c) = &s.comm {
            let base_name =
                s.exe.as_ref().map(|e| String::from_utf8_lossy(&e.0).rsplit('/').next().unwrap_or_default().to_owned());
            let comm = String::from_utf8_lossy(&c.0).into_owned();
            // `comm` is the process-chosen name truncated to 15 bytes.
            let matches = base_name.as_deref().is_some_and(|b| b.starts_with(&comm) || comm.starts_with(b));
            executable.insert("path_matches_comm".into(), Value::Bool(matches));
        }
    }
    // The executed file is the first NORMAL path item of an exec.
    let target = g.paths.iter().min_by_key(|p| p.item).filter(|_| exec_syscall || g.syscall.is_none());
    let mut paths = Vec::new();
    for p in g.paths.iter().take(16) {
        let mut m = Map::new();
        m.insert("item".into(), Value::from(p.item));
        if let Some(n) = &p.name {
            m.insert("name".into(), Value::from(scrub_text(&n.0, 160)));
        }
        if let Some(v) = &p.nametype {
            m.insert("nametype".into(), Value::from(v.as_str()));
        }
        if let Some(v) = p.inode {
            m.insert("inode".into(), uint(v));
        }
        if let Some(v) = &p.dev {
            m.insert("dev".into(), Value::from(v.as_str()));
        }
        if let Some(v) = p.mode {
            m.insert("mode".into(), Value::from(v));
        }
        if let Some(v) = p.ouid {
            m.insert("ouid".into(), Value::from(v));
        }
        if let Some(v) = p.ogid {
            m.insert("ogid".into(), Value::from(v));
        }
        paths.push(Value::Object(m));
    }
    if let Some(t) = target {
        if let Some(v) = t.inode {
            executable.insert("inode".into(), uint(v));
        }
        if let Some(v) = &t.dev {
            executable.insert("dev".into(), Value::from(v.as_str()));
        }
        if let Some(v) = t.mode {
            executable.insert("mode".into(), Value::from(v));
        }
        if let Some(v) = t.ouid {
            executable.insert("ouid".into(), Value::from(v));
        }
        if let Some(v) = t.ogid {
            executable.insert("ogid".into(), Value::from(v));
        }
        if let Some(n) = &t.name {
            executable.insert("file".into(), Value::from(scrub_text(&n.0, 160)));
        }
    }
    let confidence = match (executable.contains_key("path"), executable.contains_key("inode")) {
        (true, true) => "audit_exe_and_path_item",
        (true, false) => "audit_exe_only",
        (false, true) => "audit_path_item_only",
        _ => "unknown",
    };
    executable.insert("identity_confidence".into(), Value::from(confidence));
    executable.insert("content_hashed".into(), Value::Bool(false));
    base.insert("process".into(), Value::Object(process));
    base.insert("executable".into(), Value::Object(executable));
    if let Some(c) = g.cwd.as_ref().or(g.user.as_ref().and_then(|u| u.cwd.as_ref())) {
        base.insert("cwd".into(), Value::from(scrub_text(&c.0, 160)));
    }

    // argv from EXECVE, falling back to PROCTITLE (NUL separated, kernel-truncated).
    let mut args_complete = true;
    let mut argv = None;
    let mut split = false;
    let mut decoded = 0usize;
    if let Some(e) = &g.execve {
        let argc = e.argc;
        let mut vec = Vec::new();
        let upto = argc.unwrap_or_else(|| e.args.keys().next_back().map_or(0, |m| m + 1)).min(MAX_ARGS);
        for i in 0..upto {
            match e.args.get(&i).and_then(flatten) {
                Some((bytes, whole)) => {
                    split |= e.args.get(&i).is_some_and(|a| !a.pieces.is_empty());
                    args_complete &= whole;
                    decoded += 1;
                    vec.push(bytes);
                }
                None => {
                    args_complete = false;
                    vec.push(Vec::new());
                }
            }
        }
        args_complete &= argc.is_some() && !e.overflow && argc.is_some_and(|c| c <= MAX_ARGS);
        argv = Some((vec, split, args_complete));
        base.insert("argc".into(), argc.map_or(Value::Null, Value::from));
    } else if exec_syscall && g.syscall.as_ref().and_then(|s| s.success) != Some(false) {
        // An exec without its EXECVE record can never be a complete chain, except
        // one that failed: the kernel writes no EXECVE record for a call that never
        // got as far as loading a program, so there are no arguments to miss.
        args_complete = false;
    }
    base.insert("args_complete".into(), Value::Bool(args_complete));
    base.insert("hex_or_split_args".into(), Value::from(decoded));
    let proctitle = g
        .proctitle
        .as_ref()
        .filter(|_| g.execve.is_none())
        .map(|p| p.0.split(|b| *b == 0).filter(|a| !a.is_empty()).map(<[u8]>::to_vec).collect::<Vec<_>>());
    let user_cmd = g.user.as_ref().and_then(|u| u.cmd.as_ref()).map(|c| {
        String::from_utf8_lossy(&c.0).split_ascii_whitespace().map(|a| a.as_bytes().to_vec()).collect::<Vec<_>>()
    });
    if let Some(u) = &g.user {
        let mut m = Map::new();
        if let Some(v) = &u.op {
            m.insert("op".into(), Value::from(v.as_str()));
        }
        if let Some(v) = &u.acct {
            m.insert("acct".into(), Value::from(scrub_text(&v.0, 64)));
        }
        if let Some(v) = &u.exe {
            m.insert("exe".into(), Value::from(scrub_text(&v.0, 160)));
        }
        if let Some(v) = u.res {
            m.insert("res".into(), Value::from(v));
        }
        if let Some(v) = &u.unit {
            m.insert("unit".into(), Value::from(scrub_text(&v.0, MAX_UNIT_TEXT)));
        }
        for (k, v) in [("terminal", &u.terminal), ("addr", &u.addr), ("hostname", &u.hostname)] {
            if let Some(v) = v {
                m.insert(k.into(), Value::from(v.as_str()));
            }
        }
        base.insert("user_record".into(), Value::Object(m));
    }
    if let Some(l) = g.user.as_ref().and_then(|u| u.login.as_ref()) {
        // What the kernel's LOGIN record changed: the login id and session number,
        // before and after, its terminal and its result.
        let mut m = Map::new();
        for (k, v) in [("old_auid", l.old_auid), ("auid", l.auid), ("old_ses", l.old_ses), ("ses", l.ses)] {
            if let Some(v) = v {
                m.insert(k.into(), Value::from(v));
            }
        }
        if let Some(v) = &l.tty {
            m.insert("tty".into(), Value::from(v.as_str()));
        }
        if let Some(v) = l.res {
            m.insert("res".into(), Value::from(v));
        }
        base.insert("login_record".into(), Value::Object(m));
    }
    if let Some(p) = &g.promisc {
        // The interface name is bounded and scrubbed like the other audit text;
        // the flag values are the kernel's own numbers; the ids are the acting
        // ones the anomaly record itself carries.
        let mut m = Map::new();
        if let Some(d) = &p.dev {
            m.insert("dev".into(), Value::from(scrub_text(&d.0, 32)));
        }
        if let Some(v) = p.prom {
            m.insert("prom".into(), Value::from(v));
        }
        if let Some(v) = p.old_prom {
            m.insert("old_prom".into(), Value::from(v));
        }
        for (k, v) in &p.ids {
            m.insert((*k).into(), Value::from(*v));
        }
        base.insert("promiscuous".into(), Value::Object(m));
    }
    if let Some(op) = &g.bpf {
        let mut m = Map::new();
        if let Some(op) = op {
            m.insert("op".into(), Value::from(op.as_str()));
        }
        base.insert("bpf_record".into(), Value::Object(m));
    }
    if let Some(f) = &g.fcaps {
        // Capability masks as the kernel wrote them (hexadecimal words).
        let m: Map = f.0.iter().map(|(k, v)| ((*k).to_owned(), Value::from(v.as_str()))).collect();
        base.insert("bprm_fcaps".into(), Value::Object(m));
    }
    if let Some(sa) = &g.sockaddr {
        // The call's socket address (a SOCKADDR record): its family and, by family,
        // the address and port, or the bounded AF_UNIX path. For `bind` it is the
        // local address; for `connect`, `sendto` and `accept` the peer's.
        let mut m = Map::new();
        m.insert("addr_family".into(), Value::from(sa.family));
        if let Some(f) = sa.raw_family {
            m.insert("family".into(), Value::from(f));
        }
        if let Some(ip) = sa.ip {
            m.insert("remote_ip".into(), Value::from(ip.to_string()));
        }
        if let Some(p) = sa.port {
            m.insert("remote_port".into(), Value::from(p));
        }
        if let Some(p) = &sa.unix_path {
            m.insert("unix_path".into(), Value::from(scrub_text(&p.0, MAX_UNIX_PATH)));
        }
        base.insert("sockaddr".into(), Value::Object(m));
    }
    if g.after_lead {
        // The rest of a call whose leading record was already sent as written alone.
        base.insert("after_lone_record".into(), Value::Bool(true));
    }
    // The SYSCALL record says how many PATH records the kernel wrote for the call.
    let declared_paths = g.syscall.as_ref().and_then(|s| s.items);
    let paths_ok = declared_paths.is_none_or(|n| n == g.path_count);
    if let Some(n) = declared_paths.filter(|_| !paths_ok) {
        base.insert("paths_declared".into(), Value::from(n));
        base.insert("paths_read".into(), Value::from(g.path_count));
    }
    let complete_all = complete && args_complete && paths_ok && g.primary();
    base.insert("assembly_complete".into(), Value::Bool(complete_all));
    (Assembly { base, argv, paths, user_cmd, proctitle }, args_complete)
}

impl Assembly {
    fn render(&self, max_args: usize, max_paths: usize, mode: ArgvMode) -> Map {
        let mut data = self.base.clone();
        let mut truncated = false;
        let mut redaction = Map::new();
        let mut redacted_total = 0usize;
        let mut put = |data: &mut Map, key: &str, args: &[Vec<u8>], limit: usize, extra: Vec<(&str, Value)>| {
            let r = redact_argv_mode(args, mode);
            redacted_total += r.redacted;
            let joined = r.args.join("\u{1f}");
            let digest = spud_proto::digest::sha256_hex(joined.as_bytes()).as_str().to_owned();
            let kept: Vec<Value> = r.args.iter().take(limit).map(|a| Value::from(a.as_str())).collect();
            let mut m = Map::new();
            m.insert("args".into(), Value::Array(kept));
            m.insert("count".into(), Value::from(r.args.len()));
            m.insert("redacted".into(), Value::from(r.redacted));
            m.insert("truncated_args".into(), Value::from(r.truncated));
            m.insert("inline_code".into(), Value::Bool(r.inline_code));
            m.insert("shown".into(), Value::from(r.args.len().min(limit)));
            m.insert("redacted_sha256".into(), Value::from(digest.as_str()));
            for (k, v) in extra {
                m.insert(k.into(), v);
            }
            data.insert(key.into(), Value::Object(m));
            r.args.len() > limit
        };
        if let Some((args, split, _)) = &self.argv {
            truncated |= put(&mut data, "argv", args, max_args, vec![("split_args", Value::Bool(*split))]);
        }
        if let Some(args) = &self.proctitle {
            truncated |= put(&mut data, "proctitle_argv", args, max_args, vec![]);
        }
        if let Some(args) = &self.user_cmd {
            truncated |= put(&mut data, "user_cmd", args, max_args, vec![]);
        }
        data.insert("paths".into(), Value::Array(self.paths.iter().take(max_paths).cloned().collect()));
        redaction.insert("policy".into(), Value::from(mode.policy()));
        redaction.insert("redacted_args".into(), Value::from(redacted_total));
        data.insert("redaction".into(), Value::Object(redaction));
        data.insert("truncated".into(), Value::Bool(truncated || self.paths.len() > max_paths));
        data
    }
}

#[cfg(test)]
mod projection_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<Vec<u8>> {
        list.iter().map(|a| a.as_bytes().to_vec()).collect()
    }

    #[test]
    fn hex_decode_is_strict() {
        assert_eq!(decode_hex("2F62696E"), Some(b"/bin".to_vec()));
        assert_eq!(decode_hex("2f62"), Some(b"/b".to_vec()));
        assert!(decode_hex("2F6").is_none() && decode_hex("ZZ").is_none() && decode_hex("").is_none());
    }

    #[test]
    fn redaction_policy_covers_the_documented_shapes() {
        let r = redact_argv_pattern(&args(&[
            "curl",
            "-u",
            "alice:hunter2",
            "https://bob:p4ssw0rd@example.org/x",
            "-H",
            "Authorization: Bearer abc123",
        ]));
        let text = r.args.join(" ");
        for secret in ["hunter2", "p4ssw0rd", "abc123"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert!(text.contains("https://bob:[REDACTED]@example.org/x") && text.contains("Authorization: [REDACTED]"));
        let r = redact_argv_pattern(&args(&["mysql", "-u", "root", "-pS3cretPw", "db"]));
        assert_eq!(r.args, ["mysql", "-u", "root", "-p[REDACTED]", "db"]);
        let r = redact_argv_pattern(&args(&["tool", "--password", "x1", "--token=t2", "--api-key", "k3", "--verbose"]));
        assert_eq!(
            r.args,
            ["tool", "--password", "[REDACTED]", "--token=[REDACTED]", "--api-key", "[REDACTED]", "--verbose"]
        );
        let r = redact_argv_pattern(&args(&["env", "DB_PASSWORD=pw", "AWS_SECRET_ACCESS_KEY=zz", "HOME=/root", "cmd"]));
        assert_eq!(r.args, ["env", "DB_PASSWORD=[REDACTED]", "AWS_SECRET_ACCESS_KEY=[REDACTED]", "HOME=/root", "cmd"]);
        let r = redact_argv_pattern(&args(&["bash", "-c", "echo SECRET && curl x"]));
        assert_eq!(r.args, ["bash", "-c", "[REDACTED:code]"]);
        assert!(r.inline_code);
        let r = redact_argv_pattern(&args(&["python3", "-c", "import os; os.system('x')"]));
        assert_eq!(r.args.get(2).map(String::as_str), Some("[REDACTED:code]"));
        let r = redact_argv_pattern(&args(&[
            "git",
            "clone",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "AKIAABCDEFGHIJKLMNOP",
        ]));
        assert_eq!(r.args, ["git", "clone", "[REDACTED]", "[REDACTED]"]);
        let r = redact_argv_pattern(&args(&["useradd", "-p", "$6$salt$hash", "bob"]));
        assert_eq!(r.args, ["useradd", "-p", "[REDACTED]", "bob"]);
        // Ordinary commands survive unchanged, long ones are cut and counted.
        let r = redact_argv_pattern(&args(&["ls", "-la", "/etc/ssh"]));
        assert_eq!((r.redacted, r.args.join(" ")), (0, "ls -la /etc/ssh".to_owned()));
        let long = "a".repeat(500) + "/x";
        let r = redact_argv_pattern(&[b"echo".to_vec(), long.into_bytes()]);
        assert_eq!(r.truncated, 1);
        assert!(r.args.get(1).is_some_and(|a| a.len() <= KEPT_ARG_TEXT));
    }

    #[test]
    fn pair_parser_handles_quotes_hex_and_unterminated_values() {
        let (kv, bad) = pairs(r#"a0="ls" a1=2D6C msg='op=PAM:x acct="root"' key=(null)"#, 32);
        assert!(!bad);
        assert_eq!(kv.iter().map(|p| p.key).collect::<Vec<_>>(), ["a0", "a1", "msg", "key"]);
        assert_eq!(encoded(kv.get(1).unwrap()).0, b"-l");
        assert_eq!(kv.get(2).unwrap().value, r#"op=PAM:x acct="root""#);
        let (_, bad) = pairs(r#"a0="unterminated"#, 32);
        assert!(bad);
    }

    fn sockaddr_json(hex: &str) -> Map {
        let mut g = Group::new("1", 1, 1, 0, false);
        g.sockaddr = Some(decode_sockaddr(hex));
        let (a, _) = assemble(&g, "a", "boot", "eoe", true);
        match a.base.get("sockaddr") {
            Some(Value::Object(m)) => m.clone(),
            other => panic!("no sockaddr: {other:?}"),
        }
    }

    #[test]
    fn sockaddr_decodes_inet_inet6_mapped_unix_and_abstract() {
        // AF_INET 192.0.2.1:80, padded to sizeof(sockaddr_in).
        let m = sockaddr_json("02000050C00002010000000000000000");
        assert_eq!(m.get("addr_family"), Some(&Value::from("ipv4")));
        assert_eq!(m.get("remote_ip"), Some(&Value::from("192.0.2.1")));
        assert_eq!(m.get("remote_port"), Some(&Value::from(80u16)));
        assert!(!m.contains_key("unix_path") && !m.contains_key("family"));
        // AF_INET6 [2001:db8::42]:443 with flowinfo and scope id.
        let m = sockaddr_json("0A0001BB0000000020010DB800000000000000000000004200000000");
        assert_eq!(m.get("addr_family"), Some(&Value::from("ipv6")));
        assert_eq!(m.get("remote_ip"), Some(&Value::from("2001:db8::42")));
        assert_eq!(m.get("remote_port"), Some(&Value::from(443u16)));
        // IPv4-mapped IPv6 ::ffff:198.51.100.5 port 22 is unwrapped to IPv4.
        let m = sockaddr_json("0A0000160000000000000000000000000000FFFFC633640500000000");
        assert_eq!(m.get("addr_family"), Some(&Value::from("ipv4")));
        assert_eq!(m.get("remote_ip"), Some(&Value::from("198.51.100.5")));
        assert_eq!(m.get("remote_port"), Some(&Value::from(22u16)));
        // AF_UNIX path name, NUL-terminated and padded.
        let path: String = b"/run/example.sock".iter().map(|b| format!("{b:02X}")).collect();
        let m = sockaddr_json(&format!("0100{path}000000"));
        assert_eq!(m.get("addr_family"), Some(&Value::from("unix")));
        assert_eq!(m.get("unix_path"), Some(&Value::from("/run/example.sock")));
        assert!(!m.contains_key("remote_ip") && !m.contains_key("remote_port"));
        // Abstract AF_UNIX: leading NUL, trailing NULs dropped, inner NUL shown as '@'.
        let m = sockaddr_json("010000737075640078790000");
        assert_eq!(m.get("unix_path"), Some(&Value::from("@spud@xy")));
        // Unnamed AF_UNIX: the family alone.
        let m = sockaddr_json("0100");
        assert_eq!(m.get("addr_family"), Some(&Value::from("unix")));
        assert!(!m.contains_key("unix_path"));
        // The longest path a sockaddr_un holds (108 bytes, no NUL) is kept whole and
        // stays within the bound.
        let long: String = std::iter::repeat_n("2F61", 54).collect();
        let m = sockaddr_json(&format!("0100{long}"));
        let kept = m.get("unix_path").and_then(Value::as_str).unwrap();
        assert!(kept.len() == 108 && kept.len() <= MAX_UNIX_PATH && kept.starts_with("/a/a"), "{kept}");
    }

    #[test]
    fn sockaddr_malformed_truncated_and_unknown_values_are_other_without_failing() {
        for (hex, family) in [
            ("", None),
            ("Z", None),
            ("ZZZZ", None),
            ("020", None),
            ("02", None),
            // AF_INET cut before its address; AF_INET6 cut inside its address.
            ("02000050C000", Some(2u16)),
            ("0A0001BB0000000020010DB8", Some(10)),
            // AF_NETLINK and AF_PACKET are other families.
            ("100000000000000000000000", Some(16)),
            ("1100", Some(17)),
        ] {
            let m = sockaddr_json(hex);
            assert_eq!(m.get("addr_family"), Some(&Value::from("other")), "{hex}");
            assert_eq!(m.get("family"), family.map(Value::from).as_ref(), "{hex}");
            assert!(!m.contains_key("remote_ip") && !m.contains_key("remote_port"), "{hex}");
        }
        // Longer than a sockaddr_storage: not decoded at all.
        let m = sockaddr_json(&"02".repeat(MAX_SADDR_HEX / 2 + 1));
        assert_eq!(m.get("addr_family"), Some(&Value::from("other")));
        assert!(!m.contains_key("family"));
        // No SOCKADDR record: no member at all.
        let (a, _) = assemble(&Group::new("1", 1, 1, 0, false), "a", "boot", "eoe", true);
        assert!(!a.base.contains_key("sockaddr"));
    }

    #[test]
    fn a_connect_call_with_its_sockaddr_is_sent_with_its_process_and_peer() {
        let mut c = AuditExecConsumer::new("a", "boot").unwrap();
        let ctx = LineContext { collector_id: "a", device: 1, inode: 2, epoch: 1, start_offset: 0, line_sha256: "d", now_ms: 1, path: std::path::Path::new("/var/log/fixture.log"), origin_verified: false };
        let lines = [
            r#"type=SYSCALL msg=audit(1700000000.100:501): arch=c000003e syscall=42 success=no exit=-115 a0=3 items=0 ppid=10 pid=11 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=(none) ses=3 comm="curl" exe="/usr/bin/curl" key="net""#,
            "type=SOCKADDR msg=audit(1700000000.100:501): saddr=0200115CCB0071070000000000000000",
            "type=PROCTITLE msg=audit(1700000000.100:501): proctitle=6375726C",
            "type=EOE msg=audit(1700000000.100:501): ",
        ];
        let mut out = Vec::new();
        for l in lines {
            out.extend(c.consume(&ctx, l.as_bytes()).unwrap());
        }
        assert_eq!(out.len(), 1);
        let v = out[0].to_value().unwrap();
        let data = v.get("data").unwrap();
        let p = data.get("process").unwrap();
        for (k, want) in [("pid", 11u32), ("ppid", 10), ("uid", 1000), ("auid", 1000), ("syscall", 42)] {
            assert_eq!(p.get(k), Some(&Value::from(want)), "{k}");
        }
        assert_eq!(p.get("comm"), Some(&Value::from("curl")));
        assert_eq!(data.get("executable").unwrap().get("path"), Some(&Value::from("/usr/bin/curl")));
        let sa = data.get("sockaddr").unwrap();
        assert_eq!(sa.get("addr_family"), Some(&Value::from("ipv4")));
        assert_eq!(sa.get("remote_ip"), Some(&Value::from("203.0.113.7")));
        assert_eq!(sa.get("remote_port"), Some(&Value::from(4444u16)));
        assert_eq!(data.get("decode_errors"), Some(&Value::from(0u32)));
        let types = data.get("record_types").unwrap().as_array().unwrap();
        assert!(types.contains(&Value::from("SOCKADDR")));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(96))]
        #[test]
        fn arbitrary_records_never_panic_and_stay_bounded(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..3000)) {
            let mut c = AuditExecConsumer::new("a", "boot").unwrap();
            let ctx = LineContext { collector_id: "a", device: 1, inode: 2, epoch: 1, start_offset: 0, line_sha256: "d", now_ms: 1, path: std::path::Path::new("/var/log/fixture.log"), origin_verified: false };
            let _ = c.consume(&ctx, &bytes);
            proptest::prop_assert!(c.cached_bytes() <= MAX_CACHE_BYTES + MAX_GROUP_BYTES);
            let r = redact_argv(&[bytes.clone(), bytes]);
            proptest::prop_assert!(r.args.iter().all(|a| a.len() <= KEPT_ARG_TEXT * 6));
        }
    }
}
