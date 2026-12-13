//! Package-manager activity from the distribution's own package log, as context for file
//! changes (`docs/PACKAGE-ACTIVITY.md`). Sources of kind `dpkg_log` (`/var/log/dpkg.log`,
//! Debian and Ubuntu) and `pacman_log` (`/var/log/pacman.log`, Arch) tail the log with the
//! crate's tail reader ([`crate::tail`]) and its limits; this module decodes the lines.
//!
//! Only fixed line shapes are decoded:
//!
//! - dpkg: `DATE TIME status STATE PKG:ARCH VERSION`, and `DATE TIME ACTION PKG:ARCH OLD NEW`
//!   for `install`, `upgrade`, `remove`, `purge`, `configure`, `trigproc` (`<none>` is
//!   no version);
//! - pacman: `[TIME] [ALPM] ACTION PKG (VERSION)` for `installed`, `removed`,
//!   `reinstalled`, and `[TIME] [ALPM] ACTION PKG (OLD -> NEW)` for `upgraded` and
//!   `downgraded` (the `[ALPM] ` tag may be missing in old logs).
//!
//! Package names, architectures, versions, states and times are checked against fixed
//! character sets and lengths. A line of any other shape is never sent, in part or whole:
//! a known shape that is not an action (dpkg `startup`, `conffile`; pacman `[PACMAN]`,
//! `[ALPM-SCRIPTLET]`, other `[ALPM]` lines) is counted `package_log_other_lines`, anything
//! else `package_log_undecoded_lines`. Neither is quarantined: they are normal in these logs.
//!
//! Consecutive actions with the same log time are folded into one record of at most
//! [`MAX_GROUP_ACTIONS`] actions; every action is kept (a full group starts the next one).
//! Records are retain-only `tail` events with `data.kind = "package_activity"`: context,
//! never an alert, never a decision.
use crate::event::{AgentEvent, Route, Source, int, uint};
use crate::tail::{self, LineConsumer, LineContext};
use spud_proto::{Map, Rejected, Value};

/// The `data.kind` of a package activity record.
pub const KIND: &str = "package_activity";
/// Most actions in one record.
pub const MAX_GROUP_ACTIONS: usize = 16;
/// Longest package name, version and architecture accepted.
pub const MAX_PACKAGE: usize = 128;
pub const MAX_VERSION: usize = 128;
pub const MAX_ARCH: usize = 32;
/// Longest line decoded (a longer one is not an action of these shapes).
pub const MAX_DECODED_LINE: usize = 1024;

/// The package manager whose log a source reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Manager {
    Dpkg,
    Pacman,
}
impl Manager {
    pub fn as_str(self) -> &'static str {
        match self {
            Manager::Dpkg => "dpkg",
            Manager::Pacman => "pacman",
        }
    }
}

/// dpkg's package states, as `status` lines name them.
pub const DPKG_STATES: [&str; 8] = [
    "not-installed",
    "config-files",
    "half-installed",
    "unpacked",
    "half-configured",
    "triggers-awaited",
    "triggers-pending",
    "installed",
];
const DPKG_ACTIONS: [&str; 6] = ["install", "upgrade", "remove", "purge", "configure", "trigproc"];
const PACMAN_ONE: [&str; 3] = ["installed", "removed", "reinstalled"];
const PACMAN_TWO: [&str; 2] = ["upgraded", "downgraded"];

/// One decoded package action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// `status`, one of dpkg's actions, or one of pacman's.
    pub action: &'static str,
    /// dpkg `status` only: the package's state.
    pub state: Option<&'static str>,
    pub package: String,
    /// dpkg only.
    pub arch: Option<String>,
    /// The version before (`None`: none, or not in this shape).
    pub old: Option<String>,
    /// The version after (`status`: the version in that state).
    pub new: Option<String>,
    /// The log's own time, as written (checked digits and separators).
    pub log_time: String,
    /// The log's own time in ms since the epoch, when the line carries its zone (pacman's
    /// current format); `None` for dpkg, whose times are local time without a zone.
    pub log_ms: Option<i64>,
}

/// What one line is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    Action(Action),
    /// A known shape that is not an action: not sent, counted.
    Other,
    /// Anything else: not sent, counted.
    Undecoded,
}

fn package_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_PACKAGE
        && !p.starts_with(['-', '.'])
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.' | b'_' | b'@'))
}
fn version_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_VERSION
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b':' | b'_' | b'-'))
}
fn arch_ok(a: &str) -> bool {
    !a.is_empty() && a.len() <= MAX_ARCH && a.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
/// `<none>` is no version; anything else must be a version.
fn version_or_none(v: &str) -> Option<Option<String>> {
    if v == "<none>" {
        Some(None)
    } else if version_ok(v) {
        Some(Some(v.to_owned()))
    } else {
        None
    }
}
fn digits(s: &str, n: usize) -> Option<i64> {
    (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten()
}
/// `YYYY-MM-DD` and `HH:MM[:SS]` checked; returns (y, m, d, H, M, S).
fn date_time(date: &str, time: &str, seconds: bool) -> Option<(i64, i64, i64, i64, i64, i64)> {
    let mut d = date.split('-');
    let (y, mo, da) = (digits(d.next()?, 4)?, digits(d.next()?, 2)?, digits(d.next()?, 2)?);
    let mut t = time.split(':');
    let (h, mi) = (digits(t.next()?, 2)?, digits(t.next()?, 2)?);
    let s = if seconds { digits(t.next()?, 2)? } else { 0 };
    if d.next().is_some() || t.next().is_some() {
        return None;
    }
    ((1..=12).contains(&mo) && (1..=31).contains(&da) && h < 24 && mi < 60 && s < 61).then_some((y, mo, da, h, mi, s))
}
/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Decode one dpkg log line (without its newline).
pub fn decode_dpkg(line: &[u8]) -> Line {
    if line.len() > MAX_DECODED_LINE || line.iter().any(|b| *b < 0x20 || *b >= 0x7f) {
        return Line::Undecoded;
    }
    let Ok(text) = std::str::from_utf8(line) else { return Line::Undecoded };
    let parts: Vec<&str> = text.split(' ').collect();
    let (Some(date), Some(time), Some(word)) = (parts.first(), parts.get(1), parts.get(2)) else {
        return Line::Undecoded;
    };
    if date_time(date, time, true).is_none() {
        return Line::Undecoded;
    }
    let log_time = format!("{date} {time}");
    let pkg_arch = |s: &str| -> Option<(String, Option<String>)> {
        match s.split_once(':') {
            Some((p, a)) if package_ok(p) && arch_ok(a) => Some((p.to_owned(), Some(a.to_owned()))),
            None if package_ok(s) => Some((s.to_owned(), None)),
            _ => None,
        }
    };
    match (*word, parts.len()) {
        ("status", 6) => {
            let (Some(state), Some(pa), Some(v)) = (parts.get(3), parts.get(4), parts.get(5)) else {
                return Line::Undecoded;
            };
            let Some(state) = DPKG_STATES.iter().find(|s| *s == state).copied() else { return Line::Undecoded };
            let (Some((package, arch)), Some(new)) = (pkg_arch(pa), version_or_none(v)) else { return Line::Undecoded };
            Line::Action(Action { action: "status", state: Some(state), package, arch, old: None, new, log_time, log_ms: None })
        }
        (w, 6) if DPKG_ACTIONS.contains(&w) => {
            let Some(action) = DPKG_ACTIONS.iter().find(|a| **a == w).copied() else { return Line::Undecoded };
            let (Some(pa), Some(o), Some(n)) = (parts.get(3), parts.get(4), parts.get(5)) else { return Line::Undecoded };
            let (Some((package, arch)), Some(old), Some(new)) = (pkg_arch(pa), version_or_none(o), version_or_none(n))
            else {
                return Line::Undecoded;
            };
            Line::Action(Action { action, state: None, package, arch, old, new, log_time, log_ms: None })
        }
        ("startup" | "conffile", _) => Line::Other,
        _ => Line::Undecoded,
    }
}

/// Decode one pacman log line (without its newline).
pub fn decode_pacman(line: &[u8]) -> Line {
    if line.len() > MAX_DECODED_LINE || line.iter().any(|b| *b < 0x20 || *b >= 0x7f) {
        return Line::Undecoded;
    }
    let Ok(text) = std::str::from_utf8(line) else { return Line::Undecoded };
    let Some(rest) = text.strip_prefix('[') else { return Line::Undecoded };
    let Some((stamp, rest)) = rest.split_once("] ") else { return Line::Undecoded };
    // `2026-01-02T03:04:05+0000` (current) or `2026-01-02 03:04` (old, no zone).
    let (log_ms, ok) = if let Some((date, rest)) = stamp.split_once('T') {
        let (time, sign, zone) = match rest.find(['+', '-']) {
            Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..i + 1).unwrap_or(""), rest.get(i + 1..).unwrap_or("")),
            None => ("", "", ""),
        };
        match (date_time(date, time, true), digits(zone, 4)) {
            (Some((y, mo, d, h, mi, s)), Some(z)) if z % 100 < 60 && z / 100 <= 14 => {
                let offset = (z / 100 * 3600 + z % 100 * 60) * if sign == "-" { -1 } else { 1 };
                let secs = days(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s - offset;
                (Some(secs.saturating_mul(1000)), true)
            }
            _ => (None, false),
        }
    } else {
        match stamp.split_once(' ') {
            Some((date, time)) => (None, date_time(date, time, false).is_some()),
            None => (None, false),
        }
    };
    if !ok {
        return Line::Undecoded;
    }
    let body = match rest.strip_prefix("[ALPM] ") {
        Some(b) => b,
        None if rest.starts_with('[') => {
            // `[PACMAN]`, `[ALPM-SCRIPTLET]` and other tagged lines: known, not actions.
            return if rest.starts_with("[PACMAN] ") || rest.starts_with("[ALPM-SCRIPTLET] ") {
                Line::Other
            } else {
                Line::Undecoded
            };
        }
        None => rest,
    };
    let tagged = rest.starts_with("[ALPM] ");
    let Some((word, rest)) = body.split_once(' ') else {
        return if tagged { Line::Other } else { Line::Undecoded };
    };
    let Some((package, rest)) = rest.split_once(" (") else {
        return if tagged { Line::Other } else { Line::Undecoded };
    };
    let Some(versions) = rest.strip_suffix(')') else { return Line::Undecoded };
    if !package_ok(package) {
        return Line::Undecoded;
    }
    let log_time = stamp.to_owned();
    let package = package.to_owned();
    if let Some(action) = PACMAN_ONE.iter().find(|a| **a == word).copied() {
        if !version_ok(versions) {
            return Line::Undecoded;
        }
        let (old, new) = if action == "removed" { (Some(versions.to_owned()), None) } else { (None, Some(versions.to_owned())) };
        return Line::Action(Action { action, state: None, package, arch: None, old, new, log_time, log_ms });
    }
    if let Some(action) = PACMAN_TWO.iter().find(|a| **a == word).copied() {
        let Some((o, n)) = versions.split_once(" -> ") else { return Line::Undecoded };
        if !version_ok(o) || !version_ok(n) {
            return Line::Undecoded;
        }
        return Line::Action(Action {
            action,
            state: None,
            package,
            arch: None,
            old: Some(o.to_owned()),
            new: Some(n.to_owned()),
            log_time,
            log_ms,
        });
    }
    if tagged { Line::Other } else { Line::Undecoded }
}

/// What the log's origin is worth (`origin` in each record; `docs/PACKAGE-ACTIVITY.md`).
///
/// - `root`: the file is a regular file of one link, owned by the trusted owner (root) and
///   writable by nobody else, in a folder owned by root that nobody else may write. Only
///   root (or the package manager running as root) can have written its lines.
/// - `root_file`: the file is as above but its folder may be written by a group or by
///   others (on Debian `/var/log` is `root:syslog 0775`): a member of that group could put
///   another file in its place, so the lines are root's only if nobody did.
/// - `unverified`: anything else, or a line from a rotated file the check did not cover.
pub fn origin(path: &std::path::Path, owner: u32) -> (Option<(u64, u64)>, &'static str) {
    use std::os::fd::AsFd;
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return (None, "unverified") };
    let Ok(dir) = crate::fsutil::open_dir_path(parent) else { return (None, "unverified") };
    let dir_ok = crate::fsutil::fstat_fd(dir.as_fd()).is_ok_and(|d| d.uid == owner && d.mode & 0o022 == 0);
    let Ok(st) = crate::fsutil::stat_at(dir.as_fd(), name) else { return (None, "unverified") };
    let file_ok = st.kind() == crate::fsutil::FileKind::Regular && st.uid == owner && st.mode & 0o022 == 0 && st.nlink == 1;
    let worth = match (file_ok, dir_ok) {
        (true, true) => "root",
        (true, false) => "root_file",
        _ => "unverified",
    };
    (Some((st.dev, st.ino)), worth)
}

/// The group being folded.
struct Group {
    device: u64,
    inode: u64,
    epoch: i64,
    offset: u64,
    end: u64,
    actions: Vec<Action>,
}

/// The line consumer of a `dpkg_log` or `pacman_log` source. Loaded afresh for each
/// collection; it holds nothing between them but its counts until they are saved.
pub struct PackageLines {
    manager: Manager,
    collector_id: String,
    path: std::path::PathBuf,
    /// `(device, inode)` of the file [`origin`] checked, and what it found.
    checked: (Option<(u64, u64)>, &'static str),
    group: Option<Group>,
    ready: Vec<AgentEvent>,
    actions: u64,
    records: u64,
    other: u64,
    undecoded: u64,
}

impl PackageLines {
    /// `collector_id` and `path` are the source's own (checked by its configuration);
    /// `checked` is what [`origin`] found for the file at the path.
    pub fn new(
        manager: Manager,
        collector_id: &str,
        path: &std::path::Path,
        checked: (Option<(u64, u64)>, &'static str),
    ) -> Self {
        PackageLines {
            manager,
            collector_id: collector_id.to_owned(),
            path: path.to_path_buf(),
            checked,
            group: None,
            ready: Vec::new(),
            actions: 0,
            records: 0,
            other: 0,
            undecoded: 0,
        }
    }

    /// The record of the group being folded, if any, to the ready list.
    fn close(&mut self, now: i64) -> Result<(), Rejected> {
        let Some(g) = self.group.take() else { return Ok(()) };
        let Some(first) = g.actions.first() else { return Ok(()) };
        let origin = match self.checked {
            (Some(id), worth) if id == (g.device, g.inode) => worth,
            _ => "unverified",
        };
        let mut data = Map::new();
        data.insert("kind".into(), Value::from(KIND));
        data.insert("manager".into(), Value::from(self.manager.as_str()));
        data.insert("origin".into(), Value::from(origin));
        data.insert("collector_id".into(), Value::from(self.collector_id.as_str()));
        data.insert("device".into(), uint(g.device));
        data.insert("inode".into(), uint(g.inode));
        data.insert("epoch".into(), int(g.epoch));
        data.insert("offset".into(), uint(g.offset));
        data.insert("end_offset".into(), uint(g.end));
        data.insert("path".into(), tail::path_value(&self.path));
        data.insert("log_time".into(), Value::from(first.log_time.as_str()));
        data.insert("log_ms".into(), first.log_ms.map_or(Value::Null, int));
        let actions = g
            .actions
            .iter()
            .map(|a| {
                let mut m = Map::new();
                m.insert("action".into(), Value::from(a.action));
                m.insert("package".into(), Value::from(a.package.as_str()));
                if let Some(s) = a.state {
                    m.insert("state".into(), Value::from(s));
                }
                if let Some(x) = &a.arch {
                    m.insert("arch".into(), Value::from(x.as_str()));
                }
                m.insert("old".into(), a.old.as_deref().map_or(Value::Null, Value::from));
                m.insert("new".into(), a.new.as_deref().map_or(Value::Null, Value::from));
                Value::Object(m)
            })
            .collect();
        data.insert("actions".into(), Value::Array(actions));
        data.insert("action_count".into(), Value::from(g.actions.len()));
        let event =
            AgentEvent::build(Source::Tail, Route::RetainOnly, now, data).map_err(|_| Rejected::new("event_encoding"))?;
        self.actions = self.actions.saturating_add(g.actions.len() as u64);
        self.records = self.records.saturating_add(1);
        self.ready.push(event);
        Ok(())
    }
}

impl LineConsumer for PackageLines {
    /// Lines are independent: a rotation is followed with no gap, as for `tail` sources.
    fn follows_rotation(&self) -> bool {
        true
    }
    fn wants_line_digest(&self) -> bool {
        false
    }
    fn consume(&mut self, c: &LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
        let decoded = match self.manager {
            Manager::Dpkg => decode_dpkg(line),
            Manager::Pacman => decode_pacman(line),
        };
        match decoded {
            Line::Action(action) => {
                let end = c.start_offset.saturating_add(line.len() as u64).saturating_add(1);
                // One record per run of actions with the same log time in one file.
                let fits = self.group.as_ref().is_some_and(|g| {
                    g.device == c.device
                        && g.inode == c.inode
                        && g.epoch == c.epoch
                        && g.actions.len() < MAX_GROUP_ACTIONS
                        && g.actions.first().is_some_and(|f| f.log_time == action.log_time)
                });
                if !fits {
                    self.close(c.now_ms)?;
                    self.group = Some(Group {
                        device: c.device,
                        inode: c.inode,
                        epoch: c.epoch,
                        offset: c.start_offset,
                        end,
                        actions: Vec::new(),
                    });
                }
                if let Some(g) = self.group.as_mut() {
                    g.end = end;
                    g.actions.push(action);
                }
            }
            Line::Other => self.other = self.other.saturating_add(1),
            Line::Undecoded => self.undecoded = self.undecoded.saturating_add(1),
        }
        Ok(std::mem::take(&mut self.ready))
    }
    /// The group still being folded is sent with the batch: nothing is held between
    /// collections.
    fn finish(&mut self, ctx: &tail::FinishContext) -> Result<tail::Finish, crate::error::AgentError> {
        self.close(ctx.now_ms).map_err(|e| crate::error::reject(e.code()))?;
        Ok(tail::Finish { events: std::mem::take(&mut self.ready), ..tail::Finish::default() })
    }
    fn checkpoint(&mut self, db: &spud_store::rusqlite::Connection) -> Result<(), crate::error::AgentError> {
        for (name, n) in [
            ("package_log_actions", &mut self.actions),
            ("package_log_records", &mut self.records),
            ("package_log_other_lines", &mut self.other),
            ("package_log_undecoded_lines", &mut self.undecoded),
        ] {
            if *n > 0 {
                crate::state::bump(db, name, *n)?;
                *n = 0;
            }
        }
        Ok(())
    }
}
