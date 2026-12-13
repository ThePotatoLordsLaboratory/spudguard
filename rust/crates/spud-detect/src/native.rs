//! Collector projection adapter. The caller must authenticate the endpoint and
//! verify collector provenance before setting `native_verified`; JSON flags do
//! not grant that capability. Target/vantage/event IDs stay integration-owned.
use crate::{Error, Fact, Level, MAX_EVENT_BYTES, Rule, RuleLabel, native_label, rules::fact_rule};
use spud_proto::Value;

/// Consume only fixed metadata from a bounded, already-decoded agent event.
/// No process ancestry is invented: current audit readers report it unknown.
pub fn collector_fact(source: &str, data: &Value, native_verified: bool) -> Fact {
    if !native_verified { return Fact::Context; }
    let text = |key| data.get(key).and_then(Value::as_str);
    match source {
        "fim" if text("kind") == Some("fim_extended")
            && data.get("initial_baseline").and_then(Value::as_bool) == Some(false)
            && matches!(text("change"), Some("created" | "deleted" | "modified" | "replaced" | "metadata" | "type_changed")) => {
            match text("group") {
                Some("account") => Fact::AccountChange,
                Some("cron" | "systemd") => Fact::PersistenceChange,
                Some("ssh" | "authorized_keys" | "sudoers" | "pam" | "loader" | "defender") => Fact::TrustChange,
                _ => Fact::Context,
            }
        }
        "journal" => {
            let selector = data.get("selector");
            if selector.and_then(|v| v.get("identity")).and_then(Value::as_str) != Some("verified") {
                return Fact::Context;
            }
            match selector.and_then(|v| v.get("message_class")).and_then(Value::as_str) {
                Some("account_added" | "account_removed") => Fact::AccountChange,
                Some("ssh_auth_failure" | "ssh_invalid_user" | "ssh_auth_success" | "pam_auth_failure" | "su_failure" | "su_success") => Fact::AuthActivity,
                Some("cron_success") => Fact::CronSuccess,
                _ => Fact::Context,
            }
        }
        "audit" => {
            let kinds = data.get("record_types").and_then(Value::as_array);
            if kinds.is_some_and(|ks| ks.iter().any(|k| matches!(k.as_str(), Some("ADD_USER" | "DEL_USER" | "ADD_GROUP" | "DEL_GROUP" | "USER_MGMT" | "USER_CHAUTHTOK" | "GRP_MGMT" | "CHUSER_ID" | "CHGRP_ID")))) {
                Fact::AccountChange
            } else if kinds.is_some_and(|ks| ks.iter().any(|k| matches!(k.as_str(), Some("USER_AUTH" | "USER_LOGIN" | "USER_ACCT")))) {
                Fact::AuthActivity
            } else if privilege_denied(source, data, native_verified).is_some() {
                // Checked last: a record that already gave another fact keeps it.
                Fact::PrivilegeDenied
            } else { Fact::Context }
        }
        _ => Fact::Context,
    }
}

// ---------------------------------------------------------------------------------------
// sg-privilege-denied-v1: a privilege tool refused a request, or `nobody` ran one.
//
// sudo run with `-n` by an account no sudoers rule names writes no syslog line and no PAM
// line; its one artifact is the kernel audit record `USER_CMD ... res=failed` that sudo's
// linux-audit support writes. The sensor ships that record; without this rule the manager kept
// it only as evidence.

/// The privilege tools this rule knows, by their full path. A record naming any other program
/// (another program's `USER_CMD` record, a copy of sudo in `/tmp`) is not this rule's business.
pub const PRIV_TOOLS: [&str; 6] =
    ["/usr/bin/sudo", "/bin/sudo", "/usr/bin/su", "/bin/su", "/usr/bin/pkexec", "/usr/bin/doas"];
/// The `nobody` account. It has no legitimate sudoers path, so its use of a privilege tool is
/// matched without any routine list.
pub const NOBODY_UID: u64 = 65534;

/// Which of the two record shapes matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivilegeDeniedTrigger {
    /// The `USER_CMD` record with `res=failed` that a privilege tool writes itself.
    AuditUserCmdFailed,
    /// A kernel exec group of a privilege tool run by `nobody` (uid 65534), whatever its
    /// outcome: it catches a probe even where sudo was built without audit support.
    PrivilegeToolByNobody,
}
impl PrivilegeDeniedTrigger {
    pub fn code(self) -> &'static str {
        match self {
            Self::AuditUserCmdFailed => "audit_user_cmd_failed",
            Self::PrivilegeToolByNobody => "privilege_tool_by_nobody",
        }
    }
}

/// What [`privilege_denied`] reports. Never the command text: that stays in the record, which
/// the sensor redacts, and is kept only as evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivilegeDenied {
    pub trigger: PrivilegeDeniedTrigger,
    /// The matched entry of [`PRIV_TOOLS`].
    pub exe: &'static str,
    /// The `acct` member of a `USER_CMD` record as the sensor wrote it (at most 64 bytes), for
    /// the first trigger only.
    pub acct: Option<String>,
    /// The process ids, each only when it is a JSON integer (a `true` is never an id).
    pub uid: Option<u64>,
    pub euid: Option<u64>,
    pub auid: Option<u64>,
}

/// An exec syscall, as the sensor's `audit_exec.rs::is_exec_syscall` has it (x86_64 59/322,
/// aarch64 221/281, i386 11/358). The sensor writes the raw hex arch; the names are accepted
/// for fixtures.
fn is_exec_syscall(arch: &str, nr: u64) -> bool {
    matches!(
        (arch, nr),
        ("c000003e" | "x86_64", 59 | 322) | ("c00000b7" | "aarch64", 221 | 281) | ("40000003" | "i386", 11 | 358)
    )
}

/// The `sg-privilege-denied-v1` predicate for one verified sensor record, or `None`.
///
/// Matches only a verified (`native_verified`) `audit` record whose `record_types` is a list
/// and that is one of:
/// 1. a `USER_CMD` record with `user_record.res == "failed"` and `user_record.exe` in
///    [`PRIV_TOOLS`]: sudo's own denial record, for any account (a person's mistyped password
///    reaches the rule only this way; the manager folds repeats per machine and uid);
/// 2. a `SYSCALL` exec group (see [`is_exec_syscall`], the syscall number a JSON integer) whose
///    `executable.path` is in [`PRIV_TOOLS`], run by uid [`NOBODY_UID`] only.
///
/// Service accounts (`0 < uid < 1000`) are deliberately not matched by the second shape: they
/// run sudo routinely by design (the `[[routine.service_sudo]]` jobs), and a stateless rule
/// cannot tell such a job from a probe. Matching them needs the routine list on the manager.
pub fn privilege_denied(source: &str, data: &Value, native_verified: bool) -> Option<PrivilegeDenied> {
    if !native_verified || source != "audit" {
        return None;
    }
    let types = data.get("record_types").and_then(Value::as_array)?;
    let has = |want: &str| types.iter().any(|k| k.as_str() == Some(want));
    let object = |key: &str| data.get(key).filter(|v| v.as_object().is_some());
    let user = object("user_record");
    let process = object("process");
    let id = |key: &str| process.and_then(|p| p.get(key)).and_then(Value::as_u64);
    let tool = |path: Option<&str>| path.and_then(|p| PRIV_TOOLS.iter().copied().find(|t| *t == p));
    let found =
        |trigger, exe, acct| PrivilegeDenied { trigger, exe, acct, uid: id("uid"), euid: id("euid"), auid: id("auid") };
    let user_text = |key: &str| user.and_then(|u| u.get(key)).and_then(Value::as_str);
    if has("USER_CMD")
        && user_text("res") == Some("failed")
        && let Some(exe) = tool(user_text("exe"))
    {
        let acct =
            user_text("acct").filter(|a| (1..=64).contains(&a.len()) && !a.chars().any(char::is_control)).map(str::to_owned);
        return Some(found(PrivilegeDeniedTrigger::AuditUserCmdFailed, exe, acct));
    }
    let exec = has("SYSCALL")
        && process.and_then(|p| p.get("syscall")).and_then(Value::as_u64).is_some_and(|nr| {
            process.and_then(|p| p.get("arch")).and_then(Value::as_str).is_some_and(|arch| is_exec_syscall(arch, nr))
        });
    let exe = tool(object("executable").and_then(|e| e.get("path")).and_then(Value::as_str));
    match exe {
        Some(exe) if exec && id("uid") == Some(NOBODY_UID) => {
            Some(found(PrivilegeDeniedTrigger::PrivilegeToolByNobody, exe, None))
        }
        _ => None,
    }
}

/// An already bounded collector projection. Identity, chronology and provenance
/// remain supplied by the authenticated integration in `Event` and `Peer`.
pub struct CollectorInput<'a> {
    pub source: &'a str,
    pub data: &'a Value,
}
impl crate::Detector {
    /// Project native collector metadata and enter the same retention/admission
    /// path as typed inputs. Caller-supplied facts cannot override projection.
    pub fn process_collector(
        &mut self,
        peer: crate::Peer,
        mut event: crate::Event,
        input: CollectorInput<'_>,
        now: u64,
        sink: &mut impl crate::EvidenceSink,
    ) -> Result<crate::ProcessResult, crate::Error> {
        event.fact = collector_fact(input.source, input.data, event.native_context_verified);
        self.process(peer, event, now, sink)
    }
}

/// One agent record as the manager's deciding step holds it, for [`native_finding`].
#[derive(Clone, Copy, Debug)]
pub struct NativeRecord<'a> {
    /// The agent source name (`fim`, `journal`, `audit`, ...).
    pub source: &'a str,
    /// The record's decoded data member.
    pub data: &'a Value,
    /// The authenticated asset the record belongs to (the same id the typed rules get).
    pub asset: &'a str,
    /// The record's event time, seconds since the epoch.
    pub event_seconds: u64,
    /// True only when the transport and decoder verified where the record came from
    /// (the device's enrolled identity and a trusted native decoder). Never from a
    /// field inside the record.
    pub origin_verified: bool,
}

/// What [`native_finding`] reports for one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeFinding {
    pub rule: Rule,
    /// Stable rule code, for example `sg-account-change-v1`.
    pub code: &'static str,
    /// The rule's level floor, as the Detector uses it.
    pub level: Level,
    /// One plain sentence a home-lab owner can read.
    pub description: &'static str,
    /// One to three category words, from the vocabulary of the typed-rule labels.
    pub groups: &'static [&'static str],
}

/// The native rule pack's second opinion on one agent record.
///
/// Returns at most one finding: the single-record native rule the record's fixed metadata
/// supports ([`collector_fact`], then the same direct-rule table the Detector uses), or
/// nothing. Reachable from one record: account change, trust change (trust files and
/// startup/scheduled-task folders), scheduled-task success and a refused privilege request
/// ([`privilege_denied`]). Source loss and defender failure come from liveness and defender
/// facts, not from a record, and management
/// authentication and service persistence join two records in time; those stay in the
/// [`crate::Detector`] and this function never returns them. Without `origin_verified`
/// nothing is returned. The function is pure: no state, no clock, no I/O.
///
/// Bounds (the Detector's): asset 1..=128 bytes, source at most 64 bytes, data at most
/// [`MAX_EVENT_BYTES`] in canonical form, event time at most `i64::MAX`. Anything larger is
/// refused with `Boundary` rather than judged.
///
/// **Beside a typed-rule match for the same record.** The two are independent opinions
/// and neither suppresses the other: the typed engine never sees this result and this
/// function reads no typed-rule state, so a typed match, a native finding, both or
/// neither may come from one record. When the typed match is an alert (`log` true, level
/// above zero) it names the case, so rule ids, levels, routine bindings and the comparison
/// with the old system stay as they are; the native finding is recorded beside it. When
/// there is no typed alert, the native finding names the case on its own.
pub fn native_finding(record: &NativeRecord<'_>) -> Result<Option<NativeFinding>, Error> {
    if record.asset.is_empty()
        || record.asset.len() > 128
        || record.source.len() > 64
        || record.event_seconds > i64::MAX as u64
        || spud_proto::canonical::to_vec(record.data).len() > MAX_EVENT_BYTES
    {
        return Err(Error::Boundary);
    }
    if !record.origin_verified {
        return Ok(None);
    }
    let fact = collector_fact(record.source, record.data, true);
    Ok(fact_rule(fact, true).map(|rule| {
        let label: RuleLabel = native_label(rule);
        NativeFinding { rule, code: rule.code(), level: rule.floor(), description: label.description, groups: label.groups }
    }))
}

// ---------------------------------------------------------------------------------------
// SpudGuard addition: a finding for a log line that could not be read.
//
// The agent sends the text of log lines for chosen programs. When the journal tool cannot
// print a line (it is too long), the record says so (`message_text_omitted`), or its carried
// text is marked `truncated`. Without this finding such a record is only kept as evidence, and
// someone could hide a command behind a very long line.

/// Stable code of the finding for a line that could not be read.
pub const UNREADABLE_LINE_CODE: &str = "sg-unreadable-line-v1";
/// The most (machine, program) pairs the limiter remembers at once.
pub const UNREADABLE_LINE_TRACKED: usize = 1024;
/// Seconds between two findings for the same machine and program.
pub const UNREADABLE_LINE_INTERVAL_SECONDS: u64 = 60;

/// One agent record, as [`unreadable_line_finding`] needs it. Separate from [`NativeRecord`]
/// so the existing function and its callers stay as they are.
#[derive(Clone, Copy, Debug)]
pub struct UnreadableLineRecord<'a> {
    /// The agent source name; only `journal` records are judged.
    pub source: &'a str,
    /// The record's decoded data member.
    pub data: &'a Value,
    /// The authenticated asset (machine) the record belongs to.
    pub asset: &'a str,
    /// The manager's clock, seconds since the epoch. Used only for the once-a-minute limit.
    pub now_seconds: u64,
    /// The same verified-origin decision the manager passes to [`native_finding`].
    pub origin_verified: bool,
    /// The stored record's own `truncated` flag (the agent cut the whole record).
    pub record_truncated: bool,
}

/// A finding for a line that could not be read. The description names the program, so it is
/// owned text rather than the fixed strings of [`NativeFinding`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadableLineFinding {
    /// Always [`UNREADABLE_LINE_CODE`].
    pub code: &'static str,
    /// Medium, which the manager maps to level 5 with [`NativeFinding`]'s scale.
    pub level: Level,
    /// For example "A log line from sshd was too long to read."
    pub description: String,
    pub groups: &'static [&'static str],
    /// The program's name as the record gave it (also inside the description).
    pub program: String,
}

/// Remembers when each (machine, program) pair last had a finding, so a noisy program raises
/// at most one finding a minute. The manager keeps one for its lifetime and may save
/// [`Self::entries`] and restore them with [`Self::from_entries`]; without that, a restart
/// allows one extra finding per pair, which is the only effect.
#[derive(Clone, Debug, Default)]
pub struct UnreadableLineLimiter {
    last: std::collections::BTreeMap<(String, String), u64>,
}
impl UnreadableLineLimiter {
    pub fn new() -> Self {
        Self::default()
    }
    /// Rebuild from saved entries `(machine, program, seconds)`. Extra entries beyond the
    /// limit are dropped, oldest first.
    pub fn from_entries(entries: impl IntoIterator<Item = (String, String, u64)>) -> Self {
        let mut limiter = Self::default();
        for (asset, program, at) in entries {
            limiter.last.insert((asset, program), at);
        }
        while limiter.last.len() > UNREADABLE_LINE_TRACKED {
            limiter.evict_oldest();
        }
        limiter
    }
    /// The saved state: `(machine, program, seconds of the last finding)`.
    pub fn entries(&self) -> Vec<(String, String, u64)> {
        self.last.iter().map(|((a, p), t)| (a.clone(), p.clone(), *t)).collect()
    }
    fn evict_oldest(&mut self) {
        if let Some(key) = self.last.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone()) {
            self.last.remove(&key);
        }
    }
    /// True when a finding may be raised now; records it when so. A clock that went back
    /// starts the window again, so a wrong clock cannot silence a pair for long. When the
    /// table is full the oldest pair is forgotten (a finding may then come early rather than
    /// be lost).
    fn allow(&mut self, asset: &str, program: &str, now: u64) -> bool {
        let key = (asset.to_owned(), program.to_owned());
        if let Some(&at) = self.last.get(&key)
            && now >= at
            && now - at < UNREADABLE_LINE_INTERVAL_SECONDS
        {
            return false;
        }
        if !self.last.contains_key(&key) {
            while self.last.len() >= UNREADABLE_LINE_TRACKED {
                self.evict_oldest();
            }
        }
        self.last.insert(key, now);
        true
    }
}

fn program_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'+' | b':' | b'/'))
}

/// A finding for an agent record from a program whose text was wanted and is missing or cut.
///
/// Only a verified `journal` record is judged (`origin_verified`, as for [`native_finding`]).
/// It counts when the record says its text was left out (`message_text_omitted` true), its
/// carried text is marked cut (`claimed_fields.MESSAGE.truncated` true) or the whole record
/// was cut (`record_truncated`). The program is `claimed_fields.SYSLOG_IDENTIFIER`; a missing
/// or odd name is reported as "a program" and counted as one pair. Returns nothing when the
/// limiter has already allowed a finding for this machine and program in the last minute.
/// The limiter is only changed when a finding is returned. Bounds as [`native_finding`].
pub fn unreadable_line_finding(
    record: &UnreadableLineRecord<'_>,
    limiter: &mut UnreadableLineLimiter,
) -> Result<Option<UnreadableLineFinding>, Error> {
    if record.asset.is_empty()
        || record.asset.len() > 128
        || record.source.len() > 64
        || record.now_seconds > i64::MAX as u64
        || spud_proto::canonical::to_vec(record.data).len() > MAX_EVENT_BYTES
    {
        return Err(Error::Boundary);
    }
    if !record.origin_verified || record.source != "journal" {
        return Ok(None);
    }
    let flag = |v: Option<&Value>| v.and_then(Value::as_bool) == Some(true);
    let claimed = record.data.get("claimed_fields");
    let cut = record.record_truncated
        || flag(record.data.get("message_text_omitted"))
        || flag(claimed.and_then(|c| c.get("MESSAGE")).and_then(|m| m.get("truncated")));
    if !cut {
        return Ok(None);
    }
    let program = claimed
        .and_then(|c| c.get("SYSLOG_IDENTIFIER"))
        .and_then(Value::as_str)
        .filter(|p| program_name_ok(p))
        .map(str::to_owned);
    let key_name = program.clone().unwrap_or_default();
    if !limiter.allow(record.asset, &key_name, record.now_seconds) {
        return Ok(None);
    }
    let shown = program.as_deref().unwrap_or_default();
    let description = if program.is_some() {
        format!("A log line from {shown} was too long to read.")
    } else {
        "A log line from a program was too long to read.".to_owned()
    };
    Ok(Some(UnreadableLineFinding {
        code: UNREADABLE_LINE_CODE,
        level: Level::Medium,
        description,
        groups: &["sensor_health"],
        program: key_name,
    }))
}
