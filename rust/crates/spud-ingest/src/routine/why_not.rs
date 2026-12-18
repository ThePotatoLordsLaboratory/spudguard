//! Why a routine binding did not match: a read-only explainer beside each classifier's
//! `*_binding` form (`LIVE-ARCHITECTURE.md` of `spudd`, "What the reviewer is shown (evidence
//! version 2)", design store item 3).
//!
//! For a record that no binding matched, [`why_not`] finds the closest binding **of the same
//! machine** and of a kind that could have matched this record's program, and says which of its
//! members the record matched and which it did not, as fixed codes ([`MEMBERS`]). The closest is
//! the one with the most members matched; on a tie the earlier kind in [`KIND_ORDER`], then the
//! earlier binding in the site file.
//!
//! **Never a value.** The answer holds the binding's kind and member codes only: never an
//! account, address, command, folder or fingerprint, neither the binding's nor the record's.
//!
//! **Changes nothing.** Nothing here writes: no session table is passed in, no classifier is
//! called, no decision depends on it. Members that depend on an earlier line (a session line
//! is routine only for a process an earlier command line made known) are not judged: they are
//! left out of both lists, so a session line whose static members all match shows no `differs`.
//!
//! **Only the static members.** For each kind the members compared are the ones its classifier
//! compares with fixed text: the rule and its level, the program, the accounts, the command,
//! the folder, the source address, the key, the whole line (a scheduled run's line must be
//! exactly the binding's), the record's shape (an audit record must have exactly its keys).
use super::{is_str, match_header, rest_line};
use crate::binding_id::BindingKind;
use crate::py::{self, get, py_str};
use crate::site::RoutineSite;
use spud_proto::{Map, Value};

/// Every member code an answer may hold.
pub const MEMBERS: [&str; 13] = [
    "machine",
    "rule",
    "program",
    "account",
    "run_as",
    "command",
    "cwd",
    "line",
    "source_address",
    "key",
    "record_shape",
    "location",
    "groups",
];

/// The kinds, in the order a tie is broken.
pub const KIND_ORDER: [BindingKind; 7] = [
    BindingKind::AdminSudo,
    BindingKind::ServiceSudo,
    BindingKind::Session,
    BindingKind::AdminSsh,
    BindingKind::Integration,
    BindingKind::AuditHost,
    BindingKind::Package,
];

/// The closest binding that did not match, as codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearMiss {
    /// Its kind.
    pub kind: BindingKind,
    /// Members the record matched, in [`MEMBERS`] order.
    pub matched: Vec<&'static str>,
    /// Members the record did not match, in [`MEMBERS`] order.
    pub differs: Vec<&'static str>,
}

/// One member compared.
type Check = (&'static str, bool);

fn finish(kind: BindingKind, checks: &[Check]) -> NearMiss {
    let order = |code: &&'static str| MEMBERS.iter().position(|m| m == code).unwrap_or(MEMBERS.len());
    let mut matched: Vec<&'static str> = checks.iter().filter(|(_, ok)| *ok).map(|(c, _)| *c).collect();
    let mut differs: Vec<&'static str> = checks.iter().filter(|(_, ok)| !*ok).map(|(c, _)| *c).collect();
    matched.sort_by_key(order);
    matched.dedup();
    differs.sort_by_key(order);
    differs.dedup();
    differs.retain(|c| !matched.contains(c));
    NearMiss { kind, matched, differs }
}

/// The parts of a record the explainers read; any of them may be missing.
struct Parts<'a> {
    agent_id: Option<&'a str>,
    host: Option<&'a str>,
    rule_id: String,
    level_low: bool,
    program: Option<&'a str>,
    decoder: Option<&'a str>,
    data: &'a Map,
    text: Option<&'a str>,
}

fn obj<'a>(m: &'a Map, key: &str) -> &'a Map {
    match m.get(key) {
        Some(Value::Object(o)) => o,
        _ => py::empty_map(),
    }
}

impl<'a> Parts<'a> {
    fn of(record: &'a Map) -> Self {
        let agent = obj(record, "agent");
        let rule = obj(record, "rule");
        let pre = obj(record, "predecoder");
        let agent_id = get(agent, "id").and_then(Value::as_str);
        let host = get(agent, "name").and_then(Value::as_str);
        let program = get(pre, "program_name").and_then(Value::as_str);
        // The line after its header, when the header is exactly what the predecoder read.
        let text = match (get(record, "full_log"), get(pre, "timestamp"), get(pre, "hostname"), program) {
            (Some(Value::String(raw)), Some(Value::String(stamp)), Some(Value::String(h)), Some(p)) => {
                match_header(raw, stamp, h, p).and_then(|(_, tail)| rest_line(tail)).filter(|t| !t.is_empty())
            }
            _ => None,
        };
        Parts {
            agent_id,
            host,
            rule_id: py_str(get(rule, "id")),
            level_low: py::int_in(get(rule, "level"), 0, 3).is_some(),
            program,
            decoder: get(obj(record, "decoder"), "name").and_then(Value::as_str),
            data: obj(record, "data"),
            text,
        }
    }

    fn data(&self, key: &str, want: &str) -> bool {
        is_str(self.data.get(key), want)
    }

    fn same_machine(&self, agent_id: &str, host: &str) -> bool {
        self.agent_id == Some(agent_id) && self.host == Some(host)
    }

    fn is_sudo(&self) -> bool {
        self.program == Some("sudo")
    }

    fn is_ssh(&self) -> bool {
        matches!(self.program, Some("sshd" | "sshd-session"))
    }

    fn rule_in(&self, ids: &[&str]) -> bool {
        self.level_low && ids.contains(&self.rule_id.as_str())
    }
}

/// The closest same-machine binding of `site` that a record of this program could have matched,
/// with its members compared; `None` when the site has no such binding (or the record is not
/// for this collector). Read-only.
pub fn why_not(site: &RoutineSite, record: &Map, collector_id: &str) -> Option<NearMiss> {
    if !site.applies_to(collector_id) {
        return None;
    }
    let mut found: Vec<NearMiss> = Vec::new();
    found.extend(admin_why_not(site, record));
    found.extend(sessions_why_not(site, record));
    found.extend(integration_why_not(site, record));
    found.extend(audit_why_not(site, record));
    found.extend(package_why_not(site, record));
    closest(found)
}

fn closest(found: Vec<NearMiss>) -> Option<NearMiss> {
    let rank = |n: &NearMiss| KIND_ORDER.iter().position(|k| *k == n.kind).unwrap_or(KIND_ORDER.len());
    let mut best: Option<NearMiss> = None;
    for n in found {
        let better = match &best {
            None => true,
            Some(b) => n.matched.len() > b.matched.len() || (n.matched.len() == b.matched.len() && rank(&n) < rank(b)),
        };
        if better {
            best = Some(n);
        }
    }
    best
}

/// Beside [`super::classify_admin_binding`]: the `admin_sudo` and `admin_ssh` approvals of the
/// record's machine. Only journal records.
pub fn admin_why_not(site: &RoutineSite, record: &Map) -> Vec<NearMiss> {
    if !is_str(get(record, "location"), "journald") {
        return Vec::new();
    }
    let p = Parts::of(record);
    let mut out = Vec::new();
    if p.is_sudo() {
        for a in site.rules().admin_sudo.iter().filter(|a| p.same_machine(&a.agent_id, &a.host)) {
            let runas = p.rule_id == "5407";
            let checks: Vec<Check> = if runas {
                let run = a.runas.as_ref();
                vec![
                    ("machine", true),
                    ("rule", p.rule_in(&["5402", "5407", "5501", "5502"])),
                    ("program", p.decoder == Some("sudo")),
                    ("account", p.data("srcuser", "root")),
                    ("run_as", p.data("dstuser", &a.account)),
                    ("cwd", run.is_some_and(|r| p.data("pwd", &r.pwd))),
                    ("command", run.is_some_and(|r| p.data("command", &r.command))),
                ]
            } else {
                let command = p.data("command", &a.command)
                    || super::stopgap_subcommand(
                        site,
                        record.get("agent"),
                        Some(&Value::from(a.account.as_str())),
                        p.data.get("command"),
                    )
                    .ok()
                    .flatten()
                    .is_some();
                let mut checks = vec![
                    ("machine", true),
                    ("rule", p.rule_in(&["5402", "5407", "5501", "5502"])),
                    ("program", true),
                    ("account", p.data("srcuser", &a.account)),
                    ("run_as", p.data("dstuser", "root")),
                ];
                // A session line has no command; whether it is routine depends on the line before.
                if p.rule_id != "5501" && p.rule_id != "5502" {
                    checks.push(("command", command));
                }
                checks
            };
            out.push(finish(BindingKind::AdminSudo, &checks));
        }
    } else if p.is_ssh() {
        for a in site.rules().admin_ssh.iter().filter(|a| p.same_machine(&a.agent_id, &a.host)) {
            let mut checks = vec![
                ("machine", true),
                ("rule", p.rule_in(&["5715", "5501", "5502"])),
                ("program", true),
                (
                    "account",
                    p.data("dstuser", &a.account)
                        || p.text.is_some_and(|t| t.contains(&format!(" for user {}", a.account))),
                ),
            ];
            if p.rule_id == "5715" {
                checks.push(("source_address", p.data("srcip", &a.source_ip)));
                checks.push(("key", p.text.is_some_and(|t| t.ends_with(&format!(" {}", a.fingerprint)))));
            }
            out.push(finish(BindingKind::AdminSsh, &checks));
        }
    }
    out
}

/// Beside [`super::classify_sessions_binding`]: the record machine's `service_sudo` runs and its
/// `session` binding. Only journal records.
pub fn sessions_why_not(site: &RoutineSite, record: &Map) -> Vec<NearMiss> {
    if !is_str(get(record, "location"), "journald") {
        return Vec::new();
    }
    let p = Parts::of(record);
    let mut out = Vec::new();
    if p.is_sudo() {
        let command_line = matches!(p.rule_id.as_str(), "5402" | "5407");
        for b in site.rules().service_sudo.iter().filter(|b| p.same_machine(&b.agent_id, &b.host)) {
            let mut checks = vec![
                ("machine", true),
                ("rule", p.rule_in(&["5402", "5407", "5501", "5502"])),
                ("program", true),
                ("account", p.rule_id == "5502" || p.data("srcuser", &b.account)),
                ("run_as", p.data("dstuser", &b.runas)),
            ];
            if command_line {
                let line = p.text.map(|t| super::strip_sudo_padding(t, &b.account));
                checks.push(("cwd", p.data("pwd", &b.cwd)));
                checks.push(("command", p.data("command", &b.command)));
                checks.push(("line", line == Some(b.command_line().as_str()) && p.data.len() == 4));
            }
            out.push(finish(BindingKind::ServiceSudo, &checks));
        }
    }
    if let Some(b) = super::binding(
        site,
        record.get("agent").and_then(|a| a.get("id")),
        record.get("agent").and_then(|a| a.get("name")),
    ) {
        if p.is_ssh() {
            let mut checks = vec![
                ("machine", true),
                ("rule", p.rule_in(&["5715", "5501", "5502"])),
                ("program", true),
                ("account", p.data("dstuser", &b.account)),
            ];
            if p.rule_id == "5715" || p.data.contains_key("srcip") {
                checks.push(("source_address", p.data("srcip", &b.source_ip)));
            }
            out.push(finish(BindingKind::Session, &checks));
        } else if p.is_sudo()
            && let Some(command) = &b.command
        {
            let mut checks = vec![
                ("machine", true),
                ("rule", p.rule_in(&["5402", "5501", "5502"])),
                ("program", true),
                ("account", p.rule_id == "5502" || p.data("srcuser", &b.account)),
                ("run_as", p.data("dstuser", "root")),
            ];
            if p.rule_id == "5402" {
                checks.push(("command", p.data("command", command)));
            }
            out.push(finish(BindingKind::Session, &checks));
        }
    }
    out
}

/// Beside [`super::routine_integration_session_binding`]: the integration accounts, when the
/// record is of their machine. Only journal records of an SSH program.
pub fn integration_why_not(site: &RoutineSite, record: &Map) -> Vec<NearMiss> {
    let Some(integration) = &site.rules().integration else { return Vec::new() };
    if !is_str(get(record, "location"), "journald") {
        return Vec::new();
    }
    let p = Parts::of(record);
    if p.agent_id != Some(integration.agent_id.as_str()) || !p.is_ssh() {
        return Vec::new();
    }
    let account =
        p.data.get("dstuser").and_then(Value::as_str).is_some_and(|a| integration.accounts.iter().any(|x| x == a));
    let mut checks = vec![("machine", true), ("rule", p.rule_in(&["5715", "5501", "5502"])), ("account", account)];
    if p.rule_id == "5715" {
        checks.push(("source_address", p.data("srcip", &integration.source_ip)));
    }
    vec![finish(BindingKind::Integration, &checks)]
}

/// Beside [`super::classify_audit_binding`]: the audit binding of the record's host. The
/// command and folder are compared with every command family the host allows.
pub fn audit_why_not(site: &RoutineSite, record: &Map) -> Vec<NearMiss> {
    if !is_str(get(record, "location"), "/var/log/audit/audit.log") {
        return Vec::new();
    }
    let agent = obj(record, "agent");
    let Some(host) = get(agent, "name").and_then(Value::as_str) else { return Vec::new() };
    let Some(h) = site.rules().audit_host.iter().find(|h| h.host == host) else { return Vec::new() };
    if !super::audit_agent_ok(h, agent) {
        return Vec::new();
    }
    let rule = obj(record, "rule");
    let audit = obj(obj(record, "data"), "audit");
    let shape = py::has_exact_keys(record, &super::AUDIT_RECORD_KEYS) && py::has_exact_keys(audit, &super::AUDIT_KEYS);
    let execve = obj(audit, "execve");
    let argc = execve.get("argc").and_then(Value::as_str).and_then(|a| a.parse::<usize>().ok()).unwrap_or(0);
    let argv: Vec<&str> =
        (0..argc.min(9)).filter_map(|i| execve.get(&format!("a{i}")).and_then(Value::as_str)).collect();
    let family = super::audit_family(h, &argv);
    let (command, cwd) = match family {
        Some(f) => {
            let (command, cwd, _) = super::family_fixed(f);
            (is_str(audit.get("command"), command), is_str(audit.get("cwd"), cwd))
        }
        None => (false, false),
    };
    let checks = vec![
        ("machine", true),
        ("rule", py_str(get(rule, "id")) == "100743"),
        ("record_shape", shape && super::AUDIT_FIXED.iter().all(|(k, v)| is_str(audit.get(*k), v))),
        ("command", family.is_some() && command),
        ("cwd", family.is_some() && cwd),
    ];
    vec![finish(BindingKind::AuditHost, &checks)]
}

/// Beside [`super::classify_package_binding`]: the package binding is the site's collector as a
/// whole; only package-log records are compared.
pub fn package_why_not(_site: &RoutineSite, record: &Map) -> Vec<NearMiss> {
    if !is_str(get(record, "location"), super::DPKG_LOCATION) {
        return Vec::new();
    }
    let rule = obj(record, "rule");
    let groups = matches!(rule.get("groups"), Some(Value::Array(g)) if g.iter().any(|v| is_str(Some(v), "dpkg")));
    let checks = vec![
        ("location", true),
        (
            "rule",
            matches!(py_str(get(rule, "id")).as_str(), "2901" | "2902" | "2904")
                && py::int_in(get(rule, "level"), 0, 7).is_some(),
        ),
        ("groups", groups),
    ];
    vec![finish(BindingKind::Package, &checks)]
}
