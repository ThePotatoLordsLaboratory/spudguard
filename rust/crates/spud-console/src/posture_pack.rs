//! The host exposure and posture page: a read-only view of one report of `spud-intel`'s posture
//! pack (`spudguard.posture-pack.v1`): what the owner declared about a host, against what an
//! export of it showed.
//!
//! Rules:
//! - Pure: bytes and the time in, markup out. No I/O; nothing here probes or changes a host.
//! - This crate does not depend on `spud-intel`, so its schema is written out again here, as
//!   strictly as its writer keeps it: the severity and state of every finding are its code's, and
//!   a section, an evidence age or an outcome the findings do not bear out refuses the report.
//! - **Never silently healthy.** Only a fresh comparison in a recent report, with nothing expired
//!   since, is drawn as good. Evidence that is missing, partial, stale or expired says so.
//! - **A root-equivalent container is first on the page, as an alert.**
//! - Every word on the page is fixed here. What is drawn of the file is times, port numbers and
//!   identifiers of one narrow grammar, redacted and escaped ([`crate::redact::shown`]): no
//!   address, path, hash or free text has a place in it. An identifier that looks like a
//!   credential refuses the report.

use maud::{Markup, html};
use serde::Deserialize;
use spud_proto::strict::Limits;

use crate::bounded_json::parse_canonical;
use crate::logic::{Tone, format_time};
use crate::redact::shown;
use crate::views::{badge, card, kv, notice};

/// The schema the report names.
pub const REPORT_SCHEMA: &str = "spudguard.posture-pack.v1";
/// Largest report read, in bytes (the writer's own bound).
pub const MAX_REPORT_JSON_BYTES: usize = 64 * 1024;
/// Most findings listed (the writer counts the rest).
pub const MAX_FINDINGS: usize = 128;
/// Strict JSON limits for the report.
pub const REPORT_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_REPORT_JSON_BYTES,
    max_depth: 4,
    max_string_bytes: 96,
    max_container_items: MAX_FINDINGS,
    max_total_values: 1024,
    allow_floats: false,
};
/// Longest identifier.
const MAX_ID: usize = 64;
const MAX_FUTURE_SKEW_S: i64 = 300;
/// Longest a snapshot may say it is good for.
const MAX_WINDOW_S: i64 = 366 * 86_400;
const MAX_TIME_S: i64 = 253_402_300_799;

/// The page's title where the report cannot be shown.
pub const TITLE: &str = "Host exposure and posture";
/// The alert a page with a root-equivalent container opens with.
pub const ROOT_EQUIVALENT: &str = "Root-equivalent container.";

/// Not canonical JSON of this schema's shape, or over a bound.
const FORMAT: &str = "posture_pack_format";
/// Another schema or version.
const UNSUPPORTED: &str = "posture_pack_unsupported";
/// It claims authority.
const AUTHORITY: &str = "posture_pack_claims_authority";
/// Its members contradict each other.
const CONTRADICTION: &str = "posture_pack_contradiction";
/// An identifier looks like a credential.
const SECRET: &str = "posture_pack_secret_bearing";

type Result<T> = std::result::Result<T, &'static str>;

// ------------------------------------------------------------------ codes

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    fn badge(self) -> Markup {
        match self {
            Severity::Low => badge(Tone::Info, "Low"),
            Severity::Medium => badge(Tone::Warn, "Medium"),
            Severity::High => badge(Tone::Bad, "High"),
            Severity::Critical => badge(Tone::Critical, "Critical"),
        }
    }
}

/// What a finding means for its section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FindingState {
    Violation,
    Unknown,
    Stale,
}

/// In the writer's own order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Code {
    PackExpired,
    SnapshotExpired,
    SnapshotStale,
    UndeclaredListener,
    UnexpectedBind,
    ExposedManagementPort,
    ListenersUnobserved,
    ListenersIncomplete,
    ExposedManagementPath,
    ManagementPathUncertain,
    ManagementPathsUnobserved,
    ManagementPathsIncomplete,
    ConfigDrift,
    ConfigHashMissing,
    ConfigObservationStale,
    ContainerPrivileged,
    ContainerDaemonSocket,
    ContainerWritableSystemMount,
    ContainerHostNetwork,
    ContainerHostPid,
    ContainerHostIpc,
    ContainerModeUnknown,
    ContainersUnobserved,
    ContainersIncomplete,
    BackupMissing,
    BackupUnverified,
    BackupVerificationStale,
    BackupVerificationUnknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Section {
    /// How old the pack or the snapshot is: every section's business.
    Evidence,
    Listeners,
    ManagementPaths,
    Configs,
    Containers,
    Backup,
}

impl Code {
    const fn section(self) -> Section {
        use Code::*;
        match self {
            PackExpired | SnapshotExpired | SnapshotStale => Section::Evidence,
            UndeclaredListener | UnexpectedBind | ExposedManagementPort | ListenersUnobserved | ListenersIncomplete => Section::Listeners,
            ExposedManagementPath | ManagementPathUncertain | ManagementPathsUnobserved | ManagementPathsIncomplete => Section::ManagementPaths,
            ConfigDrift | ConfigHashMissing | ConfigObservationStale => Section::Configs,
            ContainerPrivileged | ContainerDaemonSocket | ContainerWritableSystemMount | ContainerHostNetwork | ContainerHostPid
            | ContainerHostIpc | ContainerModeUnknown | ContainersUnobserved | ContainersIncomplete => Section::Containers,
            BackupMissing | BackupUnverified | BackupVerificationStale | BackupVerificationUnknown => Section::Backup,
        }
    }

    const fn state(self) -> FindingState {
        use Code::*;
        match self {
            PackExpired | SnapshotExpired | SnapshotStale | ConfigObservationStale | BackupVerificationStale => FindingState::Stale,
            ListenersUnobserved | ListenersIncomplete | ManagementPathUncertain | ManagementPathsUnobserved | ManagementPathsIncomplete
            | ConfigHashMissing | ContainerModeUnknown | ContainersUnobserved | ContainersIncomplete | BackupVerificationUnknown => {
                FindingState::Unknown
            }
            UndeclaredListener | UnexpectedBind | ExposedManagementPort | ExposedManagementPath | ConfigDrift | ContainerPrivileged
            | ContainerDaemonSocket | ContainerWritableSystemMount | ContainerHostNetwork | ContainerHostPid | ContainerHostIpc
            | BackupMissing | BackupUnverified => FindingState::Violation,
        }
    }

    const fn severity(self) -> Severity {
        use Code::*;
        match self {
            ContainerPrivileged | ContainerDaemonSocket | ContainerWritableSystemMount => Severity::Critical,
            UnexpectedBind | ExposedManagementPort | ExposedManagementPath | ConfigDrift | ContainerHostPid | BackupMissing => Severity::High,
            ListenersIncomplete | ManagementPathsIncomplete | ContainersIncomplete | ManagementPathUncertain => Severity::Low,
            _ => Severity::Medium,
        }
    }

    /// Its name in the file, and what it says.
    const fn words(self) -> (&'static str, &'static str) {
        use Code::*;
        match self {
            PackExpired => ("pack_expired", "What you declared has expired. Nothing was compared."),
            SnapshotExpired => ("snapshot_expired", "The snapshot of the host has expired. Nothing was compared."),
            SnapshotStale => ("snapshot_stale", "The snapshot of the host is older than you allow. Nothing can pass on it."),
            UndeclaredListener => ("undeclared_listener", "Something listens here that you did not declare."),
            UnexpectedBind => ("unexpected_bind", "It can be reached from further away than you declared."),
            ExposedManagementPort => ("exposed_management_port", "A management port can be reached from further away than you declared."),
            ListenersUnobserved => ("listeners_unobserved", "The snapshot does not say what listens."),
            ListenersIncomplete => ("listeners_incomplete", "The list of what listens is not complete."),
            ExposedManagementPath => ("exposed_management_path", "A management page is published further than you declared."),
            ManagementPathUncertain => ("management_path_uncertain", "A wider part of the site is published; whether the management page is in it is not known."),
            ManagementPathsUnobserved => ("management_paths_unobserved", "The snapshot does not say what is published."),
            ManagementPathsIncomplete => ("management_paths_incomplete", "The list of what is published is not complete."),
            ConfigDrift => ("config_drift", "The file is not the one you approved."),
            ConfigHashMissing => ("config_hash_missing", "Whether the file is the one you approved is not known."),
            ConfigObservationStale => ("config_observation_stale", "The file was last looked at longer ago than you allow."),
            ContainerPrivileged => ("container_privileged", "It runs privileged: whoever takes it has the host."),
            ContainerDaemonSocket => ("container_daemon_socket", "It reaches the container daemon's socket: whoever takes it can start anything on the host as root."),
            ContainerWritableSystemMount => ("container_writable_system_mount", "It can write to the host's own system files: whoever takes it can change what runs as root."),
            ContainerHostNetwork => ("container_host_network", "It shares the host's network, which you did not declare."),
            ContainerHostPid => ("container_host_pid", "It sees and can touch the host's processes, which you did not declare."),
            ContainerHostIpc => ("container_host_ipc", "It shares the host's memory segments, which you did not declare."),
            ContainerModeUnknown => ("container_mode_unknown", "How it runs or what it mounts was not fully seen."),
            ContainersUnobserved => ("containers_unobserved", "The snapshot does not say what containers run."),
            ContainersIncomplete => ("containers_incomplete", "The list of containers is not complete."),
            BackupMissing => ("backup_missing", "You declared this host backed up, and there is no backup."),
            BackupUnverified => ("backup_unverified", "You declared this host backed up, and no backup has been verified."),
            BackupVerificationStale => ("backup_verification_stale", "The backup was last verified longer ago than you allow."),
            BackupVerificationUnknown => ("backup_verification_unknown", "Whether the backup was ever verified is not known."),
        }
    }

    /// A container that has this can take over the host.
    const fn root_equivalent(self) -> bool {
        matches!(self, Code::ContainerPrivileged | Code::ContainerDaemonSocket | Code::ContainerWritableSystemMount)
    }
}

/// How far away a listener can be reached from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bind {
    Loopback,
    Private,
    Public,
    Wildcard,
}

impl Bind {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "loopback" => Some(Bind::Loopback),
            "private" => Some(Bind::Private),
            "public" => Some(Bind::Public),
            "wildcard" => Some(Bind::Wildcard),
            _ => None,
        }
    }

    const fn words(self) -> &'static str {
        match self {
            Bind::Loopback => "from the host itself only",
            Bind::Private => "on a private address",
            Bind::Public => "on a public address",
            Bind::Wildcard => "on every address",
        }
    }
}

const CLASSES: [(&str, &str); 6] = [
    ("ssh", "SSH"),
    ("sudoers", "sudo rules"),
    ("unit", "service unit"),
    ("sensor", "sensor settings"),
    ("manager", "manager settings"),
    ("other", "other"),
];

/// What a finding is about: nothing of it but an identifier or a number comes from the file.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Subject {
    Listener { protocol: &'static str, port: u16, bind: Bind },
    Path(String),
    Config { class: &'static str, id: String },
    Container(String),
    /// The whole section: the code already says which.
    Whole,
}

/// An identifier as the writer takes one: a letter or digit, then those and `.`, `_`, `:`, `-`.
fn is_id(s: &str) -> bool {
    s.len() <= MAX_ID
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Whether an identifier looks as if it holds a credential: what is left of the writer's own
/// tripwire once the grammar of an identifier holds. It cannot recognise every secret.
fn looks_secret(id: &str) -> bool {
    const PREFIXES: [&str; 14] = [
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "sk-ant-", "sk-proj-", "sk_live_",
        "tskey-",
    ];
    const INSIDE: [&str; 7] = ["-----begin", "putty-user-key-file", "authorization:", "cookie:", "x-api-key:", "runs-on:", "n8n-nodes-"];
    let lower = id.to_ascii_lowercase();
    INSIDE.iter().any(|w| lower.contains(w))
        || id.split(':').any(|word| {
            PREFIXES.iter().any(|p| word.starts_with(p))
                || (word.starts_with("eyJ") && word.len() >= 20 && word.matches('.').count() >= 2)
                || (word.len() == 20
                    && (word.starts_with("AKIA") || word.starts_with("ASIA"))
                    && word.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
        })
}

/// An identifier, taken or refused.
fn id(s: &str) -> Result<String> {
    if !is_id(s) {
        Err(FORMAT)
    } else if looks_secret(s) {
        Err(SECRET)
    } else {
        Ok(s.to_owned())
    }
}

impl Subject {
    /// The one shape a finding of this code has.
    fn parse(code: Code, text: &str) -> Result<Self> {
        use Code::*;
        let whole = |name: &str| if text == name { Ok(Subject::Whole) } else { Err(FORMAT) };
        match code {
            PackExpired => whole("pack"),
            SnapshotExpired | SnapshotStale => whole("snapshot"),
            UndeclaredListener | UnexpectedBind | ExposedManagementPort => {
                let (protocol, rest) = text.split_once('/').ok_or(FORMAT)?;
                let (port, bind) = rest.split_once(':').ok_or(FORMAT)?;
                let protocol = match protocol {
                    "tcp" => "TCP",
                    "udp" => "UDP",
                    _ => return Err(FORMAT),
                };
                let number: u16 = port.parse().map_err(|_| FORMAT)?;
                let bind = Bind::parse(bind).ok_or(FORMAT)?;
                // One spelling per number; and what only the host reaches is not exposed.
                if number == 0 || number.to_string() != port || (code != UndeclaredListener && bind == Bind::Loopback) {
                    return Err(FORMAT);
                }
                Ok(Subject::Listener { protocol, port: number, bind })
            }
            ListenersUnobserved | ListenersIncomplete => whole("listeners"),
            ExposedManagementPath | ManagementPathUncertain => Ok(Subject::Path(id(text.strip_prefix("path:").ok_or(FORMAT)?)?)),
            ManagementPathsUnobserved | ManagementPathsIncomplete => whole("management_paths"),
            ConfigDrift | ConfigHashMissing | ConfigObservationStale => {
                let (class, name) = text.strip_prefix("config:").and_then(|t| t.split_once(':')).ok_or(FORMAT)?;
                let (_, class) = CLASSES.iter().find(|(c, _)| *c == class).ok_or(FORMAT)?;
                Ok(Subject::Config { class, id: id(name)? })
            }
            ContainerPrivileged | ContainerDaemonSocket | ContainerWritableSystemMount | ContainerHostNetwork | ContainerHostPid
            | ContainerHostIpc | ContainerModeUnknown => Ok(Subject::Container(id(text.strip_prefix("container:").ok_or(FORMAT)?)?)),
            ContainersUnobserved | ContainersIncomplete => whole("containers"),
            BackupMissing | BackupUnverified | BackupVerificationStale | BackupVerificationUnknown => whole("backup"),
        }
    }

    fn bind(&self) -> Option<Bind> {
        match self {
            Subject::Listener { bind, .. } => Some(*bind),
            _ => None,
        }
    }

    fn render(&self, code: Code) -> Markup {
        let name = |s: &str| html! { code.wrap { (shown(s, MAX_ID)) } };
        match self {
            Subject::Listener { protocol, port, bind } => html! {
                (protocol) " port " (port) ", " (bind.words())
                @if *bind == Bind::Wildcard { " " (badge(Tone::Bad, "Wildcard")) }
            },
            Subject::Path(s) => html! { "Page " (name(s)) },
            Subject::Config { class, id } => html! { (name(id)) " (" (class) ")" },
            Subject::Container(s) => html! { "Container " (name(s)) },
            Subject::Whole => html! { (match code.section() {
                Section::Evidence => "Everything",
                Section::Listeners => "Listeners",
                Section::ManagementPaths => "Management pages",
                Section::Configs => "Watched files",
                Section::Containers => "Containers",
                Section::Backup => "Backup",
            }) },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SectionState {
    Pass,
    Violation,
    Unknown,
    NotDeclared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Evidence {
    Fresh,
    Stale,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Pass,
    Violation,
    Unknown,
}

// ------------------------------------------------------------------ schema

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sections {
    listeners: SectionState,
    management_paths: SectionState,
    configs: SectionState,
    containers: SectionState,
    backup: SectionState,
}

impl Sections {
    const fn all(&self) -> [(Section, &'static str, SectionState); 5] {
        [
            (Section::Listeners, "Listeners", self.listeners),
            (Section::ManagementPaths, "Management pages", self.management_paths),
            (Section::Configs, "Watched files", self.configs),
            (Section::Containers, "Containers", self.containers),
            (Section::Backup, "Backup", self.backup),
        ]
    }

    fn any(&self, state: SectionState) -> bool {
        self.all().iter().any(|(_, _, s)| *s == state)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFinding {
    code: Code,
    severity: Severity,
    state: FindingState,
    subject: String,
}

/// The report as written. Unknown members are refused, and one that is absent is refused too.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema: String,
    authority: String,
    pack_id: String,
    host_id: String,
    evaluated_at: i64,
    snapshot_retrieved_at: i64,
    snapshot_expires_at: i64,
    pack_expires_at: i64,
    evidence: Evidence,
    outcome: Outcome,
    sections: Sections,
    findings: Vec<RawFinding>,
    findings_omitted: u64,
}

#[derive(Clone, Debug)]
struct Finding {
    code: Code,
    subject: Subject,
}

/// A checked report.
#[derive(Clone, Debug)]
pub struct PostureReport {
    pack_id: String,
    host_id: String,
    evaluated_at: i64,
    snapshot_retrieved_at: i64,
    snapshot_expires_at: i64,
    pack_expires_at: i64,
    evidence: Evidence,
    outcome: Outcome,
    sections: Sections,
    findings: Vec<Finding>,
    findings_omitted: u64,
}

// ------------------------------------------------------------------ checks

impl PostureReport {
    fn has(&self, code: Code) -> bool {
        self.findings.iter().any(|f| f.code == code)
    }

    /// The times a comparison can have been made with.
    fn times_consistent(&self) -> bool {
        [self.evaluated_at, self.snapshot_retrieved_at, self.snapshot_expires_at, self.pack_expires_at]
            .iter()
            .all(|t| (0..=MAX_TIME_S).contains(t))
            && self.snapshot_retrieved_at <= self.evaluated_at + MAX_FUTURE_SKEW_S
            && (1..=MAX_WINDOW_S).contains(&(self.snapshot_expires_at - self.snapshot_retrieved_at))
            && self.has(Code::PackExpired) == (self.evaluated_at >= self.pack_expires_at)
            // A snapshot also expires by its age alone, which the report does not state.
            && (self.has(Code::SnapshotExpired) || self.evaluated_at < self.snapshot_expires_at)
    }

    /// The age of the evidence is what the findings say it is.
    fn evidence_consistent(&self) -> bool {
        let expired = self.has(Code::PackExpired) || self.has(Code::SnapshotExpired);
        let stale = self.has(Code::SnapshotStale);
        match self.evidence {
            Evidence::Fresh => !expired && !stale,
            Evidence::Stale => !expired && (stale || self.findings_omitted > 0),
            // Nothing is compared, so nothing else can be found.
            Evidence::Expired => {
                expired && !stale && self.findings_omitted == 0 && self.findings.iter().all(|f| f.code.section() == Section::Evidence)
            }
        }
    }

    /// Each section is what the findings about it make it.
    fn sections_consistent(&self) -> bool {
        let omitted = self.findings_omitted > 0;
        self.sections.all().iter().all(|(section, _, state)| {
            let mut mine = self.findings.iter().filter(|f| f.code.section() == *section).map(|f| f.code.state()).peekable();
            let none = mine.peek().is_none();
            let violation = mine.any(|s| s == FindingState::Violation);
            match state {
                SectionState::Pass => none && self.evidence == Evidence::Fresh,
                SectionState::Violation => violation || omitted,
                SectionState::Unknown => !violation && (!none || omitted || self.evidence != Evidence::Fresh),
                // Listeners and containers are always compared.
                SectionState::NotDeclared => none && !matches!(section, Section::Listeners | Section::Containers),
            }
        })
    }

    fn outcome_consistent(&self) -> bool {
        let expected = if self.sections.any(SectionState::Violation) {
            Outcome::Violation
        } else if self.evidence != Evidence::Fresh || self.sections.any(SectionState::Unknown) {
            Outcome::Unknown
        } else {
            Outcome::Pass
        };
        self.outcome == expected && (self.outcome == Outcome::Pass) == self.findings.is_empty()
    }

    /// When it was compared (Unix seconds).
    pub fn evaluated_at(&self) -> Option<u64> {
        u64::try_from(self.evaluated_at).ok()
    }

    /// Whether the pack or the snapshot, good when they were compared, has expired by `now`.
    fn expired_since(&self, now: f64) -> bool {
        self.evidence != Evidence::Expired && now.is_finite() && now >= self.snapshot_expires_at.min(self.pack_expires_at) as f64
    }
}

fn check(raw: Raw) -> Result<PostureReport> {
    if raw.schema != REPORT_SCHEMA {
        return Err(UNSUPPORTED);
    }
    if raw.authority != "none" {
        return Err(AUTHORITY);
    }
    if raw.findings.len() > MAX_FINDINGS {
        return Err(FORMAT);
    }
    // Most severe first, then by code and subject, with nothing twice; and a severity and a state
    // are the code's own.
    let order = |f: &RawFinding| (std::cmp::Reverse(f.severity), f.code);
    let in_order = raw.findings.is_sorted_by(|a, b| (order(a), &a.subject) < (order(b), &b.subject));
    let as_coded = raw.findings.iter().all(|f| (f.severity, f.state) == (f.code.severity(), f.code.state()));
    let capped = raw.findings_omitted == 0 || raw.findings.len() == MAX_FINDINGS;
    let findings = raw
        .findings
        .iter()
        .map(|f| Ok(Finding { code: f.code, subject: Subject::parse(f.code, &f.subject)? }))
        .collect::<Result<Vec<_>>>()?;
    let report = PostureReport {
        pack_id: id(&raw.pack_id)?,
        host_id: id(&raw.host_id)?,
        evaluated_at: raw.evaluated_at,
        snapshot_retrieved_at: raw.snapshot_retrieved_at,
        snapshot_expires_at: raw.snapshot_expires_at,
        pack_expires_at: raw.pack_expires_at,
        evidence: raw.evidence,
        outcome: raw.outcome,
        sections: raw.sections,
        findings,
        findings_omitted: raw.findings_omitted,
    };
    let consistent = in_order
        && as_coded
        && capped
        && report.times_consistent()
        && report.evidence_consistent()
        && report.sections_consistent()
        && report.outcome_consistent();
    if consistent { Ok(report) } else { Err(CONTRADICTION) }
}

/// Strictly parse and check a report.
pub fn parse(bytes: &[u8]) -> Result<PostureReport> {
    let value = parse_canonical(bytes, &REPORT_JSON_LIMITS).ok_or(FORMAT)?;
    check(Raw::deserialize(value).map_err(|_| FORMAT)?)
}

// ------------------------------------------------------------------ render

/// The cards of findings, in the order they are drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Group {
    Root,
    Reach,
    Undeclared,
    Configs,
    Backup,
    Containers,
    NotSeen,
}

impl Group {
    const ALL: [Group; 7] =
        [Group::Root, Group::Reach, Group::Undeclared, Group::Configs, Group::Backup, Group::Containers, Group::NotSeen];

    /// The one card a finding is in; `None` for the age of the evidence, which the notices say.
    fn of(f: &Finding) -> Option<Self> {
        use Code::*;
        Some(match f.code {
            PackExpired | SnapshotExpired | SnapshotStale => return None,
            ContainerPrivileged | ContainerDaemonSocket | ContainerWritableSystemMount => Group::Root,
            UndeclaredListener if f.subject.bind() == Some(Bind::Wildcard) => Group::Reach,
            UndeclaredListener => Group::Undeclared,
            UnexpectedBind | ExposedManagementPort | ExposedManagementPath => Group::Reach,
            ConfigDrift | ConfigHashMissing | ConfigObservationStale => Group::Configs,
            BackupMissing | BackupUnverified | BackupVerificationStale | BackupVerificationUnknown => Group::Backup,
            ContainerHostNetwork | ContainerHostPid | ContainerHostIpc | ContainerModeUnknown => Group::Containers,
            ListenersUnobserved | ListenersIncomplete | ManagementPathUncertain | ManagementPathsUnobserved
            | ManagementPathsIncomplete | ContainersUnobserved | ContainersIncomplete => Group::NotSeen,
        })
    }

    const fn words(self) -> (&'static str, &'static str) {
        match self {
            Group::Root => ("Containers that amount to root", "Whoever takes one of these has the host"),
            Group::Reach => ("Unexpected and wildcard binds", "Reachable from further away than you declared, or undeclared on every address"),
            Group::Undeclared => ("Undeclared listeners", "Not declared, and not on every address"),
            Group::Configs => ("Watched files that changed", "Against the fingerprints you approved"),
            Group::Backup => ("Backup verification", "Against what you declared about this host"),
            Group::Containers => ("Other container findings", "Less than root, and not what you declared"),
            Group::NotSeen => ("What was not seen", "Missing evidence is not a pass"),
        }
    }
}

/// The page, from a checked report, at `now` (Unix seconds). `recent`: whether the report is new
/// enough to be read as what is so (the caller says how old it is).
pub fn render(r: &PostureReport, now: f64, recent: bool) -> Markup {
    let expired = r.expired_since(now);
    let standing = recent && !expired && r.evidence == Evidence::Fresh;
    // Each container once, however many ways it has the host.
    let mut root: Vec<&Subject> = Vec::new();
    for f in r.findings.iter().filter(|f| f.code.root_equivalent()) {
        if !root.contains(&&f.subject) {
            root.push(&f.subject);
        }
    }
    html! {
        @if !root.is_empty() {
            (notice(Tone::Bad, ROOT_EQUIVALENT, &format!(
                "{} on this host amount to root on it: whoever takes one has the host.",
                if root.len() == 1 { "1 container".to_owned() } else { format!("{} containers", root.len()) }
            )))
        }
        @for f in r.findings.iter().filter(|f| f.code.section() == Section::Evidence) {
            @let (tone, title) = if r.evidence == Evidence::Expired { (Tone::Bad, "Expired evidence.") } else { (Tone::Warn, "Stale evidence.") };
            (notice(tone, title, f.code.words().1))
        }
        @if expired {
            (notice(Tone::Bad, "Expired since it was compared.", "The snapshot of the host, or what you declared, is past its date now. Nothing below counts as a pass."))
        }
        @if r.findings_omitted > 0 {
            (notice(Tone::Warn, "Not every finding is here.", &format!("The report leaves out {} more.", r.findings_omitted)))
        }
        (summary_card(r, standing))
        @for group in Group::ALL { (group_card(r, group)) }
        (card("What this cannot tell", None, html! {
            ul {
                li { "It compares what you declared with one export of the host. It does not look at the host." }
                li { "A pass covers the declared items and nothing else." }
                li { "An address a listener is bound to may still be behind a firewall." }
            }
            p.fine { "Read-only. The console does not authenticate who wrote the report, and nothing on this page changes or probes a host." }
        }))
    }
}

fn summary_card(r: &PostureReport, standing: bool) -> Markup {
    let name = |s: &str| html! { code.wrap { (shown(s, MAX_ID)) } };
    let time = |t: i64| html! { (format_time(Some(t as f64))) };
    // Good only while it stands: what matched once is no news of now.
    let matched = |words: &'static str| badge(if standing { Tone::Ok } else { Tone::Unknown }, words);
    card(TITLE, Some("What you declared, against a recorded export of the host"), html! {
        (kv(vec![
            ("Result", match r.outcome {
                Outcome::Pass => html! { (matched("Matched")) " · Everything you declared matched when it was compared." },
                Outcome::Violation => html! { (badge(Tone::Bad, "Differs")) " · The host is not as you declared it." },
                Outcome::Unknown => html! { (badge(Tone::Unknown, "Not known")) " · The evidence is missing, partial or too old." },
            }),
            ("Evidence", match r.evidence {
                Evidence::Fresh if standing => badge(Tone::Info, "Fresh when it was compared"),
                Evidence::Fresh => badge(Tone::Warn, "Fresh when it was compared, not now"),
                Evidence::Stale => badge(Tone::Warn, "Stale"),
                Evidence::Expired => badge(Tone::Bad, "Expired"),
            }),
            ("Host", name(&r.host_id)),
            ("Pack", name(&r.pack_id)),
            ("Compared", time(r.evaluated_at)),
            ("Snapshot taken", time(r.snapshot_retrieved_at)),
            ("Snapshot good until", time(r.snapshot_expires_at)),
            ("Declaration good until", time(r.pack_expires_at)),
        ]))
        h3 { "By section" }
        dl.kv { @for (_, title, state) in r.sections.all() {
            div.kv-row { dt { (title) } dd { (match state {
                SectionState::Pass => matched("Matched"),
                SectionState::Violation => badge(Tone::Bad, "Differs"),
                SectionState::Unknown => badge(Tone::Unknown, "Not known"),
                SectionState::NotDeclared => html! { "You declared nothing here, so nothing was compared." },
            }) } }
        } }
    })
}

fn group_card(r: &PostureReport, group: Group) -> Markup {
    let mine: Vec<&Finding> = r.findings.iter().filter(|f| Group::of(f) == Some(group)).collect();
    if mine.is_empty() {
        return html! {};
    }
    let (title, sub) = group.words();
    card(title, Some(sub), html! {
        table.stack {
            thead { tr { th scope="col" { "What" } th scope="col" { "Severity" } th scope="col" { "Finding" } } }
            tbody { @for f in mine {
                @let (code, words) = f.code.words();
                tr {
                    th scope="row" { (f.subject.render(f.code)) }
                    td data-label="Severity" { (f.code.severity().badge()) }
                    td data-label="Finding" { (words) " " code.wrap { (code) } }
                }
            } }
        }
    })
}

#[cfg(test)]
#[path = "posture_pack_tests.rs"]
pub(crate) mod tests;
