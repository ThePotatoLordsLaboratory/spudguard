//! What the reviewer is shown, evidence version 2 (`rust/crates/spudd/LIVE-ARCHITECTURE.md`,
//! "What the reviewer is shown (evidence version 2)").
//!
//! One document per case: `evidence_version: 2`, the `machine` (not citable), `not_shown` (what
//! was left out and why) and `items`, each in the gate's six-member shape (`event_id`,
//! `device_id`, `time`, `severity`, `kind`, `message`) so it can be cited. `message` is that
//! item's facts as compact JSON text. The first item is the seed (the case's own event, under its
//! own event id); the others are context layers, `E2` to `En` in a fixed order.
//!
//! Everything here is a pure function: no store, no clock, no model. The manager gathers the
//! facts from its stores, fills the typed builders ([`SeedHead`], [`Login`], [`PrivilegeChange`],
//! ..., [`RulesContext`]), calls [`EvidenceV2::build`], and then [`fit`] with the profile's guard,
//! which gives the request to send and the citation scope to validate the answer with.
//!
//! Text written on the watched machine is cleaned ([`clean`]) and only ever placed under a
//! member named `untrusted`. [`EvidenceV2::from_value`] checks a whole document strictly, also
//! one read from a file, against the tables in [`schema`].

pub mod clean;
pub mod explain;
pub mod instruction;
mod layout;
pub mod mask;
pub mod shape;
pub mod signals;
pub(crate) mod schema;

pub use layout::{
    ARG_SHORT, EvidenceScope, Fitted, GATE_SYSTEM_EV2, MIN_SPARE_TOKENS, REVIEW_INSTRUCTION_EV2, ReviewV2, fit, fit_version,
    request_evidence_version, request_instruction_version, review_messages_ev2, review_messages_ev2_with, review_messages_for,
    review_request_ev2, review_request_ev2_with, shown_request, UNTRUSTED_SHORT, validate_reply,
};
pub use instruction::InstructionVersion;
pub(crate) use layout::fit_with;

use crate::error::{AiError, AiResult, ensure, reject};
use crate::util::{canonical, obj, str_array};
pub use explain::{
    ExplainContext, GatewayIps, NetworkPeer, PackageAction, PackageDatabase, PackageLog, PeerPort, ReplyShape, Rhythm, Who,
};
pub use signals::{CanaryKind, CanarySignal, DefenseSignals, FlowDeviation, FlowSignal, ReconKind, ReconSignal, SignalExplanation, SignalLevel};
use clean::Cleaned;
use schema::T;
use spud_proto::types::Severity;
use spud_proto::{Map, Value};
use std::net::IpAddr;

/// The evidence version a review request is built in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceVersion {
    /// Today's projection: one asset, one event (`crate::projector`).
    #[default]
    V1,
    /// This document.
    V2,
}

impl EvidenceVersion {
    /// 1 or 2.
    pub fn number(self) -> i64 {
        match self {
            EvidenceVersion::V1 => 1,
            EvidenceVersion::V2 => 2,
        }
    }
    /// From 1 or 2.
    pub fn from_number(n: i64) -> Option<Self> {
        match n {
            1 => Some(EvidenceVersion::V1),
            2 => Some(EvidenceVersion::V2),
            _ => None,
        }
    }
}

/// `evidence_version` of this document.
pub const EVIDENCE_VERSION: i64 = 2;
/// Most items: the seed and every context layer once (eight kinds since `explain_context`).
/// Every one can be cited; primary evidence (at most `MAX_PRIMARY`, 8) never holds a `_context`
/// item, so at most the seed and `case_members` are primary.
pub const MAX_ITEMS: usize = 9;
/// Most `not_shown` entries.
pub const MAX_NOT_SHOWN: usize = 16;
/// Most characters of a machine name.
pub const MACHINE_NAME_MAX: usize = 40;
/// Largest document, canonical bytes (the gate takes at most 12,000 characters per message).
pub const MAX_DOCUMENT_BYTES: usize = 12_000;

const TOP_KEYS: [&str; 4] = ["evidence_version", "machine", "not_shown", "items"];
const ITEM_KEYS: [&str; 6] = ["event_id", "device_id", "time", "severity", "kind", "message"];

// ---------------------------------------------------------------------------------------------
// Machine and not_shown.
// ---------------------------------------------------------------------------------------------

/// A machine's role, from the site file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MachineRole {
    /// A person's computer.
    Workstation,
    /// A server.
    Server,
    /// A virtual machine.
    Guest,
    /// A host of virtual machines.
    Hypervisor,
    /// A storage machine.
    Storage,
    /// A router or firewall.
    Gateway,
    /// The machine running the manager.
    Manager,
}

impl MachineRole {
    /// Every role.
    pub const ALL: [MachineRole; 7] = [
        MachineRole::Workstation,
        MachineRole::Server,
        MachineRole::Guest,
        MachineRole::Hypervisor,
        MachineRole::Storage,
        MachineRole::Gateway,
        MachineRole::Manager,
    ];
    /// Wire word.
    pub fn code(self) -> &'static str {
        match self {
            MachineRole::Workstation => "workstation",
            MachineRole::Server => "server",
            MachineRole::Guest => "guest",
            MachineRole::Hypervisor => "hypervisor",
            MachineRole::Storage => "storage",
            MachineRole::Gateway => "gateway",
            MachineRole::Manager => "manager",
        }
    }
    /// From the wire word.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == s)
    }
}

/// The machine of the case (`machine` in the document; not citable).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine {
    /// The site's name for it (at most 40 printable ASCII characters).
    pub name: String,
    /// Its role. `None` when the site gives none, and for a flow alert (no machine).
    ///
    /// Departure from the design, which lists a role for every machine: the site file has no
    /// role today, so a machine without one is shown as `role: null` rather than refused.
    pub role: Option<MachineRole>,
    /// The site marks it protected.
    pub protected: bool,
    /// Containment could be proposed for it.
    pub containment_eligible: bool,
}

impl Machine {
    /// The machine of a flow alert: none (`name: "network"`, no role, not eligible).
    pub fn network() -> Self {
        Machine { name: NETWORK.into(), role: None, protected: false, containment_eligible: false }
    }
    fn to_value(&self) -> Value {
        obj([
            ("name", Value::from(self.name.as_str())),
            ("role", self.role.map_or(Value::Null, |r| Value::from(r.code()))),
            ("protected", Value::Bool(self.protected)),
            ("containment_eligible", Value::Bool(self.containment_eligible)),
        ])
    }
    fn from_value(value: &Value) -> AiResult<Self> {
        let m = crate::util::exact_keys(value, &["name", "role", "protected", "containment_eligible"])
            .map_err(|_| AiError::rejected("invalid_evidence_machine"))?;
        let name = m.get("name").and_then(Value::as_str).filter(|s| schema::is_plain(s, MACHINE_NAME_MAX));
        let role = match m.get("role") {
            Some(Value::Null) => None,
            Some(v) => Some(v.as_str().and_then(MachineRole::parse).ok_or(AiError::rejected("invalid_evidence_machine"))?),
            None => return reject("invalid_evidence_machine"),
        };
        let flag = |k: &str| m.get(k).and_then(Value::as_bool).ok_or(AiError::rejected("invalid_evidence_machine"));
        Ok(Machine {
            name: name.ok_or(AiError::rejected("invalid_evidence_machine"))?.to_owned(),
            role,
            protected: flag("protected")?,
            containment_eligible: flag("containment_eligible")?,
        })
    }
}

/// The device id and machine name of a flow alert.
pub const NETWORK: &str = "network";

/// Why a layer, or part of one, is not shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Why {
    /// The manager does not keep it.
    NotKept,
    /// Kept, but not available for this case.
    NotAvailable,
    /// The sensor sent no text (no `message_text`/`line_text`, an unreadable or encoded line).
    SensorSentNoText,
    /// Left out to fit the model's context.
    Budget,
    /// The manager is still counting what this layer is made from (it fills its count tables
    /// once from stored records); it is shown once the count is done. Unlike `not_available`,
    /// this says nothing about what the manager can do.
    BeingCounted,
}

impl Why {
    /// Every reason.
    pub const ALL: [Why; 5] = [Why::NotKept, Why::NotAvailable, Why::SensorSentNoText, Why::Budget, Why::BeingCounted];
    /// Wire code.
    pub fn code(self) -> &'static str {
        match self {
            Why::NotKept => "not_kept",
            Why::NotAvailable => "not_available",
            Why::SensorSentNoText => "sensor_sent_no_text",
            Why::Budget => "budget",
            Why::BeingCounted => "being_counted",
        }
    }
    /// From the wire code.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|w| w.code() == s)
    }
}

/// A layer, or a part of one, that can be left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Layer {
    /// The seed's `line` (left out, or shortened for the budget).
    Line,
    /// `case_members`.
    CaseMembers,
    /// The case members after the third (budget).
    LaterMembers,
    /// `baseline_context`.
    BaselineContext,
    /// `baseline_context.each_part` (budget).
    EachPart,
    /// `history_context`.
    HistoryContext,
    /// `nearby_context`.
    NearbyContext,
    /// `nearby_context.logins` (budget).
    NearbyLogins,
    /// `nearby_context.other_cases` (budget).
    NearbyCases,
    /// `network_context`.
    NetworkContext,
    /// `dns_context`.
    DnsContext,
    /// `explain_context` (the first layer left out for the budget).
    ExplainContext,
    /// `rules_context` (never left out for the budget; can be not available).
    RulesContext,
}

impl Layer {
    /// Every layer code.
    pub const ALL: [Layer; 13] = [
        Layer::Line,
        Layer::CaseMembers,
        Layer::LaterMembers,
        Layer::BaselineContext,
        Layer::EachPart,
        Layer::HistoryContext,
        Layer::NearbyContext,
        Layer::NearbyLogins,
        Layer::NearbyCases,
        Layer::NetworkContext,
        Layer::DnsContext,
        Layer::ExplainContext,
        Layer::RulesContext,
    ];
    /// Wire code: the item kind, `line`, or `<item>.<part>`.
    pub fn code(self) -> &'static str {
        match self {
            Layer::Line => "line",
            Layer::CaseMembers => "case_members",
            Layer::LaterMembers => "case_members.later",
            Layer::BaselineContext => "baseline_context",
            Layer::EachPart => "baseline_context.each_part",
            Layer::HistoryContext => "history_context",
            Layer::NearbyContext => "nearby_context",
            Layer::NearbyLogins => "nearby_context.logins",
            Layer::NearbyCases => "nearby_context.other_cases",
            Layer::NetworkContext => "network_context",
            Layer::DnsContext => "dns_context",
            Layer::ExplainContext => "explain_context",
            Layer::RulesContext => "rules_context",
        }
    }
    /// From the wire code.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.code() == s)
    }
    /// The whole item this layer is, if it is one.
    pub fn item(self) -> Option<ContextKind> {
        Some(match self {
            Layer::CaseMembers => ContextKind::CaseMembers,
            Layer::BaselineContext => ContextKind::BaselineContext,
            Layer::HistoryContext => ContextKind::HistoryContext,
            Layer::NearbyContext => ContextKind::NearbyContext,
            Layer::NetworkContext => ContextKind::NetworkContext,
            Layer::DnsContext => ContextKind::DnsContext,
            Layer::ExplainContext => ContextKind::ExplainContext,
            Layer::RulesContext => ContextKind::RulesContext,
            _ => return None,
        })
    }
}

/// One entry of `not_shown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NotShown {
    /// What.
    pub layer: Layer,
    /// Why.
    pub why: Why,
}

impl NotShown {
    /// Shorthand.
    pub fn new(layer: Layer, why: Why) -> Self {
        NotShown { layer, why }
    }
    fn to_value(self) -> Value {
        obj([("layer", Value::from(self.layer.code())), ("why", Value::from(self.why.code()))])
    }
}

// ---------------------------------------------------------------------------------------------
// Kinds.
// ---------------------------------------------------------------------------------------------

/// The case kinds a seed can be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SeedKind {
    /// Login or session.
    Login,
    /// sudo, su, pkexec.
    PrivilegeChange,
    /// A program started (audit).
    ProgramStart,
    /// A watched file changed.
    FileChange,
    /// A line from a tailed file.
    LogLine,
    /// A network flow alert.
    FlowAlert,
    /// A gateway device event.
    GatewayEvent,
    /// A storage audit event.
    StorageAudit,
    /// The old system's alert.
    ImportedAlert,
}

impl SeedKind {
    /// Every seed kind.
    pub const ALL: [SeedKind; 9] = [
        SeedKind::Login,
        SeedKind::PrivilegeChange,
        SeedKind::ProgramStart,
        SeedKind::FileChange,
        SeedKind::LogLine,
        SeedKind::FlowAlert,
        SeedKind::GatewayEvent,
        SeedKind::StorageAudit,
        SeedKind::ImportedAlert,
    ];
    /// The item `kind`.
    pub fn code(self) -> &'static str {
        match self {
            SeedKind::Login => "login",
            SeedKind::PrivilegeChange => "privilege_change",
            SeedKind::ProgramStart => "program_start",
            SeedKind::FileChange => "file_change",
            SeedKind::LogLine => "log_line",
            SeedKind::FlowAlert => "flow_alert",
            SeedKind::GatewayEvent => "gateway_event",
            SeedKind::StorageAudit => "storage_audit",
            SeedKind::ImportedAlert => "imported_alert",
        }
    }
    /// From the item `kind`.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == s)
    }
    fn shape(self) -> T {
        match self {
            SeedKind::Login => schema::LOGIN,
            SeedKind::PrivilegeChange => schema::PRIVILEGE_CHANGE,
            SeedKind::ProgramStart => schema::PROGRAM_START,
            SeedKind::FileChange => schema::FILE_CHANGE,
            SeedKind::LogLine => schema::LOG_LINE,
            SeedKind::FlowAlert => schema::FLOW_ALERT,
            SeedKind::GatewayEvent => schema::GATEWAY_EVENT,
            SeedKind::StorageAudit => schema::STORAGE_AUDIT,
            SeedKind::ImportedAlert => schema::IMPORTED_ALERT,
        }
    }
}

/// The context items, in the order they are shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ContextKind {
    /// Other lines of the same case. The case's own: may be primary evidence.
    CaseMembers,
    /// What is normal on this machine.
    BaselineContext,
    /// How earlier cases like this ended.
    HistoryContext,
    /// Other cases and logins near this time.
    NearbyContext,
    /// Network records near this time.
    NetworkContext,
    /// The DNS server's summary of the machine's address: a claim, never proof.
    DnsContext,
    /// What may explain the event (package actions, who did it, a block's shape): weak, and
    /// never shown to the front line.
    ExplainContext,
    /// What the fixed rules decided.
    RulesContext,
}

impl ContextKind {
    /// Every context kind, in the order shown.
    pub const ALL: [ContextKind; 8] = [
        ContextKind::CaseMembers,
        ContextKind::BaselineContext,
        ContextKind::HistoryContext,
        ContextKind::NearbyContext,
        ContextKind::NetworkContext,
        ContextKind::DnsContext,
        ContextKind::ExplainContext,
        ContextKind::RulesContext,
    ];
    /// The item `kind`.
    pub fn code(self) -> &'static str {
        match self {
            ContextKind::CaseMembers => "case_members",
            ContextKind::BaselineContext => "baseline_context",
            ContextKind::HistoryContext => "history_context",
            ContextKind::NearbyContext => "nearby_context",
            ContextKind::NetworkContext => "network_context",
            ContextKind::DnsContext => "dns_context",
            ContextKind::ExplainContext => "explain_context",
            ContextKind::RulesContext => "rules_context",
        }
    }
    /// From the item `kind`.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == s)
    }
    /// Context only (never primary evidence): every kind ending in `_context`.
    pub fn context_only(self) -> bool {
        self.code().ends_with("_context")
    }
    /// Whether an item of this `kind` is context only, by the kind as it is written: the one rule
    /// for the validators' scope ([`EvidenceScope::of`]) and for the answer schema
    /// ([`crate::inference::gate_request::gate_scope`]), so that the two cannot disagree.
    pub fn kind_is_context_only(kind: &str) -> bool {
        Self::parse(kind).is_some_and(Self::context_only)
    }
    /// The layer code that names this whole item.
    pub fn layer(self) -> Layer {
        match self {
            ContextKind::CaseMembers => Layer::CaseMembers,
            ContextKind::BaselineContext => Layer::BaselineContext,
            ContextKind::HistoryContext => Layer::HistoryContext,
            ContextKind::NearbyContext => Layer::NearbyContext,
            ContextKind::NetworkContext => Layer::NetworkContext,
            ContextKind::DnsContext => Layer::DnsContext,
            ContextKind::ExplainContext => Layer::ExplainContext,
            ContextKind::RulesContext => Layer::RulesContext,
        }
    }
    fn shape(self) -> T {
        match self {
            ContextKind::CaseMembers => schema::CASE_MEMBERS,
            ContextKind::BaselineContext => schema::BASELINE_CONTEXT,
            ContextKind::HistoryContext => schema::HISTORY_CONTEXT,
            ContextKind::NearbyContext => schema::NEARBY_CONTEXT,
            ContextKind::NetworkContext => schema::NETWORK_CONTEXT,
            ContextKind::DnsContext => schema::DNS_CONTEXT,
            ContextKind::ExplainContext => schema::EXPLAIN_CONTEXT,
            ContextKind::RulesContext => schema::RULES_CONTEXT,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Times.
// ---------------------------------------------------------------------------------------------

fn utc(seconds: i64) -> AiResult<time::OffsetDateTime> {
    let t = time::OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| AiError::rejected("invalid_evidence_time"))?;
    ensure((1970..=9999).contains(&t.year()), "invalid_evidence_time")?;
    Ok(t)
}

/// `YYYY-MM-DDTHH:MM:SSZ` of unix seconds.
pub fn iso_time(seconds: i64) -> AiResult<String> {
    Ok(format!("{}T{}", iso_day(seconds)?, clock(utc(seconds)?)))
}

/// `YYYY-MM-DD` of unix seconds.
pub fn iso_day(seconds: i64) -> AiResult<String> {
    let t = utc(seconds)?;
    Ok(format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day()))
}

fn clock(t: time::OffsetDateTime) -> String {
    format!("{:02}:{:02}:{:02}Z", t.hour(), t.minute(), t.second())
}

/// `HH:MM:SSZ` of unix seconds.
pub fn iso_clock(seconds: i64) -> AiResult<String> {
    Ok(clock(utc(seconds)?))
}

/// A time relative to the seed: `+0s`, `-4m25s`, `+1h2m3s` (at most 999,999 hours).
pub fn relative(seconds: i64) -> AiResult<String> {
    ensure(seconds.unsigned_abs() < 3_600 * 1_000_000, "invalid_evidence_time")?;
    let sign = if seconds < 0 { '-' } else { '+' };
    let s = seconds.unsigned_abs();
    let (h, m, sec) = (s / 3600, s / 60 % 60, s % 60);
    let mut out = String::from(sign);
    if h > 0 {
        out.push_str(&format!("{h}h"));
    }
    if m > 0 {
        out.push_str(&format!("{m}m"));
    }
    if sec > 0 || (h == 0 && m == 0) {
        out.push_str(&format!("{sec}s"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Builders.
// ---------------------------------------------------------------------------------------------

/// The six-member head of the seed. Every context item gets the same device, time and severity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHead {
    /// The case's own event id (letters, digits, `_` and `-`, at most 120; never `E<n>`).
    pub event_id: String,
    /// `asset-<agent id>`, `unmapped-<8 hex>`, or `network` for a flow alert.
    pub device_id: String,
    /// The event's time, unix seconds (shown as `YYYY-MM-DDTHH:MM:SSZ`).
    pub time: i64,
    /// The case's severity.
    pub severity: Severity,
}

/// The rule that raised the case (`rule` of every seed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleFacts {
    /// Rule id.
    pub id: String,
    /// Our plain name for it (at most 120, printable ASCII).
    pub says: String,
    /// Its groups (codes, at most 3).
    pub groups: Vec<String>,
    /// Its level, 0 to 16.
    pub level: u8,
}

impl RuleFacts {
    fn to_value(&self) -> Value {
        obj([
            ("id", Value::from(self.id.as_str())),
            ("says", Value::from(self.says.as_str())),
            ("groups", str_array(self.groups.iter().cloned())),
            ("level", Value::from(i64::from(self.level))),
        ])
    }
}

/// Collects one item's members: codes and numbers as given, text from the watched machine
/// cleaned and under `untrusted`, and the item's `cut` and `non_ascii`.
#[derive(Default)]
struct Writer {
    non_ascii: usize,
    cut: bool,
}

impl Writer {
    fn take(&mut self, c: Cleaned) -> Value {
        self.non_ascii += c.non_ascii;
        self.cut |= c.cut;
        Value::from(c.text)
    }
    fn text(&mut self, map: &mut Map, key: &str, raw: Option<&str>, max: usize) {
        if let Some(raw) = raw {
            map.insert(key.into(), self.take(clean::clean(raw, max)));
        }
    }
    fn finish(self, mut message: Map) -> Map {
        if self.cut {
            message.insert("cut".into(), Value::Bool(true));
        }
        if self.non_ascii > 0 {
            message.insert("non_ascii".into(), Value::from(self.non_ascii));
        }
        message
    }
}

fn put<V: Into<Value>>(map: &mut Map, key: &str, value: Option<V>) {
    if let Some(v) = value {
        map.insert(key.into(), v.into());
    }
}

fn addr(ip: IpAddr) -> Value {
    Value::from(ip.to_string())
}

fn seed_message(rule: &RuleFacts, what: Map, untrusted: Map, writer: Writer) -> Map {
    let mut message = Map::new();
    message.insert("rule".into(), rule.to_value());
    message.insert("what".into(), Value::Object(what));
    if !untrusted.is_empty() {
        message.insert(schema::UNTRUSTED.into(), Value::Object(untrusted));
    }
    writer.finish(message)
}

/// What every sensor seed says about where it came from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    /// `journal`, `tail`, `audit`, `file_watch`, ... (a code).
    pub source: Option<String>,
    /// The record's writer was verified by the sensor.
    pub writer_verified: Option<bool>,
}

fn origin(what: &mut Map, o: &Origin) {
    put(what, "source", o.source.as_deref());
    put(what, "writer_verified", o.writer_verified);
}

/// A seed's line. `None` when the sensor sent no text: the seed then says `text_omitted: true`
/// and the document names `line` in `not_shown` (`sensor_sent_no_text`).
fn line(what: &mut Map, untrusted: &mut Map, w: &mut Writer, line: Option<&str>) {
    match line {
        Some(l) => w.text(untrusted, "line", Some(l), schema::LINE_MAX),
        None => {
            what.insert("text_omitted".into(), Value::Bool(true));
        }
    }
}

/// A login or session (`login`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    /// `accepted`, `failed`, `invalid_user`, `session_opened` or `session_closed`.
    pub outcome: String,
    /// `publickey`, `password`, ... (a code).
    pub method: Option<String>,
    /// The source address, when checked.
    pub source_address: Option<IpAddr>,
    /// The source is not in the site's networks.
    pub address_outside: Option<bool>,
    /// Where it came from.
    pub origin: Origin,
    /// The account as the line names it. For `failed` and `invalid_user` it is shown only when
    /// it looks like an account name ([`clean::clean_account`]).
    pub account: Option<String>,
    /// The line with its header removed (the manager removes the header), or `None`.
    pub line: Option<String>,
}

/// A privilege change (`privilege_change`: sudo, su, pkexec).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivilegeChange {
    /// `command_run`, `wrong_password` or `not_allowed`.
    pub outcome: String,
    /// `sudo`, `su` or `pkexec`.
    pub program: String,
    /// Arguments the argument policy removed.
    pub parts_removed: Option<u64>,
    /// Where it came from.
    pub origin: Origin,
    /// The account.
    pub account: Option<String>,
    /// The account run as.
    pub run_as: Option<String>,
    /// The command **after** the argument policy: the manager applies the policy; here it is
    /// only cleaned and bounded.
    pub command: Option<String>,
    /// The working folder.
    pub cwd: Option<String>,
    /// The terminal.
    pub tty: Option<String>,
    /// The line, or `None`.
    pub line: Option<String>,
    /// The command exactly as it appears in `line`, when the policy changed it. Each occurrence
    /// in the line is replaced by `command` before cleaning. When it is given and not found in
    /// the line, the line is not shown (it could carry what the policy removed).
    pub command_in_line: Option<String>,
}

/// A program start from the audit reader (`program_start`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProgramStart {
    /// The call succeeded. A record without an outcome is given with
    /// [`SeedFacts::program_start`] and `None`, and this member is then not read.
    pub success: bool,
    /// Exit code.
    pub exit: Option<i64>,
    /// Process id (audit `process.pid`). Omitted when absent.
    pub pid: Option<u32>,
    /// Parent process id (audit `process.ppid`). Omitted when absent.
    pub ppid: Option<u32>,
    /// uid.
    pub uid: Option<u32>,
    /// euid.
    pub euid: Option<u32>,
    /// auid.
    pub auid: Option<u32>,
    /// Audit session.
    pub session: Option<u32>,
    /// Audit key.
    pub key: Option<String>,
    /// Record types (codes).
    pub record_types: Vec<String>,
    /// Arguments sent complete.
    pub args_complete: Option<u64>,
    /// Arguments the sensor redacted.
    pub args_redacted: Option<u64>,
    /// Where it came from.
    pub origin: Origin,
    /// Executable path.
    pub exe: Option<String>,
    /// Command name.
    pub comm: Option<String>,
    /// Arguments as the sensor sent them (at most 8 shown, each at most 64).
    pub args: Vec<String>,
    /// Working folder.
    pub cwd: Option<String>,
    /// Terminal.
    pub tty: Option<String>,
}

/// A watched file changed (`file_change`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileChange {
    /// `added`, `modified`, `removed`, ... (a code).
    pub change: String,
    /// The file group: `systemd`, `cron`, `ssh`, ...
    pub group: Option<String>,
    /// Changed attributes (codes).
    pub changed: Vec<String>,
    /// Size before.
    pub size_before: Option<u64>,
    /// Size after.
    pub size_after: Option<u64>,
    /// Mode before, as `-rw-r--r--`.
    pub mode_before: Option<String>,
    /// Mode after.
    pub mode_after: Option<String>,
    /// Owner id before.
    pub owner_uid_before: Option<u32>,
    /// Owner id after.
    pub owner_uid_after: Option<u32>,
    /// The content was hashed (the hashes themselves are never shown).
    pub content_hashed: Option<bool>,
    /// Where it came from.
    pub origin: Origin,
    /// The file's path.
    pub path: Option<String>,
    /// The watched root.
    pub root: Option<String>,
}

/// A line from a tailed file (`log_line`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogLine {
    /// The decoder.
    pub decoder: String,
    /// Decoded status (for example an HTTP status).
    pub status: Option<u32>,
    /// Decoded method.
    pub method: Option<String>,
    /// Decoded, checked address.
    pub address: Option<IpAddr>,
    /// Where it came from.
    pub origin: Origin,
    /// The file.
    pub file: Option<String>,
    /// The URL; shown without query and fragment, and cut the same way inside `line`.
    pub url: Option<String>,
    /// The line, or `None`.
    pub line: Option<String>,
}

/// A network flow alert (`flow_alert`). Its machine is [`Machine::network`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowAlert {
    /// Alert type (a code).
    pub kind: String,
    /// The type's fixed words.
    pub words: Option<String>,
    /// Source address.
    pub source_address: Option<IpAddr>,
    /// Destination address.
    pub destination_address: Option<IpAddr>,
    /// Port.
    pub port: Option<u16>,
    /// Networks named by the site's `[flow]`.
    pub networks: Vec<String>,
    /// Counts by code.
    pub counts: Vec<(String, u64)>,
    /// The list the address is on.
    pub list: Option<String>,
    /// Transport (`tcp`, `udp`, `icmp`, `icmpv6`), when the exporter said (Wave 39D).
    pub transport: Option<String>,
    /// Source port, when the triggering record had one.
    pub source_port: Option<u16>,
    /// Packets of the triggering record.
    pub packets: Option<u64>,
    /// Bytes of the triggering record.
    pub bytes: Option<u64>,
    /// The exporter's direction (`ingress`, `egress`).
    pub direction: Option<String>,
    /// TCP flags of the triggering record.
    pub tcp_flags: Option<u8>,
    /// Input interface index.
    pub in_if: Option<u32>,
    /// Output interface index.
    pub out_if: Option<u32>,
}

/// A gateway device event (`gateway_event`). Never any free text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayEvent {
    /// Fixed class.
    pub class: String,
    /// Fixed name.
    pub name: String,
    /// Category.
    pub category: Option<String>,
    /// Action.
    pub action: Option<String>,
    /// Source address.
    pub source_address: Option<IpAddr>,
    /// Destination address.
    pub destination_address: Option<IpAddr>,
    /// Source port.
    pub source_port: Option<u16>,
    /// Destination port.
    pub destination_port: Option<u16>,
    /// The gateway IPS signature id of a class-200 detection, when the event carries one.
    pub ips_signature_id: Option<String>,
    /// Transport (`tcp`, `udp`, ...), when the event carries one (Wave 39D).
    pub transport: Option<String>,
}

/// A storage audit event (`storage_audit`). Never any free text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageAudit {
    /// Service.
    pub service: String,
    /// Event name.
    pub event: String,
    /// Success.
    pub success: Option<bool>,
    /// Endpoint.
    pub endpoint: Option<String>,
}

/// The free text of an imported alert, as the matching sensor kind would carry it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportedText {
    /// Account.
    pub account: Option<String>,
    /// Run as.
    pub run_as: Option<String>,
    /// Command, after the argument policy.
    pub command: Option<String>,
    /// Working folder.
    pub cwd: Option<String>,
    /// Terminal.
    pub tty: Option<String>,
    /// Executable.
    pub exe: Option<String>,
    /// Path.
    pub path: Option<String>,
    /// File.
    pub file: Option<String>,
    /// URL (without query and fragment).
    pub url: Option<String>,
    /// The line from their `full_log`.
    pub line: Option<String>,
}

/// The old system's alert (`imported_alert`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedAlert {
    /// The sensor kind it is like (`login`, `privilege_change`, `program_start`, `file_change`,
    /// `log_line`).
    pub like: SeedKind,
    /// Their rule id.
    pub their_rule: String,
    /// Their level.
    pub their_level: u8,
    /// Their groups.
    pub groups: Vec<String>,
    /// Their decoder.
    pub decoder: Option<String>,
    /// Their location.
    pub location: Option<String>,
    /// Their description (at most 160, printable ASCII).
    pub says_imported: Option<String>,
    /// Their text.
    pub text: ImportedText,
}

/// The seed's facts, one of the case kinds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedFacts {
    /// `login`.
    Login(Login),
    /// `privilege_change`.
    PrivilegeChange(PrivilegeChange),
    /// `program_start`.
    ProgramStart(ProgramStart),
    /// `program_start` from a record that carries no outcome: the document leaves `success`
    /// out, and the struct's own `success` is not read. Made by [`SeedFacts::program_start`].
    ProgramStartNoOutcome(ProgramStart),
    /// `file_change`.
    FileChange(FileChange),
    /// `log_line`.
    LogLine(LogLine),
    /// `flow_alert`.
    FlowAlert(FlowAlert),
    /// `gateway_event`.
    GatewayEvent(GatewayEvent),
    /// `storage_audit`.
    StorageAudit(StorageAudit),
    /// `imported_alert`.
    ImportedAlert(ImportedAlert),
}

impl SeedFacts {
    /// A program start whose outcome may be unknown: `Some(success)` is
    /// [`SeedFacts::ProgramStart`] with `success` set, `None` is
    /// [`SeedFacts::ProgramStartNoOutcome`] (the audit record carried no outcome, and the
    /// document simply leaves `success` out).
    pub fn program_start(mut facts: ProgramStart, success: Option<bool>) -> Self {
        match success {
            Some(success) => {
                facts.success = success;
                SeedFacts::ProgramStart(facts)
            }
            None => SeedFacts::ProgramStartNoOutcome(facts),
        }
    }

    /// Its kind.
    pub fn kind(&self) -> SeedKind {
        match self {
            SeedFacts::Login(_) => SeedKind::Login,
            SeedFacts::PrivilegeChange(_) => SeedKind::PrivilegeChange,
            SeedFacts::ProgramStart(_) | SeedFacts::ProgramStartNoOutcome(_) => SeedKind::ProgramStart,
            SeedFacts::FileChange(_) => SeedKind::FileChange,
            SeedFacts::LogLine(_) => SeedKind::LogLine,
            SeedFacts::FlowAlert(_) => SeedKind::FlowAlert,
            SeedFacts::GatewayEvent(_) => SeedKind::GatewayEvent,
            SeedFacts::StorageAudit(_) => SeedKind::StorageAudit,
            SeedFacts::ImportedAlert(_) => SeedKind::ImportedAlert,
        }
    }

    /// The `message` object, and why the seed's line is not shown when it is not: the sensor
    /// sent none, or (a privilege change) it could carry what the argument policy removed.
    fn message(&self, rule: &RuleFacts) -> (Map, Option<Why>) {
        let mut withheld = false;
        let (mut what, mut untrusted, mut w) = (Map::new(), Map::new(), Writer::default());
        match self {
            SeedFacts::Login(f) => {
                what.insert("outcome".into(), Value::from(f.outcome.as_str()));
                put(&mut what, "method", f.method.as_deref());
                put(&mut what, "source_address", f.source_address.map(addr));
                put(&mut what, "address_outside", f.address_outside);
                origin(&mut what, &f.origin);
                if let Some(account) = &f.account {
                    let shown = if login_failed(&f.outcome) {
                        clean::clean_account(account)
                    } else {
                        clean::clean(account, schema::ACCOUNT_TEXT_MAX)
                    };
                    untrusted.insert("account".into(), w.take(shown));
                }
                line(&mut what, &mut untrusted, &mut w, f.line.as_deref());
            }
            SeedFacts::PrivilegeChange(f) => {
                what.insert("outcome".into(), Value::from(f.outcome.as_str()));
                what.insert("program".into(), Value::from(f.program.as_str()));
                put(&mut what, "parts_removed", f.parts_removed);
                origin(&mut what, &f.origin);
                w.text(&mut untrusted, "account", f.account.as_deref(), schema::ACCOUNT_TEXT_MAX);
                w.text(&mut untrusted, "run_as", f.run_as.as_deref(), schema::ACCOUNT_TEXT_MAX);
                w.text(&mut untrusted, "command", f.command.as_deref(), schema::COMMAND_MAX);
                w.text(&mut untrusted, "cwd", f.cwd.as_deref(), schema::CWD_MAX);
                w.text(&mut untrusted, "tty", f.tty.as_deref(), schema::TTY_MAX);
                // The line shows the command in its shown form, never what the policy removed.
                let shown_line = match (&f.line, &f.command_in_line, &f.command) {
                    (Some(l), Some(raw), Some(shown)) if !raw.is_empty() && raw != shown => {
                        l.contains(raw.as_str()).then(|| l.replace(raw.as_str(), shown))
                    }
                    (Some(_), Some(raw), None) if !raw.is_empty() => None,
                    (l, _, _) => l.clone(),
                };
                match (shown_line, &f.line) {
                    (Some(l), _) => w.text(&mut untrusted, "line", Some(&l), schema::LINE_MAX),
                    // The sensor sent a line, but it could not be shown safely.
                    (None, Some(_)) => withheld = true,
                    (None, None) => {
                        what.insert("text_omitted".into(), Value::Bool(true));
                    }
                }
            }
            SeedFacts::ProgramStart(f) | SeedFacts::ProgramStartNoOutcome(f) => {
                if matches!(self, SeedFacts::ProgramStart(_)) {
                    what.insert("success".into(), Value::Bool(f.success));
                }
                put(&mut what, "exit", f.exit);
                put(&mut what, "pid", f.pid.map(i64::from));
                put(&mut what, "ppid", f.ppid.map(i64::from));
                put(&mut what, "uid", f.uid.map(i64::from));
                put(&mut what, "euid", f.euid.map(i64::from));
                put(&mut what, "auid", f.auid.map(i64::from));
                put(&mut what, "session", f.session.map(i64::from));
                put(&mut what, "key", f.key.as_deref());
                if !f.record_types.is_empty() {
                    what.insert("record_types".into(), str_array(f.record_types.iter().cloned()));
                }
                put(&mut what, "args_complete", f.args_complete);
                put(&mut what, "args_redacted", f.args_redacted);
                origin(&mut what, &f.origin);
                w.text(&mut untrusted, "exe", f.exe.as_deref(), schema::EXE_MAX);
                w.text(&mut untrusted, "comm", f.comm.as_deref(), schema::COMM_MAX);
                if !f.args.is_empty() {
                    let kept = f.args.get(..schema::ARGS_MAX.min(f.args.len())).unwrap_or_default();
                    let shown: Vec<Value> =
                        clean::clean_args(kept, schema::ARG_MAX).into_iter().map(|c| w.take(c)).collect();
                    w.cut |= f.args.len() > schema::ARGS_MAX;
                    untrusted.insert("args".into(), Value::Array(shown));
                }
                w.text(&mut untrusted, "cwd", f.cwd.as_deref(), schema::CWD_MAX);
                w.text(&mut untrusted, "tty", f.tty.as_deref(), schema::TTY_MAX);
            }
            SeedFacts::FileChange(f) => {
                what.insert("change".into(), Value::from(f.change.as_str()));
                put(&mut what, "group", f.group.as_deref());
                if !f.changed.is_empty() {
                    what.insert("changed".into(), str_array(f.changed.iter().cloned()));
                }
                put(&mut what, "size_before", f.size_before);
                put(&mut what, "size_after", f.size_after);
                put(&mut what, "mode_before", f.mode_before.as_deref());
                put(&mut what, "mode_after", f.mode_after.as_deref());
                put(&mut what, "owner_uid_before", f.owner_uid_before.map(i64::from));
                put(&mut what, "owner_uid_after", f.owner_uid_after.map(i64::from));
                put(&mut what, "content_hashed", f.content_hashed);
                origin(&mut what, &f.origin);
                w.text(&mut untrusted, "path", f.path.as_deref(), schema::PATH_MAX);
                w.text(&mut untrusted, "root", f.root.as_deref(), schema::ROOT_MAX);
            }
            SeedFacts::LogLine(f) => {
                what.insert("decoder".into(), Value::from(f.decoder.as_str()));
                put(&mut what, "status", f.status.map(i64::from));
                put(&mut what, "method", f.method.as_deref());
                put(&mut what, "address", f.address.map(addr));
                origin(&mut what, &f.origin);
                w.text(&mut untrusted, "file", f.file.as_deref(), schema::FILE_MAX);
                if let Some(url) = &f.url {
                    untrusted.insert("url".into(), w.take(clean::clean_url(url, schema::URL_MAX)));
                }
                match &f.line {
                    Some(l) => {
                        let shown = clean::clean_line_with_url(l, f.url.as_deref(), schema::LINE_MAX);
                        untrusted.insert("line".into(), w.take(shown));
                    }
                    None => {
                        what.insert("text_omitted".into(), Value::Bool(true));
                    }
                }
            }
            SeedFacts::FlowAlert(f) => {
                what.insert("type".into(), Value::from(f.kind.as_str()));
                signals::stamp_seed(&f.kind, &mut what);
                put(&mut what, "words", f.words.as_deref());
                put(&mut what, "source_address", f.source_address.map(addr));
                put(&mut what, "destination_address", f.destination_address.map(addr));
                put(&mut what, "port", f.port.map(i64::from));
                if !f.networks.is_empty() {
                    what.insert("networks".into(), str_array(f.networks.iter().cloned()));
                }
                if !f.counts.is_empty() {
                    what.insert("counts".into(), counts(&f.counts));
                }
                w.text(&mut untrusted, "list", f.list.as_deref(), schema::LIST_MAX);
                put(&mut what, "transport", f.transport.as_deref().filter(|t| schema::is_code(t, 16)));
                put(&mut what, "source_port", f.source_port.map(i64::from));
                put(&mut what, "packets", f.packets.map(|n| n.min(schema::COUNT_MAX)));
                put(&mut what, "bytes", f.bytes.map(|n| n.min(schema::COUNT_MAX)));
                put(&mut what, "direction", f.direction.as_deref().filter(|d| schema::is_code(d, 16)));
                put(&mut what, "tcp_flags", f.tcp_flags.map(i64::from));
                put(&mut what, "in_if", f.in_if.map(i64::from));
                put(&mut what, "out_if", f.out_if.map(i64::from));
            }
            SeedFacts::GatewayEvent(f) => {
                what.insert("class".into(), Value::from(f.class.as_str()));
                what.insert("name".into(), Value::from(f.name.as_str()));
                put(&mut what, "category", f.category.as_deref());
                put(&mut what, "action", f.action.as_deref());
                put(&mut what, "source_address", f.source_address.map(addr));
                put(&mut what, "destination_address", f.destination_address.map(addr));
                put(&mut what, "source_port", f.source_port.map(i64::from));
                put(&mut what, "destination_port", f.destination_port.map(i64::from));
                put(&mut what, "ips_signature_id", f.ips_signature_id.as_deref());
                put(&mut what, "transport", f.transport.as_deref().filter(|t| schema::is_code(t, 16)));
            }
            SeedFacts::StorageAudit(f) => {
                what.insert("service".into(), Value::from(f.service.as_str()));
                what.insert("event".into(), Value::from(f.event.as_str()));
                put(&mut what, "success", f.success);
                put(&mut what, "endpoint", f.endpoint.as_deref());
            }
            SeedFacts::ImportedAlert(f) => {
                what.insert("like".into(), Value::from(f.like.code()));
                what.insert("their_rule".into(), Value::from(f.their_rule.as_str()));
                what.insert("their_level".into(), Value::from(i64::from(f.their_level)));
                if !f.groups.is_empty() {
                    what.insert("groups".into(), str_array(f.groups.iter().cloned()));
                }
                put(&mut what, "decoder", f.decoder.as_deref());
                put(&mut what, "location", f.location.as_deref());
                put(&mut what, "says_imported", f.says_imported.as_deref());
                let t = &f.text;
                w.text(&mut untrusted, "account", t.account.as_deref(), schema::ACCOUNT_TEXT_MAX);
                w.text(&mut untrusted, "run_as", t.run_as.as_deref(), schema::ACCOUNT_TEXT_MAX);
                w.text(&mut untrusted, "command", t.command.as_deref(), schema::COMMAND_MAX);
                w.text(&mut untrusted, "cwd", t.cwd.as_deref(), schema::CWD_MAX);
                w.text(&mut untrusted, "tty", t.tty.as_deref(), schema::TTY_MAX);
                w.text(&mut untrusted, "exe", t.exe.as_deref(), schema::EXE_MAX);
                w.text(&mut untrusted, "path", t.path.as_deref(), schema::PATH_MAX);
                w.text(&mut untrusted, "file", t.file.as_deref(), schema::FILE_MAX);
                if let Some(url) = &t.url {
                    untrusted.insert("url".into(), w.take(clean::clean_url(url, schema::URL_MAX)));
                }
                match &t.line {
                    Some(l) => {
                        let shown = clean::clean_line_with_url(l, t.url.as_deref(), schema::LINE_MAX);
                        untrusted.insert("line".into(), w.take(shown));
                    }
                    None => {
                        what.insert("text_omitted".into(), Value::Bool(true));
                    }
                }
            }
        }
        let why = if what.get("text_omitted").and_then(Value::as_bool) == Some(true) {
            Some(Why::SensorSentNoText)
        } else if withheld {
            Some(Why::NotAvailable)
        } else {
            None
        };
        (seed_message(rule, what, untrusted, w), why)
    }
}

fn login_failed(outcome: &str) -> bool {
    matches!(outcome, "failed" | "invalid_user")
}

fn counts(pairs: &[(String, u64)]) -> Value {
    Value::Object(pairs.iter().map(|(k, v)| (k.clone(), Value::from(*v))).collect())
}

/// The seed: its head, its rule and its facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    /// Head.
    pub head: SeedHead,
    /// Rule.
    pub rule: RuleFacts,
    /// Facts of its kind.
    pub facts: SeedFacts,
}

/// One case member (`case_members.members`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Seconds relative to the seed.
    pub at: i64,
    /// What part it is, in the manager's words (`command`, `session opened`, `file change`).
    pub part: String,
    /// Its rule id.
    pub rule: String,
    /// A file member's path.
    pub path: Option<String>,
}

/// `case_members`: other lines of the same case (only with more than one member).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseMembers {
    /// Members in the case.
    pub count: u64,
    /// First member, unix seconds.
    pub first: i64,
    /// Last member, unix seconds.
    pub last: i64,
    /// Members in order; at most 6 are shown, then `more`. Given alone (as
    /// [`Context::CaseMembers`]), `more` is how many of this list are past the sixth; with
    /// [`CaseMembers::with_more`] the caller lists at most six and says how many more there are.
    pub members: Vec<Member>,
    /// Members covered by an announcement.
    pub announced: Option<u64>,
}

impl CaseMembers {
    /// The item with an explicit count of the members not listed: the document's `more` is
    /// `more` plus any listed past the sixth, so the caller need not pad `members` with
    /// members that are never read. `more` 0 gives the same document as
    /// [`Context::CaseMembers`].
    pub fn with_more(self, more: u64) -> Context {
        Context::CaseMembersMore(self, more)
    }
}

/// `baseline_context.same_combination`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SameCombination {
    /// Times seen on this machine.
    pub seen: u64,
    /// First seen, unix seconds (shown as a day).
    pub first: Option<i64>,
    /// Last seen, unix seconds (shown as a day).
    pub last: Option<i64>,
    /// Hours (UTC) it is seen in. Give every hour it was seen in (0 to 23), in any order:
    ///
    /// - at most 6 different hours are shown as the list `hours_utc` (exactly as given when
    ///   the list has at most 6 entries);
    /// - more than 6 different hours are shown as `hours_spread: "many"` and no list, so the
    ///   model can tell "seen at many hours of the day" from "hours unknown" for a few tokens;
    /// - an empty list shows neither: the hours are not known.
    ///
    /// Only `many` is ever written: a list present already says "few", which keeps every
    /// document of a caller that gives at most six hours as it was.
    pub hours_utc: Vec<u8>,
    /// Times it matched a routine binding.
    pub routine: Option<u64>,
}

/// One part of `baseline_context.each_part`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartSeen {
    /// `account`, `run_as`, `program`, `command`, `source_address`, `path` or `folder`.
    pub part: String,
    /// Times seen on this machine.
    pub seen: u64,
    /// First seen, unix seconds (shown as a day).
    pub first: Option<i64>,
}

/// `baseline_context.near_binding`: the closest routine binding (codes only; the binding's own
/// values are never shown).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearBinding {
    /// Binding kind.
    pub kind: String,
    /// Members that matched (codes).
    pub matched: Vec<String>,
    /// Members that differed (codes).
    pub differs: Vec<String>,
}

/// `baseline_context.announced`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announced {
    /// Marker code.
    pub marker: String,
    /// Reason code.
    pub reason: Option<String>,
    /// The window, unix seconds (shown as clock times).
    pub window: Option<(i64, i64)>,
    /// The new content hash matches the announcement.
    pub new_hash_matches: Option<bool>,
    /// The reason the announcement gives (at most 80).
    ///
    /// Departure from the design, which shows `owner_reason` beside the codes: an announcement
    /// can be made from the watched machine, so its reason is text that machine may have
    /// written, and it is shown under `untrusted`.
    pub owner_reason: Option<String>,
}

/// `baseline_context`: what is normal there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaselineContext {
    /// The same combination.
    pub same_combination: SameCombination,
    /// Each part on its own (at most 5).
    pub each_part: Vec<PartSeen>,
    /// The closest routine binding.
    pub near_binding: Option<NearBinding>,
    /// An announcement covering it.
    pub announced: Option<Announced>,
}

/// `history_context`: how earlier cases like this ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryContext {
    /// The window, days.
    pub window_days: u16,
    /// Cases of the same kind on this machine.
    pub same_kind_here: u64,
    /// Would close, by class.
    pub would_close: Vec<(String, u64)>,
    /// Stayed open.
    pub stayed_open: u64,
    /// The owner's sample review agreed.
    pub owner_agreed: u64,
    /// The owner's sample review disagreed.
    pub owner_disagreed: u64,
    /// Reopened.
    pub reopened: u64,
    /// Model answers by disposition.
    pub model: Vec<(String, u64)>,
}

impl HistoryContext {
    /// The item for a manager running in trial whose endings counted here are all endings that
    /// would have happened, none real: the document adds `trial: true`, so the model does not
    /// read them as real closings. Endings of both sorts are not marked (give them as
    /// [`Context::History`]).
    pub fn trial(self) -> Context {
        Context::HistoryTrial(self)
    }
}

/// One other case near this time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NearbyCase {
    /// Seconds relative to the seed.
    pub at: i64,
    /// Rule id.
    pub rule: String,
    /// Our plain name of the rule.
    pub says: String,
    /// First appearance.
    pub first_appearance: bool,
    /// Outcome code.
    pub outcome: Option<String>,
    /// Method code.
    pub method: Option<String>,
    /// Program code.
    pub program: Option<String>,
    /// Source address.
    pub source_address: Option<IpAddr>,
    /// Source outside the site's networks.
    pub address_outside: Option<bool>,
    /// The account (shown only when it looks like an account name).
    pub account: Option<String>,
}

/// Logins near this time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NearbyLogins {
    /// Accepted.
    pub accepted: u64,
    /// Failed.
    pub failed: u64,
    /// Sources (at most 3).
    pub sources: Vec<IpAddr>,
    /// Sources seen for the first time (at most 3).
    pub first_time_sources: Vec<IpAddr>,
}

/// `nearby_context`: around it in time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NearbyContext {
    /// Seconds before and after the seed.
    pub window: (i64, i64),
    /// Other cases (at most 4).
    pub other_cases: Vec<NearbyCase>,
    /// Logins.
    pub logins: Option<NearbyLogins>,
    /// Count of other enrolled machines that saw cases/alerts from the seed's source address in
    /// the same window (cross-host correlation; omitted when `None` or zero).
    pub same_source_other_machines: Option<u64>,
}

/// `network_context`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkContext {
    /// Seconds before and after the seed.
    pub window: (i64, i64),
    /// Records by kind.
    pub records: Vec<(String, u64)>,
    /// Remote endpoints (at most 3).
    pub top_remote: Vec<IpAddr>,
    /// Machine's prior 24h 15-minute `conn` 95th-percentile baseline (strictly before the seed
    /// window; omitted when insufficient history).
    pub baseline_conn_p95: Option<u64>,
    /// True when the current 15-minute `conn` count is sharply above the machine's prior 24h p95
    /// baseline (`conn > max(p95 * 3, p95 + 25)`).
    pub above_baseline: Option<bool>,
    /// Count of distinct remote endpoints in this window outside the site's own networks.
    pub outside_remotes: Option<u64>,
}

/// Which device the DNS server's summary claims held the address (`dns_context.holder`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsHolder {
    /// The controller's time-bracketed claim: this hardware address held it (lowercase colon
    /// form, checked). A claim, never proof of which device it was.
    Claimed(String),
    /// Listed, but the summary has no claim of which device held it.
    Unresolved,
    /// Not listed in a summary that lists every address that asked: no queries in its window.
    NotListed,
    /// Not listed, and the summary was cut short (or its device list is unavailable): unknown.
    Unknown,
}

impl DnsHolder {
    /// Wire code.
    pub fn code(&self) -> &'static str {
        match self {
            DnsHolder::Claimed(_) => "claimed",
            DnsHolder::Unresolved => "unresolved",
            DnsHolder::NotListed => "not_listed",
            DnsHolder::Unknown => "unknown",
        }
    }
}

/// Query counts of one address in the DNS summary's window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsCounts {
    /// Queries.
    pub queries: u64,
    /// Answers of "no such name".
    pub nxdomain: u64,
    /// Server failures.
    pub servfail: u64,
}

/// `dns_context`: what the DNS server's summary says about the machine's address. Context only,
/// never proof and never a reason to act: the summary holds counts and claims, no names asked
/// and no answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsContext {
    /// The machine's address.
    pub address: IpAddr,
    /// The summary's window (its last fifteen minutes) in seconds relative to the seed; its end
    /// is the summary's time.
    pub window: (i64, i64),
    /// The summary is older than the site's staleness limit at the time the document was made.
    pub stale: bool,
    /// Which device the summary claims held the address.
    pub holder: DnsHolder,
    /// The address's counts: `None` when unknown ([`DnsHolder::Unknown`]); zero when not listed.
    pub counts: Option<DnsCounts>,
    /// The summary's device list was cut short.
    pub devices_truncated: bool,
}

/// `rules_context`: what the rules alone concluded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RulesContext {
    /// First appearance of this rule on this machine.
    pub first_appearance: bool,
    /// Never-close reasons (codes, at most 6).
    pub never_close: Vec<String>,
    /// `Some(class)` when the closing step would close it, `None` when it stays open.
    pub would_close: Option<String>,
    /// The action step's shadow decision (a code).
    pub actions: String,
}

impl RulesContext {
    /// The item with the case's defense signals ([`signals`]): the document's `rules_context`
    /// adds `signals`. No signal gives the same document as [`Context::Rules`].
    pub fn with_signals(self, signals: DefenseSignals) -> Context {
        if signals.is_empty() { Context::Rules(self) } else { Context::RulesSignals(self, Box::new(signals)) }
    }
}

/// A context item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Context {
    /// `case_members`.
    CaseMembers(CaseMembers),
    /// `case_members` with an explicit count of the members not listed (made by
    /// [`CaseMembers::with_more`]).
    CaseMembersMore(CaseMembers, u64),
    /// `baseline_context`.
    Baseline(BaselineContext),
    /// `history_context`.
    History(HistoryContext),
    /// `history_context` whose endings are all trial endings, `trial: true` (made by
    /// [`HistoryContext::trial`]).
    HistoryTrial(HistoryContext),
    /// `nearby_context`.
    Nearby(NearbyContext),
    /// `network_context`.
    Network(NetworkContext),
    /// `dns_context`.
    Dns(DnsContext),
    /// `explain_context` ([`explain`]).
    Explain(ExplainContext),
    /// `rules_context`.
    Rules(RulesContext),
    /// `rules_context` with the case's defense signals (made by
    /// [`RulesContext::with_signals`]).
    RulesSignals(RulesContext, Box<DefenseSignals>),
}

fn window_rel((before, after): (i64, i64)) -> AiResult<Value> {
    Ok(Value::from(format!("{}..{}", relative(before)?, relative(after)?)))
}

fn addrs(list: &[IpAddr]) -> Value {
    Value::Array(list.iter().take(schema::SOURCES_MAX).map(|ip| addr(*ip)).collect())
}

impl Context {
    /// Its kind.
    pub fn kind(&self) -> ContextKind {
        match self {
            Context::CaseMembers(_) | Context::CaseMembersMore(..) => ContextKind::CaseMembers,
            Context::Baseline(_) => ContextKind::BaselineContext,
            Context::History(_) | Context::HistoryTrial(_) => ContextKind::HistoryContext,
            Context::Nearby(_) => ContextKind::NearbyContext,
            Context::Network(_) => ContextKind::NetworkContext,
            Context::Dns(_) => ContextKind::DnsContext,
            Context::Explain(_) => ContextKind::ExplainContext,
            Context::Rules(_) | Context::RulesSignals(..) => ContextKind::RulesContext,
        }
    }

    fn message(&self) -> AiResult<Map> {
        let mut m = Map::new();
        let mut w = Writer::default();
        match self {
            Context::CaseMembers(c) | Context::CaseMembersMore(c, _) => {
                m.insert("count".into(), Value::from(c.count));
                // With the day: a case can span midnight or days (review 2026-11-27, F9).
                m.insert("first".into(), Value::from(iso_time(c.first)?));
                m.insert("last".into(), Value::from(iso_time(c.last)?));
                let mut members = Vec::new();
                for member in c.members.iter().take(schema::MEMBERS_MAX) {
                    let mut one = Map::new();
                    one.insert("at".into(), Value::from(relative(member.at)?));
                    one.insert("part".into(), Value::from(member.part.as_str()));
                    one.insert("rule".into(), Value::from(member.rule.as_str()));
                    if let Some(path) = &member.path {
                        let mut u = Map::new();
                        u.insert("path".into(), w.take(clean::clean(path, schema::PATH_MAX)));
                        one.insert(schema::UNTRUSTED.into(), Value::Object(u));
                    }
                    members.push(Value::Object(one));
                }
                m.insert("members".into(), Value::Array(members));
                let given = if let Context::CaseMembersMore(_, n) = self { *n } else { 0 };
                let listed = u64::try_from(c.members.len().saturating_sub(schema::MEMBERS_MAX)).unwrap_or(u64::MAX);
                let more = listed.saturating_add(given).min(schema::COUNT_MAX);
                if more > 0 {
                    m.insert("more".into(), Value::from(more));
                }
                put(&mut m, "announced", c.announced);
            }
            Context::Baseline(b) => {
                let s = &b.same_combination;
                let mut same = Map::new();
                same.insert("seen".into(), Value::from(s.seen));
                put(&mut same, "first", s.first.map(iso_day).transpose()?);
                put(&mut same, "last", s.last.map(iso_day).transpose()?);
                let distinct: std::collections::BTreeSet<u8> = s.hours_utc.iter().copied().collect();
                if distinct.len() > schema::HOURS_MAX {
                    same.insert("hours_spread".into(), Value::from(schema::HOURS_MANY));
                } else if s.hours_utc.len() > schema::HOURS_MAX {
                    // More entries than shown, but few different hours: each once, in order.
                    same.insert("hours_utc".into(), Value::Array(distinct.iter().map(|h| Value::from(i64::from(*h))).collect()));
                } else if !s.hours_utc.is_empty() {
                    let hours = s.hours_utc.iter().map(|h| Value::from(i64::from(*h)));
                    same.insert("hours_utc".into(), Value::Array(hours.collect()));
                }
                put(&mut same, "routine", s.routine);
                m.insert("same_combination".into(), Value::Object(same));
                if !b.each_part.is_empty() {
                    let mut parts = Map::new();
                    for p in b.each_part.iter().take(schema::PARTS_MAX) {
                        let mut one = Map::new();
                        one.insert("seen".into(), Value::from(p.seen));
                        put(&mut one, "first", p.first.map(iso_day).transpose()?);
                        parts.insert(p.part.clone(), Value::Object(one));
                    }
                    m.insert("each_part".into(), Value::Object(parts));
                }
                m.insert(
                    "near_binding".into(),
                    b.near_binding.as_ref().map_or(Value::Null, |n| {
                        obj([
                            ("kind", Value::from(n.kind.as_str())),
                            ("matched", str_array(n.matched.iter().cloned())),
                            ("differs", str_array(n.differs.iter().cloned())),
                        ])
                    }),
                );
                let announced = match &b.announced {
                    None => Value::Null,
                    Some(a) => {
                        let mut one = Map::new();
                        one.insert("marker".into(), Value::from(a.marker.as_str()));
                        put(&mut one, "reason", a.reason.as_deref());
                        if let Some((from, to)) = a.window {
                            one.insert("window".into(), Value::from(format!("{}..{}", iso_time(from)?, iso_time(to)?)));
                        }
                        put(&mut one, "new_hash_matches", a.new_hash_matches);
                        if let Some(reason) = &a.owner_reason {
                            let mut u = Map::new();
                            u.insert("owner_reason".into(), w.take(clean::clean(reason, schema::OWNER_REASON_MAX)));
                            one.insert(schema::UNTRUSTED.into(), Value::Object(u));
                        }
                        Value::Object(one)
                    }
                };
                m.insert("announced".into(), announced);
            }
            Context::History(h) | Context::HistoryTrial(h) => {
                if matches!(self, Context::HistoryTrial(_)) {
                    m.insert("trial".into(), Value::Bool(true));
                }
                m.insert("window_days".into(), Value::from(h.window_days));
                m.insert("same_kind_here".into(), Value::from(h.same_kind_here));
                m.insert("would_close".into(), counts(&h.would_close));
                m.insert("stayed_open".into(), Value::from(h.stayed_open));
                m.insert("owner_agreed".into(), Value::from(h.owner_agreed));
                m.insert("owner_disagreed".into(), Value::from(h.owner_disagreed));
                m.insert("reopened".into(), Value::from(h.reopened));
                m.insert("model".into(), counts(&h.model));
            }
            Context::Nearby(n) => {
                m.insert("window".into(), window_rel(n.window)?);
                if !n.other_cases.is_empty() {
                    let mut cases = Vec::new();
                    for c in n.other_cases.iter().take(schema::NEARBY_CASES_MAX) {
                        let mut what = Map::new();
                        put(&mut what, "outcome", c.outcome.as_deref());
                        put(&mut what, "method", c.method.as_deref());
                        put(&mut what, "program", c.program.as_deref());
                        put(&mut what, "source_address", c.source_address.map(addr));
                        put(&mut what, "address_outside", c.address_outside);
                        let mut one = Map::new();
                        one.insert("at".into(), Value::from(relative(c.at)?));
                        one.insert("rule".into(), Value::from(c.rule.as_str()));
                        one.insert("says".into(), Value::from(c.says.as_str()));
                        one.insert("first_appearance".into(), Value::Bool(c.first_appearance));
                        one.insert("what".into(), Value::Object(what));
                        if let Some(account) = &c.account {
                            let mut u = Map::new();
                            u.insert("account".into(), w.take(clean::clean_account(account)));
                            one.insert(schema::UNTRUSTED.into(), Value::Object(u));
                        }
                        cases.push(Value::Object(one));
                    }
                    m.insert("other_cases".into(), Value::Array(cases));
                }
                if let Some(l) = &n.logins {
                    let mut one = Map::new();
                    one.insert("accepted".into(), Value::from(l.accepted));
                    one.insert("failed".into(), Value::from(l.failed));
                    one.insert("sources".into(), addrs(&l.sources));
                    if !l.first_time_sources.is_empty() {
                        one.insert("first_time_sources".into(), addrs(&l.first_time_sources));
                    }
                    m.insert("logins".into(), Value::Object(one));
                }
                if let Some(other) = n.same_source_other_machines.filter(|&c| c > 0) {
                    m.insert("same_source_other_machines".into(), Value::from(other.min(schema::COUNT_MAX)));
                }
            }
            Context::Network(n) => {
                m.insert("window".into(), window_rel(n.window)?);
                m.insert("records".into(), counts(&n.records));
                m.insert("top_remote".into(), addrs(&n.top_remote));
                if let Some(p95) = n.baseline_conn_p95 {
                    m.insert("baseline_conn_p95".into(), Value::from(p95.min(schema::COUNT_MAX)));
                }
                if let Some(above) = n.above_baseline {
                    m.insert("above_baseline".into(), Value::Bool(above));
                }
                if let Some(outside) = n.outside_remotes {
                    m.insert("outside_remotes".into(), Value::from(outside.min(schema::COUNT_MAX)));
                }
            }
            Context::Dns(d) => {
                m.insert("address".into(), addr(d.address));
                m.insert("window".into(), window_rel(d.window)?);
                m.insert("stale".into(), Value::Bool(d.stale));
                m.insert("assurance".into(), Value::from(schema::DNS_ASSURANCE));
                m.insert("holder".into(), Value::from(d.holder.code()));
                if let DnsHolder::Claimed(mac) = &d.holder {
                    ensure(schema::is_mac(mac), "invalid_evidence_member")?;
                    m.insert("mac_claim".into(), Value::from(mac.as_str()));
                }
                if let Some(c) = d.counts {
                    m.insert("queries".into(), Value::from(c.queries.min(schema::COUNT_MAX)));
                    m.insert("nxdomain".into(), Value::from(c.nxdomain.min(schema::COUNT_MAX)));
                    m.insert("servfail".into(), Value::from(c.servfail.min(schema::COUNT_MAX)));
                }
                if d.devices_truncated {
                    m.insert("devices_truncated".into(), Value::Bool(true));
                }
            }
            Context::Explain(e) => {
                m = e.message(&mut w)?;
            }
            Context::Rules(r) | Context::RulesSignals(r, _) => {
                m.insert("first_appearance".into(), Value::Bool(r.first_appearance));
                m.insert("never_close".into(), str_array(r.never_close.iter().cloned()));
                match &r.would_close {
                    Some(class) => {
                        m.insert("closing".into(), Value::from("would_close"));
                        m.insert("class".into(), Value::from(class.as_str()));
                    }
                    None => {
                        m.insert("closing".into(), Value::from("stays_open"));
                    }
                }
                m.insert("actions".into(), Value::from(r.actions.as_str()));
                if let Context::RulesSignals(_, s) = self {
                    m.insert("signals".into(), Value::Object(s.message(&mut w)?));
                }
            }
        }
        Ok(w.finish(m))
    }
}

// ---------------------------------------------------------------------------------------------
// The document.
// ---------------------------------------------------------------------------------------------

/// One item's id and kind, as the request lists them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemRef {
    /// `event_id`: the seed's own, then `E2` to `En`.
    pub event_id: String,
    /// `kind`.
    pub kind: String,
}

/// A checked evidence version 2 document.
#[derive(Clone, Debug, PartialEq)]
pub struct EvidenceV2 {
    data: Value,
    items: Vec<ItemRef>,
    fingerprint: String,
}

fn plain_event_id(s: &str) -> bool {
    (1..=120).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `E` followed by digits: the form of a context item's id, never a seed's.
fn alias_like(s: &str) -> bool {
    s.strip_prefix('E').is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

fn device_ok(s: &str) -> bool {
    s == NETWORK
        || s.strip_prefix("unmapped-").is_some_and(|h| crate::util::is_lower_hex(h, 8))
        || s.strip_prefix("asset-")
            .is_some_and(|id| (1..=100).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

fn severity_code(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

impl EvidenceV2 {
    /// Build a document from the seed, the context layers the manager has, and what it left
    /// out. Context items are put in the fixed order and numbered `E2` to `En`; a kind given
    /// twice is refused (`duplicate_evidence_item`). A seed whose sensor sent no line gets
    /// `{layer: "line", why: "sensor_sent_no_text"}` in `not_shown` when it is not there yet,
    /// and a sudo line that could not be shown without what the policy removed gets
    /// `{layer: "line", why: "not_available"}`.
    /// The result is checked as [`EvidenceV2::from_value`] checks a document.
    pub fn build(machine: &Machine, seed: &Seed, context: &[Context], not_shown: &[NotShown]) -> AiResult<Self> {
        let mut context: Vec<&Context> = context.iter().collect();
        context.sort_by_key(|c| c.kind());
        ensure(context.windows(2).all(|w| matches!(w, [a, b] if a.kind() != b.kind())), "duplicate_evidence_item")?;
        let head = &seed.head;
        let time = iso_time(head.time)?;
        let severity = severity_code(head.severity);
        let item = |id: &str, kind: &str, message: &Map| {
            obj([
                ("event_id", Value::from(id)),
                ("device_id", Value::from(head.device_id.as_str())),
                ("time", Value::from(time.as_str())),
                ("severity", Value::from(severity)),
                ("kind", Value::from(kind)),
                ("message", Value::from(canonical(&Value::Object(message.clone())))),
            ])
        };
        let (seed_message, line_why) = seed.facts.message(&seed.rule);
        let mut items = vec![item(&head.event_id, seed.facts.kind().code(), &seed_message)];
        for (i, c) in context.iter().enumerate() {
            items.push(item(&format!("E{}", i + 2), c.kind().code(), &c.message()?));
        }
        let mut not_shown = not_shown.to_vec();
        if let Some(why) = line_why
            && !not_shown.iter().any(|n| n.layer == Layer::Line)
        {
            not_shown.push(NotShown::new(Layer::Line, why));
        }
        let data = obj([
            ("evidence_version", Value::from(EVIDENCE_VERSION)),
            ("machine", machine.to_value()),
            ("not_shown", Value::Array(not_shown.iter().map(|n| n.to_value()).collect())),
            ("items", Value::Array(items)),
        ]);
        Self::from_value(&data)
    }

    /// Check a whole document strictly: exactly the four top members, `evidence_version` 2,
    /// the machine, `not_shown` codes, and every item in the gate's six-member shape with one
    /// device, one time and one severity, the seed first under its own id and the context items
    /// `E2` to `En` in the fixed order, each `message` compact canonical JSON text that matches
    /// its kind's table, free text only under `untrusted`.
    pub fn from_value(value: &Value) -> AiResult<Self> {
        let top = crate::util::exact_keys(value, &TOP_KEYS).map_err(|_| AiError::rejected("invalid_evidence_document"))?;
        ensure(top.get("evidence_version").and_then(Value::as_i64) == Some(EVIDENCE_VERSION), "invalid_evidence_version")?;
        let machine = Machine::from_value(top.get("machine").unwrap_or(&Value::Null))?;
        let Some(Value::Array(not_shown)) = top.get("not_shown") else { return reject("invalid_evidence_not_shown") };
        ensure(not_shown.len() <= MAX_NOT_SHOWN, "invalid_evidence_not_shown")?;
        let mut left_out = Vec::new();
        for n in not_shown {
            let m = crate::util::exact_keys(n, &["layer", "why"]).map_err(|_| AiError::rejected("invalid_evidence_not_shown"))?;
            let layer = m.get("layer").and_then(Value::as_str).and_then(Layer::parse);
            let why = m.get("why").and_then(Value::as_str).and_then(Why::parse);
            let (Some(layer), Some(_)) = (layer, why) else { return reject("invalid_evidence_not_shown") };
            ensure(!left_out.contains(&layer), "invalid_evidence_not_shown")?;
            left_out.push(layer);
        }
        let Some(Value::Array(items)) = top.get("items") else { return reject("invalid_evidence_items") };
        ensure((1..=MAX_ITEMS).contains(&items.len()), "invalid_evidence_items")?;
        let mut refs = Vec::with_capacity(items.len());
        let (mut device, mut time, mut severity) = (None, None, None);
        let mut last_context: Option<ContextKind> = None;
        for (index, item) in items.iter().enumerate() {
            let m = crate::util::exact_keys(item, &ITEM_KEYS).map_err(|_| AiError::rejected("invalid_evidence_item"))?;
            let text = |k: &str| m.get(k).and_then(Value::as_str).ok_or(AiError::rejected("invalid_evidence_item"));
            let (id, dev, at, sev, kind, message) =
                (text("event_id")?, text("device_id")?, text("time")?, text("severity")?, text("kind")?, text("message")?);
            ensure(device_ok(dev) && schema::is_time(at) && SEVERITIES.contains(&sev), "invalid_evidence_item")?;
            ensure(
                *device.get_or_insert(dev) == dev && *time.get_or_insert(at) == at && *severity.get_or_insert(sev) == sev,
                "evidence_items_differ",
            )?;
            ensure(message.len() <= MAX_DOCUMENT_BYTES, "invalid_evidence_message")?;
            let limits = spud_proto::strict::Limits::with_max_bytes(MAX_DOCUMENT_BYTES);
            let parsed = spud_proto::strict::parse(message.as_bytes(), &limits)
                .map_err(|_| AiError::rejected("invalid_evidence_message"))?;
            ensure(parsed.as_object().is_some() && canonical(&parsed) == message, "invalid_evidence_message")?;
            if index == 0 {
                let seed = SeedKind::parse(kind).ok_or(AiError::rejected("invalid_evidence_seed"))?;
                ensure(plain_event_id(id) && !alias_like(id), "invalid_evidence_seed")?;
                schema::check(&parsed, &seed.shape(), false)?;
                check_seed(seed, &parsed, dev, &machine, &left_out)?;
            } else {
                let ctx = ContextKind::parse(kind).ok_or(AiError::rejected("invalid_evidence_item"))?;
                ensure(id == format!("E{}", index + 1), "invalid_evidence_item_id")?;
                ensure(last_context.is_none_or(|last| last < ctx), "invalid_evidence_item_order")?;
                ensure(!left_out.contains(&ctx.layer()), "invalid_evidence_not_shown")?;
                last_context = Some(ctx);
                schema::check(&parsed, &ctx.shape(), false)?;
                check_context(ctx, &parsed)?;
            }
            refs.push(ItemRef { event_id: id.to_owned(), kind: kind.to_owned() });
        }
        ensure(canonical(value).len() <= MAX_DOCUMENT_BYTES, "evidence_document_budget")?;
        Ok(EvidenceV2 { data: value.clone(), items: refs, fingerprint: crate::util::digest(value) })
    }

    /// Strictly parse and check bytes.
    pub fn from_slice(raw: &[u8]) -> AiResult<Self> {
        ensure(raw.len() <= MAX_DOCUMENT_BYTES * 2, "evidence_document_budget")?;
        let limits = spud_proto::strict::Limits::with_max_bytes(MAX_DOCUMENT_BYTES * 2);
        Self::from_value(&spud_proto::strict::parse(raw, &limits)?)
    }

    /// The document.
    pub fn data(&self) -> &Value {
        &self.data
    }
    /// SHA-256 of the canonical document (the design's "document's digest").
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    /// Item ids and kinds, in order (the seed first).
    pub fn items(&self) -> &[ItemRef] {
        &self.items
    }
    /// The seed's event id (the case's own).
    pub fn seed_id(&self) -> &str {
        self.items.first().map_or("", |i| i.event_id.as_str())
    }
    /// The seed's kind.
    pub fn seed_kind(&self) -> Option<SeedKind> {
        self.items.first().and_then(|i| SeedKind::parse(&i.kind))
    }
    /// The layers named in `not_shown`, with their reasons.
    pub fn not_shown(&self) -> Vec<NotShown> {
        self.data
            .get("not_shown")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|n| {
                        Some(NotShown::new(
                            Layer::parse(n.get("layer")?.as_str()?)?,
                            Why::parse(n.get("why")?.as_str()?)?,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
    /// The machine.
    pub fn machine(&self) -> AiResult<Machine> {
        Machine::from_value(self.data.get("machine").unwrap_or(&Value::Null))
    }
    /// The `machine` member as stored (what the door's `get_asset` look-up serves). Read-only;
    /// `Null` never happens for a checked document.
    pub fn machine_value(&self) -> &Value {
        const NULL: &Value = &Value::Null;
        self.data.get("machine").unwrap_or(NULL)
    }
    /// The six-member items as stored, the seed first (what the door's `related_events`
    /// look-up serves). Read-only. Every item has the same `device_id`: the case's machine.
    pub fn item_values(&self) -> &[Value] {
        self.data.get("items").and_then(Value::as_array).map_or(&[][..], |v| v.as_slice())
    }
}

/// Context rules that depend on more than one member.
fn check_context(kind: ContextKind, message: &Value) -> AiResult<()> {
    if kind == ContextKind::BaselineContext {
        // A list of hours and "many hours" never together.
        let same = message.get("same_combination");
        let both = same.is_some_and(|s| s.get("hours_utc").is_some() && s.get("hours_spread").is_some());
        ensure(!both, "invalid_evidence_member")?;
    }
    if kind == ContextKind::ExplainContext {
        // At least one part: an item with nothing to say is not added at all.
        let parts =
            ["package_log", "package_database", "who", "rhythm", "reply_shape", "gateway_title", "gateway_ips", "network_peers"];
        ensure(parts.iter().any(|p| message.get(p).is_some()), "invalid_evidence_member")?;
    }
    if kind == ContextKind::RulesContext {
        match message.get("signals") {
            Some(found) => signals::check(found)?,
            // Without signals there is no text in the item to cut or replace.
            None => ensure(message.get("cut").is_none() && message.get("non_ascii").is_none(), "unexpected_evidence_member")?,
        }
    }
    if kind == ContextKind::DnsContext {
        // A hardware address only with a claim, and a claim only with one; counts only when known.
        let holder = message.get("holder").and_then(Value::as_str);
        let mac = message.get("mac_claim").and_then(Value::as_str);
        ensure((holder == Some("claimed")) == mac.is_some() && mac.is_none_or(schema::is_mac), "invalid_evidence_member")?;
        let count = |k: &str| message.get(k).and_then(Value::as_u64);
        let counted = ["queries", "nxdomain", "servfail"].map(count);
        let all = counted.iter().all(Option::is_some);
        ensure((all || counted.iter().all(Option::is_none)) && all == (holder != Some("unknown")), "invalid_evidence_member")?;
        if let [Some(q), Some(nx), Some(sf)] = counted {
            ensure(nx <= q && sf <= q, "invalid_evidence_member")?;
            ensure(holder != Some("not_listed") || q == 0, "invalid_evidence_member")?;
        }
    }
    Ok(())
}

/// Seed rules that depend on more than one member.
fn check_seed(kind: SeedKind, message: &Value, device: &str, machine: &Machine, left_out: &[Layer]) -> AiResult<()> {
    let what = message.get("what");
    let untrusted = message.get(schema::UNTRUSTED);
    if kind == SeedKind::Login
        && let Some(account) = untrusted.and_then(|u| u.get("account")).and_then(Value::as_str)
    {
        if what.and_then(|w| w.get("outcome")).and_then(Value::as_str).is_some_and(login_failed) {
            // A failed login's account may be a mistyped password.
            ensure(clean::account_value_ok(account), "invalid_untrusted_text")?;
        } else {
            ensure(account.len() <= schema::ACCOUNT_TEXT_MAX, "invalid_untrusted_text")?;
        }
    }
    // A flow alert has no machine; nothing else is on the network device.
    ensure((kind == SeedKind::FlowAlert) == (device == NETWORK), "invalid_evidence_seed")?;
    if kind == SeedKind::FlowAlert {
        ensure(machine.name == NETWORK && machine.role.is_none() && !machine.containment_eligible, "invalid_evidence_machine")?;
        signals::check_seed(what)?;
    }
    if kind == SeedKind::ImportedAlert {
        let like = what.and_then(|w| w.get("like")).and_then(Value::as_str).and_then(SeedKind::parse);
        ensure(like.is_some_and(|k| k != SeedKind::ImportedAlert), "invalid_evidence_seed")?;
    }
    // A line the sensor did not send is named in not_shown.
    if what.and_then(|w| w.get("text_omitted")).is_some() {
        ensure(left_out.contains(&Layer::Line), "invalid_evidence_not_shown")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
