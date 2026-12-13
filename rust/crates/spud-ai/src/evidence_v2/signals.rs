//! `rules_context.signals`: what the fixed rules and sensors say about an internal canary, a
//! burst of reconnaissance, or a deviation in the network flow records.
//!
//! One optional member of `rules_context`, of three typed parts, each optional:
//!
//! - `canary`: a honeyfile touched or a decoy port connected to (`spud-agent`'s canary events,
//!   as the sensor sends them or as `spud-ingest` projects them, [`CanarySignal::from_facts`]).
//!   Never a path, never content: the canary is named by its configured id and label only, and
//!   the program by its file name. `benign_excluded` (a declared backup, indexer, antivirus, ...)
//!   is informational; anything else is a strong sign of lateral movement.
//! - `recon`: many targets or services tried in a short time, administrative services probed,
//!   or steps that follow one another from machine to machine ([`ReconSignal`]): counts, and
//!   steps from a fixed list.
//! - `flow`: the flow collector's device deviations `internal_peer_fanout`,
//!   `management_port_sweep` and `internal_sweep_on_management_ports` ([`FlowSignal`]).
//!
//! **Why there.** `rules_context` is what the fixed rules decided; it is context only (an answer
//! can never cite it as primary evidence) and is never left out for the budget (when the model's
//! context is short only the texts under `untrusted` go, all but a canary's id). A caller with no
//! signal adds nothing, and the document is then byte for byte what it was before this existed
//! ([`super::RulesContext::with_signals`]).
//!
//! **What it may not become.** Every part says `authority: none`. Every part made from flow
//! records says `assurance: unauthenticated_network_flow`, and so does the seed of a flow alert
//! of one of the three deviations; the document check refuses a document without the stamp, so a
//! flow deviation is never shown as if an endpoint had confirmed it. Nothing here takes or
//! proposes an action.
//!
//! **What is fixed and what is not.** Each part carries one `reading`, a sentence of this module
//! that says what the part is worth; the document check takes these sentences only. Codes are
//! checked against fixed lists and numbers are capped. Everything a person, a program or a
//! machine chose (canary id and label, program, target and service names, device label) is
//! cleaned, masked, bounded ([`super::clean`]) and only ever under `untrusted`. A word this
//! module does not know is left out or counted, never shown.
//!
//! **The front line.** A document with a signal is never cleared by line 1 unless the only
//! signal is a benign canary touch ([`blocks_clearing`]).

use super::schema::{F, T, UNTRUSTED, opt, req};
use super::{FlowAlert, SeedFacts, Writer, clean, put};
use crate::error::{AiError, AiResult, ensure};
use crate::util::str_array;
use spud_proto::{Map, Value};
use std::net::IpAddr;

/// The `authority` of every signal.
pub const AUTHORITY_NONE: &str = "none";
/// The `assurance` of everything made from flow records.
pub const UNAUTHENTICATED_FLOW: &str = "unauthenticated_network_flow";
/// The `assurance` of a reconnaissance signal made only from records of sensors on the machines.
pub const ENDPOINT_RECORDS: &str = "endpoint_records";

/// The largest count shown; a larger one is shown as this with `at_least`.
pub const COUNT_SHOWN_MAX: u64 = 65_535;
/// The longest window shown, seconds (seven days).
pub const WINDOW_SHOWN_MAX: u64 = 604_800;
/// Most target names, and most service names, shown.
pub const NAMES_MAX: usize = 3;
/// Longest target name shown.
pub const TARGET_MAX: usize = 40;
/// Longest service name, program, actor or label shown.
pub const WORD_MAX: usize = 32;
/// Longest canary id shown.
pub const CANARY_ID_MAX: usize = 48;
/// Most steps of a chain shown.
pub const STAGES_MAX: usize = 6;
/// Most ports shown.
pub const PORTS_MAX: usize = 8;

/// What can have been done to a honeyfile (`spud-ingest`'s `TOUCHES`).
pub const TOUCHES: [&str; 7] = ["open", "attrib", "other", "modify", "rename", "replaced", "unlink"];
/// Why a touch is benign (`spud-ingest`'s `EXCLUSIONS`).
pub const EXCLUSIONS: [&str; 7] =
    ["backup", "indexer", "antivirus", "monitoring", "maintenance", "spud_agent", "spud_rootwatch"];
/// The steps a chain can name; any other is counted in `other_stages`.
pub const STAGES: [&str; 10] = [
    "discovery",
    "credential_access",
    "login",
    "privilege_change",
    "program_start",
    "file_change",
    "lateral_login",
    "persistence",
    "outbound_transfer",
    "canary_touch",
];
/// What a canary touch is worth: an excluded one, then any other.
pub const CANARY_WEIGHTS: [&str; 2] = ["informational", "strong_internal_indicator"];

const CANARY_KINDS: [&str; 2] = ["honeyfile_touch", "decoy_port_connect"];
const RECON_KINDS: [&str; 3] = ["multi_surface_recon", "management_surface_probe", "lateral_chain"];
/// The deviations of the flow collector's device profile that are signals here.
pub const FLOW_DEVIATIONS: [&str; 3] =
    ["internal_peer_fanout", "management_port_sweep", "internal_sweep_on_management_ports"];

/// `reading` of an excluded canary touch, then of any other.
const CANARY_READINGS: [&str; 2] = [
    "A declared routine program or peer touched the decoy: informational, no sign of harm by itself.",
    "A decoy nothing legitimate uses was touched: a strong sign of lateral movement. A person verifies the internal source and rotates credentials it may hold. Propose none; never quarantine on this alone.",
];
/// `reading` of each [`RECON_KINDS`].
const RECON_READINGS: [&str; 3] = [
    "Many machines or services tried in a short time: check the source and whether it was planned. Propose none on counts alone.",
    "Administrative services tried in a short time: check the source and whether it was planned. Propose none on counts alone.",
    "Steps from machine to machine: check each machine and the account used. Propose none on counts alone.",
];
/// `reading` of a flow deviation.
const FLOW_READINGS: [&str; 1] = [
    "Unauthenticated network flow: a lead, never proof, confirmed by no endpoint. No authority for any action; propose none on it alone.",
];

const SHOWN: T = T::Int(0, COUNT_SHOWN_MAX as i64);
const NONE: T = T::Enum(&[AUTHORITY_NONE]);

const CANARY: T = T::Obj(&[
    req("kind", T::Enum(&CANARY_KINDS)),
    req("benign_excluded", T::Bool),
    req("weight", T::Enum(&CANARY_WEIGHTS)),
    req("authority", NONE),
    req("reading", T::Enum(&CANARY_READINGS)),
    opt("exclusion", T::Enum(&EXCLUSIONS)),
    opt("touch", T::Enum(&TOUCHES)),
    opt("connections", SHOWN),
    opt("id_withheld", T::True),
    opt(
        UNTRUSTED,
        T::Obj(&[
            opt("canary_id", T::Text(CANARY_ID_MAX)),
            opt("label", T::Text(WORD_MAX)),
            opt("program", T::Text(WORD_MAX)),
        ]),
    ),
]);
const RECON: T = T::Obj(&[
    req("kind", T::Enum(&RECON_KINDS)),
    req("assurance", T::Enum(&[ENDPOINT_RECORDS, UNAUTHENTICATED_FLOW])),
    req("authority", NONE),
    req("reading", T::Enum(&RECON_READINGS)),
    opt("targets", SHOWN),
    opt("services", SHOWN),
    opt("ports", SHOWN),
    opt("window_seconds", T::Int(0, WINDOW_SHOWN_MAX as i64)),
    opt("at_least", T::True),
    opt("stages", T::List(&T::Enum(&STAGES), STAGES_MAX)),
    opt("other_stages", SHOWN),
    opt("names_left_out", SHOWN),
    opt(
        UNTRUSTED,
        T::Obj(&[
            opt("targets", T::List(&T::Text(TARGET_MAX), NAMES_MAX)),
            opt("services", T::List(&T::Text(WORD_MAX), NAMES_MAX)),
            opt("actor", T::Text(WORD_MAX)),
        ]),
    ),
]);
const FLOW: T = T::Obj(&[
    req("deviations", T::List(&T::Enum(&FLOW_DEVIATIONS), FLOW_DEVIATIONS.len())),
    req("assurance", FLOW_ASSURANCE),
    req("authority", NONE),
    req("reading", T::Enum(&FLOW_READINGS)),
    opt("new_inside_peers", SHOWN),
    opt("management_services", SHOWN),
    opt("targets", SHOWN),
    opt("ports", T::List(&T::Int(0, 65_535), PORTS_MAX)),
    opt("ports_left_out", SHOWN),
    opt("at_least", T::True),
    opt(UNTRUSTED, T::Obj(&[opt("device_label", T::Text(WORD_MAX))])),
]);
const FLOW_ASSURANCE: T = T::Enum(&[UNAUTHENTICATED_FLOW]);

/// The table of `rules_context.signals`.
pub(super) const SIGNALS: T = T::Obj(&[opt("canary", CANARY), opt("recon", RECON), opt("flow", FLOW)]);
/// The two stamps of a flow alert's seed (`what`), for one of [`FLOW_DEVIATIONS`].
pub(super) const SEED_ASSURANCE: F = opt("assurance", FLOW_ASSURANCE);
/// See [`SEED_ASSURANCE`].
pub(super) const SEED_AUTHORITY: F = opt("authority", NONE);

// ---------------------------------------------------------------------------------------------
// Reading a record's members.
// ---------------------------------------------------------------------------------------------

fn text<'a>(m: &'a Map, key: &str) -> Option<&'a str> {
    m.get(key).and_then(Value::as_str)
}

/// The word of `known` that `value` is.
fn known(value: Option<&str>, known: &[&'static str]) -> Option<&'static str> {
    known.iter().find(|w| Some(**w) == value).copied()
}

/// A count given as a number or (as the manager's records hold it) as its digits.
fn number(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::String(s) if (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        v => v.as_u64(),
    }
}

/// `true` or (as the manager's records hold it) `"true"`. Anything else is not true.
fn is_true(value: Option<&Value>) -> bool {
    value.is_some_and(|v| v.as_bool() == Some(true) || v.as_str() == Some("true"))
}

/// The form of a configured canary id or label: `[A-Za-z0-9_-]`, 1 to `max`. No path fits it.
fn is_label(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A program's file name: what follows the last separator, never the folders.
fn file_name(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\']).next().filter(|s| !s.trim().is_empty())
}

/// The number a text starts with.
fn leading(s: &str) -> Option<u64> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    s.get(..end).and_then(|n| n.parse().ok())
}

/// Insert a count capped at `max`; true when it was larger.
fn count(m: &mut Map, key: &str, value: Option<u64>, max: u64) -> bool {
    put(m, key, value.map(|n| n.min(max)));
    value.is_some_and(|n| n > max)
}

fn untrusted(m: &mut Map, texts: Map) {
    if !texts.is_empty() {
        m.insert(UNTRUSTED.into(), Value::Object(texts));
    }
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------------------------------
// The canary.
// ---------------------------------------------------------------------------------------------

/// The kind of canary touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CanaryKind {
    /// An inert honeyfile was opened or changed.
    HoneyfileTouch,
    /// A decoy port was connected to.
    DecoyPortConnect,
}

impl CanaryKind {
    /// Wire word (`canary_kind`).
    pub fn code(self) -> &'static str {
        match self {
            CanaryKind::HoneyfileTouch => "honeyfile_touch",
            CanaryKind::DecoyPortConnect => "decoy_port_connect",
        }
    }
    /// From the wire word.
    pub fn parse(s: &str) -> Option<Self> {
        [CanaryKind::HoneyfileTouch, CanaryKind::DecoyPortConnect].into_iter().find(|k| k.code() == s)
    }
}

/// An internal canary was touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanarySignal {
    /// Which kind.
    pub kind: CanaryKind,
    /// Its configured id; shown only in the form of one (never a path).
    pub id: Option<String>,
    /// Its configured label; shown only in the form of one.
    pub label: Option<String>,
    /// The record says the touch is an excluded one. What counts is [`CanarySignal::is_benign`].
    pub benign_excluded: bool,
    /// Why it is excluded ([`EXCLUSIONS`]).
    pub exclusion: Option<&'static str>,
    /// What was done to a honeyfile ([`TOUCHES`]).
    pub touch: Option<&'static str>,
    /// Connections to a decoy port.
    pub connections: Option<u64>,
    /// The program (a path is shown as its file name).
    pub program: Option<String>,
}

impl CanarySignal {
    /// A touch with nothing else known: not excluded.
    pub fn new(kind: CanaryKind) -> Self {
        CanarySignal {
            kind,
            id: None,
            label: None,
            benign_excluded: false,
            exclusion: None,
            touch: None,
            connections: None,
            program: None,
        }
    }

    /// From a canary event's members, as the sensor sends them (`canary_kind`, `benign_excluded`
    /// true or false, `actor`) or as the manager's projected record holds them (`kind`,
    /// `benign_excluded` `"true"` or `"false"`, `exe`, `command`). Only the members named here
    /// are read: a path, content or any other member of the record never reaches the document.
    ///
    /// An unknown kind is refused (`invalid_canary_signal`). A touch is taken as excluded only
    /// when the record says so plainly; an exclusion or a touch this module does not know, or an
    /// "excluded" change of a honeyfile (only a read can be), makes it one that is not.
    pub fn from_facts(facts: &Map) -> AiResult<Self> {
        let kind = text(facts, "canary_kind")
            .or_else(|| text(facts, "kind"))
            .and_then(CanaryKind::parse)
            .ok_or(AiError::rejected("invalid_canary_signal"))?;
        let given = |key: &str| facts.get(key).is_some_and(|v| !v.is_null());
        let exclusion = known(text(facts, "exclusion"), &EXCLUSIONS);
        let touch = known(text(facts, "touch"), &TOUCHES);
        let unknown = (given("exclusion") && exclusion.is_none()) || (given("touch") && touch.is_none());
        let actor = facts.get("actor").and_then(Value::as_object);
        let program = actor
            .and_then(|a| text(a, "exe").or_else(|| text(a, "comm")))
            .or_else(|| text(facts, "exe"))
            .or_else(|| text(facts, "command"));
        Ok(CanarySignal {
            kind,
            id: text(facts, "canary_id").map(str::to_owned),
            label: text(facts, "label").map(str::to_owned),
            benign_excluded: is_true(facts.get("benign_excluded")) && !unknown,
            exclusion,
            touch,
            connections: number(facts.get("connections")),
            program: program.map(str::to_owned),
        })
    }

    /// The touch is excluded: the record says so, and it is one that can be (a honeyfile is only
    /// ever read by a routine program, never changed).
    pub fn is_benign(&self) -> bool {
        let read = matches!(self.touch, None | Some("open"));
        self.benign_excluded && (self.kind == CanaryKind::DecoyPortConnect || read)
    }

    /// The configured id, when it has the form of one.
    fn shown_id(&self) -> Option<&str> {
        self.id.as_deref().filter(|s| is_label(s, CANARY_ID_MAX))
    }

    fn message(&self, w: &mut Writer) -> Map {
        let benign = self.is_benign();
        let [informational, strong] = CANARY_WEIGHTS;
        let [routine, worrying] = CANARY_READINGS;
        let mut m = Map::new();
        m.insert("kind".into(), Value::from(self.kind.code()));
        m.insert("benign_excluded".into(), Value::Bool(benign));
        m.insert("weight".into(), Value::from(if benign { informational } else { strong }));
        m.insert("authority".into(), Value::from(AUTHORITY_NONE));
        m.insert("reading".into(), Value::from(if benign { routine } else { worrying }));
        put(&mut m, "exclusion", self.exclusion.filter(|_| benign));
        put(&mut m, "touch", self.touch.filter(|_| self.kind == CanaryKind::HoneyfileTouch));
        count(&mut m, "connections", self.connections, COUNT_SHOWN_MAX);
        let mut u = Map::new();
        match self.shown_id() {
            Some(id) => w.text(&mut u, "canary_id", Some(id), CANARY_ID_MAX),
            None => {
                m.insert("id_withheld".into(), Value::Bool(true));
            }
        }
        w.text(&mut u, "label", self.label.as_deref().filter(|s| is_label(s, WORD_MAX)), WORD_MAX);
        w.text(&mut u, "program", self.program.as_deref().and_then(file_name), WORD_MAX);
        untrusted(&mut m, u);
        m
    }
}

// ---------------------------------------------------------------------------------------------
// Reconnaissance.
// ---------------------------------------------------------------------------------------------

/// The kind of reconnaissance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReconKind {
    /// Many targets or services in a short time.
    MultiSurface,
    /// Administrative services tried.
    ManagementSurface,
    /// Steps that follow one another from machine to machine.
    LateralChain,
}

impl ReconKind {
    /// Wire word.
    pub fn code(self) -> &'static str {
        match self {
            ReconKind::MultiSurface => "multi_surface_recon",
            ReconKind::ManagementSurface => "management_surface_probe",
            ReconKind::LateralChain => "lateral_chain",
        }
    }
    fn reading(self) -> &'static str {
        let [surface, management, chain] = RECON_READINGS;
        match self {
            ReconKind::MultiSurface => surface,
            ReconKind::ManagementSurface => management,
            ReconKind::LateralChain => chain,
        }
    }
}

/// A burst of reconnaissance, probing of administrative services, or a lateral chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconSignal {
    /// Which kind.
    pub kind: ReconKind,
    /// Every record behind it came from a sensor on a machine. When false (any part of it came
    /// from flow records, or it is not known), it is shown as [`UNAUTHENTICATED_FLOW`].
    pub endpoint_records: bool,
    /// Distinct machines.
    pub targets: Option<u64>,
    /// Distinct services.
    pub services: Option<u64>,
    /// Distinct ports.
    pub ports: Option<u64>,
    /// Over how many seconds.
    pub window_seconds: Option<u64>,
    /// A chain's steps in order ([`STAGES`]; another word is counted, never shown).
    pub stages: Vec<String>,
    /// Names of targets (text somebody chose).
    pub target_names: Vec<String>,
    /// Names of services (text somebody chose).
    pub service_names: Vec<String>,
    /// The program or account that did it (text somebody chose; a path is shown as its file name).
    pub actor: Option<String>,
}

impl ReconSignal {
    /// A signal with nothing else known, as from flow records.
    pub fn new(kind: ReconKind) -> Self {
        ReconSignal {
            kind,
            endpoint_records: false,
            targets: None,
            services: None,
            ports: None,
            window_seconds: None,
            stages: Vec::new(),
            target_names: Vec::new(),
            service_names: Vec::new(),
            actor: None,
        }
    }

    /// From a record's members, all optional: the counts `distinct_targets` (or
    /// `distinct_hosts`), `distinct_services`, `distinct_ports` and `window_seconds`; the lists
    /// `stages`, `targets` and `services`; `actor`; and `basis` (`endpoint_records`, else the
    /// signal is taken as made from flow records). Any other member, or one of another type, is
    /// not read.
    pub fn from_facts(kind: ReconKind, facts: &Map) -> Self {
        let list = |key: &str| -> Vec<String> {
            let items = facts.get(key).and_then(Value::as_array).map_or(&[][..], |v| v.as_slice());
            items.iter().filter_map(Value::as_str).map(str::to_owned).collect()
        };
        ReconSignal {
            kind,
            endpoint_records: text(facts, "basis") == Some(ENDPOINT_RECORDS),
            targets: number(facts.get("distinct_targets")).or_else(|| number(facts.get("distinct_hosts"))),
            services: number(facts.get("distinct_services")),
            ports: number(facts.get("distinct_ports")),
            window_seconds: number(facts.get("window_seconds")),
            stages: list("stages"),
            target_names: list("targets"),
            service_names: list("services"),
            actor: text(facts, "actor").map(str::to_owned),
        }
    }

    fn known_stages(&self) -> Vec<&'static str> {
        self.stages.iter().filter_map(|s| known(Some(s.as_str()), &STAGES)).take(STAGES_MAX).collect()
    }

    fn message(&self, w: &mut Writer) -> Map {
        let mut m = Map::new();
        m.insert("kind".into(), Value::from(self.kind.code()));
        m.insert("assurance".into(), Value::from(if self.endpoint_records { ENDPOINT_RECORDS } else { UNAUTHENTICATED_FLOW }));
        m.insert("authority".into(), Value::from(AUTHORITY_NONE));
        m.insert("reading".into(), Value::from(self.kind.reading()));
        let mut over = count(&mut m, "targets", self.targets, COUNT_SHOWN_MAX);
        over |= count(&mut m, "services", self.services, COUNT_SHOWN_MAX);
        over |= count(&mut m, "ports", self.ports, COUNT_SHOWN_MAX);
        over |= count(&mut m, "window_seconds", self.window_seconds, WINDOW_SHOWN_MAX);
        if over {
            m.insert("at_least".into(), Value::Bool(true));
        }
        let stages = self.known_stages();
        let other = self.stages.len().saturating_sub(stages.len());
        if !stages.is_empty() {
            m.insert("stages".into(), str_array(stages));
        }
        if other > 0 {
            count(&mut m, "other_stages", Some(len64(other)), COUNT_SHOWN_MAX);
        }
        let mut u = Map::new();
        let mut left_out = 0usize;
        for (key, names, max) in [("targets", &self.target_names, TARGET_MAX), ("services", &self.service_names, WORD_MAX)] {
            let shown: Vec<Value> = names.iter().take(NAMES_MAX).map(|n| w.take(clean::clean(n, max))).collect();
            left_out = left_out.saturating_add(names.len().saturating_sub(NAMES_MAX));
            if !shown.is_empty() {
                u.insert(key.into(), Value::Array(shown));
            }
        }
        w.text(&mut u, "actor", self.actor.as_deref().and_then(file_name), WORD_MAX);
        if left_out > 0 {
            count(&mut m, "names_left_out", Some(len64(left_out)), COUNT_SHOWN_MAX);
        }
        untrusted(&mut m, u);
        m
    }
}

// ---------------------------------------------------------------------------------------------
// Flow deviations.
// ---------------------------------------------------------------------------------------------

/// A deviation of the flow collector's device profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowDeviation {
    /// Many new machines of the inside networks reached in an hour.
    InternalPeerFanout,
    /// Several new administrative services tried in an hour.
    ManagementPortSweep,
    /// Both in the same hour.
    InternalSweepOnManagementPorts,
}

impl FlowDeviation {
    /// Every deviation.
    pub const ALL: [FlowDeviation; 3] =
        [FlowDeviation::InternalPeerFanout, FlowDeviation::ManagementPortSweep, FlowDeviation::InternalSweepOnManagementPorts];
    /// Wire word ([`FLOW_DEVIATIONS`]).
    pub fn code(self) -> &'static str {
        match self {
            FlowDeviation::InternalPeerFanout => "internal_peer_fanout",
            FlowDeviation::ManagementPortSweep => "management_port_sweep",
            FlowDeviation::InternalSweepOnManagementPorts => "internal_sweep_on_management_ports",
        }
    }
    /// From the wire word.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.code() == s)
    }
    fn words(self) -> &'static str {
        match self {
            FlowDeviation::InternalPeerFanout => "A device reached many machines of the inside networks it had not reached before.",
            FlowDeviation::ManagementPortSweep => "A device tried several administrative services it had not used before.",
            FlowDeviation::InternalSweepOnManagementPorts => {
                "A device tried several new administrative services while reaching many new inside machines."
            }
        }
    }
}

/// One device-hour's deviations in the network flow records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowSignal {
    /// The deviations; each is shown once, in a fixed order.
    pub deviations: Vec<FlowDeviation>,
    /// New inside machines reached in the hour.
    pub new_inside_peers: Option<u64>,
    /// New administrative services tried in the hour.
    pub management_services: Option<u64>,
    /// Inside machines they were tried on.
    pub targets: Option<u64>,
    /// Their ports.
    pub ports: Vec<u16>,
    /// A count is at the collector's own limit: there may be more.
    pub at_least: bool,
    /// The device's label (text somebody chose).
    pub device_label: Option<String>,
}

impl FlowSignal {
    /// From the collector's deviation alert (`spud_flow::device_profile::DeviationAlert` as it
    /// is written). `None` when it names none of the three deviations. Its counts are read from
    /// its `evidence`; what it says of its own `authority` is not read (a signal's is always
    /// none), and no other text of it is kept but the device's label.
    pub fn from_deviation(alert: &Map) -> Option<Self> {
        let array = |key: &str| alert.get(key).and_then(Value::as_array).map_or(&[][..], |v| v.as_slice());
        let mut out = FlowSignal {
            deviations: array("reasons")
                .iter()
                .filter_map(Value::as_str)
                .chain(text(alert, "correlation"))
                .filter_map(FlowDeviation::parse)
                .collect(),
            device_label: text(alert, "label").map(str::to_owned),
            ..FlowSignal::default()
        };
        if out.deviations.is_empty() {
            return None;
        }
        for item in array("evidence").iter().filter_map(Value::as_object) {
            let Some(observed) = text(item, "observed") else { continue };
            match text(item, "key") {
                // `12` or `64 or more`.
                Some("new_inside_peers_per_hour") => out.new_inside_peers = leading(observed),
                // `5 services (TCP 22,445) on 16 or more inside addresses`.
                Some("new_management_services_per_hour") => {
                    out.management_services = leading(observed);
                    let Some((_, rest)) = observed.split_once(" (TCP ") else { continue };
                    let Some((ports, rest)) = rest.split_once(") on ") else { continue };
                    out.ports = ports.split(',').take(64).filter_map(|p| p.parse().ok()).collect();
                    out.targets = leading(rest);
                }
                _ => continue,
            }
            out.at_least |= observed.contains(" or more");
        }
        Some(out)
    }

    fn shown_deviations(&self) -> Vec<FlowDeviation> {
        FlowDeviation::ALL.into_iter().filter(|d| self.deviations.contains(d)).collect()
    }

    /// The seed of a case made from this deviation (`flow_alert`; the machine is
    /// [`super::Machine::network`]): the strongest deviation's code and words, the device's
    /// address and the counts. Its `what` is stamped with the assurance and the authority of
    /// flow records. `None` when there is no deviation.
    pub fn seed(&self, device: Option<IpAddr>) -> Option<SeedFacts> {
        let strongest = self.shown_deviations().pop()?;
        let counts = [
            ("new_inside_peers", self.new_inside_peers),
            ("management_services", self.management_services),
            ("targets", self.targets),
        ];
        Some(SeedFacts::FlowAlert(FlowAlert {
            kind: strongest.code().to_owned(),
            words: Some(strongest.words().to_owned()),
            source_address: device,
            counts: counts.into_iter().filter_map(|(k, n)| n.map(|n| (k.to_owned(), n.min(COUNT_SHOWN_MAX)))).collect(),
            ..FlowAlert::default()
        }))
    }

    fn message(&self, w: &mut Writer) -> AiResult<Map> {
        let deviations = self.shown_deviations();
        ensure(!deviations.is_empty(), "invalid_evidence_member")?;
        let [reading] = FLOW_READINGS;
        let mut m = Map::new();
        m.insert("deviations".into(), str_array(deviations.into_iter().map(FlowDeviation::code)));
        stamp(&mut m);
        m.insert("reading".into(), Value::from(reading));
        let mut over = self.at_least;
        over |= count(&mut m, "new_inside_peers", self.new_inside_peers, COUNT_SHOWN_MAX);
        over |= count(&mut m, "management_services", self.management_services, COUNT_SHOWN_MAX);
        over |= count(&mut m, "targets", self.targets, COUNT_SHOWN_MAX);
        if over {
            m.insert("at_least".into(), Value::Bool(true));
        }
        let ports: std::collections::BTreeSet<u16> = self.ports.iter().copied().collect();
        if !ports.is_empty() {
            m.insert("ports".into(), Value::Array(ports.iter().take(PORTS_MAX).map(|p| Value::from(i64::from(*p))).collect()));
        }
        if ports.len() > PORTS_MAX {
            m.insert("ports_left_out".into(), Value::from(ports.len() - PORTS_MAX));
        }
        let mut u = Map::new();
        w.text(&mut u, "device_label", self.device_label.as_deref(), WORD_MAX);
        untrusted(&mut m, u);
        Ok(m)
    }
}

fn stamp(m: &mut Map) {
    m.insert("assurance".into(), Value::from(UNAUTHENTICATED_FLOW));
    m.insert("authority".into(), Value::from(AUTHORITY_NONE));
}

/// Stamp the seed (`what`) of a flow alert of one of [`FLOW_DEVIATIONS`]. Any other type's seed
/// is left as it was before the stamp existed.
pub(super) fn stamp_seed(kind: &str, what: &mut Map) {
    if FlowDeviation::parse(kind).is_some() {
        stamp(what);
    }
}

/// A flow alert's seed is stamped exactly when its type is one of [`FLOW_DEVIATIONS`]
/// (`flow_assurance_stamp`). The words themselves are held by the table.
pub(super) fn check_seed(what: Option<&Value>) -> AiResult<()> {
    let member = |k: &str| what.and_then(|w| w.get(k));
    let stamped = [member("assurance").is_some(), member("authority").is_some()];
    let deviation = member("type").and_then(Value::as_str).and_then(FlowDeviation::parse).is_some();
    ensure(stamped == [deviation; 2], "flow_assurance_stamp")
}

// ---------------------------------------------------------------------------------------------
// All three.
// ---------------------------------------------------------------------------------------------

/// The signals of a case ([`super::RulesContext::with_signals`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefenseSignals {
    /// `canary`.
    pub canary: Option<CanarySignal>,
    /// `recon`.
    pub recon: Option<ReconSignal>,
    /// `flow`.
    pub flow: Option<FlowSignal>,
}

impl DefenseSignals {
    /// No signal at all.
    pub fn is_empty(&self) -> bool {
        self.canary.is_none() && self.recon.is_none() && self.flow.is_none()
    }

    pub(super) fn message(&self, w: &mut Writer) -> AiResult<Map> {
        let mut m = Map::new();
        put(&mut m, "canary", self.canary.as_ref().map(|c| Value::Object(c.message(w))));
        put(&mut m, "recon", self.recon.as_ref().map(|r| Value::Object(r.message(w))));
        put(&mut m, "flow", self.flow.as_ref().map(|f| f.message(w)).transpose()?.map(Value::Object));
        Ok(m)
    }

    /// The signals in plain English, for an operator: fixed sentences, capped numbers and the
    /// canary's configured id. No other name or text of a record is in it.
    pub fn explain(&self) -> SignalExplanation {
        let mut out = SignalExplanation { level: SignalLevel::Informational, summary: Vec::new(), checks: Vec::new() };
        if let Some(c) = &self.canary {
            out.canary(c);
        }
        if let Some(r) = &self.recon {
            out.recon(r);
        }
        if let Some(f) = &self.flow {
            out.flow(f);
        }
        out
    }
}

/// How soon a person should look. Never an instruction to act: no level quarantines anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignalLevel {
    /// For the record (a routine program touched a decoy).
    Informational,
    /// A person should look.
    Review,
    /// A person should look now.
    PromptReview,
}

impl SignalLevel {
    /// Wire word.
    pub fn code(self) -> &'static str {
        match self {
            SignalLevel::Informational => "informational",
            SignalLevel::Review => "review",
            SignalLevel::PromptReview => "prompt_review",
        }
    }
}

/// The signals in plain English ([`DefenseSignals::explain`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalExplanation {
    /// The highest level of its parts.
    pub level: SignalLevel,
    /// What was seen, one sentence or two a part.
    pub summary: Vec<String>,
    /// What a person should check.
    pub checks: Vec<&'static str>,
}

/// `12 machines`, `1 machine`, `at least 65535 machines`.
fn counted(n: u64, max: u64, unit: &str) -> String {
    let least = if n > max { "at least " } else { "" };
    let s = if n == 1 { "" } else { "s" };
    format!("{least}{} {unit}{s}", n.min(max))
}

fn listed(parts: &[(Option<u64>, u64, &str)]) -> String {
    let parts: Vec<String> = parts.iter().filter_map(|(n, max, unit)| n.map(|n| counted(n, *max, unit))).collect();
    if parts.is_empty() { String::new() } else { format!(": {}", parts.join(", ")) }
}

impl SignalExplanation {
    fn add(&mut self, level: SignalLevel, summary: String, checks: &[&'static str]) {
        self.level = self.level.max(level);
        self.summary.push(summary);
        for c in checks {
            if !self.checks.contains(c) {
                self.checks.push(c);
            }
        }
    }

    fn canary(&mut self, c: &CanarySignal) {
        let named = c.shown_id().map_or_else(|| "(its id is not shown)".to_owned(), |id| format!("'{id}'"));
        let what = match c.kind {
            CanaryKind::HoneyfileTouch => format!("The honeyfile {named} was touched"),
            CanaryKind::DecoyPortConnect => format!("The decoy port {named} was connected to"),
        };
        if c.is_benign() {
            let why = c.exclusion.map_or_else(|| "a program or peer declared routine".to_owned(), |e| format!("a declared exclusion ({e})"));
            self.add(SignalLevel::Informational, format!("{what} by {why}. Informational."), &[]);
        } else {
            self.add(
                SignalLevel::PromptReview,
                format!("{what}, and nothing legitimate uses it: a strong sign of lateral movement inside the network."),
                &[
                    "Verify which internal machine, account or program touched the decoy.",
                    "If that source may be compromised, rotate the credentials it holds or could read.",
                    "Nothing is quarantined automatically; a person decides.",
                ],
            );
        }
    }

    fn recon(&mut self, r: &ReconSignal) {
        let what = match r.kind {
            ReconKind::MultiSurface => "One source tried many machines or services in a short time",
            ReconKind::ManagementSurface => "One source tried administrative services in a short time",
            ReconKind::LateralChain => "Steps that follow one another from machine to machine were seen",
        };
        let numbers = listed(&[
            (r.targets, COUNT_SHOWN_MAX, "machine"),
            (r.services, COUNT_SHOWN_MAX, "service"),
            (r.ports, COUNT_SHOWN_MAX, "port"),
            (r.window_seconds, WINDOW_SHOWN_MAX, "second"),
        ]);
        let stages = r.known_stages();
        let steps = if stages.is_empty() { String::new() } else { format!(" Steps: {}.", stages.join(", ")) };
        let basis = if r.endpoint_records { "" } else { " It rests on unauthenticated network records." };
        let level = if r.kind == ReconKind::LateralChain && r.endpoint_records { SignalLevel::PromptReview } else { SignalLevel::Review };
        self.add(
            level,
            format!("{what}{numbers}.{steps}{basis}"),
            &["Check who owns the source and whether a scan or maintenance was planned."],
        );
    }

    fn flow(&mut self, f: &FlowSignal) {
        let what = f.shown_deviations().pop().map_or("The flow records deviate from what is usual", |d| d.words().trim_end_matches('.'));
        let numbers = listed(&[
            (f.new_inside_peers, COUNT_SHOWN_MAX, "new inside machine"),
            (f.management_services, COUNT_SHOWN_MAX, "administrative service"),
            (f.targets, COUNT_SHOWN_MAX, "target"),
        ]);
        self.add(
            SignalLevel::Review,
            format!("{what}{numbers}. This is unauthenticated network flow data: a lead, with no authority for any action."),
            &["Look for an endpoint record that agrees before drawing a conclusion."],
        );
    }
}

/// Rules of `rules_context.signals` that depend on more than one member: at least one part, and
/// each part's `reading` (and a canary's `weight`) the one its facts call for.
pub(super) fn check(signals: &Value) -> AiResult<()> {
    let bad = "invalid_evidence_member";
    let map = signals.as_object().ok_or(AiError::rejected(bad))?;
    ensure(!map.is_empty(), bad)?;
    let word = |part: &Value, key: &str| part.get(key).and_then(Value::as_str).map(str::to_owned);
    if let Some(c) = map.get("canary") {
        let benign = c.get("benign_excluded").and_then(Value::as_bool) == Some(true);
        let at = usize::from(!benign);
        ensure(word(c, "weight").as_deref() == CANARY_WEIGHTS.get(at).copied(), bad)?;
        ensure(word(c, "reading").as_deref() == CANARY_READINGS.get(at).copied(), bad)?;
        let touch = word(c, "touch");
        let decoy = word(c, "kind").as_deref() == Some(CanaryKind::DecoyPortConnect.code());
        ensure(!decoy || touch.is_none(), bad)?;
        ensure(if benign { matches!(touch.as_deref(), None | Some("open")) } else { c.get("exclusion").is_none() }, bad)?;
    }
    if let Some(r) = map.get("recon") {
        let at = word(r, "kind").and_then(|k| RECON_KINDS.iter().position(|x| *x == k));
        let reading = at.and_then(|at| RECON_READINGS.get(at)).copied();
        ensure(reading.is_some() && word(r, "reading").as_deref() == reading, bad)?;
    }
    if let Some(f) = map.get("flow") {
        let deviations = f.get("deviations").and_then(Value::as_array).map_or(&[][..], |v| v.as_slice());
        // In the fixed order, each once.
        let order: Vec<Option<FlowDeviation>> = deviations.iter().map(|d| d.as_str().and_then(FlowDeviation::parse)).collect();
        ensure(!order.is_empty() && order.windows(2).all(|w| matches!(w, [a, b] if a < b)), bad)?;
    }
    Ok(())
}

/// Leave out of a message's `signals` every text under `untrusted`, all but a canary's id
/// (the budget's step); false when there was none.
pub(super) fn leave_texts(signals: &mut Map) -> bool {
    let mut left = false;
    for (name, part) in signals.iter_mut() {
        let Value::Object(part) = part else { continue };
        let Some(Value::Object(mut texts)) = part.remove(UNTRUSTED) else { continue };
        let before = texts.len();
        texts.retain(|key, _| name == "canary" && key == "canary_id");
        left |= texts.len() < before;
        untrusted(part, texts);
    }
    left
}

/// Whether a `rules_context` message's signals keep the front line from clearing its case: any
/// signal but a benign canary touch alone (and one that cannot be read).
pub(crate) fn blocks_clearing(rules_context: &Map) -> bool {
    let Some(signals) = rules_context.get("signals") else { return false };
    let only_benign = signals.as_object().is_some_and(|m| {
        m.len() == 1 && m.get("canary").and_then(|c| c.get("benign_excluded")).and_then(Value::as_bool) == Some(true)
    });
    !only_benign
}

#[cfg(test)]
mod tests;
