//! Opt-in correlation of machine-speed attack behaviour, beside the rule engine.
//!
//! Automated planner/worker attack frameworks rewrite their payloads, so a signature of the
//! payload does not last. What they do not change is the shape of the work: one source tries
//! many different things within seconds, goes for the consoles that control other machines,
//! and turns a guessed or refused credential into movement within minutes. The three rules
//! here look for that shape. They cannot tell who or what is behind it: a finding says "this
//! was faster and wider than a person", never "this was an AI".
//!
//! **What it is.** [`AgenticCorrelator`] is a separate value the caller chooses to keep. For
//! each event the engine decided, the caller passes the same [`RuleEvent`], the engine's
//! [`RuleMatch`] and the event's time to [`AgenticCorrelator::observe`]. The engine, its rules,
//! its results and its saved state do not know this module exists. A finding is evidence only:
//! it carries counts and names no action.
//!
//! **The rules** (thresholds are the constants below; every window is inclusive):
//! - [`AgenticRule::ReconBurst`]: one source, at least [`RECON_SURFACES`] distinct surfaces in
//!   [`BURST_SECONDS`], spread either over kinds of activity (two of refused connections,
//!   web probes and failed logins with at least two surfaces each, or all three) or over
//!   machines (at least [`RECON_TARGETS`] machines and [`RECON_SERVICES`] services). A single
//!   service, one port swept over many machines, or one machine's port scan is not this rule's
//!   business: the typed rules and the flow detector already name those.
//! - [`AgenticRule::ControlPlaneProbe`]: one source, at least [`CONTROL_SURFACES`] management
//!   surfaces (a management port or console path on a machine) in [`BURST_SECONDS`], of at
//!   least [`CONTROL_KINDS`] different kinds.
//! - [`AgenticRule::CredentialChain`], within [`CHAIN_SECONDS`], any of:
//!   1. [`ChainStage::Movement`]: [`CHAIN_FAILURES`] failed logins by one source, then that
//!      source reaching [`CHAIN_TARGETS`] machines that were not among the failures;
//!   2. [`ChainStage::LoginThenEscalation`]: [`CHAIN_FAILURES`] failed logins by one source
//!      on one machine, then a successful login there by that source, then a refused privilege
//!      request or a suspicious process on that machine;
//!   3. [`ChainStage::DeniedThenProcess`]: [`CHAIN_DENIALS`] refused privilege requests on one
//!      machine, then a suspicious process there.
//!
//! **What does not count**, so that ordinary traffic stays quiet: successful requests and
//! logins (a health check or backup that works leaves no signal), gateway errors (a monitor
//! polling a service that is down), health and metrics paths, firewall blocks of packets with
//! ACK or RST set (the tail of a connection the firewall has already forgotten), and repeats of
//! one surface however often.
//!
//! **Identity.** The source is the address the record names. It is not an authenticated
//! identity: address translation can put several machines behind one, and the source of a
//! refused connection can be forged. The machine is the event's authenticated asset. A finding
//! therefore asks a person to look; it is no ground for blocking an address by itself.
//!
//! **Not seen here.** Probes a service answers with success (the typed rule for sensitive
//! paths covers some), connections no sensor logs, a source that changes its address for every
//! step, and anything slower than the windows. Denied privilege requests are joined to a
//! process on the same machine, never to another machine: no record links the two.
//!
//! **Order and clocks.** Windows run on event time, clamped to the manager's clock, so a
//! machine whose clock is ahead cannot place a signal in the future. Signals are kept by their
//! own time, so one that arrives late still counts where it belongs. When the manager's own
//! clock goes back, what was kept from the time ahead gives way to what happens now: it neither
//! holds its places nor stands for the newest of its kind until the clock has caught up.
//!
//! **Bounds.** At most [`MAX_SOURCES`] sources and [`MAX_HOSTS`] machines, each with a fixed
//! number of fixed-size entries: no text from an event is kept, and the whole state is at most
//! [`STATE_BYTES`]. When the table is full the source with the least evidence gives way, so a
//! flood of forged one-packet sources displaces itself and not a source that is building up.
//! Findings are limited to [`FINDINGS_PER_MINUTE`] per rule; what a limit drops is counted in
//! [`AgenticCounters`].
use crate::{Error, Level, RuleEvent, RuleLabel, RuleMatch};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Window of the two burst rules, in seconds.
pub const BURST_SECONDS: u64 = 30;
pub const RECON_SURFACES: usize = 8;
pub const RECON_TARGETS: usize = 3;
pub const RECON_SERVICES: usize = 3;
pub const CONTROL_SURFACES: usize = 5;
pub const CONTROL_KINDS: usize = 3;
/// Window of the credential chain, in seconds.
pub const CHAIN_SECONDS: u64 = 180;
/// The same number the typed brute-force rules use. A person's session is below it: a wrong
/// account name and three wrong passwords leave about five lines.
pub const CHAIN_FAILURES: usize = 8;
pub const CHAIN_TARGETS: usize = 2;
pub const CHAIN_DENIALS: usize = 3;
/// Seconds within which a rule does not name the same source (or machine) again.
pub const COOLDOWN_SECONDS: u64 = 300;
/// Findings per rule in one minute of the manager's clock.
pub const FINDINGS_PER_MINUTE: u32 = 32;

pub const MAX_SOURCES: usize = 256;
pub const MAX_HOSTS: usize = 256;
pub const SURFACES_PER_SOURCE: usize = 32;
pub const FAILURES_PER_SOURCE: usize = 32;
pub const TOUCHES_PER_SOURCE: usize = 16;
pub const DENIALS_PER_HOST: usize = 8;
pub const MAX_IGNORED_SOURCES: usize = 64;
/// Upper bound of the retained state. Every list below is filled to a power of two and never
/// past it, so a list's allocation never exceeds its bound.
pub const STATE_BYTES: usize = MAX_SOURCES
    * (size_of::<Source>()
        + SURFACES_PER_SOURCE * size_of::<Surface>()
        + FAILURES_PER_SOURCE * size_of::<Failure>()
        + TOUCHES_PER_SOURCE * size_of::<Touch>())
    + MAX_HOSTS * (size_of::<Host>() + 2 * DENIALS_PER_HOST * size_of::<u64>())
    + MAX_IGNORED_SOURCES * size_of::<IpAddr>();
const _: () = assert!(STATE_BYTES <= 1536 * 1024);
const _: () = assert!(
    SURFACES_PER_SOURCE.is_power_of_two()
        && FAILURES_PER_SOURCE.is_power_of_two()
        && TOUCHES_PER_SOURCE.is_power_of_two()
        && DENIALS_PER_HOST.is_power_of_two()
);

/// The release the technique ids below are taken from. Ids are labels: nothing reads them.
pub const ATTACK_RELEASE: &str = "MITRE ATT&CK Enterprise v17.1";

/// Schema label of [`AgenticSnapshot`]; a different label is never trusted.
pub const AGENTIC_STATE_SCHEMA: &str = "spudguard.agentic-state.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgenticRule {
    ReconBurst,
    ControlPlaneProbe,
    CredentialChain,
}
pub const AGENTIC_RULES: [AgenticRule; 3] =
    [AgenticRule::ReconBurst, AgenticRule::ControlPlaneProbe, AgenticRule::CredentialChain];
impl AgenticRule {
    /// Stable rule code.
    pub fn code(self) -> &'static str {
        match self {
            Self::ReconBurst => "sg-agentic-recon-burst-v1",
            Self::ControlPlaneProbe => "sg-agentic-control-plane-probe-v1",
            Self::CredentialChain => "sg-agentic-credential-chain-v1",
        }
    }
    /// The lowest level the rule reports. The two burst rules report [`Level::High`] when the
    /// source is an internal address: a scan from the Internet is weather, one from inside
    /// means a machine of the owner's is doing it.
    pub fn floor(self) -> Level {
        match self {
            Self::ReconBurst | Self::ControlPlaneProbe => Level::Medium,
            Self::CredentialChain => Level::High,
        }
    }
    /// Plain words and category, in the vocabulary of the typed-rule labels.
    pub fn label(self) -> RuleLabel {
        match self {
            Self::ReconBurst => RuleLabel {
                description: "One address tried many different services or machines within seconds.",
                groups: &["network", "web"],
            },
            Self::ControlPlaneProbe => RuleLabel {
                description: "One address tried several management consoles within seconds.",
                groups: &["network", "web"],
            },
            Self::CredentialChain => RuleLabel {
                description: "Failed logins or refused admin requests were quickly followed by a further step.",
                groups: &["login_failure", "process", "network"],
            },
        }
    }
    fn index(self) -> usize {
        self as usize
    }
}

/// Which form of the credential chain was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainStage {
    Movement,
    LoginThenEscalation,
    DeniedThenProcess,
}

/// One finding. Evidence only: no action is named and none is implied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgenticFinding {
    pub rule: AgenticRule,
    pub code: &'static str,
    pub level: Level,
    pub description: &'static str,
    pub groups: &'static [&'static str],
    /// Technique ids of [`ATTACK_RELEASE`] the counted evidence plainly maps to.
    pub techniques: Vec<&'static str>,
    /// The address the records name, when the finding is about one.
    pub source: Option<IpAddr>,
    /// The asset of the event that completed the finding.
    pub asset: String,
    /// Set for [`AgenticRule::CredentialChain`].
    pub stage: Option<ChainStage>,
    /// Event times of the window the evidence lies in.
    pub first_seconds: u64,
    pub last_seconds: u64,
    /// Distinct surfaces, failed logins or refused requests counted.
    pub evidence: usize,
    /// Distinct machines counted (never more than there were).
    pub targets: usize,
}

/// Lifetime counts of everything a bound dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgenticCounters {
    /// Sources forgotten for another one.
    pub source_evictions: u64,
    /// Machines forgotten for another one.
    pub host_evictions: u64,
    /// Entries of one source given up or refused while their window was still open.
    pub entry_evictions: u64,
    /// Findings not returned because of [`FINDINGS_PER_MINUTE`].
    pub suppressed_findings: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Class {
    Port,
    Web,
    Auth,
}
/// One distinct thing a source tried. Texts are kept only as digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Surface {
    class: Class,
    /// A management surface; `what` is then its kind.
    admin: bool,
    asset: u64,
    dst: Option<IpAddr>,
    what: u64,
    /// Newest time it was seen.
    at: u64,
}
impl Surface {
    fn same(&self, o: &Self) -> bool {
        (self.class, self.admin, self.asset, self.dst, self.what) == (o.class, o.admin, o.asset, o.dst, o.what)
    }
    fn group(&self) -> (Class, bool, u64, Option<IpAddr>) {
        (self.class, self.admin, self.asset, self.dst)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    asset: u64,
    at: u64,
}
/// A machine a source reached for. `dst` only for an internal address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Touch {
    asset: u64,
    dst: Option<IpAddr>,
    login: bool,
    at: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    address: IpAddr,
    /// Arrival order of its newest signal.
    seen: u64,
    /// Manager's clock at its newest signal.
    arrived: u64,
    surfaces: Vec<Surface>,
    failures: Vec<Failure>,
    touches: Vec<Touch>,
    /// Last finding per rule, event time.
    fired: [Option<u64>; AGENTIC_RULES.len()],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    asset: u64,
    seen: u64,
    /// The last login that followed a run of failures by the same source.
    login: Option<(IpAddr, u64)>,
    /// Refused privilege requests from log lines, and from kernel audit records. One request
    /// can leave both, so the two are never added together.
    denials: Vec<u64>,
    audit_denials: Vec<u64>,
    process: Option<u64>,
    fired: Option<u64>,
}

/// The durable state, for [`AgenticCorrelator::restore`]. Saved by the caller on its own: the
/// engine's [`crate::EngineSnapshot`] does not change. Without it a restart starts cold, which
/// loses at most [`CHAIN_SECONDS`] of lead-up and may repeat a finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgenticSnapshot {
    pub schema: String,
    sources: Vec<Source>,
    hosts: Vec<Host>,
    #[serde(default)]
    pub counters: AgenticCounters,
}

/// What one event contributes.
enum Signal {
    Surface(Surface),
    Failure { user: u64 },
    Login,
    Denied,
    Process,
}

/// Ports that manage a machine, a cluster or an agent. Published defaults only.
const MANAGEMENT_PORTS: [u16; 32] = [
    22, 23, 623, 902, 2375, 2376, 2379, 2380, 3389, 4646, 5900, 5985, 5986, 6443, 7860, 8006, 8200, 8443, 8500, 9000,
    9090, 9200, 9443, 10000, 10250, 10255, 11434, 15672, 16443, 18789, 50000, 55000,
];
/// Console and control paths (a path or the start of one, at a `/`), grouped by kind.
const MANAGEMENT_PATHS: [&[&str]; 14] = [
    &["/admin", "/administrator", "/wp-admin", "/wp-login.php"],
    &["/login", "/signin", "/auth", "/oauth", "/api/login", "/api/auth"],
    &["/manager", "/host-manager"],
    &["/actuator", "/jolokia"],
    &["/console", "/h2-console", "/jmx-console", "/web-console"],
    &["/phpmyadmin", "/pma", "/adminer.php"],
    &["/api/v1/namespaces", "/api/v1/pods", "/api/v1/secrets", "/apis", "/runningpods"],
    &["/v1/sys", "/v1/kv", "/v1/agent"],
    &["/containers/json", "/images/json"],
    &["/api2/json"],
    &["/security/user/authenticate", "/_cluster", "/_cat"],
    &["/remote/login", "/dana-na", "/tmui", "/global-protect", "/cgi-bin/luci", "/+cscoe+"],
    &["/api/tags", "/v1/models", "/mcp", "/sse"],
    &["/jenkins", "/script", "/management", "/mgmt"],
];
/// Paths a monitor asks for: never a probe, whatever the answer.
const HEALTH_PATHS: [&str; 8] =
    ["/metrics", "/health", "/healthz", "/livez", "/readyz", "/ping", "/status", "/server-status"];

/// A 52-bit digest: exact in every number format the state may pass through.
fn digest(text: &str) -> u64 {
    let hex = spud_proto::digest::sha256_hex(text.as_bytes());
    u64::from_str_radix(hex.as_str().get(..13).unwrap_or("0"), 16).unwrap_or(0)
}
/// The exact name first, then a name that differs only in case, as the engine's patterns do.
fn field<'a>(e: &RuleEvent<'a>, name: &str) -> Option<&'a str> {
    e.fields
        .get(name)
        .or_else(|| e.fields.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))
        .copied()
}
/// An address that can be one machine: not unspecified, loopback, multicast or broadcast.
fn address(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    let bare = text.split_once('%').map_or(text, |(a, _)| a);
    usable(bare.parse::<IpAddr>().ok()?.to_canonical())
}
fn usable(ip: IpAddr) -> Option<IpAddr> {
    let broadcast = matches!(ip, IpAddr::V4(v) if v.is_broadcast());
    (!ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !broadcast).then_some(ip)
}
fn internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local(),
        IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
    }
}
/// The paths a request may be taken for. The first is the path as a server would resolve it (see
/// [`resolve`]); where servers and proxies differ over it, the rest are their other readings, so
/// that a path which is harmless to one of them is not harmless to us.
fn readings(url: &str) -> Vec<String> {
    let raw = url.split(['?', '#']).next().unwrap_or("");
    // A proxy is asked for a whole address (`GET http://host/path`), and any server takes one.
    let raw = match raw.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") => {
            rest.find(['/', '\\']).and_then(|i| rest.get(i..)).unwrap_or("")
        }
        _ => raw,
    };
    let ways = if raw.contains([';', '%', '\\']) { 16 } else { 1 };
    (0..ways).map(|way| resolve(raw, way)).collect()
}
/// Parameters are not dropped before percent-decoding, so one may hold an encoded separator.
const PARAMETERS_LATE: u8 = 1;
/// A dot segment with parameters (`..;x`) is an ordinary name.
const PARAMETER_IS_NAME: u8 = 2;
/// An encoded separator (`%2f`, `%5c`) separates nothing.
const ENCODED_IS_NAME: u8 = 4;
/// A backslash separates nothing.
const BACKSLASH_IS_NAME: u8 = 8;
/// A path as one server would resolve it, near enough to compare: no parameters of a segment
/// (`;...`), percent-decoded once, `\` read as `/`, empty and `.` segments dropped, `..` resolved,
/// lower case; `way` names what this server does otherwise. Read whole: the engine's bound on an
/// event is the bound, since a server reads on past any shorter one.
fn resolve(raw: &str, way: u8) -> String {
    let is = |flag: u8| way & flag != 0;
    let mut parameter = false;
    let mut bytes = raw.bytes().filter(move |b| {
        parameter = way & PARAMETERS_LATE == 0 && (*b == b';' || (parameter && *b != b'/'));
        !parameter
    });
    let mut decoded = Vec::new();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            decoded.push(b);
            continue;
        }
        let mut ahead = bytes.clone();
        let mut hex = || char::from(ahead.next()?).to_digit(16).and_then(|d| u8::try_from(d).ok());
        match (hex(), hex()) {
            (Some(2), Some(0xf)) | (Some(5), Some(0xc)) if is(ENCODED_IS_NAME) => decoded.push(b),
            (Some(hi), Some(lo)) => {
                decoded.push(hi << 4 | lo);
                bytes = ahead;
            }
            _ => decoded.push(b),
        }
    }
    let text = String::from_utf8_lossy(&decoded).to_ascii_lowercase();
    let mut path = String::new();
    for part in text.split(|c| c == '/' || (c == '\\' && !is(BACKSLASH_IS_NAME))) {
        let name = match part.split_once(';') {
            Some(("" | "." | "..", _)) if is(PARAMETER_IS_NAME) => part,
            Some((name, _)) => name,
            None => part,
        };
        match name {
            "" | "." => {}
            ".." => path.truncate(path.rfind('/').unwrap_or(0)),
            _ => {
                path.push('/');
                path.push_str(name);
            }
        }
    }
    path
}
/// What one request counts as, from its [`readings`]: the path, when every server reads the same
/// one; else all the readings in order, so that requests any server tells apart stay apart. No
/// reading holds the `//` between them.
fn web_surface(paths: &[String]) -> u64 {
    match paths.split_first() {
        Some((first, rest)) if rest.iter().all(|path| path == first) => digest(first),
        _ => digest(&paths.join("//")),
    }
}
fn under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The signal of one event the engine has decided. `None` for anything not listed.
fn signal(e: &RuleEvent<'_>, matched: Option<RuleMatch>) -> Option<Signal> {
    let decoder = field(e, "decoder");
    let asset = digest(e.asset);
    let surface = |class, admin, dst, what| Signal::Surface(Surface { class, admin, asset, dst, what, at: 0 });
    let id = matched.map(|m| m.id);
    match id {
        // A refused TCP connection.
        Some(100760 | 100761) => {
            let stray = |t: &str| matches!(t, "ACK" | "RST");
            if field(e, "message").is_some_and(|m| m.split_ascii_whitespace().any(stray)) {
                return None;
            }
            let port: u16 = field(e, "dstport")?.trim().parse().ok()?;
            let dst = address(field(e, "dstip")?)?;
            Some(surface(Class::Port, MANAGEMENT_PORTS.contains(&port), Some(dst), u64::from(port)))
        }
        // The flow detector's scans and refused administration. Its sweep by an administrator's
        // own workstation is not one of them.
        Some(id @ 100701..=100703) => {
            let dst = field(e, "dstip").and_then(address);
            Some(surface(Class::Port, id == 100703, dst, 0x1_0000 + u64::from(id)))
        }
        // Failed remote logins. Only the server's own lines: the login library writes a second
        // line for the same attempt.
        Some(5710 | 5712 | 5716 | 5718 | 5719 | 5720 | 5760 | 5763) => {
            let user = field(e, "srcuser").or_else(|| field(e, "dstuser")).or_else(|| field(e, "user"));
            Some(Signal::Failure { user: digest(user.unwrap_or("")) })
        }
        Some(5715 | 40101 | 40112) if decoder == Some("sshd") => Some(Signal::Login),
        Some(5302 | 5404 | 5405 | 5406 | 100767) => Some(Signal::Denied),
        Some(100742 | 100744) => Some(Signal::Process),
        _ if decoder == Some("web-log") => {
            let paths = readings(field(e, "url")?);
            // Only when no server could take it for anything else.
            if paths.iter().all(|path| HEALTH_PATHS.iter().any(|p| under(path, p))) {
                return None;
            }
            // Refused or sent elsewhere. Success is use, and 5xx says the service is down.
            let refused = field(e, "status")
                .and_then(|s| s.trim().parse::<u16>().ok())
                .is_some_and(|s| (300..=499).contains(&s) && s != 304);
            let kind_of = |path: &String| MANAGEMENT_PATHS.iter().position(|k| k.iter().any(|p| under(path, p)));
            let kind = paths.iter().find_map(kind_of);
            if refused && let Some(kind) = kind.and_then(|k| u64::try_from(k).ok()) {
                // Kinds are numbered above every port, so the two never meet.
                return Some(surface(Class::Web, true, None, 0x2_0000 + kind));
            }
            let probe = match id? {
                // An attack pattern in the request itself counts whatever the answer.
                31103..=31106 | 31109 | 31152..=31154 | 31164..=31171 | 31516 | 100762 | 100763 => true,
                100764 | 100765 => refused,
                _ => false,
            };
            probe.then(|| surface(Class::Web, false, None, web_surface(&paths)))
        }
        _ => None,
    }
}

/// Distinct machines: never more than there were. A machine's asset name and its addresses in
/// each family are counted apart and the largest count taken, so one machine seen under two
/// names is not two.
fn machines<'a>(seen: impl Iterator<Item = (u64, Option<IpAddr>)> + 'a) -> usize {
    let (mut assets, mut v4, mut v6) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for (asset, dst) in seen {
        assets.insert(asset);
        match dst {
            Some(IpAddr::V4(a)) => drop(v4.insert(a)),
            Some(IpAddr::V6(a)) => drop(v6.insert(a)),
            None => {}
        }
    }
    assets.len().max(v4.len()).max(v6.len())
}
/// True for a time kept before the manager's clock went back to `now`. Less than a window ahead
/// puts itself right within that window, so only more counts.
fn ahead(at: u64, now: u64) -> bool {
    at > now.saturating_add(CHAIN_SECONDS)
}
/// The newer of two times, unless the one kept is ahead of a clock that went back.
fn newer(kept: u64, at: u64, now: u64) -> u64 {
    if ahead(kept, now) { at } else { kept.max(at) }
}
/// Keep the newest `cap` times, in order, after any that are ahead of a clock that went back.
fn keep_newest<T>(kept: &mut Vec<T>, new: T, time: fn(&T) -> u64, now: u64, cap: usize) {
    let at = time(&new);
    if kept.len() >= cap {
        if kept.last().is_some_and(|t| ahead(time(t), now)) {
            kept.pop();
        } else if kept.first().is_some_and(|t| time(t) > at) {
            return;
        } else {
            kept.remove(0);
        }
    }
    kept.insert(kept.partition_point(|t| time(t) <= at), new);
}

/// What the rules found, before cooldown and limits.
struct Found {
    rule: AgenticRule,
    stage: Option<ChainStage>,
    techniques: Vec<&'static str>,
    first: u64,
    last: u64,
    evidence: usize,
    targets: usize,
}

impl Source {
    fn new(address: IpAddr) -> Self {
        Self {
            address,
            seen: 0,
            arrived: 0,
            surfaces: Vec::new(),
            failures: Vec::new(),
            touches: Vec::new(),
            fired: Default::default(),
        }
    }
    /// Add or refresh a surface. Returns true when an entry still of use was lost for it. At
    /// the bound an entry whose window is over goes first, then the oldest one of the largest
    /// group (same kind of activity on the same machine), so padding one kind cannot push out
    /// the variety the rules count.
    fn add_surface(&mut self, new: Surface, now: u64) -> bool {
        if let Some(old) = self.surfaces.iter_mut().find(|s| s.same(&new)) {
            old.at = newer(old.at, new.at, now);
            return false;
        }
        let mut lost = false;
        if self.surfaces.len() >= SURFACES_PER_SOURCE {
            let newest = self.surfaces.iter().map(|s| s.at).filter(|t| !ahead(*t, now)).max().unwrap_or(0);
            if new.at.saturating_add(BURST_SECONDS) < newest {
                return true;
            }
            let mut sizes: BTreeMap<_, usize> = BTreeMap::new();
            for s in &self.surfaces {
                *sizes.entry(s.group()).or_default() += 1;
            }
            let is_open = |s: &Surface| !ahead(s.at, now) && s.at.saturating_add(BURST_SECONDS) >= new.at;
            let victim = self.surfaces.iter().enumerate().min_by_key(|(_, s)| {
                let open = is_open(s);
                let size = sizes.get(&s.group()).copied().unwrap_or(0);
                (open, std::cmp::Reverse(size), s.at)
            });
            if let Some((i, s)) = victim {
                lost = is_open(s);
                self.surfaces.remove(i);
            }
        }
        self.surfaces.push(new);
        lost
    }
    fn add_failure(&mut self, new: Failure, now: u64) {
        keep_newest(&mut self.failures, new, |f| f.at, now, FAILURES_PER_SOURCE);
    }
    fn add_touch(&mut self, new: Touch, now: u64) {
        if let Some(old) = self.touches.iter_mut().find(|t| (t.asset, t.dst) == (new.asset, new.dst)) {
            if ahead(old.at, now) {
                *old = new;
            } else {
                old.at = old.at.max(new.at);
                old.login |= new.login;
            }
            return;
        }
        if self.touches.len() >= TOUCHES_PER_SOURCE
            && let Some(i) =
                self.touches.iter().enumerate().min_by_key(|(_, t)| (!ahead(t.at, now), t.at)).map(|(i, _)| i)
        {
            self.touches.remove(i);
        }
        self.touches.push(new);
    }
    /// Evidence held, for choosing which source gives way. None once it has gone quiet.
    fn progress(&self, now: u64) -> usize {
        if self.arrived.abs_diff(now) > CHAIN_SECONDS { 0 } else { self.surfaces.len() + self.failures.len() }
    }
    /// The burst rules, over every window of [`BURST_SECONDS`] that holds `at`, so a signal
    /// that arrives out of order completes a burst all the same.
    fn bursts(&self, at: u64, out: &mut Vec<Found>) {
        let reach = at..=at.saturating_add(BURST_SECONDS);
        let ends: BTreeSet<u64> = self.surfaces.iter().map(|s| s.at).filter(|t| reach.contains(t)).collect();
        for rule in [AgenticRule::ReconBurst, AgenticRule::ControlPlaneProbe] {
            let found = ends.iter().find_map(|end| {
                let window: Vec<&Surface> = self
                    .surfaces
                    .iter()
                    .filter(|s| (end.saturating_sub(BURST_SECONDS)..=*end).contains(&s.at))
                    .filter(|s| rule == AgenticRule::ReconBurst || s.admin)
                    .collect();
                let targets = machines(window.iter().map(|s| (s.asset, s.dst)));
                let web = window.iter().any(|s| s.class == Class::Web);
                let port = window.iter().any(|s| s.class == Class::Port);
                let fires = if rule == AgenticRule::ReconBurst {
                    let of = |c| window.iter().filter(|s| s.class == c).count();
                    let counts = [of(Class::Port), of(Class::Web), of(Class::Auth)];
                    let wide = counts.iter().filter(|n| **n >= 2).count() >= 2 || counts.iter().all(|n| *n > 0);
                    let services: BTreeSet<_> =
                        window.iter().map(|s| (s.class, if s.class == Class::Port { s.what } else { 0 })).collect();
                    let far = targets >= RECON_TARGETS && services.len() >= RECON_SERVICES;
                    window.len() >= RECON_SURFACES && (wide || far)
                } else {
                    let kinds: BTreeSet<_> = window.iter().map(|s| s.what).collect();
                    window.len() >= CONTROL_SURFACES && kinds.len() >= CONTROL_KINDS
                };
                // T1046 Network Service Discovery, T1595 Active Scanning.
                let tags = [(port || targets > 1, "T1046"), (web, "T1595")];
                fires.then(|| Found {
                    rule,
                    stage: None,
                    techniques: tags.into_iter().filter(|(on, _)| *on).map(|(_, t)| t).collect(),
                    first: window.iter().map(|s| s.at).min().unwrap_or(*end),
                    last: *end,
                    evidence: window.len(),
                    targets,
                })
            });
            out.extend(found);
        }
    }
    /// Failed logins, then other machines, in a window that holds `at`.
    fn movement(&self, at: u64) -> Option<Found> {
        self.failures.windows(CHAIN_FAILURES).find_map(|run| {
            let (first, armed) = (run.first()?.at, run.last()?.at);
            let end = first.saturating_add(CHAIN_SECONDS);
            if armed > end || !(first..=end).contains(&at) {
                return None;
            }
            let reached: Vec<&Touch> = self
                .touches
                .iter()
                .filter(|t| (armed..=end).contains(&t.at) && !run.iter().any(|f| f.asset == t.asset))
                .collect();
            let targets = machines(reached.iter().map(|t| (t.asset, t.dst)));
            // T1110 Brute Force; T1021 Remote Services once a login succeeded.
            let mut techniques = vec!["T1110"];
            if reached.iter().any(|t| t.login) {
                techniques.push("T1021");
            }
            (targets >= CHAIN_TARGETS).then(|| Found {
                rule: AgenticRule::CredentialChain,
                stage: Some(ChainStage::Movement),
                techniques,
                first,
                last: reached.iter().map(|t| t.at).max().unwrap_or(armed),
                evidence: run.len(),
                targets,
            })
        })
    }
    /// [`CHAIN_FAILURES`] failures on `asset` in the window ending at `at`.
    fn forced_login(&self, asset: u64, at: u64) -> bool {
        let window = at.saturating_sub(CHAIN_SECONDS)..=at;
        self.failures.iter().filter(|f| f.asset == asset && window.contains(&f.at)).count() >= CHAIN_FAILURES
    }
}

impl Host {
    /// The chain on one machine, in a window that holds `at`.
    fn escalation(&self, at: u64) -> Option<(Found, Option<IpAddr>)> {
        let found = |stage, techniques, first, last, evidence| Found {
            rule: AgenticRule::CredentialChain,
            stage: Some(stage),
            techniques,
            first,
            last,
            evidence,
            targets: 1,
        };
        if let Some((source, login)) = self.login {
            let window = login..=login.saturating_add(CHAIN_SECONDS);
            let mut steps = self.denials.iter().chain(&self.audit_denials).chain(&self.process);
            if window.contains(&at)
                && let Some(step) = steps.find(|t| window.contains(t))
            {
                let f = found(ChainStage::LoginThenEscalation, vec!["T1110", "T1021"], login, *step, CHAIN_FAILURES);
                return Some((f, Some(source)));
            }
        }
        let last = self.process?;
        let window = last.saturating_sub(CHAIN_SECONDS)..=last;
        if !window.contains(&at) {
            return None;
        }
        [&self.denials, &self.audit_denials].into_iter().find_map(|times| {
            let times: Vec<u64> = times.iter().copied().filter(|t| window.contains(t)).collect();
            let first = *times.first()?;
            // T1548 Abuse Elevation Control Mechanism.
            (times.len() >= CHAIN_DENIALS)
                .then(|| (found(ChainStage::DeniedThenProcess, vec!["T1548"], first, last, times.len()), None))
        })
    }
}

/// See the module documentation.
#[derive(Clone, Debug, Default)]
pub struct AgenticCorrelator {
    sources: Vec<Source>,
    hosts: Vec<Host>,
    ignored: Vec<IpAddr>,
    arrivals: u64,
    /// Per rule: start of the current minute of the manager's clock, and findings in it.
    minutes: [(u64, u32); AGENTIC_RULES.len()],
    pub counters: AgenticCounters,
}
impl AgenticCorrelator {
    pub fn new() -> Self {
        Self::default()
    }
    /// Addresses whose signals are dropped, for a scanner or an automation the owner runs on
    /// purpose. The owner names them; nothing is ever learned into this list, and each one is a
    /// blind spot. Not saved. At most [`MAX_IGNORED_SOURCES`].
    pub fn with_ignored_sources(mut self, sources: impl IntoIterator<Item = IpAddr>) -> Result<Self, Error> {
        for ip in sources {
            let ip = ip.to_canonical();
            if !self.ignored.contains(&ip) {
                if self.ignored.len() >= MAX_IGNORED_SOURCES {
                    return Err(Error::Capacity);
                }
                self.ignored.push(ip);
            }
        }
        Ok(self)
    }
    pub fn source_len(&self) -> usize {
        self.sources.len()
    }
    pub fn host_len(&self) -> usize {
        self.hosts.len()
    }
    /// Heap bytes of the retained state, from the allocations themselves.
    pub fn state_bytes(&self) -> usize {
        let sources: usize = self
            .sources
            .iter()
            .map(|s| {
                size_of::<Source>()
                    + s.surfaces.capacity() * size_of::<Surface>()
                    + s.failures.capacity() * size_of::<Failure>()
                    + s.touches.capacity() * size_of::<Touch>()
            })
            .sum();
        let hosts: usize = self
            .hosts
            .iter()
            .map(|h| size_of::<Host>() + (h.denials.capacity() + h.audit_denials.capacity()) * size_of::<u64>())
            .sum();
        sources + hosts + self.ignored.capacity() * size_of::<IpAddr>()
    }

    /// Take one event the engine decided. `matched` is the engine's result for exactly this
    /// event, `event_seconds` its event time ([`crate::TimedResult::event_seconds`], or the
    /// processing time of [`crate::RuleEngine::evaluate`]) and `now` the manager's clock. Returns
    /// what the event completed, usually nothing. The engine's bounds on an event apply.
    pub fn observe(
        &mut self,
        event: &RuleEvent<'_>,
        matched: Option<RuleMatch>,
        event_seconds: u64,
        now: u64,
    ) -> Result<Vec<AgenticFinding>, Error> {
        event.validate()?;
        if now > i64::MAX as u64 {
            return Err(Error::Event);
        }
        let at = event_seconds.min(now);
        let Some(signal) = signal(event, matched) else { return Ok(Vec::new()) };
        match signal {
            Signal::Denied => {
                let add = |h: &mut Host| keep_newest(&mut h.denials, at, |t| *t, now, DENIALS_PER_HOST);
                return Ok(self.host_signal(event.asset, at, now, add));
            }
            Signal::Process => {
                let add = |h: &mut Host| h.process = Some(h.process.map_or(at, |t| newer(t, at, now)));
                return Ok(self.host_signal(event.asset, at, now, add));
            }
            Signal::Surface(_) | Signal::Failure { .. } | Signal::Login => {}
        }
        let Some(address) = field(event, "srcip").and_then(address) else { return Ok(Vec::new()) };
        if self.ignored.contains(&address) {
            return Ok(Vec::new());
        }
        let asset = digest(event.asset);
        let Some(source) = self.source(address, now) else { return Ok(Vec::new()) };
        let mut touch = Touch { asset, dst: None, login: false, at };
        let mut lost = false;
        let mut forced = false;
        match signal {
            Signal::Surface(s) => {
                touch.dst = s.dst.filter(|d| internal(*d));
                lost = source.add_surface(Surface { at, ..s }, now);
            }
            Signal::Failure { user } => {
                source.add_failure(Failure { asset, at }, now);
                let auth = Surface { class: Class::Auth, admin: false, asset, dst: None, what: user, at };
                lost = source.add_surface(auth, now);
            }
            Signal::Login => {
                touch.login = true;
                forced = source.forced_login(asset, at);
            }
            Signal::Denied | Signal::Process => {}
        }
        source.add_touch(touch, now);
        let mut found = Vec::new();
        source.bursts(at, &mut found);
        found.extend(source.movement(at));
        if lost {
            self.counters.entry_evictions = self.counters.entry_evictions.saturating_add(1);
        }
        let mut out = Vec::new();
        for f in found {
            let i = f.rule.index();
            let fired = self.sources.iter().find(|s| s.address == address).and_then(|s| *s.fired.get(i)?);
            let last = f.last;
            if let Some(finding) = self.admit(f, fired, Some(address), event.asset, now) {
                if let Some(slot) =
                    self.sources.iter_mut().find(|s| s.address == address).and_then(|s| s.fired.get_mut(i))
                {
                    *slot = Some(last);
                }
                out.push(finding);
            }
        }
        if forced {
            out.extend(self.host_signal(event.asset, at, now, |h| {
                if h.login.is_none_or(|(_, t)| t <= at || ahead(t, now)) {
                    h.login = Some((address, at));
                }
            }));
        }
        Ok(out)
    }

    /// Take one refused privilege request the native rule pack found
    /// ([`crate::Rule::PrivilegeDenied`] from [`crate::native_finding`]), which the engine does
    /// not see.
    pub fn observe_privilege_denied(
        &mut self,
        asset: &str,
        event_seconds: u64,
        now: u64,
    ) -> Result<Vec<AgenticFinding>, Error> {
        if asset.is_empty() || asset.len() > 128 {
            return Err(Error::Boundary);
        }
        if now > i64::MAX as u64 {
            return Err(Error::Event);
        }
        let at = event_seconds.min(now);
        let add = |h: &mut Host| keep_newest(&mut h.audit_denials, at, |t| *t, now, DENIALS_PER_HOST);
        Ok(self.host_signal(asset, at, now, add))
    }

    /// The entry of one source, made if needed. At the bound the one with the least evidence
    /// gives way, the longest quiet of those first.
    fn source(&mut self, address: IpAddr, now: u64) -> Option<&mut Source> {
        self.arrivals = self.arrivals.saturating_add(1);
        let i = match self.sources.iter().position(|s| s.address == address) {
            Some(i) => i,
            None => {
                if self.sources.len() >= MAX_SOURCES {
                    let quietest = self.sources.iter().enumerate().min_by_key(|(_, s)| (s.progress(now), s.seen))?.0;
                    self.sources.swap_remove(quietest);
                    self.counters.source_evictions = self.counters.source_evictions.saturating_add(1);
                }
                self.sources.push(Source::new(address));
                self.sources.len() - 1
            }
        };
        let source = self.sources.get_mut(i)?;
        source.seen = self.arrivals;
        source.arrived = now;
        Some(source)
    }
    fn host_signal(&mut self, name: &str, at: u64, now: u64, apply: impl FnOnce(&mut Host)) -> Vec<AgenticFinding> {
        self.arrivals = self.arrivals.saturating_add(1);
        let asset = digest(name);
        let i = match self.hosts.iter().position(|h| h.asset == asset) {
            Some(i) => i,
            None => {
                if self.hosts.len() >= MAX_HOSTS
                    && let Some((oldest, _)) = self.hosts.iter().enumerate().min_by_key(|(_, h)| h.seen)
                {
                    self.hosts.swap_remove(oldest);
                    self.counters.host_evictions = self.counters.host_evictions.saturating_add(1);
                }
                self.hosts.push(Host {
                    asset,
                    seen: 0,
                    login: None,
                    denials: Vec::new(),
                    audit_denials: Vec::new(),
                    process: None,
                    fired: None,
                });
                self.hosts.len() - 1
            }
        };
        let Some(host) = self.hosts.get_mut(i) else { return Vec::new() };
        host.seen = self.arrivals;
        apply(host);
        let fired = host.fired;
        let Some((f, source)) = host.escalation(at) else { return Vec::new() };
        let last = f.last;
        let finding = self.admit(f, fired, source, name, now);
        if finding.is_some()
            && let Some(host) = self.hosts.get_mut(i)
        {
            host.fired = Some(last);
        }
        finding.into_iter().collect()
    }
    /// Cooldown, then the limit of findings a minute.
    fn admit(
        &mut self,
        f: Found,
        fired: Option<u64>,
        source: Option<IpAddr>,
        asset: &str,
        now: u64,
    ) -> Option<AgenticFinding> {
        if fired.is_some_and(|t| t.abs_diff(f.last) < COOLDOWN_SECONDS) {
            return None;
        }
        let (start, count) = self.minutes.get_mut(f.rule.index())?;
        if now < *start || now - *start >= 60 {
            (*start, *count) = (now, 0);
        }
        if *count >= FINDINGS_PER_MINUTE {
            self.counters.suppressed_findings = self.counters.suppressed_findings.saturating_add(1);
            return None;
        }
        *count += 1;
        let label = f.rule.label();
        let level = if source.is_some_and(internal) { Level::High } else { f.rule.floor() };
        Some(AgenticFinding {
            rule: f.rule,
            code: f.rule.code(),
            level,
            description: label.description,
            groups: label.groups,
            techniques: f.techniques,
            source,
            asset: asset.to_owned(),
            stage: f.stage,
            first_seconds: f.first,
            last_seconds: f.last,
            evidence: f.evidence,
            targets: f.targets,
        })
    }

    /// Copy the durable state out, oldest entries first.
    pub fn snapshot(&self) -> AgenticSnapshot {
        let mut sources = self.sources.clone();
        sources.sort_by_key(|s| s.seen);
        let mut hosts = self.hosts.clone();
        hosts.sort_by_key(|h| h.seen);
        AgenticSnapshot { schema: AGENTIC_STATE_SCHEMA.to_owned(), sources, hosts, counters: self.counters }
    }
    /// Load a snapshot into a correlator that has seen nothing. `now` is the manager's clock; a
    /// time after it is pulled back to it. The snapshot is not trusted: anything over a bound
    /// or malformed is refused whole and changes nothing, so the caller can report a cold start.
    pub fn restore(&mut self, snapshot: &AgenticSnapshot, now: u64) -> Result<(), Error> {
        if snapshot.schema != AGENTIC_STATE_SCHEMA
            || now > i64::MAX as u64
            || self.arrivals != 0
            || !self.sources.is_empty()
            || !self.hosts.is_empty()
        {
            return Err(Error::InvalidLimits);
        }
        if snapshot.sources.len() > MAX_SOURCES
            || snapshot.hosts.len() > MAX_HOSTS
            || snapshot.sources.iter().any(|s| {
                s.surfaces.len() > SURFACES_PER_SOURCE
                    || s.failures.len() > FAILURES_PER_SOURCE
                    || s.touches.len() > TOUCHES_PER_SOURCE
            })
            || snapshot.hosts.iter().any(|h| h.denials.len().max(h.audit_denials.len()) > DENIALS_PER_HOST)
        {
            return Err(Error::Capacity);
        }
        let addresses: BTreeSet<IpAddr> = snapshot.sources.iter().map(|s| s.address).collect();
        let assets: BTreeSet<u64> = snapshot.hosts.iter().map(|h| h.asset).collect();
        if addresses.len() != snapshot.sources.len()
            || assets.len() != snapshot.hosts.len()
            || addresses.iter().any(|a| usable(*a) != Some(*a) || a.to_canonical() != *a)
        {
            return Err(Error::Event);
        }
        let past = |t: u64| t.min(now);
        for s in &snapshot.sources {
            // Rebuilt through the live path: duplicates fold and every list is in order.
            let mut kept = Source::new(s.address);
            for x in &s.surfaces {
                kept.add_surface(Surface { at: past(x.at), ..*x }, now);
            }
            for x in &s.failures {
                kept.add_failure(Failure { at: past(x.at), ..*x }, now);
            }
            for x in &s.touches {
                kept.add_touch(Touch { at: past(x.at), ..*x }, now);
            }
            self.arrivals += 1;
            kept.seen = self.arrivals;
            kept.arrived = past(s.arrived);
            kept.fired = s.fired.map(|t| t.map(past));
            self.sources.push(kept);
        }
        for h in &snapshot.hosts {
            self.arrivals += 1;
            let mut kept = Host {
                asset: h.asset,
                seen: self.arrivals,
                login: h.login.map(|(a, t)| (a, past(t))),
                denials: Vec::new(),
                audit_denials: Vec::new(),
                process: h.process.map(past),
                fired: h.fired.map(past),
            };
            for t in &h.denials {
                keep_newest(&mut kept.denials, past(*t), |t| *t, now, DENIALS_PER_HOST);
            }
            for t in &h.audit_denials {
                keep_newest(&mut kept.audit_denials, past(*t), |t| *t, now, DENIALS_PER_HOST);
            }
            self.hosts.push(kept);
        }
        self.counters = snapshot.counters;
        Ok(())
    }
}
