//! Opt-in correlation of an intrusion's steps on one machine, beside the rule engine.
//!
//! One odd login, one odd program or one changed file is usually nothing. The three rules here
//! look for the steps together, on one machine and within minutes, in records of different
//! sources. A finding says "these records lie close together", never that one caused another.
//!
//! **What it is.** [`ChainCorrelator`] is a separate value the caller chooses to keep, like
//! [`crate::agentic::AgenticCorrelator`]. The engine, its rules, results, census and saved state
//! do not know it exists. The caller names each record's meaning as a [`ChainSignal`]; nothing
//! here reads text. A finding is evidence only: its [`Authority`] can only be `none`.
//!
//! **The rules** (windows run on event time and are inclusive):
//! - [`ChainRule::AuthExecPersist`]: an unusual login or gain of privilege, a suspicious
//!   process and a persistence change within [`CHAIN_SECONDS`]. The first two come in either
//!   order (a web shell runs before it gains privilege); the change is not first.
//! - [`ChainRule::PrivilegePersist`]: an unusual gain of privilege, or [`DENIED_BURST`] refused
//!   requests within [`DENIED_BURST_SECONDS`], then within [`PRIVILEGE_SECONDS`] a change of a
//!   critical path ([`PersistencePath::critical`]) with no matching receipt.
//! - [`ChainRule::NewAdminPath`]: an account or source outside the owner's approved baseline,
//!   then a privilege tool, then a change of the login, sudo or service settings, within
//!   [`CHAIN_SECONDS`]. An entry whose identity is only claimed stays context.
//!
//! One change is reported by the first of these that holds. "Then" allows [`REORDER_SECONDS`]
//! between records of different sources. Every link is a different record: one record that
//! claims to be several steps is not a chain. A step that is new and nothing more
//! ([`ChainSignal::NovelExec`]) is never a link, and no rule holds on one step.
//!
//! **What explains a record, and what never does.**
//! - The package manager having run nearby ([`ChainContext::PackageNearby`]) explains nothing.
//! - A declared upgrade explains unit and cron changes only. Never a critical path.
//! - A signed [`ChangeReceipt`] explains exactly the change it names: same machine, path, object
//!   and time, signature verified. Even so a critical change stays a link of the three-step
//!   rule, with the receipt noted: a receipt does not explain the login and the process.
//! - An approved backup explains its own processes, a routine download its own process unless a
//!   service started a shell. Nothing else on the machine becomes quieter.
//! - An explanation counts only on a record of [`IdentityConfidence::Verified`]: a name in a
//!   record never quiets it.
//!
//! **Order and clocks.** A time after the manager's clock is pulled back to it, so a machine
//! whose clock is ahead cannot place a step in the future. The manager's clock going back by up
//! to [`CLOCK_STEP_SECONDS`] moves nothing; after a longer way back, the steps dated ahead of it
//! are the first to give way. A step that arrives late counts where it belongs. A
//! machine whose own clock jumps by more than a window between two steps is not joined.
//!
//! **Bounds.** At most [`MAX_MACHINES`] machines of [`LINKS_PER_MACHINE`] fixed-size links each
//! and [`MAX_COOLDOWNS`] cooldowns: at most [`STATE_BYTES`]. Each kind of step has its own places,
//! so a flood of one cannot push out another. At the machine bound the one with the weakest
//! identity, then the fewest steps, gives way, and a claimed identity never displaces a better
//! one. [`FINDINGS_PER_MINUTE`] holds for each rule, and apart for findings on claimed identity,
//! so forged machines cannot use up a real one's. What a bound drops is in [`ChainCounters`].
use crate::canary::digest;
use crate::{Error, Id, Level, RuleLabel};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::BTreeSet;

/// Window of the three-step and the new-admin-path rule, in seconds.
pub const CHAIN_SECONDS: u64 = 1800;
/// From the gain of privilege to the change, in seconds.
pub const PRIVILEGE_SECONDS: u64 = 900;
pub const DENIED_BURST: usize = 3;
pub const DENIED_BURST_SECONDS: u64 = 180;
/// How far records of different sources may be out of order.
pub const REORDER_SECONDS: u64 = 30;
/// Seconds within which a rule does not name the same path on the same machine again.
pub const COOLDOWN_SECONDS: u64 = 1800;
/// Findings per rule in one minute of the manager's clock, apart for claimed identities.
pub const FINDINGS_PER_MINUTE: u32 = 16;
/// The manager's clock may go back this far without moving the times of records.
pub const CLOCK_STEP_SECONDS: u64 = 3600;
/// A receipt valid for longer than this is a blanket approval and matches nothing.
pub const MAX_RECEIPT_SECONDS: u64 = 86_400;

pub const MAX_MACHINES: usize = 128;
pub const LINKS_PER_MACHINE: usize = 32;
pub const MAX_COOLDOWNS: usize = 512;
pub const MAX_EVIDENCE_ID_BYTES: usize = 64;
/// Links of one finding at most.
pub const MAX_EVIDENCE: usize = DENIED_BURST + 1;
/// Upper bound of the retained state. Every list is filled to a power of two and never past it,
/// so its allocation never exceeds its bound.
pub const STATE_BYTES: usize = MAX_MACHINES * (size_of::<Machine>() + LINKS_PER_MACHINE * size_of::<Link>())
    + MAX_COOLDOWNS * size_of::<(u128, u64)>();
const _: () = assert!(STATE_BYTES < 512 * 1024);
const _: () =
    assert!(MAX_MACHINES.is_power_of_two() && LINKS_PER_MACHINE.is_power_of_two() && MAX_COOLDOWNS.is_power_of_two());

/// Schema label of [`ChainSnapshot`]; a different label is never trusted.
pub const CHAIN_STATE_SCHEMA: &str = "spudguard.chain-state.v1";

/// Codes a finding's `limitations` can hold.
pub mod limitation {
    /// Always: the records share a machine and a time, nothing more is known.
    pub const JOINED_BY_TIME: &str = "joined_by_machine_and_time_only";
    /// The weakest link's identity is corroborated, not verified.
    pub const IDENTITY_CORROBORATED: &str = "identity_corroborated_only";
    /// The weakest link's identity is only what the record claims.
    pub const IDENTITY_CLAIMED: &str = "identity_claimed_only";
    /// A link's time was after the manager's clock and was pulled back to it.
    pub const TIME_CLAMPED: &str = "event_time_clamped";
    /// The links' times are not in the order of the rule: the change is dated before a step.
    pub const ORDER_UNCLEAR: &str = "step_order_unclear";
    /// The package manager ran nearby, or an upgrade was declared. It explains nothing here.
    pub const PACKAGE_ACTIVITY: &str = "package_activity_does_not_explain";
    /// The change has a matching receipt; the steps before it do not.
    pub const RECEIPT_PRESENT: &str = "change_receipt_present";
    /// A receipt was offered that does not match the change.
    pub const RECEIPT_UNMATCHED: &str = "change_receipt_not_matched";
    /// An explanation was offered on a record whose identity is not verified.
    pub const CONTEXT_UNVERIFIED: &str = "context_not_verified";
}
use limitation as lim;

const CLAMPED: u8 = 1;
const PACKAGE: u8 = 2;
const RECEIPT: u8 = 4;
const RECEIPT_UNMATCHED: u8 = 8;
const CONTEXT_UNVERIFIED: u8 = 16;
const KNOWN_FLAGS: u8 = 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainRule {
    AuthExecPersist,
    PrivilegePersist,
    NewAdminPath,
}
pub const CHAIN_RULES: [ChainRule; 3] =
    [ChainRule::AuthExecPersist, ChainRule::PrivilegePersist, ChainRule::NewAdminPath];
impl ChainRule {
    /// Stable rule code.
    pub fn code(self) -> &'static str {
        match self {
            Self::AuthExecPersist => "sg-chain-auth-exec-persist-v1",
            Self::PrivilegePersist => "sg-chain-priv-persist-v1",
            Self::NewAdminPath => "sg-chain-new-admin-path-v1",
        }
    }
    pub fn level(self) -> Level {
        match self {
            Self::AuthExecPersist | Self::PrivilegePersist => Level::High,
            Self::NewAdminPath => Level::Medium,
        }
    }
    /// Plain words and category, in the vocabulary of the typed-rule labels.
    pub fn label(self) -> RuleLabel {
        match self {
            Self::AuthExecPersist => RuleLabel {
                description: "An unusual login or gain of admin rights, a suspicious program and a change that survives a restart, all on one machine.",
                groups: &["login", "process", "file_change"],
            },
            Self::PrivilegePersist => RuleLabel {
                description: "Unusual or refused admin rights were soon followed by a change to a file that controls logins or admin rights.",
                groups: &["sudo", "file_change"],
            },
            Self::NewAdminPath => RuleLabel {
                description: "A login not seen before used an admin tool and changed login, admin or service settings.",
                groups: &["login", "sudo", "file_change"],
            },
        }
    }
    fn index(self) -> usize {
        self as usize
    }
}

/// How sure the caller is which machine and account a record is about. Weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityConfidence {
    /// Only what the record says about itself.
    ClaimedOnly,
    /// An independent record agrees.
    Corroborated,
    /// The enrolled device and a trusted decoder vouch for it.
    Verified,
}
impl IdentityConfidence {
    pub fn code(self) -> &'static str {
        match self {
            Self::ClaimedOnly => "claimed_only",
            Self::Corroborated => "corroborated",
            Self::Verified => "verified",
        }
    }
}

/// What a finding may do. There is one value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authority {
    #[default]
    None,
}
impl Authority {
    pub fn code(self) -> &'static str {
        match self {
            Self::None => "none",
        }
    }
}

/// Where a change that outlives a restart or a logout was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistencePath {
    AuthorizedKeys,
    SystemdUnit,
    Sudoers,
    Cron,
    Pam,
    LdSoPreload,
    SshConfig,
    /// The account files.
    Shadow,
}
pub const PERSISTENCE_PATHS: [PersistencePath; 8] = [
    PersistencePath::AuthorizedKeys,
    PersistencePath::SystemdUnit,
    PersistencePath::Sudoers,
    PersistencePath::Cron,
    PersistencePath::Pam,
    PersistencePath::LdSoPreload,
    PersistencePath::SshConfig,
    PersistencePath::Shadow,
];
impl PersistencePath {
    pub fn code(self) -> &'static str {
        match self {
            Self::AuthorizedKeys => "authorized_keys",
            Self::SystemdUnit => "systemd_unit",
            Self::Sudoers => "sudoers",
            Self::Cron => "cron",
            Self::Pam => "pam",
            Self::LdSoPreload => "ld_so_preload",
            Self::SshConfig => "ssh_config",
            Self::Shadow => "shadow",
        }
    }
    /// The path of a file-watch record's `group`, if it is one of these.
    pub fn from_fim_group(group: &str) -> Option<Self> {
        Some(match group {
            "authorized_keys" => Self::AuthorizedKeys,
            "systemd" => Self::SystemdUnit,
            "sudoers" => Self::Sudoers,
            "cron" => Self::Cron,
            "pam" => Self::Pam,
            "loader" => Self::LdSoPreload,
            "ssh" => Self::SshConfig,
            "account" => Self::Shadow,
            _ => return None,
        })
    }
    /// Decides who may log in or become root, so no package context ever explains it. Units and
    /// cron files are the ones packages change all the time.
    pub fn critical(self) -> bool {
        !matches!(self, Self::SystemdUnit | Self::Cron)
    }
    /// A way for an administrator to come in.
    fn admin(self) -> bool {
        matches!(self, Self::AuthorizedKeys | Self::SshConfig | Self::Sudoers | Self::SystemdUnit)
    }
}

/// What one record shows, as the caller's trusted decoder named it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainSignal {
    AuthAnomaly,
    /// A gain of privilege that is not routine.
    PrivilegeEscalation,
    /// One refused request for privilege.
    PrivilegeDenied,
    /// An administrative login by an account or source outside the owner's approved baseline,
    /// which is never learned from events.
    NewAdminEntry,
    /// A privilege tool ran, routine or not.
    PrivilegeTool,
    ServiceToShell,
    SuspiciousExec,
    /// A program not seen before, and nothing more: context, never a link.
    NovelExec,
    Persistence(PersistencePath),
}
impl ChainSignal {
    pub fn code(self) -> &'static str {
        match self {
            Self::AuthAnomaly => "auth_anomaly",
            Self::PrivilegeEscalation => "privilege_escalation",
            Self::PrivilegeDenied => "privilege_denied",
            Self::NewAdminEntry => "new_admin_entry",
            Self::PrivilegeTool => "privilege_tool",
            Self::ServiceToShell => "service_to_shell",
            Self::SuspiciousExec => "suspicious_exec",
            Self::NovelExec => "novel_exec",
            Self::Persistence(path) => path.code(),
        }
    }
    fn class(self) -> Class {
        match self {
            Self::AuthAnomaly => Class::Auth,
            Self::PrivilegeEscalation => Class::Privilege,
            Self::PrivilegeDenied => Class::Denied,
            Self::NewAdminEntry => Class::Entry,
            Self::PrivilegeTool => Class::Tool,
            Self::ServiceToShell | Self::SuspiciousExec | Self::NovelExec => Class::Exec,
            Self::Persistence(_) => Class::Persistence,
        }
    }
    fn path(self) -> Option<PersistencePath> {
        match self {
            Self::Persistence(path) => Some(path),
            _ => None,
        }
    }
}
/// Kinds of step, each with its own places on a machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    Auth,
    Privilege,
    Denied,
    Entry,
    Tool,
    Exec,
    Persistence,
}
const PLACES: usize = 4;
const PERSISTENCE_PLACES: usize = PERSISTENCE_PATHS.len();
const _: () = assert!(6 * PLACES + PERSISTENCE_PLACES == LINKS_PER_MACHINE && PLACES >= DENIED_BURST);
impl Class {
    fn places(self) -> usize {
        if self == Self::Persistence { PERSISTENCE_PLACES } else { PLACES }
    }
}

/// An owner-signed statement that one change was meant. The caller checks the signature and
/// states the result; everything else is checked here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangeReceipt<'a> {
    pub asset: &'a str,
    pub path: PersistencePath,
    /// The changed object: a digest of the file and its new content or state.
    pub object: Id,
    pub valid_from: u64,
    pub valid_until: u64,
    pub signature_verified: bool,
}

/// What is known around a record. See the module documentation for what each explains.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChainContext<'a> {
    #[default]
    Unexplained,
    /// The package manager ran on the machine at about that time.
    PackageNearby,
    /// The owner declared the upgrade beforehand and the file is the package's.
    DeclaredPackageUpgrade,
    /// On the owner's list of backup jobs, matched by unit and executable.
    ApprovedBackup,
    /// On the owner's list of downloads, matched by unit and executable.
    RoutineDownload,
    Receipt(ChangeReceipt<'a>),
}

/// One record, named by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainInput<'a> {
    /// The record's durable id: at most [`MAX_EVIDENCE_ID_BYTES`] letters, digits and `-_.:`.
    pub evidence_id: &'a str,
    pub signal: ChainSignal,
    pub identity: IdentityConfidence,
    pub context: ChainContext<'a>,
    /// For a persistence change: what [`ChangeReceipt::object`] is compared with.
    pub object: Option<Id>,
}

/// One record of a finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChainLink {
    pub evidence_id: String,
    /// [`ChainSignal::code`].
    pub signal: &'static str,
    pub identity_confidence: IdentityConfidence,
    pub seconds: u64,
}

/// One finding. Evidence only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChainFinding {
    pub rule: ChainRule,
    pub code: &'static str,
    pub level: Level,
    pub description: &'static str,
    pub groups: &'static [&'static str],
    pub asset: String,
    /// The path whose change completed the chain.
    pub path: PersistencePath,
    /// In order of time; at most [`MAX_EVIDENCE`], each a different record.
    pub links: Vec<ChainLink>,
    /// The ids of `links`, in the same order.
    pub evidence_ids: Vec<String>,
    /// The weakest of the links'.
    pub identity_confidence: IdentityConfidence,
    pub first_seconds: u64,
    pub last_seconds: u64,
    /// Codes of [`limitation`].
    pub limitations: Vec<&'static str>,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

/// Lifetime counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ChainCounters {
    pub findings: u64,
    /// Findings not returned because the same one was a moment before.
    pub cooled_down: u64,
    /// Findings not returned because of [`FINDINGS_PER_MINUTE`].
    pub rate_limited: u64,
    /// Records seen before.
    pub duplicates: u64,
    /// Records that are new and nothing more.
    pub context_only: u64,
    /// Records an approved job, a declared upgrade or a receipt explained.
    pub explained: u64,
    /// Links given up or refused while their window was still open.
    pub link_evictions: u64,
    /// Machines forgotten for another one.
    pub machine_evictions: u64,
    /// Records of machines not taken in, because every one held has a better identity.
    pub machines_refused: u64,
    pub cooldown_evictions: u64,
}
fn count(n: &mut u64) {
    *n = n.saturating_add(1);
}

/// An evidence id in place, so that the state's size does not depend on what a record says.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct EvidenceId {
    len: u8,
    bytes: [u8; MAX_EVIDENCE_ID_BYTES],
}
impl EvidenceId {
    fn new(text: &str) -> Option<Self> {
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
        if text.is_empty() || !text.bytes().all(plain) {
            return None;
        }
        let mut bytes = [0; MAX_EVIDENCE_ID_BYTES];
        bytes.get_mut(..text.len())?.copy_from_slice(text.as_bytes());
        Some(Self { len: u8::try_from(text.len()).ok()?, bytes })
    }
    fn as_str(&self) -> &str {
        self.bytes.get(..usize::from(self.len)).and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("")
    }
}
impl std::fmt::Debug for EvidenceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One record kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Link {
    id: EvidenceId,
    signal: ChainSignal,
    identity: IdentityConfidence,
    flags: u8,
    at: u64,
    /// Arrival order.
    seq: u64,
}
impl Link {
    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
    fn critical(&self) -> bool {
        self.signal.path().is_some_and(PersistencePath::critical)
    }
    /// What it is worth keeping, at the manager's clock `now`. Once its window is over only its
    /// arrival matters, so old links never hold their places.
    fn worth(&self, now: u64) -> (bool, bool, IdentityConfidence, u64, u64) {
        if self.open(now) {
            (true, self.critical() && !self.has(RECEIPT), self.identity, self.at, self.seq)
        } else {
            (false, false, IdentityConfidence::ClaimedOnly, 0, self.seq)
        }
    }
    /// Its window holds `now`. Not while it is dated after `now`: the manager's clock went back
    /// since, and the link would keep every new one out until the clock has caught up.
    fn open(&self, now: u64) -> bool {
        self.at <= now && self.at.saturating_add(CHAIN_SECONDS) >= now
    }
}

fn before(first: &Link, then: &Link) -> bool {
    first.at <= then.at.saturating_add(REORDER_SECONDS)
}
/// Seconds from the first to the last of them.
fn span(links: &[Link]) -> u64 {
    let last = links.iter().map(|l| l.at).max().unwrap_or(0);
    last.saturating_sub(links.iter().map(|l| l.at).min().unwrap_or(0))
}
fn weakest(links: &[Link]) -> IdentityConfidence {
    links.iter().map(|l| l.identity).min().unwrap_or(IdentityConfidence::ClaimedOnly)
}
/// The best of these that holds `new` and names no record twice: the surest identity, then the
/// closest together.
fn best(new: &Link, chains: impl Iterator<Item = Vec<Link>>) -> Option<Vec<Link>> {
    let distinct = |c: &[Link]| c.iter().map(|l| l.id).collect::<BTreeSet<_>>().len() == c.len();
    chains.filter(|c| c.iter().any(|l| l.seq == new.seq) && distinct(c)).max_by_key(|c| (weakest(c), Reverse(span(c))))
}

struct Found {
    rule: ChainRule,
    path: PersistencePath,
    links: Vec<Link>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Machine {
    /// Digest of the asset id.
    key: u128,
    /// The manager's clock, and the arrival order, of its newest record.
    arrived: u64,
    seen: u64,
    links: Vec<Link>,
}
impl Machine {
    /// How much is lost if it goes. Nothing once it has been quiet for a window.
    fn rank(&self, now: u64) -> (bool, IdentityConfidence, usize) {
        if self.arrived.abs_diff(now) > CHAIN_SECONDS {
            return (false, IdentityConfidence::ClaimedOnly, 0);
        }
        let best = self.links.iter().map(|l| l.identity).max().unwrap_or(IdentityConfidence::ClaimedOnly);
        (true, best, self.links.iter().map(|l| l.signal.class()).collect::<BTreeSet<_>>().len())
    }
    /// The links a step can be: `new` alone when it is one, else all that are kept.
    fn steps<'a>(&'a self, new: &'a Link, want: fn(ChainSignal) -> bool) -> Vec<&'a Link> {
        if want(new.signal) { vec![new] } else { self.links.iter().filter(|l| want(l.signal)).collect() }
    }
    /// Every chain `new` completes, at most one for each changed path kept.
    fn chains(&self, new: &Link) -> Vec<Found> {
        let mut out = Vec::new();
        for p in self.steps(new, |s| s.path().is_some()) {
            let Some(path) = p.signal.path() else { continue };
            let found = |rule, links: Option<Vec<Link>>| links.map(|links| Found { rule, path, links });
            out.extend(
                found(ChainRule::AuthExecPersist, self.auth_exec_persist(p, new))
                    .or_else(|| found(ChainRule::PrivilegePersist, self.privilege_persist(p, new)))
                    .or_else(|| found(ChainRule::NewAdminPath, self.new_admin_path(p, path, new))),
            );
        }
        out
    }
    fn auth_exec_persist(&self, p: &Link, new: &Link) -> Option<Vec<Link>> {
        let auths = self.steps(new, |s| matches!(s, ChainSignal::AuthAnomaly | ChainSignal::PrivilegeEscalation));
        let execs = self.steps(new, |s| s.class() == Class::Exec);
        let triples = auths.iter().flat_map(|a| {
            execs.iter().map(move |e| if a.at <= e.at { vec![**a, **e, *p] } else { vec![**e, **a, *p] })
        });
        best(new, triples.filter(|c| span(c) <= CHAIN_SECONDS && c.first().is_some_and(|l| before(l, p))))
    }
    fn privilege_persist(&self, p: &Link, new: &Link) -> Option<Vec<Link>> {
        if !p.critical() || p.has(RECEIPT) {
            return None;
        }
        let soon = |l: &Link| before(l, p) && p.at.saturating_sub(l.at) <= PRIVILEGE_SECONDS;
        let gains = self.steps(new, |s| s == ChainSignal::PrivilegeEscalation);
        let gains = gains.into_iter().filter(|l| soon(l)).map(|l| vec![*l, *p]);
        let mut denied: Vec<Link> = self.links.iter().chain([new]).copied().collect();
        denied.retain(|l| l.signal == ChainSignal::PrivilegeDenied && soon(l));
        denied.sort_by_key(|l| (l.at, l.seq));
        let bursts = denied.windows(DENIED_BURST).filter(|b| span(b) <= DENIED_BURST_SECONDS);
        best(new, gains.chain(bursts.map(|b| b.iter().copied().chain([*p]).collect())))
    }
    fn new_admin_path(&self, p: &Link, path: PersistencePath, new: &Link) -> Option<Vec<Link>> {
        if !path.admin() || p.has(RECEIPT) {
            return None;
        }
        let entries = self.steps(new, |s| s == ChainSignal::NewAdminEntry);
        let tools = self.steps(new, |s| matches!(s, ChainSignal::PrivilegeTool | ChainSignal::PrivilegeEscalation));
        let triples = entries
            .iter()
            .filter(|e| e.identity >= IdentityConfidence::Corroborated)
            .flat_map(|e| tools.iter().filter(move |t| before(e, t)).map(move |t| vec![**e, **t, *p]))
            .filter(|c| span(c) <= CHAIN_SECONDS && c.iter().all(|l| before(l, p)));
        best(new, triples)
    }
    /// Keep `new`, at the bound of its kind in the place of the one least worth keeping (which
    /// may be itself). Returns true when one whose window is still open was lost.
    fn keep(&mut self, new: Link, now: u64) -> bool {
        let class = new.signal.class();
        let held = || self.links.iter().enumerate().filter(|(_, l)| l.signal.class() == class);
        if held().count() < class.places() {
            self.links.push(new);
            return false;
        }
        let Some((i, worth)) = held().map(|(i, l)| (i, l.worth(now))).min_by_key(|(_, w)| *w) else { return false };
        if new.worth(now) < worth {
            return new.open(now);
        }
        if let Some(slot) = self.links.get_mut(i) {
            *slot = new;
        }
        worth.0
    }
}

/// Saved form of one link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkState {
    evidence_id: String,
    signal: ChainSignal,
    identity: IdentityConfidence,
    flags: u8,
    at: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineState {
    key: String,
    arrived: u64,
    links: Vec<LinkState>,
}
/// The durable state, for [`ChainCorrelator::restore`]. Saved by the caller on its own: the
/// engine's [`crate::EngineSnapshot`] does not change. Without it a restart starts cold, which
/// loses at most [`CHAIN_SECONDS`] of lead-up and may repeat a finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainSnapshot {
    pub schema: String,
    machines: Vec<MachineState>,
    cooldowns: Vec<(String, u64)>,
    #[serde(default)]
    pub counters: ChainCounters,
}
fn key_text(key: u128) -> String {
    format!("{key:032x}")
}
fn read_key(text: &str) -> Option<u128> {
    u128::from_str_radix(text, 16).ok().filter(|k| key_text(*k) == text)
}

/// See the module documentation.
#[derive(Clone, Debug, Default)]
pub struct ChainCorrelator {
    machines: Vec<Machine>,
    /// Time of the last finding by digest of machine, rule, path and whether only claimed.
    cooldowns: Vec<(u128, u64)>,
    /// The manager's clock, not counting small steps back.
    clock: u64,
    arrivals: u64,
    /// Per rule, for claimed identities and for the rest: start of the current minute of the
    /// manager's clock, and findings in it.
    minutes: [[(u64, u32); 2]; CHAIN_RULES.len()],
    pub counters: ChainCounters,
}
impl ChainCorrelator {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn machine_len(&self) -> usize {
        self.machines.len()
    }
    pub fn cooldown_len(&self) -> usize {
        self.cooldowns.len()
    }
    /// Heap bytes of the retained state, from the allocations themselves.
    pub fn state_bytes(&self) -> usize {
        self.machines.capacity() * size_of::<Machine>()
            + self.machines.iter().map(|m| m.links.capacity() * size_of::<Link>()).sum::<usize>()
            + self.cooldowns.capacity() * size_of::<(u128, u64)>()
    }

    /// Take one record of the machine `asset` (its authenticated id, never a field of the
    /// record). `event_seconds` is the record's time and `now` the manager's clock. Returns what
    /// the record completed, usually nothing.
    pub fn observe(
        &mut self,
        asset: &str,
        input: &ChainInput<'_>,
        event_seconds: u64,
        now: u64,
    ) -> Result<Vec<ChainFinding>, Error> {
        if asset.is_empty() || asset.len() > 128 {
            return Err(Error::Boundary);
        }
        let Some(id) = EvidenceId::new(input.evidence_id).filter(|_| now <= i64::MAX as u64) else {
            return Err(Error::Event);
        };
        if now >= self.clock || self.clock - now > CLOCK_STEP_SECONDS {
            self.clock = now;
        }
        let clock = self.clock;
        let at = event_seconds.min(clock);
        if input.signal == ChainSignal::NovelExec {
            count(&mut self.counters.context_only);
            return Ok(Vec::new());
        }
        let Some(mut flags) = judge(asset, input, at) else {
            count(&mut self.counters.explained);
            return Ok(Vec::new());
        };
        if at < event_seconds {
            flags |= CLAMPED;
        }
        self.arrivals = self.arrivals.saturating_add(1);
        let new = Link { id, signal: input.signal, identity: input.identity, flags, at, seq: self.arrivals };
        let Some(machine) = self.machine(digest(&[asset]), input.identity, clock) else {
            count(&mut self.counters.machines_refused);
            return Ok(Vec::new());
        };
        if machine.links.iter().any(|l| (l.id, l.signal) == (id, input.signal)) {
            count(&mut self.counters.duplicates);
            return Ok(Vec::new());
        }
        // Judged before it is kept, so a full machine never misses what its newest record shows.
        let found = machine.chains(&new);
        let lost = machine.keep(new, clock);
        if lost {
            count(&mut self.counters.link_evictions);
        }
        Ok(found.into_iter().filter_map(|f| self.admit(asset, f, now)).collect())
    }

    /// The entry of one machine, made if needed. `None` when the table is full of machines with
    /// a better identity than this record's.
    fn machine(&mut self, key: u128, identity: IdentityConfidence, now: u64) -> Option<&mut Machine> {
        let i = match self.machines.iter().position(|m| m.key == key) {
            Some(i) => i,
            None => {
                if self.machines.len() >= MAX_MACHINES {
                    let least = self.machines.iter().enumerate().map(|(i, m)| (m.rank(now), m.seen, i)).min()?;
                    let ((fresh, held, _), _, i) = least;
                    if fresh && held > identity {
                        return None;
                    }
                    self.machines.swap_remove(i);
                    count(&mut self.counters.machine_evictions);
                }
                self.machines.push(Machine { key, arrived: now, seen: 0, links: Vec::new() });
                self.machines.len() - 1
            }
        };
        let machine = self.machines.get_mut(i)?;
        machine.arrived = now;
        machine.seen = self.arrivals;
        Some(machine)
    }
    /// Cooldown, then the limit of findings a minute. One held back by the limit starts no
    /// cooldown.
    fn admit(&mut self, asset: &str, f: Found, now: u64) -> Option<ChainFinding> {
        let Found { rule, path, mut links } = f;
        let identity = weakest(&links);
        let claimed = identity == IdentityConfidence::ClaimedOnly;
        let in_order = links.is_sorted_by_key(|l| l.at);
        links.sort_by_key(|l| (l.at, l.seq));
        let (first, last) = (links.first()?.at, links.last()?.at);
        let key = digest(&[asset, rule.code(), path.code(), if claimed { "claimed" } else { "" }]);
        let held = self.cooldowns.iter().position(|(k, _)| *k == key);
        if held.and_then(|i| self.cooldowns.get(i)).is_some_and(|(_, t)| t.abs_diff(last) < COOLDOWN_SECONDS) {
            count(&mut self.counters.cooled_down);
            return None;
        }
        let (start, used) = self.minutes.get_mut(rule.index())?.get_mut(usize::from(claimed))?;
        if now < *start || now - *start >= 60 {
            (*start, *used) = (now, 0);
        }
        if *used >= FINDINGS_PER_MINUTE {
            count(&mut self.counters.rate_limited);
            return None;
        }
        *used += 1;
        count(&mut self.counters.findings);
        match held.and_then(|i| self.cooldowns.get_mut(i)) {
            Some(slot) => slot.1 = last,
            None => {
                // One ahead of a clock that went back goes first, then the oldest.
                let clock = self.clock;
                let least = || self.cooldowns.iter().enumerate().min_by_key(|(_, c)| (c.1 <= clock, c.1));
                if self.cooldowns.len() >= MAX_COOLDOWNS
                    && let Some(least) = least().map(|(i, _)| i)
                {
                    self.cooldowns.swap_remove(least);
                    count(&mut self.counters.cooldown_evictions);
                }
                self.cooldowns.push((key, last));
            }
        }
        let flag = |f| links.iter().any(|l| l.has(f));
        let limitations = [
            (true, lim::JOINED_BY_TIME),
            (identity == IdentityConfidence::Corroborated, lim::IDENTITY_CORROBORATED),
            (claimed, lim::IDENTITY_CLAIMED),
            (flag(CLAMPED), lim::TIME_CLAMPED),
            (!in_order, lim::ORDER_UNCLEAR),
            (flag(PACKAGE), lim::PACKAGE_ACTIVITY),
            (flag(RECEIPT), lim::RECEIPT_PRESENT),
            (flag(RECEIPT_UNMATCHED), lim::RECEIPT_UNMATCHED),
            (flag(CONTEXT_UNVERIFIED), lim::CONTEXT_UNVERIFIED),
        ];
        let label = rule.label();
        Some(ChainFinding {
            rule,
            code: rule.code(),
            level: rule.level(),
            description: label.description,
            groups: label.groups,
            asset: asset.to_owned(),
            path,
            links: links
                .iter()
                .map(|l| ChainLink {
                    evidence_id: l.id.as_str().to_owned(),
                    signal: l.signal.code(),
                    identity_confidence: l.identity,
                    seconds: l.at,
                })
                .collect(),
            evidence_ids: links.iter().map(|l| l.id.as_str().to_owned()).collect(),
            identity_confidence: identity,
            first_seconds: first,
            last_seconds: last,
            limitations: limitations.into_iter().filter(|(on, _)| *on).map(|(_, code)| code).collect(),
            authority: Authority::None,
        })
    }

    /// Copy the durable state out, oldest entries first.
    pub fn snapshot(&self) -> ChainSnapshot {
        let mut machines: Vec<&Machine> = self.machines.iter().collect();
        machines.sort_by_key(|m| m.seen);
        let state = |m: &Machine| {
            let mut links = m.links.clone();
            links.sort_by_key(|l| l.seq);
            let state = |l: &Link| LinkState {
                evidence_id: l.id.as_str().to_owned(),
                signal: l.signal,
                identity: l.identity,
                flags: l.flags,
                at: l.at,
            };
            MachineState { key: key_text(m.key), arrived: m.arrived, links: links.iter().map(state).collect() }
        };
        ChainSnapshot {
            schema: CHAIN_STATE_SCHEMA.to_owned(),
            machines: machines.into_iter().map(state).collect(),
            cooldowns: self.cooldowns.iter().map(|(k, t)| (key_text(*k), *t)).collect(),
            counters: self.counters,
        }
    }
    /// Load a snapshot into a correlator that has seen nothing. `now` is the manager's clock; a
    /// time after it is pulled back to it. The snapshot is not trusted: anything over a bound
    /// or malformed is refused whole and changes nothing, so the caller can report a cold start.
    pub fn restore(&mut self, snapshot: &ChainSnapshot, now: u64) -> Result<(), Error> {
        if snapshot.schema != CHAIN_STATE_SCHEMA
            || now > i64::MAX as u64
            || self.arrivals != 0
            || !self.machines.is_empty()
            || !self.cooldowns.is_empty()
        {
            return Err(Error::InvalidLimits);
        }
        if snapshot.machines.len() > MAX_MACHINES || snapshot.cooldowns.len() > MAX_COOLDOWNS {
            return Err(Error::Capacity);
        }
        let mut fresh = Self { clock: now, counters: snapshot.counters, ..Self::default() };
        for m in &snapshot.machines {
            let key = read_key(&m.key).ok_or(Error::Event)?;
            if fresh.machines.iter().any(|x| x.key == key) {
                return Err(Error::Event);
            }
            let mut links: Vec<Link> = Vec::new();
            for l in &m.links {
                let id = EvidenceId::new(&l.evidence_id).ok_or(Error::Event)?;
                if l.flags & !KNOWN_FLAGS != 0
                    || l.signal == ChainSignal::NovelExec
                    || links.iter().any(|x| (x.id, x.signal) == (id, l.signal))
                {
                    return Err(Error::Event);
                }
                let class = l.signal.class();
                if links.iter().filter(|x| x.signal.class() == class).count() >= class.places() {
                    return Err(Error::Capacity);
                }
                fresh.arrivals += 1;
                let at = l.at.min(now);
                links.push(Link {
                    id,
                    signal: l.signal,
                    identity: l.identity,
                    flags: l.flags,
                    at,
                    seq: fresh.arrivals,
                });
            }
            fresh.machines.push(Machine { key, arrived: m.arrived.min(now), seen: fresh.arrivals, links });
        }
        for (key, at) in &snapshot.cooldowns {
            let key = read_key(key).ok_or(Error::Event)?;
            if fresh.cooldowns.iter().any(|(k, _)| *k == key) {
                return Err(Error::Event);
            }
            fresh.cooldowns.push((key, (*at).min(now)));
        }
        *self = fresh;
        Ok(())
    }
}

/// The flags a record's context gives it, or `None` when the context explains it.
fn judge(asset: &str, input: &ChainInput<'_>, at: u64) -> Option<u8> {
    let path = input.signal.path();
    let critical = path.is_some_and(PersistencePath::critical);
    let (explains, flag, refused) = match input.context {
        ChainContext::Unexplained => return Some(0),
        ChainContext::PackageNearby => return Some(PACKAGE),
        ChainContext::DeclaredPackageUpgrade => (path.is_some() && !critical, PACKAGE, PACKAGE),
        ChainContext::ApprovedBackup => (
            matches!(
                input.signal,
                ChainSignal::SuspiciousExec | ChainSignal::ServiceToShell | ChainSignal::PrivilegeTool
            ),
            0,
            0,
        ),
        ChainContext::RoutineDownload => (input.signal == ChainSignal::SuspiciousExec, 0, 0),
        ChainContext::Receipt(r) => {
            let matches = r.signature_verified
                && r.asset == asset
                && Some(r.path) == path
                && Some(r.object) == input.object
                && (r.valid_from..=r.valid_until).contains(&at)
                && r.valid_until - r.valid_from <= MAX_RECEIPT_SECONDS;
            (matches, if matches { RECEIPT } else { RECEIPT_UNMATCHED }, RECEIPT_UNMATCHED)
        }
    };
    if !explains {
        return Some(flag);
    }
    if input.identity != IdentityConfidence::Verified {
        return Some(refused | CONTEXT_UNVERIFIED);
    }
    // A critical change is never dropped: with a receipt it is kept and marked.
    critical.then_some(flag)
}
