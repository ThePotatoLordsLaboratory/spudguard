use serde::{Deserialize, Serialize};

pub const MAX_STREAMS: usize = 64;
pub const MAX_GAPS: usize = 16;
pub const MAX_KEYS: usize = 4096;
/// BN-02's stricter 4 MiB wins over BN-07's 8 MiB. Includes all owned
/// fixed state and reserved join slots, not just populated key contents.
pub const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EVENT_BYTES: usize = 16 * 1024;
pub const MAX_HEARTBEAT_BYTES: usize = 1024;
pub const RULE_COUNT: usize = 8;
/// Rules a build before `sg-privilege-denied-v1` knew. Settings and checkpoints written by
/// such a build carry per-rule lists of this length; see [`crate::Config`].
pub const LEGACY_RULE_COUNT: usize = 7;

/// Opaque enrollment-local identifiers; never hostnames, names, IPs or URLs.
/// The parent must assign these from authenticated enrollment, not hash secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Id(pub [u8; 16]);

/// Capability returned by Liveness::enroll. Private fields prevent wire
/// deserialization and payload construction. Not cryptographic authentication:
/// only the trusted transport/enrollment adapter may call enroll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub(crate) device: Id,
    pub(crate) stream: u16,
    pub(crate) enrollment: Id,
}
impl Peer {
    pub fn device(self) -> Id {
        self.device
    }
    pub fn stream(self) -> u16 {
        self.stream
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    Live,
    Spooled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecParent { ServiceChild, InteractiveOwner, Missing }

/// Typed, allowlisted facts. These assert source observations, not compromise
/// or causality. No executable/argv/text/role/URL/name field exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", deny_unknown_fields, rename_all = "snake_case")]
pub enum Fact {
    Heartbeat,
    SourceLoss { missed: u64 },
    AccountChange,
    TrustChange,
    ServiceExec,
    /// Trusted adapter supplied context; never infer ancestry from a PID alone.
    InterpreterExec { parent: ExecParent, uid_transition: bool },
    AuthActivity,
    PersistenceChange,
    /// Novelty comes from an owner-approved baseline, never auto-learning.
    NewManagementEdge,
    CronSuccess,
    DefenderFailure,
    Context,
    /// A privilege tool (sudo, su, pkexec, doas) refused a request, or the `nobody` account
    /// ran one. Asserted only by a trusted native decoder ([`crate::privilege_denied`]); it
    /// carries no command text, account name or executable.
    PrivilegeDenied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub epoch: u64,
    pub boot: Id,
    /// Starts at one within an authenticated epoch.
    pub sequence: u64,
    pub event_id: Id,
    /// Source event time is correlation context only, never a liveness clock.
    pub event_seconds: u64,
    pub cursor: u64,
    pub dropped: u64,
    pub delivery: Delivery,
    pub target: Id,
    pub vantage: Id,
    pub severity: Level,
    /// Set by a trusted native decoder, never by SYSLOG_IDENTIFIER or text.
    pub native_context_verified: bool,
    pub fact: Fact,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counters {
    pub accepted: u64,
    pub rejected: u64,
    pub duplicates: u64,
    pub late: u64,
    pub gaps_observed: u64,
    pub missing_observed: u64,
    pub abandoned_missing: u64,
    pub source_drops: u64,
    pub source_loss: u64,
    pub gap_exhaustions: u64,
    pub restarts: u64,
    pub clock_regressions: u64,
}

pub(crate) fn increment(n: &mut u64, amount: u64) {
    *n = n.saturating_add(amount);
}

// Private checkpoint codec; Peer itself intentionally has no Deserialize implementation.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Peer", deny_unknown_fields)]
pub(crate) struct PeerState {
    device: Id,
    stream: u16,
    enrollment: Id,
}
