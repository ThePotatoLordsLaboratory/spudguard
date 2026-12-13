//! The one decision: from the facts of a case to exactly one outcome.
//!
//! [`decide`] is pure. It does no I/O and reads no clock: the time is passed in. Given the
//! same input it always gives the same outcome, so the manager can call it again at every
//! tick of a waiting request, with fresh facts, and after a restart.
//!
//! The order of the checks:
//! 1. A proposal that is never automatic (a hold, severing, a list change, ...) is a card.
//! 2. The owner's "deny" wins over everything: no action.
//! 3. A class the site switched off: no action.
//! 4. The threat has ended: no action.
//! 5. Every condition of the class is checked and **every** failure is collected, so the card
//!    says all of what stopped it. A fact that is not supplied is a failure.
//! 6. The wait: a class that waits for the owner asks first and waits until a stated time.
//!    The owner's "approve" ends the wait early; silence until the time leads to the class's
//!    standing rule. A request found long after its time (the manager was down) is a card.
//! 7. A class in shadow returns "would act" with everything a record needs. Only a live class
//!    returns "act now", and only for an action the outcome types can express: they have no
//!    way to say hold, sever, release, renew, or a fix.

use super::address::{self, AddressRefusal, SiteAddresses};
use super::policy::{ClassBoard, ClassMode, Policy};
use super::{ActionClass, Fact, FixVerb, NeverAutomatic};
use crate::caps::CapsConfig;
use spud_proto::Sha256Hex;
use spud_proto::types::Severity;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Corroboration for an address block: at least this many failures ...
pub const BLOCK_MIN_FAILURES: u32 = 20;
/// ... from at least this many different accounts ...
pub const BLOCK_MIN_ACCOUNTS: u32 = 2;
/// ... within this many seconds.
pub const BLOCK_WINDOW_SECS: i64 = 600;
/// Or at least this many independent record sources on the machine naming the address. This
/// second route is off unless the site policy switches it on
/// ([`super::policy::SiteSettings::block_by_independent_sources`]); the coordinator's rule is
/// the failure threshold only.
pub const BLOCK_MIN_INDEPENDENT_SOURCES: usize = 2;
/// The newest record must be at most this old when the block is decided.
pub const BLOCK_FRESH_SECS: i64 = 600;
/// A request found this long after its wait ended (the manager was down, or ticks stopped)
/// is not acted on: its facts may be stale. It becomes a card.
pub const REQUEST_STALE_SECS: i64 = 300;
/// Longest probe name for evidence collection.
pub const MAX_PROBE_LEN: usize = 64;
/// Longest machine, target, lease or case identifier.
pub const MAX_ID_LEN: usize = 128;

/// What a model is for (LIVE-ARCHITECTURE.md, "Who decides, cheapest first").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModelRole {
    /// The small model: it only sorts. It never counts towards agreement; calling a case
    /// routine still stops an action.
    Small,
    /// The large model: it reviews the evidence.
    Large,
    /// The decision model: a verdict, how sure it is, and at most one proposed action.
    Decision,
}

impl ModelRole {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            ModelRole::Small => "small",
            ModelRole::Large => "large",
            ModelRole::Decision => "decision",
        }
    }
}

/// What a model said about acting.
///
/// The manager maps a reviewer's disposition onto this: "expected activity" (harmless) is
/// [`Says::DoNotAct`], "suspicious" is [`Says::Act`], "needs review", "insufficient evidence"
/// and an abstention are [`Says::Unsure`]. What each means for one action is [`stance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Says {
    /// Act, or the activity is suspicious (for the small model: urgent).
    Act,
    /// Do not act: the activity is expected, harmless (for the small model: routine).
    DoNotAct,
    /// Unsure or declined to decide (for the small model: needs review).
    Unsure,
}

impl Says {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Says::Act => "act",
            Says::DoNotAct => "do_not_act",
            Says::Unsure => "unsure",
        }
    }
}

/// How sure a model was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

impl Confidence {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// One model's verdict on the case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// Model name (two verdicts from the same name are one model, whatever the version).
    pub model: String,
    /// Model version.
    pub version: String,
    /// Its role.
    pub role: ModelRole,
    /// What it said.
    pub says: Says,
    /// How sure.
    pub confidence: Confidence,
    /// The class it proposed, if any.
    pub proposes: Option<ActionClass>,
    /// Digest of the evidence it saw. It counts towards agreement only if this is the case's
    /// current evidence digest.
    pub seen_digest: Sha256Hex,
}

/// Where a piece of evidence came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceKind {
    /// A record from the machine's own logs, delivered by its agent.
    HostRecord,
    /// Flow records (network only).
    Flow,
    /// Name lookups (network only).
    NameLookup,
    /// The gateway's events (network only).
    GatewayEvents,
    /// Anything else.
    Other,
}

/// One piece of evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceItem {
    /// Kind.
    pub kind: SourceKind,
    /// The machine the record came from, resolved from its authenticated agent identity.
    pub machine: Option<String>,
    /// The record arrived over the agent's authenticated channel.
    pub authenticated: Fact,
    /// The record source on that machine (for example the login service's log).
    pub source: String,
    /// The outside address the record names.
    pub names_address: Option<Ipv4Addr>,
}

/// Failed logins from one address, counted from the machine's own authenticated records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressFailures {
    /// The address.
    pub address: Ipv4Addr,
    /// Failures.
    pub failures: u32,
    /// Different accounts tried.
    pub distinct_accounts: u32,
    /// First failure (unix seconds).
    pub first_at: i64,
    /// Last failure (unix seconds).
    pub last_at: i64,
}

/// The evidence of a case.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    /// Every piece.
    pub items: Vec<EvidenceItem>,
    /// Failure counts for the address, when the case is about one.
    pub failures: Option<AddressFailures>,
}

/// The facts of the case, from the manager's own records (never from model text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseFacts {
    /// Case.
    pub case_id: String,
    /// Severity; `None` when not known.
    pub severity: Option<Severity>,
    /// The machine the case is about, from the authenticated agent identity.
    pub machine: String,
    /// The machine is on the protected list.
    pub protected: Fact,
    /// The machine is on the site's list of machines allowed this class.
    pub eligible: Fact,
    /// The threat is still going on.
    pub threat_ongoing: Fact,
    /// The case was reopened after an earlier automatic outcome.
    pub reopened_before: Fact,
    /// The machine is already under a lease or hold.
    pub contained: Fact,
    /// The active lease on the machine, if any.
    pub active_lease: Option<String>,
    /// Digest of the case's current evidence.
    pub evidence_digest: Sha256Hex,
}

/// What a model proposed (at most one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proposal {
    /// Block one outside address at one machine's own firewall.
    BlockAddress {
        /// Machine.
        machine: String,
        /// Address.
        address: Ipv4Addr,
    },
    /// Restrict one guest for a lease.
    RestrictGuest {
        /// Guest.
        target: String,
        /// Lease seconds asked for (shortened to the class limit).
        seconds: u32,
    },
    /// Isolate one guest for a lease.
    IsolateGuest {
        /// Guest.
        target: String,
        /// Lease seconds asked for (shortened to the class limit).
        seconds: u32,
    },
    /// Collect evidence under the active lease.
    CollectEvidence {
        /// Guest.
        target: String,
        /// Fixed probe name.
        probe: String,
        /// The lease it runs under.
        lease_id: String,
    },
    /// A fix with an exact undo (shadow only).
    ExactUndoFix {
        /// Machine.
        target: String,
        /// Fix.
        verb: FixVerb,
        /// The undo has been tested for this verb on this machine.
        undo_tested: Fact,
    },
    /// Something that is never automatic.
    NeverAutomatic(NeverAutomatic),
}

impl Proposal {
    /// The class, or `None` for something never automatic.
    pub fn class(&self) -> Option<ActionClass> {
        match self {
            Proposal::BlockAddress { .. } => Some(ActionClass::BlockAddress),
            Proposal::RestrictGuest { .. } => Some(ActionClass::RestrictGuest),
            Proposal::IsolateGuest { .. } => Some(ActionClass::IsolateGuest),
            Proposal::CollectEvidence { .. } => Some(ActionClass::CollectEvidence),
            Proposal::ExactUndoFix { .. } => Some(ActionClass::ExactUndoFix),
            Proposal::NeverAutomatic(_) => None,
        }
    }
    fn target(&self) -> &str {
        match self {
            Proposal::BlockAddress { machine, .. } => machine,
            Proposal::RestrictGuest { target, .. }
            | Proposal::IsolateGuest { target, .. }
            | Proposal::CollectEvidence { target, .. }
            | Proposal::ExactUndoFix { target, .. } => target,
            Proposal::NeverAutomatic(_) => "",
        }
    }
}

/// What one verdict means for one proposed action ([`stance`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stance {
    /// It positively supports this very action: a large or decision model said act, with high
    /// confidence, and proposed exactly this class. Only this counts towards the agreeing
    /// models a class needs (and only when the model saw the current evidence).
    Agrees,
    /// It disagrees with this action: the activity is expected (harmless) with high
    /// confidence. Stops the action and, checked after the fact, is a disagreement for the
    /// class.
    Disagrees,
    /// It doubts this action: it leans towards harmless (expected activity, below high
    /// confidence), or it proposed a different class. Stops the action, because a model that
    /// looked is not sure the activity is bad or wanted another response, but it is not a
    /// disagreement: it never restarts a shadow period or sends a live class back.
    Doubts,
    /// Neither for nor against: suspicious without proposing this action, needs review,
    /// unsure, insufficient evidence, or abstained. Not a disagreement; it simply is not
    /// agreement, which matters only for classes that need agreeing models.
    Neither,
}

impl Stance {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Stance::Agrees => "agrees",
            Stance::Disagrees => "disagrees",
            Stance::Doubts => "doubts",
            Stance::Neither => "neither",
        }
    }
}

/// What a verdict means for an action of `class`. Pure.
///
/// A verdict that proposes nothing is never a disagreement unless it says, with high
/// confidence, that the activity is expected. The verdict contract the manager reads today has
/// no member for a proposed action, so its verdicts always propose nothing and none of them can
/// be [`Stance::Agrees`]: the classes that need agreeing models (restricting and isolating a
/// guest) cannot act on them, which is the safe side.
pub fn stance(v: &Verdict, class: ActionClass) -> Stance {
    match v.says {
        // A sure "expected activity" is the one disagreement, whatever else the verdict names.
        Says::DoNotAct if v.confidence == Confidence::High => return Stance::Disagrees,
        _ if proposes_other(v, class) => {
            // At most one proposed action: naming another is choosing it over this one. That
            // stops this action now, but it is not a claim that the activity was harmless, so
            // it is a doubt and never a disagreement.
            return Stance::Doubts;
        }
        _ => {}
    }
    match v.says {
        Says::DoNotAct if v.confidence == Confidence::High => Stance::Disagrees,
        Says::DoNotAct => Stance::Doubts,
        Says::Act
            if v.role != ModelRole::Small && v.confidence == Confidence::High && v.proposes == Some(class) =>
        {
            Stance::Agrees
        }
        Says::Act | Says::Unsure => Stance::Neither,
    }
}

/// Whether the verdict proposes a class other than `class` (it chose another response).
pub fn proposes_other(v: &Verdict, class: ActionClass) -> bool {
    v.proposes.is_some_and(|p| p != class)
}

/// The executor's lease caps as the manager last saw them (the executor checks them again).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseCounts {
    /// Guests leased now, lab-wide.
    pub leased_lab: u32,
    /// Guests contained now on the guest's node.
    pub contained_on_node: u32,
    /// Separate incidents on this guest in the last day.
    pub target_incidents_today: u32,
    /// Lease seconds used on this guest in the last day.
    pub target_lease_secs_today: u32,
}

/// Counts for this class's limits. `None` means not known, which stops the action.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapCounts {
    /// This class's effects in force on the machine now.
    pub active_on_target: Option<u32>,
    /// This class's actions on the machine in the current day (including any whose outcome
    /// is unknown: they are charged, never refunded).
    pub today_on_target: Option<u32>,
    /// This class's actions across the lab in the current day (charged the same way).
    pub today_lab: Option<u32>,
    /// The executor's lease caps (needed by the two guest classes).
    pub leases: Option<LeaseCounts>,
}

/// The owner's answer to a waiting request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OwnerAnswer {
    /// No answer yet.
    None,
    /// Go ahead now (ends the wait early; every other condition still applies).
    Approve,
    /// Do not act. Always wins.
    Deny,
}

impl OwnerAnswer {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            OwnerAnswer::None => "none",
            OwnerAnswer::Approve => "approve",
            OwnerAnswer::Deny => "deny",
        }
    }
}

/// Everything the decision needs.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// Now (unix seconds), from the caller's trusted clock.
    pub now: i64,
    /// The case.
    pub case: &'a CaseFacts,
    /// The proposal.
    pub proposal: &'a Proposal,
    /// Every model verdict on the case.
    pub verdicts: &'a [Verdict],
    /// The evidence.
    pub evidence: &'a Evidence,
    /// Addresses that may never be blocked.
    pub addresses: &'a SiteAddresses,
    /// Each class's stored mode.
    pub board: &'a ClassBoard,
    /// The numbers in force.
    pub policy: &'a Policy,
    /// Counts for the limits.
    pub counts: &'a CapCounts,
    /// When the waiting request was created, if one exists.
    pub asked_at: Option<i64>,
    /// The owner's answer to it.
    pub owner: OwnerAnswer,
}

/// Why something did not happen (or why a card was left). Every reason has a plain sentence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The site switched the class off.
    ClassOff,
    /// The owner said no.
    OwnerDenied,
    /// The threat has ended.
    ThreatEnded,
    /// Never automatic.
    Never(NeverAutomatic),
    /// Whether the machine is protected is not known.
    ProtectedNotKnown,
    /// Not on the site's list for this class.
    NotEligible,
    /// Whether it is on the site's list is not known.
    EligibleNotKnown,
    /// The proposal names a different machine from the case.
    TargetMismatch,
    /// An identifier is empty, too long or has unexpected characters.
    InvalidIdentifier,
    /// Whether the threat is still going on is not known.
    ThreatNotKnown,
    /// Reopened after an earlier automatic outcome.
    ReopenedBefore,
    /// Whether it was reopened is not known.
    ReopenedNotKnown,
    /// Already contained.
    AlreadyContained,
    /// Whether it is contained is not known.
    ContainedNotKnown,
    /// No active lease for evidence collection, or a different one.
    NoActiveLease,
    /// Not critical.
    NotCritical,
    /// Severity not known.
    SeverityNotKnown,
    /// No evidence that counts.
    EvidenceMissing,
    /// Only network signals.
    EvidenceNetworkOnly,
    /// Not corroborated enough.
    EvidenceNotCorroborated,
    /// The newest record is too old.
    EvidenceStale,
    /// The address may never be blocked.
    Address(AddressRefusal),
    /// Not enough different models agreed.
    TooFewModels,
    /// A model that looked disagreed ([`Stance::Disagrees`]).
    ModelDissent,
    /// A model that looked leaned towards harmless, without being sure ([`Stance::Doubts`]).
    /// Stops the action; not a disagreement.
    ModelDoubt,
    /// A model that looked proposed a different response than this class ([`Stance::Doubts`]).
    /// Stops the action; not a disagreement, and counted on its own for the class.
    ModelOtherProposal,
    /// The undo is not tested.
    UndoNotTested,
    /// One is already in force on this machine.
    CapActive,
    /// The per-machine daily limit is reached.
    CapTargetDay,
    /// The lab-wide daily limit is reached.
    CapLabDay,
    /// A count needed for the limits is not known.
    CapNotKnown,
    /// An executor lease cap would be exceeded.
    ExecutorCap,
    /// The lease asked for is shorter than the class allows.
    SecondsTooShort,
    /// The clock reads earlier than the request's creation.
    ClockBeforeRequest,
    /// The request was found too long after its wait ended.
    RequestTooOld,
    /// The probe name is not valid.
    ProbeInvalid,
}

impl Reason {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Reason::ClassOff => "class_off",
            Reason::OwnerDenied => "owner_denied",
            Reason::ThreatEnded => "threat_ended",
            Reason::Never(n) => n.code(),
            Reason::ProtectedNotKnown => "protected_not_known",
            Reason::NotEligible => "machine_not_eligible",
            Reason::EligibleNotKnown => "eligible_not_known",
            Reason::TargetMismatch => "proposal_target_mismatch",
            Reason::InvalidIdentifier => "invalid_identifier",
            Reason::ThreatNotKnown => "threat_not_known",
            Reason::ReopenedBefore => "case_reopened_before",
            Reason::ReopenedNotKnown => "reopened_not_known",
            Reason::AlreadyContained => "already_contained",
            Reason::ContainedNotKnown => "contained_not_known",
            Reason::NoActiveLease => "no_active_lease",
            Reason::NotCritical => "case_not_critical",
            Reason::SeverityNotKnown => "severity_not_known",
            Reason::EvidenceMissing => "evidence_missing",
            Reason::EvidenceNetworkOnly => "evidence_network_only",
            Reason::EvidenceNotCorroborated => "evidence_not_corroborated",
            Reason::EvidenceStale => "evidence_stale",
            Reason::Address(a) => a.code(),
            Reason::TooFewModels => "too_few_models_agree",
            Reason::ModelDissent => "a_model_disagreed",
            Reason::ModelDoubt => "a_model_leaned_harmless",
            Reason::ModelOtherProposal => "a_model_proposed_another_response",
            Reason::UndoNotTested => "undo_not_tested",
            Reason::CapActive => "cap_one_already_active",
            Reason::CapTargetDay => "cap_machine_daily_limit",
            Reason::CapLabDay => "cap_lab_daily_limit",
            Reason::CapNotKnown => "cap_count_not_known",
            Reason::ExecutorCap => "cap_executor_lease_limit",
            Reason::SecondsTooShort => "seconds_too_short",
            Reason::ClockBeforeRequest => "clock_before_request",
            Reason::RequestTooOld => "request_too_old",
            Reason::ProbeInvalid => "probe_invalid",
        }
    }

    /// One plain sentence for the owner.
    pub fn plain(self) -> &'static str {
        match self {
            Reason::ClassOff => "This kind of action is switched off for this site.",
            Reason::OwnerDenied => "You said no.",
            Reason::ThreatEnded => "The threat has stopped, so nothing was done.",
            Reason::Never(n) => n.plain(),
            Reason::ProtectedNotKnown => "It was not known whether the machine is protected, so nothing was done.",
            Reason::NotEligible => "The machine is not on the list of machines allowed this action.",
            Reason::EligibleNotKnown => "It was not known whether the machine is allowed this action.",
            Reason::TargetMismatch => "The proposed action names a different machine from the case.",
            Reason::InvalidIdentifier => "A name in the request was not valid.",
            Reason::ThreatNotKnown => "It was not known whether the threat is still going on.",
            Reason::ReopenedBefore => "The case was reopened after an earlier automatic action.",
            Reason::ReopenedNotKnown => "It was not known whether the case had been reopened.",
            Reason::AlreadyContained => "The machine is already contained.",
            Reason::ContainedNotKnown => "It was not known whether the machine is already contained.",
            Reason::NoActiveLease => "Evidence is collected only under the active lease, and there is none.",
            Reason::NotCritical => "Isolating a machine by itself needs a critical case.",
            Reason::SeverityNotKnown => "The case's severity was not known.",
            Reason::EvidenceMissing => "There were no records from the machine itself.",
            Reason::EvidenceNetworkOnly => {
                "The only evidence was from the network (flows, lookups or the gateway), which is never enough by itself."
            }
            Reason::EvidenceNotCorroborated => {
                "The machine's records were not enough: it needs 20 failures from 2 accounts in 10 minutes (or two record sources, where the site switched that on)."
            }
            Reason::EvidenceStale => "The newest record is more than ten minutes old.",
            Reason::Address(a) => a.plain(),
            Reason::TooFewModels => "Not enough different models agreed, having seen the current evidence.",
            Reason::ModelDissent => "A model that looked at the case disagreed.",
            Reason::ModelDoubt => "A model that looked leaned towards the activity being harmless, though not sure.",
            Reason::ModelOtherProposal => "A model that looked at the case proposed a different response.",
            Reason::UndoNotTested => "The undo for this fix has not been tested on this machine.",
            Reason::CapActive => "One is already in force on this machine.",
            Reason::CapTargetDay => "The daily limit for this machine is reached.",
            Reason::CapLabDay => "The daily limit for the whole lab is reached.",
            Reason::CapNotKnown => "A count needed to check the limits was not known.",
            Reason::ExecutorCap => "The executor's own limits on leases would be exceeded.",
            Reason::SecondsTooShort => "The time asked for is shorter than this action allows.",
            Reason::ClockBeforeRequest => "The clock reads earlier than when the request was made.",
            Reason::RequestTooOld => "The request was picked up too long after its wait ended, so it was not acted on.",
            Reason::ProbeInvalid => "The evidence probe name was not valid.",
        }
    }

    /// True for the reasons that mean a limit stopped the class. The limit did its job: the
    /// caller counts it (per class, per day, with this code); it is not trouble and never
    /// restarts a shadow period or sends a live class back (see [`super::policy`]).
    pub fn trips_class(self) -> bool {
        matches!(self, Reason::CapActive | Reason::CapTargetDay | Reason::CapLabDay | Reason::ExecutorCap)
    }
}

/// The level of an automatic lease. There is no sever and no hold: they cannot be said.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LeaseLevel {
    /// Restrict (Q1).
    Restrict,
    /// Isolate (Q2).
    Isolate,
}

/// An action that may happen for real. Only these three exist; each ends by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveAction {
    /// One element with a kernel timeout in the machine's own block set.
    BlockAddress {
        /// Machine.
        machine: String,
        /// Address.
        address: Ipv4Addr,
        /// Kernel timeout.
        seconds: u32,
    },
    /// One lease that the executor ends.
    GuestLease {
        /// Guest.
        target: String,
        /// Level.
        level: LeaseLevel,
        /// Lease seconds.
        seconds: u32,
    },
    /// One fixed read-only probe under the active lease.
    CollectEvidence {
        /// Guest.
        target: String,
        /// Probe.
        probe: String,
        /// Lease.
        lease_id: String,
    },
}

/// An action a class in shadow records. It includes the shadow-only fixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShadowAction {
    /// One of the live actions, recorded only.
    Live(LiveAction),
    /// A fix, recorded only.
    Fix {
        /// Machine.
        target: String,
        /// Fix.
        verb: FixVerb,
    },
}

/// The limits applied to an outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How long the effect lasts (kernel timeout or lease). Zero for evidence and fixes.
    pub seconds: u32,
    /// When it ends by itself, if it acts now.
    pub ends_at: i64,
    /// The wait for the owner.
    pub wait_secs: i64,
    /// At most this many at a time on the machine.
    pub per_target_active: u32,
    /// At most this many per machine per day.
    pub per_target_per_day: u32,
    /// At most this many per day across the lab.
    pub lab_per_day: u32,
}

/// One model's line in the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelLine {
    /// Name.
    pub model: String,
    /// Version.
    pub version: String,
    /// Role.
    pub role: ModelRole,
    /// What it said.
    pub says: Says,
    /// How sure.
    pub confidence: Confidence,
    /// What it proposed.
    pub proposes: Option<ActionClass>,
    /// What it saw.
    pub seen_digest: Sha256Hex,
}

/// Everything a ledger row needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Case.
    pub case_id: String,
    /// When decided.
    pub decided_at: i64,
    /// The evidence digest the decision was made on.
    pub evidence_digest: Sha256Hex,
    /// Every model's verdict.
    pub models: Vec<ModelLine>,
    /// Why it may act (stable codes).
    pub grounds: Vec<&'static str>,
    /// The owner's answer.
    pub owner: OwnerAnswer,
    /// When the request was created.
    pub asked_at: Option<i64>,
}

/// A planned outcome. Only [`decide`] can make one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan<A> {
    class: ActionClass,
    mode: ClassMode,
    action: A,
    limits: Limits,
    record: Record,
}

impl<A> Plan<A> {
    /// Class.
    pub fn class(&self) -> ActionClass {
        self.class
    }
    /// The class's mode when decided (shadow or live).
    pub fn mode(&self) -> ClassMode {
        self.mode
    }
    /// The action.
    pub fn action(&self) -> &A {
        &self.action
    }
    /// The limits.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }
    /// The record.
    pub fn record(&self) -> &Record {
        &self.record
    }
}

/// A card for the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// The class, if the proposal was one.
    pub class: Option<ActionClass>,
    /// Every reason, in the order found.
    pub reasons: Vec<Reason>,
    /// A limit stopped the class. The caller counts it ([`Reason::trips_class`]); it is not
    /// trouble and changes no mode.
    pub trips_class: bool,
}

/// The outcome. Exactly one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Nothing to do.
    NoAction {
        /// The class, if any.
        class: Option<ActionClass>,
        /// Why.
        reason: Reason,
    },
    /// The class is in shadow: record what it would have done; change nothing.
    WouldAct(Plan<ShadowAction>),
    /// Ask the owner and wait until `until`; then decide again.
    AskOwner {
        /// What would happen.
        plan: Plan<ShadowAction>,
        /// End of the wait (unix seconds).
        until: i64,
    },
    /// Act now, with exactly these parameters and limits.
    ActNow(Plan<LiveAction>),
    /// Leave a card.
    Card(Card),
}

impl Decision {
    /// Stable code for logs.
    pub fn code(&self) -> &'static str {
        match self {
            Decision::NoAction { .. } => "no_action",
            Decision::WouldAct(_) => "would_act",
            Decision::AskOwner { .. } => "ask_owner",
            Decision::ActNow(_) => "act_now",
            Decision::Card(_) => "card",
        }
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_LEN
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

fn need(out: &mut Vec<Reason>, fact: Fact, if_yes: Reason, if_unknown: Reason) {
    match fact {
        Fact::Yes => out.push(if_yes),
        Fact::NotSupplied => out.push(if_unknown),
        Fact::No => {}
    }
}

/// Check the models ([`stance`] of each verdict).
///
/// A disagreement or a doubt (including a proposal of another class) stops the action whatever evidence the model saw (a model that
/// looked at older evidence and disagrees still counts against acting). Agreement counts only
/// from models that saw the current evidence, by name (two versions of one model are one), and
/// one of them must be the decision model. A class that needs no agreeing models (the address
/// block, whose evidence threshold stands in for them) is not stopped by a verdict that is
/// neither for nor against.
fn check_models(input: &Input<'_>, class: ActionClass, required: u8, out: &mut Vec<Reason>) {
    let mut dissent = false;
    let mut doubt = false;
    let mut other = false;
    let mut agreeing = BTreeSet::new();
    let mut decision_agrees = false;
    for v in input.verdicts {
        match stance(v, class) {
            Stance::Disagrees => dissent = true,
            Stance::Doubts if proposes_other(v, class) => other = true,
            Stance::Doubts => doubt = true,
            Stance::Agrees if v.seen_digest == input.case.evidence_digest => {
                agreeing.insert(v.model.as_str());
                decision_agrees |= v.role == ModelRole::Decision;
            }
            Stance::Agrees | Stance::Neither => {}
        }
    }
    if dissent {
        out.push(Reason::ModelDissent);
    }
    if doubt {
        out.push(Reason::ModelDoubt);
    }
    if other {
        out.push(Reason::ModelOtherProposal);
    }
    if required > 0 && (agreeing.len() < usize::from(required) || !decision_agrees) {
        out.push(Reason::TooFewModels);
    }
}

fn check_counts(input: &Input<'_>, rules: &super::ClassRules, out: &mut Vec<Reason>) {
    let c = input.counts;
    match (c.active_on_target, c.today_on_target, c.today_lab) {
        (Some(active), Some(target_day), Some(lab_day)) => {
            if active >= rules.per_target_active {
                out.push(Reason::CapActive);
            }
            if target_day >= rules.per_target_per_day {
                out.push(Reason::CapTargetDay);
            }
            if lab_day >= rules.lab_per_day {
                out.push(Reason::CapLabDay);
            }
        }
        _ => out.push(Reason::CapNotKnown),
    }
}

fn check_executor_lease_caps(input: &Input<'_>, seconds: u32, out: &mut Vec<Reason>) {
    // The executor's defaults are the narrowest values a signed policy may set for these
    // (except where the policy may tighten further, which the executor checks itself).
    let caps = CapsConfig::default();
    match input.counts.leases {
        None => out.push(Reason::CapNotKnown),
        Some(l) => {
            if l.leased_lab >= caps.lab_leased_targets
                || l.contained_on_node >= caps.per_node_targets
                || l.target_incidents_today >= caps.incidents_per_day
                || l.target_lease_secs_today.saturating_add(seconds) > caps.daily_budget_s
                || seconds > caps.max_lease_s
            {
                out.push(Reason::ExecutorCap);
            }
        }
    }
}

fn check_block_evidence(input: &Input<'_>, machine: &str, addr: Ipv4Addr, out: &mut Vec<Reason>) {
    let ev = input.evidence;
    // Only the machine's own records, delivered over its authenticated channel, count.
    let own: Vec<&EvidenceItem> = ev
        .items
        .iter()
        .filter(|i| {
            i.kind == SourceKind::HostRecord
                && i.machine.as_deref() == Some(machine)
                && i.authenticated.is_yes()
                && i.names_address == Some(addr)
        })
        .collect();
    if own.is_empty() {
        let network = ev.items.iter().any(|i| {
            matches!(i.kind, SourceKind::Flow | SourceKind::NameLookup | SourceKind::GatewayEvents)
        });
        out.push(if network { Reason::EvidenceNetworkOnly } else { Reason::EvidenceMissing });
        return;
    }
    // The second route counts only where the site policy switched it on: a caller that offers
    // both facts by mistake cannot use it.
    let sources: BTreeSet<&str> = own.iter().map(|i| i.source.as_str()).filter(|s| !s.is_empty()).collect();
    let by_sources =
        input.policy.block_by_independent_sources() && sources.len() >= BLOCK_MIN_INDEPENDENT_SOURCES;
    let by_failures = ev.failures.is_some_and(|f| {
        f.address == addr
            && f.failures >= BLOCK_MIN_FAILURES
            && f.distinct_accounts >= BLOCK_MIN_ACCOUNTS
            && f.first_at <= f.last_at
            && f.last_at.saturating_sub(f.first_at) <= BLOCK_WINDOW_SECS
    });
    if !by_sources && !by_failures {
        out.push(Reason::EvidenceNotCorroborated);
    }
    // Freshness: the failure counts' last record. With only the sources route, the count's
    // time is still needed: no time known is stale.
    let fresh = ev.failures.is_some_and(|f| {
        f.address == addr && f.last_at <= input.now && input.now.saturating_sub(f.last_at) <= BLOCK_FRESH_SECS
    });
    if !fresh {
        out.push(Reason::EvidenceStale);
    }
}

fn record(input: &Input<'_>, grounds: Vec<&'static str>) -> Record {
    Record {
        case_id: input.case.case_id.clone(),
        decided_at: input.now,
        evidence_digest: input.case.evidence_digest.clone(),
        models: input
            .verdicts
            .iter()
            .map(|v| ModelLine {
                model: v.model.clone(),
                version: v.version.clone(),
                role: v.role,
                says: v.says,
                confidence: v.confidence,
                proposes: v.proposes,
                seen_digest: v.seen_digest.clone(),
            })
            .collect(),
        grounds,
        owner: input.owner,
        asked_at: input.asked_at,
    }
}

/// The one decision. Pure: no I/O, no clock.
pub fn decide(input: &Input<'_>) -> Decision {
    let Some(class) = input.proposal.class() else {
        let never = match input.proposal {
            Proposal::NeverAutomatic(n) => *n,
            _ => NeverAutomatic::Other,
        };
        return Decision::Card(Card { class: None, reasons: vec![Reason::Never(never)], trips_class: false });
    };
    // The owner's "deny" always wins.
    if input.owner == OwnerAnswer::Deny {
        return Decision::NoAction { class: Some(class), reason: Reason::OwnerDenied };
    }
    let mode = input.board.mode(input.policy, class);
    if mode == ClassMode::Off {
        return Decision::NoAction { class: Some(class), reason: Reason::ClassOff };
    }
    if input.case.threat_ongoing.is_no() {
        return Decision::NoAction { class: Some(class), reason: Reason::ThreatEnded };
    }
    let rules = input.policy.rules(class);
    let case = input.case;
    let mut reasons = Vec::new();
    let mut grounds: Vec<&'static str> = Vec::new();

    // Conditions every class shares.
    need(&mut reasons, case.protected, Reason::Never(NeverAutomatic::ProtectedMachine), Reason::ProtectedNotKnown);
    match case.eligible {
        Fact::Yes => {}
        Fact::No => reasons.push(Reason::NotEligible),
        Fact::NotSupplied => reasons.push(Reason::EligibleNotKnown),
    }
    if !valid_id(&case.machine) || !valid_id(&case.case_id) || !valid_id(input.proposal.target()) {
        reasons.push(Reason::InvalidIdentifier);
    }
    if input.proposal.target() != case.machine {
        // A model cannot redirect an action to another machine.
        reasons.push(Reason::TargetMismatch);
    }
    if case.threat_ongoing == Fact::NotSupplied {
        reasons.push(Reason::ThreatNotKnown);
    }
    need(&mut reasons, case.reopened_before, Reason::ReopenedBefore, Reason::ReopenedNotKnown);
    check_counts(input, &rules, &mut reasons);

    // Conditions of the class, and the action it would take.
    let action: ShadowAction = match input.proposal {
        Proposal::BlockAddress { machine, address } => {
            check_block_evidence(input, machine, *address, &mut reasons);
            if let Err(r) = address::check(*address, input.addresses) {
                reasons.push(Reason::Address(r));
            }
            check_models(input, class, rules.agreeing_models, &mut reasons);
            grounds.push("host_records_corroborated");
            ShadowAction::Live(LiveAction::BlockAddress {
                machine: machine.clone(),
                address: *address,
                seconds: rules.max_seconds,
            })
        }
        Proposal::RestrictGuest { target, seconds } | Proposal::IsolateGuest { target, seconds } => {
            need(&mut reasons, case.contained, Reason::AlreadyContained, Reason::ContainedNotKnown);
            if class == ActionClass::IsolateGuest {
                match case.severity {
                    Some(Severity::Critical) => grounds.push("case_critical"),
                    Some(_) => reasons.push(Reason::NotCritical),
                    None => reasons.push(Reason::SeverityNotKnown),
                }
            }
            if *seconds < rules.min_seconds {
                reasons.push(Reason::SecondsTooShort);
            }
            // A longer lease than the class allows is shortened, never refused into a longer one.
            let secs = (*seconds).min(rules.max_seconds);
            if secs < *seconds {
                grounds.push("lease_shortened_to_class_limit");
            }
            check_executor_lease_caps(input, secs, &mut reasons);
            check_models(input, class, rules.agreeing_models, &mut reasons);
            grounds.push("models_agree");
            let level = if class == ActionClass::IsolateGuest { LeaseLevel::Isolate } else { LeaseLevel::Restrict };
            ShadowAction::Live(LiveAction::GuestLease { target: target.clone(), level, seconds: secs })
        }
        Proposal::CollectEvidence { target, probe, lease_id } => {
            if case.active_lease.as_deref() != Some(lease_id.as_str()) {
                reasons.push(Reason::NoActiveLease);
            }
            if probe.is_empty()
                || probe.len() > MAX_PROBE_LEN
                || !probe.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                reasons.push(Reason::ProbeInvalid);
            }
            // Evidence collection reads only; any model's dissent still stops it.
            check_models(input, class, rules.agreeing_models, &mut reasons);
            grounds.push("under_active_lease");
            ShadowAction::Live(LiveAction::CollectEvidence {
                target: target.clone(),
                probe: probe.clone(),
                lease_id: lease_id.clone(),
            })
        }
        Proposal::ExactUndoFix { target, verb, undo_tested } => {
            match undo_tested {
                Fact::Yes => {}
                Fact::No => reasons.push(Reason::Never(NeverAutomatic::NoTestedUndo)),
                Fact::NotSupplied => reasons.push(Reason::UndoNotTested),
            }
            check_models(input, class, rules.agreeing_models, &mut reasons);
            grounds.push("models_agree");
            ShadowAction::Fix { target: target.clone(), verb: *verb }
        }
        Proposal::NeverAutomatic(n) => {
            return Decision::Card(Card { class: None, reasons: vec![Reason::Never(*n)], trips_class: false });
        }
    };

    if !reasons.is_empty() {
        let trips_class = reasons.iter().any(|r| r.trips_class());
        return Decision::Card(Card { class: Some(class), reasons, trips_class });
    }

    let seconds = match &action {
        ShadowAction::Live(LiveAction::BlockAddress { seconds, .. } | LiveAction::GuestLease { seconds, .. }) => {
            *seconds
        }
        _ => 0,
    };

    // The wait for the owner.
    if rules.wait_secs > 0 {
        match input.asked_at {
            None => {
                let until = input.now.saturating_add(rules.wait_secs);
                let limits = limits(&rules, seconds, until.saturating_add(i64::from(seconds)));
                let plan = Plan { class, mode, action, limits, record: record(input, grounds) };
                return Decision::AskOwner { plan, until };
            }
            Some(at) if input.now < at => {
                // When in doubt, do not act: a clock that went back is a card.
                return Decision::Card(Card {
                    class: Some(class),
                    reasons: vec![Reason::ClockBeforeRequest],
                    trips_class: false,
                });
            }
            Some(at) => {
                let until = at.saturating_add(rules.wait_secs);
                if input.owner == OwnerAnswer::Approve {
                    grounds.push("owner_approved");
                } else if input.now < until {
                    let limits = limits(&rules, seconds, until.saturating_add(i64::from(seconds)));
                    let plan = Plan { class, mode, action, limits, record: record(input, grounds) };
                    return Decision::AskOwner { plan, until };
                } else if input.now > until.saturating_add(REQUEST_STALE_SECS) {
                    return Decision::Card(Card {
                        class: Some(class),
                        reasons: vec![Reason::RequestTooOld],
                        trips_class: false,
                    });
                } else {
                    grounds.push("owner_silent_after_wait");
                }
            }
        }
    } else {
        grounds.push("acts_without_waiting");
    }

    let limits = limits(&rules, seconds, input.now.saturating_add(i64::from(seconds)));
    let record = record(input, grounds);
    match (mode, action) {
        (ClassMode::Live, ShadowAction::Live(live)) if rules.may_act => {
            Decision::ActNow(Plan { class, mode, action: live, limits, record })
        }
        // Shadow, and the shadow-only fixes in any mode: record only.
        (m, action) => Decision::WouldAct(Plan {
            class,
            mode: if m == ClassMode::Live { ClassMode::Shadow } else { m },
            action,
            limits,
            record,
        }),
    }
}

fn limits(rules: &super::ClassRules, seconds: u32, ends_at: i64) -> Limits {
    Limits {
        seconds,
        ends_at,
        wait_secs: rules.wait_secs,
        per_target_active: rules.per_target_active,
        per_target_per_day: rules.per_target_per_day,
        lab_per_day: rules.lab_per_day,
    }
}
