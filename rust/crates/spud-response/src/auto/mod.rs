//! Acting without the owner: a closed list of defence actions the program may take by itself,
//! inside limits it enforces by itself (LIVE-ARCHITECTURE.md, "Acting without the owner";
//! STANDING-DEFAULTS.md sections 1, 7 and 9).
//!
//! This is the most safety-critical part of SpudGuard: a mistake here can cut a machine off
//! the network. Every choice below that could go either way goes the way that does **not**
//! act and leaves a card for the owner instead.
//!
//! How an automatic action happens:
//! 1. A case, the models' verdicts and the evidence are summarised as facts by the manager.
//!    A fact that is not supplied counts as the unsafe answer ([`Fact::NotSupplied`]).
//! 2. One pure function, [`decide::decide`], turns those facts into exactly one outcome: no
//!    action, "would act" (the class is still in shadow), ask the owner and wait until a stated
//!    time, act now with exact parameters and limits, or leave a card with the reason.
//! 3. A request that waits for the owner is a durable record ([`wait`], and the tables in
//!    `ledger` under the `desk` feature). It ends by the owner's answer, by its time limit, or
//!    because the case changed. A restart neither forgets it nor acts twice.
//! 4. An action that goes ahead travels to the executor as a standing authorisation
//!    ([`standing`]): a separate kind of signed request, signed by the automation's own key,
//!    that the executor accepts only for the classes compiled below, within their compiled
//!    limits, and never for anything else.
//! 5. Every class starts in shadow ([`policy`]): it records what it would have done and does
//!    nothing. It goes live only on evidence the program checks itself, and falls back to
//!    shadow by itself on the first sign of trouble.
//!
//! Every existing protection in the executor (the protected list, the allowance classes, the
//! caps, the signed registry) still applies on top of everything here. A class can only be
//! narrower than they are.

pub mod address;
pub mod decide;
pub mod policy;
pub mod standing;
pub mod trial_facts;
pub mod wait;

#[cfg(feature = "desk")]
pub mod ledger;

#[cfg(test)]
mod tests;

use spud_proto::Rejected;

/// A fact the manager supplies about a case. Anything not known is [`Fact::NotSupplied`], and
/// every check in this module treats that as the answer that blocks the action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fact {
    /// Known to be true.
    Yes,
    /// Known to be false.
    No,
    /// Not known. Counts as the unsafe answer.
    NotSupplied,
}

impl Fact {
    /// A known fact from a boolean.
    pub fn from_bool(b: bool) -> Fact {
        if b { Fact::Yes } else { Fact::No }
    }
    /// True only when the fact is supplied and true.
    pub fn is_yes(self) -> bool {
        self == Fact::Yes
    }
    /// True only when the fact is supplied and false.
    pub fn is_no(self) -> bool {
        self == Fact::No
    }
}

/// The closed list of defence actions that may happen without the owner. There is no other.
/// A site may switch a class off or tighten its numbers; it cannot add a class or loosen one.
///
/// Things that are **never** automatic, whatever any model says, are not classes at all: see
/// [`NeverAutomatic`]. They cannot be expressed as an automatic outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionClass {
    /// **Block one outside address at one machine's own firewall for fifteen minutes.**
    ///
    /// Does not wait for the owner: it acts at once and tells them. Conditions, all of which
    /// must hold:
    /// - the evidence is that machine's own authenticated records (for example repeated failed
    ///   logins in its own login log), never a network-only signal such as flow records, name
    ///   lookups or the gateway's events;
    /// - the records are corroborated: at least 20 failures from at least 2 different accounts
    ///   within 10 minutes (or, only where the site policy switches that second route on, two
    ///   independent record sources on that machine naming the address);
    /// - the address is not private, link-local, loopback, shared, multicast or reserved, and
    ///   is not the gateway, a name server, the time source, the notification route, a
    ///   management address, an address of any approved machine, an address inside the site's
    ///   own networks, or the address the owner is currently connected from;
    /// - no model that looked at the case disagreed or leaned towards harmless (no agreeing
    ///   model is needed: the evidence threshold stands in for one);
    /// - the machine is not protected and is on the site's list for this class.
    ///
    /// Limits: at most one such block on a machine at a time and one per machine per day, at
    /// most two a day across the lab, fifteen minutes each, never extended without the owner.
    ///
    /// Undo: the firewall entry carries its own kernel timeout, so it disappears after fifteen
    /// minutes even if every SpudGuard program is dead. Removing it early is always allowed and
    /// needs no signature.
    BlockAddress,
    /// **Restrict one unprotected guest's network for a lease of at most thirty minutes.**
    ///
    /// Waits ten minutes for the owner. Needs two different models to agree that this guest
    /// should be restricted, having seen the current evidence: each a large or decision model
    /// (one of them the decision model) saying act, with high confidence, and proposing exactly
    /// this class ([`decide::Stance::Agrees`]). The absence of dissent is never agreement. The guest must not be protected,
    /// must be on the site's list for this class and must not already be contained.
    ///
    /// Limits: one per guest per day, two a day across the lab, thirty minutes, never renewed
    /// without the owner; every existing executor cap still applies.
    ///
    /// Undo: the lease ends by itself (the executor and its guardian end it, and the kernel
    /// timeout ends it if they are dead). Release is never blocked.
    RestrictGuest,
    /// **Isolate one unprotected guest for a lease of at most thirty minutes.**
    ///
    /// Waits fifteen minutes for the owner. Needs a critical case, two different models
    /// agreeing, and the owner not having answered (an "approve" also lets it go ahead; a
    /// "deny" stops it). Same target conditions and limits as [`ActionClass::RestrictGuest`].
    ///
    /// Undo: as for restricting: the lease ends by itself and release is never blocked.
    IsolateGuest,
    /// **Collect evidence under an active lease.**
    ///
    /// Automatic, as it is today: a fixed read-only probe on a guest that is already under a
    /// lease. Changes nothing on the guest, so it needs no models and no wait.
    ///
    /// Limits: only while the lease is active; at most four a day per guest and sixteen a day
    /// across the lab.
    CollectEvidence,
    /// **A fix with an exact undo** (stop a service, lock an account, remove a key).
    ///
    /// **Shadow only in this build.** It records what it would have done and never acts, in
    /// every mode, whatever the stored mode says. Going live needs the first three classes to
    /// have run live without a disagreement and a later build that allows it.
    ExactUndoFix,
}

impl ActionClass {
    /// Every class, in order of reach (smallest first).
    pub const ALL: [ActionClass; 5] = [
        ActionClass::BlockAddress,
        ActionClass::RestrictGuest,
        ActionClass::IsolateGuest,
        ActionClass::CollectEvidence,
        ActionClass::ExactUndoFix,
    ];

    /// Classes an executor may ever accept through a standing authorisation. Evidence
    /// collection runs under an existing lease and the fix class is shadow only, so neither
    /// is here.
    pub const STANDING: [ActionClass; 3] =
        [ActionClass::BlockAddress, ActionClass::RestrictGuest, ActionClass::IsolateGuest];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            ActionClass::BlockAddress => "block_address",
            ActionClass::RestrictGuest => "restrict_guest",
            ActionClass::IsolateGuest => "isolate_guest",
            ActionClass::CollectEvidence => "collect_evidence",
            ActionClass::ExactUndoFix => "exact_undo_fix",
        }
    }

    /// Parse a stable code. Anything else is refused: there is no other class.
    pub fn parse(s: &str) -> Result<Self, Rejected> {
        ActionClass::ALL.into_iter().find(|c| c.code() == s).ok_or(Rejected::new("unknown_action_class"))
    }

    /// Plain name for messages.
    pub fn plain(self) -> &'static str {
        match self {
            ActionClass::BlockAddress => "block one outside address at one machine's own firewall for fifteen minutes",
            ActionClass::RestrictGuest => "restrict one guest's network for at most thirty minutes",
            ActionClass::IsolateGuest => "isolate one guest for at most thirty minutes",
            ActionClass::CollectEvidence => "collect evidence under an active lease",
            ActionClass::ExactUndoFix => "a fix with an exact undo (shadow only)",
        }
    }

    /// The compiled rules of this class.
    pub fn rules(self) -> &'static ClassRules {
        match self {
            ActionClass::BlockAddress => &BLOCK_ADDRESS,
            ActionClass::RestrictGuest => &RESTRICT_GUEST,
            ActionClass::IsolateGuest => &ISOLATE_GUEST,
            ActionClass::CollectEvidence => &COLLECT_EVIDENCE,
            ActionClass::ExactUndoFix => &EXACT_UNDO_FIX,
        }
    }

    pub(crate) fn index(self) -> usize {
        match self {
            ActionClass::BlockAddress => 0,
            ActionClass::RestrictGuest => 1,
            ActionClass::IsolateGuest => 2,
            ActionClass::CollectEvidence => 3,
            ActionClass::ExactUndoFix => 4,
        }
    }
}

/// The numbers and conditions of one class, compiled in. A site may only tighten them
/// ([`policy::Policy::for_site`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassRules {
    /// How long a request waits for the owner before the class's standing rule decides.
    pub wait_secs: i64,
    /// Longest effect in seconds (the kernel timeout or the lease). Zero where the class has
    /// no timed effect of its own.
    pub max_seconds: u32,
    /// Shortest effect in seconds a request may ask for.
    pub min_seconds: u32,
    /// Different models (by name) that must agree, having seen the current evidence.
    pub agreeing_models: u8,
    /// Only for a critical case.
    pub needs_critical: bool,
    /// At most this many at a time on one machine.
    pub per_target_active: u32,
    /// At most this many per machine per day.
    pub per_target_per_day: u32,
    /// At most this many per day across the lab.
    pub lab_per_day: u32,
    /// May ever act for real. False means shadow only, whatever the stored mode.
    pub may_act: bool,
    /// Starts live instead of in shadow (only evidence collection, which changes nothing).
    pub starts_live: bool,
    /// Reaches a machine or its network (the 30-day promotion numbers apply).
    pub reaches_machine: bool,
}

/// Block one outside address: no wait, fifteen minutes, one per machine, two a day.
pub const BLOCK_ADDRESS: ClassRules = ClassRules {
    wait_secs: 0,
    max_seconds: 900,
    min_seconds: 60,
    agreeing_models: 0,
    needs_critical: false,
    per_target_active: 1,
    per_target_per_day: 1,
    lab_per_day: 2,
    may_act: true,
    starts_live: false,
    reaches_machine: true,
};

/// Restrict one guest: ten-minute wait, thirty minutes, two models.
pub const RESTRICT_GUEST: ClassRules = ClassRules {
    wait_secs: 600,
    max_seconds: 1800,
    min_seconds: 60,
    agreeing_models: 2,
    needs_critical: false,
    per_target_active: 1,
    per_target_per_day: 1,
    lab_per_day: 2,
    may_act: true,
    starts_live: false,
    reaches_machine: true,
};

/// Isolate one guest: fifteen-minute wait, critical only, thirty minutes, two models.
pub const ISOLATE_GUEST: ClassRules = ClassRules {
    wait_secs: 900,
    max_seconds: 1800,
    min_seconds: 60,
    agreeing_models: 2,
    needs_critical: true,
    per_target_active: 1,
    per_target_per_day: 1,
    lab_per_day: 2,
    may_act: true,
    starts_live: false,
    reaches_machine: true,
};

/// Collect evidence under an active lease: automatic, read-only.
pub const COLLECT_EVIDENCE: ClassRules = ClassRules {
    wait_secs: 0,
    max_seconds: 0,
    min_seconds: 0,
    agreeing_models: 0,
    needs_critical: false,
    per_target_active: 1,
    per_target_per_day: 4,
    lab_per_day: 16,
    may_act: true,
    starts_live: true,
    reaches_machine: false,
};

/// Fixes with an exact undo: shadow only.
pub const EXACT_UNDO_FIX: ClassRules = ClassRules {
    wait_secs: 0,
    max_seconds: 0,
    min_seconds: 0,
    agreeing_models: 2,
    needs_critical: false,
    per_target_active: 1,
    per_target_per_day: 1,
    lab_per_day: 2,
    may_act: false,
    starts_live: false,
    reaches_machine: true,
};

/// The fixes the shadow-only class may record. Each names its catalogue verb
/// (`spud_remediate::catalogue::Verb`) and has an exact undo there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FixVerb {
    /// Stop and mask a service (`disable_unit`).
    StopService,
    /// Lock a local account (`lock_local_account`).
    LockAccount,
    /// Remove one authorised key (`remove_authorized_key`).
    RemoveKey,
}

impl FixVerb {
    /// The catalogue verb's wire name.
    pub fn catalogue_verb(self) -> &'static str {
        match self {
            FixVerb::StopService => "disable_unit",
            FixVerb::LockAccount => "lock_local_account",
            FixVerb::RemoveKey => "remove_authorized_key",
        }
    }
}

/// Things that are never automatic. These are compiled, not settings: a proposal of any of
/// them always ends as a card, and none of them can appear in an automatic outcome because
/// the outcome types have no way to say them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NeverAutomatic {
    /// A hold (a containment that does not end by itself).
    Hold,
    /// Severing a machine from the network.
    Sever,
    /// Any action on a protected machine.
    ProtectedMachine,
    /// A fix or action without a tested undo.
    NoTestedUndo,
    /// A change to the protected list, the registry, the policy, the classes or the keys.
    ListChange,
    /// Extending or renewing an automatic action.
    Extend,
    /// Anything else a model proposed that is not one of the classes.
    Other,
}

impl NeverAutomatic {
    /// Every one.
    pub const ALL: [NeverAutomatic; 7] = [
        NeverAutomatic::Hold,
        NeverAutomatic::Sever,
        NeverAutomatic::ProtectedMachine,
        NeverAutomatic::NoTestedUndo,
        NeverAutomatic::ListChange,
        NeverAutomatic::Extend,
        NeverAutomatic::Other,
    ];

    /// Stable reason code.
    pub fn code(self) -> &'static str {
        match self {
            NeverAutomatic::Hold => "never_automatic_hold",
            NeverAutomatic::Sever => "never_automatic_sever",
            NeverAutomatic::ProtectedMachine => "never_automatic_protected_machine",
            NeverAutomatic::NoTestedUndo => "never_automatic_without_tested_undo",
            NeverAutomatic::ListChange => "never_automatic_list_change",
            NeverAutomatic::Extend => "never_automatic_extension",
            NeverAutomatic::Other => "never_automatic_not_a_class",
        }
    }
    /// One plain sentence.
    pub fn plain(self) -> &'static str {
        match self {
            NeverAutomatic::Hold => "A hold never happens by itself; it needs you.",
            NeverAutomatic::Sever => "Cutting a machine off completely never happens by itself; it needs you.",
            NeverAutomatic::ProtectedMachine => "Nothing is done by itself on a protected machine.",
            NeverAutomatic::NoTestedUndo => "Nothing without a tested undo is done by itself.",
            NeverAutomatic::ListChange => {
                "Changes to the protected list, registry, policy, classes or keys never happen by themselves."
            }
            NeverAutomatic::Extend => "An automatic action is never extended without you.",
            NeverAutomatic::Other => "The proposal is not one of the actions allowed without you.",
        }
    }
}
