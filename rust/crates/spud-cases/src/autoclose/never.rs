//! The never-list: kinds of case that no class ever closes, whatever a model says.
//!
//! This list is compiled in. No setting adds to it, removes from it or loosens it. It is
//! checked before any closing class, for every class, in shadow and live alike.
//!
//! Which fact stands for which kind (all fields of [`CaseFacts`]):
//!
//! | Kind | Fact that decides it |
//! |---|---|
//! | High or critical | the higher of the case's stored severity and its rule level (10 and up) |
//! | First appearance | `first_appearance` |
//! | Keys, scheduled tasks, services, login or account files | rule category word `file_change` or `account`, or `persistence_change` |
//! | Login by an account that should never log in | `never_login_account` |
//! | Root shell with no session | `root_shell_without_session` |
//! | About the sensors themselves | rule category word `sensor_health`, `sensor_problem`, or `message_too_long` |
//! | A test alert the system sends itself | rule category word `self_test` |
//! | Protected machine | `machine` is mapped and its `protected` fact |
//! | Machine identity not mapped | `machine` is [`Machine::Unmapped`] |
//! | A model unsure, abstained or disagreed | any verdict that is not expected activity with high confidence, not abstained and known not to disagree with the rule |
//! | Reopened before | `reopened_before` |
//! | Rule not recognised | the rule has no category words, or a word not in [`KNOWN_CATEGORIES`] |
//!
//! A fact passed as "not supplied" counts as "yes" here.

use super::facts::{CaseFacts, Fact, Machine};
use spud_proto::types::Severity;

/// One kind of case that is never closed by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NeverKind {
    /// High or critical.
    HighOrCritical,
    /// The first time this was seen on the machine.
    FirstAppearance,
    /// A change to keys, scheduled tasks, services, or login or account files.
    PersistenceOrAccountChange,
    /// A login by an account that should never log in.
    NeverLoginAccount,
    /// A root shell that belongs to no login session.
    RootShellWithoutSession,
    /// Something about the sensors themselves: a gap, a silent device, a failing source,
    /// or a log line too long to read.
    SensorProblem,
    /// A test alert the system sends itself; it must always reach the owner.
    SelfTest,
    /// The machine is on the protected list.
    ProtectedMachine,
    /// The machine identity in the record could not be matched to a known machine.
    UnmappedMachine,
    /// A model was unsure, abstained, or disagreed with the rule.
    ModelUnsure,
    /// The case was reopened after an earlier automatic closing.
    ReopenedBefore,
    /// The rule has no category words, or one this program does not know.
    UnrecognisedRule,
}

impl NeverKind {
    /// Every kind, in order.
    pub const ALL: [NeverKind; 12] = [
        NeverKind::HighOrCritical,
        NeverKind::FirstAppearance,
        NeverKind::PersistenceOrAccountChange,
        NeverKind::NeverLoginAccount,
        NeverKind::RootShellWithoutSession,
        NeverKind::SensorProblem,
        NeverKind::SelfTest,
        NeverKind::ProtectedMachine,
        NeverKind::UnmappedMachine,
        NeverKind::ModelUnsure,
        NeverKind::ReopenedBefore,
        NeverKind::UnrecognisedRule,
    ];

    /// Stable reason code.
    pub fn code(self) -> &'static str {
        match self {
            NeverKind::HighOrCritical => "never_high_or_critical",
            NeverKind::FirstAppearance => "never_first_appearance",
            NeverKind::PersistenceOrAccountChange => "never_keys_tasks_services_or_accounts",
            NeverKind::NeverLoginAccount => "never_login_by_no_login_account",
            NeverKind::RootShellWithoutSession => "never_root_shell_without_session",
            NeverKind::SensorProblem => "never_about_the_sensors",
            NeverKind::SelfTest => "never_self_test",
            NeverKind::ProtectedMachine => "never_protected_machine",
            NeverKind::UnmappedMachine => "never_unmapped_machine",
            NeverKind::ModelUnsure => "never_model_unsure_or_disagreed",
            NeverKind::ReopenedBefore => "never_reopened_before",
            NeverKind::UnrecognisedRule => "never_unrecognised_rule",
        }
    }

    /// One plain sentence for the daily summary.
    pub fn plain(self) -> &'static str {
        match self {
            NeverKind::HighOrCritical => "It is high or critical.",
            NeverKind::FirstAppearance => "It is the first time this was seen on this machine.",
            NeverKind::PersistenceOrAccountChange => {
                "It changes keys, scheduled tasks, services, or login or account files."
            }
            NeverKind::NeverLoginAccount => "An account that should never log in logged in.",
            NeverKind::RootShellWithoutSession => "A root shell was opened outside any login session.",
            NeverKind::SensorProblem => "It is about the sensors themselves (a gap, a silent device, a failing source or an unreadable line).",
            NeverKind::SelfTest => "It is a test alert the system sent itself, which must reach you.",
            NeverKind::ProtectedMachine => "It is on a protected machine.",
            NeverKind::UnmappedMachine => "The machine it came from could not be identified.",
            NeverKind::ModelUnsure => "A model was unsure, declined to decide, or disagreed with the rule.",
            NeverKind::ReopenedBefore => "It was reopened after an earlier automatic closing.",
            NeverKind::UnrecognisedRule => "The rule is not one this program knows how to judge.",
        }
    }
}

/// Whether the kind was found from a fact, or because a fact was not supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Basis {
    /// A supplied fact says so.
    Fact,
    /// The fact was not supplied, so the case is kept open to be safe.
    NotSupplied,
}

/// One never-list kind that applies to a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NeverHit {
    /// The kind.
    pub kind: NeverKind,
    /// Why.
    pub basis: Basis,
}

/// Category words that rules may carry (`spud_detect::labels`). A word outside this list
/// keeps the case open.
pub const KNOWN_CATEGORIES: [&str; 13] = [
    "login_failure",
    "login",
    "web",
    "vulnerability",
    "network",
    "file_change",
    "system",
    "sensor_health",
    "session",
    "process",
    "account",
    "sudo",
    "self_test",
];

/// Category words that by themselves put a case on the never-list.
pub const PERSISTENCE_CATEGORIES: [&str; 2] = ["file_change", "account"];
/// Category words for the sensors themselves.
pub const SENSOR_CATEGORIES: [&str; 1] = ["sensor_health"];
/// Category word for the system's own test alerts.
pub const SELF_TEST_CATEGORY: &str = "self_test";

fn from_fact(out: &mut Vec<NeverHit>, kind: NeverKind, fact: Fact) {
    match fact {
        Fact::Yes => out.push(NeverHit { kind, basis: Basis::Fact }),
        Fact::NotSupplied => out.push(NeverHit { kind, basis: Basis::NotSupplied }),
        Fact::No => {}
    }
}

fn has(facts: &CaseFacts, words: &[&str]) -> bool {
    facts.rule.categories().iter().any(|c| words.contains(&c.as_str()))
}

/// Every never-list kind that applies to the case (empty means none applies). Each kind is
/// listed once; when both a supplied fact and an unsupplied one point at the same kind, the
/// supplied fact is the one reported.
pub fn never_hits(facts: &CaseFacts) -> Vec<NeverHit> {
    let mut out = Vec::new();
    if facts.effective_severity() >= Severity::High {
        out.push(NeverHit { kind: NeverKind::HighOrCritical, basis: Basis::Fact });
    }
    from_fact(&mut out, NeverKind::FirstAppearance, facts.first_appearance);
    if has(facts, &PERSISTENCE_CATEGORIES) {
        out.push(NeverHit { kind: NeverKind::PersistenceOrAccountChange, basis: Basis::Fact });
    } else {
        from_fact(&mut out, NeverKind::PersistenceOrAccountChange, facts.persistence_change);
    }
    from_fact(&mut out, NeverKind::NeverLoginAccount, facts.never_login_account);
    from_fact(&mut out, NeverKind::RootShellWithoutSession, facts.root_shell_without_session);
    if has(facts, &SENSOR_CATEGORIES) || facts.message_too_long {
        out.push(NeverHit { kind: NeverKind::SensorProblem, basis: Basis::Fact });
    } else {
        from_fact(&mut out, NeverKind::SensorProblem, facts.sensor_problem);
    }
    if has(facts, &[SELF_TEST_CATEGORY]) {
        out.push(NeverHit { kind: NeverKind::SelfTest, basis: Basis::Fact });
    }
    match &facts.machine {
        Machine::Unmapped => out.push(NeverHit { kind: NeverKind::UnmappedMachine, basis: Basis::Fact }),
        Machine::Mapped { protected, .. } => from_fact(&mut out, NeverKind::ProtectedMachine, *protected),
    }
    let unsure = facts.verdicts.iter().filter(|v| !v.is_sure_expected()).collect::<Vec<_>>();
    if !unsure.is_empty() {
        // Only an unsupplied "disagrees" fact on otherwise sure verdicts is "not supplied".
        let only_unsupplied = unsure.iter().all(|v| {
            v.disagrees_with_rule == Fact::NotSupplied
                && v.disposition == spud_proto::types::verdict::Disposition::ExpectedActivity
                && v.confidence == spud_proto::types::verdict::ConfidenceBand::High
                && !v.abstained
        });
        let basis = if only_unsupplied { Basis::NotSupplied } else { Basis::Fact };
        out.push(NeverHit { kind: NeverKind::ModelUnsure, basis });
    }
    if facts.reopened_before {
        out.push(NeverHit { kind: NeverKind::ReopenedBefore, basis: Basis::Fact });
    }
    let cats = facts.rule.categories();
    if cats.is_empty() || cats.iter().any(|c| !KNOWN_CATEGORIES.contains(&c.as_str())) {
        out.push(NeverHit { kind: NeverKind::UnrecognisedRule, basis: Basis::Fact });
    }
    out
}
