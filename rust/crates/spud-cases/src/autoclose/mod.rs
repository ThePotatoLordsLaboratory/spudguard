//! Closing a case without a person: a closed list of classes, a never-list, one pure decision,
//! class modes that start in shadow, a ledger of every automatic outcome, daily sampling and
//! reopening.
//!
//! The failure this module exists to prevent is a real attack being closed silently. Every
//! choice below that could go either way goes the way that keeps the case open.
//!
//! How a case leaves without a person:
//! 1. The never-list ([`never`]) is checked first. If any kind applies, the case stays open
//!    and becomes a card for the owner, whatever any class or model says.
//! 2. The classes ([`ClosingClass`]) are tried in a fixed order. Only these four exist; a site
//!    cannot add one.
//! 3. A class that matches in shadow records "would close" and changes nothing. A class that
//!    matches live closes the case, unless the volume tripwire stops it.
//! 4. Every automatic outcome is written to the ledger ([`ledger`]) in the same transaction as
//!    the case's state change.
//! 5. Each day a few outcomes are sampled ([`sampling`]) for a check; a disagreement reopens
//!    the case and sends the class back to shadow.
//!
//! So that a class can earn the evidence it needs to go live while still in shadow:
//! - a case not yet old enough for "unreviewed after a day" is kept with its facts in their
//!   stored form ([`stored`]) and decided when it is due ([`deferred`]);
//! - in shadow, a repeat may follow an earlier would-close of the site-binding or model class
//!   (a shadow anchor, [`ledger::find_anchor_in_mode`]); a live repeat never does;
//! - a case named by a text rule code of the built-in rule set is decided like any other
//!   ([`RuleFacts::from_code`]);
//! - a site may exempt "unreviewed after a day" from the share tripwire
//!   ([`SiteSettings::share_tripwire_exempt`]);
//! - [`progress`] says how far each class is from its go-live conditions.

pub mod decide;
pub mod deferred;
pub mod facts;
pub mod ledger;
pub mod never;
pub mod policy;
pub mod progress;
pub mod sampling;
pub mod stored;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_evidence;

use crate::error::{CasesError, Result};

pub use decide::{Decision, Outcome, StayReason, StaysOpen, Unmet, decide};
pub use facts::{Addresses, Anchor, AnchorBasis, CaseFacts, CaseRef, Fact, Machine, ModelVerdict, RuleFacts};
pub use never::{Basis, NeverHit, NeverKind, never_hits};
pub use policy::{ClassBoard, ClassEvidence, ClassMode, ClassStatus, ModeChange, Policy, SiteSettings, Trip};
pub use progress::{ClassProgress, class_progress};

/// The closed list of ways a case may leave without a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClosingClass {
    /// **Matched an exact site binding.** The case matched, exactly, a routine binding the
    /// owner approved for this site (account, address, command or fingerprint). Closed as
    /// clean.
    SiteBinding,
    /// **A repeat of a case already handled.** Closed as clean when all of these hold:
    /// an earlier case ("the first") was closed live by the site-binding or model class, or a
    /// model reviewed it as expected activity with high confidence; it was closed or reviewed
    /// no more than seven days ago (a site may shorten this); it is on the same machine, from
    /// the same rule, with exactly the same addresses; this case is not more severe than the
    /// first; the first was not suspicious; and the first was never reopened or disagreed
    /// with. A repeat of a repeat does not count: the window is measured from a case that was
    /// actually judged, so a chain of repeats cannot run on for ever. A case closed only
    /// because nobody reviewed it in time is not a "first" either.
    RepeatOfClosed,
    /// **Reviewed by a model as expected activity.** Closed as clean when every model that
    /// reviewed it said expected activity, with high confidence, without abstaining and
    /// without disagreeing with the rule; the case is low severity; and it is not a first
    /// appearance. This class cannot go live until the model has passed an evaluation.
    ModelExpected,
    /// **Low or medium, and nobody reviewed it within a day.** Closed as *incomplete*, never
    /// as clean: the summary counts it as "not looked at". No model verdict may exist (a
    /// model that looked and was unsure keeps the case open). A site may lengthen the wait or
    /// lower the level to low only.
    UnreviewedAfterADay,
}

impl ClosingClass {
    /// Every class, in the order they are tried.
    pub const ALL: [ClosingClass; 4] = [
        ClosingClass::SiteBinding,
        ClosingClass::RepeatOfClosed,
        ClosingClass::ModelExpected,
        ClosingClass::UnreviewedAfterADay,
    ];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            ClosingClass::SiteBinding => "site_binding",
            ClosingClass::RepeatOfClosed => "repeat_of_closed",
            ClosingClass::ModelExpected => "model_expected",
            ClosingClass::UnreviewedAfterADay => "unreviewed_after_a_day",
        }
    }

    /// Parse a stable code. Anything else is refused: there is no other class.
    pub fn parse(s: &str) -> Result<Self> {
        ClosingClass::ALL.into_iter().find(|c| c.code() == s).ok_or(CasesError::rejected("unknown_closing_class"))
    }

    /// Plain name for the daily summary.
    pub fn plain(self) -> &'static str {
        match self {
            ClosingClass::SiteBinding => "matched one of your exact routine bindings",
            ClosingClass::RepeatOfClosed => "a repeat of a case already handled",
            ClosingClass::ModelExpected => "a model judged it expected activity",
            ClosingClass::UnreviewedAfterADay => "low or medium and not looked at within a day (closed as incomplete)",
        }
    }

    /// How the case ends when this class closes it.
    pub fn ending(self) -> Ending {
        match self {
            ClosingClass::UnreviewedAfterADay => Ending::Incomplete,
            _ => Ending::Clean,
        }
    }

    /// Sampling weight: how much more often this class's outcomes are checked. The riskiest
    /// class is the model's, then the never-looked-at one, then repeats, then exact bindings.
    pub fn sampling_weight(self) -> u32 {
        match self {
            ClosingClass::ModelExpected => 8,
            ClosingClass::UnreviewedAfterADay => 4,
            ClosingClass::RepeatOfClosed => 2,
            ClosingClass::SiteBinding => 1,
        }
    }

    pub(crate) fn index(self) -> usize {
        match self {
            ClosingClass::SiteBinding => 0,
            ClosingClass::RepeatOfClosed => 1,
            ClosingClass::ModelExpected => 2,
            ClosingClass::UnreviewedAfterADay => 3,
        }
    }
}

/// How an automatically closed case ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ending {
    /// Closed as nothing to do.
    Clean,
    /// Closed as not looked at. Never reported as clean.
    Incomplete,
}

impl Ending {
    /// Stable code.
    pub fn as_str(self) -> &'static str {
        match self {
            Ending::Clean => "clean",
            Ending::Incomplete => "incomplete",
        }
    }
}
