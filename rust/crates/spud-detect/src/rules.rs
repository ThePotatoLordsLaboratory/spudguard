//! Self-authored typed observations, not copied upstream signatures. No ATT&CK
//! mapping or upstream rule parity is claimed. Native-context verification means
//! a trusted decoder checked its allowlisted provenance, not proof of an attack.
use crate::{Event, Fact, Level, RULE_COUNT};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Rule {
    SourceLoss,
    AccountChange,
    TrustChange,
    ServicePersistence,
    DefenderFailure,
    ManagementAuth,
    CronSuccess,
    /// Appended last so the per-rule indexes of the rules before it do not move.
    PrivilegeDenied,
}
impl Rule {
    pub fn code(self) -> &'static str {
        match self {
            Self::ManagementAuth => "sg-management-auth-v1",
            Self::CronSuccess => "sg-cron-success-v1",
            Self::SourceLoss => "sg-source-loss-v1",
            Self::AccountChange => "sg-account-change-v1",
            Self::TrustChange => "sg-trust-change-v1",
            Self::ServicePersistence => "sg-service-persistence-v1",
            Self::DefenderFailure => "sg-defender-failure-v1",
            Self::PrivilegeDenied => "sg-privilege-denied-v1",
        }
    }
    pub(crate) fn index(self) -> usize {
        self as usize
    }
    pub(crate) fn integrity(self) -> bool {
        matches!(self, Self::SourceLoss | Self::DefenderFailure)
    }
    pub fn floor(self) -> Level {
        match self {
            Self::ManagementAuth => Level::Medium,
            Self::CronSuccess => Level::Low,
            Self::SourceLoss => Level::Medium,
            Self::AccountChange => Level::Medium,
            Self::PrivilegeDenied => Level::Medium,
            Self::TrustChange | Self::ServicePersistence | Self::DefenderFailure => Level::High,
        }
    }
}
pub const RULES: [Rule; RULE_COUNT] = [
    Rule::SourceLoss,
    Rule::AccountChange,
    Rule::TrustChange,
    Rule::ServicePersistence,
    Rule::DefenderFailure,
    Rule::ManagementAuth,
    Rule::CronSuccess,
    Rule::PrivilegeDenied,
];
pub const UPSTREAM_RULE_PARITY: &str = "unsupported; BN-07 native rules and census-tracked replay subset; full parity unqualified";

pub(crate) fn direct_rule(event: &Event) -> Option<Rule> {
    fact_rule(event.fact, event.native_context_verified)
}

/// The single-record native rule for one fact, if any. Shared by the Detector and
/// [`crate::native_finding`], so both always agree.
pub(crate) fn fact_rule(fact: Fact, verified: bool) -> Option<Rule> {
    match fact {
        Fact::SourceLoss { missed } if missed > 0 => Some(Rule::SourceLoss),
        Fact::CronSuccess if verified => Some(Rule::CronSuccess),
        Fact::PersistenceChange if verified => Some(Rule::TrustChange),
        Fact::AccountChange if verified => Some(Rule::AccountChange),
        Fact::TrustChange if verified => Some(Rule::TrustChange),
        Fact::DefenderFailure if verified => Some(Rule::DefenderFailure),
        Fact::PrivilegeDenied if verified => Some(Rule::PrivilegeDenied),
        _ => None,
    }
}
