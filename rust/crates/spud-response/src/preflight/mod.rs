//! Dependency-aware response preflight (PROJECT-ADDITIONS.md, "Dependency-aware response
//! preflight"): before a response action, check that what the action relies on is known.
//!
//! An action that cuts a machine off can also cut off the path the owner uses to undo it, the
//! records that would show what happened, or a service other machines need. This module asks,
//! for one requested action, whether every dependency of that kind is **known and verified**:
//!
//! | Domain | What must be verified |
//! |---|---|
//! | [`Domain::Management`] | the operator console path and the break-glass release path are healthy **and** proven not to share fate with the target |
//! | [`Domain::Telemetry`] | manager and sensor telemetry, the out-of-band witness channel (actions that reach a machine), time sync and the measured clock offset |
//! | [`Domain::Recovery`] | containment: a bounded release mechanism, lease-expiry enforcement and the class's qualification receipt; evidence collection: evidence custody and qualification |
//! | [`Domain::ProtectedServices`] | the target is not protected, a complete and fresh dependency inventory names no protected or critical dependent, and (guest leases) no coupling to a protected co-resident or a host service |
//! | [`Domain::Action`] | the class may act at all (never for [`NeverAutomatic`] or a shadow-only class) |
//!
//! # Monotone narrowing
//!
//! Preflight is a **filter in front of** the existing gates, never a gate of its own that could
//! let something through. Its only outcomes are:
//!
//! - [`PreflightVerdict::Clear`]: no finding at all. This grants nothing. The action still goes
//!   through the decision ([`crate::auto::decide`]), the class modes and site policy
//!   ([`crate::auto::policy`]), the protected list ([`crate::denylist`]), the compiled allowance
//!   classes ([`crate::allowance`]), the caps ([`crate::caps`]), signing, admission and every
//!   owner gate, exactly as before.
//! - [`PreflightVerdict::Hold`]: something it needs is not known well enough (unknown, missing,
//!   stale, unqualified, degraded, conflicted, from the future, or the clock is uncertain).
//! - [`PreflightVerdict::Refuse`]: a hard conflict (protected target, protected or critical
//!   dependent, a management path that shares fate with the target, a missing undo, a class that
//!   may never act automatically).
//!
//! It takes every input by shared reference and returns a new report, so it cannot change the
//! protected list, an allowance set, a policy or a class board. Nothing missing ever counts as
//! verified: only [`Status::Verified`] with a well-formed, fresh evidence reference satisfies a
//! check, and a configured value is not an observation. Every [`Fact::NotSupplied`] holds.
//!
//! # Determinism and bounds
//!
//! Findings are kept in a sorted set, so the report is the same whatever order the caller
//! supplied dependents in, and a repeated finding appears once. Every string the caller supplies
//! is validated and bounded; a malformed request is an error ([`ResponseError`]), never a
//! verdict. Finding codes and reasons are `&'static str`, so no caller text can reach them.
//!
//! The module is pure: no I/O, no clock (the caller passes `now_secs` from its trusted clock).

use crate::ResponseError;
use crate::auto::{ActionClass, Fact, NeverAutomatic};
use crate::denylist::Denylist;
use spud_proto::types::Protection;
use spud_proto::{Rejected, Sha256Hex};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

#[cfg(test)]
pub(crate) mod tests;

/// Longest identifier (evidence id, target or dependent name), matching `auto::decide::MAX_ID_LEN`
/// so canonical 68-byte `EventId`/`CaseId` values fit.
pub const MAX_ID_LEN: usize = 128;
/// Longest evidence source label.
pub const MAX_SOURCE_LEN: usize = 32;
/// Most dependents a request may declare.
pub const MAX_DEPENDENTS: usize = 64;
/// Most IPv4 addresses a target or dependent may declare (the registry's own bound).
pub const MAX_TARGET_IPV4: usize = crate::registry::MAX_IPV4;
/// Longest freshness window any policy may set (thirty days).
pub const MAX_TTL_SECS: i64 = 30 * 86_400;
/// Outer sanity bound for future-timestamp skew (distinguishing `preflight_policy_invalid`
/// from `preflight_policy_looser_than_compiled`; `PreflightPolicy::compiled()` is the
/// effective upper bound).
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;
/// Outer sanity bound for clock offset (distinguishing `preflight_policy_invalid` from
/// `preflight_policy_looser_than_compiled`; `PreflightPolicy::compiled()` is the effective
/// upper bound).
pub const MAX_CLOCK_OFFSET_SECS: i64 = 60;

/// What is being preflighted: one of the closed classes, or something that is never automatic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RequestedAction {
    /// One of [`ActionClass`].
    Class(ActionClass),
    /// Something that is never automatic. Always refused.
    Never(NeverAutomatic),
}

impl RequestedAction {
    fn needs(self) -> Needs {
        match self {
            RequestedAction::Class(ActionClass::CollectEvidence) => Needs::EVIDENCE,
            RequestedAction::Class(ActionClass::BlockAddress) => Needs::BLOCK,
            RequestedAction::Class(ActionClass::RestrictGuest | ActionClass::IsolateGuest) => Needs::GUEST,
            // A class that may not act, and anything never automatic: every obligation, so the
            // report shows everything that would also be missing.
            RequestedAction::Class(ActionClass::ExactUndoFix) | RequestedAction::Never(_) => Needs::GUEST,
        }
    }
}

/// Which obligations an action carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Needs {
    /// Changes the target's network (rollback and lease expiry are required).
    containment: bool,
    /// Acts at the hypervisor (co-residency is required).
    hypervisor: bool,
    /// Reaches the machine (the witness channel is required).
    host_affecting: bool,
    /// Read-only collection (evidence custody is required).
    evidence_only: bool,
}

impl Needs {
    const EVIDENCE: Needs = Needs { containment: false, hypervisor: false, host_affecting: false, evidence_only: true };
    const BLOCK: Needs = Needs { containment: true, hypervisor: false, host_affecting: true, evidence_only: false };
    const GUEST: Needs = Needs { containment: true, hypervisor: true, host_affecting: true, evidence_only: false };
}

/// What is known about one dependency. Only [`Status::Verified`] satisfies a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// Observed and checked, with an evidence reference.
    Verified,
    /// Observed, but too long ago.
    Stale,
    /// Expected and absent (no record).
    Missing,
    /// Not known.
    Unknown,
    /// Present but not qualified (no passing qualification receipt).
    Unqualified,
    /// Observed and not healthy.
    Degraded,
    /// Sources disagree.
    Conflicted,
}

impl Status {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Status::Verified => "verified",
            Status::Stale => "stale",
            Status::Missing => "missing",
            Status::Unknown => "unknown",
            Status::Unqualified => "unqualified",
            Status::Degraded => "degraded",
            Status::Conflicted => "conflicted",
        }
    }
}

/// A bounded reference to the receipt behind a claim.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceRef {
    /// Receipt or record identifier (`[A-Za-z0-9._:-]`, 1..=[`MAX_ID_LEN`]).
    pub id: String,
    /// SHA-256 of the receipt, 64 lowercase hex characters.
    pub digest: String,
    /// When the dependency was observed (unix seconds, caller's trusted clock).
    pub observed_at_secs: i64,
    /// Which program or record produced it (`[a-z0-9._-]`, 1..=[`MAX_SOURCE_LEN`]).
    pub source: String,
}

/// One observation of a dependency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    /// What is known.
    pub status: Status,
    /// The receipt. Required for [`Status::Verified`]; optional otherwise.
    pub evidence: Option<EvidenceRef>,
}

impl Observation {
    /// Nothing is known.
    pub fn unknown() -> Self {
        Observation { status: Status::Unknown, evidence: None }
    }
    /// Verified by this receipt.
    pub fn verified(evidence: EvidenceRef) -> Self {
        Observation { status: Status::Verified, evidence: Some(evidence) }
    }
}

/// A management or release path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathDependency {
    /// The path works.
    pub health: Observation,
    /// The path would go down with the target (same host, bridge, uplink, account or key).
    /// [`Fact::Yes`] refuses; [`Fact::NotSupplied`] holds.
    pub shares_fate_with_target: Fact,
    /// The receipt that proves the answer above. A [`Fact::No`] without it holds.
    pub independence: Observation,
}

/// A safeguard that must exist (a release mechanism, a lease-expiry enforcer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Safeguard {
    /// It exists for this target and class. [`Fact::No`] refuses; [`Fact::NotSupplied`] holds.
    pub present: Fact,
    /// The receipt that shows it works.
    pub observation: Observation,
}

/// Management and break-glass independence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagementDeps {
    /// The operator console / node management path.
    pub console: PathDependency,
    /// The break-glass release path.
    pub break_glass: PathDependency,
}

/// Telemetry, witness and clock custody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetryDeps {
    /// The manager's own telemetry health.
    pub manager: Observation,
    /// The target's sensor telemetry health.
    pub sensor: Observation,
    /// The out-of-band witness / alert channel (required where the action reaches a machine).
    pub witness: Observation,
    /// Time synchronisation health.
    pub time_sync: Observation,
    /// Measured offset of the deciding clock from the time source, seconds. `None` holds.
    pub clock_offset_secs: Option<i64>,
}

/// Recovery, rollback and lease-expiry readiness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryDeps {
    /// Bounded release / rollback mechanism (containment).
    pub rollback: Safeguard,
    /// Lease expiry enforced without SpudGuard running (kernel timeout or guardian).
    pub lease_expiry: Safeguard,
    /// The class's qualification receipt for this target.
    pub qualification: Observation,
    /// Read-only evidence custody (storage for what is collected).
    pub evidence_custody: Observation,
}

/// State of the target's dependency inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InventoryState {
    /// Every dependency is listed.
    Complete,
    /// Some are listed; others may exist.
    Partial,
    /// No inventory.
    Unknown,
    /// The inventory is old.
    Stale,
}

impl InventoryState {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            InventoryState::Complete => "complete",
            InventoryState::Partial => "partial",
            InventoryState::Unknown => "unknown",
            InventoryState::Stale => "stale",
        }
    }
}

/// How a dependent relates to the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Relation {
    /// Runs on the target.
    HostedOnTarget,
    /// Needs the target to work.
    DependsOnTarget,
}

/// What a dependent does. Every role except [`ServiceRole::Ordinary`] is critical
/// infrastructure and refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceRole {
    /// Name resolution.
    Dns,
    /// Routing gateway.
    Gateway,
    /// Authentication, identity or secrets vault.
    AuthOrVault,
    /// Firewall.
    Firewall,
    /// Hypervisor.
    Hypervisor,
    /// Backup.
    Backup,
    /// Out-of-band witness.
    Witness,
    /// Monitoring or telemetry.
    Monitoring,
    /// Management or control plane.
    Management,
    /// Anything else.
    Ordinary,
}

impl ServiceRole {
    /// True for critical infrastructure.
    pub fn is_critical(self) -> bool {
        self != ServiceRole::Ordinary
    }
}

/// One declared dependent of the target.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dependent {
    /// Its name (`[A-Za-z0-9._:-]`, 1..=[`MAX_ID_LEN`]).
    pub name: String,
    /// Optional known IPv4 addresses for denylist matching (at most [`MAX_TARGET_IPV4`]).
    pub ipv4: Vec<Ipv4Addr>,
    /// How it relates to the target.
    pub relation: Relation,
    /// What it does.
    pub role: ServiceRole,
    /// Its protection, from the signed registry or the protected list.
    pub protection: Protection,
}

/// The target's dependency inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyInventory {
    /// How complete it is.
    pub state: InventoryState,
    /// The inventory receipt (required for a satisfied inventory).
    pub evidence: Option<EvidenceRef>,
    /// Declared dependents (at most [`MAX_DEPENDENTS`]).
    pub dependents: Vec<Dependent>,
}

/// Coupling of a guest to its co-residents and host (guest leases only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoResidency {
    /// A protected co-resident shares a NIC, bridge or uplink path the action changes.
    pub coupled_to_protected_coresident: Fact,
    /// The action would change a host service (host bridge, host firewall chain, management).
    pub coupled_to_host_service: Fact,
    /// The receipt behind both answers.
    pub observation: Observation,
}

/// Protected services and blast radius.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedServiceDeps {
    /// The target is protected. [`Fact::Yes`] refuses; [`Fact::NotSupplied`] holds.
    pub target_protected: Fact,
    /// What depends on the target.
    pub inventory: DependencyInventory,
    /// Co-resident and host coupling (guest leases).
    pub co_residency: CoResidency,
}

/// The target as named in the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightTarget {
    /// Name (`[A-Za-z0-9._:-]`, 1..=[`MAX_ID_LEN`]).
    pub name: String,
    /// Its addresses (at most [`MAX_TARGET_IPV4`]).
    pub ipv4: Vec<Ipv4Addr>,
}

/// One preflight request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightRequest {
    /// The action.
    pub action: RequestedAction,
    /// The target.
    pub target: PreflightTarget,
    /// Management and break-glass.
    pub management: ManagementDeps,
    /// Telemetry, witness and clock.
    pub telemetry: TelemetryDeps,
    /// Recovery and expiry.
    pub recovery: RecoveryDeps,
    /// Protected services.
    pub protected: ProtectedServiceDeps,
}

/// Freshness windows and clock bounds. A site may only make these stricter than
/// [`PreflightPolicy::compiled`]; [`PreflightPolicy::validate`] refuses anything looser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreflightPolicy {
    /// Management and break-glass evidence.
    pub management_ttl_secs: i64,
    /// Manager, sensor and witness telemetry.
    pub telemetry_ttl_secs: i64,
    /// Time sync.
    pub time_sync_ttl_secs: i64,
    /// Rollback, lease expiry and evidence custody.
    pub recovery_ttl_secs: i64,
    /// Qualification receipts.
    pub qualification_ttl_secs: i64,
    /// Dependency inventory and co-residency.
    pub inventory_ttl_secs: i64,
    /// How far in the future an observation may be (clock skew between recorders).
    pub max_future_skew_secs: i64,
    /// Largest accepted clock offset.
    pub max_clock_offset_secs: i64,
}

impl Default for PreflightPolicy {
    fn default() -> Self {
        Self::compiled()
    }
}

impl PreflightPolicy {
    /// The compiled windows.
    pub const fn compiled() -> Self {
        PreflightPolicy {
            management_ttl_secs: 900,
            telemetry_ttl_secs: 300,
            time_sync_ttl_secs: 900,
            recovery_ttl_secs: 3_600,
            qualification_ttl_secs: MAX_TTL_SECS,
            inventory_ttl_secs: 86_400,
            max_future_skew_secs: 30,
            max_clock_offset_secs: 5,
        }
    }

    /// Refuses a window that is zero, negative or looser than compiled.
    /// Codes: `preflight_policy_invalid`, `preflight_policy_looser_than_compiled`.
    pub fn validate(&self) -> Result<(), Rejected> {
        let c = Self::compiled();
        let pairs = [
            (self.management_ttl_secs, c.management_ttl_secs),
            (self.telemetry_ttl_secs, c.telemetry_ttl_secs),
            (self.time_sync_ttl_secs, c.time_sync_ttl_secs),
            (self.recovery_ttl_secs, c.recovery_ttl_secs),
            (self.qualification_ttl_secs, c.qualification_ttl_secs),
            (self.inventory_ttl_secs, c.inventory_ttl_secs),
        ];
        for (v, compiled) in pairs {
            if v <= 0 || v > MAX_TTL_SECS {
                return Err(Rejected::new("preflight_policy_invalid"));
            }
            if v > compiled {
                return Err(Rejected::new("preflight_policy_looser_than_compiled"));
            }
        }
        for (v, max, compiled) in [
            (self.max_future_skew_secs, MAX_FUTURE_SKEW_SECS, c.max_future_skew_secs),
            (self.max_clock_offset_secs, MAX_CLOCK_OFFSET_SECS, c.max_clock_offset_secs),
        ] {
            if !(0..=max).contains(&v) {
                return Err(Rejected::new("preflight_policy_invalid"));
            }
            if v > compiled {
                return Err(Rejected::new("preflight_policy_looser_than_compiled"));
            }
        }
        Ok(())
    }
}

/// The outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreflightVerdict {
    /// Every required dependency is verified and fresh. Grants nothing: every other gate
    /// still applies.
    Clear,
    /// Something required is not known well enough. Wait until it is.
    Hold,
    /// A hard conflict. Do not act.
    Refuse,
}

impl PreflightVerdict {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            PreflightVerdict::Clear => "preflight_clear",
            PreflightVerdict::Hold => "preflight_hold",
            PreflightVerdict::Refuse => "preflight_refuse",
        }
    }
}

/// The dependency domain of a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Domain {
    /// The class itself.
    Action,
    /// Management and break-glass.
    Management,
    /// Telemetry, witness and clock.
    Telemetry,
    /// Recovery and expiry.
    Recovery,
    /// Protected services and blast radius.
    ProtectedServices,
}

impl Domain {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Domain::Action => "action",
            Domain::Management => "management",
            Domain::Telemetry => "telemetry",
            Domain::Recovery => "recovery",
            Domain::ProtectedServices => "protected_services",
        }
    }
}

/// One check. The order here is the order of the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Check {
    /// The class may act automatically.
    ActionClass,
    /// Console path health.
    ConsoleHealth,
    /// Console path independent of the target.
    ConsoleIndependence,
    /// Break-glass path health.
    BreakGlassHealth,
    /// Break-glass path independent of the target.
    BreakGlassIndependence,
    /// Manager telemetry.
    ManagerTelemetry,
    /// Sensor telemetry.
    SensorTelemetry,
    /// Witness channel.
    Witness,
    /// Time sync.
    TimeSync,
    /// Clock offset.
    ClockOffset,
    /// Rollback / release mechanism.
    Rollback,
    /// Lease expiry enforcement.
    LeaseExpiry,
    /// Qualification receipt.
    Qualification,
    /// Evidence custody.
    EvidenceCustody,
    /// Target protection.
    TargetProtection,
    /// Target on the protected list ([`evaluate_with_denylist`]).
    DenylistTarget,
    /// Dependency inventory.
    DependencyInventory,
    /// Declared dependents only (inventory completeness is owned by [`Check::DependencyInventory`]).
    Dependents,
    /// Co-residency and host coupling.
    CoResidency,
}

impl Check {
    /// Every check, in the order of the report.
    pub const ALL: [Check; 19] = [
        Check::ActionClass,
        Check::ConsoleHealth,
        Check::ConsoleIndependence,
        Check::BreakGlassHealth,
        Check::BreakGlassIndependence,
        Check::ManagerTelemetry,
        Check::SensorTelemetry,
        Check::Witness,
        Check::TimeSync,
        Check::ClockOffset,
        Check::Rollback,
        Check::LeaseExpiry,
        Check::Qualification,
        Check::EvidenceCustody,
        Check::TargetProtection,
        Check::DenylistTarget,
        Check::DependencyInventory,
        Check::Dependents,
        Check::CoResidency,
    ];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Check::ActionClass => "action_class",
            Check::ConsoleHealth => "console_health",
            Check::ConsoleIndependence => "console_independence",
            Check::BreakGlassHealth => "break_glass_health",
            Check::BreakGlassIndependence => "break_glass_independence",
            Check::ManagerTelemetry => "manager_telemetry",
            Check::SensorTelemetry => "sensor_telemetry",
            Check::Witness => "witness",
            Check::TimeSync => "time_sync",
            Check::ClockOffset => "clock_offset",
            Check::Rollback => "rollback",
            Check::LeaseExpiry => "lease_expiry",
            Check::Qualification => "qualification",
            Check::EvidenceCustody => "evidence_custody",
            Check::TargetProtection => "target_protection",
            Check::DenylistTarget => "denylist_target",
            Check::DependencyInventory => "dependency_inventory",
            Check::Dependents => "dependents",
            Check::CoResidency => "co_residency",
        }
    }

    /// Its domain.
    pub fn domain(self) -> Domain {
        match self {
            Check::ActionClass => Domain::Action,
            Check::ConsoleHealth
            | Check::ConsoleIndependence
            | Check::BreakGlassHealth
            | Check::BreakGlassIndependence => Domain::Management,
            Check::ManagerTelemetry
            | Check::SensorTelemetry
            | Check::Witness
            | Check::TimeSync
            | Check::ClockOffset => Domain::Telemetry,
            Check::Rollback | Check::LeaseExpiry | Check::Qualification | Check::EvidenceCustody => Domain::Recovery,
            Check::TargetProtection
            | Check::DenylistTarget
            | Check::DependencyInventory
            | Check::Dependents
            | Check::CoResidency => Domain::ProtectedServices,
        }
    }

    pub(crate) fn ttl(self, p: &PreflightPolicy) -> i64 {
        match self.domain() {
            Domain::Management => p.management_ttl_secs,
            Domain::Telemetry if self == Check::TimeSync => p.time_sync_ttl_secs,
            Domain::Telemetry => p.telemetry_ttl_secs,
            Domain::Recovery if self == Check::Qualification => p.qualification_ttl_secs,
            Domain::Recovery => p.recovery_ttl_secs,
            Domain::ProtectedServices | Domain::Action => p.inventory_ttl_secs,
        }
    }
}

/// Whether a finding holds or refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// Wait until it is resolved.
    Hold,
    /// Do not act.
    Refuse,
}

/// What is wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Problem {
    /// Observed too long ago, or reported stale.
    Stale,
    /// Reported missing.
    Missing,
    /// Not known.
    Unknown,
    /// Not qualified.
    Unqualified,
    /// Not healthy.
    Degraded,
    /// Sources disagree.
    Conflicted,
    /// Observed in the future beyond the allowed skew.
    FutureTimestamp,
    /// Clock offset not measured.
    ClockOffsetUnknown,
    /// Clock offset larger than allowed.
    ClockSkew,
    /// A yes/no answer was not supplied.
    NotSupplied,
    /// Inventory is partial.
    InventoryPartial,
    /// Shares fate with the target.
    SharesFate,
    /// A required safeguard does not exist.
    SafeguardAbsent,
    /// The target is protected.
    ProtectedTarget,
    /// A dependent is protected.
    ProtectedDependent,
    /// A dependent is critical infrastructure.
    CriticalDependent,
    /// Coupled to a protected co-resident.
    CoupledProtectedCoresident,
    /// Coupled to a host service.
    CoupledHostService,
    /// The class may never act automatically.
    NeverAutomatic,
    /// The class is shadow only in this build.
    ShadowOnly,
}

impl Problem {
    /// Every problem.
    pub const ALL: [Problem; 20] = [
        Problem::Stale,
        Problem::Missing,
        Problem::Unknown,
        Problem::Unqualified,
        Problem::Degraded,
        Problem::Conflicted,
        Problem::FutureTimestamp,
        Problem::ClockOffsetUnknown,
        Problem::ClockSkew,
        Problem::NotSupplied,
        Problem::InventoryPartial,
        Problem::SharesFate,
        Problem::SafeguardAbsent,
        Problem::ProtectedTarget,
        Problem::ProtectedDependent,
        Problem::CriticalDependent,
        Problem::CoupledProtectedCoresident,
        Problem::CoupledHostService,
        Problem::NeverAutomatic,
        Problem::ShadowOnly,
    ];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Problem::Stale => "stale",
            Problem::Missing => "missing",
            Problem::Unknown => "unknown",
            Problem::Unqualified => "unqualified",
            Problem::Degraded => "degraded",
            Problem::Conflicted => "conflicted",
            Problem::FutureTimestamp => "future_timestamp",
            Problem::ClockOffsetUnknown => "clock_offset_unknown",
            Problem::ClockSkew => "clock_skew",
            Problem::NotSupplied => "not_supplied",
            Problem::InventoryPartial => "inventory_partial",
            Problem::SharesFate => "shares_fate",
            Problem::SafeguardAbsent => "safeguard_absent",
            Problem::ProtectedTarget => "protected_target",
            Problem::ProtectedDependent => "protected_dependent",
            Problem::CriticalDependent => "critical_dependent",
            Problem::CoupledProtectedCoresident => "coupled_protected_coresident",
            Problem::CoupledHostService => "coupled_host_service",
            Problem::NeverAutomatic => "never_automatic",
            Problem::ShadowOnly => "shadow_only",
        }
    }

    /// Hold or refuse.
    pub fn effect(self) -> Effect {
        match self {
            Problem::Stale
            | Problem::Missing
            | Problem::Unknown
            | Problem::Unqualified
            | Problem::Degraded
            | Problem::Conflicted
            | Problem::FutureTimestamp
            | Problem::ClockOffsetUnknown
            | Problem::ClockSkew
            | Problem::NotSupplied
            | Problem::InventoryPartial => Effect::Hold,
            Problem::SharesFate
            | Problem::SafeguardAbsent
            | Problem::ProtectedTarget
            | Problem::ProtectedDependent
            | Problem::CriticalDependent
            | Problem::CoupledProtectedCoresident
            | Problem::CoupledHostService
            | Problem::NeverAutomatic
            | Problem::ShadowOnly => Effect::Refuse,
        }
    }

    /// One plain sentence. Never contains caller text.
    pub fn reason(self) -> &'static str {
        match self {
            Problem::Stale => "The last verified observation is older than its freshness window.",
            Problem::Missing => "The expected record is absent.",
            Problem::Unknown => "Nothing verified is known about this dependency.",
            Problem::Unqualified => "There is no passing qualification receipt for this dependency.",
            Problem::Degraded => "The dependency was observed and is not healthy.",
            Problem::Conflicted => "Sources disagree about this dependency.",
            Problem::FutureTimestamp => "The observation is dated in the future beyond the allowed clock skew.",
            Problem::ClockOffsetUnknown => "The clock offset was not measured.",
            Problem::ClockSkew => "The clock offset is larger than allowed.",
            Problem::NotSupplied => "A required yes/no answer was not supplied.",
            Problem::InventoryPartial => "The dependency inventory is partial; other dependents may exist.",
            Problem::SharesFate => "This path would go down with the target.",
            Problem::SafeguardAbsent => "A required undo or expiry safeguard does not exist.",
            Problem::ProtectedTarget => "The target is protected.",
            Problem::ProtectedDependent => "A protected asset depends on or runs on the target.",
            Problem::CriticalDependent => "Critical infrastructure depends on or runs on the target.",
            Problem::CoupledProtectedCoresident => "A protected co-resident shares the path this action changes.",
            Problem::CoupledHostService => "This action would change a host service.",
            Problem::NeverAutomatic => "This action is never automatic.",
            Problem::ShadowOnly => "This class is shadow only in this build.",
        }
    }
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreflightFinding {
    /// The check (orders the report).
    pub check: Check,
    /// What is wrong.
    pub problem: Problem,
    /// The dependent it concerns, for [`Check::Dependents`] (a validated name).
    pub subject: Option<String>,
}

impl PreflightFinding {
    /// Domain.
    pub fn domain(&self) -> Domain {
        self.check.domain()
    }
    /// Hold or refuse.
    pub fn effect(&self) -> Effect {
        self.problem.effect()
    }
    /// Stable machine code of the problem.
    pub fn code(&self) -> &'static str {
        self.problem.code()
    }
    /// One plain sentence.
    pub fn reason(&self) -> &'static str {
        self.problem.reason()
    }
}

/// A receipt the report saw, with whether its check was satisfied.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Citation {
    /// The check.
    pub check: Check,
    /// The receipt.
    pub evidence: EvidenceRef,
    /// The check was satisfied (the receipt was relied on).
    pub satisfied: bool,
}

/// The report. Deterministic for the same request, policy and clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightReport {
    /// The outcome.
    pub verdict: PreflightVerdict,
    /// What was asked.
    pub action: RequestedAction,
    /// Sorted, deduplicated findings.
    pub findings: Vec<PreflightFinding>,
    /// Required checks satisfied.
    pub satisfied_checks: u32,
    /// Required checks with at least one finding.
    pub unsatisfied_obligations: u32,
    /// Receipts seen, sorted by check.
    pub evidence: Vec<Citation>,
    /// The clock the report was made at.
    pub evaluated_at_secs: i64,
}

impl PreflightReport {
    /// True only for [`PreflightVerdict::Clear`].
    pub fn is_clear(&self) -> bool {
        self.verdict == PreflightVerdict::Clear
    }
}

/// Evaluate one request. Errors (code `preflight_*`) on a malformed request or policy; every
/// well-formed request gets a verdict. Production callers must use [`evaluate_with_denylist`],
/// and neither function replaces downstream `Denylist::check(&Subject)`.
pub fn evaluate(
    req: &PreflightRequest,
    policy: &PreflightPolicy,
    now_secs: i64,
) -> Result<PreflightReport, ResponseError> {
    Ok(collect(req, policy, now_secs)?.finish())
}

/// [`evaluate`], also refusing a target or dependent the protected list names or addresses (or
/// every one, when the list is unavailable: the list's own fail-closed rule). Narrows only; does
/// not replace downstream `Denylist::check(&Subject)`.
pub fn evaluate_with_denylist(
    req: &PreflightRequest,
    policy: &PreflightPolicy,
    denylist: &Denylist,
    now_secs: i64,
) -> Result<PreflightReport, ResponseError> {
    let mut c = collect(req, policy, now_secs)?;
    c.require(Check::DenylistTarget);
    if denylist.is_protected_name(&req.target.name) || req.target.ipv4.iter().any(|ip| denylist.is_protected_ip(*ip)) {
        c.find(Check::DenylistTarget, Problem::ProtectedTarget, None);
    }
    for d in &req.protected.inventory.dependents {
        if denylist.is_protected_name(&d.name) || d.ipv4.iter().any(|ip| denylist.is_protected_ip(*ip)) {
            c.find(Check::Dependents, Problem::ProtectedDependent, Some(d.name.clone()));
        }
    }
    Ok(c.finish())
}

fn bad(code: &'static str) -> ResponseError {
    ResponseError::from(Rejected::new(code))
}

pub(crate) fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

fn valid_source(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SOURCE_LEN
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn validate_evidence(e: &EvidenceRef) -> Result<(), ResponseError> {
    if !valid_id(&e.id) {
        return Err(bad("preflight_evidence_id_invalid"));
    }
    if Sha256Hex::parse(&e.digest).is_err() {
        return Err(bad("preflight_evidence_digest_invalid"));
    }
    if !valid_source(&e.source) {
        return Err(bad("preflight_evidence_source_invalid"));
    }
    if e.observed_at_secs <= 0 {
        return Err(bad("preflight_evidence_time_invalid"));
    }
    Ok(())
}

fn validate_observation(o: &Observation) -> Result<(), ResponseError> {
    match (&o.evidence, o.status) {
        (None, Status::Verified) => Err(bad("preflight_verified_without_evidence")),
        (Some(e), _) => validate_evidence(e),
        (None, _) => Ok(()),
    }
}

fn validate(req: &PreflightRequest) -> Result<(), ResponseError> {
    if !valid_id(&req.target.name) {
        return Err(bad("preflight_target_invalid"));
    }
    if req.target.ipv4.len() > MAX_TARGET_IPV4 {
        return Err(bad("preflight_too_many_addresses"));
    }
    let inv = &req.protected.inventory;
    if inv.dependents.len() > MAX_DEPENDENTS {
        return Err(bad("preflight_too_many_dependents"));
    }
    if inv.dependents.iter().any(|d| !valid_id(&d.name)) {
        return Err(bad("preflight_dependent_invalid"));
    }
    if inv.dependents.iter().any(|d| d.ipv4.len() > MAX_TARGET_IPV4) {
        return Err(bad("preflight_too_many_addresses"));
    }
    if let Some(e) = &inv.evidence {
        validate_evidence(e)?;
    }
    let m = &req.management;
    let t = &req.telemetry;
    let r = &req.recovery;
    for o in [
        &m.console.health,
        &m.console.independence,
        &m.break_glass.health,
        &m.break_glass.independence,
        &t.manager,
        &t.sensor,
        &t.witness,
        &t.time_sync,
        &r.rollback.observation,
        &r.lease_expiry.observation,
        &r.qualification,
        &r.evidence_custody,
        &req.protected.co_residency.observation,
    ] {
        validate_observation(o)?;
    }
    Ok(())
}

struct Collector<'a> {
    policy: &'a PreflightPolicy,
    now: i64,
    action: RequestedAction,
    /// Required checks: true while satisfied.
    required: BTreeMap<Check, bool>,
    findings: BTreeSet<PreflightFinding>,
    evidence: BTreeSet<(Check, EvidenceRef)>,
}

impl Collector<'_> {
    fn require(&mut self, check: Check) {
        self.required.entry(check).or_insert(true);
    }

    fn find(&mut self, check: Check, problem: Problem, subject: Option<String>) {
        self.require(check);
        if let Some(ok) = self.required.get_mut(&check) {
            *ok = false;
        }
        self.findings.insert(PreflightFinding { check, problem, subject });
    }

    fn cite(&mut self, check: Check, e: Option<&EvidenceRef>) {
        if let Some(e) = e {
            self.evidence.insert((check, e.clone()));
        }
    }

    /// Freshness of one receipt against the check's window.
    fn fresh(&mut self, check: Check, e: &EvidenceRef) -> bool {
        let skew = self.policy.max_future_skew_secs;
        if e.observed_at_secs > self.now.saturating_add(skew) {
            self.find(check, Problem::FutureTimestamp, None);
            return false;
        }
        let age = self.now.saturating_sub(e.observed_at_secs).max(0);
        if age > check.ttl(self.policy) {
            self.find(check, Problem::Stale, None);
            return false;
        }
        true
    }

    /// An observation must be verified, carry a receipt and be fresh.
    fn observe(&mut self, check: Check, o: &Observation) {
        self.require(check);
        self.cite(check, o.evidence.as_ref());
        let problem = match o.status {
            Status::Verified => None,
            Status::Stale => Some(Problem::Stale),
            Status::Missing => Some(Problem::Missing),
            Status::Unknown => Some(Problem::Unknown),
            Status::Unqualified => Some(Problem::Unqualified),
            Status::Degraded => Some(Problem::Degraded),
            Status::Conflicted => Some(Problem::Conflicted),
        };
        if let Some(p) = problem {
            self.find(check, p, None);
            return;
        }
        match &o.evidence {
            // Validation already refuses this; kept so a gap can only hold.
            None => self.find(check, Problem::Unknown, None),
            Some(e) => {
                self.fresh(check, e);
            }
        }
    }

    /// A yes/no answer where `hazard` refuses, `NotSupplied` holds, and the safe answer still
    /// needs a verified observation.
    fn assert_fact(&mut self, check: Check, fact: Fact, hazard: Fact, problem: Problem, o: &Observation) {
        self.require(check);
        if fact == hazard {
            self.cite(check, o.evidence.as_ref());
            self.find(check, problem, None);
        } else if fact == Fact::NotSupplied {
            self.cite(check, o.evidence.as_ref());
            self.find(check, Problem::NotSupplied, None);
        } else {
            self.observe(check, o);
        }
    }

    fn finish(self) -> PreflightReport {
        let refuse = self.findings.iter().any(|f| f.effect() == Effect::Refuse);
        let verdict = if refuse {
            PreflightVerdict::Refuse
        } else if self.findings.is_empty() {
            PreflightVerdict::Clear
        } else {
            PreflightVerdict::Hold
        };
        let satisfied = self.required.values().filter(|ok| **ok).count();
        let unsatisfied = self.required.len().saturating_sub(satisfied);
        let required = &self.required;
        let evidence = self
            .evidence
            .into_iter()
            .map(|(check, evidence)| Citation {
                check,
                evidence,
                satisfied: required.get(&check).copied().unwrap_or(false),
            })
            .collect();
        PreflightReport {
            verdict,
            action: self.action,
            findings: self.findings.into_iter().collect(),
            satisfied_checks: u32::try_from(satisfied).unwrap_or(u32::MAX),
            unsatisfied_obligations: u32::try_from(unsatisfied).unwrap_or(u32::MAX),
            evidence,
            evaluated_at_secs: self.now,
        }
    }
}

fn collect<'a>(req: &PreflightRequest, policy: &'a PreflightPolicy, now: i64) -> Result<Collector<'a>, ResponseError> {
    policy.validate()?;
    if now <= 0 {
        return Err(bad("preflight_clock_invalid"));
    }
    validate(req)?;
    let needs = req.action.needs();
    let mut c = Collector {
        policy,
        now,
        action: req.action,
        required: BTreeMap::new(),
        findings: BTreeSet::new(),
        evidence: BTreeSet::new(),
    };

    // The class itself.
    c.require(Check::ActionClass);
    match req.action {
        RequestedAction::Never(_) => c.find(Check::ActionClass, Problem::NeverAutomatic, None),
        RequestedAction::Class(class) if !class.rules().may_act => {
            c.find(Check::ActionClass, Problem::ShadowOnly, None);
        }
        RequestedAction::Class(_) => {}
    }

    // Management and break-glass.
    for (health, independence, path) in [
        (Check::ConsoleHealth, Check::ConsoleIndependence, &req.management.console),
        (Check::BreakGlassHealth, Check::BreakGlassIndependence, &req.management.break_glass),
    ] {
        c.observe(health, &path.health);
        c.assert_fact(independence, path.shares_fate_with_target, Fact::Yes, Problem::SharesFate, &path.independence);
    }

    // Telemetry, witness and clock.
    let t = &req.telemetry;
    c.observe(Check::ManagerTelemetry, &t.manager);
    c.observe(Check::SensorTelemetry, &t.sensor);
    if needs.host_affecting {
        c.observe(Check::Witness, &t.witness);
    }
    c.observe(Check::TimeSync, &t.time_sync);
    c.require(Check::ClockOffset);
    match t.clock_offset_secs {
        None => c.find(Check::ClockOffset, Problem::ClockOffsetUnknown, None),
        Some(off) if off.unsigned_abs() > policy.max_clock_offset_secs.unsigned_abs() => {
            c.find(Check::ClockOffset, Problem::ClockSkew, None);
        }
        Some(_) => {}
    }

    // Recovery.
    let r = &req.recovery;
    if needs.containment {
        c.assert_fact(Check::Rollback, r.rollback.present, Fact::No, Problem::SafeguardAbsent, &r.rollback.observation);
        c.assert_fact(
            Check::LeaseExpiry,
            r.lease_expiry.present,
            Fact::No,
            Problem::SafeguardAbsent,
            &r.lease_expiry.observation,
        );
    }
    if needs.evidence_only {
        c.observe(Check::EvidenceCustody, &r.evidence_custody);
    }
    c.observe(Check::Qualification, &r.qualification);

    // Protected services and blast radius.
    let p = &req.protected;
    c.require(Check::TargetProtection);
    match p.target_protected {
        Fact::Yes => c.find(Check::TargetProtection, Problem::ProtectedTarget, None),
        Fact::NotSupplied => c.find(Check::TargetProtection, Problem::NotSupplied, None),
        Fact::No => {}
    }
    let inv = &p.inventory;
    c.require(Check::DependencyInventory);
    c.cite(Check::DependencyInventory, inv.evidence.as_ref());
    match (inv.state, &inv.evidence) {
        (InventoryState::Complete, Some(e)) => {
            c.fresh(Check::DependencyInventory, e);
        }
        (InventoryState::Complete, None) | (InventoryState::Unknown, _) => {
            c.find(Check::DependencyInventory, Problem::Unknown, None);
        }
        (InventoryState::Partial, _) => c.find(Check::DependencyInventory, Problem::InventoryPartial, None),
        (InventoryState::Stale, _) => c.find(Check::DependencyInventory, Problem::Stale, None),
    }
    // Every declared dependent is examined even when the inventory is not complete: a protected
    // dependent in a partial list still refuses.
    c.require(Check::Dependents);
    for d in &inv.dependents {
        if d.protection == Protection::Protected {
            c.find(Check::Dependents, Problem::ProtectedDependent, Some(d.name.clone()));
        }
        if d.role.is_critical() {
            c.find(Check::Dependents, Problem::CriticalDependent, Some(d.name.clone()));
        }
    }
    if needs.hypervisor {
        let co = &p.co_residency;
        c.require(Check::CoResidency);
        let mut decided = true;
        for (fact, problem) in [
            (co.coupled_to_protected_coresident, Problem::CoupledProtectedCoresident),
            (co.coupled_to_host_service, Problem::CoupledHostService),
        ] {
            match fact {
                Fact::Yes => c.find(Check::CoResidency, problem, None),
                Fact::NotSupplied => c.find(Check::CoResidency, Problem::NotSupplied, None),
                Fact::No => continue,
            }
            decided = false;
        }
        if decided {
            c.observe(Check::CoResidency, &co.observation);
        } else {
            c.cite(Check::CoResidency, co.observation.evidence.as_ref());
        }
    }
    Ok(c)
}
