//! Tests of the dependency-aware response preflight.

use super::*;
use crate::allowance::{self, AllowanceSet, Element};
use crate::auto::address::SiteAddresses;
use crate::auto::decide::{self, CapCounts, CaseFacts, Decision, Evidence, Input, OwnerAnswer, Proposal, Reason};
use crate::auto::policy::{ClassBoard, ClassMode, Policy, SiteSettings};
use crate::denylist::Subject;
use crate::registry::L4Proto;
use spud_proto::types::{QuarantineLevel, Severity};

pub(crate) const NOW: i64 = 1_800_000_000;
const TARGET: &str = "guest-a.example.test";

pub(crate) const ACTING: [ActionClass; 4] =
    [ActionClass::CollectEvidence, ActionClass::BlockAddress, ActionClass::RestrictGuest, ActionClass::IsolateGuest];

pub(crate) const NOT_VERIFIED: [Status; 6] =
    [Status::Stale, Status::Missing, Status::Unknown, Status::Unqualified, Status::Degraded, Status::Conflicted];

pub(crate) const NEVER: [NeverAutomatic; 7] = [
    NeverAutomatic::Hold,
    NeverAutomatic::Sever,
    NeverAutomatic::ProtectedMachine,
    NeverAutomatic::NoTestedUndo,
    NeverAutomatic::ListChange,
    NeverAutomatic::Extend,
    NeverAutomatic::Other,
];

fn digest(tag: &str) -> String {
    spud_proto::digest::sha256_hex(tag.as_bytes()).as_str().to_owned()
}

pub(crate) fn ev(id: &str, at: i64) -> EvidenceRef {
    EvidenceRef { id: id.into(), digest: digest(id), observed_at_secs: at, source: "spudd".into() }
}

fn ok(id: &str) -> Observation {
    Observation::verified(ev(id, NOW - 10))
}

fn path(id: &str) -> PathDependency {
    PathDependency {
        health: ok(&format!("{id}-health")),
        shares_fate_with_target: Fact::No,
        independence: ok(&format!("{id}-independence")),
    }
}

fn guard(id: &str) -> Safeguard {
    Safeguard { present: Fact::Yes, observation: ok(id) }
}

pub(crate) fn dependent(name: &str, role: ServiceRole, protection: Protection) -> Dependent {
    Dependent { name: name.into(), ipv4: Vec::new(), relation: Relation::DependsOnTarget, role, protection }
}

/// A request in which every dependency is verified, fresh and safe.
pub(crate) fn clear(class: ActionClass) -> PreflightRequest {
    PreflightRequest {
        action: RequestedAction::Class(class),
        target: PreflightTarget { name: TARGET.into(), ipv4: vec![Ipv4Addr::new(192, 0, 2, 110)] },
        management: ManagementDeps { console: path("console"), break_glass: path("break-glass") },
        telemetry: TelemetryDeps {
            manager: ok("manager"),
            sensor: ok("sensor"),
            witness: ok("witness"),
            time_sync: ok("time-sync"),
            clock_offset_secs: Some(0),
        },
        recovery: RecoveryDeps {
            rollback: guard("rollback"),
            lease_expiry: guard("lease-expiry"),
            qualification: ok("qualification"),
            evidence_custody: ok("custody"),
        },
        protected: ProtectedServiceDeps {
            target_protected: Fact::No,
            inventory: DependencyInventory {
                state: InventoryState::Complete,
                evidence: Some(ev("inventory", NOW - 60)),
                dependents: vec![dependent("app-1", ServiceRole::Ordinary, Protection::DailyUse)],
            },
            co_residency: CoResidency {
                coupled_to_protected_coresident: Fact::No,
                coupled_to_host_service: Fact::No,
                observation: ok("co-residency"),
            },
        },
    }
}

fn run(req: &PreflightRequest) -> PreflightReport {
    evaluate(req, &PreflightPolicy::compiled(), NOW).unwrap()
}

fn has(r: &PreflightReport, check: Check, problem: Problem) -> bool {
    r.findings.iter().any(|f| f.check == check && f.problem == problem)
}

fn err_code(req: &PreflightRequest, policy: &PreflightPolicy, now: i64) -> &'static str {
    evaluate(req, policy, now).unwrap_err().code()
}

fn problem_of(s: Status) -> Problem {
    match s {
        Status::Verified => unreachable!(),
        Status::Stale => Problem::Stale,
        Status::Missing => Problem::Missing,
        Status::Unknown => Problem::Unknown,
        Status::Unqualified => Problem::Unqualified,
        Status::Degraded => Problem::Degraded,
        Status::Conflicted => Problem::Conflicted,
    }
}

// ---- Clear paths ----

#[test]
fn each_acting_class_is_clear_when_every_dependency_is_verified() {
    for class in ACTING {
        let r = run(&clear(class));
        assert_eq!(r.verdict, PreflightVerdict::Clear, "{class:?}: {:?}", r.findings);
        assert!(r.is_clear());
        assert!(r.findings.is_empty());
        assert_eq!(r.unsatisfied_obligations, 0);
        assert!(r.satisfied_checks > 0);
        assert!(r.evidence.iter().all(|c| c.satisfied), "{class:?}");
        assert_eq!(r.evaluated_at_secs, NOW);
        assert_eq!(r.action, RequestedAction::Class(class));
    }
}

#[test]
fn each_class_carries_exactly_its_obligations() {
    let checks = |class| -> BTreeSet<Check> { run(&clear(class)).evidence.iter().map(|c| c.check).collect() };
    let evidence = checks(ActionClass::CollectEvidence);
    assert!(evidence.contains(&Check::EvidenceCustody));
    assert!(!evidence.contains(&Check::Rollback) && !evidence.contains(&Check::LeaseExpiry));
    assert!(!evidence.contains(&Check::Witness) && !evidence.contains(&Check::CoResidency));
    let block = checks(ActionClass::BlockAddress);
    assert!(block.contains(&Check::Rollback) && block.contains(&Check::LeaseExpiry) && block.contains(&Check::Witness));
    assert!(!block.contains(&Check::CoResidency) && !block.contains(&Check::EvidenceCustody));
    for class in [ActionClass::RestrictGuest, ActionClass::IsolateGuest] {
        let guest = checks(class);
        assert!(guest.contains(&Check::CoResidency) && guest.contains(&Check::Rollback));
    }
    // Satisfied counts reflect the obligations: evidence < block < guest.
    let n = |class| run(&clear(class)).satisfied_checks;
    assert_eq!(n(ActionClass::CollectEvidence), 14);
    assert_eq!(n(ActionClass::BlockAddress), 16);
    assert_eq!(n(ActionClass::RestrictGuest), 17);
    assert_eq!(n(ActionClass::IsolateGuest), 17);
}

#[test]
fn obligations_a_class_does_not_carry_do_not_hold_it() {
    // Evidence collection does not need hypervisor rollback, the witness or co-residency.
    let mut req = clear(ActionClass::CollectEvidence);
    req.recovery.rollback = Safeguard { present: Fact::NotSupplied, observation: Observation::unknown() };
    req.recovery.lease_expiry = Safeguard { present: Fact::NotSupplied, observation: Observation::unknown() };
    req.telemetry.witness = Observation::unknown();
    req.protected.co_residency.observation = Observation::unknown();
    req.protected.co_residency.coupled_to_host_service = Fact::NotSupplied;
    assert_eq!(run(&req).verdict, PreflightVerdict::Clear);
    // Containment does not need evidence custody.
    let mut req = clear(ActionClass::BlockAddress);
    req.recovery.evidence_custody = Observation::unknown();
    req.protected.co_residency.observation = Observation::unknown();
    assert_eq!(run(&req).verdict, PreflightVerdict::Clear);
}

// ---- Every epistemic status in every domain ----

#[test]
fn every_status_other_than_verified_holds_in_every_domain() {
    type Set = fn(&mut PreflightRequest, Observation);
    let sites: [(Check, Set); 8] = [
        (Check::ConsoleHealth, |r, o| r.management.console.health = o),
        (Check::BreakGlassIndependence, |r, o| r.management.break_glass.independence = o),
        (Check::ManagerTelemetry, |r, o| r.telemetry.manager = o),
        (Check::Witness, |r, o| r.telemetry.witness = o),
        (Check::TimeSync, |r, o| r.telemetry.time_sync = o),
        (Check::Rollback, |r, o| r.recovery.rollback.observation = o),
        (Check::Qualification, |r, o| r.recovery.qualification = o),
        (Check::CoResidency, |r, o| r.protected.co_residency.observation = o),
    ];
    for (check, set) in sites {
        for status in NOT_VERIFIED {
            for with_receipt in [false, true] {
                let mut req = clear(ActionClass::IsolateGuest);
                let evidence = with_receipt.then(|| ev("reading", NOW - 5));
                set(&mut req, Observation { status, evidence });
                let r = run(&req);
                assert_eq!(r.verdict, PreflightVerdict::Hold, "{check:?} {status:?}");
                assert_eq!(r.findings.len(), 1, "{check:?} {status:?}: {:?}", r.findings);
                let f = &r.findings[0];
                assert_eq!((f.check, f.problem), (check, problem_of(status)));
                assert_eq!(f.effect(), Effect::Hold);
                assert_eq!(f.domain(), check.domain());
                assert_eq!(r.unsatisfied_obligations, 1);
                // A receipt attached to a non-verified reading is shown, never relied on.
                assert_eq!(r.evidence.iter().any(|c| c.check == check && !c.satisfied), with_receipt);
            }
        }
    }
}

#[test]
fn evidence_custody_status_holds_collection() {
    for status in NOT_VERIFIED {
        let mut req = clear(ActionClass::CollectEvidence);
        req.recovery.evidence_custody = Observation { status, evidence: None };
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Hold);
        assert!(has(&r, Check::EvidenceCustody, problem_of(status)));
    }
}

#[test]
fn domains_are_as_documented() {
    assert_eq!(Check::ConsoleIndependence.domain(), Domain::Management);
    assert_eq!(Check::ClockOffset.domain(), Domain::Telemetry);
    assert_eq!(Check::LeaseExpiry.domain(), Domain::Recovery);
    assert_eq!(Check::Dependents.domain(), Domain::ProtectedServices);
    assert_eq!(Check::ActionClass.domain(), Domain::Action);
}

// ---- Freshness and the clock ----

#[test]
fn freshness_window_is_inclusive_and_then_holds() {
    let p = PreflightPolicy::compiled();
    let mut req = clear(ActionClass::BlockAddress);
    req.telemetry.manager = Observation::verified(ev("manager", NOW - p.telemetry_ttl_secs));
    assert_eq!(run(&req).verdict, PreflightVerdict::Clear);
    req.telemetry.manager = Observation::verified(ev("manager", NOW - p.telemetry_ttl_secs - 1));
    let r = run(&req);
    assert_eq!(r.verdict, PreflightVerdict::Hold);
    assert!(has(&r, Check::ManagerTelemetry, Problem::Stale));
    // The stale receipt is cited, not relied on.
    assert!(r.evidence.iter().any(|c| c.check == Check::ManagerTelemetry && !c.satisfied));
}

#[test]
fn a_stricter_site_window_holds_what_the_compiled_one_clears() {
    let mut req = clear(ActionClass::RestrictGuest);
    req.recovery.qualification = Observation::verified(ev("qualification", NOW - 86_400));
    assert_eq!(run(&req).verdict, PreflightVerdict::Clear);
    let strict = PreflightPolicy { qualification_ttl_secs: 3_600, ..PreflightPolicy::compiled() };
    let r = evaluate(&req, &strict, NOW).unwrap();
    assert!(has(&r, Check::Qualification, Problem::Stale));
}

#[test]
fn future_timestamps_beyond_skew_hold() {
    let skew = PreflightPolicy::compiled().max_future_skew_secs;
    let mut req = clear(ActionClass::IsolateGuest);
    req.management.console.health = Observation::verified(ev("console", NOW + skew));
    assert_eq!(run(&req).verdict, PreflightVerdict::Clear);
    req.management.console.health = Observation::verified(ev("console", NOW + skew + 1));
    let r = run(&req);
    assert_eq!(r.verdict, PreflightVerdict::Hold);
    assert!(has(&r, Check::ConsoleHealth, Problem::FutureTimestamp));
    // Same for the inventory receipt.
    let mut req = clear(ActionClass::IsolateGuest);
    req.protected.inventory.evidence = Some(ev("inventory", i64::MAX));
    assert!(has(&run(&req), Check::DependencyInventory, Problem::FutureTimestamp));
}

#[test]
fn clock_offset_unknown_or_too_large_holds() {
    let max = PreflightPolicy::compiled().max_clock_offset_secs;
    for (offset, want) in [
        (None, Some(Problem::ClockOffsetUnknown)),
        (Some(max + 1), Some(Problem::ClockSkew)),
        (Some(-max - 1), Some(Problem::ClockSkew)),
        (Some(i64::MIN), Some(Problem::ClockSkew)),
        (Some(max), None),
        (Some(-max), None),
    ] {
        let mut req = clear(ActionClass::BlockAddress);
        req.telemetry.clock_offset_secs = offset;
        let r = run(&req);
        match want {
            Some(p) => {
                assert_eq!(r.verdict, PreflightVerdict::Hold, "{offset:?}");
                assert!(has(&r, Check::ClockOffset, p));
            }
            None => assert_eq!(r.verdict, PreflightVerdict::Clear, "{offset:?}"),
        }
    }
}

// ---- Management independence ----

#[test]
fn a_management_path_that_shares_fate_refuses_and_an_unproven_one_holds() {
    fn pick(r: &mut PreflightRequest, which: u8) -> &mut PathDependency {
        if which == 0 { &mut r.management.console } else { &mut r.management.break_glass }
    }
    for which in 0..2u8 {
        let check = if which == 0 { Check::ConsoleIndependence } else { Check::BreakGlassIndependence };

        let mut req = clear(ActionClass::IsolateGuest);
        pick(&mut req, which).shares_fate_with_target = Fact::Yes;
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Refuse);
        assert!(has(&r, check, Problem::SharesFate));

        let mut req = clear(ActionClass::IsolateGuest);
        pick(&mut req, which).shares_fate_with_target = Fact::NotSupplied;
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Hold);
        assert!(has(&r, check, Problem::NotSupplied));

        // "Independent" without a verified proof is not proven.
        let mut req = clear(ActionClass::IsolateGuest);
        pick(&mut req, which).independence = Observation::unknown();
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Hold);
        assert!(has(&r, check, Problem::Unknown));
    }
}

#[test]
fn shared_fate_refuses_even_evidence_collection() {
    let mut req = clear(ActionClass::CollectEvidence);
    req.management.break_glass.shares_fate_with_target = Fact::Yes;
    assert_eq!(run(&req).verdict, PreflightVerdict::Refuse);
}

// ---- Recovery ----

#[test]
fn an_absent_undo_refuses_containment_and_an_unknown_one_holds() {
    for class in [ActionClass::BlockAddress, ActionClass::RestrictGuest, ActionClass::IsolateGuest] {
        for which in [Check::Rollback, Check::LeaseExpiry] {
            let set = |r: &mut PreflightRequest, present: Fact| {
                let g = if which == Check::Rollback { &mut r.recovery.rollback } else { &mut r.recovery.lease_expiry };
                g.present = present;
            };
            let mut req = clear(class);
            set(&mut req, Fact::No);
            let r = run(&req);
            assert_eq!(r.verdict, PreflightVerdict::Refuse, "{class:?} {which:?}");
            assert!(has(&r, which, Problem::SafeguardAbsent));

            let mut req = clear(class);
            set(&mut req, Fact::NotSupplied);
            let r = run(&req);
            assert_eq!(r.verdict, PreflightVerdict::Hold, "{class:?} {which:?}");
            assert!(has(&r, which, Problem::NotSupplied));
        }
    }
}

#[test]
fn an_unqualified_class_holds_every_action() {
    for class in ACTING {
        let mut req = clear(class);
        req.recovery.qualification = Observation { status: Status::Unqualified, evidence: None };
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Hold);
        assert!(has(&r, Check::Qualification, Problem::Unqualified));
    }
}

// ---- Protected services and blast radius ----

#[test]
fn a_protected_target_refuses_even_when_everything_is_verified() {
    for class in ACTING {
        let mut req = clear(class);
        req.protected.target_protected = Fact::Yes;
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Refuse);
        assert_eq!(r.findings.len(), 1);
        assert!(has(&r, Check::TargetProtection, Problem::ProtectedTarget));
    }
    let mut req = clear(ActionClass::BlockAddress);
    req.protected.target_protected = Fact::NotSupplied;
    let r = run(&req);
    assert_eq!(r.verdict, PreflightVerdict::Hold);
    assert!(has(&r, Check::TargetProtection, Problem::NotSupplied));
}

#[test]
fn a_protected_or_critical_dependent_refuses() {
    let critical = [
        ServiceRole::Dns,
        ServiceRole::Gateway,
        ServiceRole::AuthOrVault,
        ServiceRole::Firewall,
        ServiceRole::Hypervisor,
        ServiceRole::Backup,
        ServiceRole::Witness,
        ServiceRole::Monitoring,
        ServiceRole::Management,
    ];
    for role in critical {
        for relation in [Relation::HostedOnTarget, Relation::DependsOnTarget] {
            let mut req = clear(ActionClass::RestrictGuest);
            req.protected.inventory.dependents.push(Dependent {
                name: "svc-1".into(),
                ipv4: Vec::new(),
                relation,
                role,
                protection: Protection::DailyUse,
            });
            let r = run(&req);
            assert_eq!(r.verdict, PreflightVerdict::Refuse, "{role:?}");
            assert_eq!(r.findings[0].subject.as_deref(), Some("svc-1"));
            assert_eq!(r.findings[0].problem, Problem::CriticalDependent);
        }
    }
    let mut req = clear(ActionClass::CollectEvidence);
    req.protected.inventory.dependents.push(dependent("app-2", ServiceRole::Ordinary, Protection::Protected));
    let r = run(&req);
    assert_eq!(r.verdict, PreflightVerdict::Refuse);
    assert!(has(&r, Check::Dependents, Problem::ProtectedDependent));
    // Ordinary, unprotected dependents of every other kind are fine.
    for protection in [Protection::DailyUse, Protection::Disposable, Protection::Range] {
        let mut req = clear(ActionClass::IsolateGuest);
        req.protected.inventory.dependents = vec![dependent("app-3", ServiceRole::Ordinary, protection)];
        assert_eq!(run(&req).verdict, PreflightVerdict::Clear);
    }
}

#[test]
fn an_incomplete_inventory_holds() {
    let cases: [(InventoryState, Option<EvidenceRef>, Problem); 6] = [
        (InventoryState::Unknown, None, Problem::Unknown),
        (InventoryState::Unknown, Some(ev("inventory", NOW - 1)), Problem::Unknown),
        (InventoryState::Partial, Some(ev("inventory", NOW - 1)), Problem::InventoryPartial),
        (InventoryState::Stale, Some(ev("inventory", NOW - 1)), Problem::Stale),
        (InventoryState::Complete, None, Problem::Unknown),
        (InventoryState::Complete, Some(ev("inventory", NOW - 86_401)), Problem::Stale),
    ];
    for (state, evidence, problem) in cases {
        for class in ACTING {
            let mut req = clear(class);
            req.protected.inventory.state = state;
            req.protected.inventory.evidence = evidence.clone();
            let r = run(&req);
            assert_eq!(r.verdict, PreflightVerdict::Hold, "{state:?} {class:?}");
            assert!(has(&r, Check::DependencyInventory, problem), "{state:?}");
        }
    }
}

#[test]
fn a_protected_dependent_in_a_partial_inventory_still_refuses() {
    let mut req = clear(ActionClass::IsolateGuest);
    req.protected.inventory.state = InventoryState::Partial;
    req.protected.inventory.dependents.push(dependent("dns-1", ServiceRole::Dns, Protection::Protected));
    let r = run(&req);
    assert_eq!(r.verdict, PreflightVerdict::Refuse);
    assert!(has(&r, Check::DependencyInventory, Problem::InventoryPartial));
    assert!(has(&r, Check::Dependents, Problem::ProtectedDependent));
    assert!(has(&r, Check::Dependents, Problem::CriticalDependent));
}

#[test]
fn guest_coupling_refuses_and_unknown_coupling_holds() {
    for class in [ActionClass::RestrictGuest, ActionClass::IsolateGuest] {
        let mut req = clear(class);
        req.protected.co_residency.coupled_to_protected_coresident = Fact::Yes;
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Refuse);
        assert!(has(&r, Check::CoResidency, Problem::CoupledProtectedCoresident));

        let mut req = clear(class);
        req.protected.co_residency.coupled_to_host_service = Fact::Yes;
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Refuse);
        assert!(has(&r, Check::CoResidency, Problem::CoupledHostService));

        let mut req = clear(class);
        req.protected.co_residency.coupled_to_protected_coresident = Fact::NotSupplied;
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Hold);
        assert!(has(&r, Check::CoResidency, Problem::NotSupplied));
    }
    // Not a guest lease: co-residency is not an obligation of an address block.
    let mut req = clear(ActionClass::BlockAddress);
    req.protected.co_residency.coupled_to_protected_coresident = Fact::Yes;
    assert_eq!(run(&req).verdict, PreflightVerdict::Clear);
}

// ---- The class itself ----

#[test]
fn never_automatic_and_shadow_only_classes_always_refuse() {
    for n in NEVER {
        let mut req = clear(ActionClass::IsolateGuest);
        req.action = RequestedAction::Never(n);
        let r = run(&req);
        assert_eq!(r.verdict, PreflightVerdict::Refuse, "{n:?}");
        assert!(has(&r, Check::ActionClass, Problem::NeverAutomatic));
        assert_eq!(r.findings.len(), 1);
    }
    let mut req = clear(ActionClass::IsolateGuest);
    req.action = RequestedAction::Class(ActionClass::ExactUndoFix);
    let r = run(&req);
    assert_eq!(r.verdict, PreflightVerdict::Refuse);
    assert!(has(&r, Check::ActionClass, Problem::ShadowOnly));
}

#[test]
fn refuse_outranks_hold() {
    let mut req = clear(ActionClass::IsolateGuest);
    req.telemetry.manager = Observation::unknown();
    req.protected.target_protected = Fact::Yes;
    let r = run(&req);
    assert_eq!(r.verdict, PreflightVerdict::Refuse);
    assert_eq!(r.findings.len(), 2);
    assert_eq!(r.unsatisfied_obligations, 2);
}

#[test]
fn nothing_unknown_ever_clears() {
    // Everything unknown: never Clear, for any action.
    let blank = |action| PreflightRequest {
        action,
        target: PreflightTarget { name: TARGET.into(), ipv4: Vec::new() },
        management: ManagementDeps {
            console: PathDependency {
                health: Observation::unknown(),
                shares_fate_with_target: Fact::NotSupplied,
                independence: Observation::unknown(),
            },
            break_glass: PathDependency {
                health: Observation::unknown(),
                shares_fate_with_target: Fact::NotSupplied,
                independence: Observation::unknown(),
            },
        },
        telemetry: TelemetryDeps {
            manager: Observation::unknown(),
            sensor: Observation::unknown(),
            witness: Observation::unknown(),
            time_sync: Observation::unknown(),
            clock_offset_secs: None,
        },
        recovery: RecoveryDeps {
            rollback: Safeguard { present: Fact::NotSupplied, observation: Observation::unknown() },
            lease_expiry: Safeguard { present: Fact::NotSupplied, observation: Observation::unknown() },
            qualification: Observation::unknown(),
            evidence_custody: Observation::unknown(),
        },
        protected: ProtectedServiceDeps {
            target_protected: Fact::NotSupplied,
            inventory: DependencyInventory { state: InventoryState::Unknown, evidence: None, dependents: Vec::new() },
            co_residency: CoResidency {
                coupled_to_protected_coresident: Fact::NotSupplied,
                coupled_to_host_service: Fact::NotSupplied,
                observation: Observation::unknown(),
            },
        },
    };
    for class in ActionClass::ALL {
        let r = run(&blank(RequestedAction::Class(class)));
        assert_ne!(r.verdict, PreflightVerdict::Clear, "{class:?}");
        assert!(r.evidence.is_empty());
        // Only the class gate (for a class that may act) and an empty dependents list are satisfied.
        let want = if class.rules().may_act { 2 } else { 1 };
        assert_eq!(r.satisfied_checks, want, "{class:?}: {:?}", r.findings);
    }
}

// ---- Malformed input ----

#[test]
fn malformed_requests_are_errors() {
    let p = PreflightPolicy::compiled();
    let base = clear(ActionClass::RestrictGuest);
    let with = |f: &dyn Fn(&mut PreflightRequest)| {
        let mut r = base.clone();
        f(&mut r);
        r
    };
    let bad_ev = |e: EvidenceRef| with(&|r| r.telemetry.sensor = Observation::verified(e.clone()));
    let e = ev("sensor", NOW - 1);
    let cases: Vec<(PreflightRequest, &str)> = vec![
        (bad_ev(EvidenceRef { digest: e.digest.to_uppercase(), ..e.clone() }), "preflight_evidence_digest_invalid"),
        (bad_ev(EvidenceRef { digest: "ab".into(), ..e.clone() }), "preflight_evidence_digest_invalid"),
        (bad_ev(EvidenceRef { digest: "z".repeat(64), ..e.clone() }), "preflight_evidence_digest_invalid"),
        (bad_ev(EvidenceRef { id: String::new(), ..e.clone() }), "preflight_evidence_id_invalid"),
        (bad_ev(EvidenceRef { id: "rcpt\n1".into(), ..e.clone() }), "preflight_evidence_id_invalid"),
        (bad_ev(EvidenceRef { id: "rcpt\u{7f}".into(), ..e.clone() }), "preflight_evidence_id_invalid"),
        (bad_ev(EvidenceRef { id: "a".repeat(MAX_ID_LEN + 1), ..e.clone() }), "preflight_evidence_id_invalid"),
        (bad_ev(EvidenceRef { source: String::new(), ..e.clone() }), "preflight_evidence_source_invalid"),
        (bad_ev(EvidenceRef { source: "Spudd".into(), ..e.clone() }), "preflight_evidence_source_invalid"),
        (
            bad_ev(EvidenceRef { source: "s".repeat(MAX_SOURCE_LEN + 1), ..e.clone() }),
            "preflight_evidence_source_invalid",
        ),
        (bad_ev(EvidenceRef { observed_at_secs: 0, ..e.clone() }), "preflight_evidence_time_invalid"),
        (bad_ev(EvidenceRef { observed_at_secs: -5, ..e.clone() }), "preflight_evidence_time_invalid"),
        // A malformed receipt on a non-verified observation is still malformed.
        (
            with(&|r| {
                r.recovery.qualification = Observation {
                    status: Status::Unqualified,
                    evidence: Some(EvidenceRef { digest: "nothex".into(), ..ev("q", NOW) }),
                }
            }),
            "preflight_evidence_digest_invalid",
        ),
        (
            with(&|r| r.telemetry.witness = Observation { status: Status::Verified, evidence: None }),
            "preflight_verified_without_evidence",
        ),
        (with(&|r| r.target.name = String::new()), "preflight_target_invalid"),
        (with(&|r| r.target.name = "guest\u{0}".into()), "preflight_target_invalid"),
        (
            with(&|r| r.target.ipv4 = vec![Ipv4Addr::new(192, 0, 2, 1); MAX_TARGET_IPV4 + 1]),
            "preflight_too_many_addresses",
        ),
        (
            with(&|r| {
                r.protected.inventory.dependents =
                    vec![dependent("app-1", ServiceRole::Ordinary, Protection::DailyUse); MAX_DEPENDENTS + 1]
            }),
            "preflight_too_many_dependents",
        ),
        (
            with(&|r| {
                r.protected.inventory.dependents.push(dependent("bad name", ServiceRole::Ordinary, Protection::Range))
            }),
            "preflight_dependent_invalid",
        ),
        (
            with(&|r| {
                let mut d = dependent("app-1", ServiceRole::Ordinary, Protection::DailyUse);
                d.ipv4 = vec![Ipv4Addr::new(192, 0, 2, 1); MAX_TARGET_IPV4 + 1];
                r.protected.inventory.dependents.push(d);
            }),
            "preflight_too_many_addresses",
        ),
        (
            with(&|r| r.protected.inventory.evidence = Some(EvidenceRef { source: "x y".into(), ..ev("inv", NOW) })),
            "preflight_evidence_source_invalid",
        ),
    ];
    for (req, code) in cases {
        assert_eq!(err_code(&req, &p, NOW), code);
        assert!(Rejected::is_valid_code(code));
    }
    assert_eq!(err_code(&base, &p, 0), "preflight_clock_invalid");
    assert_eq!(err_code(&base, &p, -1), "preflight_clock_invalid");
    // The maximum dependents is accepted, as are canonical 68-byte evt-<64 hex> identifiers.
    let mut full = base.clone();
    let long_id = format!("evt-{}", "a".repeat(64));
    assert_eq!(long_id.len(), 68);
    full.target.name = long_id.clone();
    full.telemetry.sensor = Observation::verified(EvidenceRef { id: long_id.clone(), ..ev("sensor", NOW) });
    full.protected.inventory.dependents = (0..MAX_DEPENDENTS)
        .map(|i| {
            let name = if i == 0 { long_id.clone() } else { format!("app-{i}") };
            dependent(&name, ServiceRole::Ordinary, Protection::DailyUse)
        })
        .collect();
    assert_eq!(evaluate(&full, &p, NOW).unwrap().verdict, PreflightVerdict::Clear);
}

#[test]
fn malformed_or_looser_policies_are_errors() {
    let req = clear(ActionClass::BlockAddress);
    let c = PreflightPolicy::compiled();
    assert!(c.validate().is_ok());
    assert_eq!(PreflightPolicy::default(), c);
    let cases = [
        (PreflightPolicy { telemetry_ttl_secs: 0, ..c }, "preflight_policy_invalid"),
        (PreflightPolicy { management_ttl_secs: -1, ..c }, "preflight_policy_invalid"),
        (PreflightPolicy { qualification_ttl_secs: MAX_TTL_SECS + 1, ..c }, "preflight_policy_invalid"),
        (PreflightPolicy { inventory_ttl_secs: i64::MIN, ..c }, "preflight_policy_invalid"),
        (PreflightPolicy { max_future_skew_secs: -1, ..c }, "preflight_policy_invalid"),
        (PreflightPolicy { max_future_skew_secs: MAX_FUTURE_SKEW_SECS + 1, ..c }, "preflight_policy_invalid"),
        (PreflightPolicy { max_clock_offset_secs: MAX_CLOCK_OFFSET_SECS + 1, ..c }, "preflight_policy_invalid"),
        (PreflightPolicy { recovery_ttl_secs: c.recovery_ttl_secs + 1, ..c }, "preflight_policy_looser_than_compiled"),
        (
            PreflightPolicy { time_sync_ttl_secs: c.time_sync_ttl_secs + 1, ..c },
            "preflight_policy_looser_than_compiled",
        ),
        (
            PreflightPolicy { max_future_skew_secs: c.max_future_skew_secs + 1, ..c },
            "preflight_policy_looser_than_compiled",
        ),
        (
            PreflightPolicy { max_clock_offset_secs: c.max_clock_offset_secs + 1, ..c },
            "preflight_policy_looser_than_compiled",
        ),
    ];
    for (p, code) in cases {
        assert_eq!(err_code(&req, &p, NOW), code, "{p:?}");
    }
    // Stricter is accepted.
    let strict = PreflightPolicy { max_future_skew_secs: 0, max_clock_offset_secs: 0, telemetry_ttl_secs: 1, ..c };
    assert!(strict.validate().is_ok());
}

// ---- Determinism ----

#[test]
fn findings_are_sorted_and_deduplicated_whatever_the_input_order() {
    let deps = vec![
        dependent("zeta", ServiceRole::Backup, Protection::DailyUse),
        dependent("alpha", ServiceRole::Ordinary, Protection::Protected),
        dependent("mid", ServiceRole::Dns, Protection::Protected),
        dependent("alpha", ServiceRole::Ordinary, Protection::Protected),
    ];
    let mut a = clear(ActionClass::IsolateGuest);
    a.telemetry.sensor = Observation::unknown();
    a.management.console.shares_fate_with_target = Fact::Yes;
    a.protected.inventory.dependents = deps.clone();
    let mut b = a.clone();
    b.protected.inventory.dependents = deps.into_iter().rev().collect();
    let ra = run(&a);
    let rb = run(&b);
    assert_eq!(ra, rb);
    let mut sorted = ra.findings.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(ra.findings, sorted);
    let alpha = ra.findings.iter().filter(|f| f.subject.as_deref() == Some("alpha")).count();
    assert_eq!(alpha, 1);
    // Report order follows the check order: management before telemetry before dependents.
    let order: Vec<Check> = ra.findings.iter().map(|f| f.check).collect();
    assert_eq!(order.first(), Some(&Check::ConsoleIndependence));
    assert_eq!(order.get(1), Some(&Check::SensorTelemetry));
    assert!(order.iter().skip(2).all(|c| *c == Check::Dependents));
    // And it is the same on a second call.
    assert_eq!(run(&a), ra);
}

#[test]
fn every_code_is_well_formed_and_every_reason_is_static() {
    let problems = [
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
    let mut seen = BTreeSet::new();
    for p in problems {
        assert!(Rejected::is_valid_code(p.code()));
        assert!(seen.insert(p.code()));
        assert!(!p.reason().is_empty() && p.reason().len() < 120);
    }
    let checks = [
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
    let mut seen = BTreeSet::new();
    for c in checks {
        assert!(Rejected::is_valid_code(c.code()));
        assert!(seen.insert(c.code()));
        assert!(Rejected::is_valid_code(c.domain().code()));
    }
    for v in [PreflightVerdict::Clear, PreflightVerdict::Hold, PreflightVerdict::Refuse] {
        assert!(Rejected::is_valid_code(v.code()));
    }
    for s in NOT_VERIFIED.into_iter().chain([Status::Verified]) {
        assert!(Rejected::is_valid_code(s.code()));
    }
    for s in [InventoryState::Complete, InventoryState::Partial, InventoryState::Unknown, InventoryState::Stale] {
        assert!(Rejected::is_valid_code(s.code()));
    }
}

// ---- Composition with the existing gates (monotone narrowing) ----

#[test]
fn the_protected_list_narrows_preflight_and_never_widens_it() {
    let denylist = Denylist::compiled();
    let p = PreflightPolicy::compiled();
    // An unprotected fixture guest: still clear.
    let mut req = clear(ActionClass::RestrictGuest);
    req.target.name = "fixture-guest".into();
    assert_eq!(evaluate_with_denylist(&req, &p, &denylist, NOW).unwrap().verdict, PreflightVerdict::Clear);
    // A target the list protects refuses although the caller said "not protected".
    let mut named = req.clone();
    named.target.name = "critical_service".into();
    let r = evaluate_with_denylist(&named, &p, &denylist, NOW).unwrap();
    assert_eq!(r.verdict, PreflightVerdict::Refuse);
    assert!(has(&r, Check::DenylistTarget, Problem::ProtectedTarget));
    // So does a protected address on the target.
    let mut addressed = req.clone();
    addressed.target.ipv4 = vec![Ipv4Addr::new(192, 0, 2, 200)];
    assert_eq!(evaluate_with_denylist(&addressed, &p, &denylist, NOW).unwrap().verdict, PreflightVerdict::Refuse);
    // A dependent the list protects refuses although the caller labelled it ordinary.
    let mut dep = req.clone();
    dep.protected.inventory.dependents.push(dependent(
        "controller.example.test",
        ServiceRole::Ordinary,
        Protection::DailyUse,
    ));
    let r = evaluate_with_denylist(&dep, &p, &denylist, NOW).unwrap();
    assert_eq!(r.verdict, PreflightVerdict::Refuse);
    assert_eq!(r.findings[0].subject.as_deref(), Some("controller.example.test"));
    // A dependent under an unlisted alias whose IPv4 hits the denylist also refuses.
    let mut dep_ip = req.clone();
    let mut alias_dep = dependent("unlisted-alias", ServiceRole::Ordinary, Protection::DailyUse);
    alias_dep.ipv4 = vec![Ipv4Addr::new(192, 0, 2, 200)];
    dep_ip.protected.inventory.dependents.push(alias_dep);
    let r = evaluate_with_denylist(&dep_ip, &p, &denylist, NOW).unwrap();
    assert_eq!(r.verdict, PreflightVerdict::Refuse);
    assert!(has(&r, Check::Dependents, Problem::ProtectedDependent));
    assert_eq!(r.findings[0].subject.as_deref(), Some("unlisted-alias"));
    // An unavailable list refuses everything (its own fail-closed rule).
    let r = evaluate_with_denylist(&req, &p, &Denylist::default(), NOW).unwrap();
    assert_eq!(r.verdict, PreflightVerdict::Refuse);
    // Plain evaluate is never less strict than its caller's labels; with the list it only adds.
    for class in ACTING {
        let plain = run(&clear(class));
        let listed = evaluate_with_denylist(&clear(class), &p, &denylist, NOW).unwrap();
        assert!(listed.verdict >= plain.verdict);
        assert!(plain.findings.iter().all(|f| listed.findings.contains(f)));
    }
}

#[test]
fn clear_bypasses_no_existing_gate() {
    let denylist = Denylist::compiled();
    let before = denylist.digest();
    let policy = Policy::compiled();
    let board = ClassBoard::start();
    let req = clear(ActionClass::IsolateGuest);
    let report = evaluate_with_denylist(&req, &PreflightPolicy::compiled(), &denylist, NOW).unwrap();
    assert!(report.is_clear());

    // The protected list is unchanged and still refuses a protected guest.
    assert_eq!(denylist.digest(), before);
    let protected =
        Subject { scope: "hv3.example.test", vmid: Some(727), name: "critical_service", macs: &[], ipv4: &[] };
    assert!(denylist.check(&protected).is_err());

    // The compiled allowance classes still refuse an element outside them.
    let mut elements = BTreeSet::new();
    elements.insert(Element::InitOut4 { daddr: Ipv4Addr::new(203, 0, 113, 9), proto: L4Proto::Tcp, dport: 443 });
    let set = AllowanceSet { level: QuarantineLevel::Q2, classes: BTreeSet::new(), elements };
    assert_eq!(allowance::check_compiled(&set).unwrap_err().code(), "allowance_not_compiled");

    // The class board and policy are unchanged: isolation still starts in shadow.
    assert_eq!(board, ClassBoard::start());
    assert_eq!(policy, Policy::compiled());
    assert_eq!(board.mode(&policy, ActionClass::IsolateGuest), ClassMode::Shadow);
    // A site that switched the class off still has it off.
    let off = Policy::for_site(&SiteSettings { off: vec!["isolate_guest".into()], ..SiteSettings::default() }).unwrap();
    assert_eq!(board.mode(&off, ActionClass::IsolateGuest), ClassMode::Off);

    // The decision still needs everything it needed: no models, no action.
    let case = CaseFacts {
        case_id: "case-1".into(),
        severity: Some(Severity::Critical),
        machine: TARGET.into(),
        protected: Fact::No,
        eligible: Fact::Yes,
        threat_ongoing: Fact::Yes,
        reopened_before: Fact::No,
        contained: Fact::No,
        active_lease: None,
        evidence_digest: spud_proto::digest::sha256_hex(b"evidence"),
    };
    let proposal = Proposal::IsolateGuest { target: TARGET.into(), seconds: 1800 };
    let mut live = ClassBoard::start();
    live.set(ActionClass::IsolateGuest, ClassMode::Live);
    let input = |policy: &Policy, board: &ClassBoard| -> Decision {
        decide::decide(&Input {
            now: NOW,
            case: &case,
            proposal: &proposal,
            verdicts: &[],
            evidence: &Evidence::default(),
            addresses: &SiteAddresses::default(),
            board,
            policy,
            counts: &CapCounts::default(),
            asked_at: None,
            owner: OwnerAnswer::None,
        })
    };
    assert!(!matches!(input(&policy, &live), Decision::ActNow(_)));
    assert_eq!(
        input(&off, &live),
        Decision::NoAction { class: Some(ActionClass::IsolateGuest), reason: Reason::ClassOff }
    );
    // And something never automatic stays a card whatever preflight said.
    let never = decide::decide(&Input {
        now: NOW,
        case: &case,
        proposal: &Proposal::NeverAutomatic(NeverAutomatic::Sever),
        verdicts: &[],
        evidence: &Evidence::default(),
        addresses: &SiteAddresses::default(),
        board: &live,
        policy: &policy,
        counts: &CapCounts::default(),
        asked_at: None,
        owner: OwnerAnswer::None,
    });
    assert!(matches!(never, Decision::Card(_)));
}
