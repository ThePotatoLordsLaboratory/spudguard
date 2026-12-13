//! Tests of the pre-action readiness gate.

use super::*;
use crate::auto::Fact;
use crate::deadline::UnqualifiedClock;
use crate::preflight::tests::{ACTING, NEVER, NOT_VERIFIED, NOW, clear, dependent, ev};
use crate::preflight::{Dependent, InventoryState, MAX_DEPENDENTS, MAX_ID_LEN, Observation, Safeguard, ServiceRole};
use spud_proto::types::{EventId, Protection};
use std::collections::BTreeSet;

type Set = fn(&mut PreflightRequest, Observation);

fn reading(wall_ms: i64) -> ClockReading {
    ClockReading::Trusted(TimePoint { wall_ms, boot_ms: 1, boot_id: "boot-a".into() })
}

pub(super) fn at(secs: i64) -> ClockReading {
    reading(secs * 1000)
}

/// Made a minute ago, good for another nine.
pub(super) fn proposal() -> ProposalRef {
    ProposalRef {
        case_id: CaseId::from_event(&EventId::parse(&format!("evt-{}", "a".repeat(64))).unwrap()),
        digest: spud_proto::digest::sha256_hex(b"proposal"),
        created_at_secs: NOW - 60,
        not_after_secs: Some(NOW + 540),
    }
}

/// Every dependency verified, on a guest the fixture protected list does not name.
pub(super) fn ready(class: ActionClass) -> PreflightRequest {
    let mut r = clear(class);
    r.target.name = "fixture-guest".into();
    r
}

fn gate(d: &Denylist) -> ActionReadinessGate<'_> {
    ActionReadinessGate::new(ReadinessPolicy::compiled(), d).unwrap()
}

pub(super) fn run_at(p: &ProposalRef, req: &PreflightRequest, clock: &ClockReading) -> ReadinessReport {
    let d = Denylist::compiled();
    let r = gate(&d).evaluate(p, req, clock).unwrap();
    assert_invariants(&r);
    r
}

pub(super) fn run(p: &ProposalRef, req: &PreflightRequest) -> ReadinessReport {
    run_at(p, req, &at(NOW))
}

fn has(r: &ReadinessReport, problem: &str) -> bool {
    r.blockers().iter().any(|b| b.problem == problem)
}

fn json(r: &ReadinessReport) -> Value {
    spud_proto::strict_json(&r.canonical_bytes().unwrap(), &spud_proto::strict::Limits::MANIFEST).unwrap()
}

/// What is true of every report, whatever the input.
fn assert_invariants(r: &ReadinessReport) {
    assert!(r.requires_owner_signature());
    let allow = r.verdict() == ReadinessVerdict::AllowForApproval;
    assert_eq!(allow, r.blockers().is_empty() && r.omitted_blockers() == 0);
    assert_eq!(allow, r.valid_before_secs().is_some());
    assert_eq!(r.verdict() == ReadinessVerdict::Refuse, r.blockers().iter().any(|b| b.effect == "refuse"));
    assert!(r.blockers().len() <= MAX_BLOCKERS);
    let v = json(r);
    for (key, want) in [
        ("read_only", true),
        ("execution_available", false),
        ("grants_authority", false),
        ("requires_owner_signature", true),
    ] {
        assert_eq!(v.get(key), Some(&Value::from(want)), "{key}");
    }
    assert_eq!(v.get("verdict"), Some(&Value::from(r.verdict().code())));
    assert!(v.get("remaining_gates").unwrap().as_array().unwrap().contains(&Value::from("owner_signature")));
    for b in r.blockers() {
        for code in [b.domain, b.check, b.problem, b.effect] {
            assert!(Rejected::is_valid_code(code), "{code}");
        }
    }
}

// ---- Allow ----

#[test]
fn every_verified_dependency_allows_asking_the_owner_and_nothing_more() {
    for class in ACTING {
        let r = run(&proposal(), &ready(class));
        assert_eq!(r.verdict(), ReadinessVerdict::AllowForApproval, "{class:?}: {:?}", r.blockers());
        assert!(r.requires_owner_signature());
        assert!(r.recovery_obligations().iter().filter(|o| o.phase == "before_action").all(|o| o.state == "verified"));
        // What happens afterwards is owed even when everything before is verified.
        let owed: Vec<_> =
            r.recovery_obligations().iter().filter(|o| o.phase == "after_action").map(|o| o.obligation).collect();
        if class == ActionClass::CollectEvidence {
            assert!(owed.is_empty());
        } else {
            assert_eq!(owed, AFTER_ACTION_OBLIGATIONS);
            assert!(owed.contains(&"credential_rotation"));
        }
    }
}

#[test]
fn the_report_is_deterministic_canonical_and_names_no_target() {
    let a = run(&proposal(), &ready(ActionClass::IsolateGuest)).canonical_bytes().unwrap();
    let b = run(&proposal(), &ready(ActionClass::IsolateGuest)).canonical_bytes().unwrap();
    assert_eq!(a, b);
    assert!(!String::from_utf8(a).unwrap().contains("fixture-guest"));
    let v = json(&run(&proposal(), &ready(ActionClass::IsolateGuest)));
    assert_eq!(v.get("schema"), Some(&Value::from(READINESS_SCHEMA)));
    assert_eq!(v.get("action"), Some(&Value::from("isolate_guest")));
    assert_eq!(v.get("proposal_digest"), Some(&Value::from(proposal().digest.as_str())));
    let target = spud_proto::digest::digest_value(&Value::from("fixture-guest"));
    assert_eq!(v.get("target_digest"), Some(&Value::from(target.as_str())));
}

#[test]
fn an_allow_lapses_with_its_least_fresh_receipt_or_the_deadline() {
    // Telemetry observed ten seconds ago, good for 300: the first to lapse.
    let r = run(&proposal(), &ready(ActionClass::IsolateGuest));
    assert_eq!(r.valid_before_secs(), Some(NOW - 10 + 300 + 1));
    assert!(!r.is_current(NOW - 1) && r.is_current(NOW));
    assert!(r.is_current(NOW + 290) && !r.is_current(NOW + 291));
    // The gate itself agrees at that second.
    let req = ready(ActionClass::IsolateGuest);
    assert_eq!(run_at(&proposal(), &req, &at(NOW + 290)).verdict(), ReadinessVerdict::AllowForApproval);
    assert_ne!(run_at(&proposal(), &req, &at(NOW + 291)).verdict(), ReadinessVerdict::AllowForApproval);
    // A nearer deadline lapses first.
    let mut p = proposal();
    p.not_after_secs = Some(NOW + 5);
    let r = run(&p, &req);
    assert_eq!(r.valid_before_secs(), Some(NOW + 5));
    assert!(r.is_current(NOW + 4) && !r.is_current(NOW + 5));
    // So does the oldest age the policy accepts.
    let d = Denylist::compiled();
    let strict = ReadinessPolicy { max_proposal_age_secs: 100, ..ReadinessPolicy::compiled() };
    let r = ActionReadinessGate::new(strict, &d).unwrap().evaluate(&proposal(), &req, &at(NOW)).unwrap();
    assert_eq!(r.valid_before_secs(), Some(NOW + 41));
    // Nothing but an allow is ever current.
    let mut held = ready(ActionClass::IsolateGuest);
    held.telemetry.manager = Observation::unknown();
    assert!(!run(&proposal(), &held).is_current(NOW));
}

// ---- Dependencies: fail closed ----

#[test]
fn an_unknown_or_missing_dependency_holds_and_is_named() {
    let sites: [(&str, Set); 9] = [
        ("console_health", |r, o| r.management.console.health = o),
        ("console_independence", |r, o| r.management.console.independence = o),
        ("break_glass_health", |r, o| r.management.break_glass.health = o),
        ("manager_telemetry", |r, o| r.telemetry.manager = o),
        ("sensor_telemetry", |r, o| r.telemetry.sensor = o),
        ("rollback", |r, o| r.recovery.rollback.observation = o),
        ("lease_expiry", |r, o| r.recovery.lease_expiry.observation = o),
        ("qualification", |r, o| r.recovery.qualification = o),
        ("co_residency", |r, o| r.protected.co_residency.observation = o),
    ];
    for (check, set) in sites {
        for status in NOT_VERIFIED {
            let mut req = ready(ActionClass::IsolateGuest);
            set(&mut req, Observation { status, evidence: None });
            let r = run(&proposal(), &req);
            assert_eq!(r.verdict(), ReadinessVerdict::Hold, "{check} {status:?}");
            assert_eq!(r.blockers().len(), 1);
            let b = &r.blockers()[0];
            assert_eq!((b.check, b.problem, b.effect), (check, status.code(), "hold"));
        }
    }
    let mut req = ready(ActionClass::IsolateGuest);
    req.protected.inventory.state = InventoryState::Unknown;
    let r = run(&proposal(), &req);
    assert_eq!((r.verdict(), r.blockers()[0].check), (ReadinessVerdict::Hold, "dependency_inventory"));
}

#[test]
fn an_unverified_recovery_obligation_is_shown_as_unverified() {
    let sites: [(&str, Set); 3] = [
        ("rollback", |r, o| r.recovery.rollback.observation = o),
        ("lease_expiry", |r, o| r.recovery.lease_expiry.observation = o),
        ("qualification", |r, o| r.recovery.qualification = o),
    ];
    // Neither an absent receipt nor one attached to a bad reading counts.
    let degraded = Observation { status: preflight::Status::Degraded, evidence: Some(ev("reading", NOW - 5)) };
    for (check, set) in sites {
        for reading in [Observation::unknown(), degraded.clone()] {
            let mut req = ready(ActionClass::RestrictGuest);
            set(&mut req, reading);
            for o in run(&proposal(), &req).recovery_obligations().iter().filter(|o| o.phase == "before_action") {
                assert_eq!(o.state, if o.obligation == check { "unverified" } else { "verified" }, "{check}");
            }
        }
    }
}

#[test]
fn the_listed_obligations_are_exactly_the_recovery_checks_preflight_makes() {
    for class in ACTING {
        let r = preflight::evaluate(&ready(class), &PreflightPolicy::compiled(), NOW).unwrap();
        let made: BTreeSet<_> =
            r.evidence.iter().map(|c| c.check).filter(|c| c.domain() == preflight::Domain::Recovery).collect();
        assert_eq!(recovery_checks(RequestedAction::Class(class)).iter().copied().collect::<BTreeSet<_>>(), made);
    }
}

// ---- Conflicts refuse ----

#[test]
fn a_blast_radius_conflict_refuses() {
    type Conflict = fn(&mut PreflightRequest);
    let conflicts: [(&str, Conflict); 7] = [
        ("protected_target", |r| r.protected.target_protected = Fact::Yes),
        ("critical_dependent", |r| {
            r.protected.inventory.dependents.push(dependent("dns-1", ServiceRole::Dns, Protection::DailyUse));
        }),
        ("protected_dependent", |r| {
            r.protected.inventory.dependents.push(dependent("app-9", ServiceRole::Ordinary, Protection::Protected));
        }),
        ("coupled_protected_coresident", |r| r.protected.co_residency.coupled_to_protected_coresident = Fact::Yes),
        ("coupled_host_service", |r| r.protected.co_residency.coupled_to_host_service = Fact::Yes),
        ("shares_fate", |r| r.management.console.shares_fate_with_target = Fact::Yes),
        ("safeguard_absent", |r| {
            r.recovery.rollback = Safeguard { present: Fact::No, observation: Observation::unknown() };
        }),
    ];
    for (problem, set) in conflicts {
        let mut req = ready(ActionClass::IsolateGuest);
        set(&mut req);
        let r = run(&proposal(), &req);
        assert_eq!(r.verdict(), ReadinessVerdict::Refuse, "{problem}");
        assert!(has(&r, problem), "{problem}: {:?}", r.blockers());
    }
}

#[test]
fn the_protected_list_overrides_what_the_caller_says() {
    let mut req = ready(ActionClass::RestrictGuest);
    req.target.name = "critical_service".into();
    assert_eq!(req.protected.target_protected, Fact::No);
    let r = run(&proposal(), &req);
    assert_eq!(r.verdict(), ReadinessVerdict::Refuse);
    assert!(r.blockers().iter().any(|b| b.check == "denylist_target"));
    // An unavailable list refuses everything, and evaluating changes nothing about it.
    let none = Denylist::default();
    let before = none.digest();
    let r = gate(&none).evaluate(&proposal(), &ready(ActionClass::RestrictGuest), &at(NOW)).unwrap();
    assert_eq!(r.verdict(), ReadinessVerdict::Refuse);
    assert_eq!(none.digest(), before);
}

#[test]
fn what_is_never_automatic_is_never_ready() {
    for never in NEVER {
        let mut req = ready(ActionClass::IsolateGuest);
        req.action = RequestedAction::Never(never);
        let r = run(&proposal(), &req);
        assert_eq!(r.verdict(), ReadinessVerdict::Refuse, "{never:?}");
        assert!(has(&r, "never_automatic"));
    }
    let r = run(&proposal(), &ready(ActionClass::ExactUndoFix));
    assert_eq!(r.verdict(), ReadinessVerdict::Refuse);
    assert!(has(&r, "shadow_only"));
}

#[test]
fn refusals_are_listed_before_holds() {
    let mut req = ready(ActionClass::IsolateGuest);
    req.management.console.health = Observation::unknown();
    req.protected.target_protected = Fact::Yes;
    let r = run(&proposal(), &req);
    assert_eq!(r.blockers().iter().map(|b| b.effect).collect::<Vec<_>>(), ["refuse", "hold"]);
}

// ---- Deadline and freshness ----

#[test]
fn an_expired_proposal_refuses_at_the_exact_second() {
    let req = ready(ActionClass::IsolateGuest);
    let mut p = proposal();
    for (end, expired) in [(NOW + 1, false), (NOW, true), (NOW - 1, true)] {
        p.not_after_secs = Some(end);
        let r = run(&p, &req);
        assert_eq!(has(&r, "deadline_expired"), expired, "{end}");
        assert_eq!(r.verdict() == ReadinessVerdict::Refuse, expired);
    }
    // Part of a second does not buy time.
    p.not_after_secs = Some(NOW + 1);
    assert_eq!(run_at(&p, &req, &reading(NOW * 1000 + 999)).verdict(), ReadinessVerdict::AllowForApproval);
    assert_eq!(run_at(&p, &req, &reading((NOW + 1) * 1000)).verdict(), ReadinessVerdict::Refuse);
}

#[test]
fn an_expired_proposal_refuses_even_when_a_dependency_also_holds() {
    let mut req = ready(ActionClass::IsolateGuest);
    req.telemetry.manager = Observation::unknown();
    let mut p = proposal();
    p.not_after_secs = Some(NOW);
    let r = run(&p, &req);
    assert_eq!(r.verdict(), ReadinessVerdict::Refuse);
    assert!(has(&r, "deadline_expired") && has(&r, "unknown"));
}

#[test]
fn an_unbounded_or_impossible_deadline_refuses() {
    let req = ready(ActionClass::IsolateGuest);
    let created = NOW - 60;
    for (end, problem) in [
        (None, "deadline_missing"),
        (Some(created), "deadline_invalid"),
        (Some(created - 1), "deadline_invalid"),
        (Some(created + MAX_PROPOSAL_AGE_SECS + 1), "deadline_too_far"),
        (Some(i64::MAX), "deadline_too_far"),
    ] {
        let mut p = proposal();
        p.not_after_secs = end;
        let r = run(&p, &req);
        assert_eq!(r.verdict(), ReadinessVerdict::Refuse, "{problem}");
        assert!(has(&r, problem), "{end:?}: {:?}", r.blockers());
    }
    let mut p = proposal();
    p.not_after_secs = Some(created + MAX_PROPOSAL_AGE_SECS);
    assert_eq!(run(&p, &req).verdict(), ReadinessVerdict::AllowForApproval);
}

#[test]
fn a_stale_or_future_proposal_refuses() {
    let req = ready(ActionClass::IsolateGuest);
    let d = Denylist::compiled();
    let strict = ReadinessPolicy { max_proposal_age_secs: 60, ..ReadinessPolicy::compiled() };
    for (created, stale) in [(NOW - 60, false), (NOW - 61, true)] {
        let mut p = proposal();
        p.created_at_secs = created;
        let r = ActionReadinessGate::new(strict, &d).unwrap().evaluate(&p, &req, &at(NOW)).unwrap();
        assert_eq!(has(&r, "proposal_stale"), stale);
        assert_eq!(r.verdict() == ReadinessVerdict::Refuse, stale);
    }
    for (created, future) in [(NOW, false), (NOW + 1, true)] {
        let mut p = proposal();
        p.created_at_secs = created;
        let r = run(&p, &req);
        assert_eq!(has(&r, "proposal_from_future"), future);
        assert_eq!(r.verdict() == ReadinessVerdict::Refuse, future);
    }
}

// ---- The clock ----

#[test]
fn an_unknown_or_malformed_clock_refuses() {
    let req = ready(ActionClass::IsolateGuest);
    let point = |wall_ms, boot_ms, boot_id: String| ClockReading::Trusted(TimePoint { wall_ms, boot_ms, boot_id });
    for (clock, problem) in [
        (ClockReading::Unknown, "clock_unknown"),
        (ClockReading::from_clock(&UnqualifiedClock), "clock_unknown"),
        (reading(0), "clock_invalid"),
        (reading(-1), "clock_invalid"),
        (point(NOW * 1000, -1, "boot-a".into()), "clock_invalid"),
        (point(NOW * 1000, 1, String::new()), "clock_invalid"),
        (point(NOW * 1000, 1, "b".repeat(65)), "clock_invalid"),
    ] {
        let r = run_at(&proposal(), &req, &clock);
        assert_eq!(r.verdict(), ReadinessVerdict::Refuse, "{clock:?}");
        assert_eq!(r.blockers().iter().map(|b| b.problem).collect::<Vec<_>>(), [problem]);
        assert_eq!(json(&r).get("dependencies_evaluated"), Some(&Value::from(false)));
        assert_eq!(json(&r).get("evaluated_at_secs"), Some(&Value::Null));
        // Nothing was checked, so nothing is reported as verified.
        assert!(r.recovery_obligations().iter().all(|o| o.state != "verified"));
    }
    assert_eq!(
        ClockReading::from_clock(&crate::deadline::FixedClock(NOW)),
        ClockReading::Trusted(TimePoint { wall_ms: NOW * 1000, boot_ms: NOW * 1000, boot_id: "fixture-boot".into() })
    );
}

#[test]
fn an_unqualified_time_source_refuses_because_no_deadline_holds() {
    let mut unmeasured = ready(ActionClass::IsolateGuest);
    unmeasured.telemetry.clock_offset_secs = None;
    let mut skewed = ready(ActionClass::IsolateGuest);
    skewed.telemetry.clock_offset_secs = Some(-6);
    let mut unsynced = ready(ActionClass::IsolateGuest);
    unsynced.telemetry.time_sync = Observation::unknown();
    for (req, hold) in [(unmeasured, "clock_offset"), (skewed, "clock_offset"), (unsynced, "time_sync")] {
        let r = run(&proposal(), &req);
        assert_eq!(r.verdict(), ReadinessVerdict::Refuse, "{hold}");
        assert!(has(&r, "clock_not_qualified"));
        // The reading to repair is still named.
        assert!(r.blockers().iter().any(|b| b.check == hold && b.effect == "hold"));
    }
}

// ---- Errors, policy and bounds ----

#[test]
fn malformed_input_is_an_error_not_a_verdict() {
    let d = Denylist::compiled();
    let code = |p: &ProposalRef, req: &PreflightRequest, clock: &ClockReading| {
        gate(&d).evaluate(p, req, clock).unwrap_err().code()
    };
    let req = ready(ActionClass::IsolateGuest);
    let mut p = proposal();
    p.digest = Sha256Hex::zero();
    assert_eq!(code(&p, &req, &at(NOW)), "readiness_proposal_digest_invalid");
    for created in [0, -1, i64::MIN] {
        let mut p = proposal();
        p.created_at_secs = created;
        assert_eq!(code(&p, &req, &at(NOW)), "readiness_proposal_time_invalid");
    }
    // The request's bounds hold with and without a clock.
    let mut req = ready(ActionClass::IsolateGuest);
    req.target.name = "x".repeat(MAX_ID_LEN + 1);
    for clock in [at(NOW), ClockReading::Unknown] {
        assert_eq!(code(&proposal(), &req, &clock), "preflight_target_invalid");
    }
    let mut req = ready(ActionClass::IsolateGuest);
    req.telemetry.manager = Observation::verified(ev("bad id", NOW));
    assert_eq!(code(&proposal(), &req, &at(NOW)), "preflight_evidence_id_invalid");
    let mut req = ready(ActionClass::IsolateGuest);
    req.protected.inventory.dependents =
        vec![dependent("app", ServiceRole::Ordinary, Protection::DailyUse); MAX_DEPENDENTS + 1];
    assert_eq!(code(&proposal(), &req, &at(NOW)), "preflight_too_many_dependents");
}

#[test]
fn a_site_may_only_tighten_the_policy() {
    let d = Denylist::compiled();
    let c = ReadinessPolicy::compiled();
    assert_eq!(ReadinessPolicy::default(), c);
    let looser = PreflightPolicy { telemetry_ttl_secs: 301, ..PreflightPolicy::compiled() };
    for (policy, code) in [
        (ReadinessPolicy { max_proposal_age_secs: 0, ..c }, "readiness_policy_invalid"),
        (
            ReadinessPolicy { max_proposal_age_secs: MAX_PROPOSAL_AGE_SECS + 1, ..c },
            "readiness_policy_looser_than_compiled",
        ),
        (ReadinessPolicy { preflight: looser, ..c }, "preflight_policy_looser_than_compiled"),
    ] {
        assert_eq!(ActionReadinessGate::new(policy, &d).unwrap_err().code(), code);
    }
}

#[test]
fn the_largest_report_stays_in_bounds_and_says_what_it_left_out() {
    let mut req = ready(ActionClass::IsolateGuest);
    req.protected.inventory.dependents = (0..MAX_DEPENDENTS)
        .map(|n| Dependent {
            name: format!("{n:0>width$}", width = MAX_ID_LEN),
            ..dependent("x", ServiceRole::Hypervisor, Protection::Protected)
        })
        .collect();
    req.management.console.health = Observation::unknown();
    let r = run(&proposal(), &req);
    assert_eq!(r.verdict(), ReadinessVerdict::Refuse);
    assert_eq!(r.blockers().len(), MAX_BLOCKERS);
    // Two findings for each dependent, and the console.
    assert_eq!(r.omitted_blockers() as usize, 2 * MAX_DEPENDENTS + 1 - MAX_BLOCKERS);
    // A cut list keeps the refusals.
    assert!(r.blockers().iter().all(Blocker::refuses));
    assert!(r.canonical_bytes().unwrap().len() <= MAX_READINESS_BYTES);
}

proptest::proptest! {
    /// No input turns an existing refusal or hold into something weaker.
    #[test]
    fn the_gate_only_ever_narrows_preflight(
        wall in -5_000_i64..5_000, end in -5_000_i64..30_000, created in -30_000_i64..5_000,
        console in 0_usize..7, protected in 0_usize..3,
    ) {
        let mut req = ready(ActionClass::IsolateGuest);
        if let Some(status) = NOT_VERIFIED.get(console) {
            req.management.console.health = Observation { status: *status, evidence: None };
        }
        req.protected.target_protected = [Fact::No, Fact::Yes, Fact::NotSupplied][protected];
        let mut p = proposal();
        p.created_at_secs = NOW + created;
        p.not_after_secs = Some(NOW + end);
        let d = Denylist::compiled();
        let now = NOW + wall;
        let r = run_at(&p, &req, &at(now));
        let base = preflight::evaluate_with_denylist(&req, &PreflightPolicy::compiled(), &d, now).unwrap();
        let floor = match base.verdict {
            preflight::PreflightVerdict::Clear => ReadinessVerdict::AllowForApproval,
            preflight::PreflightVerdict::Hold => ReadinessVerdict::Hold,
            preflight::PreflightVerdict::Refuse => ReadinessVerdict::Refuse,
        };
        proptest::prop_assert!(r.verdict() >= floor);
        if r.verdict() == ReadinessVerdict::AllowForApproval {
            proptest::prop_assert!(now >= p.created_at_secs && now < NOW + end);
            proptest::prop_assert!(r.is_current(now));
        }
    }
}
