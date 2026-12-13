//! Tests of the decision, the wait and the standing authorisation.

use super::address::SiteAddresses;
use super::decide::*;
use super::policy::{ClassBoard, ClassMode, Policy};
use super::wait::{self, Request, Step, WaitState};
use super::{ActionClass, Fact, FixVerb, NeverAutomatic};
use proptest::prelude::*;
use spud_proto::Sha256Hex;
use spud_proto::types::Severity;
use std::net::Ipv4Addr;

const NOW: i64 = 1_800_000_000;
const MACHINE: &str = "guest-a.example.test";

fn outside() -> Ipv4Addr {
    Ipv4Addr::new(203, 0, 113, 7)
}

fn digest() -> Sha256Hex {
    spud_proto::digest::sha256_hex(b"evidence")
}

fn case() -> CaseFacts {
    CaseFacts {
        case_id: "case-1".into(),
        severity: Some(Severity::Critical),
        machine: MACHINE.into(),
        protected: Fact::No,
        eligible: Fact::Yes,
        threat_ongoing: Fact::Yes,
        reopened_before: Fact::No,
        contained: Fact::No,
        active_lease: Some("lease-1".into()),
        evidence_digest: digest(),
    }
}

fn verdict(model: &str, role: ModelRole, class: ActionClass) -> Verdict {
    Verdict {
        model: model.into(),
        version: "1".into(),
        role,
        says: Says::Act,
        confidence: Confidence::High,
        proposes: Some(class),
        seen_digest: digest(),
    }
}

fn two_models(class: ActionClass) -> Vec<Verdict> {
    vec![verdict("model-large", ModelRole::Large, class), verdict("model-decision", ModelRole::Decision, class)]
}

fn host_evidence() -> Evidence {
    Evidence {
        items: vec![EvidenceItem {
            kind: SourceKind::HostRecord,
            machine: Some(MACHINE.into()),
            authenticated: Fact::Yes,
            source: "login".into(),
            names_address: Some(outside()),
        }],
        failures: Some(AddressFailures {
            address: outside(),
            failures: 38,
            distinct_accounts: 3,
            first_at: NOW - 360,
            last_at: NOW - 5,
        }),
    }
}

fn counts() -> CapCounts {
    CapCounts {
        active_on_target: Some(0),
        today_on_target: Some(0),
        today_lab: Some(0),
        leases: Some(LeaseCounts {
            leased_lab: 0,
            contained_on_node: 0,
            target_incidents_today: 0,
            target_lease_secs_today: 0,
        }),
    }
}

fn live_board() -> ClassBoard {
    let mut b = ClassBoard::start();
    for c in ActionClass::ALL {
        b.set(c, ClassMode::Live);
    }
    b
}

fn proposal(class: ActionClass) -> Proposal {
    match class {
        ActionClass::BlockAddress => Proposal::BlockAddress { machine: MACHINE.into(), address: outside() },
        ActionClass::RestrictGuest => Proposal::RestrictGuest { target: MACHINE.into(), seconds: 1800 },
        ActionClass::IsolateGuest => Proposal::IsolateGuest { target: MACHINE.into(), seconds: 1800 },
        ActionClass::CollectEvidence => Proposal::CollectEvidence {
            target: MACHINE.into(),
            probe: "process_list".into(),
            lease_id: "lease-1".into(),
        },
        ActionClass::ExactUndoFix => {
            Proposal::ExactUndoFix { target: MACHINE.into(), verb: FixVerb::StopService, undo_tested: Fact::Yes }
        }
    }
}

/// Everything owned, so a test can change one part and borrow the rest.
#[derive(Clone, Debug)]
struct World {
    now: i64,
    case: CaseFacts,
    proposal: Proposal,
    verdicts: Vec<Verdict>,
    evidence: Evidence,
    addresses: SiteAddresses,
    board: ClassBoard,
    policy: Policy,
    counts: CapCounts,
    asked_at: Option<i64>,
    owner: OwnerAnswer,
}

impl World {
    /// A world in which `class` acts now (live board, after its wait).
    fn acting(class: ActionClass) -> Self {
        let wait = class.rules().wait_secs;
        World {
            now: NOW,
            case: case(),
            proposal: proposal(class),
            verdicts: if class.rules().agreeing_models > 0 { two_models(class) } else { Vec::new() },
            evidence: host_evidence(),
            addresses: SiteAddresses::empty_supplied(),
            board: live_board(),
            policy: Policy::compiled(),
            counts: counts(),
            asked_at: if wait > 0 { Some(NOW - wait) } else { None },
            owner: OwnerAnswer::None,
        }
    }
    fn decide(&self) -> Decision {
        decide(&Input {
            now: self.now,
            case: &self.case,
            proposal: &self.proposal,
            verdicts: &self.verdicts,
            evidence: &self.evidence,
            addresses: &self.addresses,
            board: &self.board,
            policy: &self.policy,
            counts: &self.counts,
            asked_at: self.asked_at,
            owner: self.owner,
        })
    }
}

fn card_reasons(d: &Decision) -> Vec<Reason> {
    match d {
        Decision::Card(c) => c.reasons.clone(),
        other => panic!("expected a card, got {other:?}"),
    }
}

const ACTING: [ActionClass; 4] =
    [ActionClass::BlockAddress, ActionClass::RestrictGuest, ActionClass::IsolateGuest, ActionClass::CollectEvidence];

#[test]
fn each_live_class_acts_with_its_exact_limits() {
    for class in ACTING {
        let d = World::acting(class).decide();
        let Decision::ActNow(plan) = &d else { panic!("{class:?}: {d:?}") };
        assert_eq!(plan.class(), class);
        assert_eq!(plan.mode(), ClassMode::Live);
        match (class, plan.action()) {
            (ActionClass::BlockAddress, LiveAction::BlockAddress { machine, address, seconds }) => {
                assert_eq!((machine.as_str(), *address, *seconds), (MACHINE, outside(), 900));
                assert_eq!(plan.limits().ends_at, NOW + 900);
                assert!(plan.record().grounds.contains(&"acts_without_waiting"));
            }
            (ActionClass::RestrictGuest, LiveAction::GuestLease { level: LeaseLevel::Restrict, seconds: 1800, .. })
            | (ActionClass::IsolateGuest, LiveAction::GuestLease { level: LeaseLevel::Isolate, seconds: 1800, .. }) => {
                assert!(plan.record().grounds.contains(&"owner_silent_after_wait"));
            }
            (ActionClass::CollectEvidence, LiveAction::CollectEvidence { .. }) => {}
            (c, a) => panic!("{c:?} produced {a:?}"),
        }
    }
}

#[test]
fn the_fix_class_never_acts_even_when_stored_live() {
    let w = World::acting(ActionClass::ExactUndoFix);
    match w.decide() {
        Decision::WouldAct(plan) => {
            assert_eq!(plan.mode(), ClassMode::Shadow);
            assert!(matches!(plan.action(), ShadowAction::Fix { verb: FixVerb::StopService, .. }));
        }
        other => panic!("{other:?}"),
    }
    let mut w = w;
    w.proposal = Proposal::ExactUndoFix { target: MACHINE.into(), verb: FixVerb::RemoveKey, undo_tested: Fact::No };
    assert!(card_reasons(&w.decide()).contains(&Reason::Never(NeverAutomatic::NoTestedUndo)));
    w.proposal =
        Proposal::ExactUndoFix { target: MACHINE.into(), verb: FixVerb::LockAccount, undo_tested: Fact::NotSupplied };
    assert!(card_reasons(&w.decide()).contains(&Reason::UndoNotTested));
}

#[test]
fn shadow_records_would_act_and_never_acts() {
    for class in ActionClass::ALL {
        let mut w = World::acting(class);
        w.board = ClassBoard::start();
        if class == ActionClass::CollectEvidence {
            w.board.set(class, ClassMode::Shadow);
        }
        match w.decide() {
            Decision::WouldAct(plan) => {
                assert_eq!(plan.class(), class);
                assert_eq!(plan.mode(), ClassMode::Shadow);
                assert_eq!(plan.record().case_id, "case-1");
                assert_eq!(plan.record().evidence_digest, digest());
            }
            other => panic!("{class:?}: {other:?}"),
        }
    }
}

#[test]
fn never_automatic_proposals_are_cards() {
    for n in [
        NeverAutomatic::Hold,
        NeverAutomatic::Sever,
        NeverAutomatic::ProtectedMachine,
        NeverAutomatic::NoTestedUndo,
        NeverAutomatic::ListChange,
        NeverAutomatic::Extend,
        NeverAutomatic::Other,
    ] {
        let mut w = World::acting(ActionClass::BlockAddress);
        w.proposal = Proposal::NeverAutomatic(n);
        assert_eq!(card_reasons(&w.decide()), vec![Reason::Never(n)]);
        assert!(!n.plain().is_empty());
    }
}

#[test]
fn protected_or_unknown_protection_never_acts() {
    for class in ActionClass::ALL {
        for f in [Fact::Yes, Fact::NotSupplied] {
            let mut w = World::acting(class);
            w.case.protected = f;
            let r = card_reasons(&w.decide());
            let want = if f == Fact::Yes {
                Reason::Never(NeverAutomatic::ProtectedMachine)
            } else {
                Reason::ProtectedNotKnown
            };
            assert!(r.contains(&want), "{class:?} {f:?} {r:?}");
        }
    }
}

#[test]
fn owner_deny_always_wins_and_approve_ends_the_wait() {
    for class in ActionClass::ALL {
        let mut w = World::acting(class);
        w.owner = OwnerAnswer::Deny;
        assert_eq!(w.decide(), Decision::NoAction { class: Some(class), reason: Reason::OwnerDenied });
        // Even with a broken case, deny is still a plain "no action".
        w.case.protected = Fact::Yes;
        assert!(matches!(w.decide(), Decision::NoAction { reason: Reason::OwnerDenied, .. }));
    }
    for class in [ActionClass::RestrictGuest, ActionClass::IsolateGuest] {
        let mut w = World::acting(class);
        w.asked_at = Some(NOW - 30);
        assert!(matches!(w.decide(), Decision::AskOwner { until, .. } if until == NOW - 30 + class.rules().wait_secs));
        w.owner = OwnerAnswer::Approve;
        let Decision::ActNow(plan) = w.decide() else { panic!() };
        assert!(plan.record().grounds.contains(&"owner_approved"));
        // Approve shortens the wait but every other condition still applies.
        w.verdicts.pop();
        assert!(card_reasons(&w.decide()).contains(&Reason::TooFewModels));
    }
}

#[test]
fn the_waits_are_the_compiled_ones() {
    for (class, wait) in [
        (ActionClass::BlockAddress, 0),
        (ActionClass::RestrictGuest, 600),
        (ActionClass::IsolateGuest, 900),
        (ActionClass::CollectEvidence, 0),
    ] {
        let mut w = World::acting(class);
        w.asked_at = None;
        let d = w.decide();
        if wait == 0 {
            assert!(matches!(d, Decision::ActNow(_)), "{class:?}");
        } else {
            let Decision::AskOwner { until, plan } = d else { panic!("{class:?}") };
            assert_eq!(until, NOW + wait);
            assert_eq!(plan.limits().wait_secs, wait);
            // One second before the end: still waiting. At the end: acts.
            w.asked_at = Some(NOW - wait + 1);
            assert!(matches!(w.decide(), Decision::AskOwner { .. }));
            w.asked_at = Some(NOW - wait);
            assert!(matches!(w.decide(), Decision::ActNow(_)));
            // Picked up long after the end (manager was down): a card, not an action.
            w.asked_at = Some(NOW - wait - REQUEST_STALE_SECS - 1);
            assert_eq!(card_reasons(&w.decide()), vec![Reason::RequestTooOld]);
            // A clock behind the request: a card.
            w.asked_at = Some(NOW + 5);
            assert_eq!(card_reasons(&w.decide()), vec![Reason::ClockBeforeRequest]);
        }
    }
}

#[test]
fn block_needs_the_machines_own_authenticated_records() {
    let base = World::acting(ActionClass::BlockAddress);
    // Network-only signals never count.
    for kind in [SourceKind::Flow, SourceKind::NameLookup, SourceKind::GatewayEvents] {
        let mut w = base.clone();
        w.evidence.items = vec![EvidenceItem {
            kind,
            machine: Some(MACHINE.into()),
            authenticated: Fact::Yes,
            source: "net".into(),
            names_address: Some(outside()),
        }];
        assert!(card_reasons(&w.decide()).contains(&Reason::EvidenceNetworkOnly), "{kind:?}");
    }
    // Not authenticated, or not known to be.
    for f in [Fact::No, Fact::NotSupplied] {
        let mut w = base.clone();
        w.evidence.items[0].authenticated = f;
        assert!(card_reasons(&w.decide()).contains(&Reason::EvidenceMissing));
    }
    // Another machine's records.
    let mut w = base.clone();
    w.evidence.items[0].machine = Some("other.example.test".into());
    assert!(card_reasons(&w.decide()).contains(&Reason::EvidenceMissing));
    // Not corroborated: too few failures, one account, too long a window.
    for (failures, accounts, span) in [(19, 3, 60), (40, 1, 60), (40, 3, BLOCK_WINDOW_SECS + 1)] {
        let mut w = base.clone();
        w.evidence.failures =
            Some(AddressFailures { address: outside(), failures, distinct_accounts: accounts, first_at: NOW - span - 5, last_at: NOW - 5 });
        assert!(card_reasons(&w.decide()).contains(&Reason::EvidenceNotCorroborated));
    }
    // Two independent sources corroborate without the counts only where the site policy
    // switched that route on.
    let mut w = base.clone();
    w.evidence.failures = Some(AddressFailures { address: outside(), failures: 3, distinct_accounts: 1, first_at: NOW - 30, last_at: NOW - 5 });
    let mut second = w.evidence.items[0].clone();
    second.source = "web".into();
    w.evidence.items.push(second);
    assert_eq!(card_reasons(&w.decide()), vec![Reason::EvidenceNotCorroborated]);
    w.policy = Policy::for_site(&super::policy::SiteSettings { block_by_independent_sources: true, ..Default::default() }).unwrap();
    assert!(matches!(w.decide(), Decision::ActNow(_)));
    // Stale or missing timing.
    let mut w = base.clone();
    w.evidence.failures = Some(AddressFailures { address: outside(), failures: 40, distinct_accounts: 3, first_at: NOW - 1300, last_at: NOW - BLOCK_FRESH_SECS - 1 });
    assert!(card_reasons(&w.decide()).contains(&Reason::EvidenceStale));
    // A model that disagrees stops it, even though none is required; an unsure one does not.
    let mut w = base.clone();
    let mut v = verdict("model-large", ModelRole::Large, ActionClass::BlockAddress);
    v.says = Says::Unsure;
    w.verdicts = vec![v.clone()];
    assert!(matches!(w.decide(), Decision::ActNow(_)));
    v.says = Says::DoNotAct;
    w.verdicts = vec![v];
    assert!(card_reasons(&w.decide()).contains(&Reason::ModelDissent));
    let mut w = base;
    let mut v = verdict("model-small", ModelRole::Small, ActionClass::BlockAddress);
    v.says = Says::DoNotAct;
    w.verdicts = vec![v];
    assert!(card_reasons(&w.decide()).contains(&Reason::ModelDissent));
}

#[test]
fn block_refuses_every_forbidden_address() {
    let mut forbidden = vec![
        Ipv4Addr::new(10, 1, 1, 1),
        Ipv4Addr::new(192, 168, 2, 1),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(169, 254, 1, 1),
        Ipv4Addr::new(100, 64, 1, 1),
        Ipv4Addr::new(224, 0, 0, 5),
        Ipv4Addr::new(255, 255, 255, 255),
    ];
    let lists: [fn(&mut SiteAddresses, Ipv4Addr); 6] = [
        |s, a| s.gateways = Some(vec![a]),
        |s, a| s.name_servers = Some(vec![a]),
        |s, a| s.time_sources = Some(vec![a]),
        |s, a| s.notification_route = Some(vec![a]),
        |s, a| s.approved_machines = Some(vec![a]),
        |s, a| s.owner_sessions = Some(vec![a]),
    ];
    for set in lists {
        let mut w = World::acting(ActionClass::BlockAddress);
        set(&mut w.addresses, outside());
        assert!(card_reasons(&w.decide()).iter().any(|r| matches!(r, Reason::Address(_))));
    }
    for addr in forbidden.drain(..) {
        let mut w = World::acting(ActionClass::BlockAddress);
        w.proposal = Proposal::BlockAddress { machine: MACHINE.into(), address: addr };
        w.evidence.items[0].names_address = Some(addr);
        if let Some(f) = w.evidence.failures.as_mut() {
            f.address = addr;
        }
        assert!(card_reasons(&w.decide()).iter().any(|r| matches!(r, Reason::Address(_))), "{addr}");
    }
    let mut w = World::acting(ActionClass::BlockAddress);
    w.addresses.owner_sessions = None;
    assert!(card_reasons(&w.decide()).contains(&Reason::Address(super::address::AddressRefusal::ListNotSupplied)));
}

#[test]
fn guest_classes_need_two_different_models_that_saw_the_current_evidence() {
    for class in [ActionClass::RestrictGuest, ActionClass::IsolateGuest] {
        let base = World::acting(class);
        // One model.
        let mut w = base.clone();
        w.verdicts.truncate(1);
        assert!(card_reasons(&w.decide()).contains(&Reason::TooFewModels));
        // The same model twice (two versions) is one model.
        let mut w = base.clone();
        let mut again = verdict("model-large", ModelRole::Decision, class);
        again.version = "2".into();
        w.verdicts = vec![verdict("model-large", ModelRole::Large, class), again];
        assert!(card_reasons(&w.decide()).contains(&Reason::TooFewModels));
        // Two large models, no decision model.
        let mut w = base.clone();
        w.verdicts = vec![verdict("a", ModelRole::Large, class), verdict("b", ModelRole::Large, class)];
        assert!(card_reasons(&w.decide()).contains(&Reason::TooFewModels));
        // A model that saw older evidence does not count.
        let mut w = base.clone();
        w.verdicts[1].seen_digest = spud_proto::digest::sha256_hex(b"older");
        assert!(card_reasons(&w.decide()).contains(&Reason::TooFewModels));
        // Small models never count.
        let mut w = base.clone();
        w.verdicts = vec![verdict("a", ModelRole::Small, class), verdict("b", ModelRole::Decision, class)];
        assert!(card_reasons(&w.decide()).contains(&Reason::TooFewModels));
        // A disagreement (harmless with high confidence) or a doubt (harmless, less sure, or
        // another class chosen) stops it.
        for (change, why) in [(0, Reason::ModelDissent), (1, Reason::ModelDoubt), (2, Reason::ModelOtherProposal)] {
            let mut w = base.clone();
            let mut third = verdict("c", ModelRole::Large, class);
            match change {
                0 => third.says = Says::DoNotAct,
                1 => (third.says, third.confidence) = (Says::DoNotAct, Confidence::Medium),
                _ => third.proposes = Some(ActionClass::BlockAddress),
            }
            w.verdicts.push(third);
            assert!(card_reasons(&w.decide()).contains(&why));
        }
        // A third model that is suspicious but less sure, or unsure, neither agrees nor stops:
        // the two that agree are enough.
        for (says, confidence) in [(Says::Act, Confidence::Medium), (Says::Unsure, Confidence::High)] {
            let mut w = base.clone();
            let mut third = verdict("c", ModelRole::Large, class);
            (third.says, third.confidence, third.proposes) = (says, confidence, None);
            w.verdicts.push(third);
            assert!(matches!(w.decide(), Decision::ActNow(_)));
        }
        // Already contained, or not known.
        for f in [Fact::Yes, Fact::NotSupplied] {
            let mut w = base.clone();
            w.case.contained = f;
            assert!(!matches!(w.decide(), Decision::ActNow(_)));
        }
        // Executor caps.
        let mut w = base.clone();
        w.counts.leases = Some(LeaseCounts { leased_lab: 2, contained_on_node: 0, target_incidents_today: 0, target_lease_secs_today: 0 });
        assert!(card_reasons(&w.decide()).contains(&Reason::ExecutorCap));
        let mut w = base.clone();
        w.counts.leases = None;
        assert!(card_reasons(&w.decide()).contains(&Reason::CapNotKnown));
        // A longer lease is shortened to the class limit; a too-short one refused.
        let mut w = base.clone();
        w.proposal = match class {
            ActionClass::RestrictGuest => Proposal::RestrictGuest { target: MACHINE.into(), seconds: 7200 },
            _ => Proposal::IsolateGuest { target: MACHINE.into(), seconds: 7200 },
        };
        let Decision::ActNow(plan) = w.decide() else { panic!() };
        assert!(matches!(plan.action(), LiveAction::GuestLease { seconds: 1800, .. }));
        w.proposal = match class {
            ActionClass::RestrictGuest => Proposal::RestrictGuest { target: MACHINE.into(), seconds: 10 },
            _ => Proposal::IsolateGuest { target: MACHINE.into(), seconds: 10 },
        };
        assert!(card_reasons(&w.decide()).contains(&Reason::SecondsTooShort));
    }
    // Isolation only for a critical case.
    for sev in [Some(Severity::High), Some(Severity::Low), None] {
        let mut w = World::acting(ActionClass::IsolateGuest);
        w.case.severity = sev;
        assert!(!matches!(w.decide(), Decision::ActNow(_)));
    }
}

#[test]
fn caps_stop_and_are_counted_as_limits() {
    for class in ACTING {
        let rules = class.rules();
        for which in 0..3 {
            let mut w = World::acting(class);
            match which {
                0 => w.counts.active_on_target = Some(rules.per_target_active),
                1 => w.counts.today_on_target = Some(rules.per_target_per_day),
                _ => w.counts.today_lab = Some(rules.lab_per_day),
            }
            let Decision::Card(c) = w.decide() else { panic!("{class:?}") };
            assert!(c.trips_class);
        }
        let mut w = World::acting(class);
        w.counts.today_lab = None;
        let Decision::Card(c) = w.decide() else { panic!() };
        assert!(c.reasons.contains(&Reason::CapNotKnown) && !c.trips_class);
    }
}

#[test]
fn missing_facts_block_every_class() {
    for class in ACTING {
        let base = World::acting(class);
        let mut cases = Vec::new();
        let mut w = base.clone();
        w.case.eligible = Fact::NotSupplied;
        cases.push(w);
        let mut w = base.clone();
        w.case.eligible = Fact::No;
        cases.push(w);
        let mut w = base.clone();
        w.case.threat_ongoing = Fact::NotSupplied;
        cases.push(w);
        let mut w = base.clone();
        w.case.reopened_before = Fact::NotSupplied;
        cases.push(w);
        let mut w = base.clone();
        w.case.reopened_before = Fact::Yes;
        cases.push(w);
        let mut w = base.clone();
        w.case.machine = "other.example.test".into();
        cases.push(w);
        let mut w = base.clone();
        w.case.case_id = "bad id".into();
        cases.push(w);
        for w in cases {
            assert!(matches!(w.decide(), Decision::Card(_)), "{class:?}");
        }
        let mut w = base.clone();
        w.case.threat_ongoing = Fact::No;
        assert_eq!(w.decide(), Decision::NoAction { class: Some(class), reason: Reason::ThreatEnded });
        let mut w = base;
        w.policy = Policy::for_site(&super::policy::SiteSettings { off: vec![class.code().into()], ..Default::default() }).unwrap();
        assert_eq!(w.decide(), Decision::NoAction { class: Some(class), reason: Reason::ClassOff });
    }
    let mut w = World::acting(ActionClass::CollectEvidence);
    w.case.active_lease = None;
    assert!(card_reasons(&w.decide()).contains(&Reason::NoActiveLease));
    w.case.active_lease = Some("lease-2".into());
    assert!(card_reasons(&w.decide()).contains(&Reason::NoActiveLease));
}

#[test]
fn every_reason_has_plain_words() {
    let all = [
        Reason::ClassOff,
        Reason::OwnerDenied,
        Reason::ThreatEnded,
        Reason::ProtectedNotKnown,
        Reason::NotEligible,
        Reason::EligibleNotKnown,
        Reason::TargetMismatch,
        Reason::InvalidIdentifier,
        Reason::ThreatNotKnown,
        Reason::ReopenedBefore,
        Reason::ReopenedNotKnown,
        Reason::AlreadyContained,
        Reason::ContainedNotKnown,
        Reason::NoActiveLease,
        Reason::NotCritical,
        Reason::SeverityNotKnown,
        Reason::EvidenceMissing,
        Reason::EvidenceNetworkOnly,
        Reason::EvidenceNotCorroborated,
        Reason::EvidenceStale,
        Reason::TooFewModels,
        Reason::ModelDissent,
        Reason::ModelDoubt,
        Reason::ModelOtherProposal,
        Reason::UndoNotTested,
        Reason::CapActive,
        Reason::CapTargetDay,
        Reason::CapLabDay,
        Reason::CapNotKnown,
        Reason::ExecutorCap,
        Reason::SecondsTooShort,
        Reason::ClockBeforeRequest,
        Reason::RequestTooOld,
        Reason::ProbeInvalid,
    ];
    let mut codes = std::collections::BTreeSet::new();
    for r in all {
        assert!(spud_proto::Rejected::is_valid_code(r.code()), "{}", r.code());
        assert!(r.plain().ends_with('.'), "{}", r.code());
        assert!(codes.insert(r.code()));
    }
}

// ---- Property tests: whatever the input, the safety rules hold. ----

fn fact() -> impl Strategy<Value = Fact> {
    prop_oneof![Just(Fact::Yes), Just(Fact::No), Just(Fact::NotSupplied)]
}

fn class_strategy() -> impl Strategy<Value = ActionClass> {
    proptest::sample::select(ActionClass::ALL.to_vec())
}

fn mode() -> impl Strategy<Value = ClassMode> {
    prop_oneof![Just(ClassMode::Off), Just(ClassMode::Shadow), Just(ClassMode::Live)]
}

fn addr() -> impl Strategy<Value = Ipv4Addr> {
    prop_oneof![
        Just(outside()),
        Just(Ipv4Addr::new(10, 0, 0, 9)),
        Just(Ipv4Addr::new(127, 0, 0, 1)),
        Just(Ipv4Addr::new(100, 64, 0, 9)),
        proptest::num::u32::ANY.prop_map(Ipv4Addr::from),
    ]
}

fn verdict_strategy() -> impl Strategy<Value = Verdict> {
    (
        proptest::sample::select(vec!["a", "b", "c"]),
        prop_oneof![Just(ModelRole::Small), Just(ModelRole::Large), Just(ModelRole::Decision)],
        prop_oneof![Just(Says::Act), Just(Says::DoNotAct), Just(Says::Unsure)],
        prop_oneof![Just(Confidence::Low), Just(Confidence::Medium), Just(Confidence::High)],
        proptest::option::of(class_strategy()),
        any::<bool>(),
    )
        .prop_map(|(m, role, says, confidence, proposes, current)| Verdict {
            model: m.into(),
            version: "1".into(),
            role,
            says,
            confidence,
            proposes,
            seen_digest: if current { digest() } else { spud_proto::digest::sha256_hex(b"old") },
        })
}

fn source_kind() -> impl Strategy<Value = SourceKind> {
    prop_oneof![
        Just(SourceKind::HostRecord),
        Just(SourceKind::Flow),
        Just(SourceKind::NameLookup),
        Just(SourceKind::GatewayEvents),
        Just(SourceKind::Other)
    ]
}

/// A world that acts, with each part replaced by a random value about one time in six, so the
/// generated inputs reach every outcome (checked by `the_property_inputs_reach_every_outcome`).
fn world() -> impl Strategy<Value = World> {
    fn sometimes<T: std::fmt::Debug + Clone + 'static>(s: impl Strategy<Value = T> + 'static) -> BoxedStrategy<Option<T>> {
        prop_oneof![5 => Just(None), 1 => s.prop_map(Some)].boxed()
    }
    let case = (
        sometimes(fact()),
        sometimes(fact()),
        sometimes(fact()),
        sometimes(fact()),
        sometimes(fact()),
        sometimes(proptest::option::of(proptest::sample::select(Severity::ALL.to_vec()))),
        sometimes(any::<bool>()),
    );
    let evidence = (
        sometimes(proptest::collection::vec(
            (source_kind(), any::<bool>(), fact(), proptest::sample::select(vec!["login", "web"])),
            0..3,
        )),
        sometimes(proptest::option::of((0u32..60, 0u32..5, 0i64..1500, 0i64..1500))),
    );
    let counts = (
        sometimes(proptest::option::of(0u32..3)),
        sometimes(proptest::option::of(0u32..3)),
        sometimes(proptest::option::of(0u32..4)),
        sometimes(proptest::option::of((0u32..3, 0u32..2, 0u32..4, 0u32..20000))),
    );
    let timing = (
        sometimes(proptest::option::of(-2000i64..200)),
        sometimes(prop_oneof![Just(OwnerAnswer::None), Just(OwnerAnswer::Approve), Just(OwnerAnswer::Deny)]),
    );
    (
        class_strategy(),
        sometimes(mode()),
        sometimes(addr()),
        sometimes(any::<bool>()),
        case,
        sometimes(proptest::collection::vec(verdict_strategy(), 0..4)),
        evidence,
        counts,
        timing,
        (sometimes(0u32..4000), sometimes(any::<bool>()), sometimes(proptest::sample::select(vec![NeverAutomatic::Hold, NeverAutomatic::Sever, NeverAutomatic::ListChange]))),
        sometimes(prop_oneof![Just(SiteAddresses::default()), Just({
            let mut s = SiteAddresses::empty_supplied();
            s.owner_sessions = Some(vec![outside()]);
            s
        })]),
        sometimes(any::<bool>()),
    )
        .prop_map(|(class, m, address, other_target, c, verdicts, (items, failures), (a, t, l, leases), (asked, owner), (seconds, undo, never), addresses, sources_route)| {
            let mut w = World::acting(class);
            if let Some(m) = m {
                w.board.set(class, m);
            }
            let (protected, eligible, threat, reopened, contained, severity, has_lease) = c;
            if let Some(f) = protected { w.case.protected = f; }
            if let Some(f) = eligible { w.case.eligible = f; }
            if let Some(f) = threat { w.case.threat_ongoing = f; }
            if let Some(f) = reopened { w.case.reopened_before = f; }
            if let Some(f) = contained { w.case.contained = f; }
            if let Some(s) = severity { w.case.severity = s; }
            if has_lease == Some(false) { w.case.active_lease = None; }
            let address = address.unwrap_or(outside());
            let target = if other_target == Some(true) { "other.example.test".to_string() } else { MACHINE.to_string() };
            let seconds = seconds.unwrap_or(1800);
            w.proposal = match never {
                Some(n) => Proposal::NeverAutomatic(n),
                None => match class {
                    ActionClass::BlockAddress => Proposal::BlockAddress { machine: target.clone(), address },
                    ActionClass::RestrictGuest => Proposal::RestrictGuest { target: target.clone(), seconds },
                    ActionClass::IsolateGuest => Proposal::IsolateGuest { target: target.clone(), seconds },
                    ActionClass::CollectEvidence => Proposal::CollectEvidence { target: target.clone(), probe: "process_list".into(), lease_id: "lease-1".into() },
                    ActionClass::ExactUndoFix => Proposal::ExactUndoFix { target: target.clone(), verb: FixVerb::RemoveKey, undo_tested: Fact::from_bool(undo.unwrap_or(true)) },
                },
            };
            if let Some(v) = verdicts { w.verdicts = v; }
            for i in &mut w.evidence.items {
                i.names_address = Some(address);
            }
            if let Some(f) = w.evidence.failures.as_mut() {
                f.address = address;
            }
            if let Some(items) = items {
                w.evidence.items = items
                    .into_iter()
                    .map(|(kind, own, auth, source)| EvidenceItem {
                        kind,
                        machine: Some(if own { MACHINE.into() } else { "other.example.test".into() }),
                        authenticated: auth,
                        source: source.into(),
                        names_address: Some(address),
                    })
                    .collect();
            }
            if let Some(failures) = failures {
                w.evidence.failures = failures.map(|(f, acc, first_ago, last_ago)| AddressFailures {
                    address,
                    failures: f,
                    distinct_accounts: acc,
                    first_at: NOW - first_ago.max(last_ago),
                    last_at: NOW - last_ago,
                });
            }
            if let Some(a) = a { w.counts.active_on_target = a; }
            if let Some(t) = t { w.counts.today_on_target = t; }
            if let Some(l) = l { w.counts.today_lab = l; }
            if let Some(leases) = leases {
                w.counts.leases = leases.map(|(x, y, z, s)| LeaseCounts { leased_lab: x, contained_on_node: y, target_incidents_today: z, target_lease_secs_today: s });
            }
            if let Some(asked) = asked { w.asked_at = asked.map(|d| NOW + d); }
            if let Some(o) = owner { w.owner = o; }
            if let Some(s) = addresses { w.addresses = s; }
            if let Some(on) = sources_route {
                w.policy = Policy::for_site(&super::policy::SiteSettings { block_by_independent_sources: on, ..Default::default() }).unwrap();
            }
            w
        })
}

/// An independent statement of the model rule, written from the verdict's fields, not from
/// `stance`: no model said "harmless" (at any confidence) or chose another class, and, where
/// models must agree, enough different ones (one the decision model) said act with high
/// confidence, proposed exactly this class and saw the current evidence.
fn models_agree(w: &World, class: ActionClass, need: u8) -> bool {
    let mut names = std::collections::BTreeSet::new();
    let mut decision = false;
    for v in &w.verdicts {
        if v.says == Says::DoNotAct || v.proposes.is_some_and(|p| p != class) {
            return false;
        }
        let positive = v.role != ModelRole::Small
            && v.says == Says::Act
            && v.confidence == Confidence::High
            && v.proposes == Some(class)
            && v.seen_digest == w.case.evidence_digest;
        if positive {
            names.insert(v.model.clone());
            decision |= v.role == ModelRole::Decision;
        }
    }
    need == 0 || (names.len() >= usize::from(need) && decision)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4096, ..ProptestConfig::default() })]

    #[test]
    fn act_now_only_when_every_rule_holds(w in world()) {
        let d = w.decide();
        if let Decision::ActNow(plan) = &d {
            let class = plan.class();
            let rules = class.rules();
            // Never automatic, never a fix, never in shadow.
            prop_assert!(!matches!(w.proposal, Proposal::NeverAutomatic(_)));
            prop_assert!(rules.may_act);
            prop_assert_eq!(w.board.mode(&w.policy, class), ClassMode::Live);
            // Never on a protected machine, never on unknown facts.
            prop_assert_eq!(w.case.protected, Fact::No);
            prop_assert_eq!(w.case.eligible, Fact::Yes);
            prop_assert_eq!(w.case.threat_ongoing, Fact::Yes);
            prop_assert_eq!(w.case.reopened_before, Fact::No);
            prop_assert!(w.owner != OwnerAnswer::Deny);
            // Never beyond a cap.
            prop_assert!(w.counts.active_on_target.is_some_and(|c| c < rules.per_target_active));
            prop_assert!(w.counts.today_on_target.is_some_and(|c| c < rules.per_target_per_day));
            prop_assert!(w.counts.today_lab.is_some_and(|c| c < rules.lab_per_day));
            // The models.
            prop_assert!(models_agree(&w, class, rules.agreeing_models));
            // The wait.
            if rules.wait_secs > 0 {
                let at = w.asked_at.unwrap();
                prop_assert!(w.owner == OwnerAnswer::Approve || w.now >= at + rules.wait_secs);
            }
            match plan.action() {
                LiveAction::BlockAddress { machine, address, seconds } => {
                    prop_assert_eq!(machine.as_str(), MACHINE);
                    prop_assert!(*seconds <= 900);
                    prop_assert!(super::address::check(*address, &w.addresses).is_ok());
                    // Without the site's switch only the failure threshold corroborates.
                    if !w.policy.block_by_independent_sources() {
                        let f = w.evidence.failures.unwrap();
                        prop_assert!(f.address == *address && f.failures >= BLOCK_MIN_FAILURES
                            && f.distinct_accounts >= BLOCK_MIN_ACCOUNTS && f.last_at - f.first_at <= BLOCK_WINDOW_SECS);
                    }
                    // Only on the machine's own authenticated records.
                    prop_assert!(w.evidence.items.iter().any(|i| i.kind == SourceKind::HostRecord
                        && i.machine.as_deref() == Some(MACHINE) && i.authenticated == Fact::Yes));
                }
                LiveAction::GuestLease { level, seconds, .. } => {
                    prop_assert!(*seconds <= 1800 && *seconds >= 60);
                    prop_assert_eq!(w.case.contained, Fact::No);
                    if *level == LeaseLevel::Isolate {
                        prop_assert_eq!(w.case.severity, Some(Severity::Critical));
                    }
                    prop_assert!(w.counts.leases.is_some());
                }
                LiveAction::CollectEvidence { lease_id, .. } => {
                    prop_assert_eq!(w.case.active_lease.as_deref(), Some(lease_id.as_str()));
                }
            }
        }
        if w.owner == OwnerAnswer::Deny {
            let ok = matches!(d, Decision::NoAction { .. } | Decision::Card(_));
            prop_assert!(ok);
        }
        if matches!(w.proposal, Proposal::NeverAutomatic(_)) {
            prop_assert!(matches!(d, Decision::Card(_)));
        }
    }

    /// "Act now or not" does not depend on whether a verdict that proposes another class is
    /// read as a doubt or (as before) a disagreement: rewrite each such verdict into a sure
    /// "expected activity" (a disagreement in the old and the new reading) and the decision
    /// kind stays the same.
    #[test]
    fn a_proposal_of_another_class_changes_no_decision(w in world()) {
        let Some(class) = w.proposal.class() else { return Ok(()) };
        let mut old = w.clone();
        for v in &mut old.verdicts {
            if v.proposes.is_some_and(|p| p != class) {
                (v.says, v.confidence, v.proposes) = (Says::DoNotAct, Confidence::High, None);
            }
        }
        prop_assert_eq!(w.decide().code(), old.decide().code());
        prop_assert_eq!(matches!(w.decide(), Decision::ActNow(_)), matches!(old.decide(), Decision::ActNow(_)));
        // A disagreement comes only from a sure "expected activity", never from a proposal.
        if let Decision::Card(c) = w.decide() {
            let sure_harmless = w.verdicts.iter().any(|v| v.says == Says::DoNotAct && v.confidence == Confidence::High);
            prop_assert!(!c.reasons.contains(&Reason::ModelDissent) || sure_harmless);
        }
    }

    #[test]
    fn shadow_never_acts(mut w in world()) {
        for c in ActionClass::ALL {
            w.board.set(c, ClassMode::Shadow);
        }
        prop_assert!(!matches!(w.decide(), Decision::ActNow(_)));
    }

    #[test]
    fn network_only_evidence_never_blocks(mut w in world()) {
        for i in &mut w.evidence.items {
            if i.kind == SourceKind::HostRecord {
                i.kind = SourceKind::Flow;
            }
        }
        if let Decision::ActNow(plan) = w.decide() {
            let block = matches!(plan.action(), LiveAction::BlockAddress { .. });
            prop_assert!(!block);
        }
    }

    #[test]
    fn the_decision_is_deterministic(w in world()) {
        prop_assert_eq!(w.decide(), w.decide());
    }

    #[test]
    fn nothing_proceeds_past_a_model_that_disagrees_or_doubts(w in world()) {
        let Some(class) = w.proposal.class() else { return Ok(()) };
        let against = w.verdicts.iter().any(|v| matches!(stance(v, class), Stance::Disagrees | Stance::Doubts));
        if against {
            let proceeds = matches!(w.decide(), Decision::ActNow(_) | Decision::WouldAct(_) | Decision::AskOwner { .. });
            prop_assert!(!proceeds);
        }
    }

    #[test]
    fn guest_classes_never_proceed_on_the_mere_absence_of_dissent(mut w in world()) {
        // The verdict contract today proposes nothing: no such verdict is agreement.
        for v in &mut w.verdicts {
            v.proposes = None;
        }
        if matches!(w.proposal, Proposal::RestrictGuest { .. } | Proposal::IsolateGuest { .. }) {
            let proceeds = matches!(w.decide(), Decision::ActNow(_) | Decision::WouldAct(_) | Decision::AskOwner { .. });
            prop_assert!(!proceeds);
        }
    }

    #[test]
    fn a_verdict_that_is_neither_for_nor_against_never_changes_a_block(mut w in world(), n in 0usize..3) {
        if !matches!(w.proposal, Proposal::BlockAddress { .. }) {
            return Ok(());
        }
        w.verdicts.retain(|v| stance(v, ActionClass::BlockAddress) != Stance::Neither);
        let before = w.decide();
        for i in 0..n {
            let mut v = verdict(&format!("n{i}"), ModelRole::Large, ActionClass::BlockAddress);
            (v.proposes, v.says) = (None, if i % 2 == 0 { Says::Act } else { Says::Unsure });
            w.verdicts.push(v);
        }
        let after = w.decide();
        prop_assert_eq!(before.code(), after.code());
    }

    #[test]
    fn nothing_acts_on_a_never_list_target(mut w in world(), which in 0usize..3) {
        // A never-automatic proposal, a protected machine, or a never-blockable address.
        match which {
            0 => w.proposal = Proposal::NeverAutomatic(NeverAutomatic::Sever),
            1 => w.case.protected = Fact::Yes,
            _ => {
                if let Proposal::BlockAddress { address, .. } = &mut w.proposal {
                    *address = Ipv4Addr::new(10, 1, 2, 3);
                }
            }
        }
        let d = w.decide();
        let acts = matches!(d, Decision::ActNow(_) | Decision::WouldAct(_) | Decision::AskOwner { .. });
        if which < 2 || matches!(w.proposal, Proposal::BlockAddress { .. }) {
            prop_assert!(!acts, "{:?}", d);
        }
    }
}

#[path = "tests_shadow.rs"]
mod shadow;

// ---- The wait. ----

fn waiting(class: ActionClass) -> Request {
    Request {
        request_id: "req-1".into(),
        case_id: "case-1".into(),
        class,
        target: MACHINE.into(),
        created_at: NOW - class.rules().wait_secs,
        wait_until: NOW,
        owner: OwnerAnswer::None,
        answered_at: None,
        state: WaitState::Waiting,
        dispatch: None,
        ended_at: None,
        end_reason: None,
    }
}

#[test]
fn the_wait_maps_every_decision() {
    let class = ActionClass::RestrictGuest;
    let req = waiting(class);
    let mut w = World::acting(class);
    assert!(matches!(wait::step(&req, &w.decide()).unwrap(), Step::Dispatch(_)));
    w.owner = OwnerAnswer::Deny;
    assert!(matches!(
        wait::step(&req, &w.decide()).unwrap(),
        Step::End { state: WaitState::Denied, disagreement: true, .. }
    ));
    w.owner = OwnerAnswer::None;
    w.case.threat_ongoing = Fact::No;
    assert!(matches!(wait::step(&req, &w.decide()).unwrap(), Step::End { state: WaitState::CaseChanged, .. }));
    w.case.threat_ongoing = Fact::Yes;
    w.case.protected = Fact::Yes;
    assert!(matches!(wait::step(&req, &w.decide()).unwrap(), Step::End { state: WaitState::Card, .. }));
    w.case.protected = Fact::No;
    w.counts.today_lab = Some(2);
    assert!(matches!(wait::step(&req, &w.decide()).unwrap(), Step::End { state: WaitState::Card, trips_class: true, .. }));
    w.counts.today_lab = Some(0);
    w.board.set(class, ClassMode::Shadow);
    assert!(matches!(wait::step(&req, &w.decide()).unwrap(), Step::WouldAct(_)));
    w.asked_at = Some(NOW - 10);
    assert!(matches!(wait::step(&req, &w.decide()).unwrap(), Step::Wait { .. }));
    // A request for another class cannot be driven by this decision.
    let other = waiting(ActionClass::IsolateGuest);
    w.board.set(class, ClassMode::Live);
    w.asked_at = Some(NOW - 600);
    assert!(wait::step(&other, &w.decide()).is_err());
    // Only a waiting request moves.
    let mut done = req.clone();
    done.state = WaitState::Acted;
    assert!(wait::step(&done, &w.decide()).is_err());
}

#[test]
fn owner_answers_deny_wins() {
    let req = waiting(ActionClass::IsolateGuest);
    let a = wait::on_owner_answer(&req, OwnerAnswer::Approve, NOW).unwrap();
    assert_eq!(a.owner, OwnerAnswer::Approve);
    let d = wait::on_owner_answer(&a, OwnerAnswer::Deny, NOW + 1).unwrap();
    assert_eq!(d.owner, OwnerAnswer::Deny);
    let still = wait::on_owner_answer(&d, OwnerAnswer::Approve, NOW + 2).unwrap();
    assert_eq!(still.owner, OwnerAnswer::Deny);
    assert!(wait::on_owner_answer(&req, OwnerAnswer::None, NOW).is_err());
}

#[test]
fn a_restart_in_every_state_neither_acts_twice_nor_forgets() {
    for state in WaitState::ALL {
        let mut req = waiting(ActionClass::BlockAddress);
        req.state = state;
        match (state, wait::on_restart(&req)) {
            // Waiting: kept, decided again with fresh facts.
            (WaitState::Waiting, Step::Wait { until }) => assert_eq!(until, req.wait_until),
            // Dispatching: never sent again; ends as unknown.
            (WaitState::Dispatching, Step::End { state: WaitState::OutcomeUnknown, .. }) => {}
            (s, Step::Nothing) if !s.is_open() => {}
            (s, step) => panic!("{s:?} -> {step:?}"),
        }
    }
}

#[test]
fn open_requests_are_bounded() {
    let mut open = Vec::new();
    for i in 0..wait::MAX_OPEN_REQUESTS {
        let mut r = waiting(ActionClass::RestrictGuest);
        r.target = format!("m{i}");
        r.case_id = format!("c{i}");
        wait::check_bounds(&open, r.class, &r.target, &r.case_id).unwrap();
        open.push(r);
    }
    assert_eq!(wait::check_bounds(&open, ActionClass::IsolateGuest, "x", "y").unwrap_err().code(), "too_many_open_requests");
    open.pop();
    assert_eq!(
        wait::check_bounds(&open, ActionClass::RestrictGuest, "m0", "new").unwrap_err().code(),
        "request_already_open_for_machine"
    );
    assert_eq!(
        wait::check_bounds(&open, ActionClass::RestrictGuest, "new", "c0").unwrap_err().code(),
        "request_already_open_for_case"
    );
    // Ended requests do not count.
    for r in &mut open {
        r.state = WaitState::Card;
    }
    wait::check_bounds(&open, ActionClass::RestrictGuest, "m0", "c0").unwrap();
}

#[test]
fn dispatch_timeout_ends_as_unknown() {
    let mut req = waiting(ActionClass::BlockAddress);
    req.state = WaitState::Dispatching;
    req.dispatch = Some(wait::Dispatch {
        manifest_id: spud_proto::types::ManifestId::new_v4(),
        manifest_digest: digest(),
        not_after: NOW,
        ends_at: NOW + 900,
    });
    assert_eq!(wait::on_dispatch_timeout(&req, NOW + wait::DISPATCH_ANSWER_GRACE_SECS), Step::Nothing);
    assert!(matches!(
        wait::on_dispatch_timeout(&req, NOW + wait::DISPATCH_ANSWER_GRACE_SECS + 1),
        Step::End { state: WaitState::OutcomeUnknown, .. }
    ));
    let a = wait::ExecutorAnswer::Applied { ends_at: NOW + 900, undo_handle: "203.0.113.7".into() };
    assert!(matches!(wait::on_executor_answer(&req, &a).unwrap(), Step::End { state: WaitState::Acted, .. }));
    let r = wait::ExecutorAnswer::Refused { code: "cap".into() };
    assert!(matches!(wait::on_executor_answer(&req, &r).unwrap(), Step::End { state: WaitState::Refused, .. }));
}

// ---- Promotion. ----

#[test]
fn promotion_numbers_and_fall_back() {
    use super::policy::*;
    let p = Policy::compiled();
    let class = ActionClass::BlockAddress;
    let clean = ClassEvidence { would_act: 20, ..Default::default() };
    assert_eq!(evaluate_mode(&p, class, ClassMode::Shadow, 29, &clean, true), ModeChange::Stay("shadow_too_short"));
    assert_eq!(evaluate_mode(&p, class, ClassMode::Shadow, 30, &clean, false), ModeChange::Stay("shadow_tests_not_passed"));
    assert_eq!(evaluate_mode(&p, class, ClassMode::Shadow, 30, &clean, true), ModeChange::GoLive("live_by_outcomes"));
    let few = ClassEvidence { would_act: 19, ..Default::default() };
    assert_eq!(evaluate_mode(&p, class, ClassMode::Shadow, 59, &few, true), ModeChange::Stay("shadow_too_few"));
    let drills = ClassEvidence { would_act: 2, clean_drills_in_a_row: 20, ..Default::default() };
    assert_eq!(evaluate_mode(&p, class, ClassMode::Shadow, 59, &drills, true), ModeChange::Stay("shadow_too_few"));
    assert_eq!(evaluate_mode(&p, class, ClassMode::Shadow, 60, &drills, true), ModeChange::GoLive("live_by_drills"));
    for (e, code) in [
        (ClassEvidence { disagreements: 1, ..clean }, "disagreement"),
        (ClassEvidence { undo_failures: 1, ..clean }, "undo_failed"),
        (ClassEvidence { outside_conditions: 1, ..clean }, "outside_conditions"),
        (ClassEvidence { ledger_inconsistencies: 1, ..clean }, "ledger_inconsistent"),
        (ClassEvidence { cases_reopened: 1, ..clean }, "case_reopened"),
        (ClassEvidence { canary_failures: 1, ..clean }, "canary_failed"),
    ] {
        let (back, restart) = (format!("back_{code}"), format!("shadow_{code}"));
        assert!(matches!(evaluate_mode(&p, class, ClassMode::Live, 400, &e, true), ModeChange::BackToShadow(c) if c == back));
        assert!(matches!(evaluate_mode(&p, class, ClassMode::Shadow, 400, &e, true), ModeChange::RestartShadow(c) if c == restart));
        assert_eq!(e.first_trouble(), Some(code));
        assert_ne!(ModeChange::plain(&back), "Unknown reason.");
        assert_ne!(ModeChange::plain(&restart), "Unknown reason.");
    }
    // A limit that stopped it is counted, never trouble: it neither restarts nor sends back.
    let limited = ClassEvidence { caps_tripped: 7, ..clean };
    assert_eq!(evaluate_mode(&p, class, ClassMode::Shadow, 30, &limited, true), ModeChange::GoLive("live_by_outcomes"));
    assert_eq!(evaluate_mode(&p, class, ClassMode::Live, 400, &limited, true), ModeChange::Stay("live_and_clean"));
    // Live from a day still to come (the clock was ahead when it was stored): not trusted.
    assert_eq!(evaluate_mode(&p, class, ClassMode::Live, 0, &clean, true), ModeChange::Stay("live_and_clean"));
    assert_eq!(
        evaluate_mode(&p, class, ClassMode::Live, -1, &clean, true),
        ModeChange::BackToShadow("back_ledger_inconsistent")
    );
    // The fix class never goes live; a stored live mode is sent back.
    let fix = ActionClass::ExactUndoFix;
    assert_eq!(evaluate_mode(&p, fix, ClassMode::Shadow, 400, &clean, true), ModeChange::Stay("shadow_only_in_this_build"));
    assert_eq!(evaluate_mode(&p, fix, ClassMode::Live, 400, &clean, true), ModeChange::BackToShadow("shadow_only_in_this_build"));
    // Evidence collection starts live and stays.
    assert_eq!(ClassBoard::start().mode(&p, ActionClass::CollectEvidence), ClassMode::Live);
    for c in [ActionClass::BlockAddress, ActionClass::RestrictGuest, ActionClass::IsolateGuest, fix] {
        assert_eq!(ClassBoard::start().mode(&p, c), ClassMode::Shadow);
    }
}

#[test]
fn a_site_may_tighten_never_loosen() {
    use super::policy::*;
    let tighten = |name: &str, t: ClassTightening| {
        Policy::for_site(&SiteSettings { classes: vec![(name.into(), t)], ..Default::default() })
    };
    let p = tighten("block_address", ClassTightening { max_seconds: Some(300), lab_per_day: Some(1), ..Default::default() }).unwrap();
    assert_eq!(p.rules(ActionClass::BlockAddress).max_seconds, 300);
    assert_eq!(p.rules(ActionClass::BlockAddress).lab_per_day, 1);
    let p = tighten("restrict_guest", ClassTightening { wait_secs: Some(1200), ..Default::default() }).unwrap();
    assert_eq!(p.rules(ActionClass::RestrictGuest).wait_secs, 1200);
    for (name, t) in [
        ("block_address", ClassTightening { max_seconds: Some(901), ..Default::default() }),
        ("block_address", ClassTightening { lab_per_day: Some(3), ..Default::default() }),
        ("block_address", ClassTightening { lab_per_day: Some(0), ..Default::default() }),
        ("restrict_guest", ClassTightening { wait_secs: Some(599), ..Default::default() }),
        ("isolate_guest", ClassTightening { per_target_per_day: Some(2), ..Default::default() }),
    ] {
        assert_eq!(tighten(name, t).unwrap_err().code(), "site_setting_looser_than_compiled");
    }
    assert_eq!(tighten("sever_guest", ClassTightening::default()).unwrap_err().code(), "unknown_action_class");
    for s in [
        SiteSettings { go_live_shadow_days: Some(29), ..Default::default() },
        SiteSettings { go_live_min_would_act: Some(19), ..Default::default() },
        SiteSettings { go_live_min_clean_drills: Some(19), ..Default::default() },
    ] {
        assert_eq!(Policy::for_site(&s).unwrap_err().code(), "site_setting_looser_than_compiled");
    }
    // A tightened block length is what the decision uses.
    let mut w = World::acting(ActionClass::BlockAddress);
    w.policy = tighten("block_address", ClassTightening { max_seconds: Some(300), ..Default::default() }).unwrap();
    let Decision::ActNow(plan) = w.decide() else { panic!() };
    assert!(matches!(plan.action(), LiveAction::BlockAddress { seconds: 300, .. }));
}

#[test]
fn the_property_inputs_reach_every_outcome() {
    use proptest::strategy::ValueTree;
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..20_000 {
        let w = world().new_tree(&mut runner).unwrap().current();
        seen.insert(w.decide().code());
    }
    // The safety properties above are not vacuous: the generated inputs reach every outcome.
    for code in ["no_action", "would_act", "ask_owner", "act_now", "card"] {
        assert!(seen.contains(code), "{code} never reached: {seen:?}");
    }
}

// ---- The standing authorisation. ----

mod standing_tests {
    use super::super::standing::*;
    use super::*;
    use crate::admission::{LiveIdentity, NonceLedger};
    use crate::registry::{Activation, RegistryTarget, Verified};
    use ed25519_dalek::SigningKey;
    use spud_proto::types::{CaseId, LeaseMode, ManifestId, ManifestKind, QuarantineLevel};
    use spud_proto::Rejected;
    use std::collections::BTreeSet;

    #[derive(Default)]
    struct Nonces(BTreeSet<ManifestId>);
    impl NonceLedger for Nonces {
        fn consume(&mut self, id: ManifestId, _: &Sha256Hex) -> Result<(), Rejected> {
            if self.0.insert(id) { Ok(()) } else { Err(Rejected::new("manifest_replayed")) }
        }
    }
    struct Identity;
    impl LiveIdentity for Identity {
        fn check(&self, _: &RegistryTarget, _: &str) -> Result<(), Rejected> {
            Ok(())
        }
    }

    fn auto_key() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    fn ring() -> StandingKeyring {
        let mut r = StandingKeyring::new();
        r.pin("auto-1", auto_key().verifying_key(), &[]).unwrap();
        r
    }

    fn block_plan() -> Plan<LiveAction> {
        match World::acting(ActionClass::BlockAddress).decide() {
            Decision::ActNow(p) => p,
            other => panic!("{other:?}"),
        }
    }

    fn block_manifest(now: i64) -> StandingManifest {
        StandingManifest::for_plan(&block_plan(), ManifestId::new_v4(), "req-1", CaseId::new_v4(), digest(), None, now)
            .unwrap()
    }

    fn signed(m: &StandingManifest) -> (Vec<u8>, spud_proto::types::SignatureEnvelope) {
        (m.canonical_bytes().unwrap(), m.sign(&auto_key(), "auto-1").unwrap())
    }

    fn host_admit(raw: &[u8], env: &spud_proto::types::SignatureEnvelope, nonces: &mut Nonces, now: i64, switch: Switch) -> Result<AdmittedStanding, Rejected> {
        let keys = ring();
        let mut ctx = Context {
            switch,
            keys: &keys,
            role: ExecutorRole::HostFirewall { machine: MACHINE },
            now,
            time_trusted: true,
            nonces,
            max_block_seconds: 900,
        };
        admit(raw, env, &mut ctx)
    }

    #[test]
    fn a_block_is_admitted_once_and_only_while_valid() {
        let m = block_manifest(NOW);
        let (raw, env) = signed(&m);
        let mut nonces = Nonces::default();
        let a = host_admit(&raw, &env, &mut nonces, NOW, Switch::On).unwrap();
        assert_eq!(a.class(), ActionClass::BlockAddress);
        assert_eq!(a.action(), &AdmittedAction::Block { address: outside(), seconds: 900 });
        // Replayed.
        assert_eq!(host_admit(&raw, &env, &mut nonces, NOW + 1, Switch::On).unwrap_err().code(), "manifest_replayed");
        // Expired and early.
        let mut fresh = Nonces::default();
        assert_eq!(host_admit(&raw, &env, &mut fresh, NOW + MAX_WINDOW_SECS, Switch::On).unwrap_err().code(), "standing_expired_or_early");
        assert_eq!(host_admit(&raw, &env, &mut fresh, NOW - MAX_FUTURE_SKEW_SECS - 1, Switch::On).unwrap_err().code(), "standing_expired_or_early");
        // Switched off: refused before anything else, and nothing burned.
        let mut off = Nonces::default();
        assert_eq!(host_admit(&raw, &env, &mut off, NOW, Switch::Off).unwrap_err().code(), "automation_switched_off");
        assert!(off.0.is_empty());
    }

    #[test]
    fn the_switch_file_is_on_only_when_it_says_so() {
        assert_eq!(parse_switch(b"on"), Switch::On);
        assert_eq!(parse_switch(b"on\n"), Switch::On);
        for raw in [&b""[..], b"off", b"on\n\n", b" on", b"ON", b"yes", b"1"] {
            assert_eq!(parse_switch(raw), Switch::Off);
        }
    }

    #[test]
    fn signatures_and_bytes_are_bound() {
        let m = block_manifest(NOW);
        let (raw, env) = signed(&m);
        // An owner-namespace signature over the same digest is not a standing signature.
        let d = m.digest().unwrap();
        let mut wrong_ns = env.clone();
        wrong_ns.signature = {
            use base64::Engine as _;
            use ed25519_dalek::Signer;
            base64::engine::general_purpose::STANDARD.encode(
                auto_key().sign(&crate::approval::signed_message(crate::namespace::MANIFEST, &d)).to_bytes(),
            )
        };
        assert_eq!(host_admit(&raw, &wrong_ns, &mut Nonces::default(), NOW, Switch::On).unwrap_err().code(), "signature_invalid");
        // Another key.
        let other = SigningKey::from_bytes(&[7u8; 32]);
        let env2 = m.sign(&other, "auto-1").unwrap();
        assert_eq!(host_admit(&raw, &env2, &mut Nonces::default(), NOW, Switch::On).unwrap_err().code(), "signature_invalid");
        let mut env3 = env.clone();
        env3.key_id = "owner-key".into();
        assert_eq!(host_admit(&raw, &env3, &mut Nonces::default(), NOW, Switch::On).unwrap_err().code(), "unknown_key");
        let mut env4 = env.clone();
        env4.alg = spud_proto::types::SignatureAlg::SshsigSkEd25519;
        assert_eq!(host_admit(&raw, &env4, &mut Nonces::default(), NOW, Switch::On).unwrap_err().code(), "signature_alg_unsupported");
        // Non-canonical bytes.
        let mut spaced = raw.clone();
        spaced.insert(1, b' ');
        assert_eq!(host_admit(&spaced, &env, &mut Nonces::default(), NOW, Switch::On).unwrap_err().code(), "standing_not_canonical");
        // A changed field breaks the signature.
        let mut changed = m.clone();
        changed.action = StandingAction::BlockAddress { machine: MACHINE.into(), address: "203.0.113.8".into(), seconds: 900 };
        let raw2 = changed.canonical_bytes().unwrap();
        assert_eq!(host_admit(&raw2, &env, &mut Nonces::default(), NOW, Switch::On).unwrap_err().code(), "signature_invalid");
        // Untrusted time.
        let keys = ring();
        let mut nonces = Nonces::default();
        let mut ctx = Context { switch: Switch::On, keys: &keys, role: ExecutorRole::HostFirewall { machine: MACHINE }, now: NOW, time_trusted: false, nonces: &mut nonces, max_block_seconds: 900 };
        assert_eq!(admit(&raw, &env, &mut ctx).unwrap_err().code(), "time_untrusted");
    }

    fn resign(mut m: StandingManifest, f: impl FnOnce(&mut StandingManifest)) -> (Vec<u8>, spud_proto::types::SignatureEnvelope) {
        f(&mut m);
        m.manifest_id = ManifestId::new_v4();
        signed(&m)
    }

    #[test]
    fn only_the_compiled_classes_within_their_limits() {
        let base = block_manifest(NOW);
        let refuse = |f: Box<dyn FnOnce(&mut StandingManifest)>, code: &str, role_bridge: bool| {
            let (raw, env) = resign(base.clone(), f);
            let keys = ring();
            let mut nonces = Nonces::default();
            let mut ctx = Context {
                switch: Switch::On,
                keys: &keys,
                role: if role_bridge { ExecutorRole::Bridge } else { ExecutorRole::HostFirewall { machine: MACHINE } },
                now: NOW,
                time_trusted: true,
                nonces: &mut nonces,
                max_block_seconds: 600,
            };
            assert_eq!(admit(&raw, &env, &mut ctx).unwrap_err().code(), code);
        };
        for class in ["collect_evidence", "exact_undo_fix", "sever_guest", "hold_guest", "release"] {
            let c = class.to_string();
            refuse(Box::new(move |m| m.class = c), "standing_class_not_automatic", false);
        }
        refuse(Box::new(|m| m.class = "restrict_guest".into()), "standing_action_class_mismatch", false);
        // Longer than the executor allows (tightened to ten minutes here), or too short.
        refuse(Box::new(|m| m.action = StandingAction::BlockAddress { machine: MACHINE.into(), address: "203.0.113.7".into(), seconds: 900 }), "standing_seconds_out_of_range", false);
        refuse(Box::new(|m| m.action = StandingAction::BlockAddress { machine: MACHINE.into(), address: "203.0.113.7".into(), seconds: 59 }), "standing_seconds_out_of_range", false);
        // Another machine, a forbidden or malformed address.
        refuse(Box::new(|m| m.action = StandingAction::BlockAddress { machine: "other.example.test".into(), address: "203.0.113.7".into(), seconds: 300 }), "standing_wrong_machine", false);
        for addr in ["127.0.0.1", "169.254.0.1", "100.64.0.1", "224.0.0.1", "255.255.255.255"] {
            let a = addr.to_string();
            refuse(Box::new(move |m| m.action = StandingAction::BlockAddress { machine: MACHINE.into(), address: a, seconds: 300 }), "standing_address_refused", false);
        }
        let private = Ipv4Addr::new(10, 9, 8, 7).to_string();
        refuse(Box::new(move |m| m.action = StandingAction::BlockAddress { machine: MACHINE.into(), address: private, seconds: 300 }), "standing_address_refused", false);
        refuse(Box::new(|m| m.action = StandingAction::BlockAddress { machine: MACHINE.into(), address: "203.0.113.07".into(), seconds: 300 }), "standing_address_invalid", false);
        // A block sent to the bridge executor, a lease sent to a machine.
        refuse(Box::new(|_| {}), "standing_wrong_executor", true);
        refuse(Box::new(|m| { m.class = "restrict_guest".into(); m.action = StandingAction::GuestLease { target_id: "t".into(), level: "restrict".into(), seconds: 600, manifest_digest: digest() } }), "standing_wrong_executor", false);
        // Leases: level must match the class; at most thirty minutes; no other level.
        refuse(Box::new(|m| { m.class = "restrict_guest".into(); m.action = StandingAction::GuestLease { target_id: "t".into(), level: "isolate".into(), seconds: 600, manifest_digest: digest() } }), "standing_action_class_mismatch", true);
        refuse(Box::new(|m| { m.class = "isolate_guest".into(); m.action = StandingAction::GuestLease { target_id: "t".into(), level: "isolate".into(), seconds: 1801, manifest_digest: digest() } }), "standing_seconds_out_of_range", true);
        refuse(Box::new(|m| { m.class = "isolate_guest".into(); m.action = StandingAction::GuestLease { target_id: "t".into(), level: "sever".into(), seconds: 600, manifest_digest: digest() } }), "standing_level_invalid", true);
        // A window longer than ninety seconds is refused at parse.
        let mut long = base.clone();
        long.not_after = long.signed_at + MAX_WINDOW_SECS + 1;
        assert_eq!(StandingManifest::parse(&spud_proto::canonical::to_vec_serialize(&long).unwrap()).unwrap_err().code(), "standing_window");
        // Unknown fields are refused.
        let mut v = spud_proto::to_value(&base).unwrap();
        if let spud_proto::Value::Object(o) = &mut v {
            o.insert("hold".into(), spud_proto::Value::Bool(true));
        }
        assert!(StandingManifest::parse(spud_proto::canonical::to_string(&v).as_bytes()).is_err());
    }

    #[test]
    fn the_automation_key_cannot_be_an_owner_key() {
        let k = auto_key().verifying_key();
        let id = crate::approval::ed25519_identity(&k);
        let mut r = StandingKeyring::new();
        assert_eq!(r.pin("auto-1", k, &[id]).unwrap_err().code(), "cross_role_key_overlap");
        r.pin("auto-1", k, &[]).unwrap();
        assert_eq!(r.pin("auto-1", SigningKey::from_bytes(&[9; 32]).verifying_key(), &[]).unwrap_err().code(), "duplicate_key_id");
        r.pin("auto-2", SigningKey::from_bytes(&[9; 32]).verifying_key(), &[]).unwrap();
        assert_eq!(r.pin("auto-3", SigningKey::from_bytes(&[10; 32]).verifying_key(), &[]).unwrap_err().code(), "too_many_standing_keys");
        use base64::Engine as _;
        let text = format!("# automation keys\nauto-1 {}\n", base64::engine::general_purpose::STANDARD.encode(k.as_bytes()));
        StandingKeyring::parse(&text, &[]).unwrap();
        assert_eq!(StandingKeyring::parse(&text, &[id]).unwrap_err().code(), "cross_role_key_overlap");
        assert_eq!(StandingKeyring::parse("# nothing\n", &[]).unwrap_err().code(), "standing_keys_empty");
        assert_eq!(StandingKeyring::parse("auto-1 notbase64 extra\n", &[]).unwrap_err().code(), "standing_keys_invalid");
    }

    #[test]
    fn only_act_now_plans_become_standing_authorisations() {
        let plan = block_plan();
        let id = ManifestId::new_v4();
        assert_eq!(
            StandingManifest::for_plan(&plan, id, "r", CaseId::new_v4(), digest(), Some(digest()), NOW).unwrap_err().code(),
            "standing_lease_manifest_binding"
        );
        let ev = match World::acting(ActionClass::CollectEvidence).decide() {
            Decision::ActNow(p) => p,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            StandingManifest::for_plan(&ev, id, "r", CaseId::new_v4(), digest(), None, NOW).unwrap_err().code(),
            "standing_class_not_automatic"
        );
        let lease = match World::acting(ActionClass::RestrictGuest).decide() {
            Decision::ActNow(p) => p,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            StandingManifest::for_plan(&lease, id, "r", CaseId::new_v4(), digest(), None, NOW).unwrap_err().code(),
            "standing_lease_manifest_binding"
        );
    }

    /// The bridge path: the lease manifest goes through the executor's existing admission
    /// unchanged, with the standing authorisation in place of the owner's signature.
    fn bridge(level: QuarantineLevel, auto_enabled: bool, kind: ManifestKind, tamper: impl FnOnce(&mut spud_proto::types::ActionManifest)) -> Result<crate::admission::Admitted, Rejected> {
        crate::denylist::enable_test_site();
        let reg = crate::registry::tests::registry(1, 0);
        let mut pol = crate::registry::tests::policy(1, 0);
        pol.auto_enabled = auto_enabled;
        let registry = Verified { digest: spud_proto::digest(&reg).unwrap(), serial: 1, body: reg, signers: vec![] };
        let policy = Verified { digest: spud_proto::digest(&pol).unwrap(), serial: 1, body: pol, signers: vec![] };
        let mut lease = crate::manifest::tests::manifest(kind, level, LeaseMode::Lease, 1000);
        lease.policy_digest = policy.digest.clone();
        lease = crate::manifest::seal(lease).unwrap();
        let lease_digest = lease.digest().unwrap();
        let lease_level = if level == QuarantineLevel::Q1 { "restrict" } else { "isolate" };
        let class = if level == QuarantineLevel::Q1 { "restrict_guest" } else { "isolate_guest" };
        let mut tampered = lease.clone();
        tamper(&mut tampered);
        let tampered = crate::manifest::seal(tampered).unwrap();
        let standing = StandingManifest {
            schema: SCHEMA.into(),
            manifest_id: ManifestId::new_v4(),
            class: class.into(),
            request_id: "req-9".into(),
            case_id: lease.case_id.clone(),
            evidence_digest: digest(),
            record_digest: digest(),
            action: StandingAction::GuestLease {
                target_id: lease.target_id.clone(),
                level: lease_level.into(),
                seconds: 600,
                manifest_digest: lease_digest,
            },
            signed_at: 1000,
            not_after: 1090,
        };
        let (raw, env) = signed(&standing);
        let keys = ring();
        let mut nonces = Nonces::default();
        let mut sctx = Context { switch: Switch::On, keys: &keys, role: ExecutorRole::Bridge, now: 1000, time_trusted: true, nonces: &mut nonces, max_block_seconds: 900 };
        let admitted = admit(&raw, &env, &mut sctx)?;
        // The executor's own verifier: an owner key. It is never consulted on this path.
        let owner = crate::approval::tests::TestKeys::new().verifier();
        let mut caps = crate::caps::CapsState::new();
        let mut lease_nonces = Nonces::default();
        let mut ctx = crate::admission::Context {
            registry: &registry,
            policy: &policy,
            denylist: &crate::denylist::Denylist::compiled(),
            node: "hv2.example.test",
            now: 1000,
            time_trusted: true,
            clock: &crate::deadline::FixedClock(1000),
            frozen: false,
            guardian_ready: true,
            armed_nodes: &["hv2.example.test".into()],
            verifier: &owner,
            identity: &Identity,
            caps: &mut caps,
            nonces: &mut lease_nonces,
            current: None,
            registry_activation: Activation::Active,
            policy_activation: Activation::Active,
        };
        admit_guest_lease(&admitted, &env, &crate::manifest::canonical_bytes(&tampered).unwrap(), &mut ctx)
    }

    #[test]
    fn a_restrict_lease_passes_the_existing_admission_as_the_automatic_key() {
        let a = bridge(QuarantineLevel::Q1, true, ManifestKind::Activate, |_| {}).unwrap();
        assert_eq!(a.signer().class, crate::approval::KeyClass::Auto);
        assert!(!a.signer().user_presence);
        assert_eq!(a.manifest().level, QuarantineLevel::Q1);
    }

    #[test]
    fn existing_executor_rules_still_apply_on_top() {
        // The policy's own automatic switch is off: the existing rule refuses.
        assert_eq!(bridge(QuarantineLevel::Q1, false, ManifestKind::Activate, |_| {}).unwrap_err().code(), "auto_disabled");
        // The existing rule that the automatic key places restrict-level leases only: isolating
        // is refused by the executor today, whatever this module allows.
        assert_eq!(bridge(QuarantineLevel::Q2, true, ManifestKind::Activate, |_| {}).unwrap_err().code(), "auto_disabled");
        // The lease manifest must be exactly the bound one.
        assert_eq!(
            bridge(QuarantineLevel::Q1, true, ManifestKind::Activate, |m| m.seconds = Some(601)).unwrap_err().code(),
            "standing_lease_manifest_binding"
        );
    }

    #[test]
    fn a_standing_authorisation_never_releases_renews_or_holds() {
        for kind in [ManifestKind::Release, ManifestKind::Renew, ManifestKind::Hold, ManifestKind::Escalate] {
            let r = bridge(QuarantineLevel::Q1, true, kind, |_| {});
            assert_eq!(r.unwrap_err().code(), "standing_lease_manifest_mismatch", "{kind:?}");
        }
    }
}

// ---- The durable wait and the ledger (feature `desk`). ----

#[cfg(feature = "desk")]
mod ledger_tests {
    use super::super::ledger::{self, Applied, Counted, EventKind, Loc};
    use super::super::policy::ModeChange;
    use super::super::wait::{Dispatch, ExecutorAnswer, WaitState};
    use super::*;
    use spud_proto::types::ManifestId;
    use std::os::unix::fs::PermissionsExt;

    struct Store {
        _dir: tempfile::TempDir,
        path: spud_store::DbPath,
    }

    impl Store {
        fn new() -> Self {
            let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let path = spud_store::DbPath::new(dir.path().join("actions.sqlite")).unwrap();
            ledger::prepare_file(&path, NOW).unwrap();
            Store { _dir: dir, path }
        }
        fn open(&self) -> spud_store::Db {
            let opts = spud_store::OpenOptions { create: spud_store::Create::Never, ..ledger::open_options() };
            let db = spud_store::open_rw(&self.path, &opts).unwrap();
            ledger::verify(&db, Loc::Main).unwrap();
            db
        }
    }

    fn dispatch_for(plan: &Plan<LiveAction>) -> Dispatch {
        Dispatch {
            manifest_id: ManifestId::new_v4(),
            manifest_digest: ledger::record_digest(plan),
            not_after: plan.record().decided_at + 90,
            ends_at: plan.limits().ends_at,
        }
    }

    fn counts_from(db: &rusqlite::Connection, class: ActionClass, now: i64, counted: Counted) -> (u32, u32, u32) {
        ledger::class_counts(db, Loc::Main, class, MACHINE, now, counted).unwrap()
    }

    #[test]
    fn a_ledger_that_fails_its_check_does_not_stay_attached() {
        let s = Store::new();
        let path = |name: &str| spud_store::DbPath::new(s._dir.path().join(name)).unwrap();
        let mut db = spud_store::open_rw(&path("queue.sqlite"), &ledger::open_options()).unwrap();
        let other = path("other.sqlite");
        spud_store::open_rw(&other, &ledger::open_options()).unwrap().close().unwrap();
        let attached = |db: &spud_store::Db| -> i64 {
            db.query_row("SELECT count(*) FROM pragma_database_list WHERE name='actions'", [], |r| r.get(0)).unwrap()
        };
        assert_eq!(ledger::attach(&mut db, &other).unwrap_err().code(), "actions_not_prepared");
        assert_eq!(attached(&db), 0);
        ledger::prepare_file(&other, NOW).unwrap();
        ledger::attach(&mut db, &other).unwrap();
        // A second attach is refused and leaves the first one in place.
        assert!(ledger::attach(&mut db, &other).is_err());
        assert_eq!(attached(&db), 1);
    }

    #[test]
    fn a_class_live_from_a_day_still_to_come_goes_back_to_shadow() {
        let (p, class) = (Policy::compiled(), ActionClass::BlockAddress);
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        // It went live while the clock was a year ahead; then the clock was put right.
        let ahead = NOW + 365 * 86_400;
        ledger::set_mode(&tx, Loc::Main, class, ClassMode::Live, ledger::day_of(ahead), ahead, "live_by_outcomes").unwrap();
        ledger::record_event(&tx, Loc::Main, class, EventKind::Disagreement, NOW, "case-1").unwrap();
        let back = ModeChange::BackToShadow("back_ledger_inconsistent");
        assert_eq!(ledger::progress(&tx, Loc::Main, &p, class, NOW, true).unwrap().standing, back);
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, class, NOW, true).unwrap(), back);
        assert_eq!(ledger::modes(&tx, Loc::Main).unwrap().0.mode(&p, class), ClassMode::Shadow);
        // A class whose live period began on the day it is checked is not affected.
        ledger::set_mode(&tx, Loc::Main, class, ClassMode::Live, ledger::day_of(NOW) + 1, NOW + 86_400, "live_by_outcomes").unwrap();
        let next = NOW + 86_400;
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, class, next, true).unwrap(), ModeChange::Stay("live_and_clean"));
        tx.commit().unwrap();
    }

    #[test]
    fn writes_need_the_callers_transaction() {
        let s = Store::new();
        let db = s.open();
        let d = World::acting(ActionClass::BlockAddress).decide();
        assert_eq!(ledger::begin(&db, Loc::Main, "r1", &d, NOW, None).unwrap_err().code(), "actions_need_transaction");
    }

    #[test]
    fn a_wait_survives_a_restart_and_acts_once() {
        let s = Store::new();
        let class = ActionClass::RestrictGuest;
        let mut w = World::acting(class);
        w.asked_at = None;
        {
            let mut db = s.open();
            let tx = db.immediate().unwrap();
            let d = w.decide();
            assert!(matches!(ledger::begin(&tx, Loc::Main, "req-1", &d, NOW, None).unwrap(), Applied::Waiting { until } if until == NOW + 600));
            tx.commit().unwrap();
        }
        // The manager dies while the request waits; on restart the request is still there.
        let later = NOW + 600;
        {
            let mut db = s.open();
            let tx = db.immediate().unwrap();
            let rec = ledger::recover_after_restart(&tx, Loc::Main, later).unwrap();
            assert_eq!(rec.waiting, vec!["req-1".to_string()]);
            assert!(rec.unknown.is_empty());
            let req = ledger::request(&tx, Loc::Main, "req-1").unwrap().unwrap();
            assert_eq!(req.state, WaitState::Waiting);
            // Decide again with fresh facts, after the wait: act now.
            w.now = later;
            w.asked_at = Some(req.created_at);
            w.evidence.failures = None;
            let Decision::ActNow(plan) = w.decide() else { panic!() };
            let dispatch = dispatch_for(&plan);
            let applied = ledger::advance(&tx, Loc::Main, "req-1", &Decision::ActNow(plan.clone()), later, Some(&dispatch)).unwrap();
            assert!(matches!(applied, Applied::Dispatching { .. }));
            // "Act now" without the dispatch record is refused.
            tx.commit().unwrap();
        }
        // The manager dies after recording "dispatching" (it may or may not have sent).
        {
            let mut db = s.open();
            let tx = db.immediate().unwrap();
            let rec = ledger::recover_after_restart(&tx, Loc::Main, later + 5).unwrap();
            assert_eq!(rec.unknown, vec!["req-1".to_string()]);
            let req = ledger::request(&tx, Loc::Main, "req-1").unwrap().unwrap();
            assert_eq!(req.state, WaitState::OutcomeUnknown);
            // A second restart does nothing more.
            assert_eq!(ledger::recover_after_restart(&tx, Loc::Main, later + 6).unwrap(), ledger::Recovery::default());
            // It stays charged: the next decision on this machine is stopped by the limit.
            let (active, target_day, lab_day) = counts_from(&tx, class, later + 6, Counted::Acted);
            assert_eq!((active, target_day, lab_day), (1, 1, 1));
            let mut again = World::acting(class);
            again.now = later + 6;
            again.asked_at = Some(later + 6 - 600);
            again.counts.active_on_target = Some(active);
            again.counts.today_on_target = Some(target_day);
            again.counts.today_lab = Some(lab_day);
            let Decision::Card(c) = again.decide() else { panic!() };
            assert!(c.trips_class);
            // An executor answer arriving after the restart cannot revive it.
            let a = ExecutorAnswer::Applied { ends_at: later + 1800, undo_handle: "lease-9".into() };
            assert!(ledger::record_executor_answer(&tx, Loc::Main, "req-1", &a, later + 7).is_err());
            tx.commit().unwrap();
        }
    }

    #[test]
    fn act_now_needs_its_dispatch_record_and_the_executor_answer_closes_it() {
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        let Decision::ActNow(plan) = World::acting(ActionClass::BlockAddress).decide() else { panic!() };
        let d = Decision::ActNow(plan.clone());
        assert_eq!(ledger::begin(&tx, Loc::Main, "r1", &d, NOW, None).unwrap_err().code(), "actions_dispatch_missing");
        drop(tx);
        let tx = db.immediate().unwrap();
        let dispatch = dispatch_for(&plan);
        assert!(matches!(ledger::begin(&tx, Loc::Main, "r1", &d, NOW, Some(&dispatch)).unwrap(), Applied::Dispatching { .. }));
        // The same request id twice is refused.
        assert_eq!(ledger::begin(&tx, Loc::Main, "r1", &d, NOW, Some(&dispatch)).unwrap_err().code(), "actions_request_exists");
        // An executor end later than planned is refused.
        let late = ExecutorAnswer::Applied { ends_at: NOW + 901, undo_handle: "203.0.113.7".into() };
        assert!(ledger::record_executor_answer(&tx, Loc::Main, "r1", &late, NOW + 1).is_err());
        let ok = ExecutorAnswer::Applied { ends_at: NOW + 900, undo_handle: "203.0.113.7".into() };
        assert_eq!(ledger::record_executor_answer(&tx, Loc::Main, "r1", &ok, NOW + 1).unwrap(), Applied::Ended { state: WaitState::Acted });
        assert_eq!(counts_from(&tx, ActionClass::BlockAddress, NOW + 2, Counted::Acted), (1, 1, 1));
        // After its kernel timeout it is no longer active, but still counts for the day.
        assert_eq!(counts_from(&tx, ActionClass::BlockAddress, NOW + 901, Counted::Acted), (0, 1, 1));
        assert_eq!(counts_from(&tx, ActionClass::BlockAddress, NOW + 86_401, Counted::Acted), (0, 0, 0));
        tx.commit().unwrap();
    }

    #[test]
    fn a_refusal_is_not_charged() {
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        let Decision::ActNow(plan) = World::acting(ActionClass::BlockAddress).decide() else { panic!() };
        let dispatch = dispatch_for(&plan);
        ledger::begin(&tx, Loc::Main, "r1", &Decision::ActNow(plan), NOW, Some(&dispatch)).unwrap();
        let no = ExecutorAnswer::Refused { code: "block_already_active".into() };
        assert_eq!(ledger::record_executor_answer(&tx, Loc::Main, "r1", &no, NOW + 1).unwrap(), Applied::Ended { state: WaitState::Refused });
        assert_eq!(counts_from(&tx, ActionClass::BlockAddress, NOW + 2, Counted::Acted), (0, 0, 0));
        tx.commit().unwrap();
    }

    #[test]
    fn a_dispatch_without_an_answer_expires_as_unknown() {
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        let Decision::ActNow(plan) = World::acting(ActionClass::BlockAddress).decide() else { panic!() };
        let dispatch = dispatch_for(&plan);
        ledger::begin(&tx, Loc::Main, "r1", &Decision::ActNow(plan), NOW, Some(&dispatch)).unwrap();
        assert!(ledger::expire_dispatches(&tx, Loc::Main, NOW + 90 + wait::DISPATCH_ANSWER_GRACE_SECS).unwrap().is_empty());
        assert_eq!(ledger::expire_dispatches(&tx, Loc::Main, NOW + 91 + wait::DISPATCH_ANSWER_GRACE_SECS).unwrap(), vec!["r1".to_string()]);
        assert_eq!(ledger::request(&tx, Loc::Main, "r1").unwrap().unwrap().state, WaitState::OutcomeUnknown);
        tx.commit().unwrap();
    }

    #[test]
    fn an_owner_deny_ends_the_wait_and_counts_as_a_disagreement() {
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        let class = ActionClass::IsolateGuest;
        let mut w = World::acting(class);
        w.asked_at = None;
        w.board = ClassBoard::start();
        ledger::begin(&tx, Loc::Main, "r1", &w.decide(), NOW, None).unwrap();
        ledger::record_answer(&tx, Loc::Main, "r1", OwnerAnswer::Approve, NOW + 10).unwrap();
        let req = ledger::record_answer(&tx, Loc::Main, "r1", OwnerAnswer::Deny, NOW + 20).unwrap();
        assert_eq!(req.owner, OwnerAnswer::Deny);
        w.now = NOW + 30;
        w.asked_at = Some(req.created_at);
        w.owner = req.owner;
        assert_eq!(ledger::advance(&tx, Loc::Main, "r1", &w.decide(), NOW + 30, None).unwrap(), Applied::Ended { state: WaitState::Denied });
        let (_, since) = ledger::modes(&tx, Loc::Main).unwrap();
        let ev = ledger::evidence(&tx, Loc::Main, class, since[class.index()]).unwrap();
        assert_eq!(ev.disagreements, 1);
        assert!(matches!(
            ledger::evaluate_and_apply(&tx, Loc::Main, &Policy::compiled(), class, NOW + 40, true).unwrap(),
            ModeChange::RestartShadow("shadow_disagreement")
        ));
        tx.commit().unwrap();
    }

    #[test]
    fn open_requests_are_bounded_in_the_table() {
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        for i in 0..wait::MAX_OPEN_REQUESTS {
            let r = ledger::NewRequest {
                request_id: format!("r{i}"),
                case_id: format!("c{i}"),
                class: ActionClass::RestrictGuest,
                target: format!("m{i}"),
                created_at: NOW,
                wait_until: NOW + 600,
            };
            assert_eq!(ledger::open_request(&tx, Loc::Main, &r).unwrap(), ledger::Opened::New);
        }
        let extra = ledger::NewRequest {
            request_id: "extra".into(),
            case_id: "cx".into(),
            class: ActionClass::IsolateGuest,
            target: "mx".into(),
            created_at: NOW,
            wait_until: NOW + 900,
        };
        assert_eq!(ledger::open_request(&tx, Loc::Main, &extra).unwrap_err().code(), "too_many_open_requests");
        tx.commit().unwrap();
    }

    #[test]
    fn shadow_would_acts_are_recorded_counted_and_promote_the_class() {
        let s = Store::new();
        let mut db = s.open();
        let class = ActionClass::BlockAddress;
        let start_day = ledger::day_of(NOW);
        for i in 0..20i64 {
            let tx = db.immediate().unwrap();
            let mut w = World::acting(class);
            w.board = ClassBoard::start();
            w.now = NOW + i * 86_400;
            if let Some(f) = w.evidence.failures.as_mut() {
                f.first_at += i * 86_400;
                f.last_at += i * 86_400;
            }
            let d = w.decide();
            assert!(matches!(d, Decision::WouldAct(_)));
            assert!(matches!(ledger::begin(&tx, Loc::Main, &format!("r{i}"), &d, w.now, None).unwrap(), Applied::WouldAct { .. }));
            tx.commit().unwrap();
        }
        let last = NOW + 19 * 86_400;
        assert_eq!(counts_from(&db, class, last, Counted::WouldAct), (1, 1, 1));
        let tx = db.immediate().unwrap();
        let p = Policy::compiled();
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, class, last, true).unwrap(), ModeChange::Stay("shadow_too_short"));
        let day30 = (start_day + 30) * 86_400 + 10;
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, class, day30, false).unwrap(), ModeChange::Stay("shadow_tests_not_passed"));
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, class, day30, true).unwrap(), ModeChange::GoLive("live_by_outcomes"));
        let (board, _) = ledger::modes(&tx, Loc::Main).unwrap();
        assert_eq!(board.mode(&p, class), ClassMode::Live);
        // The first trouble sends it back by itself.
        ledger::record_event(&tx, Loc::Main, class, EventKind::UndoFailed, day30 + 5, "lease_did_not_end").unwrap();
        assert_eq!(ledger::evaluate_and_apply(&tx, Loc::Main, &p, class, day30 + 6, true).unwrap(), ModeChange::BackToShadow("back_undo_failed"));
        let (board, since) = ledger::modes(&tx, Loc::Main).unwrap();
        assert_eq!(board.mode(&p, class), ClassMode::Shadow);
        assert_eq!(since[class.index()], ledger::day_of(day30) + 1);
        // The fix class can never be set live.
        assert_eq!(
            ledger::set_mode(&tx, Loc::Main, ActionClass::ExactUndoFix, ClassMode::Live, 0, NOW, "x").unwrap_err().code(),
            "actions_class_shadow_only"
        );
        tx.commit().unwrap();
    }

    #[test]
    fn reviews_reopened_cases_and_drills() {
        let s = Store::new();
        let mut db = s.open();
        let tx = db.immediate().unwrap();
        let class = ActionClass::BlockAddress;
        let mut w = World::acting(class);
        w.board = ClassBoard::start();
        let Applied::WouldAct { seq } = ledger::begin(&tx, Loc::Main, "r1", &w.decide(), NOW, None).unwrap() else { panic!() };
        ledger::review(&tx, Loc::Main, seq, false, NOW + 1).unwrap();
        assert!(ledger::review(&tx, Loc::Main, seq, true, NOW + 2).is_err());
        assert_eq!(ledger::record_case_reopened(&tx, Loc::Main, "case-1", NOW + 3).unwrap(), 1);
        for _ in 0..3 {
            ledger::record_event(&tx, Loc::Main, class, EventKind::DrillPassed, NOW + 4, "drill").unwrap();
        }
        ledger::record_event(&tx, Loc::Main, class, EventKind::DrillFailed, NOW + 5, "drill").unwrap();
        ledger::record_event(&tx, Loc::Main, class, EventKind::DrillPassed, NOW + 6, "drill").unwrap();
        let ev = ledger::evidence(&tx, Loc::Main, class, ledger::day_of(NOW)).unwrap();
        assert_eq!((ev.would_act, ev.disagreements, ev.cases_reopened, ev.clean_drills_in_a_row), (1, 1, 1, 1));
        assert!(ledger::record_event(&tx, Loc::Main, class, EventKind::DrillPassed, NOW, "bad\ndetail").is_err());
        tx.commit().unwrap();
    }
}
